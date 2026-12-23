using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;
using Windows.Devices.Enumeration;
using Windows.Devices.WiFiDirect;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.Windows
{
    // One regular Send operation. Only WinRT supplies endpoints; saved LAN
    // addresses are never candidates. The saved FastShare key authenticates TLS.
    internal sealed class DirectSend : IDisposable
    {
        internal const long Limit = 100000000000L;
        internal const int Port = 45000;
        private readonly NativeWindowsPassiveSource network = new NativeWindowsPassiveSource();
        private readonly NativeWindowsAssociationProvider association = new NativeWindowsAssociationProvider();
        private readonly NativeDirectEvidenceSource evidence = new NativeDirectEvidenceSource();
        private WiFiDirectDevice device;
        private bool? vpn;
        private string local, peer;
        private int prefix;
        private readonly Stopwatch clock = Stopwatch.StartNew();
        private long previous = -1;
        internal static async Task<DeviceInformation[]> Paired(CancellationToken token)
        {
            var records = await DeviceInformation.FindAllAsync(DirectReadiness.Query,
                new[] { "System.Devices.Aep.IsPaired" }, DeviceInformationKind.AssociationEndpoint)
                .AsTask(token).ConfigureAwait(false);
            return records.Where(d => d.Id.StartsWith("WiFiDirect#", StringComparison.OrdinalIgnoreCase)
                && d.Pairing != null && d.Pairing.IsPaired && !string.IsNullOrWhiteSpace(d.Name)).ToArray();
        }

        internal static async Task<DeviceInformation[]> Nearby(CancellationToken token)
        {
            using (var scan = CancellationTokenSource.CreateLinkedTokenSource(token)) {
                scan.CancelAfter(TimeSpan.FromSeconds(15));
                string selector = WiFiDirectDevice.GetDeviceSelector(WiFiDirectDeviceSelectorType.AssociationEndpoint);
                var records = await DeviceInformation.FindAllAsync(selector,
                    new[] { "System.Devices.Aep.IsPresent" }, DeviceInformationKind.AssociationEndpoint)
                    .AsTask(scan.Token).ConfigureAwait(false);
                return records.Where(d => d.Id.StartsWith("WiFiDirect#", StringComparison.OrdinalIgnoreCase)
                    && d.Pairing != null && (d.Pairing.IsPaired || d.Pairing.CanPair)
                    && !string.IsNullOrWhiteSpace(d.Name)).ToArray();
            }
        }

        // Both WinRT operations can present system UI. Start them on the
        // dispatcher while the worker keeps checking the original network.
        private async Task<WiFiDirectDevice> OpenSelectedAsync(DeviceInformation selected,
            bool alreadyPaired, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var parameters = new WiFiDirectConnectionParameters { GroupOwnerIntent = 0 };
            if (alreadyPaired != selected.Pairing.IsPaired)
                throw new IOException("Pairing changed. Select the phone again.");
            if (!alreadyPaired) {
                parameters.PreferenceOrderedConfigurationMethods.Add(WiFiDirectConfigurationMethod.PushButton);
                long pairing = clock.ElapsedMilliseconds;
                var result = await selected.Pairing.PairAsync(DevicePairingProtectionLevel.Default, parameters)
                    .AsTask(token);
                pairMs = clock.ElapsedMilliseconds - pairing;
                if (result.Status != DevicePairingResultStatus.Paired && result.Status != DevicePairingResultStatus.AlreadyPaired)
                    throw new IOException("Windows could not pair with the phone (" + result.Status + "). No file sent.");
            }
            token.ThrowIfCancellationRequested();
            long opening = clock.ElapsedMilliseconds;
            var connected = await WiFiDirectDevice.FromIdAsync(selected.Id, parameters).AsTask(token);
            openMs = clock.ElapsedMilliseconds - opening;
            if (connected == null) throw new IOException("Windows could not open a Direct link to the selected phone.");
            return connected;
        }
        internal static bool ValidSize(long size) { return size >= 1 && size <= Limit; }

        internal static bool ValidPair(string source, string destination, int bits)
        {
            return bits >= 8 && bits <= 30 && source != destination
                && DirectLabText.IsCanonicalPrivateIPv4(source) && DirectLabText.IsCanonicalPrivateIPv4(destination)
                && FastShareValidation.IsInSubnet(destination, source, bits);
        }

        private readonly HashSet<int> priorInterfaces = new HashSet<int>();
        private int directIndex;
        private string routeFailure = "waiting for Direct endpoints";
        private Guid? internetAdapter;

        // A TCP close is normal (e.g. a web request completed). A missing
        // observation, loss of InternetAccess or changed network is not.
        internal static bool NetworkIntact(bool? tcp, bool internet, Guid original, Guid current)
        {
            return tcp.HasValue && internet && original != Guid.Empty && original == current;
        }

        private void CheckInternet(bool? tcp)
        {
            var profile = global::Windows.Networking.Connectivity.NetworkInformation.GetInternetConnectionProfile();
            var adapter = profile == null ? null : profile.NetworkAdapter;
            Guid current = adapter == null ? Guid.Empty : adapter.NetworkAdapterId;
            if (!internetAdapter.HasValue) internetAdapter = current;
            if (!NetworkIntact(tcp, profile != null && profile.GetNetworkConnectivityLevel() ==
                    global::Windows.Networking.Connectivity.NetworkConnectivityLevel.InternetAccess,
                    internetAdapter.Value, current))
                throw new IOException(!tcp.HasValue ? "TCP monitoring unavailable." : "Internet access or active network changed.");
        }

        internal static bool IsNewWirelessPath(bool wireless, int index, HashSet<int> prior, int pinned)
        {
            return wireless && index > 0 && !prior.Contains(index) && (pinned == 0 || pinned == index);
        }

        private int Prefix(string source, out int index)
        {
            index = 0;
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces()) {
                if (adapter.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var ip in adapter.GetIPProperties().UnicastAddresses) {
                    if (ip.Address.ToString() != source || ip.IPv4Mask == null) continue;
                    index = adapter.GetIPProperties().GetIPv4Properties().Index;
                    if (!IsNewWirelessPath(adapter.NetworkInterfaceType == NetworkInterfaceType.Wireless80211
                            || DirectRouteEvaluator.IsWfdVirtualAdapter(adapter.Description), index, priorInterfaces, directIndex)) return -1;
                    int bits = 0;
                    bool zero = false;
                    foreach (byte value in ip.IPv4Mask.GetAddressBytes()) {
                        for (int i = 7; i >= 0; --i) {
                            if ((value & (1 << i)) == 0) zero = true;
                            else if (zero) return -1;
                            else ++bits;
                        }
                    }
                    return bits;
                }
            }
            return -1;
        }

        private long pairMs = -1, openMs = -1, setupMs = -1;
        private long capturePeak, associationPeak, internetPeak, matchPeak, samplePeak, gapPeak;
        private long deadline, setupPeak;
        private int samples;

        // Only successful pre-transfer samples train the budget. A slow
        // transfer check can never extend its own deadline.
        internal static long SampleBudget(long peakMs)
        {
            if (peakMs < 0) throw new ArgumentOutOfRangeException(nameof(peakMs));
            return Math.Min(2000L, 3 * (120L + Math.Min(peakMs, 2000L)));
        }

        private bool Sample(bool checkPath, bool initial)
        {
            long now = clock.ElapsedMilliseconds;
            long gap = previous < 0 ? 0 : now - previous;
            gapPeak = Math.Max(gapPeak, gap);
            if (deadline > 0 && gap >= deadline) throw new IOException("Network monitor stalled (" + gap + " ms).");
            previous = now;
            var raw = network.Capture();
            long captured = clock.ElapsedMilliseconds;
            capturePeak = Math.Max(capturePeak, captured - now);
            if (raw.Wifi != true || association.Observe() != true) throw new IOException("Original Wi-Fi access point unavailable.");
            long associated = clock.ElapsedMilliseconds;
            associationPeak = Math.Max(associationPeak, associated - captured);
            if (!vpn.HasValue) vpn = raw.Vpn;
            if (raw.Routes != true || !vpn.HasValue || vpn != raw.Vpn) throw new IOException("Default route or VPN changed.");
            CheckInternet(raw.Tcp);
            long checkedAt = clock.ElapsedMilliseconds;
            internetPeak = Math.Max(internetPeak, checkedAt - associated);
            bool valid = !checkPath || Match(initial);
            long end = clock.ElapsedMilliseconds;
            matchPeak = Math.Max(matchPeak, end - checkedAt);
            long elapsed = end - now;
            samplePeak = Math.Max(samplePeak, elapsed);
            samples++;
            if (deadline > 0 && elapsed >= deadline) throw new IOException("Network sample expired (" + elapsed + " ms).");
            if (deadline == 0 && valid) setupPeak = Math.Max(setupPeak, elapsed);
            return valid;
        }

        private void LogChecks()
        {
            try {
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FastShare");
                Directory.CreateDirectory(dir);
                string file = Path.Combine(dir, "direct-monitor.log");
                if (File.Exists(file) && (new FileInfo(file).Length >= 262144 ||
                        (File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)) return;
                File.AppendAllText(file, string.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "{0:O} pair={1} open={2} ready={3} samples={4} setupPeak={5} deadline={6} captureMax={7} associationMax={8} internetMax={9} pathMax={10} sampleMax={11} gapMax={12}\r\n",
                    DateTime.UtcNow, pairMs, openMs, setupMs, samples, setupPeak, deadline,
                    capturePeak, associationPeak, internetPeak, matchPeak, samplePeak, gapPeak));
            } catch (Exception) { /* Local timing diagnostics are optional. */ }
        }

        private bool Match(bool initial)
        {
            if (device == null || device.ConnectionStatus != WiFiDirectConnectionStatus.Connected) return false;
            string source = null, destination = null;
            foreach (var pair in device.GetConnectionEndpointPairs()) {
                string a = pair.LocalHostName?.CanonicalName, b = pair.RemoteHostName?.CanonicalName;
                if (a == null || b == null || !DirectLabText.IsCanonicalPrivateIPv4(a)
                        || !DirectLabText.IsCanonicalPrivateIPv4(b)) continue;
                if (source != null && (source != a || destination != b)) return false;
                source = a; destination = b;
            }
            if (source == null) return false;
            int index;
            int bits = Prefix(source, out index);
            routeFailure = "no distinct active wireless interface for the Direct endpoints";
            if (!ValidPair(source, destination, bits)) return false;
            var sample = evidence.SampleConnectedPair(source, destination, index);
            routeFailure = sample.Reason;
            if (!sample.Healthy) return false;
            if (initial) { local = source; peer = destination; prefix = bits; directIndex = index; }
            return source == local && destination == peer && bits == prefix;
        }

        internal async Task<TransferRequest> Connect(DeviceInformation selected, bool alreadyPaired,
            System.Windows.Threading.Dispatcher dispatcher, string pin, string path, CancellationToken token)
        {
            string id = selected.Id;
            if (alreadyPaired && !(await Paired(token).ConfigureAwait(false)).Any(p => p.Id == id))
                throw new IOException("The selected Wi-Fi Direct pairing is no longer saved.");
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces()) {
                if (adapter.OperationalStatus != OperationalStatus.Up || !adapter.Supports(NetworkInterfaceComponent.IPv4)) continue;
                priorInterfaces.Add(adapter.GetIPProperties().GetIPv4Properties().Index);
            }
            for (int i = 0; i <= 8; i++) {
                if (i > 0) await Task.Delay(250, token).ConfigureAwait(false);
                if (!network.SelectPersistentControls(i == 8)) throw new IOException("No stable TCP connections to monitor.");
            }
            Sample(false, false);
            token.ThrowIfCancellationRequested();
            using (var limit = CancellationTokenSource.CreateLinkedTokenSource(token)) {
                limit.CancelAfter(TimeSpan.FromSeconds(45));
                var pending = dispatcher.InvokeAsync(() => OpenSelectedAsync(selected, alreadyPaired, limit.Token),
                    System.Windows.Threading.DispatcherPriority.Normal, limit.Token).Task.Unwrap();
                try {
                    while (!pending.IsCompleted) {
                        await Task.WhenAny(pending, Task.Delay(NextDelay(), limit.Token)).ConfigureAwait(false);
                        limit.Token.ThrowIfCancellationRequested();
                        Sample(false, false);
                    }
                    device = await pending.ConfigureAwait(false);
                    int fresh = 0;
                    while (fresh < 3) {
                        limit.Token.ThrowIfCancellationRequested();
                        bool valid = Sample(true, fresh == 0);
                        limit.Token.ThrowIfCancellationRequested();
                        if (!valid && fresh > 0) throw new IOException("Direct path changed during setup.");
                        if (valid && clock.ElapsedMilliseconds - previous < SampleBudget(setupPeak)) fresh++;
                        else fresh = 0;
                        if (fresh < 3) await Task.Delay(NextDelay(), limit.Token).ConfigureAwait(false);
                    }
                    deadline = SampleBudget(setupPeak);
                    setupMs = clock.ElapsedMilliseconds;
                } catch (Exception failure) {
                    limit.Cancel();
                    if (device == null) {
                        try { (await pending.ConfigureAwait(false))?.Dispose(); } catch { }
                    }
                    if (token.IsCancellationRequested || failure is IOException) throw;
                    // Re-read the saved record only. Windows can stop reporting
                    // a previously paired association after a failed connection.
                    if (device != null) { device.Dispose(); device = null; }
                    bool? saved = null;
                    using (var lookup = CancellationTokenSource.CreateLinkedTokenSource(token)) {
                        lookup.CancelAfter(TimeSpan.FromSeconds(5));
                        try { saved = (await Paired(lookup.Token).ConfigureAwait(false)).Any(p => p.Id == id); }
                        catch (Exception) { }
                    }
                    token.ThrowIfCancellationRequested();
                    string reason = saved == false
                        ? "Windows did not retain the pairing. Check Receive via Wi-Fi Direct on the phone and select it again."
                        : failure is OperationCanceledException
                            ? "Direct connection timed out: " + routeFailure + "."
                            : "Windows Wi-Fi Direct connection failed (0x" + failure.HResult.ToString("X8") + "). Check the phone group and OS pairing.";
                    throw new IOException(reason, failure);
                }
            }
            return new TransferRequest { Kind = OperationKind.Send, Transport = TransportKind.Wifi,
                PeerPin = pin, FilePath = path, LocalIp = local, PeerIp = peer, Port = Port,
                // Reuse the CLI's strict source/subnet guard. No hotspot is created.
                Offline = true, OfflinePrefix = prefix, DirectStream = true };
        }

        internal static int RemainingDelay(long workMs)
        {
            return (int)Math.Max(0L, 120L - Math.Max(0L, workMs));
        }

        private int NextDelay() { return RemainingDelay(clock.ElapsedMilliseconds - previous); }

        internal void Watch(CancellationToken token, Action<string> stop)
        {
            try {
                while (!token.IsCancellationRequested) {
                    if (!Sample(true, false)) throw new IOException("Wi-Fi Direct connection or route lost.");
                    if (token.WaitHandle.WaitOne(NextDelay())) return;
                }
            } catch (Exception e) {
                if (!token.IsCancellationRequested)
                    stop(e is IOException ? e.Message : "Wi-Fi Direct monitor unavailable.");
            }
        }

        // Record a measured interval between progress reports. The last byte
        // is held until commit, so exclude the completion event from wire rate.
        internal sealed class Timing
        {
            private double prepare = -1, prepared = -1, first = -1, last = -1;
            private long startOffset, lastOffset;
            internal void Observe(EngineEvent value, double seconds)
            {
                if (value.Kind == EngineEventKind.Preparing) {
                    if (prepare < 0) prepare = seconds;
                    if (value.Bytes == value.TotalBytes) prepared = seconds;
                }
                if (value.Kind != EngineEventKind.Progress || value.Bytes >= value.TotalBytes) return;
                if (first < 0) { first = seconds; startOffset = value.Bytes; }
                last = seconds;
                lastOffset = value.Bytes;
            }
            internal double Rate { get { return last > first ? (lastOffset - startOffset) / 1000000.0 / (last - first) : 0; } }
            internal string Fields(double elapsed)
            {
                return string.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "{0:F6},{1:F6},{2},{3},{4:F6},{5:F3}", prepared >= 0 ? prepared - prepare : -1,
                    first >= 0 ? elapsed - first : -1, startOffset, lastOffset - startOffset, last - first, Rate);
            }
        }

        internal static void Record(long bytes, double seconds, Timing timing)
        {
            try {
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FastShare");
                Directory.CreateDirectory(dir);
                string log = Path.Combine(dir, "direct-send-times.csv");
                if (File.Exists(log) && (new FileInfo(log).Length > 262144 ||
                        (File.GetAttributes(log) & FileAttributes.ReparsePoint) != 0)) return;
                File.AppendAllText(log, string.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "{0:O},{1},{2:F6},{3:F3},{4}\r\n", DateTime.UtcNow, bytes, seconds, bytes / 1000000.0 / seconds, timing.Fields(seconds)));
            } catch (Exception) { /* Timing is diagnostic only. */ }
        }

        public void Dispose()
        {
            LogChecks();
            try { device?.Dispose(); }
            finally { evidence.Dispose(); network.Dispose(); association.Dispose(); }
        }
    }
}