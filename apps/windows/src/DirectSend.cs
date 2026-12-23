using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Windows.Devices.Enumeration;
using Windows.Devices.WiFiDirect;
using Windows.Foundation;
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
        private DirectGroupOwner groupOwner;
        private bool windowsGroupOwner;
        private bool? vpn;
        private string local, peer;
        private int prefix;
        private readonly Stopwatch clock = Stopwatch.StartNew();
        private readonly bool monitor = true;
        private long previous = -1;
        internal DirectSend() { }
        internal DirectSend(bool enableMonitor) { monitor = enableMonitor; }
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

        internal static string GroupOwnerSetupError(bool alreadyPaired, bool selectedStillPaired)
        {
            if (!alreadyPaired || !selectedStillPaired)
                return "Windows group-owner diagnostic requires an already-paired phone. Use the usual Android group-owner flow to pair first. Nothing was sent.";
            return null;
        }

        internal const string GroupOwnerRepairConsentLabel = "Allow re-pairing this phone for this session only";
        internal const string GroupOwnerRepairConsentAccessibleLabel =
            "Allow re-pairing only the selected previously paired phone for this diagnostic session";

        // HEAD used 45 s for every non-diagnostic send, including fresh pairing.
        internal const int RegularWaitSeconds = 45;
        internal const int GroupOwnerWaitSeconds = 120;

        internal static int ConnectionWaitSeconds(bool asGroupOwner, bool alreadyPaired)
        {
            return asGroupOwner ? GroupOwnerWaitSeconds : RegularWaitSeconds;
        }

        // Diagnostic role: Windows advertises as native autonomous GO and accepts
        // only the exact already-paired phone selected by the user. If that exact
        // previously paired phone's AEP temporarily disappears behind a live
        // _PendingRequest and the user explicitly consented for this session,
        // native ConfirmOnly re-pairing may restore the verified pairing. No
        // legacy access point, hotspot, fallback or name matching is used.
        private async Task<WiFiDirectDevice> OpenAsGroupOwnerAsync(DeviceInformation selected,
            bool previouslyPairedVerified, bool allowDiagnosticRepair,
            System.Windows.Threading.Dispatcher dispatcher, Action<string> progress, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            DirectGroupOwner owner = new DirectGroupOwner(selected.Id);
            try
            {
                long advertising = clock.ElapsedMilliseconds;
                bool started;
                try
                {
                    owner.Start();
                    started = await owner.WaitForAdvertisingStartedAsync(token);
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception error)
                {
                    DirectGroupOwner.OwnerLog("advertise_failed " + error.GetType().Name + " 0x" + error.HResult.ToString("X8"));
                    throw new IOException("Windows could not start a non-legacy autonomous Wi-Fi Direct group-owner advertisement. No file sent.", error);
                }
                pairMs = clock.ElapsedMilliseconds - advertising;
                DirectGroupOwner.OwnerLog("advertise_waited started=" + started + " ms=" + pairMs);
                if (!started)
                    throw new IOException("Windows could not start the Wi-Fi Direct group-owner advertisement. No file sent.");
                if (!DirectGroupOwner.AdvertisementReadbackValid(owner.AutonomousGroupOwnerEnabled, owner.LegacyModeEnabled))
                    throw new IOException("Windows did not enable the non-legacy autonomous Wi-Fi Direct group-owner role. No file sent.");

                if (progress != null)
                    progress("Advertising as the Windows Wi-Fi Direct group owner. On the phone, open Receive via Wi-Fi Direct, enable \"Join Windows PC as group owner (diagnostic)\", start, and select this PC. Waiting up to two minutes for the paired phone to join.");

                IncomingDirectRequest request;
                try
                {
                    request = await owner.WaitForApprovedRequestAsync(token);
                }
                catch (OperationCanceledException) { DirectGroupOwner.OwnerLog("request_wait_cancelled"); throw; }
                catch (InvalidOperationException error)
                {
                    DirectGroupOwner.OwnerLog("request_wait_failed " + error.Message);
                    if (!owner.AdvertisingActive)
                        throw new IOException("Windows Wi-Fi Direct group-owner advertising stopped before the phone joined. No file sent.", error);
                    throw new IOException("The incoming Wi-Fi Direct request could not be verified for the selected paired phone. No file sent.", error);
                }
                if (request == null)
                    throw new IOException("Windows could not identify the incoming Wi-Fi Direct request. No file sent.");

                using (request)
                {
                    token.ThrowIfCancellationRequested();
                    bool repairEligible = DirectGroupOwner.RepairEligible(previouslyPairedVerified,
                        allowDiagnosticRepair, request.DeviceId, selected.Id, request.PairingKnown, request.IsPaired);
                    if (!DirectGroupOwner.RequestApproved(request.DeviceId, selected.Id, request.PairingKnown, request.IsPaired))
                    {
                        if (!repairEligible)
                        {
                            throw new IOException(!request.PairingKnown
                                ? "Windows could not verify the incoming phone's Wi-Fi Direct pairing state. No file sent."
                                : !request.IsPaired
                                    ? "The phone is not paired with this Windows PC for Wi-Fi Direct. No file sent."
                                    : "The incoming Wi-Fi Direct request did not match the selected paired phone. No file sent.");
                        }
                        if (progress != null)
                            progress("Windows reported the selected paired phone as pending. Re-pairing only this selected phone for this diagnostic session...");
                        await RepairPendingRequestAsync(owner, request, selected, dispatcher, token);
                    }
                    token.ThrowIfCancellationRequested();
                    if (!DirectGroupOwner.RequestApproved(request.DeviceId, selected.Id, request.PairingKnown, request.IsPaired))
                        throw new IOException("Windows did not confirm a verified pairing with the selected paired phone. No file sent.");
                    if (!owner.CanAcceptRequest(request))
                    {
                        throw new IOException(!owner.AdvertisingActive
                            ? "Windows Wi-Fi Direct group-owner advertising stopped before the phone joined. No file sent."
                            : "A second matching Wi-Fi Direct request arrived or the pending request changed. No file sent.");
                    }
                    if (progress != null)
                        progress("The paired phone is joining. Accepting the native Wi-Fi Direct link...");
                    long opening = clock.ElapsedMilliseconds;
                    var parameters = new WiFiDirectConnectionParameters { GroupOwnerIntent = 15 };
                    DirectGroupOwner.OwnerLog("from_id_begin");
                    // Continue on the WPF dispatcher captured by the caller so
                    // WiFiDirectDevice.FromIdAsync accepts on the UI thread. The
                    // full pending request id, not the base AEP id, is required.
                    WiFiDirectDevice connected;
                    try
                    {
                        connected = await WiFiDirectDevice.FromIdAsync(request.DeviceId, parameters).AsTask(token);
                    }
                    catch (Exception error)
                    {
                        DirectGroupOwner.OwnerLog("from_id_error " + error.GetType().Name + " 0x" + error.HResult.ToString("X8") + " ms=" + (clock.ElapsedMilliseconds - opening));
                        throw;
                    }
                    openMs = clock.ElapsedMilliseconds - opening;
                    DirectGroupOwner.OwnerLog("from_id_end connected=" + (connected != null) + " ms=" + openMs);
                    if (connected == null)
                        throw new IOException("Windows could not accept the phone's Wi-Fi Direct join request. No file sent.");
                    if (!owner.CanAcceptRequest(request))
                    {
                        connected.Dispose();
                        throw new IOException(!owner.AdvertisingActive
                            ? "Windows Wi-Fi Direct group-owner advertising stopped while accepting the phone. No file sent."
                            : "A second matching Wi-Fi Direct request arrived while accepting the phone. No file sent.");
                    }
                    groupOwner = owner;
                    owner = null;
                    return connected;
                }
            }
            finally
            {
                if (owner != null) owner.Dispose();
            }
        }

        // Diagnostic-only repair of the exact live incoming request. Runs on the
        // WPF dispatcher and follows the Microsoft WiFiDirect advertiser sample:
        // incoming DeviceInformation.Pairing.Custom.PairAsync with ConfirmOnly,
        // Default protection and a PushButton-preferred GO-intent-15 parameter.
        private async Task RepairPendingRequestAsync(DirectGroupOwner owner, IncomingDirectRequest request,
            DeviceInformation selected, System.Windows.Threading.Dispatcher dispatcher, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (!owner.CanAcceptRequest(request))
            {
                throw new IOException(!owner.AdvertisingActive
                    ? "Windows Wi-Fi Direct group-owner advertising stopped before the phone could be re-paired. No file sent."
                    : "A second matching Wi-Fi Direct request arrived or the pending request changed before re-pairing. No file sent.");
            }
            if (dispatcher == null || !dispatcher.CheckAccess())
                throw new IOException("Diagnostic re-pairing must run on the WPF dispatcher. No file sent.");
            DeviceInformation incoming = request.Device;
            DeviceInformationPairing pairing = incoming == null ? null : incoming.Pairing;
            DeviceInformationCustomPairing custom = pairing == null ? null : pairing.Custom;
            if (custom == null)
                throw new IOException("Windows could not access native Wi-Fi Direct pairing for the selected phone. No file sent.");

            var repairParameters = new WiFiDirectConnectionParameters { GroupOwnerIntent = 15 };
            repairParameters.PreferenceOrderedConfigurationMethods.Add(WiFiDirectConfigurationMethod.PushButton);
            int operationActive = 1;
            int rejectedEvent = 0;
            using (var pairCancel = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                TypedEventHandler<DeviceInformationCustomPairing, DevicePairingRequestedEventArgs> pairingRequested =
                    delegate(DeviceInformationCustomPairing sender, DevicePairingRequestedEventArgs args)
                {
                    DevicePairingKinds kind = args == null ? (DevicePairingKinds)0 : args.PairingKind;
                    string eventDeviceId = args == null || args.DeviceInformation == null ? null : args.DeviceInformation.Id;
                    bool active = Volatile.Read(ref operationActive) == 1;
                    bool liveRequest = owner.CanAcceptRequest(request);
                    bool canceled = pairCancel.IsCancellationRequested || token.IsCancellationRequested;
                    bool sameCustom = ReferenceEquals(sender, custom);
                    bool confirmOnly = kind == DevicePairingKinds.ConfirmOnly;
                    bool identityMatch = eventDeviceId != null
                        && string.Equals(eventDeviceId, request.DeviceId, StringComparison.Ordinal);
                    if (!DirectGroupOwner.ShouldAcceptCustomPairingEvent(active, sameCustom, kind,
                        eventDeviceId, request.DeviceId, selected.Id, liveRequest, canceled))
                    {
                        DirectGroupOwner.OwnerLog("repair_pair_event_rejected active=" + active + " sameCustom=" + sameCustom +
                            " confirmOnly=" + confirmOnly + " identityMatch=" + identityMatch +
                            " live=" + liveRequest + " cancelled=" + canceled);
                        Interlocked.Exchange(ref rejectedEvent, 1);
                        try { pairCancel.Cancel(); }
                        catch (Exception) { }
                        return;
                    }
                    try
                    {
                        args.Accept();
                        DirectGroupOwner.OwnerLog("repair_pair_event_accepted");
                    }
                    catch (Exception error)
                    {
                        Interlocked.Exchange(ref rejectedEvent, 1);
                        DirectGroupOwner.OwnerLog("repair_pair_accept_error " + error.GetType().Name +
                            " 0x" + error.HResult.ToString("X8"));
                        try { pairCancel.Cancel(); }
                        catch (Exception) { }
                    }
                };

                DevicePairingResult result = null;
                try
                {
                    custom.PairingRequested += pairingRequested;
                    try
                    {
                        token.ThrowIfCancellationRequested();
                        if (!owner.CanAcceptRequest(request))
                        {
                            throw new IOException(!owner.AdvertisingActive
                                ? "Windows Wi-Fi Direct group-owner advertising stopped before the phone could be re-paired. No file sent."
                                : "A second matching Wi-Fi Direct request arrived or the pending request changed before re-pairing. No file sent.");
                        }
                        DirectGroupOwner.OwnerLog("repair_pair_begin");
                        result = await custom.PairAsync(DevicePairingKinds.ConfirmOnly,
                            DevicePairingProtectionLevel.Default, repairParameters).AsTask(pairCancel.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        token.ThrowIfCancellationRequested();
                        if (Volatile.Read(ref rejectedEvent) != 0)
                            throw new IOException("The incoming Wi-Fi Direct request changed or became ambiguous while Windows was re-pairing the selected phone. No file sent.");
                        throw new IOException("Diagnostic re-pairing of the selected phone was canceled before completion. No file sent.");
                    }
                    catch (IOException) { throw; }
                    catch (Exception error)
                    {
                        if (token.IsCancellationRequested) throw new OperationCanceledException(token);
                        DirectGroupOwner.OwnerLog("repair_pair_error " + error.GetType().Name +
                            " 0x" + error.HResult.ToString("X8"));
                        throw new IOException("Windows could not re-pair the selected phone for this diagnostic session. No file sent.", error);
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref operationActive, 0);
                    try { custom.PairingRequested -= pairingRequested; }
                    catch (Exception) { }
                }

                // A rejected/mismatched event is fail-closed even if PairAsync races and
                // reports success while its cancellation is still in flight.
                if (Volatile.Read(ref rejectedEvent) != 0)
                {
                    DirectGroupOwner.OwnerLog("repair_pair_fail_closed rejected=true");
                    throw new IOException("The incoming Wi-Fi Direct request changed or became ambiguous while Windows was re-pairing the selected phone. No file sent.");
                }
                token.ThrowIfCancellationRequested();
                if (!owner.CanAcceptRequest(request))
                {
                    throw new IOException(!owner.AdvertisingActive
                        ? "Windows Wi-Fi Direct group-owner advertising stopped while re-pairing the phone. No file sent."
                        : "A second matching Wi-Fi Direct request arrived or the pending request changed while re-pairing. No file sent.");
                }
                DevicePairingResultStatus status = result == null ? DevicePairingResultStatus.Failed : result.Status;
                DirectGroupOwner.OwnerLog("repair_pair_result status=" + status);
                if (!DirectGroupOwner.RepairPairingResultAccepted(status))
                    throw new IOException("Windows did not complete diagnostic re-pairing with the selected phone (" + status + "). No file sent.");

                bool verified;
                try
                {
                    verified = await DirectGroupOwner.VerifyExactPairedAsync(request.DeviceId, selected.Id, token);
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception error)
                {
                    DirectGroupOwner.OwnerLog("verify_pair_error " + error.GetType().Name +
                        " 0x" + error.HResult.ToString("X8"));
                    throw new IOException("Windows could not verify the re-paired phone's Wi-Fi Direct pairing. No file sent.", error);
                }
                token.ThrowIfCancellationRequested();
                bool liveAfterPair = owner.CanAcceptRequest(request);
                if (Volatile.Read(ref rejectedEvent) != 0
                    || !DirectGroupOwner.RepairVerificationComplete(status, verified, liveAfterPair, token.IsCancellationRequested))
                {
                    if (!liveAfterPair)
                    {
                        throw new IOException(!owner.AdvertisingActive
                            ? "Windows Wi-Fi Direct group-owner advertising stopped while verifying the re-paired phone. No file sent."
                            : "A second matching Wi-Fi Direct request arrived or the pending request changed while verifying the re-paired phone. No file sent.");
                    }
                    throw new IOException("Windows diagnostic re-pairing did not produce an exact verified pairing for the selected phone. No file sent.");
                }
                request.PairingKnown = true;
                request.IsPaired = true;
                DirectGroupOwner.OwnerLog("repair_pair_verified");
            }
        }

        // Both WinRT operations can present system UI. Start them on the
        // dispatcher while the worker keeps checking the original network.
        private async Task<WiFiDirectDevice> OpenSelectedAsync(DeviceInformation selected,
            bool alreadyPaired, bool asGroupOwner, bool allowDiagnosticRepair,
            System.Windows.Threading.Dispatcher dispatcher,
            Action<string> progress, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (asGroupOwner)
            {
                string roleError = GroupOwnerSetupError(alreadyPaired, selected.Pairing != null && selected.Pairing.IsPaired);
                if (roleError != null) throw new IOException(roleError);
                return await OpenAsGroupOwnerAsync(selected, alreadyPaired, allowDiagnosticRepair, dispatcher, progress, token);
            }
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

        /// <summary>
        /// Validates one file or exactly two preselected local regular files before any Direct connection.
        /// No folders, no network paths, distinct names, and every file between 1 byte and 100 GB.
        /// </summary>
        internal static bool TryValidateDirectFiles(string firstPath, string[] extraFiles, out string[] files, out long[] lengths, out string error)
        {
            files = null;
            lengths = null;
            error = null;
            if (extraFiles != null && extraFiles.Length > 1)
            {
                error = "Wi-Fi Direct sends one file or exactly two preselected files.";
                return false;
            }
            string[] candidates = extraFiles == null || extraFiles.Length == 0
                ? new string[] { firstPath }
                : new string[] { firstPath, extraFiles[0] };
            List<string> normalized = new List<string>();
            List<long> sizes = new List<long>();
            for (int i = 0; i < candidates.Length; i++)
            {
                string fullPath;
                string pathError;
                if (!FastShareValidation.TryValidateDroppedLocalFile(candidates[i], out fullPath, out pathError))
                {
                    error = pathError;
                    return false;
                }
                for (int j = 0; j < normalized.Count; j++)
                {
                    if (string.Equals(normalized[j], fullPath, StringComparison.OrdinalIgnoreCase))
                    {
                        error = "Choose two different files.";
                        return false;
                    }
                    if (string.Equals(Path.GetFileName(normalized[j]), Path.GetFileName(fullPath), StringComparison.OrdinalIgnoreCase))
                    {
                        error = "Choose two files with different names so the phone can save both.";
                        return false;
                    }
                }
                long size;
                try
                {
                    using (FileStream stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                    {
                        size = stream.Length;
                    }
                }
                catch (Exception exception)
                {
                    if (!(exception is IOException) && !(exception is UnauthorizedAccessException) &&
                        !(exception is ArgumentException) && !(exception is NotSupportedException) &&
                        !(exception is System.Security.SecurityException)) throw;
                    error = "One of the selected files cannot be opened. Choose it again.";
                    return false;
                }
                if (!ValidSize(size))
                {
                    error = "\"" + Path.GetFileName(fullPath) + "\" must be between 1 byte and 100 GB.";
                    return false;
                }
                normalized.Add(fullPath);
                sizes.Add(size);
            }
            files = normalized.ToArray();
            lengths = sizes.ToArray();
            return true;
        }

        internal static bool TryRevalidateDirectFiles(string firstPath, string[] extraFiles, long[] expectedLengths,
            out string[] files, out long[] lengths, out string error)
        {
            if (!TryValidateDirectFiles(firstPath, extraFiles, out files, out lengths, out error)) return false;
            if (expectedLengths != null)
            {
                if (expectedLengths.Length != lengths.Length)
                {
                    error = "The selected files changed after review.";
                    return false;
                }
                for (int i = 0; i < lengths.Length; i++)
                {
                    if (lengths[i] != expectedLengths[i])
                    {
                        error = "The selected files changed after review.";
                        return false;
                    }
                }
            }
            return true;
        }

        /// <summary>
        /// Validates one first-class Direct send selection (regular files, multiple files or a
        /// local folder) exactly like the normal send manifest rules. totalBytes stays 0 for a
        /// folder because its size is only known while streaming.
        /// </summary>
        internal static bool TryValidateDirectSelection(string firstPath, string[] extraFiles, bool folder,
            out long totalBytes, out string error)
        {
            totalBytes = 0;
            error = null;
            TransferRequest probe = new TransferRequest
            {
                Kind = OperationKind.Send, Transport = TransportKind.Direct,
                LocalIp = "192.168.49.2", PeerIp = "192.168.49.1", Port = Port, OfflinePrefix = 24,
                PeerPin = new string('0', 64), FilePath = firstPath, SendFolder = folder, ExtraFiles = extraFiles
            };
            TransferRequest normalized;
            string normalizeError;
            if (!FastShareValidation.TryNormalizeRequest(probe, out normalized, out normalizeError))
            {
                error = normalizeError;
                return false;
            }
            if (!folder)
            {
                try
                {
                    long sum = new FileInfo(normalized.FilePath).Length;
                    if (normalized.ExtraFiles != null)
                        foreach (string file in normalized.ExtraFiles) sum += new FileInfo(file).Length;
                    totalBytes = sum;
                }
                catch (Exception)
                {
                    totalBytes = 0;
                }
            }
            return true;
        }

        internal static bool ValidPair(string source, string destination, int bits)
        {
            return bits >= 8 && bits <= 30 && source != destination
                && DirectLabText.IsCanonicalPrivateIPv4(source) && DirectLabText.IsCanonicalPrivateIPv4(destination)
                && FastShareValidation.IsInSubnet(destination, source, bits);
        }

        private readonly HashSet<int> priorInterfaces = new HashSet<int>();
        private int directIndex;
        private string routeFailure = "waiting for Direct endpoints";
        private string terminationReason = "";
        private Guid? internetAdapter;

        internal void NoteTermination(string reason)
        {
            if (!string.IsNullOrWhiteSpace(reason))
                Interlocked.CompareExchange(ref terminationReason, reason, "");
        }

        internal static string SafeLogReason(string reason)
        {
            if (string.IsNullOrWhiteSpace(reason)) return "none";
            StringBuilder clean = new StringBuilder();
            bool pendingSpace = false;
            string trimmed = reason.Trim();
            for (int i = 0; i < trimmed.Length; i++)
            {
                char c = trimmed[i];
                if (char.IsControl(c) || char.IsWhiteSpace(c)) { pendingSpace = clean.Length > 0; continue; }
                if (pendingSpace) { clean.Append(' '); pendingSpace = false; }
                clean.Append(c == '"' ? '\'' : c);
                if (clean.Length >= 240) { clean.Append("..."); break; }
            }
            return clean.Length == 0 ? "none" : clean.ToString();
        }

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
            if (windowsGroupOwner)
            {
                // The diagnostic Windows owner brings up a hosted network on a
                // second WLAN interface. Its startup states must not abort the
                // wait, so verify the originally bound infrastructure interface
                // directly; losing or changing that association still fails.
                bool? original = association.ObservePinned();
                if (original != true) throw new IOException("Original Wi-Fi access point unavailable.");
            }
            else if (raw.Wifi != true || association.Observe() != true) throw new IOException("Original Wi-Fi access point unavailable.");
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
                    "{0:O} pair={1} open={2} ready={3} samples={4} setupPeak={5} deadline={6} captureMax={7} associationMax={8} internetMax={9} pathMax={10} sampleMax={11} gapMax={12} reason=\"{13}\" route=\"{14}\"\r\n",
                    DateTime.UtcNow, pairMs, openMs, setupMs, samples, setupPeak, deadline,
                    capturePeak, associationPeak, internetPeak, matchPeak, samplePeak, gapPeak,
                    SafeLogReason(terminationReason), SafeLogReason(routeFailure)));
            } catch (Exception) { /* Local timing diagnostics are optional. */ }
        }

        internal static string LinkStatusProgress(bool diagnosticGroupOwner)
        {
            return diagnosticGroupOwner
                ? "Direct link opened. Verifying the Direct adapter, unforced OS route, original Wi-Fi, VPN and TCP connections..."
                : "Phone joined as client. Verifying the Direct adapter, unforced OS route, original Wi-Fi, VPN and TCP connections...";
        }

        // Fail-closed diagnostic Windows group-owner role gate. Clear client-side
        // evidence (DHCP-assigned local Direct IPv4, or the peer being this
        // adapter's gateway or DHCP server) rejects the link. Regular sends never
        // use this guard. Evidence is read from OS adapter metadata only; no
        // static IP, subnet layout or OS setting is assumed or changed.
        internal static string DiagnosticGroupOwnerRoleError(bool diagnosticGroupOwner, bool evidenceReadable,
            bool localAddressFound, bool prefixOriginKnown, PrefixOrigin prefixOrigin,
            IList<string> gatewayAddresses, IList<string> dhcpServerAddresses, string peer)
        {
            if (!diagnosticGroupOwner) return null;
            if (!evidenceReadable || !localAddressFound || !prefixOriginKnown || string.IsNullOrEmpty(peer))
                return "diagnostic_role_evidence_unreadable";
            switch (prefixOrigin)
            {
                case PrefixOrigin.Other:
                case PrefixOrigin.Manual:
                case PrefixOrigin.WellKnown:
                case PrefixOrigin.RouterAdvertisement:
                    break;
                case PrefixOrigin.Dhcp:
                    return "diagnostic_role_local_ipv4_dhcp";
                default:
                    return "diagnostic_role_evidence_unreadable";
            }
            if (gatewayAddresses == null || dhcpServerAddresses == null)
                return "diagnostic_role_evidence_unreadable";
            for (int i = 0; i < gatewayAddresses.Count; i++)
            {
                string gateway = gatewayAddresses[i];
                if (string.IsNullOrEmpty(gateway)) return "diagnostic_role_evidence_unreadable";
                if (string.Equals(gateway, peer, StringComparison.Ordinal)) return "diagnostic_role_peer_gateway";
            }
            for (int i = 0; i < dhcpServerAddresses.Count; i++)
            {
                string server = dhcpServerAddresses[i];
                if (string.IsNullOrEmpty(server)) return "diagnostic_role_evidence_unreadable";
                if (string.Equals(server, peer, StringComparison.Ordinal)) return "diagnostic_role_peer_dhcp_server";
            }
            return null;
        }

        internal static string DiagnosticGroupOwnerRoleMessage(string error)
        {
            switch (error)
            {
                case "diagnostic_role_local_ipv4_dhcp":
                    return "Windows obtained the Wi-Fi Direct IPv4 address via DHCP, so Windows is acting as the Wi-Fi Direct client, not the group owner. No file sent.";
                case "diagnostic_role_peer_gateway":
                    return "The Wi-Fi Direct peer is the local gateway of this Direct adapter, so Windows is acting as the Wi-Fi Direct client, not the group owner. No file sent.";
                case "diagnostic_role_peer_dhcp_server":
                    return "The Wi-Fi Direct peer is the DHCP server of this Direct adapter, so Windows is acting as the Wi-Fi Direct client, not the group owner. No file sent.";
                default:
                    return "Windows could not read reliable Direct adapter role evidence for the diagnostic group owner. No file sent.";
            }
        }

        private static string ReadDiagnosticGroupOwnerRoleError(int routeIndex, string localIp, string peerIp)
        {
            if (routeIndex <= 0 || string.IsNullOrEmpty(localIp) || string.IsNullOrEmpty(peerIp))
                return "diagnostic_role_evidence_unreadable";
            try
            {
                NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
                if (interfaces == null) return "diagnostic_role_evidence_unreadable";
                NetworkInterface exact = null;
                foreach (NetworkInterface adapter in interfaces)
                {
                    if (adapter == null) continue;
                    IPv4InterfaceProperties v4 = null;
                    try { v4 = adapter.GetIPProperties().GetIPv4Properties(); }
                    catch (Exception) { continue; }
                    if (v4 == null || v4.Index != routeIndex) continue;
                    if (exact != null) return "diagnostic_role_evidence_unreadable";
                    exact = adapter;
                }
                if (exact == null) return "diagnostic_role_evidence_unreadable";
                IPInterfaceProperties properties = exact.GetIPProperties();
                if (properties == null) return "diagnostic_role_evidence_unreadable";
                UnicastIPAddressInformationCollection unicast = properties.UnicastAddresses;
                if (unicast == null) return "diagnostic_role_evidence_unreadable";
                bool found = false;
                bool prefixKnown = false;
                PrefixOrigin origin = PrefixOrigin.Other;
                foreach (UnicastIPAddressInformation entry in unicast)
                {
                    if (entry == null || entry.Address == null) return "diagnostic_role_evidence_unreadable";
                    if (entry.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    if (!string.Equals(entry.Address.ToString(), localIp, StringComparison.Ordinal)) continue;
                    if (found) return "diagnostic_role_evidence_unreadable";
                    found = true;
                    try { origin = entry.PrefixOrigin; prefixKnown = true; }
                    catch (Exception) { prefixKnown = false; }
                }
                GatewayIPAddressInformationCollection gatewayCollection = properties.GatewayAddresses;
                if (gatewayCollection == null) return "diagnostic_role_evidence_unreadable";
                List<string> gateways = new List<string>();
                foreach (GatewayIPAddressInformation gateway in gatewayCollection)
                {
                    if (gateway == null || gateway.Address == null) return "diagnostic_role_evidence_unreadable";
                    if (gateway.Address.AddressFamily == AddressFamily.InterNetwork)
                        gateways.Add(gateway.Address.ToString());
                }
                IPAddressCollection dhcpCollection = properties.DhcpServerAddresses;
                if (dhcpCollection == null) return "diagnostic_role_evidence_unreadable";
                List<string> dhcpServers = new List<string>();
                foreach (IPAddress server in dhcpCollection)
                {
                    if (server == null) return "diagnostic_role_evidence_unreadable";
                    if (server.AddressFamily == AddressFamily.InterNetwork)
                        dhcpServers.Add(server.ToString());
                }
                return DiagnosticGroupOwnerRoleError(true, true, found, prefixKnown, origin, gateways, dhcpServers, peerIp);
            }
            catch (Exception)
            {
                return "diagnostic_role_evidence_unreadable";
            }
        }

        private bool Match(bool initial)
        {
            if (device == null || device.ConnectionStatus != WiFiDirectConnectionStatus.Connected) return false;
            if (windowsGroupOwner && (groupOwner == null || !groupOwner.SessionValid)) return false;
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
            if (windowsGroupOwner)
            {
                string roleError = ReadDiagnosticGroupOwnerRoleError(index, source, destination);
                if (roleError != null)
                {
                    routeFailure = roleError;
                    DirectGroupOwner.OwnerLog("role_guard=" + roleError);
                    throw new IOException(DiagnosticGroupOwnerRoleMessage(roleError));
                }
            }
            if (initial) { local = source; peer = destination; prefix = bits; directIndex = index; }
            return source == local && destination == peer && bits == prefix;
        }

        internal async Task<TransferRequest> Connect(DeviceInformation selected, bool alreadyPaired,
            System.Windows.Threading.Dispatcher dispatcher, string pin, string path, bool asGroupOwner,
            Action<string> progress, CancellationToken token, bool allowDiagnosticRepair = false, string[] extraFiles = null)
        {
            try
            {
                // Legacy advanced flow: Windows may advertise as group owner, and the request keeps
                // its historical Wi-Fi+Offline shape for the existing two-file reuse role path.
                TransferRequest request = await ConnectCore(selected, alreadyPaired, dispatcher, pin, asGroupOwner,
                    allowDiagnosticRepair, progress, token, OperationKind.Send, null, false).ConfigureAwait(false);
                request.Transport = TransportKind.Wifi;
                request.FilePath = path;
                request.ExtraFiles = extraFiles == null ? null : (string[])extraFiles.Clone();
                return request;
            }
            catch (Exception failure)
            {
                NoteTermination(token.IsCancellationRequested
                    ? "cancelled"
                    : string.IsNullOrWhiteSpace(failure.Message) ? failure.GetType().Name : failure.Message);
                throw;
            }
        }

        /// <summary>
        /// First-class Wi-Fi Direct send: Windows joins the Android-hosted group as client and
        /// returns the validated link (local/peer IP, prefix, port 45000) without touching files.
        /// </summary>
        internal async Task<TransferRequest> ConnectDirectSendAsync(DeviceInformation selected, bool alreadyPaired,
            System.Windows.Threading.Dispatcher dispatcher, string pin, Action<string> progress, CancellationToken token,
            bool pairedRecordVerified = false)
        {
            try
            {
                return await ConnectCore(selected, alreadyPaired, dispatcher, pin, false, false, progress, token,
                    OperationKind.Send, null, pairedRecordVerified).ConfigureAwait(false);
            }
            catch (Exception failure)
            {
                NoteTermination(token.IsCancellationRequested
                    ? "cancelled"
                    : string.IsNullOrWhiteSpace(failure.Message) ? failure.GetType().Name : failure.Message);
                throw;
            }
        }

        /// <summary>
        /// First-class Wi-Fi Direct receive: identical client join and link validation, with no
        /// send files required. Returns a guarded Direct receive request needing only the exact
        /// approved peer, local Direct address, subnet prefix and destination.
        /// </summary>
        internal async Task<TransferRequest> ConnectDirectReceiveAsync(DeviceInformation selected, bool alreadyPaired,
            System.Windows.Threading.Dispatcher dispatcher, string pin, string destinationDirectory,
            Action<string> progress, CancellationToken token, bool pairedRecordVerified = false)
        {
            try
            {
                return await ConnectCore(selected, alreadyPaired, dispatcher, pin, false, false, progress, token,
                    OperationKind.Receive, destinationDirectory, pairedRecordVerified).ConfigureAwait(false);
            }
            catch (Exception failure)
            {
                NoteTermination(token.IsCancellationRequested
                    ? "cancelled"
                    : string.IsNullOrWhiteSpace(failure.Message) ? failure.GetType().Name : failure.Message);
                throw;
            }
        }

        private async Task<TransferRequest> ConnectCore(DeviceInformation selected, bool alreadyPaired,
            System.Windows.Threading.Dispatcher dispatcher, string pin, bool asGroupOwner,
            bool allowDiagnosticRepair, Action<string> progress, CancellationToken token,
            OperationKind kind, string destinationDirectory, bool pairedRecordVerified)
        {
            windowsGroupOwner = asGroupOwner;
            routeFailure = asGroupOwner ? "waiting for the selected paired phone to join the Windows Direct group" : "waiting for Direct endpoints";
            string id = selected.Id;
            if (asGroupOwner)
            {
                if (!alreadyPaired) throw new IOException(GroupOwnerSetupError(false, true));
                if (!(await Paired(token).ConfigureAwait(false)).Any(p => p.Id == id))
                    throw new IOException("The selected phone's Wi-Fi Direct pairing is no longer saved. Nothing was sent.");
            }
            else if (alreadyPaired && !pairedRecordVerified && !(await Paired(token).ConfigureAwait(false)).Any(p => p.Id == id))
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
                // The diagnostic Windows owner can take tens of seconds to surface
                // its request; every regular send (paired or fresh pairing) keeps
                // HEAD's usual 45 s limit.
                int waitSeconds = ConnectionWaitSeconds(asGroupOwner, alreadyPaired);
                limit.CancelAfter(TimeSpan.FromSeconds(waitSeconds));
                var pending = dispatcher.InvokeAsync(() => OpenSelectedAsync(selected, alreadyPaired, asGroupOwner,
                        allowDiagnosticRepair, dispatcher, progress, limit.Token),
                    System.Windows.Threading.DispatcherPriority.Normal, limit.Token).Task.Unwrap();
                try {
                    while (!pending.IsCompleted) {
                        await Task.WhenAny(pending, Task.Delay(NextDelay(), limit.Token)).ConfigureAwait(false);
                        limit.Token.ThrowIfCancellationRequested();
                        Sample(false, false);
                    }
                    device = await pending.ConfigureAwait(false);
                    if (progress != null) progress(LinkStatusProgress(windowsGroupOwner));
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
                    if (!pairedRecordVerified)
                    {
                        using (var lookup = CancellationTokenSource.CreateLinkedTokenSource(token)) {
                            lookup.CancelAfter(TimeSpan.FromSeconds(5));
                            try { saved = (await Paired(lookup.Token).ConfigureAwait(false)).Any(p => p.Id == id); }
                            catch (Exception) { }
                        }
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
            if (progress != null) progress("Direct link and route verified. Starting the pinned TLS transfer...");
            if (kind == OperationKind.Receive)
            {
                return new TransferRequest { Kind = OperationKind.Receive, Transport = TransportKind.Direct,
                    PeerPin = pin, DestinationDirectory = destinationDirectory,
                    LocalIp = local, PeerIp = peer, Port = Port,
                    // The guarded offline receiver enforces this PC's exact local Direct IP,
                    // the Direct subnet prefix and the exact phone peer IP (--require-peer-ip).
                    Offline = true, OfflinePrefix = prefix, DirectStream = true, RequirePeerIp = true };
            }
            return new TransferRequest { Kind = OperationKind.Send, Transport = TransportKind.Direct,
                PeerPin = pin, LocalIp = local, PeerIp = peer, Port = Port,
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
            if (!monitor) return;
            try {
                while (!token.IsCancellationRequested) {
                    if (!Sample(true, false)) throw new IOException("Wi-Fi Direct connection or route lost.");
                    if (token.WaitHandle.WaitOne(NextDelay())) return;
                }
            } catch (Exception e) {
                if (!token.IsCancellationRequested) {
                    string reason = e is IOException ? e.Message : "Wi-Fi Direct monitor unavailable.";
                    NoteTermination(reason);
                    stop(reason);
                }
            }
        }

        // Record a measured interval between progress reports. The last byte
        // is held until commit, so exclude the completion event from wire rate.
        // For a reused two-file session MarkReused resets the stage so only the
        // second file's preparation and progress feed the rate and CSV fields.
        internal sealed class Timing
        {
            private bool reused;
            private double stageBase;
            private double marker = -1, markerToPreparation = -1;
            private double prepare = -1, prepared = -1, first = -1, last = -1;
            private long startOffset, lastOffset;
            internal bool Reused { get { return reused; } }
            internal double MarkerSeconds { get { return marker; } }
            internal double MarkerToPreparationSeconds { get { return markerToPreparation; } }
            internal void MarkReused(double seconds)
            {
                reused = true;
                stageBase = seconds;
                marker = seconds;
                markerToPreparation = -1;
                prepare = prepared = first = last = -1;
                startOffset = lastOffset = 0;
            }
            internal void Observe(EngineEvent value, double seconds)
            {
                if (value == null) return;
                double relative = reused ? seconds - stageBase : seconds;
                if (value.Kind == EngineEventKind.Preparing) {
                    if (prepare < 0) {
                        prepare = relative;
                        if (reused && markerToPreparation < 0) markerToPreparation = relative;
                    }
                    if (value.Bytes == value.TotalBytes) prepared = relative;
                }
                if (value.Kind != EngineEventKind.Progress) return;
                if (reused && markerToPreparation < 0) markerToPreparation = relative;
                if (value.Bytes >= value.TotalBytes) return;
                if (first < 0) { first = relative; startOffset = value.Bytes; }
                last = relative;
                lastOffset = value.Bytes;
            }
            internal double Rate { get { return last > first ? (lastOffset - startOffset) / 1000000.0 / (last - first) : 0; } }
            internal string Fields(double elapsed)
            {
                string fields = string.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "{0:F6},{1:F6},{2},{3},{4:F6},{5:F3}", prepared >= 0 ? prepared - prepare : -1,
                    first >= 0 ? elapsed - first : -1, startOffset, lastOffset - startOffset, last - first, Rate);
                if (reused)
                    fields += string.Format(System.Globalization.CultureInfo.InvariantCulture, ",{0:F6},{1:F6}", marker, markerToPreparation);
                return fields;
            }
        }

        internal static string RecordDirectoryOverride { get; set; }

        internal static void Record(long bytes, double seconds, Timing timing, string directory = null)
        {
            try {
                if (timing == null) return;
                string dir = directory ?? RecordDirectoryOverride ??
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FastShare");
                Directory.CreateDirectory(dir);
                string log = Path.Combine(dir, "direct-send-times.csv");
                if (File.Exists(log) && (new FileInfo(log).Length > 262144 ||
                        (File.GetAttributes(log) & FileAttributes.ReparsePoint) != 0)) return;
                File.AppendAllText(log, string.Format(System.Globalization.CultureInfo.InvariantCulture,
                    "{0:O},{1},{2:F6},{3:F3},{4}\r\n", DateTime.UtcNow, bytes, seconds, bytes / 1000000.0 / seconds, timing.Fields(seconds)));
            } catch (Exception) { /* Timing is diagnostic only. */ }
        }

        private int disposed;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            LogChecks();
            try { groupOwner?.Dispose(); }
            finally {
                try { device?.Dispose(); }
                finally { evidence.Dispose(); network.Dispose(); association.Dispose(); }
            }
        }
    }
}