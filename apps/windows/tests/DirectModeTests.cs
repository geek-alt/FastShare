using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Threading;

namespace FastShare.Windows.Tests
{
    /// <summary>Offline coverage for the first-class Wi-Fi Direct transport on Send and Receive.</summary>
    internal static class DirectModeTests
    {
        private const string Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        private const string Pin2 = "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321";
        private static Application _application;

        public static void Register(TestSuite suite)
        {
            suite.Add("Direct mode args: port 45000, strict offline guard, --direct-stream and Direct receive --require-peer-ip with exact peer; normal Wi-Fi Offline receive unchanged", DirectArgsAndValidation);
            suite.Add("Direct mode files: multi-file selection is one normal manifest without --direct-reuse; --direct-reuse only when explicitly advanced with two files", DirectFilesAndReuse);
            suite.Add("Direct mode resolver: unique exact OS peer, ambiguity fails closed, session cache avoids recurring prompts, auto-start only for paired peer, retryable failures narrow", DirectResolverRules);
            suite.Add("WPF Direct layout: Wi-Fi Direct sits beside Wi-Fi and USB on Send and Receive, hides IP/port/manual fields, defaults to Downloads\\FastShare and fits 920x740 and 640x420", DirectLayoutFlow);
            suite.Add("WPF Direct send: one click with unambiguous paired OS peer joins via DirectSend on 45000, sends guarded Direct stream, no review/picker, cached peer avoids a second prompt", DirectSendSimpleFlow);
            suite.Add("WPF Direct send: ordinary multi-file drop sends one normal manifest without --direct-reuse; legacy diagnostic dialog stays Advanced-only", DirectSendMultiFileFlow);
            suite.Add("WPF Direct send picker: ambiguous phones need an explicit choice, Cancel starts nothing, the chosen peer sends and is remembered", DirectSendPickerFlow);
            suite.Add("WPF Direct receive auto-start: explicit Direct selection on Receive with one saved phone and unambiguous paired peer starts the guarded receiver; offer approval uses the visible saved-sender offer", DirectReceiveAutoStartFlow);
            suite.Add("WPF Direct receive wait: starts before the phone hosts, waits and retries boundedly, joins when ready, exact peer args, offer Decline fails closed", DirectReceiveWaitFlow);
            suite.Add("WPF Direct receive bounded wait: timeout and Cancel stop before any engine or LAN fallback; Cancel during wait cleans up", DirectReceiveCancelAndTimeoutFlow);
            suite.Add("WPF Direct receive picker: ambiguous OS phones require explicit choice; selected peer joins and receiver uses exact peer args", DirectReceivePickerFlow);
        }

        // ---- Pure argument and validation coverage ---------------------------------------

        private static void DirectArgsAndValidation()
        {
            using (TempDir temp = new TempDir("direct-args"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "profile"));
                string engine = Path.Combine(temp.Path, "ftx.exe");
                string file = Path.Combine(temp.Path, "report.bin");
                File.WriteAllBytes(file, new byte[4096]);
                string inbox = Path.Combine(temp.Path, "inbox");
                Directory.CreateDirectory(inbox);

                TransferRequest rawSend = new TransferRequest
                {
                    Kind = OperationKind.Send, Transport = TransportKind.Direct,
                    LocalIp = "192.168.49.6", PeerIp = "192.168.49.1", Port = 45000,
                    Offline = true, OfflinePrefix = 24, PeerPin = Pin, FilePath = file
                };
                TransferRequest send;
                string error;
                Check.True(FastShareValidation.TryNormalizeRequest(rawSend, out send, out error), "direct send normalizes: " + error);
                Check.Equal(TransportKind.Direct, send.Transport, "transport kept");
                Check.True(send.Offline && send.OfflinePrefix == 24 && send.DirectStream, "Direct send is always offline-guarded and streamed");
                Check.False(send.DirectReuse, "simple Direct send never enables legacy reuse");
                Check.False(send.RequirePeerIp, "send does not need peer-IP receive guard");
                string[] args = FtxCommandBuilder.BuildSend(send, paths, engine).Arguments;
                Check.Equal("send", args[0], "send subcommand");
                Check.True(args.Contains("--connect") && args[Array.IndexOf(args, "--connect") + 1] == "192.168.49.1:45000", "connects to the validated phone on port 45000");
                Check.True(args.Contains("--bind") && args[Array.IndexOf(args, "--bind") + 1] == "192.168.49.6", "binds the validated Direct local IP");
                Check.True(args.Contains("--require-local-ip") && args[Array.IndexOf(args, "--require-local-ip") + 1] == "192.168.49.6", "requires exact local IP");
                Check.True(args.Contains("--offline-prefix") && args[Array.IndexOf(args, "--offline-prefix") + 1] == "24", "requires Direct prefix");
                Check.True(args.Contains("--direct-stream"), "uses guarded Direct stream");
                Check.False(args.Contains("--direct-reuse"), "simple single-file send has no reuse flag");
                Check.False(args.Contains("--advertise") || args.Contains("--direct-reuse"), "no advertise or reuse");
                Check.True(args.Contains("--peer") && args[Array.IndexOf(args, "--peer") + 1] == Pin && args.Contains("--tls"), "pinned TLS with saved pin");
                Check.Equal(file, args[args.Length - 1], "selected file after --");
                Check.False(args.Contains("--folder"), "regular file send has no folder flag");

                TransferRequest rawReceive = new TransferRequest
                {
                    Kind = OperationKind.Receive, Transport = TransportKind.Direct,
                    LocalIp = "192.168.49.6", PeerIp = "192.168.49.1", Port = 45000,
                    Offline = true, OfflinePrefix = 24, PeerPin = Pin, DestinationDirectory = inbox,
                    Advertise = true
                };
                TransferRequest receive;
                Check.True(FastShareValidation.TryNormalizeRequest(rawReceive, out receive, out error), "direct receive normalizes: " + error);
                Check.True(receive.Offline && receive.OfflinePrefix == 24 && receive.DirectStream && receive.RequirePeerIp, "Direct receive guard flags");
                Check.Equal("192.168.49.1", receive.PeerIp, "exact phone peer kept");
                Check.False(receive.Advertise, "Direct receive never advertises");
                Check.Equal(45000, receive.Port, "Direct receive port");
                string[] rargs = FtxCommandBuilder.BuildReceive(receive, paths, engine).Arguments;
                Check.Equal("receive", rargs[0], "receive subcommand");
                Check.Equal("192.168.49.6:45000", rargs[Array.IndexOf(rargs, "--listen") + 1], "listens on exact local Direct IP and port 45000");
                Check.Equal(inbox, rargs[Array.IndexOf(rargs, "--out") + 1], "save folder");
                Check.Equal("rename", rargs[Array.IndexOf(rargs, "--collision") + 1], "rename collisions");
                Check.True(rargs.Contains("--confirm-offer"), "explicit offer approval required");
                Check.Equal("192.168.49.6", rargs[Array.IndexOf(rargs, "--require-local-ip") + 1], "exact local IP guard");
                Check.Equal("24", rargs[Array.IndexOf(rargs, "--offline-prefix") + 1], "Direct prefix guard");
                int peerGuard = Array.IndexOf(rargs, "--require-peer-ip");
                Check.True(peerGuard >= 0 && rargs[peerGuard + 1] == "192.168.49.1", "exact phone peer-IP guard present");
                Check.True(peerGuard > Array.IndexOf(rargs, "--offline-prefix") && peerGuard < Array.IndexOf(rargs, "--peer"), "peer-IP guard sits with the offline guard before TLS pin");
                Check.Equal(Pin, rargs[Array.IndexOf(rargs, "--peer") + 1], "TLS pin is the saved phone");
                Check.True(rargs.Contains("--tls") && rargs.Contains("--identity") && rargs.Contains("--journal"), "pinned TLS identity and journal");
                Check.False(rargs.Contains("--advertise") || rargs.Contains("--name"), "no mDNS advertisement in Direct receive");
                Check.False(rargs.Contains("--folder"), "no folder flag");

                // Normal Offline Wi-Fi receive (phone hotspot) keeps its old shape without --require-peer-ip.
                TransferRequest offlineReceiveRaw = new TransferRequest
                {
                    Kind = OperationKind.Receive, Transport = TransportKind.Wifi,
                    LocalIp = "192.168.43.12", Port = 9440, Offline = true, OfflinePrefix = 24,
                    PeerPin = Pin, DestinationDirectory = inbox
                };
                TransferRequest offlineReceive;
                Check.True(FastShareValidation.TryNormalizeRequest(offlineReceiveRaw, out offlineReceive, out error), "offline Wi-Fi receive still valid: " + error);
                string[] offlineArgs = FtxCommandBuilder.BuildReceive(offlineReceive, paths, engine).Arguments;
                Check.False(offlineArgs.Contains("--require-peer-ip"), "ordinary Offline Wi-Fi receive unchanged");
                Check.True(offlineArgs.Contains("--require-local-ip") && offlineArgs.Contains("--offline-prefix"), "ordinary Offline Wi-Fi guard intact");
                Check.False(offlineArgs.Contains("--direct-stream"), "ordinary Offline Wi-Fi has no Direct stream flag");

                // Confirmation summary names the exact peer guard for Direct receive.
                ConfirmationSummary summary = FastShareValidation.BuildConfirmation(receive);
                Check.Contains("Wi-Fi Direct", summary.Headline + summary.Mode, "summary names Wi-Fi Direct");
                Check.Contains("--require-peer-ip 192.168.49.1", summary.Address, "summary shows exact peer guard");
                Check.Contains("--offline-prefix 24", summary.Address, "summary shows prefix guard");

                // Invalid Direct shapes fail closed before any child can start.
                string[] badNames = new string[] { "port", "prefix-low", "prefix-high", "missing-peer-receive", "self-peer", "off-subnet-peer", "loopback-local", "public-peer", "loopback-peer", "missing-peer-send" };
                foreach (string bad in badNames)
                {
                    TransferRequest probe = (bad == "missing-peer-receive" || bad == "self-peer" || bad == "off-subnet-peer" || bad == "loopback-local" || bad == "public-peer" || bad == "loopback-peer")
                        ? rawReceive.Clone() : rawSend.Clone();
                    if (bad == "port") probe.Port = 9440;
                    else if (bad == "prefix-low") probe.OfflinePrefix = 7;
                    else if (bad == "prefix-high") probe.OfflinePrefix = 31;
                    else if (bad == "missing-peer-receive") probe.PeerIp = "";
                    else if (bad == "self-peer") probe.PeerIp = probe.LocalIp;
                    else if (bad == "off-subnet-peer") probe.PeerIp = "192.168.50.1";
                    else if (bad == "loopback-local") probe.LocalIp = "127.0.0.1";
                    else if (bad == "public-peer") probe.PeerIp = "8.8.8.8";
                    else if (bad == "loopback-peer") { probe.PeerIp = "127.0.0.1"; probe.OfflinePrefix = 8; }
                    else if (bad == "missing-peer-send") probe.PeerIp = "";
                    TransferRequest normalizedBad;
                    string badError;
                    Check.False(FastShareValidation.TryNormalizeRequest(probe, out normalizedBad, out badError), "Direct rejects " + bad);
                    Check.False(string.IsNullOrEmpty(badError), "Direct error explains " + bad);
                }
                Check.Throws<ArgumentException>(() => FtxCommandBuilder.BuildReceive(new TransferRequest
                {
                    Kind = OperationKind.Receive, Transport = TransportKind.Direct, LocalIp = "192.168.49.6", PeerIp = "",
                    Port = 45000, OfflinePrefix = 24, PeerPin = Pin, DestinationDirectory = inbox
                }, paths, engine), "Direct receive without the exact phone peer IP rejected by builder");

            }
        }

        private static void DirectFilesAndReuse()
        {
            using (TempDir temp = new TempDir("direct-files"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "profile"));
                string engine = Path.Combine(temp.Path, "ftx.exe");
                string first = Path.Combine(temp.Path, "one.bin");
                string second = Path.Combine(temp.Path, "two.bin");
                string third = Path.Combine(temp.Path, "three.bin");
                File.WriteAllBytes(first, new byte[100]);
                File.WriteAllBytes(second, new byte[200]);
                File.WriteAllBytes(third, new byte[300]);
                string folder = Path.Combine(temp.Path, "folder");
                Directory.CreateDirectory(folder);
                File.WriteAllBytes(Path.Combine(folder, "inside.bin"), new byte[5]);

                TransferRequest raw = new TransferRequest
                {
                    Kind = OperationKind.Send, Transport = TransportKind.Direct,
                    LocalIp = "192.168.49.6", PeerIp = "192.168.49.1", Port = 45000,
                    Offline = true, OfflinePrefix = 24, PeerPin = Pin,
                    FilePath = first, ExtraFiles = new string[] { second, third }
                };
                TransferRequest normalized;
                string error;
                Check.True(FastShareValidation.TryNormalizeRequest(raw, out normalized, out error), "multi-file Direct normalizes: " + error);
                string[] three = FtxCommandBuilder.BuildSend(normalized, paths, engine).Arguments;
                int dash = Array.IndexOf(three, "--");
                Check.True(dash > 0, "positional separator present");
                Check.True(three.Contains("--direct-stream"), "multi-file Direct keeps guarded stream");
                Check.False(three.Contains("--direct-reuse"), "multi-file Direct never uses legacy two-file reuse");
                Check.SequenceEqual(new string[] { first, second, third }, three.Skip(dash + 1).ToArray(), "all three files in one normal manifest");
                Check.Equal(dash + 4, three.Length, "no extra positional arguments");
                Check.False(three.Contains("--folder"), "regular multi-file selection has no folder flag");

                TransferRequest twoRaw = raw.Clone();
                twoRaw.ExtraFiles = new string[] { second };
                TransferRequest twoNormalized;
                Check.True(FastShareValidation.TryNormalizeRequest(twoRaw, out twoNormalized, out error), "two-file simple Direct normalizes");
                string[] twoArgs = FtxCommandBuilder.BuildSend(twoNormalized, paths, engine).Arguments;
                Check.True(twoArgs.Contains("--direct-stream") && !twoArgs.Contains("--direct-reuse"), "two-file simple Direct is still one normal manifest");

                TransferRequest reuseRaw = raw.Clone();
                reuseRaw.ExtraFiles = new string[] { second };
                reuseRaw.DirectReuse = true;
                TransferRequest reuseNormalized;
                Check.True(FastShareValidation.TryNormalizeRequest(reuseRaw, out reuseNormalized, out error), "advanced two-file reuse normalizes");
                Check.True(reuseNormalized.DirectReuse, "explicit reuse flag survives normalization");
                string[] reuseArgs = FtxCommandBuilder.BuildSend(reuseNormalized, paths, engine).Arguments;
                int stream = Array.IndexOf(reuseArgs, "--direct-stream");
                int reuse = Array.IndexOf(reuseArgs, "--direct-reuse");
                Check.True(stream >= 0 && reuse == stream + 1, "reuse sits alongside direct-stream");
                Check.True(reuse < Array.IndexOf(reuseArgs, "--"), "reuse before positional separator");
                Check.SequenceEqual(new string[] { first, second }, reuseArgs.Skip(Array.IndexOf(reuseArgs, "--") + 1).ToArray(), "advanced reuse sends exactly the two preselected files");

                TransferRequest badReuse = reuseRaw.Clone();
                badReuse.ExtraFiles = new string[] { second, third };
                TransferRequest normalizedBadReuse;
                Check.True(FastShareValidation.TryNormalizeRequest(badReuse, out normalizedBadReuse, out error), "raw shape normalizes before builder rejects");
                Check.Throws<ArgumentException>(() => FtxCommandBuilder.BuildSend(normalizedBadReuse, paths, engine), "reuse rejects three files");
                TransferRequest singleReuse = raw.Clone();
                singleReuse.ExtraFiles = null;
                singleReuse.DirectReuse = true;
                TransferRequest normalizedSingleReuse;
                Check.True(FastShareValidation.TryNormalizeRequest(singleReuse, out normalizedSingleReuse, out error), "single reuse raw normalizes");
                Check.Throws<ArgumentException>(() => FtxCommandBuilder.BuildSend(normalizedSingleReuse, paths, engine), "reuse rejects one file");

                TransferRequest folderRaw = raw.Clone();
                folderRaw.FilePath = folder;
                folderRaw.SendFolder = true;
                folderRaw.ExtraFiles = null;
                TransferRequest folderNormalized;
                Check.True(FastShareValidation.TryNormalizeRequest(folderRaw, out folderNormalized, out error), "Direct folder normalizes as normal manifest: " + error);
                string[] folderArgs = FtxCommandBuilder.BuildSend(folderNormalized, paths, engine).Arguments;
                Check.True(folderArgs.Contains("--folder") && folderArgs.Contains("--direct-stream") && !folderArgs.Contains("--direct-reuse"), "folder Direct is one normal manifest stream");

                long total;
                string selectionError;
                Check.True(DirectSend.TryValidateDirectSelection(first, new string[] { second, third }, false, out total, out selectionError), "three selected files validate: " + selectionError);
                Check.Equal(600L, total, "total bytes across the normal manifest");
                Check.True(DirectSend.TryValidateDirectSelection(folder, null, true, out total, out selectionError), "folder validation: " + selectionError);
                Check.Equal(0L, total, "folder total is unknown until streaming");
                Check.False(DirectSend.TryValidateDirectSelection(folder, new string[] { second }, true, out total, out selectionError), "folder with extra files rejected");
                string duplicate = Path.Combine(temp.Path, "one.bin");
                string sub = Path.Combine(temp.Path, "sub");
                Directory.CreateDirectory(sub);
                string sameName = Path.Combine(sub, "one.bin");
                File.WriteAllBytes(sameName, new byte[1]);
                Check.False(DirectSend.TryValidateDirectSelection(first, new string[] { sameName }, false, out total, out selectionError), "duplicate leaf names rejected for normal manifest");
                Check.False(DirectSend.TryValidateDirectSelection(first, new string[] { second, folder }, false, out total, out selectionError), "folder inside file list rejected");
                string missing = Path.Combine(temp.Path, "missing.bin");
                Check.False(DirectSend.TryValidateDirectSelection(first, new string[] { missing }, false, out total, out selectionError), "missing file rejected before connecting");
            }
        }

        private static MainWindow.DirectReviewPeer Peer(string id, string name, bool paired)
        {
            return new MainWindow.DirectReviewPeer { Id = id, Name = name, IsPaired = paired, CanPair = true };
        }

        private static void DirectResolverRules()
        {
            MainWindow.DirectReviewPeer pairedExact = Peer("WiFiDirect#AA", "OnePlus 12", true);
            MainWindow.DirectReviewPeer nearbySame = Peer("WiFiDirect#AA", "OnePlus 12", false);
            MainWindow.DirectReviewPeer otherSame = Peer("WiFiDirect#BB", "OnePlus 12", true);
            MainWindow.DirectReviewPeer other = Peer("WiFiDirect#CC", "Kitchen tablet", true);

            DirectPeerScan dedupe = new DirectPeerScan
            {
                Nearby = new MainWindow.DirectReviewPeer[] { nearbySame },
                Paired = new MainWindow.DirectReviewPeer[] { pairedExact }
            };
            Check.Equal(1, DirectPeerResolver.All(dedupe).Count, "same OS endpoint listed twice dedupes");
            Check.True(DirectPeerResolver.Resolve(dedupe, null, "OnePlus 12") == pairedExact, "duplicate endpoint resolves to paired fresh record");
            Check.True(DirectPeerResolver.UniquePairedExact(dedupe, "FastShare-OnePlus-12") == pairedExact, "saved Android alias maps to the paired system name");
            Check.True(DirectPeerResolver.UniquePairedExact(dedupe, "OnePlus 12") == pairedExact, "auto-start accepts unique exact paired peer");
            Check.True(DirectPeerResolver.UniquePairedExact(new DirectPeerScan { Nearby = new MainWindow.DirectReviewPeer[] { Peer("WiFiDirect#DD", "OnePlus 12", false) } }, "OnePlus 12") == null, "auto-start refuses unpaired peer (no new pairing)");
            Check.True(DirectPeerResolver.Resolve(new DirectPeerScan { Nearby = new MainWindow.DirectReviewPeer[] { Peer("WiFiDirect#DD", "OnePlus 12", false) } }, null, "  oneplus 12  ") == null, "unpaired exact name requires an explicit picker choice");

            DirectPeerScan ambiguous = new DirectPeerScan { Paired = new MainWindow.DirectReviewPeer[] { pairedExact, otherSame } };
            Check.True(DirectPeerResolver.UniqueExact(ambiguous, "OnePlus 12") == null, "two distinct same-name endpoints are ambiguous");
            Check.True(DirectPeerResolver.Resolve(ambiguous, null, "OnePlus 12") == null, "ambiguous scan without cache returns null for explicit picker");
            Check.True(DirectPeerResolver.UniquePairedExact(ambiguous, "OnePlus 12") == null, "auto-start refuses ambiguous paired peers");
            Check.True(DirectPeerResolver.Resolve(new DirectPeerScan { Paired = new MainWindow.DirectReviewPeer[] { other } }, null, "OnePlus 12") == null, "saved phone mismatch is never silently mapped to another arbitrary peer");
            Check.True(DirectPeerResolver.Resolve(new DirectPeerScan(), null, "OnePlus 12") == null, "empty scan returns null");

            // Previously resolved/approved peer for this saved phone wins over later ambiguity or an empty listing.
            MainWindow.DirectReviewPeer cachedOnly = Peer("WiFiDirect#CACHED", "OnePlus 12", false);
            Check.True(DirectPeerResolver.Resolve(ambiguous, cachedOnly, "OnePlus 12") == cachedOnly, "cached peer avoids recurring picker in an ambiguous listing");
            Check.True(DirectPeerResolver.Resolve(new DirectPeerScan(), cachedOnly, "OnePlus 12") == cachedOnly, "cached peer survives an empty listing while waiting");
            MainWindow.DirectReviewPeer resolvedFresh = DirectPeerResolver.Resolve(dedupe, nearbySame, "OnePlus 12");
            Check.True(resolvedFresh == pairedExact, "cached peer id is refreshed with the fresh OS record");
            Check.Equal("WiFiDirect#AA", resolvedFresh.Id, "refreshed record keeps the exact cached OS endpoint id");
            MainWindow.DirectReviewPeer mergedPaired = DirectPeerResolver.Resolve(new DirectPeerScan { Nearby = new MainWindow.DirectReviewPeer[] { Peer("WiFiDirect#AA", "OnePlus 12", false) } }, pairedExact, "OnePlus 12");
            Check.True(mergedPaired.IsPaired && mergedPaired.Id == "WiFiDirect#AA", "fresh Nearby record keeps the known paired state for the same endpoint");

            DeviceProfile saved = new DeviceProfile("id-1", "OnePlus 12", Pin, "192.168.1.77", true, "");
            DeviceProfile otherSaved = new DeviceProfile("id-2", "OnePlus 12", Pin2, "192.168.1.78", true, "");
            Check.False(DirectPeerResolver.CacheKey(saved) == DirectPeerResolver.CacheKey(otherSaved), "cache key scopes to exact saved profile and pin");

            Check.True(DirectPeerResolver.IsRetryableReceiveFailure("Windows could not open a Direct link to the selected phone."), "peer not hosting yet is retryable");
            Check.True(DirectPeerResolver.IsRetryableReceiveFailure("Direct connection timed out: waiting for Direct endpoints."), "timeout waiting for peer is retryable");
            Check.True(DirectPeerResolver.IsRetryableReceiveFailure("Windows Wi-Fi Direct connection failed (0x80004005). Check the phone group and OS pairing."), "transient connect failure is retryable");
            Check.False(DirectPeerResolver.IsRetryableReceiveFailure("The selected Wi-Fi Direct pairing is no longer saved."), "lost pairing is not retried");
            Check.False(DirectPeerResolver.IsRetryableReceiveFailure("Pairing changed. Select the phone again."), "changed pairing is not retried");
            Check.False(DirectPeerResolver.IsRetryableReceiveFailure("Direct path changed during setup."), "route/path guard failure fails closed");
            Check.False(DirectPeerResolver.IsRetryableReceiveFailure("Original Wi-Fi access point unavailable."), "network preservation failure fails closed");
            Check.False(DirectPeerResolver.IsRetryableReceiveFailure(null), "unknown failure fails closed");
        }

        // ---- WPF coverage ---------------------------------------------------------------

        private sealed class StaticSuggester : IWifiAddressSuggester
        {
            private readonly string _address;
            public StaticSuggester(string address) { _address = address; }
            public bool TrySuggest(out string address, out string reason)
            {
                address = string.IsNullOrEmpty(_address) ? null : _address;
                reason = string.IsNullOrEmpty(_address) ? "No active Wi-Fi IPv4 address was found." : "Active Wi-Fi address";
                return !string.IsNullOrEmpty(_address);
            }
        }

        private sealed class CaptureScope : IDisposable
        {
            private readonly string _previous;
            public string Path { get; private set; }
            public CaptureScope(string directory)
            {
                Path = System.IO.Path.Combine(directory, "fakeftx-capture.txt");
                _previous = Environment.GetEnvironmentVariable("FAKEFTX_CAPTURE");
                Environment.SetEnvironmentVariable("FAKEFTX_CAPTURE", Path);
            }
            public string ReadAll()
            {
                if (!File.Exists(Path)) return string.Empty;
                for (int attempt = 0; attempt < 8; attempt++)
                {
                    try
                    {
                        using (FileStream stream = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        using (StreamReader reader = new StreamReader(stream))
                        {
                            return reader.ReadToEnd();
                        }
                    }
                    catch (IOException)
                    {
                        Thread.Sleep(5);
                    }
                }
                return string.Empty;
            }
            public void Dispose()
            {
                Environment.SetEnvironmentVariable("FAKEFTX_CAPTURE", _previous);
            }
        }

        private sealed class EnvScope : IDisposable
        {
            private readonly string _name;
            private readonly string _previous;
            public EnvScope(string name, string value)
            {
                _name = name;
                _previous = Environment.GetEnvironmentVariable(name);
                Environment.SetEnvironmentVariable(name, value);
            }
            public void Dispose()
            {
                Environment.SetEnvironmentVariable(_name, _previous);
            }
        }

        private static string SelfExe()
        {
            return Process.GetCurrentProcess().MainModule.FileName;
        }

        private static void EnsureApplication()
        {
            if (Application.Current == null)
            {
                _application = new Application();
                _application.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            }
        }

        private static MainWindow OpenWindow(EnginePaths paths, string engineOverride, double width, double height)
        {
            EnsureApplication();
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
            MainWindow window = new MainWindow(paths, new StaticSuggester("192.168.1.10"));
            window.WiFiBandDetectorOverride = new StubWiFiBandDetector();
            window.AnimationsOverride = false;
            window.FitToWorkAreaOnShow = false;
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.Left = -32000;
            window.Top = -32000;
            window.ShowInTaskbar = false;
            window.ShowActivated = false;
            window.Width = width;
            window.Height = height;
            window.EnginePathOverride = engineOverride;
            window.Show();
            Pump(window);
            return window;
        }

        private static void Pump(MainWindow window)
        {
            window.UpdateLayout();
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
        }

        private static bool WaitFor(MainWindow window, Func<bool> condition, int timeoutMilliseconds)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMilliseconds)
            {
                window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                window.UpdateLayout();
                if (condition()) return true;
                Thread.Sleep(10);
            }
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
            return condition();
        }

        private static T Ui<T>(MainWindow window, string name) where T : class
        {
            T element = window.RootVisual.FindName(name) as T;
            Check.True(element != null, "Missing UI element: " + name);
            return element;
        }

        private static void Click(Button button)
        {
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent, button));
        }

        private static void SetField(object target, string name, object value)
        {
            FieldInfo field = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
            Check.True(field != null, "Missing private field: " + name);
            field.SetValue(target, value);
        }

        private static object GetField(object target, string name)
        {
            FieldInfo field = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
            Check.True(field != null, "Missing private field: " + name);
            return field.GetValue(target);
        }

        private static void SelectRadio(MainWindow window, string name)
        {
            RadioButton button = Ui<RadioButton>(window, name);
            if (button.IsChecked != true) button.IsChecked = true;
            Pump(window);
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
        }

        private static T FindById<T>(DependencyObject root, string automationId) where T : FrameworkElement
        {
            if (root == null) return null;
            FrameworkElement element = root as FrameworkElement;
            if (element is T && AutomationProperties.GetAutomationId(element) == automationId) return element as T;
            foreach (object child in LogicalTreeHelper.GetChildren(root))
            {
                T found = FindById<T>(child as DependencyObject, automationId);
                if (found != null) return found;
            }
            return null;
        }

        private static RadioButton FindCard(MainWindow window, string deviceId)
        {
            StackPanel cards = Ui<StackPanel>(window, "DeviceCardsPanel");
            foreach (UIElement child in cards.Children)
            {
                RadioButton card = child as RadioButton;
                if (card != null && string.Equals(card.Tag as string, deviceId, StringComparison.Ordinal)) return card;
            }
            return null;
        }

        private static string StatusTitle(MainWindow window) { return Ui<TextBlock>(window, "StatusTitle").Text; }
        private static string StatusDetail(MainWindow window) { return Ui<TextBlock>(window, "StatusDetail").Text; }

        private static TransferRequest SendLinkRequest(string pin)
        {
            return new TransferRequest
            {
                Kind = OperationKind.Send, Transport = TransportKind.Direct, PeerPin = pin,
                LocalIp = "192.168.49.6", PeerIp = "192.168.49.1", Port = 45000,
                Offline = true, OfflinePrefix = 24, DirectStream = true
            };
        }

        private static TransferRequest ReceiveLinkRequest(string pin)
        {
            return new TransferRequest
            {
                Kind = OperationKind.Receive, Transport = TransportKind.Direct, PeerPin = pin,
                LocalIp = "192.168.49.6", PeerIp = "192.168.49.1", Port = 45000,
                Offline = true, OfflinePrefix = 24, DirectStream = true, RequirePeerIp = true
            };
        }

        private static void SeedPhone(EnginePaths paths, string name, string pin, string address)
        {
            DeviceStore seed = new DeviceStore(paths);
            seed.SavePairedPeer(name, pin, address);
            Check.True(seed.Save(), "seed saved phone");
        }

        private static void DirectLayoutFlow()
        {
            using (TempDir temp = new TempDir("wpf-direct-layout"))
            {
                string file = Path.Combine(temp.Path, "photo.jpg");
                File.WriteAllBytes(file, new byte[2048]);
                string downloads = Path.Combine(temp.Path, "Downloads");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                SeedPhone(paths, "OnePlus 12", Pin, "192.168.1.77");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, SelfExe(), 920, 740);
                    try
                    {
                        window.DefaultDownloadsRootOverride = downloads;
                        window.DirectPeerScanOverride = delegate(bool pairedOnly, CancellationToken token)
                        {
                            return Task.FromResult(new DirectPeerScan());
                        };
                        window.ApplyStartupArguments(new string[] { file });
                        Pump(window);
                        // The transport selector lives in the technical form: open Advanced to choose it.
                        window.SetAdvancedExpanded(true);
                        Pump(window);
                        RadioButton wifiRadio = Ui<RadioButton>(window, "WifiTransportButton");
                        RadioButton direct = Ui<RadioButton>(window, "DirectTransportButton");
                        Check.True(wifiRadio.IsVisible && wifiRadio.ActualWidth > 0, "Wi-Fi transport still present; width=" + wifiRadio.ActualWidth);
                        Check.True(Ui<RadioButton>(window, "UsbTransportButton").IsVisible && Ui<RadioButton>(window, "UsbTransportButton").ActualWidth > 0, "USB transport still present");
                        Check.True(direct.IsVisible && direct.ActualWidth > 0 && direct.IsEnabled, "Wi-Fi Direct transport is first-class in the selector");
                        Check.Equal("Wi-Fi Direct connection", AutomationProperties.GetName(direct), "Direct transport accessible name");
                        Check.Equal(System.Windows.Visibility.Collapsed, Ui<StackPanel>(window, "SendDirectPanel").Visibility, "Direct hint hidden while Wi-Fi selected");

                        SelectRadio(window, "DirectTransportButton");
                        Check.Equal(TransportKind.Direct, window.CurrentTransportValue, "Direct transport selected");
                        Check.Equal(System.Windows.Visibility.Visible, Ui<StackPanel>(window, "SendDirectPanel").Visibility, "Direct send hint visible");
                        Check.Equal(System.Windows.Visibility.Collapsed, Ui<StackPanel>(window, "SendWifiPanel").Visibility, "LAN send IP/port panel hidden in Direct");
                        Check.Equal(System.Windows.Visibility.Collapsed, Ui<StackPanel>(window, "SendUsbPanel").Visibility, "USB send panel hidden in Direct");
                        Check.False(Ui<StackPanel>(window, "SavedDeviceAddressPanel").IsVisible, "manual saved address hidden in Direct");
                        Check.False(Ui<StackPanel>(window, "ManualPinPanel").IsVisible, "manual pin hidden in Direct");
                        Check.False(Ui<TextBox>(window, "PeerIpBox").IsVisible || Ui<TextBox>(window, "LocalIpBox").IsVisible || Ui<TextBox>(window, "SendPortBox").IsVisible, "no manual IP/port inputs in Direct Send");
                        Check.Equal("Send to OnePlus 12", Ui<Button>(window, "PrimaryButton").Content as string, "named Send primary even in Advanced");
                        Check.Contains("Wi-Fi Direct", AutomationProperties.GetHelpText(Ui<Button>(window, "PrimaryButton")), "Send help names Wi-Fi Direct");
                        ScrollViewer scroll = Ui<ScrollViewer>(window, "MainScroll");
                        Grid formCard = Ui<Grid>(window, "SharingControls");
                        Border transportPanel = Ui<Border>(window, "TransportPanel");
                        Rect panelBounds = transportPanel.TransformToAncestor(formCard).TransformBounds(new Rect(0, 0, transportPanel.ActualWidth, transportPanel.ActualHeight));
                        Check.True(panelBounds.Left >= -0.5 && panelBounds.Right <= formCard.ActualWidth + 0.5, "three-segment selector stays inside the form card; left=" + panelBounds.Left + " right=" + panelBounds.Right + " card=" + formCard.ActualWidth);
                        Check.True(scroll.ScrollableWidth < 1.0, "Direct Send has no horizontal overflow at 920; w=" + scroll.ScrollableWidth);

                        // Simple view with Direct still selected: one-click Send, direct hint, no LAN form.
                        window.SetAdvancedExpanded(false);
                        Pump(window);
                        Check.True(transportPanel.IsVisible && direct.IsVisible, "Transport controls are visible outside Advanced");
                        Check.Equal(TransportKind.Direct, window.CurrentTransportValue, "Direct transport persists in the simple view");
                        Check.Equal("Send to OnePlus 12", Ui<Button>(window, "PrimaryButton").Content as string, "named Send primary in simple Direct");
                        Check.Equal("Wi-Fi Direct", Ui<TextBlock>(window, "PhoneTipTitleText").Text, "phone tip explains Wi-Fi Direct");
                        Check.True(scroll.ScrollableHeight < 1.0 && scroll.ScrollableWidth < 1.0, "simple Direct Send fits 920x740 without scrolling; h=" + scroll.ScrollableHeight + " w=" + scroll.ScrollableWidth);

                        // Receive: choose Direct in Advanced with no unambiguous paired peer; auto-start stays quiet and Downloads\\FastShare is the default folder.
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        window.SetAdvancedExpanded(true);
                        Pump(window);
                        SelectRadio(window, "DirectTransportButton");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy; }, 3000), "quiet auto-start fallback is not stuck busy");
                        Check.Equal(TransportKind.Direct, window.CurrentTransportValue, "Direct transport selected on Receive");
                        Check.Equal(System.Windows.Visibility.Visible, Ui<StackPanel>(window, "ReceiveDirectPanel").Visibility, "Direct receive hint visible");
                        Check.Equal(System.Windows.Visibility.Collapsed, Ui<StackPanel>(window, "ReceiveWifiPanel").Visibility, "LAN receive IP/port panel hidden in Direct");
                        Check.Equal(System.Windows.Visibility.Collapsed, Ui<StackPanel>(window, "ReceiveUsbPanel").Visibility, "USB receive panel hidden in Direct");
                        Check.False(Ui<TextBox>(window, "ListenIpBox").IsVisible || Ui<TextBox>(window, "ListenPortBox").IsVisible || Ui<TextBox>(window, "UsbReceivePcPortBox").IsVisible, "no manual listen IP/port inputs in Direct Receive");
                        Check.False(Ui<StackPanel>(window, "ManualPinPanel").IsVisible, "manual pin hidden in Direct Receive");
                        Check.Equal("Receive from OnePlus 12", Ui<Button>(window, "PrimaryButton").Content as string, "named Receive primary on Direct even before a folder is chosen");
                        Check.Contains("Every file still needs your Accept", AutomationProperties.GetHelpText(Ui<Button>(window, "PrimaryButton")), "Receive help promises offer approval");
                        string expectedDest = Path.Combine(downloads, "FastShare");
                        Check.Equal(Path.GetFullPath(expectedDest), GetField(window, "_folderPath") as string, "Direct Receive defaults to Downloads\\FastShare");
                        panelBounds = transportPanel.TransformToAncestor(formCard).TransformBounds(new Rect(0, 0, transportPanel.ActualWidth, transportPanel.ActualHeight));
                        Check.True(panelBounds.Right <= formCard.ActualWidth + 0.5, "three-segment selector stays inside Receive form card");
                        Check.True(scroll.ScrollableWidth < 1.0, "Direct Receive has no horizontal overflow at 920; w=" + scroll.ScrollableWidth);

                        // Simple Receive view: Direct panel hidden with Advanced, named Receive action, default folder shown, fits without scrolling, nearby/visibility panels absent.
                        window.SetAdvancedExpanded(false);
                        Pump(window);
                        Check.Equal(System.Windows.Visibility.Collapsed, Ui<Border>(window, "ReceiveNearbyPanel").Visibility, "Receive nearby hidden in Direct");
                        Check.Equal(System.Windows.Visibility.Collapsed, Ui<StackPanel>(window, "VisibilityPanel").Visibility, "manual visibility hidden in Direct");
                        Check.Equal(System.Windows.Visibility.Visible, Ui<StackPanel>(window, "ChooserSelectedPanel").Visibility, "default save folder shown in chooser");
                        Check.Equal("Receive from OnePlus 12", Ui<Button>(window, "PrimaryButton").Content as string, "named Receive primary in simple Direct");
                        Check.Equal("Wi-Fi Direct", Ui<TextBlock>(window, "PhoneTipTitleText").Text, "Receive phone tip names Wi-Fi Direct");
                        Check.True(WaitFor(window, delegate { return scroll.ScrollableHeight < 1.0 && scroll.ScrollableWidth < 1.0; }, 1500), "simple Direct Receive fits 920x740 without scrolling; h=" + scroll.ScrollableHeight + " w=" + scroll.ScrollableWidth);

                        // Narrow window with Advanced open: selector still fits the card and nothing overflows horizontally.
                        window.SetAdvancedExpanded(true);
                        window.Width = 640;
                        window.Height = 420;
                        Pump(window);
                        panelBounds = transportPanel.TransformToAncestor(formCard).TransformBounds(new Rect(0, 0, transportPanel.ActualWidth, transportPanel.ActualHeight));
                        Check.True(panelBounds.Right <= formCard.ActualWidth + 1.0, "three-segment selector fits 640-wide card; right=" + panelBounds.Right + " card=" + formCard.ActualWidth + " left=" + panelBounds.Left);
                        Check.True(scroll.ScrollableWidth < 1.0, "no horizontal overflow at 640 in Direct Receive; w=" + scroll.ScrollableWidth);

                        // Wi-Fi returns to the normal LAN form with its fields.
                        SelectRadio(window, "WifiTransportButton");
                        Check.Equal(TransportKind.Wifi, window.CurrentTransportValue, "Wi-Fi transport returns");
                        Check.Equal(System.Windows.Visibility.Visible, Ui<StackPanel>(window, "ReceiveWifiPanel").Visibility, "LAN receive fields return");
                        Check.Equal(System.Windows.Visibility.Collapsed, Ui<StackPanel>(window, "ReceiveDirectPanel").Visibility, "Direct hint hides again");
                        Check.False(window.IsBusy || File.Exists(capture.Path), "layout exploration starts no engine child");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void DirectSendSimpleFlow()
        {
            using (TempDir temp = new TempDir("wpf-direct-send"))
            {
                string file = Path.Combine(temp.Path, "holiday photo.jpg");
                File.WriteAllBytes(file, new byte[4096]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                SeedPhone(paths, "OnePlus 12", Pin, "192.168.1.77");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "send-direct-single"))
                {
                    MainWindow window = OpenWindow(paths, SelfExe(), 920, 740);
                    try
                    {
                        List<MainWindow.DirectReviewPeer> connected = new List<MainWindow.DirectReviewPeer>();
                        int pairedOnlyCalls = 0;
                        int allScans = 0;
                        bool ambiguousAfterFirst = false;
                        window.DirectPeerScanOverride = delegate(bool pairedOnly, CancellationToken token)
                        {
                            allScans++;
                            if (pairedOnly) pairedOnlyCalls++;
                            if (ambiguousAfterFirst)
                            {
                                return Task.FromResult(new DirectPeerScan
                                {
                                    Nearby = new MainWindow.DirectReviewPeer[]
                                    {
                                        new MainWindow.DirectReviewPeer { Id = "WiFiDirect#AA", Name = "OnePlus 12", IsPaired = false, CanPair = true },
                                        new MainWindow.DirectReviewPeer { Id = "WiFiDirect#ZZ", Name = "OnePlus 12", IsPaired = false, CanPair = true }
                                    }
                                });
                            }
                            return Task.FromResult(new DirectPeerScan
                            {
                                Nearby = new MainWindow.DirectReviewPeer[] { new MainWindow.DirectReviewPeer { Id = "WiFiDirect#AA", Name = "OnePlus 12", IsPaired = false, CanPair = true } },
                                Paired = new MainWindow.DirectReviewPeer[] { new MainWindow.DirectReviewPeer { Id = "WiFiDirect#AA", Name = "OnePlus 12", IsPaired = true, CanPair = true } }
                            });
                        };
                        window.DirectConnectOverride = delegate(MainWindow.DirectReviewPeer peer, bool alreadyPaired, OperationKind kind, string pin, string destination, CancellationToken token)
                        {
                            connected.Add(peer);
                            Check.Equal(OperationKind.Send, kind, "connect requested for Send");
                            Check.True(alreadyPaired, "unambiguous paired OS peer joined as paired");
                            Check.Equal(Pin, pin, "saved pin used for the Direct link");
                            return Task.FromResult(SendLinkRequest(pin));
                        };
                        window.ApplyStartupArguments(new string[] { file });
                        SelectRadio(window, "DirectTransportButton");
                        Check.False(window.IsBusy, "selecting Direct and a file never starts a child");
                        Check.False(File.Exists(capture.Path), "no engine before explicit Send click");
                        Check.Equal("Send to OnePlus 12", Ui<Button>(window, "PrimaryButton").Content as string, "primary names the saved phone");

                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && StatusTitle(window).Contains("Verified"); }, 12000),
                            "Direct send verifies; title=" + StatusTitle(window) + " detail=" + StatusDetail(window));
                        Pump(window);
                        Check.Equal(1, connected.Count, "joined exactly one Direct link");
                        Check.Equal("WiFiDirect#AA", connected[0].Id, "exact OS peer joined");
                        Check.Equal(0, window.OwnedWindows.Count, "no review or diagnostic dialog in the ordinary case");
                        string captured = capture.ReadAll();
                        Check.Contains("scenario=send-direct-single", captured, "fake engine ran");
                        Check.Contains("args=send\u001f--connect\u001f192.168.49.1:45000\u001f--bind\u001f192.168.49.6\u001f--require-local-ip\u001f192.168.49.6\u001f--offline-prefix\u001f24\u001f--peer\u001f" + Pin + "\u001f--tls", captured, "Direct send carried exact connect/local/subnet/TLS pin args");
                        Check.Contains("--direct-stream\u001f--\u001f" + file, captured, "guarded Direct stream with the selected file");
                        Check.NotContains("--direct-reuse", captured, "simple send never uses reuse");
                        Check.NotContains(":9440", captured, "no LAN port fallback");
                        Check.NotContains("--advertise", captured, "no advertisement on send");
                        Check.Equal(0, pairedOnlyCalls, "Send uses the combined lookup only (no auto-start paired scan)");
                        Check.Equal(1, window.DirectPeerCacheCount, "resolved OS peer remembered for this saved phone");
                        Check.True(GetField(window, "_directSend") == null && GetField(window, "_directSendCancel") == null && GetField(window, "_directSendRoute") == null, "Direct link/session fields cleared after completion");
                        Check.Equal(StatusTitle(window).Contains("Verified"), true, "verified status retained");

                        // Second send with the cached peer: even if the OS listing is now ambiguous, no recurring picker appears.
                        ambiguousAfterFirst = true;
                        if (File.Exists(capture.Path)) File.Delete(capture.Path);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && connected.Count == 2 && StatusTitle(window).Contains("Verified"); }, 12000),
                            "cached Direct send verifies; title=" + StatusTitle(window) + " detail=" + StatusDetail(window));
                        Pump(window);
                        Check.Equal("WiFiDirect#AA", connected[1].Id, "previously approved peer reused for the same saved phone");
                        Check.Equal(0, window.OwnedWindows.Count, "no recurring phone picker prompt");
                        Check.Contains("scenario=send-direct-single", capture.ReadAll(), "second send ran without a prompt");
                        Check.Equal(1, allScans, "remembered peer is reused without repeating the slow OS listing or picker");
                        Check.True(GetField(window, "_directSend") == null && GetField(window, "_directSendCancel") == null, "fields cleared after second send");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void DirectSendMultiFileFlow()
        {
            using (TempDir temp = new TempDir("wpf-direct-multi"))
            {
                string first = Path.Combine(temp.Path, "one.bin");
                string second = Path.Combine(temp.Path, "two.bin");
                string third = Path.Combine(temp.Path, "three.bin");
                File.WriteAllBytes(first, new byte[1024]);
                File.WriteAllBytes(second, new byte[2048]);
                File.WriteAllBytes(third, new byte[3072]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                SeedPhone(paths, "OnePlus 12", Pin, "192.168.1.77");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "send-direct-multi"))
                {
                    MainWindow window = OpenWindow(paths, SelfExe(), 920, 740);
                    try
                    {
                        window.DirectPeerScanOverride = delegate(bool pairedOnly, CancellationToken token)
                        {
                            return Task.FromResult(new DirectPeerScan
                            {
                                Paired = new MainWindow.DirectReviewPeer[] { new MainWindow.DirectReviewPeer { Id = "WiFiDirect#AA", Name = "OnePlus 12", IsPaired = true, CanPair = true } }
                            });
                        };
                        int connects = 0;
                        window.DirectConnectOverride = delegate(MainWindow.DirectReviewPeer peer, bool alreadyPaired, OperationKind kind, string pin, string destination, CancellationToken token)
                        {
                            connects++;
                            return Task.FromResult(SendLinkRequest(pin));
                        };
                        Check.True(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { first, second, third })), "three-file drop accepted");
                        Pump(window);
                        Check.Contains("3 files", Ui<TextBlock>(window, "SelectedMetaText").Text, "three files shown in chooser");
                        SelectRadio(window, "DirectTransportButton");
                        OpenMoreOptions(window);
                        Check.False(Ui<Button>(window, "DirectSendButton").IsVisible, "legacy two-file/group-owner diagnostic button hidden outside Advanced");
                        CollapseMoreOptions(window);

                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && connects == 1 && capture.ReadAll().Contains("scenario=send-direct-multi"); }, 12000),
                            "multi-file Direct send ran; status=" + StatusTitle(window) + " detail=" + StatusDetail(window));
                        Pump(window);
                        WaitFor(window, delegate { return !window.IsBusy; }, 3000);
                        string captured = capture.ReadAll();
                        Check.Contains("args=send\u001f--connect\u001f192.168.49.1:45000", captured, "multi-file Direct used Direct port");
                        Check.Contains("--direct-stream\u001f--\u001f" + first + "\u001f" + second + "\u001f" + third, captured, "all three files passed as one normal manifest");
                        Check.NotContains("--direct-reuse", captured, "simple multi-file selection has no legacy two-file reuse");
                        Check.NotContains(":9440", captured, "no LAN endpoint");
                        Check.Equal(0, window.OwnedWindows.Count, "no confirmation or diagnostic prompt for ordinary multi-file Direct send");

                        // Advanced shows the retained diagnostic dialog entry.
                        window.SetAdvancedExpanded(true);
                        OpenMoreOptions(window);
                        Pump(window);
                        Check.True(Ui<Button>(window, "DirectSendButton").IsVisible, "legacy Direct dialog entry visible in Advanced");
                        CollapseMoreOptions(window);
                        window.SetAdvancedExpanded(false);
                        Pump(window);
                        Check.False(window.IsBusy, "nothing left running");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void DirectSendPickerFlow()
        {
            using (TempDir temp = new TempDir("wpf-direct-pick"))
            {
                string file = Path.Combine(temp.Path, "one.bin");
                File.WriteAllBytes(file, new byte[1024]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                SeedPhone(paths, "OnePlus 12", Pin, "192.168.1.77");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "send-direct-single"))
                {
                    MainWindow window = OpenWindow(paths, SelfExe(), 920, 740);
                    try
                    {
                        window.DirectPeerScanOverride = delegate(bool pairedOnly, CancellationToken token)
                        {
                            return Task.FromResult(new DirectPeerScan
                            {
                                Nearby = new MainWindow.DirectReviewPeer[]
                                {
                                    new MainWindow.DirectReviewPeer { Id = "WiFiDirect#A1", Name = "OnePlus 12", IsPaired = false, CanPair = true },
                                    new MainWindow.DirectReviewPeer { Id = "WiFiDirect#B2", Name = "OnePlus 12", IsPaired = true, CanPair = true }
                                }
                            });
                        };
                        List<string> connectedIds = new List<string>();
                        window.DirectConnectOverride = delegate(MainWindow.DirectReviewPeer peer, bool alreadyPaired, OperationKind kind, string pin, string destination, CancellationToken token)
                        {
                            connectedIds.Add(peer.Id);
                            return Task.FromResult(SendLinkRequest(pin));
                        };
                        window.ApplyStartupArguments(new string[] { file });
                        SelectRadio(window, "DirectTransportButton");

                        // First explicit Send: picker opens with both same-name phones, approve disabled until a choice.
                        bool seen = false;
                        string failure = null;
                        window.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(delegate
                        {
                            foreach (Window owned in window.OwnedWindows)
                            {
                                if (owned.Title != "Choose Wi-Fi Direct phone") continue;
                                seen = true;
                                try
                                {
                                    ListBox list = FindById<ListBox>(owned, "DirectPickerList");
                                    Button approve = FindById<Button>(owned, "DirectPickerApproveButton");
                                    Button cancel = FindById<Button>(owned, "DirectPickerCancelButton");
                                    Check.True(list != null && approve != null && cancel != null, "picker controls present");
                                    Check.Equal(2, list.Items.Count, "both ambiguous phones listed");
                                    Check.False(approve.IsEnabled, "approve disabled before choosing a phone");
                                    Check.True(FindById<CheckBox>(owned, "DirectReviewOwnerOption") == null && FindById<TextBlock>(owned, "DirectReviewTwoFileGuidance") == null, "simple picker has no diagnostic/two-file controls");
                                    Click(cancel);
                                }
                                catch (Exception error) { failure = error.Message; }
                                break;
                            }
                        }));
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && seen; }, 8000), "picker shown and cancel completed; seen=" + seen + " failure=" + failure);
                        if (failure != null) throw new Exception("Direct picker inspection failed: " + failure);
                        Check.Equal(0, connectedIds.Count, "Cancel in the picker joins nothing");
                        Check.False(File.Exists(capture.Path), "Cancel in the picker starts no engine");
                        Check.Equal("Cancelled", StatusTitle(window), "cancelled picker status");
                        Check.Equal(0, window.DirectPeerCacheCount, "cancelled picker remembers nothing");

                        // Second explicit Send: choose the paired second entry; this is remembered for the next Send.
                        window.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(delegate
                        {
                            foreach (Window owned in window.OwnedWindows)
                            {
                                if (owned.Title != "Choose Wi-Fi Direct phone") continue;
                                try
                                {
                                    ListBox list = FindById<ListBox>(owned, "DirectPickerList");
                                    Button approve = FindById<Button>(owned, "DirectPickerApproveButton");
                                    list.SelectedIndex = 1;
                                    Check.True(approve.IsEnabled, "approve enabled after explicit selection");
                                    Click(approve);
                                }
                                catch (Exception error) { failure = error.Message; }
                                break;
                            }
                        }));
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && connectedIds.Count == 1 && StatusTitle(window).Contains("Verified"); }, 12000),
                            "chosen peer Direct send verifies; title=" + StatusTitle(window) + " detail=" + StatusDetail(window) + " failure=" + failure);
                        Pump(window);
                        if (failure != null) throw new Exception("Direct picker selection failed: " + failure);
                        Check.Equal("WiFiDirect#B2", connectedIds[0], "explicitly chosen exact peer used");
                        Check.Equal(1, window.DirectPeerCacheCount, "explicit choice remembered for this saved phone");
                        Check.Contains("args=send\u001f--connect\u001f192.168.49.1:45000", capture.ReadAll(), "engine sent through Direct");
                        Check.NotContains(":9440", capture.ReadAll(), "no LAN fallback");

                        // Third Send: same ambiguous listing, but the remembered choice avoids a second prompt.
                        if (File.Exists(capture.Path)) File.Delete(capture.Path);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && connectedIds.Count == 2 && StatusDetail(window).Length >= 0 && StatusTitle(window).Contains("Verified"); }, 12000),
                            "remembered peer sends without a second prompt; title=" + StatusTitle(window) + " detail=" + StatusDetail(window));
                        Pump(window);
                        Check.Equal("WiFiDirect#B2", connectedIds[1], "remembered chosen peer reused");
                        Check.Equal(0, window.OwnedWindows.Count, "no recurring picker for the remembered peer");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void DirectReceiveAutoStartFlow()
        {
            using (TempDir temp = new TempDir("wpf-direct-recv"))
            {
                string downloads = Path.Combine(temp.Path, "Downloads");
                string dest = Path.Combine(downloads, "FastShare");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                SeedPhone(paths, "OnePlus 12", Pin, "192.168.1.77");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-direct-full"))
                {
                    MainWindow window = OpenWindow(paths, SelfExe(), 920, 740);
                    try
                    {
                        window.DefaultDownloadsRootOverride = downloads;
                        List<MainWindow.DirectReviewPeer> connected = new List<MainWindow.DirectReviewPeer>();
                        window.DirectPeerScanOverride = delegate(bool pairedOnly, CancellationToken token)
                        {
                            Check.True(pairedOnly, "auto-start only performs the fast paired listing");
                            return Task.FromResult(new DirectPeerScan
                            {
                                Paired = new MainWindow.DirectReviewPeer[] { new MainWindow.DirectReviewPeer { Id = "WiFiDirect#AA", Name = "OnePlus 12", IsPaired = true, CanPair = true } }
                            });
                        };
                        window.DirectConnectOverride = delegate(MainWindow.DirectReviewPeer peer, bool alreadyPaired, OperationKind kind, string pin, string destination, CancellationToken token)
                        {
                            connected.Add(peer);
                            Check.Equal(OperationKind.Receive, kind, "connect requested for Receive");
                            Check.True(alreadyPaired, "auto-start only joins the already-paired phone");
                            Check.Equal(Pin, pin, "saved pin used");
                            Check.Equal(Path.GetFullPath(dest), Path.GetFullPath(destination), "default Downloads\\FastShare destination passed to link setup");
                            return Task.FromResult(ReceiveLinkRequest(pin));
                        };
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        // Explicitly selecting Direct on Receive with one saved phone + unambiguous paired peer starts by itself.
                        SelectRadio(window, "DirectTransportButton");
                        Check.True(WaitFor(window, delegate { return Ui<Grid>(window, "OfferOverlay").Visibility == Visibility.Visible; }, 10000),
                            "auto-start receiver reached the visible offer; title=" + StatusTitle(window) + " detail=" + StatusDetail(window));
                        Check.Equal(1, connected.Count, "auto-start joined without pressing the primary button");
                        Check.True(window.IsBusy, "receiver is active while the offer waits");
                        Check.Equal("Accept file from OnePlus 12?", Ui<TextBlock>(window, "OfferTitleText").Text, "same visible offer names the saved sender");
                        Check.Contains("saved sender", Ui<TextBlock>(window, "OfferFromValue").Text, "offer identifies saved sender");
                        Check.Contains("movie.bin", Ui<TextBlock>(window, "OfferFileValue").Text, "offer shows sanitized file");
                        Check.Contains("1 file", Ui<TextBlock>(window, "OfferSizeValue").Text, "offer shows file count");
                        Check.Equal(0, window.OwnedWindows.Count, "no extra confirmation or diagnostic prompt");
                        Check.True(Ui<Button>(window, "OfferAcceptButton").IsVisible && Ui<Button>(window, "OfferDeclineButton").IsVisible, "explicit Accept and Decline available");
                        Check.False(Directory.Exists(dest) && Directory.GetFiles(dest).Length > 0, "nothing saved before approval");

                        Click(Ui<Button>(window, "OfferAcceptButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && StatusTitle(window).Contains("Verified"); }, 12000),
                            "accepted Direct receive verifies; title=" + StatusTitle(window) + " detail=" + StatusDetail(window));
                        Pump(window);
                        string captured = capture.ReadAll();
                        Check.Contains("scenario=receive-direct-full", captured, "receiver child ran");
                        string outArg = "--out\u001f" + Path.GetFullPath(dest);
                        Check.Contains(outArg, captured, "receiver saved to Downloads\\FastShare");
                        Check.Contains("args=receive\u001f--listen\u001f192.168.49.6:45000\u001f" + outArg + "\u001f--collision\u001frename\u001f--confirm-offer\u001f--require-local-ip\u001f192.168.49.6\u001f--offline-prefix\u001f24\u001f--require-peer-ip\u001f192.168.49.1\u001f--peer\u001f" + Pin + "\u001f--tls", captured,
                            "Direct receiver args carry exact local IP/prefix, exact peer IP, confirm-offer and TLS pin");
                        Check.NotContains("--advertise", captured, "Direct receiver never advertises");
                        Check.NotContains("--name", captured, "Direct receiver never names an mDNS service");
                        Check.NotContains(":9440", captured, "no LAN port fallback");
                        Check.Contains("Peer public key fingerprint: " + Pin, StatusDetail(window), "success shows the saved fingerprint");
                        Check.True(GetField(window, "_directSend") == null && GetField(window, "_directSendCancel") == null && GetField(window, "_directSendRoute") == null, "link and wait fields cleared after receive");
                        Check.False(Ui<Grid>(window, "OfferOverlay").Visibility == Visibility.Visible, "offer overlay closed after decision");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void DirectReceiveWaitFlow()
        {
            using (TempDir temp = new TempDir("wpf-direct-wait"))
            {
                string downloads = Path.Combine(temp.Path, "Downloads");
                string dest = Path.Combine(downloads, "FastShare");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                SeedPhone(paths, "OnePlus 12", Pin, "192.168.1.77");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-direct-full"))
                {
                    MainWindow window = OpenWindow(paths, SelfExe(), 920, 740);
                    try
                    {
                        window.DefaultDownloadsRootOverride = downloads;
                        window.DirectReadyTimeoutSecondsOverride = 6.0;
                        window.DirectReadyRetryDelayMsOverride = 25;
                        window.DirectConnectAttemptSecondsOverride = 2;
                        int pairedOnlyScans = 0;
                        int fullScans = 0;
                        int connectAttempts = 0;
                        List<string> statuses = new List<string>();
                        window.DirectPeerScanOverride = delegate(bool pairedOnly, CancellationToken token)
                        {
                            if (pairedOnly)
                            {
                                // Auto-start sees no associated paired peer yet and stays quiet.
                                pairedOnlyScans++;
                                return Task.FromResult(new DirectPeerScan());
                            }
                            fullScans++;
                            // Explicit Receive: phone not listed at first, then becomes ready for the Direct link.
                            if (fullScans < 2) return Task.FromResult(new DirectPeerScan());
                            return Task.FromResult(new DirectPeerScan
                            {
                                Paired = new MainWindow.DirectReviewPeer[] { new MainWindow.DirectReviewPeer { Id = "WiFiDirect#AA", Name = "OnePlus 12", IsPaired = true, CanPair = true } }
                            });
                        };
                        window.DirectConnectOverride = delegate(MainWindow.DirectReviewPeer peer, bool alreadyPaired, OperationKind kind, string pin, string destination, CancellationToken token)
                        {
                            connectAttempts++;
                            if (connectAttempts == 1)
                                throw new IOException("Windows could not open a Direct link to the selected phone.");
                            return Task.FromResult(ReceiveLinkRequest(pin));
                        };
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        SelectRadio(window, "DirectTransportButton");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && pairedOnlyScans == 1; }, 3000), "auto-start with no paired peer finishes without error");
                        Check.Equal(0, connectAttempts, "auto-start did not pair or connect");
                        Check.Equal("Ready", StatusTitle(window), "quiet auto-start restored Ready");

                        // Explicit Receive before the phone is hosting: wait for the phone to appear, retry the link, then run.
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Stopwatch waitClock = Stopwatch.StartNew();
                        while (waitClock.ElapsedMilliseconds < 10000)
                        {
                            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                            string title = StatusTitle(window);
                            if (title.Length > 0 && (statuses.Count == 0 || statuses[statuses.Count - 1] != title + "|" + StatusDetail(window)))
                                statuses.Add(title + "|" + StatusDetail(window));
                            if (Ui<Grid>(window, "OfferOverlay").Visibility == Visibility.Visible) break;
                            Check.False(!window.IsBusy && StatusTitle(window).Contains("stopped"), "wait flow did not fail prematurely: " + StatusTitle(window) + " " + StatusDetail(window));
                            Thread.Sleep(15);
                        }
                        Check.True(Ui<Grid>(window, "OfferOverlay").Visibility == Visibility.Visible,
                            "waited for phone and reached offer; title=" + StatusTitle(window) + " detail=" + StatusDetail(window));
                        Check.True(fullScans >= 2, "scanned again until the intended phone appeared");
                        Check.Equal(2, connectAttempts, "retried the paired link once after a not-ready failure");
                        Check.True(statuses.Any(s => s.Contains("Waiting for OnePlus 12") || s.Contains("Looking for OnePlus 12")), "waiting was visible while the phone was not ready");
                        Check.Equal(0, window.OwnedWindows.Count, "waiting never asks for a redundant phone prompt");
                        // Wait did not fail and no new pairing happened: the saved paired peer was reused.
                        Check.Equal(Pin, GetField(window, "_activePeerPin") as string, "receive pins the saved phone");

                        // Decline the offer: fails closed, no save, cleanup.
                        Click(Ui<Button>(window, "OfferDeclineButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && StatusTitle(window) == "Offer declined"; }, 8000),
                            "declined offer ends closed; title=" + StatusTitle(window) + " detail=" + StatusDetail(window));
                        Pump(window);
                        Check.Contains("nothing was saved", StatusDetail(window), "decline explains nothing saved");
                        Check.False(File.Exists(Path.Combine(dest, "movie.bin")), "declined offer saved nothing");
                        string captured = capture.ReadAll();
                        Check.Contains("--require-peer-ip\u001f192.168.49.1", captured, "waited receiver still enforced exact peer IP");
                        Check.Contains("--confirm-offer", captured, "offer approval stayed enforced");
                        Check.True(GetField(window, "_directSend") == null && GetField(window, "_directSendCancel") == null, "fields cleared after declined receive");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void DirectReceiveCancelAndTimeoutFlow()
        {
            using (TempDir temp = new TempDir("wpf-direct-cancel"))
            {
                string downloads = Path.Combine(temp.Path, "Downloads");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                SeedPhone(paths, "OnePlus 12", Pin, "192.168.1.77");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    // Bounded timeout: phone never becomes ready; no engine starts and status explains the timeout.
                    MainWindow timeoutWindow = OpenWindow(paths, SelfExe(), 920, 740);
                    try
                    {
                        timeoutWindow.DefaultDownloadsRootOverride = downloads;
                        timeoutWindow.DirectReadyTimeoutSecondsOverride = 0.18;
                        timeoutWindow.DirectReadyRetryDelayMsOverride = 20;
                        timeoutWindow.DirectConnectAttemptSecondsOverride = 1;
                        int attempts = 0;
                        timeoutWindow.DirectPeerScanOverride = delegate(bool pairedOnly, CancellationToken token)
                        {
                            return Task.FromResult(new DirectPeerScan
                            {
                                Paired = new MainWindow.DirectReviewPeer[] { new MainWindow.DirectReviewPeer { Id = "WiFiDirect#AA", Name = "OnePlus 12", IsPaired = true, CanPair = true } }
                            });
                        };
                        timeoutWindow.DirectConnectOverride = delegate(MainWindow.DirectReviewPeer peer, bool alreadyPaired, OperationKind kind, string pin, string destination, CancellationToken token)
                        {
                            attempts++;
                            throw new IOException("Windows could not open a Direct link to the selected phone.");
                        };
                        timeoutWindow.SelectMode(OperationKind.Receive);
                        Pump(timeoutWindow);
                        // Selecting Direct auto-starts: with paired peer it enters the bounded wait and times out cleanly.
                        SelectRadio(timeoutWindow, "DirectTransportButton");
                        Check.True(WaitFor(timeoutWindow, delegate { return !timeoutWindow.IsBusy && attempts >= 1; }, 5000), "bounded wait finished and stopped retrying; t=" + StatusTitle(timeoutWindow));
                        Pump(timeoutWindow);
                        Check.Contains("Timed out waiting for OnePlus 12", StatusDetail(timeoutWindow), "timeout message names the phone and bounded wait");
                        Check.NotContains("LAN was used", StatusDetail(timeoutWindow), "no LAN claim");
                        int attemptsAtTimeout = attempts;
                        Thread.Sleep(120);
                        Pump(timeoutWindow);
                        Check.Equal(attemptsAtTimeout, attempts, "retries stop at the bound");
                        Check.False(File.Exists(capture.ReadAll().Contains("args=") ? capture.Path : Path.Combine(temp.Path, "never-created")), "timeout started no engine");
                        Check.False(capture.ReadAll().Contains("args="), "bounded timeout never invoked ftx.exe");
                        Check.True(GetField(timeoutWindow, "_directSend") == null && GetField(timeoutWindow, "_directSendCancel") == null, "timeout cleaned up Direct fields");
                    }
                    finally
                    {
                        timeoutWindow.Close();
                    }

                    // Cancel during the bounded wait: stops immediately, no engine and no further attempts.
                    MainWindow cancelWindow = OpenWindow(paths, SelfExe(), 920, 740);
                    try
                    {
                        cancelWindow.DefaultDownloadsRootOverride = downloads;
                        cancelWindow.DirectReadyTimeoutSecondsOverride = 20.0;
                        cancelWindow.DirectReadyRetryDelayMsOverride = 80;
                        cancelWindow.DirectConnectAttemptSecondsOverride = 5;
                        int attempts = 0;
                        cancelWindow.DirectPeerScanOverride = delegate(bool pairedOnly, CancellationToken token)
                        {
                            return Task.FromResult(new DirectPeerScan
                            {
                                Paired = new MainWindow.DirectReviewPeer[] { new MainWindow.DirectReviewPeer { Id = "WiFiDirect#AA", Name = "OnePlus 12", IsPaired = true, CanPair = true } }
                            });
                        };
                        cancelWindow.DirectConnectOverride = delegate(MainWindow.DirectReviewPeer peer, bool alreadyPaired, OperationKind kind, string pin, string destination, CancellationToken token)
                        {
                            attempts++;
                            throw new IOException("Windows could not open a Direct link to the selected phone.");
                        };
                        cancelWindow.SelectMode(OperationKind.Receive);
                        Pump(cancelWindow);
                        SelectRadio(cancelWindow, "DirectTransportButton");
                        Check.True(WaitFor(cancelWindow, delegate { return attempts >= 1 && cancelWindow.IsBusy && Ui<Button>(cancelWindow, "CancelButton").IsVisible; }, 4000),
                            "waiting Direct receive shows Cancel; title=" + StatusTitle(cancelWindow));
                        Check.Contains("Waiting for OnePlus 12", StatusDetail(cancelWindow), "waiting message visible");
                        Click(Ui<Button>(cancelWindow, "CancelButton"));
                        List<string> timeline = new List<string>();
                        Stopwatch cancelClock = Stopwatch.StartNew();
                        while (cancelClock.ElapsedMilliseconds < 5000)
                        {
                            cancelWindow.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                            cancelWindow.UpdateLayout();
                            string step = StatusTitle(cancelWindow) + "/" + (cancelWindow.IsBusy ? "busy" : "idle") + "/" + attempts;
                            if (timeline.Count == 0 || timeline[timeline.Count - 1] != step) timeline.Add(step);
                            if (!cancelWindow.IsBusy && StatusTitle(cancelWindow) == "Cancelled") break;
                            Thread.Sleep(8);
                        }
                        Check.True(!cancelWindow.IsBusy && StatusTitle(cancelWindow) == "Cancelled",
                            "Cancel stops the bounded wait promptly; timeline=" + string.Join(" > ", timeline.ToArray()) + " detail=" + StatusDetail(cancelWindow));
                        Pump(cancelWindow);
                        Check.Contains("No LAN fallback was attempted", StatusDetail(cancelWindow), "cancel explains no LAN fallback");
                        int stoppedAt = attempts;
                        Thread.Sleep(160);
                        Pump(cancelWindow);
                        Check.Equal(stoppedAt, attempts, "no Direct join attempts continue after Cancel");
                        Check.False(capture.ReadAll().Contains("args="), "cancel during wait started no engine");
                        Check.True(GetField(cancelWindow, "_directSend") == null && GetField(cancelWindow, "_directSendCancel") == null, "cancel cleaned up Direct fields");
                        Check.True(Ui<Button>(cancelWindow, "PrimaryButton").IsVisible, "named Receive button returns after cancel");
                    }
                    finally
                    {
                        cancelWindow.Close();
                    }
                }
            }
        }

        private static void DirectReceivePickerFlow()
        {
            using (TempDir temp = new TempDir("wpf-direct-recv-pick"))
            {
                string downloads = Path.Combine(temp.Path, "Downloads");
                string dest = Path.Combine(downloads, "FastShare");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                SeedPhone(paths, "OnePlus 12", Pin, "192.168.1.77");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-direct-full"))
                {
                    MainWindow window = OpenWindow(paths, SelfExe(), 920, 740);
                    try
                    {
                        window.DefaultDownloadsRootOverride = downloads;
                        window.DirectPeerScanOverride = delegate(bool pairedOnly, CancellationToken token)
                        {
                            if (pairedOnly)
                            {
                                // Paired listing does not contain an exact match; auto-start stays quiet and never scans Nearby itself.
                                return Task.FromResult(new DirectPeerScan
                                {
                                    Paired = new MainWindow.DirectReviewPeer[] { new MainWindow.DirectReviewPeer { Id = "WiFiDirect#AA", Name = "OnePlus 12 (work)", IsPaired = true, CanPair = true } }
                                });
                            }
                            return Task.FromResult(new DirectPeerScan
                            {
                                Nearby = new MainWindow.DirectReviewPeer[]
                                {
                                    new MainWindow.DirectReviewPeer { Id = "WiFiDirect#A1", Name = "OnePlus 12", IsPaired = false, CanPair = true },
                                    new MainWindow.DirectReviewPeer { Id = "WiFiDirect#B2", Name = "OnePlus 12", IsPaired = false, CanPair = true }
                                }
                            });
                        };
                        List<string> connected = new List<string>();
                        window.DirectConnectOverride = delegate(MainWindow.DirectReviewPeer peer, bool alreadyPaired, OperationKind kind, string pin, string destination, CancellationToken token)
                        {
                            connected.Add(peer.Id);
                            Check.Equal(OperationKind.Receive, kind, "connect for Receive");
                            return Task.FromResult(ReceiveLinkRequest(pin));
                        };
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        SelectRadio(window, "DirectTransportButton");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy; }, 3000), "auto-start without exact paired match stays quiet");
                        Check.Equal(0, connected.Count, "no silent peer choice for Receive");

                        string failure = null;
                        window.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(delegate
                        {
                            foreach (Window owned in window.OwnedWindows)
                            {
                                if (owned.Title != "Choose Wi-Fi Direct phone") continue;
                                try
                                {
                                    ListBox list = FindById<ListBox>(owned, "DirectPickerList");
                                    Button approve = FindById<Button>(owned, "DirectPickerApproveButton");
                                    Check.True(list != null && approve != null, "receive picker controls present");
                                    Check.Equal(2, list.Items.Count, "both candidate phones listed");
                                    list.SelectedIndex = 0;
                                    Click(approve);
                                }
                                catch (Exception error) { failure = error.Message; }
                                break;
                            }
                        }));
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return Ui<Grid>(window, "OfferOverlay").Visibility == Visibility.Visible; }, 10000),
                            "receive picker joined chosen phone and reached offer; title=" + StatusTitle(window) + " detail=" + StatusDetail(window) + " failure=" + failure);
                        if (failure != null) throw new Exception("Receive picker failed: " + failure);
                        Check.SequenceEqual(new string[] { "WiFiDirect#A1" }, connected.ToArray(), "explicit receive picker choice used");
                        Check.Equal(0, window.OwnedWindows.Count, "picker closed after explicit choice");
                        Check.Equal("Accept file from OnePlus 12?", Ui<TextBlock>(window, "OfferTitleText").Text, "offer still names saved sender from pin");
                        Click(Ui<Button>(window, "OfferDeclineButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && StatusTitle(window) == "Offer declined"; }, 8000), "decline completes");
                        string captured = capture.ReadAll();
                        Check.Contains("--require-peer-ip\u001f192.168.49.1", captured, "receiver exact peer guard present after picker");
                        Check.Contains("--out\u001f" + Path.GetFullPath(dest), captured, "default destination kept");
                        Check.NotContains(":9440", captured, "no LAN fallback in Direct receive");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void OpenMoreOptions(MainWindow window)
        {
            ToggleButton toggle = Ui<ToggleButton>(window, "MoreOptionsToggleButton");
            if (toggle.IsChecked != true) toggle.IsChecked = true;
            Pump(window);
        }

        private static void CollapseMoreOptions(MainWindow window)
        {
            ToggleButton toggle = Ui<ToggleButton>(window, "MoreOptionsToggleButton");
            if (toggle.IsChecked == true) toggle.IsChecked = false;
            Pump(window);
        }
    }
}
