using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using FastShare.WiFiDirect.Windows.Host;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.WiFiDirect.Windows.Host.Tests
{
    public static class PassiveMonitorTests
    {
        private sealed class FakeAssociationProvider : IPassiveAssociationProvider
        {
            public bool? Value;
            public bool Throw;
            public bool? Observe()
            {
                if (Throw) throw new InvalidOperationException("association provider failure");
                return Value;
            }
        }

        private sealed class ScriptedForegroundSnapshots : IForegroundSnapshotProvider
        {
            public readonly Queue<ForegroundEvidenceSnapshot> Snapshots = new Queue<ForegroundEvidenceSnapshot>();
            public int Calls;
            public PassiveForegroundSelection LastSelection;
            public bool Throw;

            public ForegroundEvidenceSnapshot Capture(PassiveForegroundSelection selection)
            {
                Calls++;
                LastSelection = selection;
                if (Throw) throw new InvalidOperationException("foreground snapshot failure");
                return Snapshots.Count > 0 ? Snapshots.Dequeue() : null;
            }
        }

        private sealed class ScriptedAssociationSnapshots : IWindowsAssociationSnapshotSource
        {
            public readonly Queue<WindowsAssociationSnapshot> Snapshots = new Queue<WindowsAssociationSnapshot>();
            public int Calls;
            public int DisposeCalls;

            public WindowsAssociationSnapshot Capture()
            {
                Calls++;
                return Snapshots.Count > 0 ? Snapshots.Dequeue() : null;
            }

            public void Dispose()
            {
                DisposeCalls++;
            }
        }

        private sealed class BlockingLineReader : TextReader
        {
            private readonly object _gate = new object();
            private readonly Queue<string> _lines;
            private readonly ManualResetEventSlim _release;
            public volatile bool Blocked;

            public BlockingLineReader(IEnumerable<string> lines, ManualResetEventSlim release)
            {
                _lines = new Queue<string>(lines);
                _release = release;
            }

            public override string ReadLine()
            {
                lock (_gate)
                {
                    if (_lines.Count > 0) return _lines.Dequeue();
                }
                Blocked = true;
                _release.Wait();
                lock (_gate)
                {
                    return _lines.Count > 0 ? _lines.Dequeue() : null;
                }
            }
        }

        private static PassiveRawObservation AllHealthy()
        {
            return new PassiveRawObservation { Wifi = true, Vpn = true, Routes = true, Foreground = true, Tcp = true };
        }

        private static FakeAssociationProvider TrustedAssociation()
        {
            return new FakeAssociationProvider { Value = true };
        }

        private static PassiveForegroundSelection KnownForegroundSelection(uint pid)
        {
            PassiveForegroundSelection selection;
            H.True(PassiveForegroundSelection.TryCreateKnown(pid, out selection), "known ready app selection");
            return selection;
        }

        private static ForegroundEvidenceSnapshot ValidForegroundSnapshot(uint pid, string knownPath, long creation, long now)
        {
            return new ForegroundEvidenceSnapshot
            {
                ProcessStatus = ForegroundQueryStatus.Complete,
                ProcessExists = true,
                ProcessActive = true,
                ImagePath = knownPath,
                CreationTimeFileTime = creation,
                NowFileTime = now,
                IdentityStable = true,
                WindowStatus = ForegroundQueryStatus.Complete,
                ForegroundWindowExists = true,
                ForegroundWindowValid = true,
                ForegroundWindowProcessId = pid,
                ForegroundWindowVisible = true,
                ForegroundWindowMinimized = false,
                ForegroundWindowTopLevel = true,
                OwnedVisibleUnminimizedTopLevelWindowCount = 1
            };
        }

        private static WindowsAssociationSnapshot CompleteAssociation(int connectedCount, bool validInfrastructure, string token)
        {
            return new WindowsAssociationSnapshot
            {
                Status = WindowsAssociationQueryStatus.Complete,
                ConnectedStationCount = connectedCount,
                ValidInfrastructureState = validInfrastructure,
                OpaqueAssociationToken = token
            };
        }

        private static bool WaitUntil(Func<bool> condition, int milliseconds)
        {
            Stopwatch sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < milliseconds)
            {
                if (condition()) return true;
                Thread.Sleep(1);
            }
            return condition();
        }

        [HostTest]
        public static void PassiveSampleSchemaHealthAndReasonMatrix()
        {
            MockPassiveSignalSource source = new MockPassiveSignalSource();
            double mono = 1000.0;
            long tick = 123456;
            source.Handler = delegate
            {
                mono += 37.0;
                return AllHealthy();
            };
            PassiveSample sample = PassiveSampleCollector.Collect(
                1, source, TrustedAssociation(), delegate { return tick; }, delegate { return mono; });

            H.Equal(1, sample.Version, "schema version");
            H.Equal("windows", sample.Endpoint, "endpoint");
            H.Equal(1, sample.Seq, "seq");
            H.Equal(123456L, sample.SampledMs, "sampled_ms from tick provider");
            H.Equal(37, sample.ElapsedMs, "elapsed_ms collection duration");
            H.Equal(true, sample.Healthy, "all checks true with trusted association");
            H.Equal("ok", sample.Reason, "healthy reason");
            H.Equal(true, sample.Checks.Wifi, "wifi check");
            H.Equal(true, sample.Checks.Vpn, "vpn check");
            H.Equal(true, sample.Checks.Routes, "routes check");
            H.Equal(true, sample.Checks.Foreground, "foreground check");
            H.Equal(true, sample.Checks.Tcp, "tcp check");
            H.Equal(true, sample.Checks.Association, "association from trusted provider only");

            string json = PassiveJson.Serialize(sample);
            H.False(json.Contains("\n") || json.Contains("\r"), "one compact JSON line");
            Dictionary<string, object> parsed;
            string error;
            H.True(MiniJson.TryParseObject(json, out parsed, out error), "sample JSON parses");
            string[] topKeys = { "version", "endpoint", "seq", "sampled_ms", "elapsed_ms", "healthy", "reason", "checks" };
            H.Equal(topKeys.Length, parsed.Count, "exact top-level schema keys");
            foreach (string key in topKeys) H.True(parsed.ContainsKey(key), "sample key " + key);
            H.Equal(1L, parsed["version"], "parsed version");
            H.Equal("windows", parsed["endpoint"], "parsed endpoint");
            H.Equal(123456L, parsed["sampled_ms"], "parsed sampled_ms");
            H.Equal(37L, parsed["elapsed_ms"], "parsed elapsed_ms");
            H.Equal(true, parsed["healthy"], "parsed healthy");
            H.Equal("ok", parsed["reason"], "parsed reason");
            Dictionary<string, object> checks = (Dictionary<string, object>)parsed["checks"];
            string[] checkKeys = { "wifi", "vpn", "routes", "foreground", "tcp", "association" };
            H.Equal(checkKeys.Length, checks.Count, "exact checks keys");
            foreach (string key in checkKeys) H.True(checks.ContainsKey(key), "checks key " + key);
            H.Equal(true, checks["association"], "association true in JSON only from trusted provider");

            string[] names = { "wifi", "vpn", "routes", "foreground", "tcp" };
            string[] unknownReasons = { "wifi_unknown", "vpn_unknown", "routes_unknown", "foreground_unknown", "tcp_unknown" };
            string[] falseReasons = { "wifi_disconnected", "vpn_inactive", "routes_missing", "foreground_lost", "tcp_lost" };
            for (int ni = 0; ni < names.Length; ni++)
            {
                string name = names[ni];
                PassiveRawObservation raw = AllHealthy();
                typeof(PassiveRawObservation).GetField(char.ToUpperInvariant(name[0]) + name.Substring(1)).SetValue(raw, null);
                source.Handler = delegate { return raw; };
                PassiveSample unknown = PassiveSampleCollector.Collect(1, source, TrustedAssociation(), delegate { return 1L; }, delegate { mono += 1.0; return mono; });
                H.Equal(false, unknown.Healthy, name + " unknown unhealthy");
                H.Equal(unknownReasons[ni], unknown.Reason, name + " unknown reason");
                H.True(PassiveReasonCodes.IsFixed(unknown.Reason), name + " unknown fixed code");

                raw = AllHealthy();
                typeof(PassiveRawObservation).GetField(char.ToUpperInvariant(name[0]) + name.Substring(1)).SetValue(raw, false);
                source.Handler = delegate { return raw; };
                PassiveSample down = PassiveSampleCollector.Collect(1, source, TrustedAssociation(), delegate { return 1L; }, delegate { mono += 1.0; return mono; });
                H.Equal(false, down.Healthy, name + " down unhealthy");
                H.Equal(falseReasons[ni], down.Reason, name + " down reason");
                H.True(PassiveReasonCodes.IsFixed(down.Reason), name + " down fixed code");
            }

            // No trusted provider: association stays JSON null and is never inferred
            // from Wi-Fi, routes, VPN, foreground or TCP.
            source.Handler = delegate { return AllHealthy(); };
            mono = 1000.0;
            PassiveSample noProvider = PassiveSampleCollector.Collect(
                1, source, null, delegate { return 1L; }, delegate { mono += 15.0; return mono; });
            H.Equal(null, noProvider.Checks.Association, "association null with no provider");
            H.Equal(false, noProvider.Healthy, "null association is not healthy");
            H.Equal("association_unknown", noProvider.Reason, "null association reason");
            H.True(noProvider.Checks.Wifi == true && noProvider.Checks.Vpn == true && noProvider.Checks.Routes == true
                && noProvider.Checks.Foreground == true && noProvider.Checks.Tcp == true, "association never inferred from other checks");
            Dictionary<string, object> noProviderJson;
            H.True(MiniJson.TryParseObject(PassiveJson.Serialize(noProvider), out noProviderJson, out error), "no-provider JSON parses");
            H.Equal(null, ((Dictionary<string, object>)noProviderJson["checks"])["association"], "association null in JSON");

            PassiveSample associationDown = PassiveSampleCollector.Collect(
                1, source, new FakeAssociationProvider { Value = false }, delegate { return 1L; }, delegate { mono += 15.0; return mono; });
            H.Equal(false, associationDown.Healthy, "association false unhealthy");
            H.Equal("association_lost", associationDown.Reason, "association false reason");

            source.Handler = delegate { throw new InvalidOperationException("raw source failure"); };
            PassiveSample thrown = PassiveSampleCollector.Collect(1, source, TrustedAssociation(), delegate { return 1L; }, delegate { mono += 10.0; return mono; });
            H.Equal(false, thrown.Healthy, "source throw fails closed");
            H.Equal("wifi_unknown", thrown.Reason, "source throw fixed unknown reason");
            H.Equal(null, thrown.Checks.Wifi, "source throw wifi null");
            H.Equal(null, thrown.Checks.Vpn, "source throw vpn null");
            H.Equal(null, thrown.Checks.Routes, "source throw routes null");
            H.Equal(null, thrown.Checks.Foreground, "source throw foreground null");
            H.Equal(null, thrown.Checks.Tcp, "source throw tcp null");

            source.Handler = delegate { return AllHealthy(); };
            PassiveSample providerThrow = PassiveSampleCollector.Collect(
                1, source, new FakeAssociationProvider { Throw = true }, delegate { return 1L; }, delegate { mono += 10.0; return mono; });
            H.Equal(false, providerThrow.Healthy, "association provider failure unhealthy");
            H.Equal("association_unknown", providerThrow.Reason, "provider failure reason");
            H.Equal(null, providerThrow.Checks.Association, "provider failure leaves association null");

            // Collection duration >100ms is a probe_timeout regardless of check values.
            mono = 1000.0;
            source.Handler = delegate { mono += 150.0; return AllHealthy(); };
            PassiveSample slow = PassiveSampleCollector.Collect(
                1, source, TrustedAssociation(), delegate { return 1L; }, delegate { return mono; });
            H.Equal(150, slow.ElapsedMs, "slow elapsed recorded");
            H.Equal(false, slow.Healthy, "slow collection unhealthy");
            H.Equal("probe_timeout", slow.Reason, "slow collection fixed reason");
            H.True(slow.Checks.Wifi == true && slow.Checks.Association == true, "slow sample still reports observed checks");
        }

        [HostTest]
        public static void PassiveReasonCodesMatchSharedFixedVocabulary()
        {
            string[] expected =
            {
                "ok", "wifi_unavailable", "wifi_disconnected", "wifi_unknown", "wifi_error",
                "vpn_inactive", "vpn_unknown", "vpn_error",
                "routes_missing", "routes_changed", "routes_unknown", "routes_error",
                "foreground_lost", "foreground_unknown",
                "worker_inactive", "worker_unknown",
                "association_lost", "association_unknown", "association_changed",
                "permission_missing", "permission_unknown",
                "thermal_high", "thermal_unknown", "mobile_growth", "mobile_unknown",
                "tcp_lost", "tcp_unknown", "probe_failed", "probe_timeout", "unsupported", "internal_error"
            };
            H.Equal(expected.Length, PassiveReasonCodes.All.Length, "fixed reason vocabulary size");
            for (int i = 0; i < expected.Length; i++)
            {
                H.Equal(expected[i], PassiveReasonCodes.All[i], "fixed reason code " + expected[i]);
                H.True(PassiveReasonCodes.IsFixed(expected[i]), "fixed membership " + expected[i]);
            }
            H.False(PassiveReasonCodes.IsFixed("wifi_down"), "old non-shared reason not emitted");
            H.False(PassiveReasonCodes.IsFixed("wifi_unknown2"), "unknown code not fixed");
        }

        [HostTest]
        public static void PassiveCommandLineAndNativeSourceConstraints()
        {
            int samples;
            int interval;
            H.True(PassiveCommandLine.TryParse(new[] { "--samples", "5", "--interval-ms", "50" }, out samples, out interval), "space args");
            H.Equal(5, samples, "samples");
            H.Equal(50, interval, "interval");
            H.True(PassiveCommandLine.TryParse(new[] { "--interval-ms=125", "--samples=2" }, out samples, out interval), "equals/reversed args");
            H.Equal(2, samples, "equals samples");
            H.Equal(125, interval, "equals interval");
            H.True(PassiveCommandLine.TryParse(new[] { "--samples", "10000000", "--interval-ms", "1000" }, out samples, out interval), "maximum CLI bounds accepted");
            H.Equal(10000000, samples, "max samples");
            H.Equal(1000, interval, "max interval");
            string[][] bad =
            {
                null, new string[0], new[] { "--samples", "1" }, new[] { "--interval-ms", "50" },
                new[] { "--samples", "0", "--interval-ms", "50" },
                new[] { "--samples", "10000001", "--interval-ms", "50" },
                new[] { "--samples", "1", "--interval-ms", "0" },
                new[] { "--samples", "1", "--interval-ms", "1001" },
                new[] { "--samples", "1", "--interval-ms", "50", "--samples", "2" },
                new[] { "--samples", "1", "--interval-ms", "50", "--extra", "1" },
                new[] { "--samples", "x", "--interval-ms", "50" },
                new[] { "--samples", "-1", "--interval-ms", "50" }
            };
            foreach (string[] args in bad)
            {
                H.False(PassiveCommandLine.TryParse(args, out samples, out interval), "invalid CLI args rejected");
            }

            PassiveForegroundSelection foreground;
            H.True(PassiveCommandLine.TryParse(
                new[] { "--samples", "2", "--interval-ms", "50" },
                out samples, out interval, out foreground), "default CLI selection parses");
            H.Equal(null, foreground, "default no trusted selection is unknown, never guessed");
            string knownReadyPath = PassiveForegroundSelection.KnownWorkspaceReadyAppPath();
            H.True(PassiveCommandLine.TryParse(
                new[] { "--samples", "2", "--interval-ms", "50", "--foreground-pid", "4242", "--foreground-app-path", knownReadyPath },
                out samples, out interval, out foreground), "explicit foreground selection parses");
            H.True(foreground != null, "explicit selection retained");
            H.Equal(4242u, foreground.ProcessId, "explicit selected pid");
            H.Equal(knownReadyPath, foreground.ImagePath, "exact known workspace ready app path");
            H.True(PassiveCommandLine.TryParse(
                new[] { "--foreground-app-path=" + knownReadyPath, "--foreground-pid=7", "--samples=1", "--interval-ms=1000" },
                out samples, out interval, out foreground), "equals form explicit foreground selection parses");
            H.Equal(7u, foreground.ProcessId, "equals selected pid");
            string[][] badForeground =
            {
                new[] { "--samples", "1", "--interval-ms", "50", "--foreground-pid", "4242" },
                new[] { "--samples", "1", "--interval-ms", "50", "--foreground-app-path", knownReadyPath },
                new[] { "--samples", "1", "--interval-ms", "50", "--foreground-pid", "0", "--foreground-app-path", knownReadyPath },
                new[] { "--samples", "1", "--interval-ms", "50", "--foreground-pid", "-1", "--foreground-app-path", knownReadyPath },
                new[] { "--samples", "1", "--interval-ms", "50", "--foreground-pid", "x", "--foreground-app-path", knownReadyPath },
                new[] { "--samples", "1", "--interval-ms", "50", "--foreground-pid", "4242", "--foreground-pid", "4243", "--foreground-app-path", knownReadyPath },
                new[] { "--samples", "1", "--interval-ms", "50", "--foreground-pid", "4242", "--foreground-app-path", knownReadyPath, "--foreground-app-path", knownReadyPath },
                new[] { "--samples", "1", "--interval-ms", "50", "--foreground-pid", "4242", "--foreground-app-path", Path.Combine(Path.GetDirectoryName(knownReadyPath), "..", "bin", "FastShare.exe") },
                new[] { "--samples", "1", "--interval-ms", "50", "--foreground-pid", "4242", "--foreground-app-path", "apps\\windows\\ready\\FastShare.exe" }
            };
            foreach (string[] args in badForeground)
            {
                H.False(PassiveCommandLine.TryParse(args, out samples, out interval, out foreground), "invalid foreground selection rejected");
            }

            H.Equal(null, NativeWindowsPassiveSource.ValidateAbiLayout(), "native passive ABI constants");

            string root = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."));
            string passiveDir = Path.Combine(root, "src", "passive");
            string[] passiveSourcePaths = Directory.GetFiles(passiveDir, "*.cs");
            Array.Sort(passiveSourcePaths, StringComparer.Ordinal);
            string native = File.ReadAllText(Path.Combine(passiveDir, "NativeWindowsPassiveSource.cs"));
            string program = File.ReadAllText(Path.Combine(passiveDir, "PassiveProgram.cs"));
            string models = File.ReadAllText(Path.Combine(passiveDir, "PassiveModels.cs"));
            string foregroundSource = File.ReadAllText(Path.Combine(passiveDir, "ForegroundOwnership.cs"));
            string associationSource = File.ReadAllText(Path.Combine(passiveDir, "WindowsAssociation.cs"));
            System.Text.StringBuilder passiveAll = new System.Text.StringBuilder();
            foreach (string sourcePath in passiveSourcePaths)
            {
                passiveAll.Append(File.ReadAllText(sourcePath)).Append('\n');
            }
            string all = passiveAll.ToString();
            H.True(all.Contains(foregroundSource), "foreground ownership source included in passive constraints");
            H.True(all.Contains(associationSource), "association source included in passive constraints");

            string[] required =
            {
                "WlanOpenHandle", "WlanCloseHandle", "WlanEnumInterfaces", "WlanQueryInterface",
                "WlanFreeMemory", "IsAllowedOpcode", "AllowedInterfaceStateOpcode", "AllowedChannelNumberOpcode",
                "AllowedRealtimeQualityOpcode", "GetAdaptersAddresses", "GetBestRoute2", "GetExtendedTcpTable",
                "GetForegroundWindow", "GetWindowThreadProcessId", "GetCurrentProcessId", "GetTickCount64",
                "PassiveSampleCollector", "PassiveReasonCodes",
                "PassiveForegroundSelection", "ForegroundOwnershipTracker", "KnownWorkspaceReadyAppPath",
                "PROCESS_QUERY_LIMITED_INFORMATION", "OpenProcess", "QueryFullProcessImageNameW",
                "GetProcessTimes", "GetExitCodeProcess", "IsWindowVisible", "IsIconic", "GetAncestor",
                "EnumWindows", "CreationTimeFileTime", "OwnedVisibleUnminimizedTopLevelWindowCount",
                "NativeWindowsAssociationProvider", "WindowsAssociationSnapshot", "IWindowsAssociationSnapshotSource",
                "CurrentConnectionOpcode = 7", "Dot11BssTypeInfrastructure", "ConnectionAttributesMinBytes",
                "ComputeAssociationToken", "HMACSHA256", "RandomNumberGenerator", "OpaqueAssociationToken"
            };
            foreach (string token in required) H.True(all.Contains(token), "native required token " + token);
            string[] forbidden =
            {
                "WlanScan", "WlanGetAvailableNetworkList", "WlanGetNetworkBssList", "WlanSetInterface",
                "WlanSetAutoConfigParameter", "WlanRegisterNotification", "WlanConnect", "WlanDisconnect",
                "WlanDeleteProfile", "WlanSetProfile", "WlanIhvControl", "wlan_intf_opcode_current_connection",
                "Windows.Devices", "WiFiDirectDevice", "WiFiDirectAdvertisement", "new Socket", "TcpClient",
                "ConnectAsync", "PairAsync", "UnpairAsync", "Console.WriteLine",
                "SetForegroundWindow", "ShowWindow", "SetWindowPos", "BringWindowToTop", "SwitchToThisWindow",
                "SetActiveWindow", "SetFocus", "AttachThreadInput", "AllowSetForegroundWindow",
                "LockSetForegroundWindow", "SendInput", "keybd_event", "mouse_event", "PostMessage",
                "SendMessage", "SetWindowLong", "PROCESS_TERMINATE", "PROCESS_VM_READ", "PROCESS_VM_WRITE",
                "PROCESS_CREATE_PROCESS", "PROCESS_DUP_HANDLE"
            };
            foreach (string token in forbidden) H.False(all.Contains(token), "native forbidden token " + token);
            H.True(foregroundSource.Contains("if (_selection == null) return null;"), "default no selection fails unknown");
            H.True(native.Contains("if (!IsAllowedOpcode(opcode)) return false;"), "opcode allow-list gate present");
            H.True(native.Contains("AllowedInterfaceStateOpcode = 6"), "interface state opcode 6 only");
            H.True(native.Contains("AllowedChannelNumberOpcode = 8"), "channel opcode 8 only");
            H.True(native.Contains("AllowedRealtimeQualityOpcode = 19"), "realtime quality opcode 19 only");
            H.True(native.Contains("QueryAllowedWlan(interfaceGuid, AllowedInterfaceStateOpcode"), "opcode 6 queried via gate");
            H.True(native.Contains("QueryAllowedWlan(interfaceGuid, AllowedChannelNumberOpcode"), "opcode 8 queried via gate");
            H.True(native.Contains("QueryAllowedWlan(interfaceGuid, AllowedRealtimeQualityOpcode"), "opcode 19 queried via gate");
            H.False(native.Contains("NativeWindowsAssociationProvider"), "default passive source has no association provider");
            H.False(native.Contains("CurrentConnectionOpcode"), "default passive source has no opcode 7 constant");
            H.False(native.Contains("WindowsAssociation"), "default passive source has no association code");
            H.True(program.Contains("verifyAssociation ? new NativeWindowsAssociationProvider() : null"), "association provider constructed only when explicitly opted in");
            H.True(program.Contains("RunBaselineGate("), "verified baseline uses diagnostic terminal-sample gate");
            H.True(program.Contains("if (baselineExit != 0) return baselineExit;"), "baseline failure propagates nonzero exit");
            H.False(program.Contains("if (!source.WarmupPersistentControls(lab ? 120 : 8, null)) return 1;"), "warmup failure no longer exits silently without terminal sample");
            H.True(program.Contains("PassiveSampleCollector.Collect(\n                            seq, source, associationProvider"), "association provider passed only from opt-in path");
            H.True(associationSource.Contains("CurrentConnectionOpcode = 7"), "separate association provider uses only current connection opcode 7");
            H.True(associationSource.Contains("WlanQueryInterface("), "association provider calls public WLAN query");
            H.False(associationSource.Contains("ucSSID"), "association source never reads SSID bytes");
            H.False(associationSource.Contains("strProfileName"), "association source never reads profile name");
            H.False(associationSource.Contains("dot11Ssid"), "association source never names SSID field");
            H.False(associationSource.Contains("Console."), "association source never logs");
            H.False(associationSource.Contains("System.IO"), "association source never writes files");
            H.False(associationSource.Contains("Serialize"), "association source never serializes identifiers");
        }

        [HostTest]
        public static void ForegroundSelectionRequiresExplicitPidAndExactKnownWorkspaceReadyPath()
        {
            string known = PassiveForegroundSelection.KnownWorkspaceReadyAppPath();
            H.True(Path.IsPathRooted(known), "known ready app path is absolute");
            H.True(known.EndsWith(Path.Combine("apps", "windows", "ready", "FastShare.exe"), StringComparison.OrdinalIgnoreCase), "known workspace ready app path");
            H.Equal("FastShare.exe", Path.GetFileName(known), "known ready app filename");

            PassiveForegroundSelection selection;
            H.False(PassiveForegroundSelection.TryCreate(0, known, out selection), "pid zero rejected");
            H.False(PassiveForegroundSelection.TryCreate(42, null, out selection), "null path rejected");
            H.False(PassiveForegroundSelection.TryCreate(42, "   ", out selection), "blank path rejected");
            H.False(PassiveForegroundSelection.TryCreate(42, "apps\\windows\\ready\\FastShare.exe", out selection), "relative path rejected");
            string wrongBin = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(known), "..", "bin", "FastShare.exe"));
            H.False(PassiveForegroundSelection.TryCreate(42, wrongBin, out selection), "non-ready workspace FastShare.exe rejected");
            string wrongTemp = Path.Combine(Path.GetTempPath(), "FastShare.exe");
            H.False(PassiveForegroundSelection.TryCreate(42, wrongTemp, out selection), "arbitrary FastShare.exe path rejected");

            H.True(PassiveForegroundSelection.TryCreateKnown(4242, out selection), "explicit known selection accepted");
            H.Equal(4242u, selection.ProcessId, "selected pid retained");
            H.Equal(known, selection.ImagePath, "selected path is exact known ready path");
            H.True(PassiveForegroundSelection.TryCreate(4242, known, out selection), "explicit known path accepted");
            H.True(PassiveForegroundSelection.TryCreate(4242, known.ToUpperInvariant(), out selection), "case-insensitive Windows exact path accepted");
            H.Equal(known, selection.ImagePath, "canonical known path stored");
        }

        [HostTest]
        public static void ForegroundOwnershipDefaultUnknownAndWindowOwnershipRecheckedEverySample()
        {
            string known = PassiveForegroundSelection.KnownWorkspaceReadyAppPath();
            uint pid = 4242;
            ScriptedForegroundSnapshots provider = new ScriptedForegroundSnapshots();
            ForegroundOwnershipTracker unspecified = new ForegroundOwnershipTracker(null, provider);
            bool? defaultResult = unspecified.Observe();
            H.True(!defaultResult.HasValue, "default no selection is unknown");
            H.Equal(0, provider.Calls, "default selection never probes native foreground");
            H.Equal(null, provider.LastSelection, "default selection has no trusted selection");

            PassiveForegroundSelection selection = KnownForegroundSelection(pid);
            ForegroundOwnershipTracker tracker = new ForegroundOwnershipTracker(selection, provider);

            provider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            H.True(tracker.Observe() == true, "valid foreground ownership true");

            ForegroundEvidenceSnapshot other = ValidForegroundSnapshot(pid, known, 1000, 5000);
            other.ForegroundWindowProcessId = pid + 1;
            provider.Snapshots.Enqueue(other);
            H.True(tracker.Observe() == false, "other foreground process false");

            ForegroundEvidenceSnapshot hidden = ValidForegroundSnapshot(pid, known, 1000, 5000);
            hidden.ForegroundWindowVisible = false;
            provider.Snapshots.Enqueue(hidden);
            H.True(tracker.Observe() == false, "hidden foreground window false");

            ForegroundEvidenceSnapshot minimized = ValidForegroundSnapshot(pid, known, 1000, 5000);
            minimized.ForegroundWindowMinimized = true;
            provider.Snapshots.Enqueue(minimized);
            H.True(tracker.Observe() == false, "minimized foreground window false");

            ForegroundEvidenceSnapshot child = ValidForegroundSnapshot(pid, known, 1000, 5000);
            child.ForegroundWindowTopLevel = false;
            provider.Snapshots.Enqueue(child);
            H.True(tracker.Observe() == false, "non-top-level foreground window false");

            ForegroundEvidenceSnapshot noForeground = ValidForegroundSnapshot(pid, known, 1000, 5000);
            noForeground.ForegroundWindowExists = false;
            provider.Snapshots.Enqueue(noForeground);
            H.True(tracker.Observe() == false, "absent foreground window false");

            ForegroundEvidenceSnapshot invalidForeground = ValidForegroundSnapshot(pid, known, 1000, 5000);
            invalidForeground.ForegroundWindowValid = false;
            provider.Snapshots.Enqueue(invalidForeground);
            H.True(tracker.Observe() == false, "invalid foreground window false");

            ForegroundEvidenceSnapshot noOwnedWindow = ValidForegroundSnapshot(pid, known, 1000, 5000);
            noOwnedWindow.OwnedVisibleUnminimizedTopLevelWindowCount = 0;
            provider.Snapshots.Enqueue(noOwnedWindow);
            H.True(tracker.Observe() == false, "no visible unminimized top-level owned window false");

            ForegroundEvidenceSnapshot ambiguousWindows = ValidForegroundSnapshot(pid, known, 1000, 5000);
            ambiguousWindows.OwnedVisibleUnminimizedTopLevelWindowCount = 2;
            provider.Snapshots.Enqueue(ambiguousWindows);
            H.True(!tracker.Observe().HasValue, "multiple owned visible top-level windows ambiguous unknown");

            ForegroundEvidenceSnapshot zeroOwner = ValidForegroundSnapshot(pid, known, 1000, 5000);
            zeroOwner.ForegroundWindowProcessId = 0;
            provider.Snapshots.Enqueue(zeroOwner);
            H.True(!tracker.Observe().HasValue, "zero foreground owner unknown");

            ForegroundEvidenceSnapshot inaccessibleWindow = ValidForegroundSnapshot(pid, known, 1000, 5000);
            inaccessibleWindow.WindowStatus = ForegroundQueryStatus.AccessDenied;
            provider.Snapshots.Enqueue(inaccessibleWindow);
            H.True(!tracker.Observe().HasValue, "inaccessible window query unknown");

            provider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            H.True(tracker.Observe() == true, "valid ownership rechecked true after window failures");
            H.Equal(12, provider.Calls, "every sample captured a fresh foreground snapshot");
            H.True(ReferenceEquals(selection, provider.LastSelection), "tracker passes explicit selection on each sample");
        }

        [HostTest]
        public static void ForegroundOwnershipFailsClosedOnReusedInaccessibleAmbiguousAndMissingPid()
        {
            string known = PassiveForegroundSelection.KnownWorkspaceReadyAppPath();
            string otherPath = Path.Combine(Path.GetTempPath(), "Other.exe");
            uint pid = 5150;

            // First observation absent: fail false and never accept a later process
            // that reuses the same PID.
            ScriptedForegroundSnapshots missingProvider = new ScriptedForegroundSnapshots();
            ForegroundEvidenceSnapshot missing = ValidForegroundSnapshot(pid, known, 1000, 5000);
            missing.ProcessExists = false;
            missingProvider.Snapshots.Enqueue(missing);
            missingProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            ForegroundOwnershipTracker missingTracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), missingProvider);
            H.True(missingTracker.Observe() == false, "absent selected pid false");
            H.True(!missingTracker.Observe().HasValue, "later appearance after absent binding rejected");
            H.Equal(1, missingProvider.Calls, "rejected binding fails before sampling later snapshot");

            // First observation inaccessible/ambiguous/wrong path/invalid start/unstable/throw.
            ForegroundQueryStatus[] badStatuses = { ForegroundQueryStatus.AccessDenied, ForegroundQueryStatus.Ambiguous, ForegroundQueryStatus.Failed };
            string[] statusNames = { "inaccessible", "ambiguous", "failed" };
            for (int i = 0; i < badStatuses.Length; i++)
            {
                ScriptedForegroundSnapshots provider = new ScriptedForegroundSnapshots();
                ForegroundEvidenceSnapshot bad = ValidForegroundSnapshot(pid, known, 1000, 5000);
                bad.ProcessStatus = badStatuses[i];
                provider.Snapshots.Enqueue(bad);
                provider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
                ForegroundOwnershipTracker tracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), provider);
                H.True(!tracker.Observe().HasValue, statusNames[i] + " process query unknown");
                H.True(!tracker.Observe().HasValue, statusNames[i] + " first binding rejected permanently");
                H.Equal(1, provider.Calls, statusNames[i] + " rejected binding stops probing");
            }

            ScriptedForegroundSnapshots pathProvider = new ScriptedForegroundSnapshots();
            ForegroundEvidenceSnapshot wrongPath = ValidForegroundSnapshot(pid, otherPath, 1000, 5000);
            pathProvider.Snapshots.Enqueue(wrongPath);
            pathProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            ForegroundOwnershipTracker pathTracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), pathProvider);
            H.True(pathTracker.Observe() == false, "wrong process image path false");
            H.True(!pathTracker.Observe().HasValue, "first wrong path binding rejected");
            H.Equal(1, pathProvider.Calls, "rejected path binding stops probing");

            long[] badCreations = { 0, 6000 };
            long[] nows = { 5000, 5000 };
            for (int i = 0; i < badCreations.Length; i++)
            {
                ScriptedForegroundSnapshots provider = new ScriptedForegroundSnapshots();
                provider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, badCreations[i], nows[i]));
                provider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
                ForegroundOwnershipTracker tracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), provider);
                H.True(!tracker.Observe().HasValue, "invalid process start time unknown " + i);
                H.True(!tracker.Observe().HasValue, "invalid first start time binding rejected " + i);
                H.Equal(1, provider.Calls, "invalid start binding stops probing " + i);
            }

            ScriptedForegroundSnapshots unstableProvider = new ScriptedForegroundSnapshots();
            ForegroundEvidenceSnapshot unstable = ValidForegroundSnapshot(pid, known, 1000, 5000);
            unstable.IdentityStable = false;
            unstableProvider.Snapshots.Enqueue(unstable);
            unstableProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            ForegroundOwnershipTracker unstableTracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), unstableProvider);
            H.True(!unstableTracker.Observe().HasValue, "unstable process identity during capture unknown");
            H.True(!unstableTracker.Observe().HasValue, "unstable first binding rejected");
            H.Equal(1, unstableProvider.Calls, "unstable binding stops probing");

            ScriptedForegroundSnapshots throwProvider = new ScriptedForegroundSnapshots { Throw = true };
            ForegroundOwnershipTracker throwTracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), throwProvider);
            H.True(!throwTracker.Observe().HasValue, "snapshot exception unknown");
            throwProvider.Throw = false;
            throwProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            H.True(!throwTracker.Observe().HasValue, "exception first binding rejected");
            H.Equal(1, throwProvider.Calls, "exception binding stops probing");

            ScriptedForegroundSnapshots inactiveProvider = new ScriptedForegroundSnapshots();
            ForegroundEvidenceSnapshot inactive = ValidForegroundSnapshot(pid, known, 1000, 5000);
            inactive.ProcessActive = false;
            inactiveProvider.Snapshots.Enqueue(inactive);
            inactiveProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            ForegroundOwnershipTracker inactiveTracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), inactiveProvider);
            H.True(inactiveTracker.Observe() == false, "inactive selected process false");
            H.True(!inactiveTracker.Observe().HasValue, "inactive first binding rejected");

            // Bound identity: reused PID (different start time) fails and revokes binding.
            ScriptedForegroundSnapshots reusedProvider = new ScriptedForegroundSnapshots();
            reusedProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            reusedProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 2000, 6000));
            reusedProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            ForegroundOwnershipTracker reusedTracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), reusedProvider);
            H.True(reusedTracker.Observe() == true, "bound original process true");
            H.True(reusedTracker.Observe() == false, "reused PID changed start time fails closed");
            H.True(!reusedTracker.Observe().HasValue, "reused PID binding stays revoked");
            H.Equal(2, reusedProvider.Calls, "revoked binding stops probing");

            // Bound identity: transient inaccessible is unknown but does not lose
            // the original start-time binding; later disappearance revokes it.
            ScriptedForegroundSnapshots transientProvider = new ScriptedForegroundSnapshots();
            transientProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            ForegroundEvidenceSnapshot transient = ValidForegroundSnapshot(pid, known, 1000, 5000);
            transient.ProcessStatus = ForegroundQueryStatus.AccessDenied;
            transientProvider.Snapshots.Enqueue(transient);
            transientProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            ForegroundEvidenceSnapshot vanished = ValidForegroundSnapshot(pid, known, 1000, 5000);
            vanished.ProcessExists = false;
            transientProvider.Snapshots.Enqueue(vanished);
            transientProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            ForegroundOwnershipTracker transientTracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), transientProvider);
            H.True(transientTracker.Observe() == true, "bound process initial true");
            H.True(!transientTracker.Observe().HasValue, "bound process inaccessible sample unknown");
            H.True(transientTracker.Observe() == true, "bound same start time recovers after transient denial");
            H.True(transientTracker.Observe() == false, "bound process disappearance false");
            H.True(!transientTracker.Observe().HasValue, "disappearance revokes binding");
            H.Equal(4, transientProvider.Calls, "revoked binding stops probing after disappearance");

            // Bound identity: later image path change fails and revokes binding.
            ScriptedForegroundSnapshots changeProvider = new ScriptedForegroundSnapshots();
            changeProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            changeProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, otherPath, 1000, 5000));
            changeProvider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            ForegroundOwnershipTracker changeTracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), changeProvider);
            H.True(changeTracker.Observe() == true, "bound process before path change true");
            H.True(changeTracker.Observe() == false, "changed image path false");
            H.True(!changeTracker.Observe().HasValue, "changed image path revokes binding");
            H.Equal(2, changeProvider.Calls, "changed path stops probing after revocation");
        }

        [HostTest]
        public static void ForegroundOwnershipOutputHasNoIdentifiersAndKeepsAssociationGate()
        {
            string known = PassiveForegroundSelection.KnownWorkspaceReadyAppPath();
            uint pid = 8675309u;
            ScriptedForegroundSnapshots provider = new ScriptedForegroundSnapshots();
            provider.Snapshots.Enqueue(ValidForegroundSnapshot(pid, known, 1000, 5000));
            ForegroundOwnershipTracker tracker = new ForegroundOwnershipTracker(KnownForegroundSelection(pid), provider);
            bool? observed = tracker.Observe();
            H.True(observed == true, "explicit foreground ownership verified");

            MockPassiveSignalSource source = new MockPassiveSignalSource();
            source.Handler = delegate
            {
                return new PassiveRawObservation { Wifi = true, Vpn = true, Routes = true, Foreground = observed, Tcp = true };
            };
            PassiveSample noAssociation = PassiveSampleCollector.Collect(
                1, source, null, delegate { return 1L; }, delegate { return 10.0; });
            H.Equal(null, noAssociation.Checks.Association, "AP identity still unknown without trusted provider");
            H.Equal(false, noAssociation.Healthy, "foreground true never bypasses AP gate");
            H.Equal("association_unknown", noAssociation.Reason, "association gate preserved");
            string json = PassiveJson.Serialize(noAssociation);
            H.False(json.Contains(pid.ToString(System.Globalization.CultureInfo.InvariantCulture)), "pid not emitted");
            H.False(json.Contains("FastShare"), "app name/path not emitted");
            H.False(json.Contains("apps"), "workspace path not emitted");
            H.False(json.Contains("ready"), "ready path not emitted");
            H.False(json.Contains("PassiveMonitor"), "monitor path not emitted");

            // Default no trusted selection yields foreground unknown, even with a
            // trusted association provider; it is never guessed true or false.
            bool? defaultObserved = new ForegroundOwnershipTracker(null, provider).Observe();
            H.True(!defaultObserved.HasValue, "default no selection unknown");
            source.Handler = delegate
            {
                return new PassiveRawObservation { Wifi = true, Vpn = true, Routes = true, Foreground = defaultObserved, Tcp = true };
            };
            PassiveSample defaultSample = PassiveSampleCollector.Collect(
                1, source, TrustedAssociation(), delegate { return 1L; }, delegate { return 10.0; });
            H.Equal(false, defaultSample.Healthy, "default foreground unknown not healthy");
            H.Equal("foreground_unknown", defaultSample.Reason, "default foreground unknown reason");
        }

        [HostTest]
        public static void VerifyAssociationFlagIsExplicitOptInAndDefaultStaysOff()
        {
            int samples, interval;
            PassiveForegroundSelection foreground;
            bool verifyAssociation;
            H.True(PassiveCommandLine.TryParse(
                new[] { "--samples", "2", "--interval-ms", "50" },
                out samples, out interval, out foreground, out verifyAssociation), "default association flag parse");
            H.Equal(false, verifyAssociation, "default verify-association off");
            H.Equal(null, foreground, "default foreground still unselected");

            H.True(PassiveCommandLine.TryParse(
                new[] { "--samples", "2", "--interval-ms", "50", "--verify-association" },
                out samples, out interval, out foreground, out verifyAssociation), "explicit verify-association parse");
            H.Equal(true, verifyAssociation, "explicit verify-association on");

            string known = PassiveForegroundSelection.KnownWorkspaceReadyAppPath();
            H.True(PassiveCommandLine.TryParse(
                new[] { "--verify-association", "--foreground-pid", "4242", "--foreground-app-path", known, "--samples", "1", "--interval-ms", "50" },
                out samples, out interval, out foreground, out verifyAssociation), "verify-association combines with foreground selection");
            H.Equal(true, verifyAssociation, "combined association flag retained");
            H.True(foreground != null && foreground.ProcessId == 4242u, "combined foreground selection retained");

            string[][] bad =
            {
                new[] { "--samples", "1", "--interval-ms", "50", "--verify-association", "--verify-association" },
                new[] { "--samples", "1", "--interval-ms", "50", "--verify-association=true" },
                new[] { "--samples", "1", "--interval-ms", "50", "--verify-association", "true" }
            };
            foreach (string[] args in bad)
            {
                H.False(PassiveCommandLine.TryParse(args, out samples, out interval, out foreground, out verifyAssociation),
                    "invalid verify-association form rejected");
            }

            H.Equal(null, NativeWindowsAssociationSnapshotSource.ValidateAbiLayout(), "native association ABI constants");
        }

        [HostTest]
        public static void MockedAssociationProviderBindsOneStationAndLatchesRoamAmbiguityDenial()
        {
            // Unbound failures are fail-closed but do not latch; a later valid
            // single-station baseline may bind. Once bound every failure latches.
            ScriptedAssociationSnapshots source = new ScriptedAssociationSnapshots();
            NativeWindowsAssociationProvider provider = new NativeWindowsAssociationProvider(source);
            source.Snapshots.Enqueue(new WindowsAssociationSnapshot { Status = WindowsAssociationQueryStatus.AccessDenied });
            H.True(!provider.Observe().HasValue, "unbound denied association unknown");
            source.Snapshots.Enqueue(new WindowsAssociationSnapshot { Status = WindowsAssociationQueryStatus.Ambiguous });
            H.True(!provider.Observe().HasValue, "unbound ambiguous association unknown");
            source.Snapshots.Enqueue(CompleteAssociation(0, false, null));
            H.True(provider.Observe() == false, "unbound zero connected station false");
            source.Snapshots.Enqueue(CompleteAssociation(1, true, "opaque-token-A"));
            H.True(provider.Observe() == true, "valid single infrastructure station binds true");
            source.Snapshots.Enqueue(CompleteAssociation(1, true, "opaque-token-A"));
            H.True(provider.Observe() == true, "same opaque station token rechecked true");
            source.Snapshots.Enqueue(CompleteAssociation(1, true, "opaque-token-B"));
            H.True(provider.Observe() == false, "roam/different original BSSID or interface token false");
            int callsAtLatch = source.Calls;
            source.Snapshots.Enqueue(CompleteAssociation(1, true, "opaque-token-A"));
            H.True(provider.Observe() == false, "roam failure latched despite later original token");
            H.Equal(callsAtLatch, source.Calls, "latched provider stops querying");

            // Zero connected station after bind latches false.
            ScriptedAssociationSnapshots zeroSource = new ScriptedAssociationSnapshots();
            NativeWindowsAssociationProvider zeroProvider = new NativeWindowsAssociationProvider(zeroSource);
            zeroSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            zeroSource.Snapshots.Enqueue(CompleteAssociation(0, false, null));
            zeroSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            H.True(zeroProvider.Observe() == true, "bound before loss");
            H.True(zeroProvider.Observe() == false, "zero connected station loss false");
            H.True(zeroProvider.Observe() == false, "loss latched false");

            // Multiple connected stations/transient state ambiguity latches null.
            ScriptedAssociationSnapshots multiSource = new ScriptedAssociationSnapshots();
            NativeWindowsAssociationProvider multiProvider = new NativeWindowsAssociationProvider(multiSource);
            multiSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            multiSource.Snapshots.Enqueue(CompleteAssociation(2, true, "token-A"));
            multiSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            H.True(multiProvider.Observe() == true, "multi-case bound");
            H.True(!multiProvider.Observe().HasValue, "multiple connected stations ambiguous unknown");
            H.True(!multiProvider.Observe().HasValue, "ambiguous failure latched");

            ScriptedAssociationSnapshots statusSource = new ScriptedAssociationSnapshots();
            NativeWindowsAssociationProvider statusProvider = new NativeWindowsAssociationProvider(statusSource);
            statusSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            statusSource.Snapshots.Enqueue(new WindowsAssociationSnapshot { Status = WindowsAssociationQueryStatus.Ambiguous });
            statusSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            H.True(statusProvider.Observe() == true, "status-case bound");
            H.True(!statusProvider.Observe().HasValue, "ambiguous query status unknown");
            H.True(!statusProvider.Observe().HasValue, "ambiguous status latched");

            // Query denial/failure after bind latches null and never recovers.
            WindowsAssociationQueryStatus[] deniedStatuses =
            {
                WindowsAssociationQueryStatus.AccessDenied,
                WindowsAssociationQueryStatus.Failed
            };
            foreach (WindowsAssociationQueryStatus denied in deniedStatuses)
            {
                ScriptedAssociationSnapshots deniedSource = new ScriptedAssociationSnapshots();
                NativeWindowsAssociationProvider deniedProvider = new NativeWindowsAssociationProvider(deniedSource);
                deniedSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
                deniedSource.Snapshots.Enqueue(new WindowsAssociationSnapshot { Status = denied });
                deniedSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
                H.True(deniedProvider.Observe() == true, denied + " case bound");
                H.True(!deniedProvider.Observe().HasValue, denied + " query denial/failure unknown");
                int calls = deniedSource.Calls;
                H.True(!deniedProvider.Observe().HasValue, denied + " failure latched");
                H.Equal(calls, deniedSource.Calls, denied + " latched provider stops querying");
            }

            // Invalid infrastructure state / missing token after bind fail closed and latch.
            ScriptedAssociationSnapshots invalidSource = new ScriptedAssociationSnapshots();
            NativeWindowsAssociationProvider invalidProvider = new NativeWindowsAssociationProvider(invalidSource);
            invalidSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            invalidSource.Snapshots.Enqueue(CompleteAssociation(1, false, null));
            invalidSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            H.True(invalidProvider.Observe() == true, "invalid-state case bound");
            H.True(invalidProvider.Observe() == false, "invalid infrastructure state false");
            H.True(invalidProvider.Observe() == false, "invalid infrastructure state latched");

            ScriptedAssociationSnapshots missingTokenSource = new ScriptedAssociationSnapshots();
            NativeWindowsAssociationProvider missingTokenProvider = new NativeWindowsAssociationProvider(missingTokenSource);
            missingTokenSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            missingTokenSource.Snapshots.Enqueue(CompleteAssociation(1, true, null));
            missingTokenSource.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            H.True(missingTokenProvider.Observe() == true, "missing-token case bound");
            H.True(!missingTokenProvider.Observe().HasValue, "missing token ambiguous unknown");
            H.True(!missingTokenProvider.Observe().HasValue, "missing token latched");

            // Independent providers keep independent per-run bindings and dispose once.
            ScriptedAssociationSnapshots run1 = new ScriptedAssociationSnapshots();
            ScriptedAssociationSnapshots run2 = new ScriptedAssociationSnapshots();
            run1.Snapshots.Enqueue(CompleteAssociation(1, true, "token-A"));
            run2.Snapshots.Enqueue(CompleteAssociation(1, true, "token-B"));
            NativeWindowsAssociationProvider provider1 = new NativeWindowsAssociationProvider(run1);
            NativeWindowsAssociationProvider provider2 = new NativeWindowsAssociationProvider(run2);
            H.True(provider1.Observe() == true, "first run binds its own original token");
            H.True(provider2.Observe() == true, "second run binds its own original token");
            provider1.Dispose();
            provider1.Dispose();
            H.Equal(1, run1.DisposeCalls, "association source disposed once");
            H.True(!provider1.Observe().HasValue, "disposed provider unknown");
        }

        [HostTest]
        public static void AssociationOptInSampleUsesMockedProviderAndNeverEmitsTokenOrIdentifiers()
        {
            string sentinelToken = "opaque-token-sentinel-0123456789abcdef";
            ScriptedAssociationSnapshots source = new ScriptedAssociationSnapshots();
            source.Snapshots.Enqueue(CompleteAssociation(1, true, sentinelToken));
            using (NativeWindowsAssociationProvider provider = new NativeWindowsAssociationProvider(source))
            {
                MockPassiveSignalSource rawSource = new MockPassiveSignalSource();
                rawSource.Handler = delegate
                {
                    return new PassiveRawObservation { Wifi = true, Vpn = true, Routes = true, Foreground = true, Tcp = true };
                };
                PassiveSample sample = PassiveSampleCollector.Collect(
                    1, rawSource, provider, delegate { return 1L; }, delegate { return 10.0; });
                H.Equal(true, sample.Checks.Association, "mocked association provider true reaches sample");
                H.Equal(true, sample.Healthy, "all checks true including opt-in association is healthy");
                H.Equal("ok", sample.Reason, "healthy reason with opt-in association");
                string json = PassiveJson.Serialize(sample);
                H.False(json.Contains(sentinelToken), "opaque association token never emitted");
                H.False(json.Contains("SSID"), "no SSID field or text");
                H.False(json.Contains("BSSID"), "no BSSID field or text");
                H.False(json.Contains("profile"), "no profile field or text");
                H.False(json.Contains("interface_guid"), "no interface identifier emitted");
                string[] topKeys = { "version", "endpoint", "seq", "sampled_ms", "elapsed_ms", "healthy", "reason", "checks" };
                Dictionary<string, object> parsed;
                string error;
                H.True(MiniJson.TryParseObject(json, out parsed, out error), "association JSON parses");
                H.Equal(topKeys.Length, parsed.Count, "association sample top-level schema unchanged");
                Dictionary<string, object> checks = (Dictionary<string, object>)parsed["checks"];
                H.Equal(6, checks.Count, "association sample checks schema unchanged");
                H.True(json.Contains("\"association\":true"), "association boolean true in JSON");
            }

            // Default no provider keeps association null and unknown even with all other checks true.
            MockPassiveSignalSource defaultRaw = new MockPassiveSignalSource();
            defaultRaw.Handler = delegate
            {
                return new PassiveRawObservation { Wifi = true, Vpn = true, Routes = true, Foreground = true, Tcp = true };
            };
            PassiveSample defaultSample = PassiveSampleCollector.Collect(
                1, defaultRaw, null, delegate { return 1L; }, delegate { return 10.0; });
            H.Equal(null, defaultSample.Checks.Association, "default association remains null");
            H.Equal("association_unknown", defaultSample.Reason, "default association unknown fail closed");
        }

        [HostTest]
        public static void OpaqueAssociationTokenIsPerRunPrivateAndChangesOnOriginalPairChange()
        {
            byte[] keyA = new byte[32];
            byte[] keyB = new byte[32];
            for (int i = 0; i < 32; i++) { keyA[i] = 0x11; keyB[i] = 0x22; }
            Guid guidA = new Guid("11111111-2222-3333-4444-555555555555");
            Guid guidB = new Guid("11111111-2222-3333-4444-555555555556");
            byte[] bssidA = { 0x02, 0x10, 0x20, 0x30, 0x40, 0x50 };
            byte[] bssidB = { 0x02, 0x10, 0x20, 0x30, 0x40, 0x51 };
            string tokenA1 = NativeWindowsAssociationSnapshotSource.ComputeAssociationToken(keyA, guidA, bssidA);
            string tokenA2 = NativeWindowsAssociationSnapshotSource.ComputeAssociationToken(keyA, guidA, bssidA);
            string tokenBKey = NativeWindowsAssociationSnapshotSource.ComputeAssociationToken(keyB, guidA, bssidA);
            string tokenBBssid = NativeWindowsAssociationSnapshotSource.ComputeAssociationToken(keyA, guidA, bssidB);
            string tokenBInterface = NativeWindowsAssociationSnapshotSource.ComputeAssociationToken(keyA, guidB, bssidA);
            H.Equal(64, tokenA1.Length, "opaque token is 256-bit hex");
            H.True(tokenA1 == tokenA2, "same run key/pair produces same opaque token");
            H.False(tokenA1 == tokenBKey, "different run key produces different opaque token");
            H.False(tokenA1 == tokenBBssid, "BSSID roam changes opaque token");
            H.False(tokenA1 == tokenBInterface, "interface change changes opaque token");
            H.False(tokenA1.Contains("021020304050"), "raw BSSID bytes never appear in token");
            H.False(tokenA1.Contains("11111111222233334444555555555555"), "raw interface bytes never appear in token");
            bool threw = false;
            try { NativeWindowsAssociationSnapshotSource.ComputeAssociationToken(new byte[8], guidA, bssidA); }
            catch (ArgumentException) { threw = true; }
            H.True(threw, "short per-run key rejected");
        }

        [HostTest]
        public static void PersistentMonitorInjectedClockAndStopDoesNotBlockOnStall()
        {
            MockPassiveSignalSource source = new MockPassiveSignalSource();
            long tick = 5000;
            double mono = 100.0;
            source.Handler = delegate { mono += 12.0; return AllHealthy(); };
            PassiveMonitorOptions options = new PassiveMonitorOptions { IntervalMs = 1000 };
            using (PersistentPassiveMonitor monitor = new PersistentPassiveMonitor(source, options, TrustedAssociation(), delegate { return tick; }, delegate { return mono; }))
            {
                monitor.Start();
                H.True(monitor.WaitForSample(1000), "first sample available");
                PassiveSample sample = monitor.LatestSample;
                H.True(sample != null, "latest sample");
                H.Equal(1, sample.Seq, "first seq");
                H.Equal(5000L, sample.SampledMs, "injected sampled_ms");
                H.Equal(12, sample.ElapsedMs, "injected elapsed_ms");
                H.Equal(true, sample.Healthy, "injected sample healthy");
                H.Equal("ok", sample.Reason, "injected sample reason");
                monitor.Stop();
                H.True(monitor.WaitForExit(1000), "monitor exits after stop");
            }
            H.Equal(1, source.DisposeCalls, "source disposed once");

            MockPassiveSignalSource stalledSource = new MockPassiveSignalSource();
            int captures = 0;
            ManualResetEventSlim blocked = new ManualResetEventSlim(false);
            ManualResetEventSlim release = new ManualResetEventSlim(false);
            stalledSource.Handler = delegate
            {
                if (Interlocked.Increment(ref captures) == 1) return AllHealthy();
                blocked.Set();
                release.Wait();
                return AllHealthy();
            };
            PersistentPassiveMonitor stalled = new PersistentPassiveMonitor(
                stalledSource, new PassiveMonitorOptions { IntervalMs = 10 }, TrustedAssociation());
            stalled.Start();
            try
            {
                H.True(stalled.WaitForSample(1000), "first sample before stall");
                H.True(WaitUntil(() => blocked.IsSet, 500), "second capture blocks");
                Stopwatch stopWatch = Stopwatch.StartNew();
                stalled.Stop();
                long stopLatency = stopWatch.ElapsedMilliseconds;
                H.True(stopLatency < 100, "monitor Stop does not wait for stalled capture: " + stopLatency + "ms");
                H.False(stalled.WaitForExit(1), "monitor thread still in injected blocked capture");
            }
            finally
            {
                release.Set();
            }
            H.True(stalled.WaitForExit(1000), "monitor exits after capture released");
            H.Equal(1, stalledSource.DisposeCalls, "stalled source disposed once after release");
        }

        [HostTest]
        public static void GuardianCancelsUnknownAndUnhealthyMandatorySignalsQuickly()
        {
            MockPassiveSignalSource source = new MockPassiveSignalSource();
            PassiveMonitorOptions options = new PassiveMonitorOptions
            {
                IntervalMs = 10,
                SamplingStallMs = 200,
                SampleAgeLimitMs = 500,
                HeartbeatTimeoutMs = 500,
                EmergencyPollMs = 5,
                InitialSampleWaitMs = 200
            };
            BridgeMonitorGuardian guardian = new BridgeMonitorGuardian(() => source, options, TrustedAssociation());
            guardian.Start();
            string failure;
            H.True(guardian.WaitForFirstSampleAndCheck(500, out failure), "healthy first sample: " + failure);
            int cancels = 0;
            guardian.AttachCancelAction(delegate { Interlocked.Increment(ref cancels); });
            H.True(guardian.CheckBeforeStart() == null, "guardian ready for start");

            Stopwatch latency = Stopwatch.StartNew();
            source.Observation.Wifi = null;
            H.True(WaitUntil(() => Volatile.Read(ref cancels) == 1, 400), "unknown mandatory cancels promptly");
            H.True(latency.ElapsedMilliseconds < 200, "unknown cancellation latency <200ms: " + latency.ElapsedMilliseconds);
            H.Equal("wifi_unknown", guardian.FailureReason, "unknown guardian reason");
            H.True(guardian.LastCancelLatencyMs.HasValue && guardian.LastCancelLatencyMs.Value < 100, "internal cancel invocation latency low");
            guardian.Stop();
            H.True(guardian.WaitForThreads(1000), "guardian threads stopped");

            MockPassiveSignalSource downSource = new MockPassiveSignalSource();
            BridgeMonitorGuardian downGuardian = new BridgeMonitorGuardian(() => downSource, options, TrustedAssociation());
            downGuardian.Start();
            H.True(downGuardian.WaitForFirstSampleAndCheck(500, out failure), "down-case first sample");
            int downCancels = 0;
            downGuardian.AttachCancelAction(delegate { Interlocked.Increment(ref downCancels); });
            downSource.Observation.Vpn = false;
            H.True(WaitUntil(() => Volatile.Read(ref downCancels) == 1, 400), "known unhealthy cancels promptly");
            H.Equal("vpn_inactive", downGuardian.FailureReason, "known unhealthy guardian reason");
            downGuardian.Stop();
            H.True(downGuardian.WaitForThreads(1000), "down guardian stopped");
            H.Equal(1, source.DisposeCalls, "first source disposed");
            H.Equal(1, downSource.DisposeCalls, "second source disposed");
        }

        [HostTest]
        public static void GuardianStalledSamplingCancelsWhileCaptureIsBlocked()
        {
            MockPassiveSignalSource source = new MockPassiveSignalSource();
            int captures = 0;
            ManualResetEventSlim entered = new ManualResetEventSlim(false);
            ManualResetEventSlim release = new ManualResetEventSlim(false);
            source.Handler = delegate
            {
                if (Interlocked.Increment(ref captures) == 1) return AllHealthy();
                entered.Set();
                release.Wait();
                return AllHealthy();
            };
            PassiveMonitorOptions options = new PassiveMonitorOptions
            {
                IntervalMs = 10,
                SamplingStallMs = 80,
                SampleAgeLimitMs = 500,
                HeartbeatTimeoutMs = 500,
                EmergencyPollMs = 5,
                InitialSampleWaitMs = 200
            };
            BridgeMonitorGuardian guardian = new BridgeMonitorGuardian(() => source, options, TrustedAssociation());
            guardian.Start();
            try
            {
                string failure;
                H.True(guardian.WaitForFirstSampleAndCheck(500, out failure), "healthy first sample");
                int cancels = 0;
                guardian.AttachCancelAction(delegate { Interlocked.Increment(ref cancels); });
                H.True(WaitUntil(() => entered.IsSet, 500), "second capture started and blocked");
                Stopwatch sw = Stopwatch.StartNew();
                H.True(WaitUntil(() => Volatile.Read(ref cancels) == 1, 500), "stalled sampling cancels");
                long elapsed = sw.ElapsedMilliseconds;
                H.True(elapsed < 350, "stall cancellation latency bounded: " + elapsed + "ms");
                H.Equal("sampling_stalled", guardian.FailureReason, "stalled reason");
                H.True(entered.IsSet, "capture still blocked when cancelled");
                H.True(guardian.LastCancelLatencyMs.HasValue && guardian.LastCancelLatencyMs.Value < 100, "guard cancel callback not blocked behind capture");
                H.Equal(1, Volatile.Read(ref cancels), "cancel invoked once");
            }
            finally
            {
                release.Set();
                guardian.Stop();
            }
            H.True(guardian.WaitForThreads(1500), "guardian/monitor exit after capture release");
            H.Equal(1, source.DisposeCalls, "source disposed after release");
        }

        [HostTest]
        public static void GuardianSampleAgeExceededWithoutBlockedCaptureCancels()
        {
            MockPassiveSignalSource source = new MockPassiveSignalSource();
            PassiveMonitorOptions options = new PassiveMonitorOptions
            {
                IntervalMs = 1000,
                SamplingStallMs = 250,
                SampleAgeLimitMs = 500,
                HeartbeatTimeoutMs = 500,
                EmergencyPollMs = 5,
                InitialSampleWaitMs = 200
            };
            BridgeMonitorGuardian guardian = new BridgeMonitorGuardian(() => source, options, TrustedAssociation());
            guardian.Start();
            try
            {
                string failure;
                H.True(guardian.WaitForFirstSampleAndCheck(500, out failure), "first sample");
                int cancels = 0;
                guardian.AttachCancelAction(delegate { Interlocked.Increment(ref cancels); });
                Stopwatch sw = Stopwatch.StartNew();
                H.True(WaitUntil(() => Volatile.Read(ref cancels) == 1, 900), "sample age expiry cancels");
                long elapsed = sw.ElapsedMilliseconds;
                H.True(elapsed >= 450 && elapsed <= 750, "age cancellation around 500ms bound: " + elapsed + "ms");
                H.Equal("sample_age_exceeded", guardian.FailureReason, "age reason");
                H.True(guardian.LastCancelLatencyMs.HasValue && guardian.LastCancelLatencyMs.Value < 100, "age cancel latency low");
            }
            finally
            {
                guardian.Stop();
            }
            H.True(guardian.WaitForThreads(1500), "guardian stopped");
            H.Equal(1, source.DisposeCalls, "source disposed");
        }

        [HostTest]
        public static void GuardianCancelsOnSourceException()
        {
            // A source exception is converted to unknown mandatory checks and the
            // independent guard invokes cancellation without waiting for any lock.
            MockPassiveSignalSource source = new MockPassiveSignalSource();
            PassiveMonitorOptions options = new PassiveMonitorOptions
            {
                IntervalMs = 10, SamplingStallMs = 60, SampleAgeLimitMs = 500,
                HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 200
            };
            BridgeMonitorGuardian guardian = new BridgeMonitorGuardian(() => source, options, TrustedAssociation());
            guardian.Start();
            try
            {
                string failure;
                H.True(guardian.WaitForFirstSampleAndCheck(500, out failure), "first sample");
                int cancels = 0;
                guardian.AttachCancelAction(delegate { Interlocked.Increment(ref cancels); });
                source.Handler = delegate
                {
                    throw new InvalidOperationException("source failure reported as wifi_unknown");
                };
                H.True(WaitUntil(() => Volatile.Read(ref cancels) == 1, 300), "source exception cancellation");
                H.Equal("wifi_unknown", guardian.FailureReason, "source exception guardian reason");
            }
            finally
            {
                guardian.Stop();
            }
            H.True(guardian.WaitForThreads(1000), "guardian stopped");
        }

        [HostTest]
        public static void BridgePrepareAndStartFailClosedOnUnknownMandatorySignal()
        {
            HostOptions options = new HostOptions
            {
                PassiveOptions = new PassiveMonitorOptions
                {
                    IntervalMs = 10, SamplingStallMs = 100, SampleAgeLimitMs = 500,
                    HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
                }
            };
            HostContext unknownPrepare = H.NewContext("B1-A", options);
            unknownPrepare.PassiveSource.Observation.Wifi = null;
            HostReply prepared = H.Send(unknownPrepare, "prepare");
            H.Equal("error", prepared.State, "prepare monitor unknown fails");
            H.Equal("not_ready", prepared.Reason, "prepare monitor unknown fixed reason");
            H.Equal(true, prepared.CleanupVerified, "prepare monitor failure has no owned radio resource");
            H.Equal(1, unknownPrepare.Backend.InspectCalls, "peer checked before monitor gate");
            H.Equal(0, unknownPrepare.Backend.ConnectCalls + unknownPrepare.Backend.StartGroupCalls, "no activation after monitor failure");
            H.True(WaitUntil(() => unknownPrepare.PassiveSource.DisposeCalls == 1, 500), "failed prepare disposes monitor source");
            HostReply stopped = H.Send(unknownPrepare, "stop");
            H.Equal("stopped", stopped.State, "stopped after prepare monitor failure");

            HostContext unknownStart = H.NewContext("B1-A", options);
            HostReply ready = H.Send(unknownStart, "prepare");
            H.Equal("ready", ready.State, "healthy prepare ready");
            unknownStart.PassiveSource.Observation.Vpn = false;
            H.True(WaitUntil(() => unknownStart.Engine.GuardianFailureCode == "vpn_inactive", 500), "guardian observes known unhealthy sample");
            HostReply badStatus = H.Send(unknownStart, "status");
            H.Equal("error", badStatus.State, "status fails closed when prepared monitor fails");
            H.Equal("not_ready", badStatus.Reason, "status monitor failure fixed reason");
            HostReply start = H.Send(unknownStart, "start");
            H.Equal("error", start.State, "start refused when monitor unhealthy");
            H.Equal("not_ready", start.Reason, "start monitor fixed reason");
            H.Equal(true, start.CleanupVerified, "start refusal no radio activation");
            H.Equal(0, unknownStart.Backend.ConnectCalls, "no connect after monitor failure");
            H.Equal("stopped", H.Send(unknownStart, "stop").State, "stopped after start monitor refusal");
        }

        [HostTest]
        public static void BridgeFailsClosedWithoutTrustedAssociationProvider()
        {
            HostOptions options = new HostOptions
            {
                PassiveOptions = new PassiveMonitorOptions
                {
                    IntervalMs = 10, SamplingStallMs = 100, SampleAgeLimitMs = 500,
                    HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
                }
            };
            // Absent trusted provider: association stays null and never inferred
            // from the other healthy passive checks.
            HostContext noProvider = H.NewContext("B1-A", options, association: new MockAssociationProvider { Value = null });
            HostReply nullReply = H.Send(noProvider, "prepare");
            H.Equal("error", nullReply.State, "null association prepare fails closed");
            H.Equal("not_ready", nullReply.Reason, "null association fixed reply reason");
            H.Equal(true, nullReply.CleanupVerified, "null association prepare has no owned resource");
            H.Equal(0, noProvider.Backend.ConnectCalls + noProvider.Backend.StartGroupCalls, "null association no activation");
            H.True(WaitUntil(() => noProvider.PassiveSource.DisposeCalls == 1, 500), "null association source disposed");
            H.Equal("stopped", H.Send(noProvider, "stop").State, "stop after null association failure");

            HostContext lost = H.NewContext("B1-A", options, association: new MockAssociationProvider { Value = false });
            HostReply lostReply = H.Send(lost, "prepare");
            H.Equal("error", lostReply.State, "false association prepare fails closed");
            H.Equal("not_ready", lostReply.Reason, "false association fixed reply reason");
            H.Equal(true, lostReply.CleanupVerified, "false association prepare has no owned resource");
            H.Equal(0, lost.Backend.ConnectCalls + lost.Backend.StartGroupCalls, "false association no activation");
            H.True(WaitUntil(() => lost.PassiveSource.DisposeCalls == 1, 500), "false association source disposed");

            HostContext sourceThrow = H.NewContext("B1-A", options);
            sourceThrow.PassiveSource.Handler = delegate { throw new InvalidOperationException("native capture failure"); };
            HostReply throwReply = H.Send(sourceThrow, "prepare");
            H.Equal("error", throwReply.State, "source exception prepare fails closed");
            H.Equal("not_ready", throwReply.Reason, "source exception reply reason");
            H.Equal(0, sourceThrow.Backend.ConnectCalls + sourceThrow.Backend.StartGroupCalls, "source exception no activation");
            H.True(WaitUntil(() => sourceThrow.PassiveSource.DisposeCalls == 1, 500), "source exception source disposed");
        }

        [HostTest]
        public static void BridgeCancelsWhileEngineLockHeldByBlockedTopologyAndRepliesError()
        {
            HostOptions options = new HostOptions
            {
                PassiveOptions = new PassiveMonitorOptions
                {
                    IntervalMs = 10, SamplingStallMs = 200, SampleAgeLimitMs = 500,
                    HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
                }
            };
            HostContext c = H.NewContext("B1-A", options);
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 5000).State, "starting");
            HostReply connected = H.Send(c, "status", 3);
            H.Equal("connected", connected.State, "first status connected");
            MockHostConnection conn = c.Backend.Connections[0];

            c.Topology.EnterObserve = new ManualResetEventSlim(false);
            c.Topology.ReleaseObserve = new ManualResetEventSlim(false);
            Task<HostReply> blockedStatus = Task.Run(delegate { return H.Send(c, "status", 4); });
            try
            {
                H.True(c.Topology.EnterObserve.Wait(1000), "status holds engine lock inside blocked topology probe");
                H.False(blockedStatus.IsCompleted, "status handler still blocked");
                Stopwatch sw = Stopwatch.StartNew();
                c.PassiveSource.Observation.Tcp = null;
                H.True(WaitUntil(() => Volatile.Read(ref conn.DisposeCalls) == 1, 800), "guardian cancel tears down session while engine lock held");
                H.True(sw.ElapsedMilliseconds < 500, "cancel not behind blocked engine/IPC lock: " + sw.ElapsedMilliseconds + "ms");
                H.Equal("tcp_unknown", c.Engine.GuardianFailureCode, "guardian failure reason");
                H.False(blockedStatus.IsCompleted, "status request still blocked while teardown already completed");
            }
            finally
            {
                c.Topology.ReleaseObserve.Set();
            }
            HostReply reply = blockedStatus.GetAwaiter().GetResult();
            H.Equal("error", reply.State, "blocked status returns error after concurrent cancellation");
            H.Equal("not_ready", reply.Reason, "tcp_unknown maps to fixed not_ready");
            H.Equal(true, reply.CleanupVerified, "cleanup verified after concurrent cancellation");
            H.Equal(null, reply.Evidence["local_ip"], "evidence cleared after concurrent cancellation");
            H.Equal(1, conn.DisposeCalls, "scoped teardown not duplicated");
            HostReply stop = H.Send(c, "stop", 5);
            H.Equal("stopped", stop.State, "stop after monitor failure");
            H.Equal("ok", stop.Reason, "stop ok");
            H.Equal(1, conn.DisposeCalls, "stop did not dispose twice");
            H.True(WaitUntil(() => c.PassiveSource.DisposeCalls == 1, 500), "monitor source disposed after cleanup");
        }

        [HostTest]
        public static void HostLoopHeartbeatLossCancelsWhileStdinBlocks()
        {
            HostOptions options = new HostOptions
            {
                PassiveOptions = new PassiveMonitorOptions
                {
                    IntervalMs = 10, SamplingStallMs = 100, SampleAgeLimitMs = 400,
                    HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
                }
            };
            HostContext c = H.NewContext("B1-A", options);
            string prepareLine = H.Request(c.Clock, c.Session, c.Config, 1, "prepare", c.Peer);
            string startLine = H.Request(c.Clock, c.Session, c.Config, 2, "start", c.Peer);
            ManualResetEventSlim releaseReader = new ManualResetEventSlim(false);
            BlockingLineReader reader = new BlockingLineReader(new[] { prepareLine, startLine }, releaseReader);
            StringWriter output = new StringWriter();
            ManualResetEventSlim loopDone = new ManualResetEventSlim(false);
            Thread loopThread = new Thread((ThreadStart)delegate
            {
                try { DirectBridgeHostLoop.Run(reader, output, c.Engine); }
                catch { }
                finally { loopDone.Set(); }
            })
            { IsBackground = true, Name = "test-host-loop" };
            loopThread.Start();
            try
            {
                H.True(WaitUntil(() => c.Backend.Connections.Count == 1, 800), "prepare/start processed");
                MockHostConnection conn = c.Backend.Connections[0];
                H.True(WaitUntil(() => reader.Blocked, 300), "stdin ReadLine now blocked");
                Stopwatch sw = Stopwatch.StartNew();
                H.True(WaitUntil(() => Volatile.Read(ref conn.DisposeCalls) == 1, 1000), "heartbeat loss cleans up while stdin blocked");
                long elapsed = sw.ElapsedMilliseconds;
                H.True(elapsed >= 300 && elapsed <= 900, "heartbeat detection near 500ms hard deadline: " + elapsed + "ms");
                H.Equal("supervisor_heartbeat_lost", c.Engine.GuardianFailureCode, "heartbeat loss failure reason");
                H.False(loopDone.IsSet, "stdin loop still blocked while emergency cleanup completed");
                H.Equal(1, conn.DisposeCalls, "connection disposed once");
            }
            finally
            {
                releaseReader.Set();
            }
            H.True(loopDone.Wait(1500), "host loop exits after stdin released");
            loopThread.Join(1500);
            string[] lines = output.ToString().Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
            H.Equal(2, lines.Length, "no extra reply emitted by guardian/heartbeat loss");
            H.Equal("starting", H.ParseReply(lines[1]).State, "start reply was starting");
            H.True(WaitUntil(() => c.PassiveSource.DisposeCalls == 1, 500), "monitor source disposed after EOF cleanup");
        }

        [HostTest]
        public static void ActiveHeartbeatHardBoundCannotBeWeakened()
        {
            PassiveMonitorOptions defaults = new PassiveMonitorOptions();
            H.Equal(500, defaults.HeartbeatTimeoutMs, "hard active heartbeat default");
            bool threw = false;
            try
            {
                new BridgeMonitorGuardian(() => new MockPassiveSignalSource(),
                    new PassiveMonitorOptions { HeartbeatTimeoutMs = 501 });
            }
            catch (ArgumentOutOfRangeException)
            {
                threw = true;
            }
            H.True(threw, "heartbeat timeout above 500ms hard bound rejected");
        }

        [HostTest]
        public static void PreparedApprovalWaitDoesNotTripInactiveHeartbeat()
        {
            HostOptions options = new HostOptions
            {
                PassiveOptions = new PassiveMonitorOptions
                {
                    IntervalMs = 10, SamplingStallMs = 150, SampleAgeLimitMs = 500,
                    HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
                }
            };
            HostContext c = H.NewContext("B1-A", options);
            H.Equal("ready", H.Send(c, "prepare", 1, ttlMs: 8000).State, "prepared for approval wait");
            // Human/operator approval can legitimately take up to the 8 s TTL
            // period while radio remains inactive. Advance protocol time and wait
            // in real time past the 500 ms active heartbeat; neither may trip.
            c.Clock.Advance(700);
            Thread.Sleep(700);
            HostReply status = H.Send(c, "status");
            H.Equal("ready", status.State, "prepared wait remains ready");
            H.Equal("ok", status.Reason, "prepared wait status ok");
            H.Equal(true, status.CleanupVerified, "prepared wait inert cleanup verified");
            H.Equal(0, c.Backend.ConnectCalls, "prepared wait no activation");
            H.Equal(0, c.PassiveSource.DisposeCalls, "prepared wait keeps monitoring without heartbeat fault");

            HostReply start = H.Send(c, "start", null, ttlMs: 3000);
            H.Equal("starting", start.State, "fresh start accepted after approval wait");
            H.Equal("ok", start.Reason, "fresh start ok");
            HostReply stop = H.Send(c, "stop");
            H.Equal("stopped", stop.State, "stop after approval wait");
            H.Equal("ok", stop.Reason, "stop ok");
        }

        [HostTest]
        public static void StaleStartAndLateRenewRejectedWithoutActivationOrRevive()
        {
            HostOptions options = new HostOptions
            {
                PassiveOptions = new PassiveMonitorOptions
                {
                    IntervalMs = 10, SamplingStallMs = 150, SampleAgeLimitMs = 500,
                    HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
                }
            };
            HostContext c = H.NewContext("B1-A", options);
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            long now = c.Clock.TickNowMs;
            HostReply staleStart = H.Send(c, "start", 2, ttlMs: 3000, issuedMs: now - 500);
            H.Equal("error", staleStart.State, "start issued exactly 500ms old rejected");
            H.Equal("timeout", staleStart.Reason, "stale start fixed timeout reason");
            H.Equal(true, staleStart.CleanupVerified, "stale start inert");
            H.Equal(0, c.Backend.ConnectCalls, "stale start before activation");
            H.Equal(0, c.Backend.Connections.Count, "stale start creates no session");

            HostReply stillReady = H.Send(c, "status");
            H.Equal("ready", stillReady.State, "stale start leaves prepared session ready for fresh start");
            HostReply start = H.Send(c, "start", ttlMs: 5000);
            H.Equal("starting", start.State, "fresh start accepted");
            H.True(WaitUntil(() => c.Backend.Connections.Count == 1, 500), "connection created");
            MockHostConnection conn = c.Backend.Connections[0];
            HostReply connected = H.Send(c, "status");
            H.Equal("connected", connected.State, "connected before heartbeat expiry");

            // A renew at 499 ms from the accepted start issuance is inside the
            // hard 500 ms window and accepted.
            c.Clock.Advance(499);
            HostReply insideRenew = H.Send(c, "renew", ttlMs: 5000, includeApproval: false);
            H.Equal("connected", insideRenew.State, "renew at 499ms accepted");
            H.Equal("ok", insideRenew.Reason, "renew at 499ms ok");
            H.Equal(0, conn.DisposeCalls, "renew at 499ms did not tear down");

            // Fresh issued_ms on a renew cannot revive a session whose previous
            // accepted start/renew heartbeat reached the exact 500 ms boundary.
            c.Clock.Advance(500);
            HostReply lateRenew = H.Send(c, "renew", ttlMs: 5000, includeApproval: false);
            H.Equal("error", lateRenew.State, "late renew rejected");
            H.Equal("timeout", lateRenew.Reason, "late renew fixed timeout reason");
            H.Equal(true, lateRenew.CleanupVerified, "late renew cleanup verified");
            H.Equal(1, conn.DisposeCalls, "late renew does not revive; owned connection disposed once");
            H.Equal(1, c.Backend.ConnectCalls, "no reactivation on late renew");

            HostReply lateAgain = H.Send(c, "renew", ttlMs: 6000, includeApproval: false);
            H.Equal("error", lateAgain.State, "second late renew rejected");
            H.Equal("timeout", lateAgain.Reason, "second late renew fixed timeout reason");
            H.Equal(1, conn.DisposeCalls, "second late renew cannot revive or dispose again");
            HostReply status = H.Send(c, "status");
            H.Equal("error", status.State, "session stays failed after late renew");
            H.Equal("timeout", status.Reason, "failure reason retained");
            H.Equal(true, status.CleanupVerified, "cleanup verified retained");
            H.Equal("stopped", H.Send(c, "stop").State, "stop after late renew failure");
        }

        [HostTest]
        public static void OnlyAcceptedStartRenewExtendActiveHeartbeatAndLateRequestsCannotRevive()
        {
            HostOptions options = new HostOptions
            {
                PassiveOptions = new PassiveMonitorOptions
                {
                    IntervalMs = 10, SamplingStallMs = 150, SampleAgeLimitMs = 500,
                    HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
                }
            };
            HostContext c = H.NewContext("B1-A", options);
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 5000).State, "started");
            H.True(WaitUntil(() => c.Backend.Connections.Count == 1, 500), "connection created");
            MockHostConnection conn = c.Backend.Connections[0];
            HostReply connected = H.Send(c, "status");
            H.Equal("connected", connected.State, "connected");

            Stopwatch sw = Stopwatch.StartNew();
            int iterations = 0;
            while (sw.ElapsedMilliseconds < 900 && Volatile.Read(ref conn.DisposeCalls) == 0)
            {
                // Fresh status, malformed JSON, and wrong-session requests must
                // never extend the accepted start/renew heartbeat. Stop sending
                // a wrong-session request once cancellation is visible so it
                // cannot legitimately bind a new session after verified cleanup.
                H.Send(c, "status", issuedMs: c.Clock.TickNowMs);
                if (Volatile.Read(ref conn.DisposeCalls) != 0) break;
                c.Engine.HandleLine("{malformed-json");
                if (Volatile.Read(ref conn.DisposeCalls) != 0) break;
                H.Send(c, "renew", session: H.SessionB, ttlMs: 6000, issuedMs: c.Clock.TickNowMs);
                iterations++;
                Thread.Sleep(60);
            }
            long elapsed = sw.ElapsedMilliseconds;
            H.True(iterations >= 2, "other requests were sent during active heartbeat window");
            H.True(Volatile.Read(ref conn.DisposeCalls) == 1, "heartbeat expires despite other requests");
            H.True(elapsed >= 300 && elapsed <= 900, "hard heartbeat near 500ms from issuance: " + elapsed + "ms");
            H.Equal("supervisor_heartbeat_lost", c.Engine.GuardianFailureCode, "guardian heartbeat reason");
            H.True(WaitUntil(() => c.PassiveSource.DisposeCalls == 1, 500), "guardian stops sampler on heartbeat failure");

            // A late fresh renew with higher issued_ms cannot revive the session.
            c.Clock.Advance(600);
            HostReply late = H.Send(c, "renew", ttlMs: 6000, includeApproval: false);
            H.Equal("error", late.State, "late renew rejected after heartbeat failure");
            H.Equal("timeout", late.Reason, "late renew timeout reason");
            H.Equal(true, late.CleanupVerified, "late renew cleanup verified");
            H.Equal(1, conn.DisposeCalls, "late renew did not create/revive resources");
            H.Equal(1, c.Backend.ConnectCalls, "no new activation on late renew");
            H.Equal(1, c.Backend.Connections.Count, "no new connection on late renew");
            HostReply status = H.Send(c, "status");
            H.Equal("error", status.State, "session remains failed");
            H.Equal("timeout", status.Reason, "heartbeat failure mapped to fixed timeout");
            H.Equal(true, status.CleanupVerified, "cleanup remains verified");
            H.Equal("stopped", H.Send(c, "stop").State, "stop after heartbeat failure");
        }

        [HostTest]
        public static void ActiveBridgeSimulatedStallCancelsWhileCaptureBlockedAndCleanupContinues()
        {
            HostOptions options = new HostOptions
            {
                PassiveOptions = new PassiveMonitorOptions
                {
                    IntervalMs = 10, SamplingStallMs = 80, SampleAgeLimitMs = 500,
                    HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
                }
            };
            HostContext c = H.NewContext("B1-A", options);
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 5000).State, "started");
            H.True(WaitUntil(() => c.Backend.Connections.Count == 1, 500), "connection created");
            MockHostConnection conn = c.Backend.Connections[0];
            H.Equal("connected", H.Send(c, "status").State, "connected");

            ManualResetEventSlim entered = new ManualResetEventSlim(false);
            ManualResetEventSlim release = new ManualResetEventSlim(false);
            c.PassiveSource.Handler = delegate
            {
                entered.Set();
                release.Wait();
                return AllHealthy();
            };
            try
            {
                H.True(WaitUntil(() => entered.IsSet, 500), "simulated sampler capture becomes blocked");
                Stopwatch sw = Stopwatch.StartNew();
                H.True(WaitUntil(() => Volatile.Read(ref conn.DisposeCalls) == 1, 400), "stall cancels active bridge while capture blocked");
                H.True(sw.ElapsedMilliseconds < 300, "stall cancellation not blocked by stalled capture: " + sw.ElapsedMilliseconds + "ms");
                H.Equal("sampling_stalled", c.Engine.GuardianFailureCode, "active stall guardian reason");
            }
            finally
            {
                release.Set();
            }
            H.True(WaitUntil(() => c.PassiveSource.DisposeCalls == 1, 800), "source disposed after blocked capture released");
            HostReply status = H.Send(c, "status");
            H.Equal("error", status.State, "status reports active stall failure");
            H.Equal("timeout", status.Reason, "stall maps to fixed timeout reply reason");
            H.Equal(true, status.CleanupVerified, "active stall cleanup verified");
            H.Equal(1, conn.DisposeCalls, "active stall disposed connection once");
            HostReply stop = H.Send(c, "stop");
            H.Equal("stopped", stop.State, "stop after active stall");
            H.Equal("ok", stop.Reason, "stop after active stall ok");
            H.Equal(1, conn.DisposeCalls, "stop after cancellation no duplicate disposal");
            H.True(WaitUntil(() => c.PassiveSource.DisposeCalls == 1, 500), "source disposed once");
        }

        [HostTest]
        public static void ActiveHeartbeatExact500msBoundaryRejectedAtArm()
        {
            PassiveMonitorOptions options = new PassiveMonitorOptions();
            BridgeMonitorGuardian exact = new BridgeMonitorGuardian(() => new MockPassiveSignalSource(), options);
            H.False(exact.ArmActiveHeartbeat(1000, 1500), "guardian rejects issued age exactly 500ms");
            H.Equal(null, exact.FailureReason, "age rejection before arming does not need prior failure");
            BridgeMonitorGuardian inside = new BridgeMonitorGuardian(() => new MockPassiveSignalSource(), options);
            H.True(inside.ArmActiveHeartbeat(1000, 1499), "guardian accepts issued age 499ms");

            // Previous monotonic deadline exact boundary: an arm attempt at or
            // after the old deadline cannot revive even with fresh issuance.
            PassiveMonitorOptions shortOptions = new PassiveMonitorOptions { HeartbeatTimeoutMs = 10 };
            BridgeMonitorGuardian expired = new BridgeMonitorGuardian(() => new MockPassiveSignalSource(), shortOptions);
            H.True(expired.ArmActiveHeartbeat(1000, 1000), "initial arm accepted");
            Thread.Sleep(25);
            H.False(expired.ArmActiveHeartbeat(2000, 2000), "late arm at/after previous deadline rejected");
            H.Equal("supervisor_heartbeat_lost", expired.FailureReason, "late arm records heartbeat failure");
        }

        [HostTest]
        public static void StartProcessingDelayResampledAtArmFailsClosed()
        {
            HostOptions options = new HostOptions
            {
                PassiveOptions = new PassiveMonitorOptions
                {
                    IntervalMs = 10, SamplingStallMs = 150, SampleAgeLimitMs = 500,
                    HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
                }
            };
            HostContext c = H.NewContext("B1-A", options);
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            // Simulate 500 ms of activation processing after the start request
            // was validated. Time must be re-sampled when arming the heartbeat so
            // the stale start cannot revive an already-expired issuance.
            c.Backend.ConnectHandler = delegate(string id, int intent, CancellationToken ct)
            {
                c.Clock.Advance(500);
                MockHostConnection conn = new MockHostConnection(id);
                c.Backend.Connections.Add(conn);
                return Task.FromResult<IWiFiDirectConnection>(conn);
            };
            HostReply start = H.Send(c, "start", 2, ttlMs: 5000);
            H.Equal("error", start.State, "start whose arm-time age reached 500ms fails closed");
            H.Equal("timeout", start.Reason, "processing-delay start fixed timeout reason");
            H.Equal(true, start.CleanupVerified, "processing-delay activation rolled back/cleaned");
            H.Equal(1, c.Backend.Connections.Count, "attempted connection tracked for cleanup");
            H.Equal(1, c.Backend.Connections[0].DisposeCalls, "attempted connection disposed once");
            H.Equal(0, c.Topology.Calls, "no connected evidence emitted after arm-time expiry");
            HostReply stop = H.Send(c, "stop", 3);
            H.Equal("stopped", stop.State, "stop after arm-time heartbeat failure");
            H.Equal("ok", stop.Reason, "stop ok");
        }
    }
}
