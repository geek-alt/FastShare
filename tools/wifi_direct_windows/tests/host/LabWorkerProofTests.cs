using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using FastShare.WiFiDirect.Windows.Host;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.WiFiDirect.Windows.Host.Tests
{
    public static class LabWorkerProofTests
    {
        private sealed class ScriptedLabSnapshots : ILabWorkerProofSnapshotProvider
        {
            public readonly Queue<LabWorkerProofSnapshot> Snapshots = new Queue<LabWorkerProofSnapshot>();
            public int Calls;
            public bool Throw;
            public PassiveForegroundSelection LastSelection;

            public LabWorkerProofSnapshot Capture(PassiveForegroundSelection selection)
            {
                Calls++;
                LastSelection = selection;
                if (Throw) throw new InvalidOperationException("lab worker snapshot failure");
                return Snapshots.Count > 0 ? Snapshots.Dequeue() : null;
            }
        }

        private sealed class LabMarkedSource : IPassiveSignalSource, ILabWorkerProofSource
        {
            public PassiveRawObservation Raw;
            public bool Throw;
            public int Captures;
            public int DisposeCalls;

            public bool UsesLabWorkerProof { get { return true; } }

            public PassiveRawObservation Capture()
            {
                Captures++;
                if (Throw) throw new InvalidOperationException("lab source failure");
                return Raw;
            }

            public void Dispose()
            {
                DisposeCalls++;
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateHardLinkW(string fileName, string existingFileName, IntPtr securityAttributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileExW(string existingFileName, string newFileName, uint flags);

        private static byte[] WorkerBytes(uint pid, long seq, long tick, bool armed = true, int version = 1)
        {
            string text = "{\"version\":" + version.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + ",\"pid\":" + pid.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + ",\"seq\":" + seq.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + ",\"tick_ms\":" + tick.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + ",\"armed\":" + (armed ? "true" : "false") + "}";
            return Encoding.ASCII.GetBytes(text);
        }

        private static PassiveForegroundSelection LabSelection(uint pid = 4242)
        {
            PassiveForegroundSelection selection;
            H.True(PassiveForegroundSelection.TryCreateExplicit(pid, PassiveForegroundSelection.KnownLabAppPath(), out selection), "exact lab selection created");
            H.True(selection.UsesLabWorkerProof, "exact lab selection uses worker proof");
            return selection;
        }

        private static PassiveRawObservation LabRaw(bool? active, bool? wifi = true, bool? vpn = true, bool? routes = true, bool? tcp = true)
        {
            return new PassiveRawObservation
            {
                Wifi = wifi,
                Vpn = vpn,
                Routes = routes,
                Foreground = true,
                Tcp = tcp,
                Active = active,
                WorkerProof = true
            };
        }

        private static LabWorkerProofSnapshot ValidSnapshot(
            PassiveForegroundSelection selection,
            long seq,
            long tickMs,
            long nowTickMs,
            bool armed = true,
            bool exists = true,
            bool active = true,
            string imagePath = null,
            uint? recordPid = null,
            long creation = 1000,
            long nowFile = 5000,
            bool stable = true,
            LabWorkerProofFileStatus fileStatus = LabWorkerProofFileStatus.Valid)
        {
            return new LabWorkerProofSnapshot
            {
                FileStatus = fileStatus,
                Record = fileStatus == LabWorkerProofFileStatus.Valid
                    ? new LabWorkerProofRecord
                    {
                        Version = 1,
                        Pid = recordPid ?? selection.ProcessId,
                        Seq = seq,
                        TickMs = tickMs,
                        Armed = armed
                    }
                    : null,
                ProcessStatus = ForegroundQueryStatus.Complete,
                ProcessExists = exists,
                ProcessActive = active,
                ImagePath = imagePath ?? selection.ImagePath,
                CreationTimeFileTime = creation,
                NowFileTime = nowFile,
                IdentityStable = stable,
                NowTickMs = nowTickMs
            };
        }

        private static Dictionary<string, object> ParseJson(string line)
        {
            H.False(line.Contains("\n") || line.Contains("\r"), "single compact JSON line");
            Dictionary<string, object> parsed;
            string error;
            H.True(MiniJson.TryParseObject(line, out parsed, out error), "JSON parses: " + error);
            return parsed;
        }

        private static bool? NullableBool(Dictionary<string, object> obj, string key)
        {
            H.True(obj.ContainsKey(key), "key present " + key);
            object value = obj[key];
            if (value == null) return null;
            H.True(value is bool, "key bool/null " + key);
            return (bool)value;
        }

        [HostTest]
        public static void LabWorkerProofJsonIsStrictCompactUtf8NoBom()
        {
            LabWorkerProofRecord record;
            H.True(LabWorkerProofJson.TryParse(WorkerBytes(4242, 1, 123456), out record), "valid compact document parses");
            H.Equal(1, record.Version, "version");
            H.Equal(4242u, record.Pid, "pid");
            H.Equal(1L, record.Seq, "seq");
            H.Equal(123456L, record.TickMs, "tick");
            H.Equal(true, record.Armed, "armed true");
            H.True(LabWorkerProofJson.TryParse(WorkerBytes(7, 9, 0, armed: false), out record), "armed false is schema-valid disarm proof");
            H.Equal(false, record.Armed, "armed false parsed");
            H.True(LabWorkerProofJson.TryParse(WorkerBytes(uint.MaxValue, long.MaxValue, long.MaxValue), out record), "max integers parse");
            H.Equal(uint.MaxValue, record.Pid, "max pid");
            H.Equal(long.MaxValue, record.Seq, "max seq");
            H.Equal(long.MaxValue, record.TickMs, "max tick");

            byte[] valid = WorkerBytes(4242, 2, 99);
            List<byte[]> bad = new List<byte[]>();
            bad.Add(null);
            bad.Add(new byte[0]);
            bad.Add(Encoding.UTF8.GetBytes(new string('x', 300)));
            bad.Add(new byte[] { 0xEF, 0xBB, 0xBF }.Concat(valid).ToArray());
            bad.Add(Encoding.ASCII.GetBytes(Encoding.ASCII.GetString(valid) + "\n"));
            bad.Add(Encoding.ASCII.GetBytes(Encoding.ASCII.GetString(valid) + " "));
            bad.Add(Encoding.ASCII.GetBytes(" " + Encoding.ASCII.GetString(valid)));
            bad.Add(Encoding.ASCII.GetBytes(Encoding.ASCII.GetString(valid).Replace(":", ": ")));
            bad.Add(Encoding.ASCII.GetBytes(Encoding.ASCII.GetString(valid).Replace(",\"pid\":4242", "")));
            bad.Add(Encoding.ASCII.GetBytes(Encoding.ASCII.GetString(valid).Replace(",\"armed\":true", ",\"extra\":1,\"armed\":true")));
            bad.Add(Encoding.ASCII.GetBytes("{\"pid\":4242,\"version\":1,\"seq\":2,\"tick_ms\":99,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":2,\"pid\":4242,\"seq\":2,\"tick_ms\":99,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":0,\"seq\":2,\"tick_ms\":99,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":01,\"seq\":2,\"tick_ms\":99,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":-1,\"seq\":2,\"tick_ms\":99,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4294967296,\"seq\":2,\"tick_ms\":99,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":0,\"tick_ms\":99,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":-1,\"tick_ms\":99,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":02,\"tick_ms\":99,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":9223372036854775808,\"tick_ms\":99,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":2,\"tick_ms\":-1,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":2,\"tick_ms\":099,\"armed\":true}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":2,\"tick_ms\":99,\"armed\":1}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":2,\"tick_ms\":99,\"armed\":\"true\"}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":2,\"tick_ms\":99,\"armed\":TRUE}"));
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":2,\"tick_ms\":99,\"armed\":null}"));
            bad.Add(new byte[] { (byte)'{', (byte)'\"', 0xFF, (byte)'}', (byte)'}' });
            bad.Add(Encoding.ASCII.GetBytes("{\"version\":1,\"pid\":4242,\"seq\":2,\"tick_ms\":99,\"armed\":true}}"));
            foreach (byte[] bytes in bad)
            {
                H.False(LabWorkerProofJson.TryParse(bytes, out record), "malformed/non-strict document rejected");
            }
        }

        [HostTest]
        public static void LabWorkerSelectionOnlyExactLabPathSwitchesGate()
        {
            PassiveForegroundSelection selection;
            string ready = PassiveForegroundSelection.KnownWorkspaceReadyAppPath();
            string lab = PassiveForegroundSelection.KnownLabAppPath();
            H.True(PassiveForegroundSelection.TryCreate(4242, ready, out selection), "known ready path accepted");
            H.False(selection.UsesLabWorkerProof, "normal ready diagnostics keep foreground ownership");
            H.True(PassiveForegroundSelection.TryCreate(4242, lab, out selection), "exact lab path accepted");
            H.True(selection.UsesLabWorkerProof, "exact lab path uses worker proof");
            H.True(PassiveForegroundSelection.TryCreateExplicit(4242, lab.ToUpperInvariant(), out selection), "lab path case-insensitive explicit accepted");
            H.True(selection.UsesLabWorkerProof, "exact lab explicit uses worker proof");
            H.True(PassiveForegroundSelection.TryCreateExplicit(4242, ready, out selection), "explicit ready path accepted");
            H.False(selection.UsesLabWorkerProof, "explicit ready path keeps foreground");

            string otherRootLab = Path.Combine(Path.GetTempPath(), "OtherRoot", "apps", "windows", "bin-direct-file", "FastShare.exe");
            H.True(PassiveForegroundSelection.TryCreateExplicit(4242, otherRootLab, out selection), "explicit operator path remains allowed");
            H.False(selection.UsesLabWorkerProof, "only exact fixed lab app path switches gate");

            NativeWindowsPassiveSource labSource = new NativeWindowsPassiveSource(LabSelection());
            H.True(labSource.UsesLabWorkerProof, "lab passive source uses worker proof");
            NativeWindowsPassiveSource readySource = new NativeWindowsPassiveSource((PassiveForegroundSelection)null);
            H.False(readySource.UsesLabWorkerProof, "default passive source keeps foreground unknown mode");
            NativeWindowsPassiveSource readySelected = new NativeWindowsPassiveSource(PassiveSelectionFor(ready));
            H.False(readySelected.UsesLabWorkerProof, "ready selection keeps foreground gate");

            int samples, interval;
            PassiveForegroundSelection parsed;
            H.True(PassiveCommandLine.TryParse(
                new[] { "--samples", "1", "--interval-ms", "50", "--foreground-pid", "4242", "--foreground-app-path", lab },
                out samples, out interval, out parsed), "CLI lab selection parses");
            H.True(parsed != null && parsed.UsesLabWorkerProof, "CLI lab selection switches gate");
        }

        private static PassiveForegroundSelection PassiveSelectionFor(string path)
        {
            PassiveForegroundSelection selection;
            H.True(PassiveForegroundSelection.TryCreateExplicit(4242, path, out selection), "explicit selection for test");
            return selection;
        }

        [HostTest]
        public static void LabWorkerProofTrackerTracksFreshMonotonicBackgroundWithoutForegroundWindow()
        {
            PassiveForegroundSelection selection = LabSelection();
            ScriptedLabSnapshots provider = new ScriptedLabSnapshots();
            provider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000));
            provider.Snapshots.Enqueue(ValidSnapshot(selection, 2, 1050, 1100));
            provider.Snapshots.Enqueue(ValidSnapshot(selection, 3, 1050, 1100));
            LabWorkerProofTracker tracker = new LabWorkerProofTracker(selection, provider);
            H.True(tracker.Observe() == true, "fresh armed worker true with no foreground window evidence");
            H.True(tracker.Observe() == true, "next monotonic seq and fresh tick true");
            H.True(tracker.Observe() == true, "non-decreasing equal tick with higher seq true");
            H.Equal(3, provider.Calls, "fresh snapshots observed once per sample");
            H.True(provider.LastSelection == selection, "provider receives exact selection");

            // Freshness boundary: age 499 accepted, age 500 stale, future rejected.
            ScriptedLabSnapshots freshProvider = new ScriptedLabSnapshots();
            freshProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1499));
            H.True(new LabWorkerProofTracker(selection, freshProvider).Observe() == true, "age 499ms remains fresh");

            ScriptedLabSnapshots staleProvider = new ScriptedLabSnapshots();
            staleProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1500));
            staleProvider.Snapshots.Enqueue(ValidSnapshot(selection, 2, 1500, 1500));
            LabWorkerProofTracker stale = new LabWorkerProofTracker(selection, staleProvider);
            H.True(!stale.Observe().HasValue, "age 500ms is stale unknown");
            H.True(!stale.Observe().HasValue, "stale proof keeps binding rejected");
            H.Equal(1, staleProvider.Calls, "rejected stale binding stops probing");

            ScriptedLabSnapshots futureProvider = new ScriptedLabSnapshots();
            futureProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1001, 1000));
            H.True(!new LabWorkerProofTracker(selection, futureProvider).Observe().HasValue, "future tick is rejected unknown");

            // Monotonic seq/time: duplicate seq, regression and tick regression revoke.
            ScriptedLabSnapshots duplicateProvider = new ScriptedLabSnapshots();
            duplicateProvider.Snapshots.Enqueue(ValidSnapshot(selection, 5, 1000, 1000));
            duplicateProvider.Snapshots.Enqueue(ValidSnapshot(selection, 5, 1010, 1010));
            duplicateProvider.Snapshots.Enqueue(ValidSnapshot(selection, 6, 1020, 1020));
            LabWorkerProofTracker duplicate = new LabWorkerProofTracker(selection, duplicateProvider);
            H.True(duplicate.Observe() == true, "initial seq accepted");
            H.True(!duplicate.Observe().HasValue, "replayed duplicate seq rejected");
            H.True(!duplicate.Observe().HasValue, "binding remains revoked after duplicate");
            H.Equal(2, duplicateProvider.Calls, "duplicate replay stops further probing");

            ScriptedLabSnapshots seqRegressionProvider = new ScriptedLabSnapshots();
            seqRegressionProvider.Snapshots.Enqueue(ValidSnapshot(selection, 5, 1000, 1000));
            seqRegressionProvider.Snapshots.Enqueue(ValidSnapshot(selection, 4, 1010, 1010));
            seqRegressionProvider.Snapshots.Enqueue(ValidSnapshot(selection, 6, 1020, 1020));
            LabWorkerProofTracker seqRegression = new LabWorkerProofTracker(selection, seqRegressionProvider);
            H.True(seqRegression.Observe() == true, "initial seq 5 accepted");
            H.True(!seqRegression.Observe().HasValue, "lower seq rejected");
            H.True(!seqRegression.Observe().HasValue, "binding remains revoked after seq regression");

            ScriptedLabSnapshots tickRegressionProvider = new ScriptedLabSnapshots();
            tickRegressionProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000));
            tickRegressionProvider.Snapshots.Enqueue(ValidSnapshot(selection, 2, 999, 1000));
            LabWorkerProofTracker tickRegression = new LabWorkerProofTracker(selection, tickRegressionProvider);
            H.True(tickRegression.Observe() == true, "initial time accepted");
            H.True(!tickRegression.Observe().HasValue, "tick regression rejected");
        }

        [HostTest]
        public static void LabWorkerProofTrackerFailsClosedOnDisarmDeathReplayAndUntrustedEvidence()
        {
            PassiveForegroundSelection selection = LabSelection(6001);

            // Explicit disarm latches closed and never recovers.
            ScriptedLabSnapshots disarmProvider = new ScriptedLabSnapshots();
            disarmProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000));
            disarmProvider.Snapshots.Enqueue(ValidSnapshot(selection, 2, 1010, 1010, armed: false));
            disarmProvider.Snapshots.Enqueue(ValidSnapshot(selection, 3, 1020, 1020));
            LabWorkerProofTracker disarm = new LabWorkerProofTracker(selection, disarmProvider);
            H.True(disarm.Observe() == true, "armed active true");
            H.True(disarm.Observe() == false, "armed false fails inactive");
            H.True(!disarm.Observe().HasValue, "disarm revokes binding closed");
            H.Equal(2, disarmProvider.Calls, "disarmed binding stops probing");

            // Process death / missing process / inactive selected process fail inactive.
            bool?[][] deadCases =
            {
                new bool?[] { false, true },
                new bool?[] { true, false }
            };
            foreach (bool?[] dead in deadCases)
            {
                ScriptedLabSnapshots deadProvider = new ScriptedLabSnapshots();
                deadProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000, exists: dead[0].Value, active: dead[1].Value));
                deadProvider.Snapshots.Enqueue(ValidSnapshot(selection, 2, 1010, 1010));
                LabWorkerProofTracker deadTracker = new LabWorkerProofTracker(selection, deadProvider);
                H.True(deadTracker.Observe() == false, "dead/inactive selected process false");
                H.True(!deadTracker.Observe().HasValue, "death revokes binding closed");
                H.Equal(1, deadProvider.Calls, "dead binding stops probing");
            }

            // Wrong configured PID in evidence or process image path fails inactive.
            ScriptedLabSnapshots wrongPidProvider = new ScriptedLabSnapshots();
            wrongPidProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000, recordPid: selection.ProcessId + 1));
            wrongPidProvider.Snapshots.Enqueue(ValidSnapshot(selection, 2, 1010, 1010));
            LabWorkerProofTracker wrongPid = new LabWorkerProofTracker(selection, wrongPidProvider);
            H.True(wrongPid.Observe() == false, "worker document for another pid rejected");
            H.True(!wrongPid.Observe().HasValue, "wrong pid revokes binding");

            ScriptedLabSnapshots wrongPathProvider = new ScriptedLabSnapshots();
            wrongPathProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000, imagePath: Path.Combine(Path.GetTempPath(), "Other.exe")));
            wrongPathProvider.Snapshots.Enqueue(ValidSnapshot(selection, 2, 1010, 1010));
            LabWorkerProofTracker wrongPath = new LabWorkerProofTracker(selection, wrongPathProvider);
            H.True(wrongPath.Observe() == false, "running wrong image path rejected");
            H.True(!wrongPath.Observe().HasValue, "wrong image path revokes binding");

            // PID reuse: bound creation time change fails inactive and stays revoked.
            ScriptedLabSnapshots reusedProvider = new ScriptedLabSnapshots();
            reusedProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000, creation: 1000));
            reusedProvider.Snapshots.Enqueue(ValidSnapshot(selection, 2, 1010, 1010, creation: 2000, nowFile: 6000));
            reusedProvider.Snapshots.Enqueue(ValidSnapshot(selection, 3, 1020, 1020, creation: 1000));
            LabWorkerProofTracker reused = new LabWorkerProofTracker(selection, reusedProvider);
            H.True(reused.Observe() == true, "original creator accepted");
            H.True(reused.Observe() == false, "reused pid with changed creation time rejected");
            H.True(!reused.Observe().HasValue, "reused pid binding stays revoked");

            // Transient process query denial after binding is unknown but can recover.
            ScriptedLabSnapshots transientProvider = new ScriptedLabSnapshots();
            transientProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000));
            LabWorkerProofSnapshot transient = ValidSnapshot(selection, 2, 1010, 1010);
            transient.ProcessStatus = ForegroundQueryStatus.AccessDenied;
            transientProvider.Snapshots.Enqueue(transient);
            transientProvider.Snapshots.Enqueue(ValidSnapshot(selection, 3, 1020, 1020));
            LabWorkerProofTracker transientTracker = new LabWorkerProofTracker(selection, transientProvider);
            H.True(transientTracker.Observe() == true, "bound process initial true");
            H.True(!transientTracker.Observe().HasValue, "transient process query unknown");
            H.True(transientTracker.Observe() == true, "bound identity recovers after transient query denial");

            // Missing, malformed and untrusted evidence all fail closed unknown.
            LabWorkerProofFileStatus[] badFiles =
            {
                LabWorkerProofFileStatus.Absent,
                LabWorkerProofFileStatus.Malformed,
                LabWorkerProofFileStatus.Untrusted
            };
            foreach (LabWorkerProofFileStatus status in badFiles)
            {
                ScriptedLabSnapshots badProvider = new ScriptedLabSnapshots();
                badProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000, fileStatus: status));
                badProvider.Snapshots.Enqueue(ValidSnapshot(selection, 2, 1010, 1010));
                LabWorkerProofTracker badTracker = new LabWorkerProofTracker(selection, badProvider);
                H.True(!badTracker.Observe().HasValue, "bad file evidence unknown " + status);
                H.True(!badTracker.Observe().HasValue, "bad file evidence stays rejected " + status);
                H.Equal(1, badProvider.Calls, "bad file binding stops probing " + status);
            }

            // Invalid first metadata/timing and provider exceptions reject binding.
            ScriptedLabSnapshots invalidCreationProvider = new ScriptedLabSnapshots();
            invalidCreationProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000, creation: 0));
            H.True(!new LabWorkerProofTracker(selection, invalidCreationProvider).Observe().HasValue, "invalid creation time unknown");

            ScriptedLabSnapshots futureCreationProvider = new ScriptedLabSnapshots();
            futureCreationProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000, creation: 6000, nowFile: 5000));
            H.True(!new LabWorkerProofTracker(selection, futureCreationProvider).Observe().HasValue, "future process creation unknown");

            ScriptedLabSnapshots unstableProvider = new ScriptedLabSnapshots();
            unstableProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000, stable: false));
            unstableProvider.Snapshots.Enqueue(ValidSnapshot(selection, 2, 1010, 1010));
            LabWorkerProofTracker unstable = new LabWorkerProofTracker(selection, unstableProvider);
            H.True(!unstable.Observe().HasValue, "unstable identity unknown");
            H.True(!unstable.Observe().HasValue, "unstable first binding rejected");

            ScriptedLabSnapshots throwProvider = new ScriptedLabSnapshots { Throw = true };
            LabWorkerProofTracker throwing = new LabWorkerProofTracker(selection, throwProvider);
            H.True(!throwing.Observe().HasValue, "provider exception unknown");
            throwProvider.Throw = false;
            throwProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, 1000));
            H.True(!throwing.Observe().HasValue, "exception first binding rejected");

            ScriptedLabSnapshots missingTickProvider = new ScriptedLabSnapshots();
            missingTickProvider.Snapshots.Enqueue(ValidSnapshot(selection, 1, 1000, -1));
            H.True(!new LabWorkerProofTracker(selection, missingTickProvider).Observe().HasValue, "invalid local tick unknown");

            // Default/no selection or normal ready selection cannot use worker proof.
            ScriptedLabSnapshots unused = new ScriptedLabSnapshots();
            PassiveForegroundSelection readySelection = PassiveSelectionFor(PassiveForegroundSelection.KnownWorkspaceReadyAppPath());
            H.True(!new LabWorkerProofTracker(null, unused).Observe().HasValue, "null selection worker proof unknown");
            H.True(!new LabWorkerProofTracker(readySelection, unused).Observe().HasValue, "normal ready selection never uses worker proof");
            H.Equal(0, unused.Calls, "non-lab tracker never probes worker provider");
        }

        [HostTest]
        public static void LabSampleUsesActiveKeyAndWorkerInactiveUnknownReasons()
        {
            MockPassiveSignalSource source = new MockPassiveSignalSource();
            source.Handler = delegate { return LabRaw(true); };
            PassiveSample active = PassiveSampleCollector.Collect(
                1, source, new MockAssociationProvider { Value = true },
                delegate { return 987654L; }, delegate { return 10.0; });
            H.Equal(true, active.Healthy, "active worker with all other checks true is healthy");
            H.Equal("ok", active.Reason, "healthy reason ok");
            H.Equal(true, active.Checks.WorkerProof, "lab checks marked worker proof");
            H.Equal(true, active.Checks.Active, "active check true");
            H.Equal(null, active.Checks.Foreground, "foreground check absent in lab mode");
            string activeJson = PassiveJson.Serialize(active);
            Dictionary<string, object> activeParsed = ParseJson(activeJson);
            H.Equal(8, activeParsed.Count, "top-level schema unchanged in lab");
            Dictionary<string, object> activeChecks = (Dictionary<string, object>)activeParsed["checks"];
            H.Equal(6, activeChecks.Count, "lab checks have six keys");
            foreach (string key in new[] { "wifi", "vpn", "routes", "active", "tcp", "association" })
            {
                H.True(activeChecks.ContainsKey(key), "lab checks key " + key);
            }
            H.False(activeChecks.ContainsKey("foreground"), "lab checks omit foreground key");
            H.Equal(true, activeChecks["active"], "parsed active true");

            source.Handler = delegate { return LabRaw(false); };
            PassiveSample inactive = PassiveSampleCollector.Collect(
                1, source, new MockAssociationProvider { Value = true },
                delegate { return 1L; }, delegate { return 10.0; });
            H.Equal(false, inactive.Healthy, "inactive worker unhealthy");
            H.Equal("worker_inactive", inactive.Reason, "worker inactive fixed reason");
            H.True(PassiveReasonCodes.IsFixed(inactive.Reason), "worker_inactive fixed vocabulary");
            H.Equal("worker_inactive", ParseJson(PassiveJson.Serialize(inactive))["reason"], "worker_inactive JSON reason");

            source.Handler = delegate { return LabRaw(null); };
            PassiveSample unknown = PassiveSampleCollector.Collect(
                1, source, new MockAssociationProvider { Value = true },
                delegate { return 1L; }, delegate { return 10.0; });
            H.Equal(false, unknown.Healthy, "unknown worker unhealthy");
            H.Equal("worker_unknown", unknown.Reason, "worker unknown fixed reason");
            H.True(PassiveReasonCodes.IsFixed(unknown.Reason), "worker_unknown fixed vocabulary");
            Dictionary<string, object> unknownChecks = (Dictionary<string, object>)ParseJson(PassiveJson.Serialize(unknown))["checks"];
            H.False(unknownChecks.ContainsKey("foreground"), "unknown lab sample still uses active key");
            H.Equal(null, NullableBool(unknownChecks, "active"), "active null in JSON");

            // Existing specific faults keep precedence over the lab active check.
            source.Handler = delegate { return LabRaw(false, wifi: false); };
            PassiveSample wifiDown = PassiveSampleCollector.Collect(
                1, source, new MockAssociationProvider { Value = true },
                delegate { return 1L; }, delegate { return 10.0; });
            H.Equal("wifi_disconnected", wifiDown.Reason, "existing wifi fault preserved");
            source.Handler = delegate { return LabRaw(false, vpn: null); };
            PassiveSample vpnUnknown = PassiveSampleCollector.Collect(
                1, source, new MockAssociationProvider { Value = true },
                delegate { return 1L; }, delegate { return 10.0; });
            H.Equal("vpn_unknown", vpnUnknown.Reason, "existing vpn fault preserved");
            source.Handler = delegate { return LabRaw(true, tcp: null); };
            PassiveSample tcpUnknown = PassiveSampleCollector.Collect(
                1, source, new MockAssociationProvider { Value = true },
                delegate { return 1L; }, delegate { return 10.0; });
            H.Equal("tcp_unknown", tcpUnknown.Reason, "existing tcp fault preserved");
            source.Handler = delegate { return LabRaw(true); };
            PassiveSample associationUnknown = PassiveSampleCollector.Collect(
                1, source, null, delegate { return 1L; }, delegate { return 10.0; });
            H.Equal("association_unknown", associationUnknown.Reason, "association gate preserved in lab");
            H.False(associationUnknown.Healthy, "active worker never bypasses association gate");

            LabMarkedSource throwingSource = new LabMarkedSource { Throw = true };
            PassiveSample thrown = PassiveSampleCollector.Collect(
                1, throwingSource, new MockAssociationProvider { Value = true },
                delegate { return 1L; }, delegate { return 10.0; });
            H.Equal("wifi_unknown", thrown.Reason, "existing source exception reason preserved in lab");
            Dictionary<string, object> thrownChecks = (Dictionary<string, object>)ParseJson(PassiveJson.Serialize(thrown))["checks"];
            H.True(thrownChecks.ContainsKey("active") && !thrownChecks.ContainsKey("foreground"), "source exception lab JSON still uses active key");
            H.Equal(null, NullableBool(thrownChecks, "active"), "source exception active null");

            // Normal diagnostics remain byte-for-byte foreground schema.
            source.Handler = delegate
            {
                return new PassiveRawObservation { Wifi = true, Vpn = true, Routes = true, Foreground = true, Tcp = true };
            };
            PassiveSample normal = PassiveSampleCollector.Collect(
                1, source, new MockAssociationProvider { Value = true },
                delegate { return 1L; }, delegate { return 10.0; });
            H.Equal(true, normal.Healthy, "normal healthy unchanged");
            Dictionary<string, object> normalChecks = (Dictionary<string, object>)ParseJson(PassiveJson.Serialize(normal))["checks"];
            H.True(normalChecks.ContainsKey("foreground") && !normalChecks.ContainsKey("active"), "normal diagnostics keep foreground key only");
            H.Equal(true, normalChecks["foreground"], "normal foreground value true");

            // Lab output never leaks configured pid or app path.
            H.False(activeJson.Contains("4242"), "lab pid not emitted");
            H.False(activeJson.Contains("FastShare"), "lab app name not emitted");
            H.False(activeJson.Contains("bin-direct-file"), "lab path not emitted");
        }

        [HostTest]
        public static void LabBaselineGateUsesActiveKeyAndPreservesFaultReasons()
        {
            MockPassiveSignalSource source = new MockPassiveSignalSource();
            source.Handler = delegate { return LabRaw(false); };
            StringWriter writer = new StringWriter();
            MockAssociationProvider association = new MockAssociationProvider { Value = true };
            long tick = 5555;
            int exit = PassiveProgram.RunBaselineGate(
                delegate { return true; }, source, association, writer,
                delegate { return tick; }, delegate { return 100.0; }, true);
            H.Equal(1, exit, "lab inactive baseline nonzero exit");
            H.Equal(1, source.Captures, "lab baseline captures once");
            H.Equal(0, association.Calls, "association not observed after failed active check");
            Dictionary<string, object> parsed = ParseJson(writer.ToString().TrimEnd('\n'));
            H.Equal("worker_inactive", parsed["reason"], "lab baseline inactive fixed reason");
            H.Equal(false, parsed["healthy"], "lab baseline inactive unhealthy");
            Dictionary<string, object> checks = (Dictionary<string, object>)parsed["checks"];
            H.True(checks.ContainsKey("active") && !checks.ContainsKey("foreground"), "lab baseline uses active key");
            H.Equal(false, NullableBool(checks, "active"), "lab baseline active false");
            H.Equal(null, NullableBool(checks, "association"), "lab baseline association not observed");

            source = new MockPassiveSignalSource();
            source.Handler = delegate { return LabRaw(null); };
            writer = new StringWriter();
            exit = PassiveProgram.RunBaselineGate(
                delegate { return true; }, source, new MockAssociationProvider { Value = true }, writer,
                delegate { return tick; }, delegate { return 100.0; }, true);
            H.Equal(1, exit, "lab unknown baseline nonzero exit");
            H.Equal("worker_unknown", ParseJson(writer.ToString().TrimEnd('\n'))["reason"], "lab baseline unknown reason");

            // Warmup failure in lab emits terminal active schema with existing tcp_unknown.
            source = new MockPassiveSignalSource();
            source.Handler = delegate { return LabRaw(true); };
            writer = new StringWriter();
            int warmupCalls = 0;
            exit = PassiveProgram.RunBaselineGate(
                delegate { warmupCalls++; return false; }, source, new MockAssociationProvider { Value = true }, writer,
                delegate { return tick; }, delegate { return 100.0; }, true);
            H.Equal(1, exit, "lab warmup failure nonzero exit");
            H.Equal(1, warmupCalls, "lab warmup attempted once");
            H.Equal(0, source.Captures, "lab warmup failure performs no capture");
            parsed = ParseJson(writer.ToString().TrimEnd('\n'));
            H.Equal("tcp_unknown", parsed["reason"], "lab warmup failure keeps tcp_unknown");
            checks = (Dictionary<string, object>)parsed["checks"];
            H.True(checks.ContainsKey("active") && !checks.ContainsKey("foreground"), "lab warmup failure uses active key");
            H.Equal(null, NullableBool(checks, "active"), "lab warmup failure active unknown");

            // Existing raw fault precedence and healthy silent behavior.
            source = new MockPassiveSignalSource();
            source.Handler = delegate { return LabRaw(false, routes: false); };
            writer = new StringWriter();
            exit = PassiveProgram.RunBaselineGate(
                delegate { return true; }, source, new MockAssociationProvider { Value = true }, writer,
                delegate { return tick; }, delegate { return 100.0; }, true);
            H.Equal("routes_missing", ParseJson(writer.ToString().TrimEnd('\n'))["reason"], "existing routes fault preserved in lab baseline");

            source = new MockPassiveSignalSource();
            source.Handler = delegate { return LabRaw(true); };
            writer = new StringWriter();
            exit = PassiveProgram.RunBaselineGate(
                delegate { return true; }, source, new MockAssociationProvider { Value = true }, writer,
                delegate { return tick; }, delegate { return 100.0; }, true);
            H.Equal(0, exit, "healthy lab baseline passes");
            H.Equal("", writer.ToString(), "healthy lab baseline emits no terminal sample");

            // Marker-only lab source switches schema without explicit flag.
            LabMarkedSource marked = new LabMarkedSource { Raw = LabRaw(true) };
            writer = new StringWriter();
            exit = PassiveProgram.RunBaselineGate(
                delegate { return true; }, marked, new MockAssociationProvider { Value = true }, writer,
                delegate { return tick; }, delegate { return 100.0; });
            H.Equal(0, exit, "marked lab baseline healthy");
            LabMarkedSource markedDown = new LabMarkedSource { Raw = LabRaw(false) };
            writer = new StringWriter();
            exit = PassiveProgram.RunBaselineGate(
                delegate { return true; }, markedDown, new MockAssociationProvider { Value = true }, writer,
                delegate { return tick; }, delegate { return 100.0; });
            H.Equal(1, exit, "marked lab inactive baseline fails");
            Dictionary<string, object> markedChecks = (Dictionary<string, object>)ParseJson(writer.ToString().TrimEnd('\n'))["checks"];
            H.True(markedChecks.ContainsKey("active") && !markedChecks.ContainsKey("foreground"), "marked lab source uses active schema");
        }

        [HostTest]
        public static void LabWorkerGuardianAndEngineFailClosedWithWorkerReasons()
        {
            PassiveMonitorOptions options = new PassiveMonitorOptions
            {
                IntervalMs = 10, SamplingStallMs = 150, SampleAgeLimitMs = 500,
                HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
            };
            MockPassiveSignalSource source = new MockPassiveSignalSource();
            source.Handler = delegate { return LabRaw(false); };
            BridgeMonitorGuardian guardian = new BridgeMonitorGuardian(
                () => source, options, new MockAssociationProvider { Value = true });
            try
            {
                guardian.Start();
                string failure;
                H.False(guardian.WaitForFirstSampleAndCheck(300, out failure), "guardian rejects inactive worker");
                H.Equal("worker_inactive", failure, "guardian reports worker_inactive");
            }
            finally
            {
                guardian.Stop();
                guardian.WaitForThreads(1000);
            }

            MockPassiveSignalSource unknownSource = new MockPassiveSignalSource();
            unknownSource.Handler = delegate { return LabRaw(null); };
            BridgeMonitorGuardian unknownGuardian = new BridgeMonitorGuardian(
                () => unknownSource, options, new MockAssociationProvider { Value = true });
            try
            {
                unknownGuardian.Start();
                string failure;
                H.False(unknownGuardian.WaitForFirstSampleAndCheck(300, out failure), "guardian rejects unknown worker");
                H.Equal("worker_unknown", failure, "guardian reports worker_unknown");
            }
            finally
            {
                unknownGuardian.Stop();
                unknownGuardian.WaitForThreads(1000);
            }

            H.Equal("not_ready", ProtocolReason.Map("worker_inactive"), "worker_inactive maps to fixed not_ready complement");
            H.Equal("not_ready", ProtocolReason.Map("worker_unknown"), "worker_unknown maps to fixed not_ready complement");
            H.Equal("not_ready", ProtocolReason.Map("foreground_lost"), "existing foreground fault mapping unchanged");
            H.Equal("not_ready", ProtocolReason.Map("foreground_unknown"), "existing foreground unknown mapping unchanged");

            // Host engine prepare with inactive worker proof fails closed before activation.
            HostOptions hostOptions = new HostOptions
            {
                PassiveOptions = new PassiveMonitorOptions
                {
                    IntervalMs = 10, SamplingStallMs = 150, SampleAgeLimitMs = 500,
                    HeartbeatTimeoutMs = 500, EmergencyPollMs = 5, InitialSampleWaitMs = 150
                }
            };
            HostContext context = H.NewContext("B1-A", hostOptions);
            context.PassiveSource.Handler = delegate { return LabRaw(false); };
            HostReply prepare = H.Send(context, "prepare");
            H.Equal("error", prepare.State, "lab inactive prepare fails closed");
            H.Equal("not_ready", prepare.Reason, "lab inactive prepare fixed reply reason");
            H.Equal(true, prepare.CleanupVerified, "lab inactive prepare no radio cleanup needed");
            H.Equal(0, context.Backend.ConnectCalls + context.Backend.StartGroupCalls, "no activation after inactive worker proof");
            H.True(WaitUntil(() => context.PassiveSource.DisposeCalls == 1, 500), "failed prepare disposes lab source");
            H.Equal("stopped", H.Send(context, "stop").State, "stop after failed lab prepare");

            // Supervisor prepared on active proof then fails closed live when disarmed.
            HostContext live = H.NewContext("B1-A", hostOptions);
            live.PassiveSource.Handler = delegate { return LabRaw(true); };
            HostReply livePrepare = H.Send(live, "prepare");
            H.Equal("ready", livePrepare.State, "active lab worker prepare ready");
            live.PassiveSource.Handler = delegate { return LabRaw(false); };
            H.True(WaitUntil(() => live.Engine.GuardianFailureCode == "worker_inactive", 500), "live supervisor records worker_inactive");
            HostReply liveStatus = H.Send(live, "status");
            H.Equal("error", liveStatus.State, "status fails closed after lab disarm");
            H.Equal("not_ready", liveStatus.Reason, "lab disarm status fixed reason");
            HostReply liveStart = H.Send(live, "start");
            H.Equal("error", liveStart.State, "start refused after lab disarm");
            H.Equal("not_ready", liveStart.Reason, "lab disarm start fixed reason");
            H.Equal(0, live.Backend.ConnectCalls + live.Backend.StartGroupCalls, "no activation after live disarm");
            H.Equal("stopped", H.Send(live, "stop").State, "stopped after live disarm");
        }

        [HostTest]
        public static void NativeWorkerFileReaderRejectsMalformedLinkedAndMissingEvidence()
        {
            string root = Path.Combine(Path.GetTempPath(), "fastshare-lab-worker-" + Guid.NewGuid().ToString("N"));
            string dir = Path.Combine(root, "FastShare", "direct-bridge");
            string file = Path.Combine(dir, "worker.json");
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllBytes(file, WorkerBytes(4242, 7, 123456));
                LabWorkerProofRecord record;
                H.Equal(LabWorkerProofFileStatus.Valid, LabWorkerProofFile.ReadStrict(root, out record), "strict native reader accepts valid file");
                H.True(record != null, "reader returns parsed record");
                H.Equal(4242u, record.Pid, "reader pid");
                H.Equal(7L, record.Seq, "reader seq");
                H.Equal(123456L, record.TickMs, "reader tick");

                byte[] valid = WorkerBytes(4242, 8, 123457);
                byte[] withBom = new byte[3 + valid.Length];
                Buffer.BlockCopy(new byte[] { 0xEF, 0xBB, 0xBF }, 0, withBom, 0, 3);
                Buffer.BlockCopy(valid, 0, withBom, 3, valid.Length);
                File.WriteAllBytes(file, withBom);
                H.Equal(LabWorkerProofFileStatus.Malformed, LabWorkerProofFile.ReadStrict(root, out record), "BOM evidence rejected malformed");
                H.Equal(null, record, "malformed returns no record");

                File.WriteAllBytes(file, Encoding.ASCII.GetBytes(Encoding.ASCII.GetString(valid) + "\n"));
                H.Equal(LabWorkerProofFileStatus.Malformed, LabWorkerProofFile.ReadStrict(root, out record), "extra newline rejected malformed");

                File.WriteAllBytes(file, valid);
                string hardlink = Path.Combine(dir, "worker-link.json");
                H.True(CreateHardLinkW(hardlink, file, IntPtr.Zero), "hard link created for test");
                H.Equal(LabWorkerProofFileStatus.Untrusted, LabWorkerProofFile.ReadStrict(root, out record), "hard-linked evidence rejected untrusted");
                File.Delete(hardlink);

                H.Equal(LabWorkerProofFileStatus.Valid, LabWorkerProofFile.ReadStrict(root, out record), "valid evidence restored after removing link");

                File.Delete(file);
                H.Equal(LabWorkerProofFileStatus.Absent, LabWorkerProofFile.ReadStrict(root, out record), "missing file absent");
                Directory.Delete(Path.Combine(root, "FastShare"), true);
                H.Equal(LabWorkerProofFileStatus.Absent, LabWorkerProofFile.ReadStrict(root, out record), "missing bridge directory absent");
                H.Equal(LabWorkerProofFileStatus.Untrusted, LabWorkerProofFile.ReadStrict("relative-root", out record), "relative root untrusted");
                H.Equal(LabWorkerProofFileStatus.Untrusted, LabWorkerProofFile.ReadStrict(root + Path.GetTempPath(), out record), "invalid root untrusted");
            }
            finally
            {
                try { if (Directory.Exists(root)) Directory.Delete(root, true); }
                catch { }
            }
        }

        [HostTest]
        public static void NativeWorkerFileReaderSurvivesAtomicReplacement()
        {
            string root = Path.Combine(Path.GetTempPath(), "fastshare-lab-atomic-" + Guid.NewGuid().ToString("N"));
            string dir = Path.Combine(root, "FastShare", "direct-bridge");
            string file = Path.Combine(dir, "worker.json");
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllBytes(file, WorkerBytes(4242, 1, 1000));
                int bad = 0;
                int reads = 0;
                bool writerDone = false;
                Thread writer = new Thread(delegate()
                {
                    for (int i = 2; i <= 250; i++)
                    {
                        string temp = file + ".tmp-" + Guid.NewGuid().ToString("N");
                        File.WriteAllBytes(temp, WorkerBytes(4242, i, 1000 + i));
                        bool moved = false;
                        for (int attempt = 0; attempt < 50 && !moved; attempt++)
                        {
                            moved = MoveFileExW(temp, file, 1);
                            if (!moved) Thread.Sleep(1);
                        }
                        H.True(moved, "atomic replacement succeeds under reader");
                        Thread.Sleep(1);
                    }
                    writerDone = true;
                });
                writer.IsBackground = true;
                writer.Start();
                while (!writerDone)
                {
                    LabWorkerProofRecord record;
                    LabWorkerProofFileStatus status = LabWorkerProofFile.ReadStrict(root, out record);
                    reads++;
                    if (status != LabWorkerProofFileStatus.Valid) bad++;
                }
                writer.Join();
                H.True(reads > 0, "reader ran during replacement");
                H.Equal(0, bad, "atomic replacement never exposes partial or untrusted evidence");
            }
            finally
            {
                try { if (Directory.Exists(root)) Directory.Delete(root, true); }
                catch { }
            }
        }

        [HostTest]
        public static void LabWorkerProofSourceConstraintsNoFocusAndNormalForegroundIntact()
        {
            string root = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."));
            string passiveDir = Path.Combine(root, "src", "passive");
            string workerSource = File.ReadAllText(Path.Combine(passiveDir, "LabWorkerProof.cs"));
            string nativeSource = File.ReadAllText(Path.Combine(passiveDir, "NativeWindowsPassiveSource.cs"));
            string models = File.ReadAllText(Path.Combine(passiveDir, "PassiveModels.cs"));
            string foreground = File.ReadAllText(Path.Combine(passiveDir, "ForegroundOwnership.cs"));
            string program = File.ReadAllText(Path.Combine(passiveDir, "PassiveProgram.cs"));

            H.False(workerSource.Contains("GetForegroundWindow"), "worker proof never queries foreground window");
            H.False(workerSource.Contains("GetWindowThreadProcessId"), "worker proof never queries foreground window ownership");
            H.False(workerSource.Contains("SetForegroundWindow") || workerSource.Contains("ShowWindow") || workerSource.Contains("SetWindowPos"), "worker proof has no focus activation APIs");
            H.True(workerSource.Contains("OpenProcess") && workerSource.Contains("QueryFullProcessImageNameW"), "worker proof queries exact process identity");
            H.True(workerSource.Contains("NumberOfLinks != 1"), "worker reader rejects linked evidence");
            H.True(workerSource.Contains("FILE_ATTRIBUTE_REPARSE_POINT"), "worker reader rejects reparse links");
            H.True(workerSource.Contains("nowTick - record.TickMs >= 500"), "worker proof enforces <500ms freshness");
            H.True(workerSource.Contains("record.TickMs > nowTick"), "worker proof rejects future ticks");
            H.True(workerSource.Contains("record.Seq <= _lastSeq || record.TickMs < _lastTickMs"), "worker proof enforces monotonic seq/time");
            H.True(workerSource.Contains("!record.Armed"), "worker proof fails closed on disarm");
            H.True(nativeSource.Contains("foregroundSelection.UsesLabWorkerProof"), "native source selects worker proof only for exact lab selection");
            H.True(nativeSource.Contains("new LabWorkerProofTracker("), "lab source constructs live worker proof tracker");
            H.True(nativeSource.Contains("public bool UsesLabWorkerProof"), "lab source advertises worker-proof mode");
            H.True(models.Contains("WorkerInactive = \"worker_inactive\"") && models.Contains("WorkerUnknown = \"worker_unknown\""), "worker reason codes are fixed");
            H.True(models.Contains("if (c.WorkerProof) sb.Append(\",\\\"active\\\":\")"), "lab JSON emits active key");
            H.True(models.Contains("else sb.Append(\",\\\"foreground\\\":\")"), "normal JSON keeps foreground key");
            H.True(foreground.Contains("if (_selection == null) return null;"), "normal foreground tracker unchanged");
            H.True(program.Contains("foregroundSelection.UsesLabWorkerProof"), "lab passive program gates 30s warmup and baseline by exact lab selection");
            H.True(program.Contains("labWorkerProof ? 120 : 8"), "lab 30s warmup and normal 2s warmup preserved");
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
    }
}
