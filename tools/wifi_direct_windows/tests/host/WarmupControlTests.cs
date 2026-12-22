using System;
using System.Collections.Generic;
using System.IO;
using FastShare.WiFiDirect.Windows.Host;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.WiFiDirect.Windows.Host.Tests
{
    public static class WarmupControlTests
    {
        private static HashSet<string> Set(params string[] keys)
        {
            return new HashSet<string>(keys, StringComparer.Ordinal);
        }

        [HostTest]
        public static void WarmupFreezesIntersectionAndDetectsControlLoss()
        {
            Queue<HashSet<string>> reads = new Queue<HashSet<string>>();
            reads.Enqueue(Set("a", "b", "c"));
            reads.Enqueue(Set("b", "c", "d"));
            reads.Enqueue(Set("b", "c", "e"));
            HashSet<string> afterWarmup = Set("b", "c");
            int readCalls = 0;
            NativeWindowsPassiveSource source = new NativeWindowsPassiveSource(null, current =>
            {
                readCalls++;
                HashSet<string> selected = reads.Count > 0 ? reads.Dequeue() : afterWarmup;
                foreach (string key in selected) current.Add(key);
                return true;
            });
            int sleeps = 0;
            bool warm = source.WarmupPersistentControls(2, ms => sleeps += ms);
            H.Equal(true, warm, "warmup succeeds with persistent controls");
            H.Equal(3, readCalls, "one read per warmup observation");
            H.Equal(500, sleeps, "warmup sleeps 250ms between observations");
            H.Equal(true, source.CaptureTcp(), "frozen persistent controls present -> true");
            afterWarmup.Remove("b");
            H.Equal(false, source.CaptureTcp(), "frozen control missing -> false");
            H.Equal(false, source.SelectPersistentControls(true), "cannot refreeze after capture");
            afterWarmup.Add("b");
            H.Equal(true, source.CaptureTcp(), "refreeze refusal did not corrupt frozen baseline");
        }

        [HostTest]
        public static void WarmupReadFailureLatchesFailClosedWithoutFreshBaseline()
        {
            int call = 0;
            bool readerResult = true;
            NativeWindowsPassiveSource source = new NativeWindowsPassiveSource(null, current =>
            {
                call++;
                if (!readerResult) return false;
                current.Add("a");
                current.Add("b");
                return true;
            });
            readerResult = false;
            bool warm = source.WarmupPersistentControls(2, ms => { });
            H.Equal(false, warm, "warmup fails on TCP read failure");
            H.Equal(1, call, "warmup stopped at first failed observation");
            readerResult = true;
            H.Equal(null, source.CaptureTcp(), "failed warmup latches unknown TCP, never captures fresh baseline");
            H.Equal(false, source.SelectPersistentControls(true), "failed warmup cannot be recovered by refreeze");
            H.Equal(null, source.CaptureTcp(), "still fail-closed after refused recovery");
        }

        [HostTest]
        public static void WarmupEmptyIntersectionOrEmptyFreezeLatchesFailure()
        {
            Queue<HashSet<string>> reads = new Queue<HashSet<string>>();
            reads.Enqueue(Set("a"));
            reads.Enqueue(Set("b"));
            NativeWindowsPassiveSource disjoint = new NativeWindowsPassiveSource(null, current =>
            {
                if (reads.Count == 0) { current.Add("a"); return true; }
                foreach (string key in reads.Dequeue()) current.Add(key);
                return true;
            });
            H.Equal(false, disjoint.WarmupPersistentControls(1, ms => { }), "empty intersection fails warmup");
            H.Equal(null, disjoint.CaptureTcp(), "empty intersection latches unknown TCP");

            NativeWindowsPassiveSource empty = new NativeWindowsPassiveSource(null, current => true);
            H.Equal(false, empty.WarmupPersistentControls(0, ms => { }), "empty final control set fails freeze");
            H.Equal(null, empty.CaptureTcp(), "empty freeze latches unknown TCP");
        }

        [HostTest]
        public static void StandaloneWithoutWarmupStillBindsBaselineOnFirstCapture()
        {
            HashSet<string> current = Set("a", "b");
            bool readOk = true;
            NativeWindowsPassiveSource source = new NativeWindowsPassiveSource(null, target =>
            {
                if (!readOk) return false;
                foreach (string key in current) target.Add(key);
                return true;
            });
            H.Equal(true, source.CaptureTcp(), "standalone first capture binds non-empty baseline");
            current.Remove("a");
            H.Equal(false, source.CaptureTcp(), "standalone loses control -> false");
            current.Add("a");
            readOk = false;
            H.Equal(null, source.CaptureTcp(), "standalone read failure -> unknown");
        }

        [HostTest]
        public static void WarmTcp30TracksIntersectionForThirtySecondsThenFreezes()
        {
            HashSet<string> current = Set("a", "b");
            int readCalls = 0;
            int sleptMs = 0;
            NativeWindowsPassiveSource source = new NativeWindowsPassiveSource(null, target =>
            {
                readCalls++;
                foreach (string key in current) target.Add(key);
                return true;
            });
            H.Equal(true, source.WarmupPersistentControls(120, ms => sleptMs += ms), "120-interval warmup freezes persistent controls");
            H.Equal(121, readCalls, "initial observation plus one per 250ms interval");
            H.Equal(30000, sleptMs, "120 x 250ms = 30s intersection tracking");
            H.Equal(true, source.CaptureTcp(), "frozen survivors remain checked");
            current.Remove("a");
            H.Equal(false, source.CaptureTcp(), "loss of any frozen control is detected after freeze");
        }

        [HostTest]
        public static void WarmTcp30HostWiringIsOptInGatedAndFailClosed()
        {
            string root = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."));
            string program = File.ReadAllText(Path.Combine(root, "src", "host", "Program.cs"));
            H.True(program.Contains("\"--warm-tcp-30\""), "host exposes opt-in --warm-tcp-30 flag");
            H.True(program.Contains("warmTcp30 && (!verifyAssociation || foregroundSelection == null)"), "30s mode requires verify-association and exact foreground selection");
            H.True(program.Contains("WarmupPersistentControls(120, null)"), "30s mode tracks 120 x 250ms before freezing");
            H.True(program.Contains("WarmupPersistentControls(8, null)"), "default 2s warm-up remains unchanged");
            H.True(program.Contains("_source.CaptureTcp()"), "prewarmed source keeps checking frozen controls while waiting");
            H.True(program.Contains("_failed = true"), "control loss latches failure");
            H.True(program.Contains("_checkerDone.Wait"), "guardian handoff waits for in-flight checker observation");
            H.True(program.Contains("Thread.Sleep(50)"), "checker samples at bounded intervals before handoff");
            H.False(program.Contains("SelectPersistentControls"), "30s host never reselects or refreezes controls");
            H.Equal(1, CountOccurrences(program, "tcp-ready"), "tcp-ready line is emitted exactly once in source");
            H.True(program.Contains("Encoding.ASCII.GetBytes(\"tcp-ready\\n\")"), "tcp-ready is newline terminated");
            H.True(program.Contains("stdout.Flush()"), "tcp-ready is flushed to stdout");
            H.True(program.IndexOf("warmTcp.Start()", StringComparison.Ordinal) < program.IndexOf("Console.OpenStandardInput()", StringComparison.Ordinal), "prewarm starts before stdin is read");
            H.True(program.IndexOf("tcp-ready", StringComparison.Ordinal) < program.IndexOf("DirectBridgeHostLoop.Run", StringComparison.Ordinal), "tcp-ready precedes normal commands");
            H.True(program.Contains("warmTcp.Shutdown()"), "prewarmed source cleanup is wired into finally");
        }

        private static int CountOccurrences(string text, string value)
        {
            int count = 0;
            int index = 0;
            while ((index = text.IndexOf(value, index, StringComparison.Ordinal)) >= 0)
            {
                count++;
                index += value.Length;
            }
            return count;
        }
    }
}
