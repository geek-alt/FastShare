using System;
using System.Collections.Generic;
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
    }
}
