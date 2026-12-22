using System;
using System.IO;
using System.Text;
using System.Threading;

namespace FastShare.WiFiDirect.Windows.Passive
{
    /// <summary>
    /// Standalone B0 passive sampler. Reads Native WLAN (opcodes 6, 8, 19 only
    /// by default, plus opt-in public opcode 7 via the separate narrow
    /// association provider only when --verify-association is supplied),
    /// adapter/route IPv4/IPv6 VPN state, optional explicit foreground-process
    /// ownership evidence (default unknown) and a persistent baseline of
    /// established TCP controls. Default association remains unknown. No runtime projection,
    /// authorization call, discovery, radio activation, transport creation or
    /// payload operation exists.
    /// stdout contains one compact JSON sample line per sample and nothing else.
    /// </summary>
    public static class PassiveProgram
    {
        public static int Main(string[] args)
        {
            int samples;
            int intervalMs;
            PassiveForegroundSelection foregroundSelection;
            bool verifyAssociation;
            if (!PassiveCommandLine.TryParse(args, out samples, out intervalMs, out foregroundSelection, out verifyAssociation)) return 2;
            try
            {
                using (Stream stdout = Console.OpenStandardOutput())
                using (StreamWriter writer = new StreamWriter(stdout, new UTF8Encoding(false), 4096, false) { AutoFlush = false })
                using (NativeWindowsPassiveSource source = new NativeWindowsPassiveSource(foregroundSelection))
                using (NativeWindowsAssociationProvider associationProvider = verifyAssociation ? new NativeWindowsAssociationProvider() : null)
                {
                    // Match the connection guardian: freeze only TCP controls
                    // that survive the full idle observation.
                    if (verifyAssociation)
                    {
                        bool lab = foregroundSelection != null && string.Equals(
                            Path.GetFileName(Path.GetDirectoryName(foregroundSelection.ImagePath)),
                            "bin-direct-file", StringComparison.OrdinalIgnoreCase);
                        if (!source.WarmupPersistentControls(lab ? 120 : 8, null)) return 1;
                        // Initial WLAN/COM setup takes place before timed sampling.
                        // Validate all baseline values; a failed check is terminal.
                        PassiveRawObservation baseline = source.Capture();
                        if (baseline.Wifi != true || baseline.Vpn != true || baseline.Routes != true ||
                            baseline.Foreground != true || baseline.Tcp != true ||
                            associationProvider.Observe() != true) return 1;
                    }
                    double nextDue = PassiveClock.MonotonicMs();
                    long lastSampledMs = long.MinValue;
                    for (int seq = 1; seq <= samples; seq++)
                    {
                        WaitUntil(nextDue);
                        // The consumer requires strictly increasing sampled_ms for
                        // every new sequence number. At very short intervals wait
                        // for the next GetTickCount64 millisecond.
                        if (seq > 1)
                        {
                            while (PassiveClock.TickNowMs() <= lastSampledMs) Thread.Sleep(1);
                        }
                        PassiveSample sample = PassiveSampleCollector.Collect(
                            seq, source, associationProvider, PassiveClock.TickNowMs, PassiveClock.MonotonicMs);
                        lastSampledMs = sample.SampledMs;
                        writer.Write(PassiveJson.Serialize(sample));
                        writer.Write('\n');
                        writer.Flush();
                        nextDue += intervalMs;
                        double now = PassiveClock.MonotonicMs();
                        if (nextDue < now) nextDue = now;
                    }
                }
                return 0;
            }
            catch
            {
                return 1;
            }
        }

        private static void WaitUntil(double dueMonoMs)
        {
            while (true)
            {
                double remaining = dueMonoMs - PassiveClock.MonotonicMs();
                if (remaining <= 0) return;
                if (remaining > 3.0)
                {
                    int sleep = (int)Math.Floor(remaining - 2.0);
                    if (sleep > 20) sleep = 20;
                    if (sleep > 0) Thread.Sleep(sleep);
                    else Thread.SpinWait(100);
                }
                else
                {
                    Thread.SpinWait(200);
                }
            }
        }
    }
}
