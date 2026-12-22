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
                        bool labWorkerProof = foregroundSelection != null
                            && foregroundSelection.UsesLabWorkerProof;
                        // Initial WLAN/COM setup takes place before timed sampling.
                        // A failed baseline emits one terminal unhealthy sample so
                        // the host guard reports the specific fixed reason, then exits.
                        int baselineExit = RunBaselineGate(
                            delegate { return source.WarmupPersistentControls(labWorkerProof ? 120 : 8, null); },
                            source, associationProvider, writer,
                            PassiveClock.TickNowMs, PassiveClock.MonotonicMs,
                            labWorkerProof);
                        if (baselineExit != 0) return baselineExit;
                    }
                    double nextDue = FirstSampleDue(PassiveClock.MonotonicMs(), intervalMs,
                        verifyAssociation && source.UsesLabWorkerProof);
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

        internal static int RunBaselineGate(
            Func<bool> warmup,
            IPassiveSignalSource source,
            IPassiveAssociationProvider associationProvider,
            TextWriter writer,
            Func<long> tickProvider,
            Func<double> monotonicMsProvider,
            bool workerProof = false)
        {
            ILabWorkerProofSource workerSource = source as ILabWorkerProofSource;
            bool labWorkerProof = workerProof || (workerSource != null && workerSource.UsesLabWorkerProof);
            if (warmup == null || !warmup())
            {
                // No extra Capture after warm-up failure: all checks stay unknown
                // and the terminal reason identifies the failed TCP baseline setup.
                PassiveSample unavailableBaseline = new PassiveSample
                {
                    Version = PassiveMonitorOptions.SchemaVersion,
                    Endpoint = "windows",
                    Seq = 1,
                    SampledMs = tickProvider(),
                    ElapsedMs = 0,
                    Healthy = false,
                    Reason = PassiveReasonCodes.TcpUnknown,
                    Checks = new PassiveChecks { WorkerProof = labWorkerProof }
                };
                WriteSample(writer, unavailableBaseline);
                return 1;
            }
            long sampledMs = tickProvider();
            double startedMs = monotonicMsProvider();
            PassiveRawObservation baseline = null;
            try { baseline = source != null ? source.Capture() : null; }
            catch { baseline = null; }
            bool effectiveWorkerProof = labWorkerProof || (baseline != null && baseline.WorkerProof);
            bool rawOk = baseline != null
                && baseline.Wifi == true && baseline.Vpn == true && baseline.Routes == true
                && (effectiveWorkerProof ? baseline.Active == true : baseline.Foreground == true)
                && baseline.Tcp == true;
            bool? association = null;
            if (rawOk)
            {
                try { association = associationProvider != null ? associationProvider.Observe() : null; }
                catch { association = null; }
            }
            if (!rawOk || association != true)
            {
                double elapsed = monotonicMsProvider() - startedMs;
                if (double.IsNaN(elapsed) || double.IsInfinity(elapsed) || elapsed < 0) elapsed = 0;
                if (elapsed > int.MaxValue) elapsed = int.MaxValue;
                int elapsedMs = (int)Math.Round(elapsed, MidpointRounding.AwayFromZero);
                // Evaluate with zero elapsed to preserve the specific failed-check
                // reason, then record the real cold collection duration. No second
                // Capture/Observe is attempted after baseline failure.
                PassiveSample terminal = PassiveSampleEvaluator.Evaluate(
                    1, sampledMs, 0, baseline, association, effectiveWorkerProof);
                terminal.ElapsedMs = elapsedMs;
                WriteSample(writer, terminal);
                return 1;
            }
            return 0;
        }

        // The silent association baseline already consumed a worker sequence.
        // Give the publisher one normal interval before demanding the next one.
        internal static double FirstSampleDue(double now, int intervalMs, bool workerBaseline)
        {
            return workerBaseline ? now + intervalMs : now;
        }

        private static void WriteSample(TextWriter writer, PassiveSample sample)
        {
            writer.Write(PassiveJson.Serialize(sample));
            writer.Write('\n');
            writer.Flush();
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
