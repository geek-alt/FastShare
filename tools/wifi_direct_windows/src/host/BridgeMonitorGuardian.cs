using System;
using System.Diagnostics;
using System.Threading;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.WiFiDirect.Windows.Host
{
    /// <summary>
    /// Bridge-side emergency guardian. It runs the persistent native passive
    /// monitor and an independent monotonic guard thread. The guard thread never
    /// takes the bridge engine lock or transport/IPC locks: on failure it invokes
    /// a lock-free cancellation closure that cancels the adapter run token and
    /// calls DiagnosticSession.CancelAsync directly. Monitor sampling and the
    /// guard loop are separate background threads for the whole start-to-cleanup
    /// interval.
    /// </summary>
    internal sealed class BridgeMonitorGuardian
    {
        private readonly Func<IPassiveSignalSource> _sourceFactory;
        private readonly PassiveMonitorOptions _options;
        private readonly IPassiveAssociationProvider _associationProvider;
        private readonly ManualResetEventSlim _stopEvent = new ManualResetEventSlim(false);
        private PersistentPassiveMonitor _monitor;
        private Thread _guardThread;
        private int _heartbeatArmed;
        private long _heartbeatDeadlineTicks;
        private string _failureReason;
        private Action _cancelAction;
        private int _cancelInvoked;
        private double _tripMonoMs;
        private double _cancelInvokedMonoMs;
        private bool _started;
        private bool _stopRequested;

        public BridgeMonitorGuardian(
            Func<IPassiveSignalSource> sourceFactory,
            PassiveMonitorOptions options,
            IPassiveAssociationProvider associationProvider = null)
        {
            if (sourceFactory == null) throw new ArgumentNullException("sourceFactory");
            PassiveMonitorOptions selected = options ?? new PassiveMonitorOptions();
            selected.Validate();
            _sourceFactory = sourceFactory;
            _options = selected;
            _associationProvider = associationProvider;
        }

        public string FailureReason
        {
            get { return Volatile.Read(ref _failureReason); }
        }

        public double? LastCancelLatencyMs
        {
            get
            {
                double start = Volatile.Read(ref _tripMonoMs);
                double end = Volatile.Read(ref _cancelInvokedMonoMs);
                if (start <= 0 || end < start) return null;
                return end - start;
            }
        }

        internal PassiveMonitorOptions Options
        {
            get { return _options; }
        }

        internal PersistentPassiveMonitor Monitor
        {
            get { return _monitor; }
        }

        public void Start()
        {
            lock (_stopEvent)
            {
                if (_started) return;
                if (_stopRequested) throw new InvalidOperationException("guardian_stopped");
                Volatile.Write(ref _heartbeatArmed, 0);
                Volatile.Write(ref _heartbeatDeadlineTicks, 0L);
                IPassiveSignalSource source = _sourceFactory();
                if (source == null) throw new InvalidOperationException("monitor_source_unavailable");
                PersistentPassiveMonitor monitor;
                try
                {
                    monitor = new PersistentPassiveMonitor(source, _options, _associationProvider);
                }
                catch
                {
                    try { source.Dispose(); }
                    catch { }
                    throw;
                }
                _monitor = monitor;
                monitor.Start();
                _guardThread = new Thread(GuardLoop)
                {
                    IsBackground = true,
                    Name = "fastshare-passive-guardian"
                };
                _started = true;
                _guardThread.Start();
            }
        }

        /// <summary>
        /// Arms/extends the active-bridge heartbeat deadline. Only an accepted,
        /// session-bound start or renew command may call this, using the command's
        /// issued_ms so the hard deadline is issuance + 500 ms (minus any age the
        /// command already had when received). Returns false if the command is
        /// stale (age >= heartbeat timeout) or the guardian already failed.
        /// </summary>
        public bool ArmActiveHeartbeat(long issuedMs, long nowTickMs)
        {
            if (Volatile.Read(ref _failureReason) != null) return false;
            long ageMs = nowTickMs - issuedMs;
            int timeoutMs = _options.HeartbeatTimeoutMs;
            if (ageMs < 0 || ageMs >= timeoutMs) return false;
            long nowTicks = Stopwatch.GetTimestamp();
            if (Volatile.Read(ref _heartbeatArmed) != 0
                && nowTicks >= Volatile.Read(ref _heartbeatDeadlineTicks))
            {
                // A late renew arriving after the previous active deadline can
                // never revive the session, even before the guard thread polls.
                Trip("supervisor_heartbeat_lost");
                return false;
            }
            long remainingMs = timeoutMs - ageMs;
            long frequency = Stopwatch.Frequency;
            long remainingTicks = remainingMs <= 0
                ? 0
                : (long)Math.Ceiling(remainingMs * (double)frequency / 1000.0);
            long deadlineTicks = remainingTicks >= long.MaxValue - nowTicks
                ? long.MaxValue
                : nowTicks + remainingTicks;
            Volatile.Write(ref _heartbeatDeadlineTicks, deadlineTicks);
            Volatile.Write(ref _heartbeatArmed, 1);
            return true;
        }

        /// <summary>
        /// Fails the guardian closed from the engine thread when the protocol
        /// clock proves the active start/renew heartbeat expired (for example in
        /// injected-clock tests or a late renew race). Cancellation remains
        /// lock-free and atomic with the guard thread's own failure path.
        /// </summary>
        public bool FailClosed(string reason)
        {
            string code = string.IsNullOrEmpty(reason) ? "monitor_guardian_error" : reason;
            bool first = Trip(code);
            try { Stop(); } catch { }
            return first;
        }

        /// <summary>
        /// Registers the lock-free emergency cancellation closure. If a failure
        /// already occurred, it is invoked immediately once.
        /// </summary>
        public void AttachCancelAction(Action cancelAction)
        {
            if (cancelAction == null) return;
            Interlocked.Exchange(ref _cancelAction, cancelAction);
            if (Volatile.Read(ref _failureReason) != null) InvokeCancelOnce(cancelAction);
        }

        public bool WaitForFirstSampleAndCheck(int timeoutMs, out string failure)
        {
            double deadline = NowMonoMs() + Math.Max(0, timeoutMs);
            while (true)
            {
                failure = Volatile.Read(ref _failureReason);
                if (failure != null) return false;
                PersistentPassiveMonitor monitor = _monitor;
                if (monitor != null)
                {
                    PassiveMonitorState state = monitor.LatestState;
                    if (state != null && state.Latest != null) break;
                }
                double remaining = deadline - NowMonoMs();
                if (remaining <= 0) break;
                int sleep = Math.Min(10, Math.Max(1, (int)Math.Ceiling(remaining)));
                if (monitor != null) monitor.WaitForSample(sleep);
                else Thread.Sleep(sleep);
            }
            failure = Volatile.Read(ref _failureReason);
            if (failure != null) return false;
            failure = EvaluateNow(NowMonoMs());
            if (failure == null)
            {
                PersistentPassiveMonitor monitor = _monitor;
                if (monitor == null || monitor.LatestState == null || monitor.LatestState.Latest == null)
                    failure = "sampling_stalled";
            }
            return failure == null;
        }

        /// <summary>
        /// Checks the current sample/liveness just before bridge activation.
        /// Any failure is recorded and cancels an attached session.
        /// </summary>
        public string CheckBeforeStart()
        {
            string existing = Volatile.Read(ref _failureReason);
            if (existing != null) return existing;
            string failure = EvaluateNow(NowMonoMs());
            if (failure != null)
            {
                Trip(failure);
                return failure;
            }
            return null;
        }

        public void Stop()
        {
            _stopRequested = true;
            _stopEvent.Set();
            PersistentPassiveMonitor monitor = _monitor;
            if (monitor != null) monitor.Stop();
        }

        public bool WaitForThreads(int milliseconds)
        {
            Thread guard = _guardThread;
            PersistentPassiveMonitor monitor = _monitor;
            long start = Stopwatch.GetTimestamp();
            bool guardDone = true;
            if (guard != null && guard != Thread.CurrentThread && guard.IsAlive)
                guardDone = guard.Join(Math.Max(0, milliseconds));
            long elapsed = (long)((Stopwatch.GetTimestamp() - start) * 1000.0 / Stopwatch.Frequency);
            int remaining = Math.Max(0, milliseconds - (int)elapsed);
            bool monitorDone = monitor == null || monitor.WaitForExit(remaining);
            return guardDone && monitorDone;
        }

        private void GuardLoop()
        {
            try
            {
                while (true)
                {
                    if (_stopEvent.Wait(_options.EmergencyPollMs)) return;
                    if (Volatile.Read(ref _failureReason) != null)
                    {
                        try { Stop(); } catch { }
                        return;
                    }
                    string failure = EvaluateNow(NowMonoMs());
                    if (failure != null)
                    {
                        Trip(failure);
                        try { Stop(); } catch { }
                        return;
                    }
                }
            }
            catch
            {
                Trip("monitor_guardian_error");
                try { Stop(); } catch { }
            }
        }

        private string EvaluateNow(double nowMonoMs)
        {
            if (Volatile.Read(ref _heartbeatArmed) != 0)
            {
                long deadlineTicks = Volatile.Read(ref _heartbeatDeadlineTicks);
                if (Stopwatch.GetTimestamp() >= deadlineTicks)
                    return "supervisor_heartbeat_lost";
            }
            if (_monitor == null) return "monitor_not_started";
            PassiveMonitorState state = _monitor.LatestState;
            if (state == null) return "monitor_not_started";
            PassiveSample latest = state.Latest;
            if (latest == null)
            {
                if (state.CollectionStartMonoMs > 0 && nowMonoMs - state.CollectionStartMonoMs >= _options.SamplingStallMs)
                    return "sampling_stalled";
                if (nowMonoMs - state.StartedMonoMs >= _options.SamplingStallMs)
                    return "sampling_stalled";
                return null;
            }
            if (state.CollectionStartMonoMs > 0 && nowMonoMs - state.CollectionStartMonoMs >= _options.SamplingStallMs)
                return "sampling_stalled";
            if (nowMonoMs - state.LatestSampleStartMonoMs > _options.SampleAgeLimitMs)
                return "sample_age_exceeded";
            if (!latest.Healthy)
                return string.IsNullOrEmpty(latest.Reason) ? "wifi_unknown" : latest.Reason;
            return null;
        }

        private bool Trip(string reason)
        {
            string existing = Interlocked.CompareExchange(ref _failureReason, reason, null);
            if (existing != null) return false;
            double tripAt = NowMonoMs();
            Volatile.Write(ref _tripMonoMs, tripAt);
            Action action = Volatile.Read(ref _cancelAction);
            if (action != null) InvokeCancelOnce(action);
            return true;
        }

        private void InvokeCancelOnce(Action action)
        {
            if (Interlocked.Exchange(ref _cancelInvoked, 1) != 0) return;
            try { action(); }
            catch { }
            Volatile.Write(ref _cancelInvokedMonoMs, NowMonoMs());
        }

        private static double NowMonoMs()
        {
            return Stopwatch.GetTimestamp() * 1000.0 / Stopwatch.Frequency;
        }
    }
}
