using System;
using System.Threading;

namespace FastShare.WiFiDirect.Windows.Passive
{
    internal sealed class PassiveMonitorState
    {
        public double StartedMonoMs;
        public double CollectionStartMonoMs; // 0 when no collection is in progress
        public double LastCompletedMonoMs;
        public double LatestSampleStartMonoMs;
        public PassiveSample Latest;
    }

    /// <summary>
    /// Persistent local observer thread. Keeps the native source (WLAN handle,
    /// baseline TCP controls) across samples and publishes consistent atomic state
    /// for the emergency guardian. Stop only signals; it never waits for a stalled
    /// native capture, and the source is disposed by the sampler thread on exit.
    /// </summary>
    public sealed class PersistentPassiveMonitor : IDisposable
    {
        private readonly object _gate = new object();
        private readonly IPassiveSignalSource _source;
        private readonly IPassiveAssociationProvider _associationProvider;
        private readonly PassiveMonitorOptions _options;
        private readonly Func<long> _tickProvider;
        private readonly Func<double> _monoProvider;
        private readonly ManualResetEventSlim _stopEvent = new ManualResetEventSlim(false);
        private readonly ManualResetEventSlim _sampleReady = new ManualResetEventSlim(false);
        private readonly ManualResetEventSlim _exited = new ManualResetEventSlim(false);
        private PassiveMonitorState _state = new PassiveMonitorState();
        private Thread _thread;
        private bool _stopRequested;
        private int _sourceDisposed;

        public PersistentPassiveMonitor(
            IPassiveSignalSource source,
            PassiveMonitorOptions options = null,
            IPassiveAssociationProvider associationProvider = null,
            Func<long> tickProvider = null,
            Func<double> monotonicMsProvider = null)
        {
            if (source == null) throw new ArgumentNullException("source");
            PassiveMonitorOptions selected = options ?? new PassiveMonitorOptions();
            selected.Validate();
            _source = source;
            _options = selected;
            _associationProvider = associationProvider;
            _tickProvider = tickProvider ?? PassiveClock.TickNowMs;
            _monoProvider = monotonicMsProvider ?? PassiveClock.MonotonicMs;
        }

        internal PassiveMonitorState LatestState
        {
            get { return Volatile.Read(ref _state); }
        }

        public PassiveSample LatestSample
        {
            get
            {
                PassiveMonitorState state = Volatile.Read(ref _state);
                return state != null ? state.Latest : null;
            }
        }

        public void Start()
        {
            lock (_gate)
            {
                if (_thread != null) return;
                if (_stopRequested) throw new InvalidOperationException("monitor_stopped");
                double started = _monoProvider();
                Volatile.Write(ref _state, new PassiveMonitorState
                {
                    StartedMonoMs = started,
                    CollectionStartMonoMs = 0,
                    LastCompletedMonoMs = 0,
                    LatestSampleStartMonoMs = 0,
                    Latest = null
                });
                _thread = new Thread(Run)
                {
                    IsBackground = true,
                    Name = "fastshare-passive-monitor"
                };
                _thread.Start();
            }
        }

        public bool WaitForSample(int milliseconds)
        {
            return _sampleReady.IsSet || _sampleReady.Wait(milliseconds);
        }

        /// <summary>Signals stop without joining or blocking behind a stalled capture.</summary>
        public void Stop()
        {
            bool started;
            lock (_gate)
            {
                if (_stopRequested) return;
                _stopRequested = true;
                _stopEvent.Set();
                started = _thread != null;
            }
            if (!started) DisposeSourceOnce();
        }

        public bool WaitForExit(int milliseconds)
        {
            Thread thread;
            lock (_gate) thread = _thread;
            if (thread == null) return true;
            if (thread == Thread.CurrentThread) return false;
            if (!thread.IsAlive) return true;
            return thread.Join(milliseconds < 0 ? 0 : milliseconds);
        }

        public void Dispose()
        {
            Stop();
        }

        private void Run()
        {
            try
            {
                int seq = 0;
                double nextDue = _monoProvider();
                while (!_stopEvent.IsSet)
                {
                    double now = _monoProvider();
                    double wait = nextDue - now;
                    if (wait > 0)
                    {
                        int waitMs = (int)Math.Ceiling(wait);
                        if (waitMs > 0 && _stopEvent.Wait(waitMs)) break;
                    }
                    if (_stopEvent.IsSet) break;

                    double collectionStart = _monoProvider();
                    lock (_gate)
                    {
                        if (_stopRequested) break;
                        PassiveMonitorState previous = Volatile.Read(ref _state);
                        Volatile.Write(ref _state, new PassiveMonitorState
                        {
                            StartedMonoMs = previous.StartedMonoMs,
                            CollectionStartMonoMs = collectionStart,
                            LastCompletedMonoMs = previous.LastCompletedMonoMs,
                            LatestSampleStartMonoMs = previous.LatestSampleStartMonoMs,
                            Latest = previous.Latest
                        });
                    }

                    PassiveSample sample = PassiveSampleCollector.Collect(
                        ++seq, _source, _associationProvider, _tickProvider, _monoProvider);
                    double completed = _monoProvider();

                    bool publish;
                    lock (_gate) publish = !_stopRequested;
                    if (!publish) break;
                    lock (_gate)
                    {
                        PassiveMonitorState previous = Volatile.Read(ref _state);
                        Volatile.Write(ref _state, new PassiveMonitorState
                        {
                            StartedMonoMs = previous.StartedMonoMs,
                            CollectionStartMonoMs = 0,
                            LastCompletedMonoMs = completed,
                            LatestSampleStartMonoMs = collectionStart,
                            Latest = sample
                        });
                    }
                    _sampleReady.Set();

                    nextDue += _options.IntervalMs;
                    double after = _monoProvider();
                    if (nextDue < after) nextDue = after;
                }
            }
            finally
            {
                DisposeSourceOnce();
                _exited.Set();
            }
        }

        private void DisposeSourceOnce()
        {
            if (Interlocked.Exchange(ref _sourceDisposed, 1) != 0) return;
            try { _source.Dispose(); }
            catch { }
        }
    }
}
