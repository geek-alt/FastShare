using System;
using System.Collections.Generic;
using System.Linq;

namespace FastShare.WiFiDirect.Windows.Tests
{
    /// <summary>Deterministic offline clock and scheduler. No real timer or radio.</summary>
    public sealed class ManualDiagnosticClock : IDiagnosticClock
    {
        private sealed class Entry
        {
            public long Id;
            public DateTimeOffset DueAtUtc;
            public Action Callback;
            public bool Fired;
            public bool Disposed;
        }

        private sealed class Registration : IDisposable
        {
            private readonly ManualDiagnosticClock _clock;
            private readonly long _id;

            public Registration(ManualDiagnosticClock clock, long id)
            {
                _clock = clock;
                _id = id;
            }

            public void Dispose()
            {
                _clock.DisposeEntry(_id);
            }
        }

        private readonly object _gate = new object();
        private readonly List<Entry> _entries = new List<Entry>();
        private DateTimeOffset _now;
        private long _nextId;

        public ManualDiagnosticClock(DateTimeOffset startUtc)
        {
            if (startUtc.Offset != TimeSpan.Zero) throw new ArgumentException("startUtc must be UTC");
            _now = startUtc;
        }

        public DateTimeOffset UtcNow
        {
            get { lock (_gate) return _now; }
        }

        public int ActiveScheduleCount
        {
            get { lock (_gate) return _entries.Count(e => !e.Disposed && !e.Fired); }
        }

        public IDisposable Schedule(DateTimeOffset dueAtUtc, Action callback)
        {
            if (callback == null) throw new ArgumentNullException("callback");
            lock (_gate)
            {
                long id = ++_nextId;
                _entries.Add(new Entry { Id = id, DueAtUtc = dueAtUtc.ToUniversalTime(), Callback = callback });
                return new Registration(this, id);
            }
        }

        public void Advance(TimeSpan delta)
        {
            if (delta < TimeSpan.Zero) throw new ArgumentOutOfRangeException("delta");
            lock (_gate) _now = _now.Add(delta);
            while (true)
            {
                Action callback = null;
                lock (_gate)
                {
                    Entry next = _entries
                        .Where(e => !e.Disposed && !e.Fired && e.DueAtUtc <= _now)
                        .OrderBy(e => e.DueAtUtc)
                        .ThenBy(e => e.Id)
                        .FirstOrDefault();
                    if (next == null) break;
                    next.Fired = true;
                    callback = next.Callback;
                }
                callback();
            }
        }

        public void AdvanceSeconds(double seconds)
        {
            Advance(TimeSpan.FromSeconds(seconds));
        }

        private void DisposeEntry(long id)
        {
            lock (_gate)
            {
                Entry entry = _entries.FirstOrDefault(e => e.Id == id);
                if (entry != null) entry.Disposed = true;
            }
        }
    }
}
