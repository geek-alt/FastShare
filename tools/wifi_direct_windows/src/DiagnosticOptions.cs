using System;
using System.Threading;

namespace FastShare.WiFiDirect.Windows
{
    /// <summary>
    /// Bounds for fresh evidence and automatic teardown. All values are mandatory
    /// fail-closed inputs; the adapter clones the options when it is constructed.
    /// </summary>
    public sealed class WiFiDirectDiagnosticOptions
    {
        public TimeSpan ClockSkew { get; set; } = TimeSpan.FromMilliseconds(500);
        public TimeSpan MaxLeaseAge { get; set; } = TimeSpan.FromSeconds(2);
        public TimeSpan MaxLeaseLifetime { get; set; } = TimeSpan.FromSeconds(15);
        public TimeSpan MinimumLeaseRemaining { get; set; } = TimeSpan.FromMilliseconds(100);
        public TimeSpan MaxConsentLifetime { get; set; } = TimeSpan.FromMinutes(5);
        public TimeSpan MaxSessionDuration { get; set; } = TimeSpan.FromMinutes(3);
        public TimeSpan AdvertisingTimeout { get; set; } = TimeSpan.FromSeconds(45);

        internal void Validate()
        {
            if (ClockSkew < TimeSpan.Zero) throw new ArgumentOutOfRangeException("ClockSkew", "options_clock_skew_invalid");
            if (MaxLeaseAge <= TimeSpan.Zero) throw new ArgumentOutOfRangeException("MaxLeaseAge", "options_lease_age_invalid");
            if (MaxLeaseLifetime <= TimeSpan.Zero) throw new ArgumentOutOfRangeException("MaxLeaseLifetime", "options_lease_lifetime_invalid");
            if (MinimumLeaseRemaining < TimeSpan.Zero) throw new ArgumentOutOfRangeException("MinimumLeaseRemaining", "options_lease_remaining_invalid");
            if (MaxLeaseLifetime <= MinimumLeaseRemaining) throw new ArgumentOutOfRangeException("MaxLeaseLifetime", "options_lease_lifetime_invalid");
            if (MaxConsentLifetime <= TimeSpan.Zero) throw new ArgumentOutOfRangeException("MaxConsentLifetime", "options_consent_lifetime_invalid");
            if (MaxSessionDuration <= TimeSpan.Zero) throw new ArgumentOutOfRangeException("MaxSessionDuration", "options_session_duration_invalid");
            if (AdvertisingTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException("AdvertisingTimeout", "options_advertising_timeout_invalid");
        }

        internal WiFiDirectDiagnosticOptions Clone()
        {
            return new WiFiDirectDiagnosticOptions
            {
                ClockSkew = ClockSkew,
                MaxLeaseAge = MaxLeaseAge,
                MaxLeaseLifetime = MaxLeaseLifetime,
                MinimumLeaseRemaining = MinimumLeaseRemaining,
                MaxConsentLifetime = MaxConsentLifetime,
                MaxSessionDuration = MaxSessionDuration,
                AdvertisingTimeout = AdvertisingTimeout
            };
        }
    }

    public interface IDiagnosticClock
    {
        DateTimeOffset UtcNow { get; }

        /// <summary>Schedule one callback. The callback may run on a pool thread.</summary>
        IDisposable Schedule(DateTimeOffset dueAtUtc, Action callback);
    }

    /// <summary>Real UTC clock and one-shot timers. No WinRT or network calls.</summary>
    public sealed class SystemDiagnosticClock : IDiagnosticClock
    {
        public DateTimeOffset UtcNow
        {
            get { return DateTimeOffset.UtcNow; }
        }

        public IDisposable Schedule(DateTimeOffset dueAtUtc, Action callback)
        {
            if (callback == null) throw new ArgumentNullException("callback");
            TimeSpan due = dueAtUtc - UtcNow;
            if (due < TimeSpan.Zero) due = TimeSpan.Zero;
            // System.Threading.Timer accepts at most 0xFFFFFFFE milliseconds.
            // Deadlines beyond that are clamped; every deadline callback re-arms
            // itself if it wakes before the real deadline.
            TimeSpan maximumDue = TimeSpan.FromMilliseconds(4294967294d);
            if (due > maximumDue) due = maximumDue;
            TimerRegistration registration = new TimerRegistration();
            Timer timer = new Timer(delegate
            {
                try { callback(); }
                catch { }
            }, null, Timeout.Infinite, Timeout.Infinite);
            registration.Attach(timer);
            timer.Change(due, Timeout.InfiniteTimeSpan);
            return registration;
        }

        private sealed class TimerRegistration : IDisposable
        {
            private readonly object _gate = new object();
            private Timer _timer;
            private bool _disposed;

            public void Attach(Timer timer)
            {
                lock (_gate)
                {
                    _timer = timer;
                    if (_disposed)
                    {
                        timer.Dispose();
                        _timer = null;
                    }
                }
            }

            public void Dispose()
            {
                Timer timer;
                lock (_gate)
                {
                    if (_disposed) return;
                    _disposed = true;
                    timer = _timer;
                    _timer = null;
                }
                if (timer != null) timer.Dispose();
            }
        }
    }
}
