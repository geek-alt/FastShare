using System;
using System.Runtime.InteropServices;

namespace FastShare.WiFiDirect.Windows.Host
{
    /// <summary>
    /// Production host clock: GetTickCount64 for the protocol issued_ms / ttl_ms
    /// domain and SystemDiagnosticClock (UTC + one-shot timers) for the library.
    /// Construction performs no hardware, network or radio action.
    /// </summary>
    public sealed class WindowsHostClock : IHostClock
    {
        private readonly SystemDiagnosticClock _inner = new SystemDiagnosticClock();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern ulong GetTickCount64();

        public long TickNowMs
        {
            get
            {
                ulong tick = GetTickCount64();
                if (tick > long.MaxValue) return long.MaxValue;
                return (long)tick;
            }
        }

        public DateTimeOffset UtcNow
        {
            get { return _inner.UtcNow; }
        }

        public IDisposable Schedule(DateTimeOffset dueAtUtc, Action callback)
        {
            return _inner.Schedule(dueAtUtc, callback);
        }
    }
}
