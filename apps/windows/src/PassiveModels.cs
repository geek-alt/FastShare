using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace FastShare.WiFiDirect.Windows.Passive
{
    public sealed class PassiveRawObservation
    {
        public bool? Wifi;
        public bool? Vpn;
        public bool? Routes;
        public bool? Foreground;
        public bool? Tcp;
    }

    public sealed class PassiveChecks
    {
        public bool? Wifi;
        public bool? Vpn;
        public bool? Routes;
        public bool? Foreground;
        public bool? Tcp;
        public bool? Association;
    }

    public sealed class PassiveSample
    {
        public int Version = 1;
        public string Endpoint = "windows";
        public int Seq;
        public long SampledMs;
        public int ElapsedMs;
        public bool Healthy;
        public string Reason = "wifi_unknown";
        public PassiveChecks Checks = new PassiveChecks();
    }

    public sealed class PassiveMonitorOptions
    {
        public const int SchemaVersion = 1;
        public const int CollectionTargetMs = 100;
        public const int MinIntervalMs = 1;
        public const int MaxIntervalMs = 1000;
        public const int MinSamples = 1;
        public const int MaxSamples = 10000000;
        /// <summary>Hard active start/renew heartbeat deadline from issued_ms.</summary>
        public const int HardActiveHeartbeatMs = 500;

        public int IntervalMs = 50;
        public int SamplingStallMs = 250;
        public int SampleAgeLimitMs = 500;
        public int HeartbeatTimeoutMs = HardActiveHeartbeatMs;
        public int EmergencyPollMs = 5;
        public int InitialSampleWaitMs = 250;

        internal void Validate()
        {
            if (IntervalMs < MinIntervalMs || IntervalMs > MaxIntervalMs) throw new ArgumentOutOfRangeException("IntervalMs");
            if (SamplingStallMs < 1 || SamplingStallMs > 5000) throw new ArgumentOutOfRangeException("SamplingStallMs");
            if (SampleAgeLimitMs < 1 || SampleAgeLimitMs > 10000) throw new ArgumentOutOfRangeException("SampleAgeLimitMs");
            if (HeartbeatTimeoutMs < 1 || HeartbeatTimeoutMs > HardActiveHeartbeatMs) throw new ArgumentOutOfRangeException("HeartbeatTimeoutMs");
            if (EmergencyPollMs < 1 || EmergencyPollMs > 1000) throw new ArgumentOutOfRangeException("EmergencyPollMs");
            if (InitialSampleWaitMs < 0 || InitialSampleWaitMs > 5000) throw new ArgumentOutOfRangeException("InitialSampleWaitMs");
        }
    }

    /// <summary>
    /// Persistent native signal source. Implementations may keep native handles
    /// and baseline state across samples. Capture is synchronous and returns
    /// nullable observations; unknown values must never be guessed.
    /// </summary>
    public interface IPassiveSignalSource : IDisposable
    {
        PassiveRawObservation Capture();
    }

    /// <summary>Optional trusted external original-AP identity provider.</summary>
    public interface IPassiveAssociationProvider
    {
        bool? Observe();
    }

    /// <summary>
    /// Fixed native sample reason vocabulary shared with tools/direct_fast_monitor.py
    /// SAMPLE_REASON_CODES. `ok` is used only when healthy is true; otherwise a
    /// single fixed failure code matching the first failed or unknown check (or a
    /// collection timeout) is emitted.
    /// </summary>
    public static class PassiveReasonCodes
    {
        public const string Ok = "ok";
        public const string WifiUnavailable = "wifi_unavailable";
        public const string WifiDisconnected = "wifi_disconnected";
        public const string WifiUnknown = "wifi_unknown";
        public const string WifiError = "wifi_error";
        public const string VpnInactive = "vpn_inactive";
        public const string VpnUnknown = "vpn_unknown";
        public const string VpnError = "vpn_error";
        public const string RoutesMissing = "routes_missing";
        public const string RoutesChanged = "routes_changed";
        public const string RoutesUnknown = "routes_unknown";
        public const string RoutesError = "routes_error";
        public const string ForegroundLost = "foreground_lost";
        public const string ForegroundUnknown = "foreground_unknown";
        public const string AssociationLost = "association_lost";
        public const string AssociationUnknown = "association_unknown";
        public const string AssociationChanged = "association_changed";
        public const string PermissionMissing = "permission_missing";
        public const string PermissionUnknown = "permission_unknown";
        public const string ThermalHigh = "thermal_high";
        public const string ThermalUnknown = "thermal_unknown";
        public const string MobileGrowth = "mobile_growth";
        public const string MobileUnknown = "mobile_unknown";
        public const string TcpLost = "tcp_lost";
        public const string TcpUnknown = "tcp_unknown";
        public const string ProbeFailed = "probe_failed";
        public const string ProbeTimeout = "probe_timeout";
        public const string Unsupported = "unsupported";
        public const string InternalError = "internal_error";

        public static readonly string[] All =
        {
            Ok, WifiUnavailable, WifiDisconnected, WifiUnknown, WifiError,
            VpnInactive, VpnUnknown, VpnError,
            RoutesMissing, RoutesChanged, RoutesUnknown, RoutesError,
            ForegroundLost, ForegroundUnknown,
            AssociationLost, AssociationUnknown, AssociationChanged,
            PermissionMissing, PermissionUnknown,
            ThermalHigh, ThermalUnknown, MobileGrowth, MobileUnknown,
            TcpLost, TcpUnknown, ProbeFailed, ProbeTimeout, Unsupported, InternalError
        };

        public static bool IsFixed(string code)
        {
            if (string.IsNullOrEmpty(code)) return false;
            return Array.IndexOf(All, code) >= 0;
        }
    }

    public static class PassiveSampleEvaluator
    {
        public const string Ok = PassiveReasonCodes.Ok;

        public static PassiveSample Evaluate(int seq, long sampledMs, int elapsedMs, PassiveRawObservation raw, bool? association)
        {
            PassiveChecks checks = new PassiveChecks
            {
                Wifi = raw != null ? raw.Wifi : null,
                Vpn = raw != null ? raw.Vpn : null,
                Routes = raw != null ? raw.Routes : null,
                Foreground = raw != null ? raw.Foreground : null,
                Tcp = raw != null ? raw.Tcp : null,
                Association = association
            };
            string reason;
            bool healthy = EvaluateReason(checks, elapsedMs, out reason);
            return new PassiveSample
            {
                Version = PassiveMonitorOptions.SchemaVersion,
                Endpoint = "windows",
                Seq = seq,
                SampledMs = sampledMs,
                ElapsedMs = elapsedMs,
                Healthy = healthy,
                Reason = reason,
                Checks = checks
            };
        }

        public static bool EvaluateReason(PassiveChecks checks, out string reason)
        {
            return EvaluateReason(checks, 0, out reason);
        }

        public static bool EvaluateReason(PassiveChecks checks, int elapsedMs, out string reason)
        {
            if (checks == null)
            {
                reason = PassiveReasonCodes.WifiUnknown;
                return false;
            }
            // Native collection over the 100 ms target is a probe timeout even if
            // some signal was observed; the consumer also rejects elapsed_ms > 100.
            if (elapsedMs > PassiveMonitorOptions.CollectionTargetMs)
            {
                reason = PassiveReasonCodes.ProbeTimeout;
                return false;
            }
            string code = MandatoryFailure("wifi", checks.Wifi)
                ?? MandatoryFailure("vpn", checks.Vpn)
                ?? MandatoryFailure("routes", checks.Routes)
                ?? MandatoryFailure("foreground", checks.Foreground)
                ?? MandatoryFailure("tcp", checks.Tcp)
                ?? MandatoryFailure("association", checks.Association);
            if (code != null)
            {
                reason = code;
                return false;
            }
            reason = Ok;
            return true;
        }

        public static string CheckName(int index)
        {
            switch (index)
            {
                case 0: return "wifi";
                case 1: return "vpn";
                case 2: return "routes";
                case 3: return "foreground";
                case 4: return "tcp";
                default: return "association";
            }
        }

        public static bool? MandatoryValue(PassiveChecks checks, int index)
        {
            if (checks == null) return null;
            switch (index)
            {
                case 0: return checks.Wifi;
                case 1: return checks.Vpn;
                case 2: return checks.Routes;
                case 3: return checks.Foreground;
                case 4: return checks.Tcp;
                default: return checks.Association;
            }
        }

        private static string MandatoryFailure(string name, bool? value)
        {
            if (value == true) return null;
            bool known = value.HasValue;
            switch (name)
            {
                case "wifi": return known ? PassiveReasonCodes.WifiDisconnected : PassiveReasonCodes.WifiUnknown;
                case "vpn": return known ? PassiveReasonCodes.VpnInactive : PassiveReasonCodes.VpnUnknown;
                case "routes": return known ? PassiveReasonCodes.RoutesMissing : PassiveReasonCodes.RoutesUnknown;
                case "foreground": return known ? PassiveReasonCodes.ForegroundLost : PassiveReasonCodes.ForegroundUnknown;
                case "tcp": return known ? PassiveReasonCodes.TcpLost : PassiveReasonCodes.TcpUnknown;
                default: return known ? PassiveReasonCodes.AssociationLost : PassiveReasonCodes.AssociationUnknown;
            }
        }
    }

    public static class PassiveSampleCollector
    {
        public static PassiveSample Collect(
            int seq,
            IPassiveSignalSource source,
            IPassiveAssociationProvider associationProvider,
            Func<long> tickProvider,
            Func<double> monotonicMsProvider)
        {
            if (source == null) throw new ArgumentNullException("source");
            if (tickProvider == null) tickProvider = PassiveClock.TickNowMs;
            if (monotonicMsProvider == null) monotonicMsProvider = PassiveClock.MonotonicMs;
            long sampledMs = tickProvider();
            double startMs = monotonicMsProvider();
            PassiveRawObservation raw = null;
            try { raw = source.Capture(); }
            catch { raw = null; }
            bool? association = null;
            if (associationProvider != null)
            {
                try { association = associationProvider.Observe(); }
                catch { association = null; }
            }
            double elapsed = monotonicMsProvider() - startMs;
            if (double.IsNaN(elapsed) || double.IsInfinity(elapsed) || elapsed < 0) elapsed = 0;
            if (elapsed > int.MaxValue) elapsed = int.MaxValue;
            int elapsedMs = (int)Math.Round(elapsed, MidpointRounding.AwayFromZero);
            return PassiveSampleEvaluator.Evaluate(seq, sampledMs, elapsedMs, raw, association);
        }
    }

    public static class PassiveClock
    {
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern ulong GetTickCount64();

        public static long TickNowMs()
        {
            ulong tick = GetTickCount64();
            return tick > long.MaxValue ? long.MaxValue : (long)tick;
        }

        public static double MonotonicMs()
        {
            return System.Diagnostics.Stopwatch.GetTimestamp() * 1000.0 / System.Diagnostics.Stopwatch.Frequency;
        }
    }
}
