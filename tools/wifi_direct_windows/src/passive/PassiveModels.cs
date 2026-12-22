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
        /// <summary>Lab-only live worker proof value (true active, false inactive, null unknown).</summary>
        public bool? Active;
        /// <summary>True only for the exact lab bin-direct-file worker-proof mode.</summary>
        public bool WorkerProof;
    }

    public sealed class PassiveChecks
    {
        public bool? Wifi;
        public bool? Vpn;
        public bool? Routes;
        public bool? Foreground;
        public bool? Tcp;
        public bool? Association;
        /// <summary>Lab-only check value serialized as "active" instead of "foreground".</summary>
        public bool? Active;
        public bool WorkerProof;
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
        public const string WorkerInactive = "worker_inactive";
        public const string WorkerUnknown = "worker_unknown";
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
            WorkerInactive, WorkerUnknown,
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
            return Evaluate(seq, sampledMs, elapsedMs, raw, association, false);
        }

        public static PassiveSample Evaluate(int seq, long sampledMs, int elapsedMs, PassiveRawObservation raw, bool? association, bool workerProof)
        {
            bool labWorkerProof = workerProof || (raw != null && raw.WorkerProof);
            PassiveChecks checks = new PassiveChecks
            {
                Wifi = raw != null ? raw.Wifi : null,
                Vpn = raw != null ? raw.Vpn : null,
                Routes = raw != null ? raw.Routes : null,
                Foreground = labWorkerProof ? null : (raw != null ? raw.Foreground : null),
                Tcp = raw != null ? raw.Tcp : null,
                Association = association,
                Active = labWorkerProof && raw != null ? raw.Active : null,
                WorkerProof = labWorkerProof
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
                ?? (checks.WorkerProof
                    ? MandatoryWorkerFailure(checks.Active)
                    : MandatoryFailure("foreground", checks.Foreground))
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

        public static string CheckName(int index, bool workerProof = false)
        {
            switch (index)
            {
                case 0: return "wifi";
                case 1: return "vpn";
                case 2: return "routes";
                case 3: return workerProof ? "active" : "foreground";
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
                case 3: return checks.WorkerProof ? checks.Active : checks.Foreground;
                case 4: return checks.Tcp;
                default: return checks.Association;
            }
        }

        private static string MandatoryWorkerFailure(bool? value)
        {
            if (value == true) return null;
            return value.HasValue ? PassiveReasonCodes.WorkerInactive : PassiveReasonCodes.WorkerUnknown;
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
            ILabWorkerProofSource workerSource = source as ILabWorkerProofSource;
            bool workerProof = (workerSource != null && workerSource.UsesLabWorkerProof)
                || (raw != null && raw.WorkerProof);
            return PassiveSampleEvaluator.Evaluate(seq, sampledMs, elapsedMs, raw, association, workerProof);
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

    public static class PassiveJson
    {
        public static string Serialize(PassiveSample sample)
        {
            if (sample == null) throw new ArgumentNullException("sample");
            PassiveChecks c = sample.Checks ?? new PassiveChecks();
            StringBuilder sb = new StringBuilder(320);
            sb.Append('{');
            sb.Append("\"version\":").Append(sample.Version.ToString(CultureInfo.InvariantCulture));
            sb.Append(",\"endpoint\":").Append(Quote(sample.Endpoint));
            sb.Append(",\"seq\":").Append(sample.Seq.ToString(CultureInfo.InvariantCulture));
            sb.Append(",\"sampled_ms\":").Append(sample.SampledMs.ToString(CultureInfo.InvariantCulture));
            sb.Append(",\"elapsed_ms\":").Append(sample.ElapsedMs.ToString(CultureInfo.InvariantCulture));
            sb.Append(",\"healthy\":").Append(sample.Healthy ? "true" : "false");
            sb.Append(",\"reason\":").Append(Quote(sample.Reason));
            sb.Append(",\"checks\":{");
            sb.Append("\"wifi\":").Append(NullableBool(c.Wifi));
            sb.Append(",\"vpn\":").Append(NullableBool(c.Vpn));
            sb.Append(",\"routes\":").Append(NullableBool(c.Routes));
            if (c.WorkerProof) sb.Append(",\"active\":").Append(NullableBool(c.Active));
            else sb.Append(",\"foreground\":").Append(NullableBool(c.Foreground));
            sb.Append(",\"tcp\":").Append(NullableBool(c.Tcp));
            sb.Append(",\"association\":").Append(NullableBool(c.Association));
            sb.Append("}}");
            return sb.ToString();
        }

        private static string NullableBool(bool? value)
        {
            return !value.HasValue ? "null" : (value.Value ? "true" : "false");
        }

        public static string Quote(string value)
        {
            if (value == null) return "null";
            StringBuilder sb = new StringBuilder(value.Length + 2);
            sb.Append('"');
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20 || c > 0x7e) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }
    }

    public static class PassiveCommandLine
    {
        public static bool TryParse(string[] args, out int samples, out int intervalMs)
        {
            PassiveForegroundSelection ignoredForeground;
            bool ignoredAssociation;
            return TryParse(args, out samples, out intervalMs, out ignoredForeground, out ignoredAssociation);
        }

        public static bool TryParse(string[] args, out int samples, out int intervalMs, out PassiveForegroundSelection foregroundSelection)
        {
            bool ignoredAssociation;
            return TryParse(args, out samples, out intervalMs, out foregroundSelection, out ignoredAssociation);
        }

        public static bool TryParse(string[] args, out int samples, out int intervalMs, out PassiveForegroundSelection foregroundSelection, out bool verifyAssociation)
        {
            samples = 0;
            intervalMs = 0;
            foregroundSelection = null;
            verifyAssociation = false;
            if (args == null) return false;
            bool gotSamples = false, gotInterval = false, gotForegroundPid = false, gotForegroundPath = false, gotVerifyAssociation = false;
            uint foregroundPid = 0;
            string foregroundPath = null;
            int i = 0;
            while (i < args.Length)
            {
                string arg = args[i] ?? string.Empty;
                if (arg == "--verify-association")
                {
                    if (gotVerifyAssociation) return false;
                    verifyAssociation = true;
                    gotVerifyAssociation = true;
                    i++;
                    continue;
                }
                string key = arg;
                string value = null;
                int eq = arg.IndexOf('=');
                if (eq > 0)
                {
                    key = arg.Substring(0, eq);
                    value = arg.Substring(eq + 1);
                }
                if (key != "--samples" && key != "--interval-ms"
                    && key != "--foreground-pid" && key != "--foreground-app-path") return false;
                if (value == null)
                {
                    if (i + 1 >= args.Length) return false;
                    value = args[++i];
                }
                if (key == "--foreground-pid")
                {
                    uint parsedPid;
                    if (gotForegroundPid || value.Length == 0
                        || !uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsedPid)
                        || parsedPid == 0) return false;
                    foregroundPid = parsedPid;
                    gotForegroundPid = true;
                    i++;
                    continue;
                }
                if (key == "--foreground-app-path")
                {
                    if (gotForegroundPath || value.Length == 0) return false;
                    foregroundPath = value;
                    gotForegroundPath = true;
                    i++;
                    continue;
                }
                int parsed;
                if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed)) return false;
                if (key == "--samples")
                {
                    if (gotSamples || parsed < PassiveMonitorOptions.MinSamples || parsed > PassiveMonitorOptions.MaxSamples) return false;
                    samples = parsed;
                    gotSamples = true;
                }
                else
                {
                    if (gotInterval || parsed < PassiveMonitorOptions.MinIntervalMs || parsed > PassiveMonitorOptions.MaxIntervalMs) return false;
                    intervalMs = parsed;
                    gotInterval = true;
                }
                i++;
            }
            if (gotForegroundPid != gotForegroundPath) return false;
            if (gotForegroundPid)
            {
                PassiveForegroundSelection selection;
                if (!PassiveForegroundSelection.TryCreate(foregroundPid, foregroundPath, out selection)) return false;
                foregroundSelection = selection;
            }
            return gotSamples && gotInterval;
        }
    }
}
