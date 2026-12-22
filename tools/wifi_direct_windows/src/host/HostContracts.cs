using System;
using FastShare.WiFiDirect.Windows;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.WiFiDirect.Windows.Host
{
    public interface IHostClock : IDiagnosticClock
    {
        /// <summary>Monotonic protocol tick in milliseconds (Windows GetTickCount64 in production).</summary>
        long TickNowMs { get; }
    }

    public static class BridgeConfig
    {
        public static readonly string[] All = { "B1-A", "B1-B", "B1-C", "B1-D" };

        public static bool IsValid(string config)
        {
            return config == "B1-A" || config == "B1-B" || config == "B1-C" || config == "B1-D";
        }

        public static DiagnosticRole RoleFor(string config)
        {
            switch (config)
            {
                case "B1-A":
                case "B1-C":
                    return DiagnosticRole.AndroidGoWindowsClient;
                case "B1-B":
                case "B1-D":
                    // Windows autonomous GO. B1-B's 5 GHz target is an Android
                    // client join-search restriction only; Windows has no band
                    // selector and never claims a 5 GHz GO channel.
                    return DiagnosticRole.WindowsGoAndroidClient;
                default:
                    throw new WiFiDirectDiagnosticException("config_invalid");
            }
        }
    }

    public sealed class HostOptions
    {
        public long PrepareTimeoutMs { get; set; } = 5000;
        public long StopTimeoutMs { get; set; } = 5000;
        public long MinimumRemainingMs { get; set; } = 250;
        public WiFiDirectDiagnosticOptions LibraryOptions { get; set; } = new WiFiDirectDiagnosticOptions();
        public PassiveMonitorOptions PassiveOptions { get; set; } = new PassiveMonitorOptions();

        /// <summary>Optional trusted external original-AP association provider; null keeps association null.</summary>
        public IPassiveAssociationProvider PassiveAssociationProvider { get; set; }

        /// <summary>Independent Windows Direct membership probe required for connected evidence; null fails closed.</summary>
        public IDirectMembershipProbe DirectMembershipProbe { get; set; }

        /// <summary>Factory for the per-session event-driven exact-peer AEP watcher; invoked only after explicit prepare authorization and peer validation. Null fails closed at prepare.</summary>
        public Func<IDirectPeerSessionWatcher> DirectPeerWatcherFactory { get; set; }
    }

    public sealed class PairingApiMetadata
    {
        public bool Available { get; internal set; }
        public string[] MethodsSupportedByApi { get; internal set; }
        public bool MetadataOnly { get; internal set; }
        public bool EnumerationPerformed { get; internal set; }
        public bool PairingPerformed { get; internal set; }
        public string OperatorFlow { get; internal set; }
    }

    public sealed class TopologyProbeResult
    {
        public bool Success { get; set; }
        public string Code { get; set; }
        public int? InterfaceIndex { get; set; }
        public ulong? TxBytes { get; set; }
        public ulong? RxBytes { get; set; }

        /// <summary>not_checked, matched, mismatch or unavailable.</summary>
        public string RouteCheck { get; set; }
    }

    public interface ITopologyProbe
    {
        /// <summary>
        /// Read-only lookup: match the local endpoint IP to an interface, read that
        /// interface's byte counters and independently compare GetBestRoute2.
        /// Never changes routes, bindings or settings.
        /// </summary>
        TopologyProbeResult Observe(string localIp, string peerIp);
    }
}
