using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace FastShare.WiFiDirect.Windows
{
    /// <summary>
    /// A safe, identifier-free backend failure. Native error text is intentionally
    /// not preserved because WinRT messages can contain device ids or names.
    /// </summary>
    public sealed class WiFiDirectBackendException : Exception
    {
        public WiFiDirectBackendException(string code)
            : this(code, 0)
        {
        }

        public WiFiDirectBackendException(string code, int nativeHResult)
            : base(SafeCode.Normalize(code, "backend_error"))
        {
            Code = SafeCode.Normalize(code, "backend_error");
            NativeHResult = nativeHResult;
        }

        public string Code { get; private set; }

        public int NativeHResult { get; private set; }
    }

    public sealed class PeerInspection
    {
        public PeerInspection(string deviceId, bool pairingKnown, bool isPaired)
        {
            DeviceId = deviceId ?? string.Empty;
            PairingKnown = pairingKnown;
            IsPaired = isPaired;
        }

        /// <summary>Sensitive id returned by the backend for exact comparison only.</summary>
        public string DeviceId { get; private set; }

        public bool PairingKnown { get; private set; }

        public bool IsPaired { get; private set; }

        public override string ToString()
        {
            return "PeerInspection(pairingKnown=" + PairingKnown + ", isPaired=" + IsPaired + ")";
        }
    }

    public sealed class RawEndpointPair
    {
        public RawEndpointPair(string localAddress, string remoteAddress, string localServiceName, string remoteServiceName)
        {
            LocalAddress = localAddress ?? string.Empty;
            RemoteAddress = remoteAddress ?? string.Empty;
            LocalServiceName = localServiceName ?? string.Empty;
            RemoteServiceName = remoteServiceName ?? string.Empty;
        }

        /// <summary>Sensitive local address. Never put it in a report.</summary>
        public string LocalAddress { get; private set; }

        /// <summary>Sensitive remote address. Never put it in a report.</summary>
        public string RemoteAddress { get; private set; }

        public string LocalServiceName { get; private set; }

        public string RemoteServiceName { get; private set; }

        public override string ToString()
        {
            return "RawEndpointPair(sensitive)";
        }
    }

    public sealed class IncomingPeerRequest
    {
        public IncomingPeerRequest(string deviceId, bool pairingKnown, bool isPaired)
        {
            DeviceId = deviceId ?? string.Empty;
            PairingKnown = pairingKnown;
            IsPaired = isPaired;
        }

        /// <summary>Sensitive id of the requesting peer, for exact comparison only.</summary>
        public string DeviceId { get; private set; }

        public bool PairingKnown { get; private set; }

        public bool IsPaired { get; private set; }

        public override string ToString()
        {
            return "IncomingPeerRequest(pairingKnown=" + PairingKnown + ", isPaired=" + IsPaired + ")";
        }
    }

    /// <summary>
    /// One platform connection resource. Implementations must own only the handle
    /// they wrap, must be idempotent on Dispose, and must never alter pairings.
    /// </summary>
    public interface IWiFiDirectConnection : IDisposable
    {
        /// <summary>Sensitive id reported by the connection, used for exact matching.</summary>
        string ConnectedDeviceId { get; }

        bool IsConnected { get; }

        IReadOnlyList<RawEndpointPair> GetConnectionEndpointPairs();

        event Action<DeviceConnectionStatus> StatusChanged;
    }

    /// <summary>
    /// B2 autonomous group owner resource (advertisement plus connection listener).
    /// It exposes only non-legacy autonomous GO operations and never pairs a peer.
    /// </summary>
    public interface IWiFiDirectGroupOwner : IDisposable
    {
        bool AutonomousGroupOwnerEnabled { get; }

        bool LegacyModeEnabled { get; }

        GroupOwnerAdvertisingStatus Status { get; }

        bool AmbiguousIncomingRequestObserved { get; }

        event Action<GroupOwnerNotice> Notice;

        Task<IncomingPeerRequest> WaitForConnectionRequestAsync(CancellationToken cancellationToken);

        Task<IWiFiDirectConnection> AcceptConnectionAsync(IncomingPeerRequest request, int groupOwnerIntent, CancellationToken cancellationToken);

        void RejectConnection(IncomingPeerRequest request);
    }

    /// <summary>
    /// Exact-match policy for one explicitly approved incoming peer. The approved
    /// id comes only from the per-session explicit consent; there is no discovery,
    /// prefix/substring matching, persistent allowlist or default peer.
    /// </summary>
    public static class ApprovedPeerPolicy
    {
        public const int MaxPeerIdLength = 1024;

        public static bool IsUsablePeerId(string deviceId)
        {
            if (string.IsNullOrWhiteSpace(deviceId) || deviceId.Length > MaxPeerIdLength) return false;
            for (int i = 0; i < deviceId.Length; i++)
            {
                if (char.IsControl(deviceId[i])) return false;
            }
            return true;
        }

        public static bool MatchesApprovedPeer(string requestedDeviceId, string approvedPeerId)
        {
            if (!IsUsablePeerId(approvedPeerId)) return false;
            if (!IsUsablePeerId(requestedDeviceId)) return false;
            return string.Equals(requestedDeviceId, approvedPeerId, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// Backends that can restrict an autonomous group owner's connection listener
    /// to the one explicitly approved peer id. Incoming requests from any other
    /// peer are rejected and disposed at the listener before they can become the
    /// session's pending request, accepted connection or ambiguity notice; the
    /// group stays available for the approved already-paired peer. Pairing state
    /// of the approved request is still reported to the adapter for its gate.
    /// </summary>
    public interface IApprovedPeerWiFiDirectBackend
    {
        Task<IWiFiDirectGroupOwner> StartAutonomousGroupOwnerAsync(string approvedPeerId, CancellationToken cancellationToken);
    }

    /// <summary>
    /// Thin platform boundary. The core calls only one role's methods per session
    /// and only after the consent and preservation-lease gates pass. B1 uses
    /// InspectPeerAsync plus ConnectClientAsync; B2 uses StartAutonomousGroupOwnerAsync
    /// (or the IApprovedPeerWiFiDirectBackend overload to filter the incoming peer).
    /// There is deliberately no pairing, unpairing, legacy, hotspot, routing or
    /// socket operation in this contract.
    /// </summary>
    public interface IWiFiDirectBackend
    {
        /// <summary>Safe label such as "winrt" or "mock".</summary>
        string Kind { get; }

        /// <summary>True only for offline mock/test backends.</summary>
        bool Synthetic { get; }

        Task<PeerInspection> InspectPeerAsync(string deviceId, CancellationToken cancellationToken);

        Task<IWiFiDirectConnection> ConnectClientAsync(string deviceId, int groupOwnerIntent, CancellationToken cancellationToken);

        Task<IWiFiDirectGroupOwner> StartAutonomousGroupOwnerAsync(CancellationToken cancellationToken);
    }
}
