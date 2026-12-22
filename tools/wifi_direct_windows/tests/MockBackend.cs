using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace FastShare.WiFiDirect.Windows.Tests
{
    public sealed class MockWiFiDirectBackend : IWiFiDirectBackend, IApprovedPeerWiFiDirectBackend
    {
        private readonly object _gate = new object();

        public string Kind { get; set; } = "mock";
        public bool Synthetic { get; set; } = true;

        public PeerInspection Inspection = new PeerInspection(T.PeerSecret, true, true);
        public Func<string, CancellationToken, Task<PeerInspection>> InspectHandler;
        public Func<string, int, CancellationToken, Task<IWiFiDirectConnection>> ConnectHandler;
        public Func<CancellationToken, Task<IWiFiDirectGroupOwner>> StartGroupHandler;

        public int InspectCalls;
        public int ConnectCalls;
        public int StartGroupCalls;
        public int LastGroupOwnerIntent;
        public string LastApprovedPeerId;
        public readonly List<MockConnection> Connections = new List<MockConnection>();
        public readonly List<MockGroupOwner> Groups = new List<MockGroupOwner>();

        public MockWiFiDirectBackend()
        {
        }

        public Task<PeerInspection> InspectPeerAsync(string deviceId, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref InspectCalls);
            if (InspectHandler != null) return InspectHandler(deviceId, cancellationToken);
            return Task.FromResult(Inspection);
        }

        public Task<IWiFiDirectConnection> ConnectClientAsync(string deviceId, int groupOwnerIntent, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref ConnectCalls);
            LastGroupOwnerIntent = groupOwnerIntent;
            if (ConnectHandler != null) return ConnectHandler(deviceId, groupOwnerIntent, cancellationToken);
            MockConnection connection = new MockConnection(deviceId);
            lock (_gate) Connections.Add(connection);
            return Task.FromResult<IWiFiDirectConnection>(connection);
        }

        public Task<IWiFiDirectGroupOwner> StartAutonomousGroupOwnerAsync(CancellationToken cancellationToken)
        {
            LastApprovedPeerId = null;
            Interlocked.Increment(ref StartGroupCalls);
            if (StartGroupHandler != null) return StartGroupHandler(cancellationToken);
            MockGroupOwner group = new MockGroupOwner();
            lock (_gate) Groups.Add(group);
            return Task.FromResult<IWiFiDirectGroupOwner>(group);
        }

        public Task<IWiFiDirectGroupOwner> StartAutonomousGroupOwnerAsync(string approvedPeerId, CancellationToken cancellationToken)
        {
            LastApprovedPeerId = approvedPeerId;
            Interlocked.Increment(ref StartGroupCalls);
            if (StartGroupHandler != null) return StartGroupHandler(cancellationToken);
            MockGroupOwner group = new MockGroupOwner();
            lock (_gate) Groups.Add(group);
            return Task.FromResult<IWiFiDirectGroupOwner>(group);
        }

        public static List<RawEndpointPair> DefaultEndpoints()
        {
            return new List<RawEndpointPair>
            {
                new RawEndpointPair(T.LocalEndpointSecret, T.RemoteEndpointSecret, "49152", "57443")
            };
        }
    }

    public sealed class MockConnection : IWiFiDirectConnection
    {
        private readonly object _gate = new object();
        private string _connectedDeviceId;

        public MockConnection(string connectedDeviceId)
        {
            _connectedDeviceId = connectedDeviceId ?? string.Empty;
            EndpointPairs = MockWiFiDirectBackend.DefaultEndpoints();
            Connected = true;
            Status = DeviceConnectionStatus.Connected;
        }

        public string ConnectedDeviceId
        {
            get { lock (_gate) return _connectedDeviceId; }
            set { lock (_gate) _connectedDeviceId = value ?? string.Empty; }
        }

        public bool Connected { get; set; }
        public bool DisposeThrows { get; set; }
        public int DisposeCalls;
        public Action ReleaseAction;
        public List<RawEndpointPair> EndpointPairs { get; set; }
        public bool IsConnected { get { return Connected; } }
        public DeviceConnectionStatus Status { get; private set; }

        public event Action<DeviceConnectionStatus> StatusChanged;

        public IReadOnlyList<RawEndpointPair> GetConnectionEndpointPairs()
        {
            if (EndpointPairs == null) return null;
            return new List<RawEndpointPair>(EndpointPairs).AsReadOnly();
        }

        public void RaiseStatus(DeviceConnectionStatus status)
        {
            Status = status;
            Action<DeviceConnectionStatus> handler = StatusChanged;
            if (handler != null) handler(status);
        }

        public void Dispose()
        {
            Interlocked.Increment(ref DisposeCalls);
            if (ReleaseAction != null) ReleaseAction();
            if (DisposeThrows) throw new WiFiDirectBackendException("mock_connection_release_failed");
        }
    }

    public sealed class MockGroupOwner : IWiFiDirectGroupOwner
    {
        private readonly object _gate = new object();
        private readonly TaskCompletionSource<IncomingPeerRequest> _requestTcs =
            new TaskCompletionSource<IncomingPeerRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _ambiguous;
        private bool _disposed;

        public bool AutonomousGroupOwnerEnabled { get; set; } = true;
        public bool LegacyModeEnabled { get; set; } = false;
        public GroupOwnerAdvertisingStatus Status { get; set; } = GroupOwnerAdvertisingStatus.Started;

        public bool AmbiguousIncomingRequestObserved
        {
            get { lock (_gate) return _ambiguous; }
            set { lock (_gate) _ambiguous = value; }
        }

        public int WaitCalls;
        public int AcceptCalls;
        public int RejectCalls;
        public int DisposeCalls;
        public int LastAcceptedIntent;
        public bool DisposeThrows;
        public bool RejectThrows;
        public Action ReleaseAction;
        public IncomingPeerRequest AcceptedRequest;
        public readonly List<IncomingPeerRequest> RejectedRequests = new List<IncomingPeerRequest>();
        public Func<IncomingPeerRequest, int, CancellationToken, Task<IWiFiDirectConnection>> AcceptHandler;
        public IWiFiDirectConnection AcceptConnection;
        public Action WaitCancellationHook;
        public Action AcceptReturnHook;

        public event Action<GroupOwnerNotice> Notice;

        public async Task<IncomingPeerRequest> WaitForConnectionRequestAsync(CancellationToken cancellationToken)
        {
            Task<IncomingPeerRequest> task;
            lock (_gate)
            {
                WaitCalls++;
                if (_disposed) throw new WiFiDirectBackendException("mock_group_released");
                if (_ambiguous) throw new WiFiDirectBackendException("peer_ambiguous");
                task = _requestTcs.Task;
            }
            if (task.IsCompleted) return await task.ConfigureAwait(false);
            TaskCompletionSource<bool> canceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (cancellationToken.Register(delegate
            {
                canceled.TrySetResult(true);
                Action hook = WaitCancellationHook;
                if (hook != null) hook();
            }))
            {
                Task completed = await Task.WhenAny(task, canceled.Task).ConfigureAwait(false);
                if (completed != task) throw new OperationCanceledException(cancellationToken);
                return await task.ConfigureAwait(false);
            }
        }

        public void Deliver(IncomingPeerRequest request)
        {
            bool ambiguous = false;
            lock (_gate)
            {
                if (_disposed) return;
                if (_requestTcs.Task.IsCompleted || !_requestTcs.TrySetResult(request))
                {
                    _ambiguous = true;
                    ambiguous = true;
                }
            }
            if (ambiguous) RaiseNotice(GroupOwnerNotice.AmbiguousConnectionRequests);
        }

        public void RaiseNotice(GroupOwnerNotice notice)
        {
            bool disposed;
            lock (_gate) disposed = _disposed;
            if (disposed) return;
            Action<GroupOwnerNotice> handler = Notice;
            if (handler != null) handler(notice);
        }

        public Task<IWiFiDirectConnection> AcceptConnectionAsync(IncomingPeerRequest request, int groupOwnerIntent, CancellationToken cancellationToken)
        {
            lock (_gate)
            {
                AcceptCalls++;
                LastAcceptedIntent = groupOwnerIntent;
                AcceptedRequest = request;
            }
            Action acceptHook = AcceptReturnHook;
            if (acceptHook != null) acceptHook();
            if (AcceptHandler != null) return AcceptHandler(request, groupOwnerIntent, cancellationToken);
            if (AcceptConnection != null) return Task.FromResult(AcceptConnection);
            MockConnection connection = new MockConnection(request != null ? request.DeviceId : string.Empty);
            AcceptConnection = connection;
            return Task.FromResult<IWiFiDirectConnection>(connection);
        }

        public void RejectConnection(IncomingPeerRequest request)
        {
            lock (_gate)
            {
                RejectCalls++;
                RejectedRequests.Add(request);
            }
            if (RejectThrows) throw new WiFiDirectBackendException("mock_reject_failed");
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                _requestTcs.TrySetCanceled();
            }
            Interlocked.Increment(ref DisposeCalls);
            if (ReleaseAction != null) ReleaseAction();
            if (DisposeThrows) throw new WiFiDirectBackendException("mock_group_release_failed");
        }
    }
}
