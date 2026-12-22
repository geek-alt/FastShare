using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FastShare.WiFiDirect.Windows;
using FastShare.WiFiDirect.Windows.Host;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.WiFiDirect.Windows.Host.Tests
{
    public sealed class ManualHostClock : IHostClock
    {
        private sealed class Entry
        {
            public long Id;
            public DateTimeOffset DueUtc;
            public Action Callback;
            public bool Fired;
            public bool Disposed;
        }

        private sealed class Registration : IDisposable
        {
            private readonly ManualHostClock _clock;
            private readonly long _id;
            public Registration(ManualHostClock clock, long id) { _clock = clock; _id = id; }
            public void Dispose() { _clock.DisposeEntry(_id); }
        }

        private readonly object _gate = new object();
        private readonly List<Entry> _entries = new List<Entry>();
        private DateTimeOffset _utcNow;
        private long _tick;
        private long _nextId;

        public ManualHostClock(DateTimeOffset startUtc, long startTick)
        {
            _utcNow = startUtc;
            _tick = startTick;
        }

        public long TickNowMs { get { lock (_gate) return _tick; } }
        public DateTimeOffset UtcNow { get { lock (_gate) return _utcNow; } }

        public IDisposable Schedule(DateTimeOffset dueAtUtc, Action callback)
        {
            lock (_gate)
            {
                long id = ++_nextId;
                _entries.Add(new Entry { Id = id, DueUtc = dueAtUtc.ToUniversalTime(), Callback = callback });
                return new Registration(this, id);
            }
        }

        public void Advance(long milliseconds)
        {
            if (milliseconds < 0) throw new ArgumentOutOfRangeException("milliseconds");
            lock (_gate)
            {
                _tick += milliseconds;
                _utcNow = _utcNow.AddMilliseconds(milliseconds);
            }
            while (true)
            {
                Action callback = null;
                lock (_gate)
                {
                    Entry next = _entries.Where(e => !e.Disposed && !e.Fired && e.DueUtc <= _utcNow).OrderBy(e => e.DueUtc).ThenBy(e => e.Id).FirstOrDefault();
                    if (next == null) break;
                    next.Fired = true;
                    callback = next.Callback;
                }
                callback();
            }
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

    public sealed class MockTopologyProbe : ITopologyProbe
    {
        public TopologyProbeResult Result = new TopologyProbeResult
        {
            Success = true,
            Code = "matched",
            InterfaceIndex = 7,
            TxBytes = 1111,
            RxBytes = 2222,
            RouteCheck = "matched"
        };
        public int Calls;
        public string LastLocalIp;
        public string LastPeerIp;

        public Exception ThrowOnObserve;
        public ManualResetEventSlim EnterObserve;
        public ManualResetEventSlim ReleaseObserve;

        public TopologyProbeResult Observe(string localIp, string peerIp)
        {
            Calls++;
            LastLocalIp = localIp;
            LastPeerIp = peerIp;
            if (EnterObserve != null) EnterObserve.Set();
            if (ReleaseObserve != null) ReleaseObserve.Wait();
            if (ThrowOnObserve != null) throw ThrowOnObserve;
            TopologyProbeResult r = Result;
            if (r == null) return null;
            return new TopologyProbeResult
            {
                Success = r.Success,
                Code = r.Code,
                InterfaceIndex = r.InterfaceIndex,
                TxBytes = r.TxBytes,
                RxBytes = r.RxBytes,
                RouteCheck = r.RouteCheck
            };
        }
    }

    public sealed class MockDirectPeerWatcher : IDirectPeerSessionWatcher
    {
        private readonly object _gate = new object();
        public bool AutoTransitionOnArm = true;
        public bool StartResult = true;
        public bool ArmResult = true;
        public bool ThrowOnSnapshot;
        public string SelectedPeer;
        public bool Started;
        public bool Ready = true;
        public bool IsRevoked;
        public string RevokeCode;
        public bool Present = true;
        public bool Paired = true;
        public bool Connected;
        public bool PostStartTransition;
        public int StartCalls;
        public int ArmCalls;
        public int SnapshotCalls;
        public int DisposeCalls;
        public bool Disposed;

        public event Action<string> Revoked;

        public bool Start(string selectedPeerId)
        {
            lock (_gate)
            {
                StartCalls++;
                if (Disposed || !StartResult) return false;
                SelectedPeer = selectedPeerId;
                Started = true;
                return true;
            }
        }

        public bool ArmPostStart()
        {
            lock (_gate)
            {
                ArmCalls++;
                if (Disposed || !ArmResult || !Started || IsRevoked) return false;
                // Old positives are discarded; only a new post-start transition counts.
                PostStartTransition = false;
                Connected = false;
                if (AutoTransitionOnArm)
                {
                    Ready = true;
                    Present = true;
                    Paired = true;
                    Connected = true;
                    PostStartTransition = true;
                }
                return true;
            }
        }

        public DirectPeerWatcherSnapshot Snapshot()
        {
            lock (_gate)
            {
                SnapshotCalls++;
                if (ThrowOnSnapshot) throw new InvalidOperationException("mock watcher snapshot failure");
                return new DirectPeerWatcherSnapshot
                {
                    Started = Started,
                    Ready = Ready,
                    Revoked = IsRevoked,
                    RevokeCode = RevokeCode,
                    ExactPeerPresent = Present,
                    ExactPeerPaired = Paired,
                    ExactPeerConnected = Connected,
                    PostStartTransition = PostStartTransition
                };
            }
        }

        public void EmitOldPositiveBeforeStart()
        {
            lock (_gate)
            {
                Ready = true;
                Present = true;
                Paired = true;
                Connected = true;
                PostStartTransition = false;
            }
        }

        public void EmitConnected()
        {
            lock (_gate)
            {
                if (IsRevoked || Disposed) return;
                Ready = true;
                Present = true;
                Paired = true;
                Connected = true;
                PostStartTransition = true;
            }
        }

        public void EmitDisconnected()
        {
            bool first = false;
            lock (_gate)
            {
                if (IsRevoked || Disposed) return;
                Connected = false;
                if (PostStartTransition) first = RevokeLocked("membership_watcher_lost");
            }
            if (first) RaiseRevoked("membership_watcher_lost");
        }

        public void EmitRemoved()
        {
            bool first;
            lock (_gate) { first = !Disposed && RevokeLocked("membership_watcher_removed"); }
            if (first) RaiseRevoked("membership_watcher_removed");
        }

        public void EmitStopped()
        {
            bool first;
            lock (_gate) { first = !Disposed && RevokeLocked("membership_watcher_stopped"); }
            if (first) RaiseRevoked("membership_watcher_stopped");
        }

        public void EmitAmbiguous()
        {
            bool first;
            lock (_gate) { first = !Disposed && RevokeLocked("membership_watcher_ambiguous"); }
            if (first) RaiseRevoked("membership_watcher_ambiguous");
        }

        public void EmitNotPaired()
        {
            bool first;
            lock (_gate) { if (!Disposed) { Paired = false; first = RevokeLocked("membership_watcher_not_paired"); } else first = false; }
            if (first) RaiseRevoked("membership_watcher_not_paired");
        }

        public void RevokeNow(string code)
        {
            bool first;
            lock (_gate)
            {
                first = !Disposed && RevokeLocked(string.IsNullOrEmpty(code) ? "membership_watcher_revoked" : code);
            }
            if (first) RaiseRevoked(string.IsNullOrEmpty(code) ? "membership_watcher_revoked" : code);
        }

        private bool RevokeLocked(string code)
        {
            if (IsRevoked) return false;
            IsRevoked = true;
            RevokeCode = code;
            Connected = false;
            PostStartTransition = false;
            return true;
        }

        private void RaiseRevoked(string code)
        {
            Action<string> handler = Revoked;
            if (handler == null) return;
            try { handler(code); }
            catch { }
        }

        public void Dispose()
        {
            lock (_gate)
            {
                DisposeCalls++;
                Disposed = true;
                Started = false;
                Revoked = null;
            }
        }
    }

    public sealed class MockDirectMembershipProbe : IDirectMembershipProbe
    {
        private readonly object _gate = new object();
        private readonly List<DirectMembershipQuery> _queries = new List<DirectMembershipQuery>();
        public bool Member = true;
        public string Code = "member";
        public bool Throw;
        public bool ReturnNull;
        public Func<DirectMembershipQuery, DirectMembershipObservation> Handler;
        public int Calls;
        public DirectMembershipQuery LastQuery;

        public DirectMembershipQuery[] Queries
        {
            get { lock (_gate) return _queries.ToArray(); }
        }

        public DirectMembershipObservation Observe(DirectMembershipQuery query)
        {
            DirectMembershipQuery copy = query == null ? null : new DirectMembershipQuery
            {
                SelectedPeer = query.SelectedPeer,
                LocalIp = query.LocalIp,
                PeerIp = query.PeerIp,
                InterfaceIndex = query.InterfaceIndex,
                Role = query.Role,
                PeerWatcher = query.PeerWatcher,
                LiveDeviceConnected = query.LiveDeviceConnected
            };
            lock (_gate)
            {
                Calls++;
                LastQuery = copy;
                _queries.Add(copy);
            }
            if (Throw) throw new InvalidOperationException("direct membership probe failure");
            if (ReturnNull) return null;
            if (Handler != null) return Handler(copy);
            if (!Member) return DirectMembershipObservation.Failure(Code);
            DirectPeerWatcherSnapshot watcher = copy.PeerWatcher;
            if (watcher == null || !watcher.Started) return DirectMembershipObservation.Failure("membership_watcher_unavailable");
            if (watcher.Revoked) return DirectMembershipObservation.Failure(watcher.RevokeCode ?? "membership_watcher_revoked");
            if (!watcher.Ready) return DirectMembershipObservation.Failure("membership_watcher_not_ready");
            if (!watcher.ExactPeerPresent || !watcher.ExactPeerPaired) return DirectMembershipObservation.Failure("membership_not_member");
            if (!watcher.PostStartTransition) return DirectMembershipObservation.Failure("membership_no_post_start_transition");
            if (!watcher.ExactPeerConnected) return DirectMembershipObservation.Failure("membership_not_member");
            if (copy.LiveDeviceConnected != true) return DirectMembershipObservation.Failure("membership_not_member");
            return new DirectMembershipObservation
            {
                Member = true,
                Code = "member",
                SelectedPeer = copy.SelectedPeer,
                LocalIp = copy.LocalIp,
                PeerIp = copy.PeerIp,
                InterfaceIndex = copy.InterfaceIndex
            };
        }
    }

    public sealed class MockAssociationProvider : IPassiveAssociationProvider
    {
        public bool? Value = true;
        public bool Throw;
        public int Calls;

        public bool? Observe()
        {
            Interlocked.Increment(ref Calls);
            if (Throw) throw new InvalidOperationException("association provider failure");
            return Value;
        }
    }

    public sealed class MockPassiveSignalSource : IPassiveSignalSource
    {
        public PassiveRawObservation Observation = new PassiveRawObservation
        {
            Wifi = true,
            Vpn = true,
            Routes = true,
            Foreground = true,
            Tcp = true
        };
        public Func<PassiveRawObservation> Handler;
        public int Captures;
        public int DisposeCalls;

        public PassiveRawObservation Capture()
        {
            Interlocked.Increment(ref Captures);
            if (Handler != null) return Handler();
            PassiveRawObservation o = Observation;
            return new PassiveRawObservation
            {
                Wifi = o != null ? o.Wifi : null,
                Vpn = o != null ? o.Vpn : null,
                Routes = o != null ? o.Routes : null,
                Foreground = o != null ? o.Foreground : null,
                Tcp = o != null ? o.Tcp : null
            };
        }

        public void Dispose()
        {
            Interlocked.Increment(ref DisposeCalls);
        }
    }

    public sealed class MockHostBackend : IWiFiDirectBackend, IApprovedPeerWiFiDirectBackend
    {
        private readonly object _gate = new object();
        public string Kind { get; set; } = "mock";
        public bool Synthetic { get; set; } = true;
        public PeerInspection Inspection = new PeerInspection(H.PeerSecret, true, true);
        public Func<string, CancellationToken, Task<PeerInspection>> InspectHandler;
        public Func<string, int, CancellationToken, Task<IWiFiDirectConnection>> ConnectHandler;
        public Func<CancellationToken, Task<IWiFiDirectGroupOwner>> StartGroupHandler;
        public int InspectCalls;
        public int ConnectCalls;
        public int StartGroupCalls;
        public int LastGroupOwnerIntent;
        public string LastApprovedPeerId;
        public readonly List<MockHostConnection> Connections = new List<MockHostConnection>();
        public readonly List<MockHostGroupOwner> Groups = new List<MockHostGroupOwner>();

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
            MockHostConnection c = new MockHostConnection(deviceId);
            lock (_gate) Connections.Add(c);
            return Task.FromResult<IWiFiDirectConnection>(c);
        }

        public Task<IWiFiDirectGroupOwner> StartAutonomousGroupOwnerAsync(CancellationToken cancellationToken)
        {
            LastApprovedPeerId = null;
            Interlocked.Increment(ref StartGroupCalls);
            if (StartGroupHandler != null) return StartGroupHandler(cancellationToken);
            MockHostGroupOwner g = new MockHostGroupOwner();
            lock (_gate) Groups.Add(g);
            return Task.FromResult<IWiFiDirectGroupOwner>(g);
        }

        public Task<IWiFiDirectGroupOwner> StartAutonomousGroupOwnerAsync(string approvedPeerId, CancellationToken cancellationToken)
        {
            LastApprovedPeerId = approvedPeerId;
            Interlocked.Increment(ref StartGroupCalls);
            if (StartGroupHandler != null) return StartGroupHandler(cancellationToken);
            MockHostGroupOwner g = new MockHostGroupOwner();
            lock (_gate) Groups.Add(g);
            return Task.FromResult<IWiFiDirectGroupOwner>(g);
        }

        public static List<RawEndpointPair> DefaultEndpoints()
        {
            return new List<RawEndpointPair> { new RawEndpointPair(H.LocalIp, H.PeerIp, "49152", "57443") };
        }
    }

    public sealed class MockHostConnection : IWiFiDirectConnection
    {
        private readonly object _gate = new object();
        private string _id;
        public MockHostConnection(string id)
        {
            _id = id ?? string.Empty;
            EndpointPairs = MockHostBackend.DefaultEndpoints();
            Connected = true;
        }
        public string ConnectedDeviceId { get { lock (_gate) return _id; } set { lock (_gate) _id = value ?? string.Empty; } }
        public bool Connected { get; set; }
        public bool IsConnected { get { return Connected; } }
        public bool DisposeThrows { get; set; }
        public ManualResetEventSlim HoldDispose { get; set; }
        public bool DisposeStarted { get; private set; }
        public int DisposeCalls;
        public Action ReleaseAction;
        public List<RawEndpointPair> EndpointPairs { get; set; }
        public event Action<DeviceConnectionStatus> StatusChanged;
        public IReadOnlyList<RawEndpointPair> GetConnectionEndpointPairs()
        {
            if (EndpointPairs == null) return null;
            return new List<RawEndpointPair>(EndpointPairs).AsReadOnly();
        }
        public void RaiseStatus(DeviceConnectionStatus status)
        {
            Action<DeviceConnectionStatus> handler = StatusChanged;
            if (handler != null) handler(status);
        }
        public void Dispose()
        {
            DisposeStarted = true;
            if (HoldDispose != null) HoldDispose.Wait();
            Interlocked.Increment(ref DisposeCalls);
            if (ReleaseAction != null) ReleaseAction();
            if (DisposeThrows) throw new WiFiDirectBackendException("mock_connection_release_failed");
        }
    }

    public sealed class MockHostGroupOwner : IWiFiDirectGroupOwner
    {
        private readonly object _gate = new object();
        private readonly TaskCompletionSource<IncomingPeerRequest> _requestTcs =
            new TaskCompletionSource<IncomingPeerRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _ambiguous;
        private bool _disposed;

        public bool AutonomousGroupOwnerEnabled { get; set; } = true;
        public bool LegacyModeEnabled { get; set; } = false;
        public GroupOwnerAdvertisingStatus Status { get; set; } = GroupOwnerAdvertisingStatus.Started;
        public bool AmbiguousIncomingRequestObserved { get { lock (_gate) return _ambiguous; } set { lock (_gate) _ambiguous = value; } }
        public int AcceptCalls;
        public int RejectCalls;
        public int DisposeCalls;
        public int LastAcceptedIntent;
        public bool DisposeThrows;
        public ManualResetEventSlim HoldDispose { get; set; }
        public bool DisposeStarted { get; private set; }
        public Action ReleaseAction;
        public IWiFiDirectConnection AcceptConnection;
        public Func<IncomingPeerRequest, int, CancellationToken, Task<IWiFiDirectConnection>> AcceptHandler;

        public event Action<GroupOwnerNotice> Notice;

        public async Task<IncomingPeerRequest> WaitForConnectionRequestAsync(CancellationToken cancellationToken)
        {
            Task<IncomingPeerRequest> task;
            lock (_gate)
            {
                if (_disposed) throw new WiFiDirectBackendException("mock_group_released");
                if (_ambiguous) throw new WiFiDirectBackendException("peer_ambiguous");
                task = _requestTcs.Task;
            }
            if (task.IsCompleted) return await task.ConfigureAwait(false);
            TaskCompletionSource<bool> canceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (cancellationToken.Register(delegate { canceled.TrySetResult(true); }))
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
            Interlocked.Increment(ref AcceptCalls);
            LastAcceptedIntent = groupOwnerIntent;
            if (AcceptHandler != null) return AcceptHandler(request, groupOwnerIntent, cancellationToken);
            if (AcceptConnection != null) return Task.FromResult(AcceptConnection);
            MockHostConnection c = new MockHostConnection(request != null ? request.DeviceId : string.Empty);
            AcceptConnection = c;
            return Task.FromResult<IWiFiDirectConnection>(c);
        }

        public void RejectConnection(IncomingPeerRequest request)
        {
            Interlocked.Increment(ref RejectCalls);
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                _requestTcs.TrySetCanceled();
            }
            DisposeStarted = true;
            if (HoldDispose != null) HoldDispose.Wait();
            Interlocked.Increment(ref DisposeCalls);
            if (ReleaseAction != null) ReleaseAction();
            if (DisposeThrows) throw new WiFiDirectBackendException("mock_group_release_failed");
        }
    }
}
