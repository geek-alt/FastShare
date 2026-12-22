using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Windows.Devices.Enumeration;
using Windows.Devices.WiFiDirect;
using Windows.Foundation;
using Windows.Networking;

namespace FastShare.WiFiDirect.Windows
{
    /// <summary>
    /// C# WinRT backend for the Windows-only diagnostic adapter. It uses only:
    ///   * DeviceInformation.CreateFromIdAsync (pre-pairing inspection),
    ///   * WiFiDirectDevice.FromIdAsync(..., WiFiDirectConnectionParameters),
    ///   * WiFiDirectDevice.GetConnectionEndpointPairs,
    ///   * WiFiDirectAdvertisementPublisher with autonomous GO enabled and legacy disabled,
    ///   * WiFiDirectConnectionListener for one already-paired, approved incoming peer.
    /// It contains no pairing/unpairing call, no legacy access-point enablement, no
    /// hotspot/internet-sharing call, no routing API and no socket API. Construction
    /// and type inspection create no radio resource; only explicit StartAsync reaches
    /// this backend after the core consent and preservation-lease gates pass.
    /// </summary>
    public sealed class WinRTWiFiDirectBackend : IWiFiDirectBackend, IApprovedPeerWiFiDirectBackend
    {
        private const int ConnectionReadyTimeoutMs = 10000;
        private const int ConnectionReadyPollMs = 25;

        public WinRTWiFiDirectBackend()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) throw new PlatformNotSupportedException("windows_only");
        }

        public string Kind
        {
            get { return "winrt"; }
        }

        public bool Synthetic
        {
            get { return false; }
        }

        public async Task<PeerInspection> InspectPeerAsync(string deviceId, CancellationToken cancellationToken)
        {
            EnsureWinRtAvailable();
            if (string.IsNullOrWhiteSpace(deviceId)) throw new WiFiDirectBackendException("peer_id_invalid");

            DeviceInformation info;
            try
            {
                info = await ReadPeerAsync(deviceId, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { throw; }
            catch (WiFiDirectBackendException) { throw; }
            catch (Exception ex) { throw MapException("winrt_peer_inspection_failed", ex); }

            if (info == null) return new PeerInspection(string.Empty, false, false);
            string returnedId = info.Id ?? string.Empty;
            DeviceInformationPairing pairing;
            try
            {
                pairing = info.Pairing;
            }
            catch (Exception ex)
            {
                throw MapException("winrt_peer_pairing_query_failed", ex);
            }
            if (pairing == null) return new PeerInspection(returnedId, false, false);
            bool isPaired;
            try
            {
                isPaired = pairing.IsPaired;
            }
            catch (Exception ex)
            {
                throw MapException("winrt_peer_pairing_query_failed", ex);
            }
            return new PeerInspection(returnedId, true, isPaired);
        }

        public async Task<IWiFiDirectConnection> ConnectClientAsync(string deviceId, int groupOwnerIntent, CancellationToken cancellationToken)
        {
            EnsureWinRtAvailable();
            cancellationToken.ThrowIfCancellationRequested();
            WiFiDirectDevice device;
            try
            {
                device = await ConnectDeviceAsync(deviceId, groupOwnerIntent, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { throw; }
            catch (WiFiDirectBackendException) { throw; }
            catch (Exception ex) { throw MapException("winrt_connect_failed", ex); }

            if (device == null) throw new WiFiDirectBackendException("winrt_connect_returned_null");
            try
            {
                return await CreateReadyConnectionAsync(device, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { throw; }
            catch (WiFiDirectBackendException) { throw; }
            catch (Exception ex) { throw MapException("winrt_connection_handle_failed", ex); }
        }

        public Task<IWiFiDirectGroupOwner> StartAutonomousGroupOwnerAsync(CancellationToken cancellationToken)
        {
            EnsureWinRtAvailable();
            cancellationToken.ThrowIfCancellationRequested();
            // Starting a public listener without the one explicitly approved peer
            // id could surface arbitrary peers. Fail closed instead.
            throw new WiFiDirectBackendException("approved_peer_required");
        }

        public async Task<IWiFiDirectGroupOwner> StartAutonomousGroupOwnerAsync(string approvedPeerId, CancellationToken cancellationToken)
        {
            EnsureWinRtAvailable();
            cancellationToken.ThrowIfCancellationRequested();
            if (!ApprovedPeerPolicy.IsUsablePeerId(approvedPeerId))
                throw new WiFiDirectBackendException("approved_peer_invalid");

            WiFiDirectAdvertisementPublisher publisher = null;
            WiFiDirectConnectionListener listener = null;
            WinRtGroupOwnerHandle handle = null;
            try
            {
                publisher = new WiFiDirectAdvertisementPublisher();
                listener = new WiFiDirectConnectionListener();
                handle = new WinRtGroupOwnerHandle(publisher, listener, approvedPeerId);
                publisher = null;
                listener = null;
                handle.StartAdvertising();
                bool started = await handle.WaitForAdvertisingStartedAsync(cancellationToken).ConfigureAwait(false);
                if (cancellationToken.IsCancellationRequested) throw new OperationCanceledException(cancellationToken);
                if (!started) throw new WiFiDirectBackendException("winrt_advertise_not_started");
                WinRtGroupOwnerHandle result = handle;
                handle = null;
                return result;
            }
            catch (OperationCanceledException)
            {
                if (handle != null) ReleaseQuietly(handle);
                throw;
            }
            catch (WiFiDirectBackendException)
            {
                if (handle != null) ReleaseQuietly(handle);
                throw;
            }
            catch (Exception ex)
            {
                if (handle != null) ReleaseQuietly(handle);
                throw MapException("winrt_advertise_failed", ex);
            }
        }

        // Waits until an accepted/created WinRT device reaches Connected and
        // exposes one usable endpoint pair. The handle is owned here until ready;
        // every failure/cancellation path disposes the native device.
        private static async Task<WinRtConnectionHandle> CreateReadyConnectionAsync(WiFiDirectDevice device, CancellationToken cancellationToken)
        {
            WinRtConnectionHandle handle = null;
            try
            {
                handle = new WinRtConnectionHandle(device);
                await handle.WaitForReadyAsync(cancellationToken).ConfigureAwait(false);
                WinRtConnectionHandle ready = handle;
                handle = null;
                return ready;
            }
            catch
            {
                if (handle != null)
                {
                    try { handle.Dispose(); }
                    catch { }
                }
                else
                {
                    SafeDisposeDevice(device);
                }
                throw;
            }
        }

        internal static async Task<WiFiDirectDevice> ConnectDeviceAsync(string deviceId, int groupOwnerIntent, CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(deviceId)) throw new WiFiDirectBackendException("peer_id_invalid");
            if (groupOwnerIntent < 0 || groupOwnerIntent > 15) throw new WiFiDirectBackendException("winrt_go_intent_invalid");
            cancellationToken.ThrowIfCancellationRequested();

            WiFiDirectConnectionParameters parameters = new WiFiDirectConnectionParameters();
            parameters.GroupOwnerIntent = (short)groupOwnerIntent;
            IAsyncOperation<WiFiDirectDevice> operation = WiFiDirectDevice.FromIdAsync(deviceId, parameters);
            if (operation == null) return null;
            return await AwaitWinRtOperationAsync(operation, cancellationToken).ConfigureAwait(false);
        }

        // A saved AssociationEndpoint may have no enabled device interface, so
        // CreateFromIdAsync can wait for a full enumeration. Use the saved-record
        // query and keep only the exact requested ID.
        private static async Task<DeviceInformation> ReadPeerAsync(string deviceId, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            const string query = "System.Devices.Aep.ProtocolId:=\"{0407d24e-53de-4c9a-9ba1-9ced54641188}\" AND System.Devices.Aep.IsPaired:=System.StructuredQueryType.Boolean#True";
            var operation = DeviceInformation.FindAllAsync(query,
                new string[] { "System.Devices.Aep.IsPaired" }, DeviceInformationKind.AssociationEndpoint);
            DeviceInformationCollection records = await AwaitWinRtOperationAsync(operation, token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            if (records == null) return null;
            foreach (DeviceInformation record in records)
            {
                if (record != null && string.Equals(record.Id, deviceId, StringComparison.Ordinal))
                    return record;
            }
            return null;
        }
        internal static async Task<bool> IsAepPairedAsync(string deviceId, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(deviceId)) return false;
            DeviceInformation info = await ReadPeerAsync(deviceId, cancellationToken).ConfigureAwait(false);
            return info != null && string.Equals(info.Id, deviceId, StringComparison.Ordinal)
                && info.Pairing != null && info.Pairing.IsPaired;
        }

        private static void EnsureWinRtAvailable()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) throw new WiFiDirectBackendException("unsupported_platform");
            Type probe = Type.GetType("Windows.Devices.WiFiDirect.WiFiDirectDevice, Windows.Devices.WiFiDirect, ContentType=WindowsRuntime");
            if (probe == null) throw new WiFiDirectBackendException("winrt_api_unavailable");
        }

        internal static WiFiDirectBackendException MapException(string code, Exception exception)
        {
            return new WiFiDirectBackendException(code, exception != null ? exception.HResult : 0);
        }

        private static void ReleaseQuietly(WinRtGroupOwnerHandle handle)
        {
            try { handle.Dispose(); }
            catch { }
        }

        private static void SafeDisposeDevice(WiFiDirectDevice device)
        {
            try { if (device != null) device.Dispose(); }
            catch { }
        }

        private static async Task<T> AwaitWinRtOperationAsync<T>(IAsyncOperation<T> operation, CancellationToken cancellationToken)
        {
            if (operation == null) return default(T);
            Task<T> task = operation.AsTask();
            if (!cancellationToken.CanBeCanceled) return await task.ConfigureAwait(false);
            if (task.IsCompleted) return await task.ConfigureAwait(false);

            TaskCompletionSource<bool> canceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (cancellationToken.Register(delegate
            {
                try { operation.Cancel(); }
                catch { }
                canceled.TrySetResult(true);
            }))
            {
                Task completed = await Task.WhenAny(task, canceled.Task).ConfigureAwait(false);
                if (completed == task) return await task.ConfigureAwait(false);
                // A WinRT operation cannot always be canceled. Dispose an owned result
                // if it still completes later, and always observe a late exception.
                _ = task.ContinueWith(
                    DisposeLateOperationResult,
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
                throw new OperationCanceledException(cancellationToken);
            }
        }

        private static void DisposeLateOperationResult<T>(Task<T> task)
        {
            if (task.Status == TaskStatus.RanToCompletion)
            {
                IDisposable disposable = task.Result as IDisposable;
                if (disposable != null)
                {
                    try { disposable.Dispose(); }
                    catch { }
                }
            }
            else
            {
                Exception ignored = task.Exception;
            }
        }

        private static void SafeDisposeRequest(WiFiDirectConnectionRequest request)
        {
            try { if (request != null) request.Dispose(); }
            catch { }
        }

        private sealed class WinRtConnectionHandle : IWiFiDirectConnection
        {
            private readonly object _gate = new object();
            private readonly WiFiDirectDevice _device;
            private readonly string _connectedDeviceId;
            private readonly TypedEventHandler<WiFiDirectDevice, object> _statusHandler;
            private bool _released;

            public WinRtConnectionHandle(WiFiDirectDevice device)
            {
                if (device == null) throw new ArgumentNullException("device");
                _device = device;
                _connectedDeviceId = device.DeviceId ?? string.Empty;
                _statusHandler = OnConnectionStatusChanged;
                device.ConnectionStatusChanged += _statusHandler;
            }

            public string ConnectedDeviceId
            {
                get { return _connectedDeviceId; }
            }

            public bool IsConnected
            {
                get
                {
                    lock (_gate)
                    {
                        if (_released) return false;
                        try
                        {
                            return _device.ConnectionStatus == WiFiDirectConnectionStatus.Connected;
                        }
                        catch (Exception ex)
                        {
                            throw MapException("winrt_connection_status_failed", ex);
                        }
                    }
                }
            }

            public IReadOnlyList<RawEndpointPair> GetConnectionEndpointPairs()
            {
                lock (_gate)
                {
                    if (_released) throw new WiFiDirectBackendException("connection_released");
                    try
                    {
                        IReadOnlyList<EndpointPair> nativePairs = _device.GetConnectionEndpointPairs();
                        List<RawEndpointPair> result = new List<RawEndpointPair>();
                        if (nativePairs == null) return result.AsReadOnly();
                        for (int i = 0; i < nativePairs.Count; i++)
                        {
                            EndpointPair pair = nativePairs[i];
                            if (pair == null)
                            {
                                result.Add(null);
                                continue;
                            }
                            result.Add(new RawEndpointPair(
                                HostText(pair.LocalHostName),
                                HostText(pair.RemoteHostName),
                                pair.LocalServiceName ?? string.Empty,
                                pair.RemoteServiceName ?? string.Empty));
                        }
                        return result.AsReadOnly();
                    }
                    catch (Exception ex)
                    {
                        throw MapException("winrt_endpoint_pairs_failed", ex);
                    }
                }
            }

            /// <summary>
            /// Bounded acquisition of the live connection state and endpoint pair.
            /// WiFiDirectDevice.FromIdAsync can complete before the driver reports
            /// Connected or populates GetConnectionEndpointPairs(); poll read-only
            /// state until one policy-valid pair exists, cancellation, or timeout.
            /// Deterministic invalid pair shapes fail immediately.
            /// </summary>
            public async Task WaitForReadyAsync(CancellationToken cancellationToken)
            {
                Stopwatch waited = Stopwatch.StartNew();
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    bool connected;
                    lock (_gate)
                    {
                        if (_released) throw new WiFiDirectBackendException("connection_released");
                    }
                    try
                    {
                        connected = _device.ConnectionStatus == WiFiDirectConnectionStatus.Connected;
                    }
                    catch (Exception ex)
                    {
                        throw MapException("winrt_connection_status_failed", ex);
                    }
                    if (connected)
                    {
                        IReadOnlyList<RawEndpointPair> pairs = GetConnectionEndpointPairs();
                        EndpointObservation observation;
                        string endpointError = EndpointPolicy.Validate(pairs, out observation);
                        if (endpointError == null) return;
                        if (endpointError != "endpoint_pairs_missing")
                            throw new WiFiDirectBackendException(endpointError);
                    }
                    if (waited.ElapsedMilliseconds >= ConnectionReadyTimeoutMs)
                        throw new WiFiDirectBackendException(connected ? "winrt_endpoint_pairs_not_ready" : "winrt_connection_not_ready");
                    await Task.Delay(ConnectionReadyPollMs, cancellationToken).ConfigureAwait(false);
                }
            }

            public event Action<DeviceConnectionStatus> StatusChanged;

            private static string HostText(HostName host)
            {
                if (host == null) return string.Empty;
                string canonical = host.CanonicalName;
                if (!string.IsNullOrEmpty(canonical)) return canonical;
                string raw = host.RawName;
                if (!string.IsNullOrEmpty(raw)) return raw;
                return host.ToString() ?? string.Empty;
            }

            private void OnConnectionStatusChanged(WiFiDirectDevice sender, object args)
            {
                DeviceConnectionStatus status;
                try
                {
                    status = MapConnectionStatus(sender != null ? sender.ConnectionStatus : _device.ConnectionStatus);
                }
                catch
                {
                    status = DeviceConnectionStatus.Unknown;
                }
                Action<DeviceConnectionStatus> handler;
                lock (_gate)
                {
                    if (_released) return;
                    handler = StatusChanged;
                }
                if (handler == null) return;
                Delegate[] invocationList = handler.GetInvocationList();
                for (int i = 0; i < invocationList.Length; i++)
                {
                    try { ((Action<DeviceConnectionStatus>)invocationList[i])(status); }
                    catch { }
                }
            }

            public void Dispose()
            {
                lock (_gate)
                {
                    if (_released) return;
                    _released = true;
                }
                Exception first = null;
                try { _device.ConnectionStatusChanged -= _statusHandler; }
                catch (Exception ex) { first = ex; }
                try { _device.Dispose(); }
                catch (Exception ex) { if (first == null) first = ex; }
                lock (_gate) { StatusChanged = null; }
                if (first != null) throw MapException("winrt_connection_release_failed", first);
            }

            private static DeviceConnectionStatus MapConnectionStatus(WiFiDirectConnectionStatus status)
            {
                switch (status)
                {
                    case WiFiDirectConnectionStatus.Connected: return DeviceConnectionStatus.Connected;
                    case WiFiDirectConnectionStatus.Disconnected: return DeviceConnectionStatus.Disconnected;
                    default: return DeviceConnectionStatus.Unknown;
                }
            }
        }

        private sealed class WinRtGroupOwnerHandle : IWiFiDirectGroupOwner
        {
            private sealed class PendingNativeRequest
            {
                public PendingNativeRequest(WiFiDirectConnectionRequest native, DeviceInformation deviceInfo, string deviceId)
                {
                    Native = native;
                    DeviceInfo = deviceInfo;
                    DeviceId = deviceId;
                }

                public WiFiDirectConnectionRequest Native { get; private set; }
                public DeviceInformation DeviceInfo { get; private set; }
                public string DeviceId { get; private set; }
            }

            private readonly object _gate = new object();
            private readonly WiFiDirectAdvertisementPublisher _publisher;
            private readonly WiFiDirectConnectionListener _listener;
            private readonly string _approvedPeerId;
            private readonly TypedEventHandler<WiFiDirectAdvertisementPublisher, WiFiDirectAdvertisementPublisherStatusChangedEventArgs> _publisherHandler;
            private readonly TypedEventHandler<WiFiDirectConnectionListener, WiFiDirectConnectionRequestedEventArgs> _listenerHandler;
            private readonly TaskCompletionSource<PendingNativeRequest> _requestTcs =
                new TaskCompletionSource<PendingNativeRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
            private readonly TaskCompletionSource<bool> _advertiseTcs =
                new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            private bool _released;
            private bool _accepted;
            private bool _ambiguous;
            private bool _autonomous;
            private bool _legacy;
            private GroupOwnerAdvertisingStatus _status = GroupOwnerAdvertisingStatus.Created;
            private PendingNativeRequest _pendingNative;
            private IncomingPeerRequest _pendingIncoming;

            public WinRtGroupOwnerHandle(WiFiDirectAdvertisementPublisher publisher, WiFiDirectConnectionListener listener, string approvedPeerId)
            {
                if (publisher == null) throw new ArgumentNullException("publisher");
                if (listener == null) throw new ArgumentNullException("listener");
                if (!ApprovedPeerPolicy.IsUsablePeerId(approvedPeerId)) throw new WiFiDirectBackendException("approved_peer_invalid");
                _publisher = publisher;
                _listener = listener;
                _approvedPeerId = approvedPeerId;
                _publisherHandler = OnPublisherStatusChanged;
                _listenerHandler = OnConnectionRequested;
            }

            /// <summary>
            /// Explicit autonomous GO setup: autonomous GO on, legacy access point off,
            /// no custom information elements, normal discoverability, then Start.
            /// </summary>
            public void StartAdvertising()
            {
                WiFiDirectAdvertisement advertisement = _publisher.Advertisement;
                advertisement.IsAutonomousGroupOwnerEnabled = true;
                WiFiDirectLegacySettings legacy = advertisement.LegacySettings;
                if (legacy == null) throw new WiFiDirectBackendException("legacy_settings_missing");
                legacy.IsEnabled = false;

                bool autonomous = advertisement.IsAutonomousGroupOwnerEnabled;
                bool legacyEnabled = legacy.IsEnabled;
                if (!autonomous) throw new WiFiDirectBackendException("autonomous_go_not_enabled");
                if (legacyEnabled) throw new WiFiDirectBackendException("legacy_mode_not_disabled");

                advertisement.ListenStateDiscoverability = WiFiDirectAdvertisementListenStateDiscoverability.Normal;
                _autonomous = autonomous;
                _legacy = legacyEnabled;

                // Subscribe before Start so an immediate request or abort is observed.
                _listener.ConnectionRequested += _listenerHandler;
                _publisher.StatusChanged += _publisherHandler;
                _publisher.Start();

                lock (_gate)
                {
                    _status = MapAdvertisingStatus(_publisher.Status);
                    _autonomous = advertisement.IsAutonomousGroupOwnerEnabled;
                    _legacy = legacy.IsEnabled;
                    CompleteAdvertisingWaitLocked(_status);
                }
            }

            private void CompleteAdvertisingWaitLocked(GroupOwnerAdvertisingStatus status)
            {
                if (status == GroupOwnerAdvertisingStatus.Started) _advertiseTcs.TrySetResult(true);
                else if (status == GroupOwnerAdvertisingStatus.Stopped || status == GroupOwnerAdvertisingStatus.Aborted)
                    _advertiseTcs.TrySetResult(false);
            }

            /// <summary>
            /// Wait for the publisher to report Started (or Stopped/Aborted).
            /// Publisher.Start() is void and can transition asynchronously; a
            /// Created readback is not yet advertising.
            /// </summary>
            public async Task<bool> WaitForAdvertisingStartedAsync(CancellationToken cancellationToken)
            {
                Task<bool> task;
                lock (_gate)
                {
                    if (_released) throw new WiFiDirectBackendException("group_owner_released");
                    if (_status == GroupOwnerAdvertisingStatus.Started) return true;
                    if (_status == GroupOwnerAdvertisingStatus.Stopped || _status == GroupOwnerAdvertisingStatus.Aborted) return false;
                    task = _advertiseTcs.Task;
                }
                return await WaitWithCancellationAsync(task, cancellationToken).ConfigureAwait(false);
            }

            public bool AutonomousGroupOwnerEnabled
            {
                get { lock (_gate) return _autonomous; }
            }

            public bool LegacyModeEnabled
            {
                get { lock (_gate) return _legacy; }
            }

            public GroupOwnerAdvertisingStatus Status
            {
                get { lock (_gate) return _status; }
            }

            public bool AmbiguousIncomingRequestObserved
            {
                get { lock (_gate) return _ambiguous; }
            }

            public event Action<GroupOwnerNotice> Notice;

            public async Task<IncomingPeerRequest> WaitForConnectionRequestAsync(CancellationToken cancellationToken)
            {
                Task<PendingNativeRequest> task;
                lock (_gate)
                {
                    if (_released) throw new WiFiDirectBackendException("group_owner_released");
                    if (_ambiguous) throw new WiFiDirectBackendException("peer_ambiguous");
                    if (_pendingIncoming != null) throw new WiFiDirectBackendException("peer_ambiguous");
                    task = _requestTcs.Task;
                }

                PendingNativeRequest pending = await WaitWithCancellationAsync(task, cancellationToken).ConfigureAwait(false);
                if (pending == null) throw new WiFiDirectBackendException("peer_ambiguous");

                bool pairingKnown = false;
                bool isPaired = false;
                try
                {
                    DeviceInformationPairing pairing = pending.DeviceInfo != null ? pending.DeviceInfo.Pairing : null;
                    if (pairing != null && pairing.IsPaired)
                    {
                        pairingKnown = true;
                        isPaired = true;
                    }
                    else
                    {
                        bool aepPaired = await IsAepPairedAsync(pending.DeviceId, cancellationToken).ConfigureAwait(false);
                        pairingKnown = true;
                        isPaired = aepPaired;
                    }
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception) { pairingKnown = false; isPaired = false; }

                IncomingPeerRequest incoming = new IncomingPeerRequest(pending.DeviceId, pairingKnown, isPaired);
                lock (_gate)
                {
                    if (_released) throw new WiFiDirectBackendException("group_owner_released");
                    _pendingIncoming = incoming;
                }
                return incoming;
            }

            public async Task<IWiFiDirectConnection> AcceptConnectionAsync(IncomingPeerRequest request, int groupOwnerIntent, CancellationToken cancellationToken)
            {
                if (request == null) throw new WiFiDirectBackendException("peer_ambiguous");
                if (groupOwnerIntent < 0 || groupOwnerIntent > 15) throw new WiFiDirectBackendException("winrt_go_intent_invalid");
                PendingNativeRequest pending = null;
                lock (_gate)
                {
                    if (_released) throw new WiFiDirectBackendException("group_owner_released");
                    if (!_accepted && ReferenceEquals(_pendingIncoming, request) && _pendingNative != null)
                    {
                        _accepted = true;
                        pending = _pendingNative;
                        _pendingNative = null;
                    }
                }
                if (pending == null) throw new WiFiDirectBackendException("peer_ambiguous");

                try
                {
                    WiFiDirectDevice device = await ConnectDeviceAsync(pending.DeviceId, groupOwnerIntent, cancellationToken).ConfigureAwait(false);
                    if (device == null) throw new WiFiDirectBackendException("winrt_connect_returned_null");
                    return await CreateReadyConnectionAsync(device, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { throw; }
                catch (WiFiDirectBackendException) { throw; }
                catch (Exception ex) { throw MapException("winrt_accept_failed", ex); }
                finally
                {
                    SafeDisposeRequest(pending.Native);
                }
            }

            public void RejectConnection(IncomingPeerRequest request)
            {
                PendingNativeRequest pending = null;
                lock (_gate)
                {
                    if (ReferenceEquals(_pendingIncoming, request) && _pendingNative != null)
                    {
                        pending = _pendingNative;
                        _pendingNative = null;
                        _pendingIncoming = null;
                    }
                }
                if (pending == null) return;
                try
                {
                    if (pending.Native != null) pending.Native.Dispose();
                }
                catch (Exception ex)
                {
                    throw MapException("winrt_request_release_failed", ex);
                }
            }

            private async Task<T> WaitWithCancellationAsync<T>(Task<T> task, CancellationToken cancellationToken)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (task.IsCompleted) return await task.ConfigureAwait(false);
                TaskCompletionSource<bool> canceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                using (cancellationToken.Register(delegate { canceled.TrySetResult(true); }))
                {
                    Task completed = await Task.WhenAny(task, canceled.Task).ConfigureAwait(false);
                    if (completed == task) return await task.ConfigureAwait(false);
                    throw new OperationCanceledException(cancellationToken);
                }
            }

            private void OnPublisherStatusChanged(WiFiDirectAdvertisementPublisher sender, WiFiDirectAdvertisementPublisherStatusChangedEventArgs args)
            {
                GroupOwnerNotice? notice = null;
                lock (_gate)
                {
                    if (_released) return;
                    _status = MapAdvertisingStatus(args.Status);
                    CompleteAdvertisingWaitLocked(_status);
                    if (args.Status == WiFiDirectAdvertisementPublisherStatus.Stopped) notice = GroupOwnerNotice.AdvertisingStopped;
                    else if (args.Status == WiFiDirectAdvertisementPublisherStatus.Aborted) notice = GroupOwnerNotice.AdvertisingAborted;
                }
                if (notice.HasValue) RaiseNotice(notice.Value);
            }

            private void OnConnectionRequested(WiFiDirectConnectionListener sender, WiFiDirectConnectionRequestedEventArgs args)
            {
                WiFiDirectConnectionRequest native = null;
                try { native = args.GetConnectionRequest(); }
                catch { native = null; }

                if (native == null)
                {
                    lock (_gate) { if (!_released) _ambiguous = true; }
                    RaiseNotice(GroupOwnerNotice.AmbiguousConnectionRequests);
                    return;
                }

                DeviceInformation info;
                string requestedDeviceId;
                try
                {
                    info = native.DeviceInformation;
                    requestedDeviceId = info == null ? null : info.Id;
                }
                catch
                {
                    SafeDisposeRequest(native);
                    return;
                }

                // Native listener filtering: only the exact explicitly approved
                // peer id can become this session's pending request or be accepted.
                // Any other requester is disposed here and cannot consume the
                // pending slot, raise ambiguity or keep the approved peer out.
                if (!ApprovedPeerPolicy.MatchesApprovedPeer(requestedDeviceId, _approvedPeerId))
                {
                    SafeDisposeRequest(native);
                    return;
                }

                PendingNativeRequest pending = new PendingNativeRequest(native, info, requestedDeviceId);

                bool disposeNow = false;
                bool ambiguousNow = false;
                lock (_gate)
                {
                    if (_released)
                    {
                        disposeNow = true;
                    }
                    else if (pending == null || _accepted || _ambiguous || _pendingNative != null || _requestTcs.Task.IsCompleted)
                    {
                        _ambiguous = true;
                        disposeNow = true;
                        ambiguousNow = true;
                    }
                    else
                    {
                        if (_requestTcs.TrySetResult(pending)) _pendingNative = pending;
                        else
                        {
                            _ambiguous = true;
                            disposeNow = true;
                            ambiguousNow = true;
                        }
                    }
                }
                if (disposeNow) SafeDisposeRequest(native);
                if (ambiguousNow) RaiseNotice(GroupOwnerNotice.AmbiguousConnectionRequests);
            }

            private void RaiseNotice(GroupOwnerNotice notice)
            {
                Action<GroupOwnerNotice> handler;
                lock (_gate)
                {
                    if (_released) return;
                    handler = Notice;
                }
                if (handler == null) return;
                Delegate[] invocationList = handler.GetInvocationList();
                for (int i = 0; i < invocationList.Length; i++)
                {
                    try { ((Action<GroupOwnerNotice>)invocationList[i])(notice); }
                    catch { }
                }
            }

            public void Dispose()
            {
                WiFiDirectConnectionRequest pendingNative = null;
                lock (_gate)
                {
                    if (_released) return;
                    _released = true;
                    if (_pendingNative != null)
                    {
                        pendingNative = _pendingNative.Native;
                        _pendingNative = null;
                    }
                    _pendingIncoming = null;
                    _requestTcs.TrySetCanceled();
                    _advertiseTcs.TrySetCanceled();
                    Notice = null;
                }

                Exception first = null;
                try { _listener.ConnectionRequested -= _listenerHandler; }
                catch (Exception ex) { first = ex; }
                try { _publisher.Stop(); }
                catch (Exception ex) { if (first == null) first = ex; }
                try { _publisher.StatusChanged -= _publisherHandler; }
                catch (Exception ex) { if (first == null) first = ex; }
                if (pendingNative != null)
                {
                    try { pendingNative.Dispose(); }
                    catch (Exception ex) { if (first == null) first = ex; }
                }
                if (first != null) throw MapException("winrt_group_release_failed", first);
            }

            private static GroupOwnerAdvertisingStatus MapAdvertisingStatus(WiFiDirectAdvertisementPublisherStatus status)
            {
                switch (status)
                {
                    case WiFiDirectAdvertisementPublisherStatus.Created: return GroupOwnerAdvertisingStatus.Created;
                    case WiFiDirectAdvertisementPublisherStatus.Started: return GroupOwnerAdvertisingStatus.Started;
                    case WiFiDirectAdvertisementPublisherStatus.Stopped: return GroupOwnerAdvertisingStatus.Stopped;
                    case WiFiDirectAdvertisementPublisherStatus.Aborted: return GroupOwnerAdvertisingStatus.Aborted;
                    default: return GroupOwnerAdvertisingStatus.Unknown;
                }
            }
        }
    }
}
