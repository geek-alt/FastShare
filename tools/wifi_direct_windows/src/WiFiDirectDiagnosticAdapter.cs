using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace FastShare.WiFiDirect.Windows
{
    internal sealed class LeaseLedger
    {
        private readonly object _gate = new object();
        private readonly HashSet<string> _consumed = new HashSet<string>(StringComparer.Ordinal);

        public bool IsConsumed(string leaseId)
        {
            lock (_gate) return _consumed.Contains(leaseId);
        }

        public bool TryConsume(string leaseId)
        {
            lock (_gate) return _consumed.Add(leaseId);
        }
    }

    /// <summary>
    /// Windows-only, library-only lifecycle controller. Construction creates no
    /// radio resource. Each adapter owns at most one open session at a time.
    /// </summary>
    public sealed class WiFiDirectDiagnosticAdapter
    {
        private readonly object _gate = new object();
        private readonly IWiFiDirectBackend _backend;
        private readonly IDiagnosticClock _clock;
        private readonly WiFiDirectDiagnosticOptions _options;
        private readonly LeaseLedger _ledger = new LeaseLedger();
        private DiagnosticSession _current;

        public WiFiDirectDiagnosticAdapter(IWiFiDirectBackend backend, IDiagnosticClock clock, WiFiDirectDiagnosticOptions options = null)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) throw new PlatformNotSupportedException("windows_only");
            if (backend == null) throw new ArgumentNullException("backend");
            if (clock == null) throw new ArgumentNullException("clock");
            WiFiDirectDiagnosticOptions selected = options ?? new WiFiDirectDiagnosticOptions();
            selected.Validate();
            _backend = backend;
            _clock = clock;
            _options = selected.Clone();
        }

        public DiagnosticSession CurrentSession
        {
            get { lock (_gate) return _current; }
        }

        /// <summary>
        /// Validates explicit per-role consent and creates an inert session with a
        /// fresh random nonce. No radio, device lookup, timer or backend call occurs.
        /// </summary>
        public DiagnosticSession CreateSession(ExplicitDiagnosticConsent consent)
        {
            if (consent == null) throw new WiFiDirectDiagnosticException("consent_missing");
            lock (_gate)
            {
                DateTimeOffset now = _clock.UtcNow;
                string code = ConsentPolicy.ValidateAtCreation(consent, now, _options);
                if (code != null) throw new WiFiDirectDiagnosticException(code);
                if (_current != null && !_current.IsTerminal) throw new WiFiDirectDiagnosticException("session_already_open");

                string nonce = CreateNonce();
                DiagnosticSession session = new DiagnosticSession(_backend, _clock, _options, _ledger, consent, nonce, now);
                _current = session;
                return session;
            }
        }

        private static string CreateNonce()
        {
            byte[] bytes = new byte[16];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2"));
            return sb.ToString();
        }
    }

    /// <summary>
    /// One connection-only diagnostic session. No method reports a performance or
    /// pass verdict: StartAsync establishes a connection, and Completion/StopAsync
    /// tear it down. Safety gates are enforced before every backend action.
    /// </summary>
    public sealed class DiagnosticSession
    {
        private enum TeardownKind
        {
            None = 0,
            Clean = 1,
            Cancelled = 2,
            Failed = 3
        }

        private static readonly IReadOnlyList<RawEndpointPair> EmptyEndpoints = new RawEndpointPair[0];

        private readonly object _gate = new object();
        private readonly IWiFiDirectBackend _backend;
        private readonly IDiagnosticClock _clock;
        private readonly WiFiDirectDiagnosticOptions _options;
        private readonly LeaseLedger _ledger;
        private readonly ExplicitDiagnosticConsent _consent;
        private readonly string _nonce;
        private readonly DateTimeOffset _createdAtUtc;
        private readonly TaskCompletionSource<bool> _completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Action<DeviceConnectionStatus> _connectionStatusHandler;
        private readonly Action<GroupOwnerNotice> _groupNoticeHandler;

        private SessionState _state = SessionState.Created;
        private bool _started;
        private bool _teardownStarted;
        private TeardownKind _teardownKind = TeardownKind.None;
        private string _stopReason;
        private string _failureCode;
        private string _lastGateRejection;
        private bool _startLeaseAccepted;
        private int _leaseAcceptedCount;
        private int _leaseRenewalCount;
        private int _gateRejectionCount;
        private int _preservationStatusAccepted;
        private int _preservationStatusLosses;
        private long _lastStatusSequence;
        private PreservationLease _currentLease;
        private int _leaseGeneration;
        private IDisposable _leaseTimer;
        private IDisposable _consentTimer;
        private IDisposable _sessionTimer;
        private IDisposable _advertisingTimer;
        private DateTimeOffset _advertisingDeadline;
        private DateTimeOffset _sessionDeadline;
        private CancellationTokenSource _runCts;
        private CancellationTokenRegistration _cancelRegistration;

        private IWiFiDirectGroupOwner _group;
        private IWiFiDirectConnection _connection;
        private IReadOnlyList<RawEndpointPair> _rawEndpoints = EmptyEndpoints;
        private EndpointObservation _endpointObservation;
        private DateTimeOffset? _startedAtUtc;
        private DateTimeOffset? _connectedAtUtc;
        private DateTimeOffset? _endedAtUtc;
        private bool? _peerAlreadyPaired;
        private bool? _connectedMatchesApproved;
        private bool? _autonomousGo;
        private bool? _legacyEnabled;
        private string _advertisingStatus;
        private string _connectionStatus;
        private bool _groupReleaseAttempted;
        private bool? _groupReleased;
        private bool _connectionReleaseAttempted;
        private bool? _connectionReleased;
        private readonly List<string> _cleanupFailures = new List<string>();

        internal DiagnosticSession(
            IWiFiDirectBackend backend,
            IDiagnosticClock clock,
            WiFiDirectDiagnosticOptions options,
            LeaseLedger ledger,
            ExplicitDiagnosticConsent consent,
            string nonce,
            DateTimeOffset createdAtUtc)
        {
            _backend = backend;
            _clock = clock;
            _options = options;
            _ledger = ledger;
            _consent = consent;
            _nonce = nonce;
            _createdAtUtc = createdAtUtc;
            _connectionStatusHandler = OnConnectionStatusChanged;
            _groupNoticeHandler = OnGroupOwnerNotice;
        }

        public DiagnosticRole Role
        {
            get { return _consent.Role; }
        }

        /// <summary>
        /// Sensitive random session binding. Provide it only to the live
        /// preservation observer that mints fresh leases; never log or report it.
        /// </summary>
        public string SessionNonce
        {
            get { return _nonce; }
        }

        public SessionState State
        {
            get { lock (_gate) return _state; }
        }

        /// <summary>Completes after all owned resources have been released.</summary>
        public Task Completion
        {
            get { return _completion.Task; }
        }

        public event Action<SessionState> StateChanged;

        internal bool IsTerminal
        {
            get { lock (_gate) return _state == SessionState.Stopped; }
        }

        /// <summary>
        /// Validates the fresh role-specific preservation lease before any backend
        /// action, then performs B1 or B2 according to the consent's fixed role.
        /// B2 waits for one approved, already-paired peer; any other request fails
        /// closed. The method throws WiFiDirectDiagnosticException on gate rejection
        /// or fail-closed teardown; on return the session is connected and teardown
        /// timers remain armed.
        /// </summary>
        public async Task StartAsync(PreservationLease lease, CancellationToken cancellationToken)
        {
            bool alreadyCancelled;
            lock (_gate)
            {
                if (_teardownStarted || _state == SessionState.Stopped) throw new WiFiDirectDiagnosticException("session_closed");
                if (_started) throw new WiFiDirectDiagnosticException("already_started");

                DateTimeOffset now = _clock.UtcNow;
                string consentCode = ConsentPolicy.ValidateAtStart(_consent, now, _options);
                if (consentCode != null)
                {
                    _lastGateRejection = consentCode;
                    _gateRejectionCount++;
                    throw new WiFiDirectDiagnosticException(consentCode);
                }
                if (cancellationToken.IsCancellationRequested)
                {
                    _lastGateRejection = "cancelled_before_start";
                    _gateRejectionCount++;
                    throw new WiFiDirectDiagnosticException("cancelled_before_start");
                }
                string leaseCode = LeasePolicy.Validate(lease, _nonce, _consent.Role, now, _options, null, _ledger.IsConsumed);
                if (leaseCode != null)
                {
                    _lastGateRejection = leaseCode;
                    _gateRejectionCount++;
                    throw new WiFiDirectDiagnosticException(leaseCode);
                }

                _ledger.TryConsume(lease.LeaseId);
                _currentLease = lease;
                _startLeaseAccepted = true;
                _leaseAcceptedCount = 1;
                _started = true;
                _state = SessionState.Starting;
                _startedAtUtc = now;
                _sessionDeadline = now + _options.MaxSessionDuration;
                _runCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                ScheduleLeaseDeadlineLocked();
                _consentTimer = _clock.Schedule(_consent.ExpiresAtUtc, OnConsentDeadline);
                _sessionTimer = _clock.Schedule(_sessionDeadline, OnSessionDeadline);
                // Register before releasing the lock so a fast deadline or external
                // cancellation cannot dispose the source before registration exists.
                _cancelRegistration = _runCts.Token.Register(OnRunCancellation);
                alreadyCancelled = _runCts.IsCancellationRequested;
            }

            RaiseStateChanged();
            if (alreadyCancelled) OnRunCancellation();

            if (IsTeardownStarted())
            {
                await _completion.Task.ConfigureAwait(false);
                throw new WiFiDirectDiagnosticException(ReadTerminalCode("cancelled"));
            }

            await RunStartCoreAsync(_runCts.Token).ConfigureAwait(false);
        }

        private async Task RunStartCoreAsync(CancellationToken runToken)
        {
            try
            {
                if (_consent.Role == DiagnosticRole.AndroidGoWindowsClient)
                    await StartB1Async(runToken).ConfigureAwait(false);
                else
                    await StartB2Async(runToken).ConfigureAwait(false);
                if (IsTeardownStarted()) throw new OperationCanceledException();
            }
            catch (WiFiDirectDiagnosticException ex)
            {
                FailClosed(ex.Code);
                await _completion.Task.ConfigureAwait(false);
                throw new WiFiDirectDiagnosticException(ReadTerminalCode(ex.Code));
            }
            catch (OperationCanceledException)
            {
                // Cancellation callbacks registered later by awaits can wake the
                // backend task before the token's OnRunCancellation callback runs.
                // This continuation may therefore observe OCE first; start the
                // legitimate cancellation teardown here. BeginTeardown preserves
                // any earlier real failure/clean stop that already started teardown.
                if (runToken.IsCancellationRequested)
                    BeginTeardown(TeardownKind.Cancelled, "cancelled", null);
                else
                    FailClosed("cancelled");
                await _completion.Task.ConfigureAwait(false);
                throw new WiFiDirectDiagnosticException(ReadTerminalCode("cancelled"));
            }
            catch (WiFiDirectBackendException ex)
            {
                FailClosed(ex.Code);
                await _completion.Task.ConfigureAwait(false);
                throw new WiFiDirectDiagnosticException(ReadTerminalCode(ex.Code));
            }
            catch (Exception)
            {
                FailClosed("internal_error");
                await _completion.Task.ConfigureAwait(false);
                throw new WiFiDirectDiagnosticException(ReadTerminalCode("internal_error"));
            }
        }

        private async Task StartB1Async(CancellationToken token)
        {
            EnsureRunning(token);
            PeerInspection inspection = await AwaitBackendAsync(
                _backend.InspectPeerAsync(_consent.ApprovedPeerDeviceId, token), token).ConfigureAwait(false);
            EnsureRunning(token);
            if (inspection == null) throw new WiFiDirectDiagnosticException("peer_pairing_state_unknown");
            if (!string.Equals(inspection.DeviceId, _consent.ApprovedPeerDeviceId, StringComparison.Ordinal))
                throw new WiFiDirectDiagnosticException("peer_unapproved");
            if (!inspection.PairingKnown) throw new WiFiDirectDiagnosticException("peer_pairing_state_unknown");
            lock (_gate) { _peerAlreadyPaired = inspection.IsPaired; }
            if (!inspection.IsPaired) throw new WiFiDirectDiagnosticException("peer_not_prepaired");

            EnsureRunning(token);
            int intent = DiagnosticRole.AndroidGoWindowsClient.RequestedGroupOwnerIntent();
            IWiFiDirectConnection handle = await AwaitBackendAsync(
                _backend.ConnectClientAsync(_consent.ApprovedPeerDeviceId, intent, token), token).ConfigureAwait(false);
            if (handle == null) throw new WiFiDirectDiagnosticException("backend_returned_no_connection");
            if (!AdoptConnection(handle))
            {
                DisposeDetachedConnection(handle);
                throw new OperationCanceledException();
            }
            await CompleteConnectionAsync(handle, token, false).ConfigureAwait(false);
        }

        private async Task StartB2Async(CancellationToken token)
        {
            EnsureRunning(token);
            // Real WinRT backend restricts its listener to this session's exact
            // approved peer id before Start returns. Backends without that
            // capability still face the adapter's own exact id + pairing gates.
            IApprovedPeerWiFiDirectBackend approvedBackend = _backend as IApprovedPeerWiFiDirectBackend;
            Task<IWiFiDirectGroupOwner> startTask = approvedBackend != null
                ? approvedBackend.StartAutonomousGroupOwnerAsync(_consent.ApprovedPeerDeviceId, token)
                : _backend.StartAutonomousGroupOwnerAsync(token);
            IWiFiDirectGroupOwner group = await AwaitBackendAsync(startTask, token).ConfigureAwait(false);
            if (group == null) throw new WiFiDirectDiagnosticException("backend_returned_no_group_owner");
            if (!AdoptGroup(group))
            {
                DisposeDetachedGroup(group);
                throw new OperationCanceledException();
            }
            group.Notice += _groupNoticeHandler;

            bool autonomous;
            bool legacy;
            GroupOwnerAdvertisingStatus advertisingStatus;
            try
            {
                autonomous = group.AutonomousGroupOwnerEnabled;
                legacy = group.LegacyModeEnabled;
                advertisingStatus = group.Status;
            }
            catch (WiFiDirectBackendException)
            {
                throw;
            }
            catch (Exception)
            {
                throw new WiFiDirectBackendException("group_owner_state_unavailable");
            }
            lock (_gate)
            {
                _autonomousGo = autonomous;
                _legacyEnabled = legacy;
                _advertisingStatus = AdvertisingStatusName(advertisingStatus);
            }
            if (!autonomous) throw new WiFiDirectDiagnosticException("autonomous_go_not_enabled");
            if (legacy) throw new WiFiDirectDiagnosticException("legacy_mode_not_disabled");
            if (advertisingStatus != GroupOwnerAdvertisingStatus.Started)
                throw new WiFiDirectDiagnosticException(AdvertisingFailureCode(advertisingStatus));
            if (ReadAmbiguousFlag(group)) throw new WiFiDirectDiagnosticException("peer_ambiguous");

            bool stopping = false;
            lock (_gate)
            {
                if (_teardownStarted || _state != SessionState.Starting)
                {
                    stopping = true;
                }
                else
                {
                    _state = SessionState.Advertising;
                    _advertisingDeadline = _clock.UtcNow + _options.AdvertisingTimeout;
                    _advertisingTimer = _clock.Schedule(_advertisingDeadline, OnAdvertisingDeadline);
                }
            }
            if (stopping) throw new OperationCanceledException();
            RaiseStateChanged();

            EnsureRunning(token);
            IncomingPeerRequest request = await AwaitBackendAsync(
                group.WaitForConnectionRequestAsync(token), token).ConfigureAwait(false);
            EnsureRunning(token);
            if (request == null) throw new WiFiDirectDiagnosticException("peer_ambiguous");
            if (!string.Equals(request.DeviceId, _consent.ApprovedPeerDeviceId, StringComparison.Ordinal))
            {
                TryRejectConnection(group, request);
                throw new WiFiDirectDiagnosticException("peer_unapproved");
            }
            if (!request.PairingKnown)
            {
                TryRejectConnection(group, request);
                throw new WiFiDirectDiagnosticException("peer_pairing_state_unknown");
            }
            lock (_gate) { _peerAlreadyPaired = request.IsPaired; }
            if (!request.IsPaired)
            {
                TryRejectConnection(group, request);
                throw new WiFiDirectDiagnosticException("peer_not_prepaired");
            }
            if (ReadAmbiguousFlag(group))
            {
                TryRejectConnection(group, request);
                throw new WiFiDirectDiagnosticException("peer_ambiguous");
            }

            EnsureRunning(token);
            int intent = DiagnosticRole.WindowsGoAndroidClient.RequestedGroupOwnerIntent();
            IWiFiDirectConnection handle = await AwaitBackendAsync(
                group.AcceptConnectionAsync(request, intent, token), token).ConfigureAwait(false);
            if (handle == null) throw new WiFiDirectDiagnosticException("backend_returned_no_connection");
            if (!AdoptConnection(handle))
            {
                DisposeDetachedConnection(handle);
                throw new OperationCanceledException();
            }
            await CompleteConnectionAsync(handle, token, true).ConfigureAwait(false);
        }

        private static bool ReadAmbiguousFlag(IWiFiDirectGroupOwner group)
        {
            try
            {
                return group.AmbiguousIncomingRequestObserved;
            }
            catch (WiFiDirectBackendException)
            {
                throw;
            }
            catch (Exception)
            {
                throw new WiFiDirectBackendException("group_owner_state_unavailable");
            }
        }

        private bool AdoptGroup(IWiFiDirectGroupOwner group)
        {
            lock (_gate)
            {
                if (_teardownStarted) return false;
                _group = group;
                return true;
            }
        }

        private bool AdoptConnection(IWiFiDirectConnection connection)
        {
            lock (_gate)
            {
                if (_teardownStarted) return false;
                _connection = connection;
            }
            connection.StatusChanged += _connectionStatusHandler;
            return true;
        }

        private async Task CompleteConnectionAsync(IWiFiDirectConnection handle, CancellationToken token, bool expectAdvertising)
        {
            EnsureRunning(token);
            string connectedId;
            bool isConnected;
            try
            {
                connectedId = handle.ConnectedDeviceId;
                isConnected = handle.IsConnected;
            }
            catch (WiFiDirectBackendException)
            {
                throw;
            }
            catch (Exception)
            {
                throw new WiFiDirectBackendException("connection_state_unavailable");
            }
            if (!string.Equals(connectedId, _consent.ApprovedPeerDeviceId, StringComparison.Ordinal))
                throw new WiFiDirectDiagnosticException("peer_unapproved");
            lock (_gate)
            {
                _connectedMatchesApproved = true;
                _connectionStatus = ConnectionStatusName(isConnected ? DeviceConnectionStatus.Connected : DeviceConnectionStatus.Disconnected);
            }
            if (!isConnected) throw new WiFiDirectDiagnosticException("wifi_direct_not_connected");

            IReadOnlyList<RawEndpointPair> pairs;
            try
            {
                pairs = handle.GetConnectionEndpointPairs();
            }
            catch (WiFiDirectBackendException)
            {
                throw;
            }
            catch (Exception)
            {
                throw new WiFiDirectBackendException("endpoint_pairs_unavailable");
            }
            EnsureRunning(token);

            EndpointObservation observation;
            string endpointCode = EndpointPolicy.Validate(pairs, out observation);
            if (endpointCode != null) throw new WiFiDirectDiagnosticException(endpointCode);

            bool transitioned = false;
            lock (_gate)
            {
                SessionState expected = expectAdvertising ? SessionState.Advertising : SessionState.Starting;
                if (!_teardownStarted && _state == expected)
                {
                    _rawEndpoints = CopyEndpoints(pairs);
                    _endpointObservation = observation;
                    _connectedAtUtc = _clock.UtcNow;
                    _state = SessionState.Connected;
                    _connectionStatus = "connected";
                    _connectedMatchesApproved = true;
                    DisposeTimerLocked(ref _advertisingTimer);
                    transitioned = true;
                }
            }
            if (!transitioned) throw new OperationCanceledException();
            RaiseStateChanged();
            await Task.CompletedTask.ConfigureAwait(false);
        }

        /// <summary>
        /// Renews the preservation lease only with a fresh, single-use lease that
        /// carries newer evidence, a higher sequence and the same role/session
        /// binding. Any rejection tears the session down.
        /// </summary>
        public Task RenewLeaseAsync(PreservationLease lease)
        {
            string rejection = null;
            lock (_gate)
            {
                if (_teardownStarted)
                {
                    return AwaitTeardownFailureAsync("session_closed");
                }
                if (!_started || _state == SessionState.Created || _state == SessionState.Stopped)
                    throw new WiFiDirectDiagnosticException("session_not_active");

                DateTimeOffset now = _clock.UtcNow;
                if (now >= _currentLease.ExpiresAtUtc)
                {
                    rejection = "preservation_lease_expired";
                }
                else
                {
                    rejection = LeasePolicy.Validate(lease, _nonce, _consent.Role, now, _options, _currentLease, _ledger.IsConsumed);
                    if (rejection == null)
                    {
                        _ledger.TryConsume(lease.LeaseId);
                        _currentLease = lease;
                        _leaseRenewalCount++;
                        ScheduleLeaseDeadlineLocked();
                        return Task.CompletedTask;
                    }
                }
            }
            FailClosed(rejection);
            return AwaitTeardownFailureAsync(rejection);
        }

        private async Task AwaitTeardownFailureAsync(string fallback)
        {
            await _completion.Task.ConfigureAwait(false);
            throw new WiFiDirectDiagnosticException(ReadTerminalCode(fallback));
        }

        /// <summary>
        /// Reports a preservation observer status update. A positive update never
        /// renews the lease. A negative, stale, replayed or mismatched update tears
        /// the session down. Late updates after teardown are ignored.
        /// </summary>
        public void ReportPreservationStatus(PreservationStatusSignal signal)
        {
            string failureCode = null;
            lock (_gate)
            {
                if (_teardownStarted || _state == SessionState.Stopped) return;
                if (!_started || _state == SessionState.Created) throw new WiFiDirectDiagnosticException("session_not_active");

                if (signal == null)
                {
                    failureCode = "preservation_status_invalid";
                }
                else if (signal.Role != _consent.Role || !SafeCode.FixedTimeEquals(signal.SessionNonce, _nonce))
                {
                    failureCode = "preservation_status_invalid";
                }
                else if (signal.Sequence <= _lastStatusSequence)
                {
                    failureCode = "preservation_status_invalid";
                }
                else
                {
                    DateTimeOffset now = _clock.UtcNow;
                    if (signal.ObservedAtUtc > now + _options.ClockSkew)
                    {
                        failureCode = "preservation_status_invalid";
                    }
                    else if (now - signal.ObservedAtUtc > _options.MaxLeaseAge)
                    {
                        failureCode = "preservation_status_stale";
                    }
                    else
                    {
                        _lastStatusSequence = signal.Sequence;
                        if (signal.Positive)
                        {
                            _preservationStatusAccepted++;
                        }
                        else
                        {
                            _preservationStatusLosses++;
                            failureCode = string.IsNullOrEmpty(signal.ReasonCode) ? "preservation_status_lost" : signal.ReasonCode;
                        }
                    }
                }
            }
            if (failureCode != null) FailClosed(failureCode);
        }

        /// <summary>Explicitly stops an active session or closes an inert one.</summary>
        public Task StopAsync(string reasonCode = "operator_stop")
        {
            string reason = SafeCode.Normalize(reasonCode, "operator_stop");
            lock (_gate)
            {
                if (_state == SessionState.Stopped) return _completion.Task;
            }
            BeginTeardown(TeardownKind.Clean, reason, null);
            return _completion.Task;
        }

        public Task CancelAsync()
        {
            lock (_gate)
            {
                if (_state == SessionState.Stopped) return _completion.Task;
            }
            BeginTeardown(TeardownKind.Cancelled, "cancelled", null);
            return _completion.Task;
        }

        /// <summary>
        /// Fresh synchronous read of the owned WinRT connection handle's current
        /// IsConnected state. Returns null when no active connected handle exists
        /// or the backend query fails. Read-only; never activates or changes state.
        /// </summary>
        public bool? ProbeConnectionStatus()
        {
            IWiFiDirectConnection connection;
            lock (_gate)
            {
                if (_connection == null || _state != SessionState.Connected) return null;
                connection = _connection;
            }
            try { return connection.IsConnected; }
            catch { return null; }
        }

        /// <summary>
        /// Returns a copy of the raw endpoint pair for the active connection, or an
        /// empty list when not connected. Raw addresses are sensitive, are never
        /// included in reports, and are dropped on teardown.
        /// </summary>
        public IReadOnlyList<RawEndpointPair> GetEndpointPairs()
        {
            lock (_gate)
            {
                if (_rawEndpoints.Count == 0) return EmptyEndpoints;
                return new List<RawEndpointPair>(_rawEndpoints).AsReadOnly();
            }
        }

        public DiagnosticReport GetReport()
        {
            lock (_gate)
            {
                List<string> failures = new List<string>(_cleanupFailures);
                failures.Sort(StringComparer.Ordinal);
                EndpointReport endpoints = null;
                if (_endpointObservation != null)
                {
                    endpoints = new EndpointReport
                    {
                        PairCount = _endpointObservation.PairCount,
                        AddressFamily = _endpointObservation.AddressFamily,
                        Numeric = true
                    };
                }
                return new DiagnosticReport
                {
                    Schema = "ftx-wifidirect-windows-diagnostic-report/v1",
                    Scope = "connection_lifecycle_only",
                    DiagnosticOnly = true,
                    Backend = new BackendReport
                    {
                        Kind = SafeCode.Normalize(_backend.Kind, "unknown"),
                        Synthetic = _backend.Synthetic
                    },
                    Role = new RoleReport
                    {
                        Code = _consent.Role.Code(),
                        Name = _consent.Role.Name()
                    },
                    Lifecycle = new LifecycleReport
                    {
                        State = StateName(_state),
                        Outcome = CurrentOutcomeLocked(),
                        StopReason = _stopReason,
                        FailureReason = _failureCode
                    },
                    Timestamps = new TimestampReport
                    {
                        CreatedAtUtc = SafeCode.Iso(_createdAtUtc),
                        StartedAtUtc = _startedAtUtc.HasValue ? SafeCode.Iso(_startedAtUtc.Value) : null,
                        ConnectedAtUtc = _connectedAtUtc.HasValue ? SafeCode.Iso(_connectedAtUtc.Value) : null,
                        EndedAtUtc = _endedAtUtc.HasValue ? SafeCode.Iso(_endedAtUtc.Value) : null
                    },
                    Gate = new GateReport
                    {
                        StartLeaseAccepted = _startLeaseAccepted,
                        LeaseAcceptedCount = _leaseAcceptedCount,
                        LeaseRenewalCount = _leaseRenewalCount,
                        GateRejectionCount = _gateRejectionCount,
                        LastGateRejection = _lastGateRejection,
                        PreservationStatusSignalsAccepted = _preservationStatusAccepted,
                        PreservationStatusLosses = _preservationStatusLosses
                    },
                    Requested = new RequestedReport
                    {
                        GroupOwnerIntent = _consent.Role.RequestedGroupOwnerIntent(),
                        AdvertisingMode = _consent.Role == DiagnosticRole.AndroidGoWindowsClient
                            ? "client_only_no_advertising"
                            : "autonomous_go_no_legacy"
                    },
                    Observed = new ObservedReport
                    {
                        PeerAlreadyPaired = _peerAlreadyPaired,
                        ConnectedDeviceMatchesApprovedPeer = _connectedMatchesApproved,
                        AutonomousGroupOwnerEnabled = _autonomousGo,
                        LegacyModeEnabled = _legacyEnabled,
                        AdvertisingStatus = _advertisingStatus,
                        ConnectionStatus = _connectionStatus,
                        Endpoints = endpoints
                    },
                    Teardown = new TeardownReport
                    {
                        Started = _teardownStarted,
                        Completed = _state == SessionState.Stopped,
                        GroupOwnerReleaseAttempted = _groupReleaseAttempted,
                        GroupOwnerReleased = _groupReleased,
                        ConnectionReleaseAttempted = _connectionReleaseAttempted,
                        ConnectionReleased = _connectionReleased,
                        CleanupFailures = failures.AsReadOnly()
                    },
                    AdapterConstraints = new ConstraintsReport
                    {
                        PairingApiCalls = 0,
                        LegacyModeEnableRequests = 0,
                        HotspotApiCalls = 0,
                        RouteChangeRequests = 0,
                        NetworkSocketCalls = 0
                    }
                };
            }
        }

        public string GetReportJson()
        {
            return GetReport().ToJson();
        }

        private string CurrentOutcomeLocked()
        {
            if (_state == SessionState.Stopped)
            {
                if (!_started) return "not_started";
                switch (_teardownKind)
                {
                    case TeardownKind.Clean: return "clean_stop";
                    case TeardownKind.Cancelled: return "cancelled";
                    case TeardownKind.Failed: return "failed";
                    default: return "not_started";
                }
            }
            if (!_started || _state == SessionState.Created) return "not_started";
            if (_state == SessionState.Stopping) return "stopping";
            return "running";
        }

        private void EnsureRunning(CancellationToken token)
        {
            if (token.IsCancellationRequested || IsTeardownStarted()) throw new OperationCanceledException();
        }

        private bool IsTeardownStarted()
        {
            lock (_gate) return _teardownStarted;
        }

        private string ReadTerminalCode(string fallback)
        {
            lock (_gate)
            {
                if (_failureCode != null) return _failureCode;
                if (!string.IsNullOrEmpty(_stopReason)) return _stopReason;
                return SafeCode.Normalize(fallback, "diagnostic_failure");
            }
        }

        private async Task<T> AwaitBackendAsync<T>(Task<T> task, CancellationToken token)
        {
            if (task == null) throw new WiFiDirectBackendException("backend_returned_null_task");
            if (!token.CanBeCanceled) return await task.ConfigureAwait(false);
            // Teardown cancels and may dispose the run CTS while an earlier
            // backend continuation is still about to register on its token.
            // Never call Register on a disposed source: abandon the pending
            // result for disposal and fail closed as canceled instead.
            if (token.IsCancellationRequested)
            {
                AbandonBackendTask(task);
                throw new OperationCanceledException(token);
            }
            if (task.IsCompleted) return await task.ConfigureAwait(false);

            TaskCompletionSource<bool> cancelTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            CancellationTokenRegistration registration;
            try
            {
                registration = token.Register(delegate { cancelTcs.TrySetResult(true); });
            }
            catch (ObjectDisposedException)
            {
                AbandonBackendTask(task);
                throw new OperationCanceledException(token);
            }
            using (registration)
            {
                Task completed = await Task.WhenAny(task, cancelTcs.Task).ConfigureAwait(false);
                if (completed == task) return await task.ConfigureAwait(false);
                AbandonBackendTask(task);
                throw new OperationCanceledException(token);
            }
        }

        private void AbandonBackendTask<T>(Task<T> task)
        {
            _ = task.ContinueWith(
                ObserveAbandonedResult,
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        private void ObserveAbandonedResult<T>(Task<T> task)
        {
            if (task.Status == TaskStatus.RanToCompletion)
            {
                IDisposable resource = task.Result as IDisposable;
                if (resource != null)
                {
                    try
                    {
                        resource.Dispose();
                    }
                    catch (Exception ex)
                    {
                        RecordCleanupFailure(ReleaseFailureCode(ex, "abandoned_resource_release_failed"));
                    }
                }
            }
            else
            {
                Exception ignored = task.Exception;
            }
        }

        private void DisposeDetachedConnection(IWiFiDirectConnection connection)
        {
            try
            {
                connection.Dispose();
            }
            catch (Exception ex)
            {
                RecordCleanupFailure(ReleaseFailureCode(ex, "connection_release_failed"));
            }
        }

        private void DisposeDetachedGroup(IWiFiDirectGroupOwner group)
        {
            try
            {
                group.Dispose();
            }
            catch (Exception ex)
            {
                RecordCleanupFailure(ReleaseFailureCode(ex, "group_owner_release_failed"));
            }
        }

        private void TryRejectConnection(IWiFiDirectGroupOwner group, IncomingPeerRequest request)
        {
            try
            {
                group.RejectConnection(request);
            }
            catch (Exception ex)
            {
                RecordCleanupFailure(ReleaseFailureCode(ex, "peer_request_release_failed"));
            }
        }

        private void OnRunCancellation()
        {
            BeginTeardown(TeardownKind.Cancelled, "cancelled", null);
        }

        private void OnConnectionStatusChanged(DeviceConnectionStatus status)
        {
            lock (_gate)
            {
                if (_teardownStarted) return;
                _connectionStatus = ConnectionStatusName(status);
                if (_state == SessionState.Created || _state == SessionState.Stopped) return;
            }
            if (status == DeviceConnectionStatus.Disconnected) FailClosed("wifi_direct_disconnected");
            else if (status == DeviceConnectionStatus.Unknown) FailClosed("wifi_direct_status_unknown");
        }

        private void OnGroupOwnerNotice(GroupOwnerNotice notice)
        {
            string code;
            switch (notice)
            {
                case GroupOwnerNotice.AdvertisingStopped: code = "advertising_stopped"; break;
                case GroupOwnerNotice.AdvertisingAborted: code = "advertising_aborted"; break;
                case GroupOwnerNotice.UnexpectedConnectionRequest: code = "peer_unapproved"; break;
                case GroupOwnerNotice.AmbiguousConnectionRequests: code = "peer_ambiguous"; break;
                default: code = "group_owner_notice_unknown"; break;
            }
            lock (_gate)
            {
                if (_teardownStarted) return;
                if (_state == SessionState.Created || _state == SessionState.Stopped) return;
                if (notice == GroupOwnerNotice.AdvertisingStopped) _advertisingStatus = "stopped";
                else if (notice == GroupOwnerNotice.AdvertisingAborted) _advertisingStatus = "aborted";
            }
            FailClosed(code);
        }

        private void OnConsentDeadline()
        {
            lock (_gate)
            {
                if (_teardownStarted || !_started) return;
                if (_clock.UtcNow < _consent.ExpiresAtUtc)
                {
                    DisposeTimerLocked(ref _consentTimer);
                    _consentTimer = _clock.Schedule(_consent.ExpiresAtUtc, OnConsentDeadline);
                    return;
                }
            }
            FailClosed("consent_expired");
        }

        private void OnSessionDeadline()
        {
            lock (_gate)
            {
                if (_teardownStarted || !_started) return;
                if (_clock.UtcNow < _sessionDeadline)
                {
                    DisposeTimerLocked(ref _sessionTimer);
                    _sessionTimer = _clock.Schedule(_sessionDeadline, OnSessionDeadline);
                    return;
                }
            }
            FailClosed("session_max_duration_exceeded");
        }

        private void OnAdvertisingDeadline()
        {
            lock (_gate)
            {
                if (_teardownStarted || _state != SessionState.Advertising) return;
                if (_clock.UtcNow < _advertisingDeadline)
                {
                    DisposeTimerLocked(ref _advertisingTimer);
                    _advertisingTimer = _clock.Schedule(_advertisingDeadline, OnAdvertisingDeadline);
                    return;
                }
            }
            FailClosed("advertising_timeout");
        }

        private void OnLeaseDeadline(int generation)
        {
            lock (_gate)
            {
                if (_teardownStarted || generation != _leaseGeneration || _currentLease == null) return;
                if (_clock.UtcNow < _currentLease.ExpiresAtUtc)
                {
                    DisposeTimerLocked(ref _leaseTimer);
                    int expectedGeneration = generation;
                    DateTimeOffset due = _currentLease.ExpiresAtUtc;
                    _leaseTimer = _clock.Schedule(due, delegate { OnLeaseDeadline(expectedGeneration); });
                    return;
                }
            }
            FailClosed("preservation_lease_expired");
        }

        private void ScheduleLeaseDeadlineLocked()
        {
            _leaseGeneration++;
            int generation = _leaseGeneration;
            DisposeTimerLocked(ref _leaseTimer);
            _leaseTimer = _clock.Schedule(_currentLease.ExpiresAtUtc, delegate { OnLeaseDeadline(generation); });
        }

        private void DisposeAllTimersLocked()
        {
            DisposeTimerLocked(ref _leaseTimer);
            DisposeTimerLocked(ref _consentTimer);
            DisposeTimerLocked(ref _sessionTimer);
            DisposeTimerLocked(ref _advertisingTimer);
            _advertisingDeadline = default(DateTimeOffset);
        }

        private static void DisposeTimerLocked(ref IDisposable timer)
        {
            if (timer == null) return;
            IDisposable current = timer;
            timer = null;
            try { current.Dispose(); }
            catch { }
        }

        private void FailClosed(string code)
        {
            string normalized = SafeCode.Normalize(code, "diagnostic_failure");
            BeginTeardown(TeardownKind.Failed, normalized, normalized);
        }

        private void BeginTeardown(TeardownKind kind, string stopReason, string failureCode)
        {
            IWiFiDirectGroupOwner group;
            IWiFiDirectConnection connection;
            lock (_gate)
            {
                if (_teardownStarted) return;
                _teardownStarted = true;
                _teardownKind = kind;
                _stopReason = SafeCode.Normalize(stopReason, "stopped");
                if (kind == TeardownKind.Failed) _failureCode = SafeCode.Normalize(failureCode, "diagnostic_failure");
                _state = SessionState.Stopping;
                _rawEndpoints = EmptyEndpoints;
                DisposeAllTimersLocked();
                group = _group;
                _group = null;
                connection = _connection;
                _connection = null;
                CancellationTokenSource cts = _runCts;
                if (cts != null)
                {
                    try { cts.Cancel(); }
                    catch (ObjectDisposedException) { }
                    catch (AggregateException) { }
                }
            }
            RaiseStateChanged();
            Task.Run(delegate { CompleteTeardown(group, connection); });
        }

        private void CompleteTeardown(IWiFiDirectGroupOwner group, IWiFiDirectConnection connection)
        {
            bool groupAttempted = group != null;
            bool groupOk = groupAttempted;
            bool connectionAttempted = connection != null;
            bool connectionOk = connectionAttempted;
            List<string> failures = new List<string>();

            // Stop advertising and stop accepting requests before closing the
            // diagnostic connection. Only handles adopted by this session appear here.
            if (group != null)
            {
                try { group.Dispose(); }
                catch (Exception ex)
                {
                    groupOk = false;
                    failures.Add(ReleaseFailureCode(ex, "group_owner_release_failed"));
                }
            }
            if (connection != null)
            {
                try { connection.Dispose(); }
                catch (Exception ex)
                {
                    connectionOk = false;
                    failures.Add(ReleaseFailureCode(ex, "connection_release_failed"));
                }
            }

            CancellationTokenRegistration registration = default(CancellationTokenRegistration);
            CancellationTokenSource cts = null;
            lock (_gate)
            {
                _groupReleaseAttempted = groupAttempted;
                _groupReleased = groupAttempted ? (bool?)groupOk : null;
                _connectionReleaseAttempted = connectionAttempted;
                _connectionReleased = connectionAttempted ? (bool?)connectionOk : null;
                for (int i = 0; i < failures.Count; i++) AddCleanupFailureLocked(failures[i]);
                _endedAtUtc = _clock.UtcNow;
                _state = SessionState.Stopped;
                _rawEndpoints = EmptyEndpoints;
                registration = _cancelRegistration;
                cts = _runCts;
            }
            try { registration.Dispose(); }
            catch { }
            try { if (cts != null) cts.Dispose(); }
            catch { }
            _completion.TrySetResult(true);
            RaiseStateChanged();
        }

        private void RecordCleanupFailure(string code)
        {
            lock (_gate) AddCleanupFailureLocked(SafeCode.Normalize(code, "cleanup_failed"));
        }

        private void AddCleanupFailureLocked(string code)
        {
            string normalized = SafeCode.Normalize(code, "cleanup_failed");
            if (_cleanupFailures.Count >= 32) return;
            if (!_cleanupFailures.Contains(normalized)) _cleanupFailures.Add(normalized);
        }

        private static string ReleaseFailureCode(Exception ex, string fallback)
        {
            WiFiDirectBackendException backend = ex as WiFiDirectBackendException;
            if (backend != null) return SafeCode.Normalize(backend.Code, fallback);
            return fallback;
        }

        private static IReadOnlyList<RawEndpointPair> CopyEndpoints(IReadOnlyList<RawEndpointPair> pairs)
        {
            return new List<RawEndpointPair>(pairs).AsReadOnly();
        }

        private void RaiseStateChanged()
        {
            Action<SessionState> handler;
            SessionState state;
            lock (_gate)
            {
                handler = StateChanged;
                state = _state;
            }
            if (handler == null) return;
            Delegate[] invocationList = handler.GetInvocationList();
            for (int i = 0; i < invocationList.Length; i++)
            {
                try { ((Action<SessionState>)invocationList[i])(state); }
                catch { }
            }
        }

        private static string StateName(SessionState state)
        {
            switch (state)
            {
                case SessionState.Created: return "created";
                case SessionState.Starting: return "starting";
                case SessionState.Advertising: return "advertising";
                case SessionState.Connected: return "connected";
                case SessionState.Stopping: return "stopping";
                case SessionState.Stopped: return "stopped";
                default: return "unknown";
            }
        }

        private static string ConnectionStatusName(DeviceConnectionStatus status)
        {
            switch (status)
            {
                case DeviceConnectionStatus.Connected: return "connected";
                case DeviceConnectionStatus.Disconnected: return "disconnected";
                default: return "unknown";
            }
        }

        private static string AdvertisingStatusName(GroupOwnerAdvertisingStatus status)
        {
            switch (status)
            {
                case GroupOwnerAdvertisingStatus.Created: return "created";
                case GroupOwnerAdvertisingStatus.Started: return "started";
                case GroupOwnerAdvertisingStatus.Stopped: return "stopped";
                case GroupOwnerAdvertisingStatus.Aborted: return "aborted";
                default: return "unknown";
            }
        }

        private static string AdvertisingFailureCode(GroupOwnerAdvertisingStatus status)
        {
            switch (status)
            {
                case GroupOwnerAdvertisingStatus.Aborted: return "advertising_aborted";
                case GroupOwnerAdvertisingStatus.Stopped: return "advertising_stopped";
                case GroupOwnerAdvertisingStatus.Unknown: return "advertising_status_unknown";
                default: return "advertising_not_started";
            }
        }
    }
}
