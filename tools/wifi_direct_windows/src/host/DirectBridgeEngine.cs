using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using FastShare.WiFiDirect.Windows;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.WiFiDirect.Windows.Host
{
    internal enum HostState
    {
        Pending = 0,
        Ready = 1,
        Starting = 2,
        Connected = 3,
        Stopping = 4,
        Stopped = 5,
        Error = 6
    }

    internal sealed class SessionRecord
    {
        public string Session;
        public string Config;
        public string Peer;
        public long LastSeq;
        public HostState State = HostState.Pending;
        public string Reason;
        public string ForcedReason;
        public bool CleanupVerified = true;
        public byte[] PreparedApprovalHash;
        public DiagnosticRole Role;
        public DiagnosticSession LibrarySession;
        public Task StartTask;
        public CancellationTokenSource RunCts;
        public long LeaseSequence;
        public long LastLeaseIssuedMs;
        public long DeadlineTickMs;
        public DateTimeOffset LastLeaseUtc;
        public bool Started;
    }

    internal sealed class RequestFields
    {
        public string Session;
        public string Config;
        public long Seq;
        public string Op;
        public long TtlMs;
        public string Peer;
        public long IssuedMs;
        public string ApprovalReference;
        public bool HasApprovalReference;
        public string EchoSession;
        public string EchoConfig;
        public long EchoSeq;
        public string Error;
    }

    /// <summary>
    /// Private stdin/stdout protocol engine. It owns no automatic authorization
    /// or startup action: every activation follows an explicit prepare, fresh
    /// start authorization and a previously verified, already-paired peer.
    /// </summary>
    public sealed class DirectBridgeEngine
    {
        private const string DefaultSession = "00000000000000000000000000000000";
        private const string DefaultConfig = "B1-A";
        private const int MaxLineLength = 65536;
        private const int MaxApprovalLength = 512;

        private readonly object _gate = new object();
        private readonly IWiFiDirectBackend _backend;
        private readonly IHostClock _clock;
        private readonly ITopologyProbe _topology;
        private readonly PairingApiMetadata _pairing;
        private readonly HostOptions _options;
        private readonly WiFiDirectDiagnosticAdapter _adapter;
        private readonly Func<IPassiveSignalSource> _passiveSourceFactory;
        private readonly IPassiveAssociationProvider _passiveAssociationProvider;
        private readonly IDirectMembershipProbe _directMembershipProbe;
        private readonly Func<IDirectPeerSessionWatcher> _peerWatcherFactory;
        private SessionRecord _current;
        private BridgeMonitorGuardian _guardian;
        private IDirectPeerSessionWatcher _peerWatcher;
        private Action<string> _watcherRevokedHandler;
        private string _lastGuardianFailure;

        public DirectBridgeEngine(
            IWiFiDirectBackend backend,
            IHostClock clock,
            ITopologyProbe topology,
            PairingApiMetadata pairingMetadata,
            HostOptions options = null,
            Func<IPassiveSignalSource> passiveSourceFactory = null,
            IPassiveAssociationProvider passiveAssociationProvider = null,
            IDirectMembershipProbe directMembershipProbe = null,
            Func<IDirectPeerSessionWatcher> directPeerWatcherFactory = null)
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT) throw new PlatformNotSupportedException("windows_only");
            if (backend == null) throw new ArgumentNullException("backend");
            if (clock == null) throw new ArgumentNullException("clock");
            if (topology == null) throw new ArgumentNullException("topology");
            _backend = backend;
            _clock = clock;
            _topology = topology;
            _pairing = pairingMetadata ?? new PairingApiMetadata
            {
                Available = false,
                MethodsSupportedByApi = new string[0],
                MetadataOnly = true,
                OperatorFlow = WinRtPairingApiMetadata.OperatorFlow
            };
            _options = options ?? new HostOptions();
            if (_options.PrepareTimeoutMs < 0) throw new ArgumentOutOfRangeException("options_prepare_timeout_invalid");
            if (_options.StopTimeoutMs < 0) throw new ArgumentOutOfRangeException("options_stop_timeout_invalid");
            if (_options.MinimumRemainingMs < 0 || _options.MinimumRemainingMs > 4000) throw new ArgumentOutOfRangeException("options_remaining_invalid");
            if (_options.LibraryOptions == null) _options.LibraryOptions = new WiFiDirectDiagnosticOptions();
            if (_options.PassiveOptions == null) _options.PassiveOptions = new PassiveMonitorOptions();
            _options.PassiveOptions.Validate();
            _passiveSourceFactory = passiveSourceFactory ?? (() => new NativeWindowsPassiveSource());
            _passiveAssociationProvider = passiveAssociationProvider ?? _options.PassiveAssociationProvider;
            _directMembershipProbe = directMembershipProbe ?? _options.DirectMembershipProbe;
            _peerWatcherFactory = directPeerWatcherFactory ?? _options.DirectPeerWatcherFactory;
            _adapter = new WiFiDirectDiagnosticAdapter(backend, clock, _options.LibraryOptions);
        }

        public string HandleLine(string line)
        {
            // Active heartbeat is never refreshed here. Only an accepted,
            // session-bound start or renew command may arm/extend it from its
            // issued_ms timestamp; malformed, wrong-session and status requests
            // cannot extend it.
            lock (_gate)
            {
                try
                {
                    return HandleLineLocked(line);
                }
                catch (Exception)
                {
                    string fallback = Fallback(DictionaryOrNull(line), "internal_error");
                    return fallback;
                }
            }
        }

        internal string GuardianFailureCode
        {
            get
            {
                BridgeMonitorGuardian guardian = Volatile.Read(ref _guardian);
                string active = guardian != null ? guardian.FailureReason : null;
                return active ?? Volatile.Read(ref _lastGuardianFailure);
            }
        }

        private string StartGuardianForPrepareLocked()
        {
            StopGuardianLocked();
            Volatile.Write(ref _lastGuardianFailure, null);
            BridgeMonitorGuardian guardian;
            try
            {
                guardian = new BridgeMonitorGuardian(_passiveSourceFactory, _options.PassiveOptions, _passiveAssociationProvider);
                guardian.Start();
            }
            catch
            {
                return "monitor_unavailable";
            }
            Volatile.Write(ref _guardian, guardian);
            string failure;
            if (!guardian.WaitForFirstSampleAndCheck(_options.PassiveOptions.InitialSampleWaitMs, out failure))
            {
                StopSessionResourcesLocked();
                return string.IsNullOrEmpty(failure) ? "sampling_stalled" : failure;
            }
            return null;
        }

        private string CheckGuardianBeforeStartLocked()
        {
            BridgeMonitorGuardian guardian = _guardian;
            if (guardian == null) return "monitor_not_started";
            return guardian.CheckBeforeStart();
        }

        private void StopGuardianLocked()
        {
            BridgeMonitorGuardian guardian = _guardian;
            _guardian = null;
            if (guardian != null)
            {
                try
                {
                    string failure = guardian.FailureReason;
                    if (failure != null) Volatile.Write(ref _lastGuardianFailure, failure);
                    guardian.Stop();
                }
                catch { }
            }
        }

        private void StopPeerWatcherLocked()
        {
            IDirectPeerSessionWatcher watcher = _peerWatcher;
            _peerWatcher = null;
            Action<string> handler = _watcherRevokedHandler;
            _watcherRevokedHandler = null;
            if (watcher == null) return;
            if (handler != null)
            {
                try { watcher.Revoked -= handler; }
                catch { }
            }
            try { watcher.Dispose(); }
            catch { }
        }

        private void StopSessionResourcesLocked()
        {
            StopGuardianLocked();
            StopPeerWatcherLocked();
        }

        private static string NormalizeWatcherFailure(string code)
        {
            switch (code)
            {
                case "membership_watcher_lost":
                case "membership_watcher_removed":
                case "membership_watcher_stopped":
                case "membership_watcher_ambiguous":
                case "membership_watcher_not_paired":
                case "membership_watcher_revoked":
                case "membership_watcher_unavailable":
                    return code;
                default:
                    return "membership_watcher_revoked";
            }
        }

        private static DirectPeerWatcherSnapshot SafeWatcherSnapshot(IDirectPeerSessionWatcher watcher)
        {
            if (watcher == null) return null;
            try { return watcher.Snapshot(); }
            catch { return null; }
        }

        private string StartPeerWatcherForPrepareLocked(SessionRecord rec)
        {
            StopPeerWatcherLocked();
            Func<IDirectPeerSessionWatcher> factory = _peerWatcherFactory;
            if (factory == null) return "membership_watcher_unavailable";
            IDirectPeerSessionWatcher watcher = null;
            try { watcher = factory(); }
            catch { watcher = null; }
            if (watcher == null) return "membership_watcher_unavailable";
            bool started;
            try { started = watcher.Start(rec.Peer); }
            catch { started = false; }
            if (!started)
            {
                try { watcher.Dispose(); } catch { }
                return "membership_watcher_unavailable";
            }
            DirectPeerWatcherSnapshot snapshot = SafeWatcherSnapshot(watcher);
            if (snapshot == null || !snapshot.Started)
            {
                try { watcher.Dispose(); } catch { }
                return "membership_watcher_unavailable";
            }
            if (snapshot.Revoked)
            {
                string code = NormalizeWatcherFailure(snapshot.RevokeCode);
                try { watcher.Dispose(); } catch { }
                return code;
            }
            // Run TCP control warm-up while WinRT performs its asynchronous
            // enumeration. Both gates must complete inside the original approval.
            _peerWatcher = watcher;
            string monitorFailure = StartGuardianForPrepareLocked();
            if (monitorFailure != null) return monitorFailure;
            // Wait boundedly for the watcher's initial enumeration to complete so
            // the watcher is ready before the ready reply and before any radio
            // start; post-start evidence then requires a genuinely new event.
            if (!snapshot.Ready)
            {
                Stopwatch wait = Stopwatch.StartNew();
                while (snapshot != null && !snapshot.Ready && !snapshot.Revoked
                    && wait.ElapsedMilliseconds < _options.PrepareTimeoutMs)
                {
                    Thread.Sleep(5);
                    snapshot = SafeWatcherSnapshot(watcher);
                }
                if (snapshot == null || !snapshot.Ready)
                {
                    string code = snapshot != null && snapshot.Revoked
                        ? NormalizeWatcherFailure(snapshot.RevokeCode)
                        : "membership_watcher_not_ready";
                    return code;
                }
            }
            if (snapshot.Revoked)
                return NormalizeWatcherFailure(snapshot.RevokeCode);
            return null;
        }

        private string ArmPeerWatcherForStartLocked()
        {
            IDirectPeerSessionWatcher watcher = _peerWatcher;
            if (watcher == null) return "membership_watcher_unavailable";
            DirectPeerWatcherSnapshot snapshot = SafeWatcherSnapshot(watcher);
            if (snapshot == null || !snapshot.Started) return "membership_watcher_unavailable";
            if (snapshot.Revoked) return NormalizeWatcherFailure(snapshot.RevokeCode);
            if (!snapshot.Ready || !snapshot.ExactPeerPresent || !snapshot.ExactPeerPaired
                || snapshot.ExactPeerConnected) return "membership_watcher_not_ready";
            bool armed;
            try { armed = watcher.ArmPostStart(); }
            catch { armed = false; }
            if (!armed)
            {
                snapshot = SafeWatcherSnapshot(watcher);
                if (snapshot != null && snapshot.Revoked) return NormalizeWatcherFailure(snapshot.RevokeCode);
                return "membership_watcher_unavailable";
            }
            return null;
        }

        private Dictionary<string, object> DictionaryOrNull(string line)
        {
            if (string.IsNullOrEmpty(line) || line.Length > MaxLineLength) return null;
            Dictionary<string, object> obj;
            string error;
            return MiniJson.TryParseObject(line, out obj, out error) ? obj : null;
        }

        private string HandleLineLocked(string line)
        {
            if (line == null || line.Length > MaxLineLength)
            {
                SyncCurrentLocked();
                return Fallback(null, "invalid_request");
            }
            Dictionary<string, object> obj;
            string parseError;
            if (!MiniJson.TryParseObject(line, out obj, out parseError))
            {
                SyncCurrentLocked();
                return Fallback(null, parseError == "invalid_json" ? "invalid_json" : "invalid_request");
            }

            RequestFields f = ParseTier1(obj);
            SyncCurrentLocked();
            if (f.Error != null) return ErrorEcho(f, f.Error, CurrentCleanupVerifiedLocked());

            // Tier 2: bind/verify session, immutable config/peer and strict sequence.
            SessionRecord rec = _current;
            if (rec != null && !string.Equals(rec.Session, f.Session, StringComparison.Ordinal))
            {
                if (!IsTerminalAllowingNewSession(rec))
                    return ErrorEcho(f, "session_mismatch", CurrentCleanupVerifiedLocked());
                rec = null;
            }
            if (rec == null)
            {
                rec = new SessionRecord
                {
                    Session = f.Session,
                    Config = f.Config,
                    Peer = f.Peer,
                    LastSeq = f.Seq,
                    State = HostState.Pending,
                    CleanupVerified = true
                };
                _current = rec;
            }
            else
            {
                if (!string.Equals(rec.Config, f.Config, StringComparison.Ordinal))
                    return ErrorEcho(f, "config_mismatch", CurrentCleanupVerifiedLocked());
                if (!string.Equals(rec.Peer, f.Peer, StringComparison.Ordinal))
                    return ErrorEcho(f, "peer_mismatch", CurrentCleanupVerifiedLocked());
                if (f.Seq <= rec.LastSeq)
                    return ErrorEcho(f, "seq_not_increasing", CurrentCleanupVerifiedLocked());
                rec.LastSeq = f.Seq;
            }

            // Tier 3: operation-specific policy. B1-B is supported as Windows
            // autonomous GO; its 5 GHz target is an Android client restriction
            // only and Windows makes no band claim.
            switch (f.Op)
            {
                case "prepare": return PrepareLocked(rec, f);
                case "start": return StartLocked(rec, f);
                case "renew": return RenewLocked(rec, f);
                case "status": return StatusLocked(rec, f);
                case "stop": return StopLocked(rec, f);
                default: return ErrorEcho(f, "op_invalid", CurrentCleanupVerifiedLocked());
            }
        }

        private RequestFields ParseTier1(Dictionary<string, object> obj)
        {
            RequestFields f = new RequestFields();
            f.EchoSession = DefaultSession;
            f.EchoConfig = DefaultConfig;
            f.EchoSeq = 0;
            string s;
            foreach (string key in obj.Keys)
            {
                if (!IsAllowedRequestKey(key))
                {
                    if (TryGetString(obj, "session", out s)) f.EchoSession = s;
                    if (TryGetString(obj, "config", out s)) f.EchoConfig = s;
                    object rawSeq;
                    if (obj.TryGetValue("seq", out rawSeq) && rawSeq is long) f.EchoSeq = (long)rawSeq;
                    f.Error = "invalid_request";
                    return f;
                }
            }
            if (TryGetString(obj, "session", out s)) f.EchoSession = s;
            if (TryGetString(obj, "config", out s)) f.EchoConfig = s;
            object raw;
            if (obj.TryGetValue("seq", out raw) && raw is long) f.EchoSeq = (long)raw;

            if (!TryGetString(obj, "session", out s) || !IsSessionHex(s)) { f.Error = "session_invalid"; return f; }
            f.Session = s;
            if (!TryGetString(obj, "config", out s) || !BridgeConfig.IsValid(s)) { f.Error = "config_invalid"; return f; }
            f.Config = s;
            if (!TryGetLong(obj, "seq", out f.Seq) || f.Seq <= 0) { f.Error = "seq_invalid"; return f; }
            if (!TryGetString(obj, "op", out s) || !IsOperation(s)) { f.Error = "op_invalid"; return f; }
            f.Op = s;
            if (!TryGetLong(obj, "ttl_ms", out f.TtlMs) || f.TtlMs < 1000 || f.TtlMs > 8000) { f.Error = "ttl_invalid"; return f; }
            if (!TryGetString(obj, "peer", out s) || !IsUsablePeer(s)) { f.Error = "peer_invalid"; return f; }
            f.Peer = s;
            if (!TryGetLong(obj, "issued_ms", out f.IssuedMs) || f.IssuedMs < 0 || f.IssuedMs > long.MaxValue - 8000) { f.Error = "issued_invalid"; return f; }
            if (obj.TryGetValue("approval_reference", out raw) && raw != null)
            {
                if (!(raw is string) || !IsUsableApproval((string)raw)) { f.Error = "approval_invalid"; return f; }
                f.ApprovalReference = (string)raw;
                f.HasApprovalReference = true;
            }
            return f;
        }

        private string PrepareLocked(SessionRecord rec, RequestFields f)
        {
            if (rec.State != HostState.Pending) return ErrorEcho(f, "invalid_state", CurrentCleanupVerifiedLocked());
            if (!f.HasApprovalReference || string.IsNullOrWhiteSpace(f.ApprovalReference)) return ErrorEcho(f, "approval_required", true);
            string authError = ValidateFreshAuthorization(f, out long deadline);
            if (authError != null) return ErrorEcho(f, authError, true);
            if (_pairing == null || !_pairing.Available) return ErrorEcho(f, "pairing_api_unavailable", true);

            PeerInspection inspection = null;
            using (CancellationTokenSource cts = new CancellationTokenSource())
            {
                Task<PeerInspection> inspectTask;
                try
                {
                    inspectTask = _backend.InspectPeerAsync(rec.Peer, cts.Token);
                }
                catch (Exception)
                {
                    return ErrorEcho(f, "peer_inspection_failed", true);
                }
                if (inspectTask == null) return ErrorEcho(f, "peer_inspection_failed", true);

                bool completed;
                try
                {
                    completed = inspectTask.Wait(ClampTimeout(_options.PrepareTimeoutMs));
                }
                catch (AggregateException)
                {
                    completed = true;
                }
                if (!completed)
                {
                    try { cts.Cancel(); } catch { }
                    ObserveTask(inspectTask);
                    return ErrorEcho(f, "peer_inspection_timeout", true);
                }
                if (inspectTask.IsFaulted || inspectTask.IsCanceled)
                {
                    ObserveTask(inspectTask);
                    return ErrorEcho(f, "peer_inspection_failed", true);
                }
                inspection = inspectTask.Result;
            }

            if (inspection == null) return ErrorEcho(f, "peer_inspection_failed", true);
            if (!string.Equals(inspection.DeviceId, rec.Peer, StringComparison.Ordinal))
                return ErrorEcho(f, "peer_unapproved", true);
            if (!inspection.PairingKnown)
                return ErrorEcho(f, "peer_pairing_state_unknown", true);
            if (!inspection.IsPaired)
                return ErrorEcho(f, "peer_not_prepaired", true);

            // Start the exact-peer AEP watcher only now, after explicit prepare
            // authorization and exact paired-peer inspection, before replying
            // ready and before any radio activation. It is ready/listening before
            // start and is disposed on every session exit.
            string watcherFailure = ValidateFreshAuthorization(f, out deadline)
                ?? StartPeerWatcherForPrepareLocked(rec);
            if (watcherFailure != null)
            {
                rec.State = HostState.Error;
                rec.Reason = watcherFailure;
                rec.CleanupVerified = true;
                rec.PreparedApprovalHash = null;
                StopSessionResourcesLocked();
                return ErrorEcho(f, watcherFailure, true);
            }
            string guardianAfterWatcher = CheckGuardianBeforeStartLocked()
                ?? ValidateFreshAuthorization(f, out deadline);
            if (guardianAfterWatcher != null)
            {
                rec.State = HostState.Error;
                rec.Reason = guardianAfterWatcher;
                rec.CleanupVerified = true;
                rec.PreparedApprovalHash = null;
                StopSessionResourcesLocked();
                return ErrorEcho(f, guardianAfterWatcher, true);
            }

            rec.PreparedApprovalHash = HashApproval(f.ApprovalReference);
            rec.State = HostState.Ready;
            rec.Reason = null;
            rec.CleanupVerified = true;
            return ProtocolReply.Build(f.Session, f.Config, f.Seq, "ready", "ok", true, EvidenceSnapshot.Empty(), _pairing);
        }

        private string StartLocked(SessionRecord rec, RequestFields f)
        {
            if (rec.State == HostState.Pending) return ErrorEcho(f, "prepare_required", true);
            if (rec.State != HostState.Ready) return ErrorEcho(f, "invalid_state", CurrentCleanupVerifiedLocked());
            if (!f.HasApprovalReference || string.IsNullOrWhiteSpace(f.ApprovalReference)) return ErrorEcho(f, "approval_required", true);
            if (rec.PreparedApprovalHash == null || !FixedTimeEquals(HashApproval(f.ApprovalReference), rec.PreparedApprovalHash))
                return ErrorEcho(f, "approval_mismatch", true);

            string authError = ValidateFreshAuthorization(f, out long deadline);
            if (authError != null) return ErrorEcho(f, authError, true);

            long nowTick = _clock.TickNowMs;
            if (nowTick >= deadline || deadline - nowTick <= _options.MinimumRemainingMs)
                return ErrorEcho(f, "authorization_stale", true);
            if (nowTick - f.IssuedMs >= _options.PassiveOptions.HeartbeatTimeoutMs)
                return ErrorEcho(f, "heartbeat_stale", true);

            string monitorFailure = CheckGuardianBeforeStartLocked();
            if (monitorFailure != null)
            {
                rec.State = HostState.Error;
                rec.Reason = monitorFailure;
                rec.CleanupVerified = true;
                StopSessionResourcesLocked();
                return ErrorEcho(f, monitorFailure, true);
            }

            // Reject pre-existing connections before radio activation.
            string watcherFailure = ArmPeerWatcherForStartLocked();
            if (watcherFailure != null)
            {
                rec.State = HostState.Error;
                rec.Reason = watcherFailure;
                rec.CleanupVerified = true;
                StopSessionResourcesLocked();
                return ErrorEcho(f, watcherFailure, true);
            }

            DiagnosticRole role = BridgeConfig.RoleFor(rec.Config);
            TimeSpan remaining = TimeSpan.FromMilliseconds(deadline - nowTick);
            DateTimeOffset utcNow = _clock.UtcNow;
            try
            {
                DateTimeOffset consentExpires = utcNow.Add(_options.LibraryOptions.MaxConsentLifetime);
                ExplicitDiagnosticConsent consent = new ExplicitDiagnosticConsent(rec.Session, role, rec.Peer, utcNow, consentExpires, true);
                DiagnosticSession lib = _adapter.CreateSession(consent);
                DateTimeOffset leaseTime = NextLeaseTimestamp(utcNow, null);
                PreservationLease lease = new PreservationLease(
                    NewLeaseId(), lib.SessionNonce, role, 1, leaseTime, leaseTime, utcNow + remaining, true);
                CancellationTokenSource runCts = new CancellationTokenSource();
                BridgeMonitorGuardian activeGuardian = _guardian;
                if (activeGuardian == null) throw new WiFiDirectDiagnosticException("monitor_not_started");
                activeGuardian.AttachCancelAction(delegate
                {
                    try { runCts.Cancel(); } catch { }
                    try { lib.CancelAsync(); } catch { }
                });
                IDirectPeerSessionWatcher activeWatcher = _peerWatcher;
                if (activeWatcher != null)
                {
                    Action<string> revokedHandler = delegate(string code)
                    {
                        try { activeGuardian.FailClosed(NormalizeWatcherFailure(code)); } catch { }
                    };
                    _watcherRevokedHandler = revokedHandler;
                    activeWatcher.Revoked += revokedHandler;
                }
                BridgeMonitorGuardian completionGuardian = activeGuardian;
                Task ignoredCompletion = lib.Completion.ContinueWith(
                    delegate(Task t) { Exception ignored = t.Exception; completionGuardian.Stop(); },
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
                Task startTask = lib.StartAsync(lease, runCts.Token);

                rec.Role = role;
                rec.LibrarySession = lib;
                rec.RunCts = runCts;
                rec.StartTask = startTask;
                rec.LeaseSequence = 1;
                rec.LastLeaseIssuedMs = f.IssuedMs;
                rec.DeadlineTickMs = deadline;
                rec.LastLeaseUtc = leaseTime;
                rec.Started = true;
                rec.State = HostState.Starting;
                rec.Reason = null;
                rec.ForcedReason = null;
                rec.CleanupVerified = false;
                ObserveTask(startTask);
                // Re-sample protocol time at arm time: processing during
                // activation must not revive a heartbeat that already aged out.
                if (!activeGuardian.ArmActiveHeartbeat(f.IssuedMs, _clock.TickNowMs))
                    return FailClosedActiveLocked(rec, f, activeGuardian.FailureReason ?? "heartbeat_stale");
            }
            catch (WiFiDirectDiagnosticException ex)
            {
                string code = ex.Code == "session_already_open" ? "invalid_state" : SafeProtocolCode(ex.Code, "start_failed");
                return ErrorEcho(f, code, CurrentCleanupVerifiedLocked());
            }
            catch (Exception)
            {
                return ErrorEcho(f, "internal_error", CurrentCleanupVerifiedLocked());
            }

            return ProtocolReply.Build(f.Session, f.Config, f.Seq, "starting", "ok", false, EvidenceSnapshot.Empty(), _pairing);
        }

        private string RenewLocked(SessionRecord rec, RequestFields f)
        {
            SyncRecordLocked(rec);
            // A late renew after a guardian failure / expired heartbeat must
            // never revive the active session; fail closed through bounded
            // teardown and report the failure even if cleanup already started.
            if (rec.ForcedReason != null && rec.LibrarySession != null
                && (rec.State == HostState.Starting || rec.State == HostState.Connected
                    || rec.State == HostState.Stopping || rec.State == HostState.Error))
                return FailClosedActiveLocked(rec, f, rec.ForcedReason);
            if (rec.State != HostState.Starting && rec.State != HostState.Connected)
                return ErrorEcho(f, "invalid_state", CurrentCleanupVerifiedLocked());
            if (rec.LibrarySession == null || !rec.Started) return ErrorEcho(f, "invalid_state", false);

            long now = _clock.TickNowMs;
            if (f.IssuedMs > now) return ErrorEcho(f, "issued_in_future", false);
            if (now - f.IssuedMs >= _options.PassiveOptions.HeartbeatTimeoutMs)
                return FailClosedActiveLocked(rec, f, "heartbeat_stale");
            if (now - rec.LastLeaseIssuedMs >= _options.PassiveOptions.HeartbeatTimeoutMs)
                return FailClosedActiveLocked(rec, f, "supervisor_heartbeat_lost");
            long newDeadline = f.IssuedMs + f.TtlMs;
            bool stale = f.IssuedMs <= rec.LastLeaseIssuedMs
                || newDeadline <= rec.DeadlineTickMs
                || now >= newDeadline
                || (newDeadline - now) <= _options.MinimumRemainingMs;
            if (stale) return FailClosedActiveLocked(rec, f, "stale_lease");

            DateTimeOffset utcNow = _clock.UtcNow;
            DateTimeOffset leaseTime = NextLeaseTimestamp(utcNow, rec.LastLeaseUtc);
            TimeSpan remaining = TimeSpan.FromMilliseconds(newDeadline - now);
            PreservationLease lease;
            try
            {
                lease = new PreservationLease(
                    NewLeaseId(), rec.LibrarySession.SessionNonce, rec.Role, rec.LeaseSequence + 1,
                    leaseTime, leaseTime, utcNow + remaining, true);
            }
            catch (Exception)
            {
                return FailClosedActiveLocked(rec, f, "stale_lease");
            }

            Task renewTask;
            try
            {
                renewTask = rec.LibrarySession.RenewLeaseAsync(lease);
            }
            catch (WiFiDirectDiagnosticException ex)
            {
                string mapped = MapLibraryFailureCode(ex.Code);
                rec.ForcedReason = mapped;
                SyncRecordLocked(rec);
                if (rec.State == HostState.Stopping) return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", "cleanup_unverified", false, EvidenceSnapshot.Empty(), _pairing);
                return ErrorEcho(f, rec.Reason ?? mapped, rec.CleanupVerified);
            }

            if (!renewTask.IsCompleted)
            {
                bool done = WaitBounded(renewTask, _options.StopTimeoutMs);
                if (!done) ObserveTask(renewTask);
                SyncRecordLocked(rec);
                if (rec.State == HostState.Stopping) return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", "cleanup_unverified", false, EvidenceSnapshot.Empty(), _pairing);
                if (rec.State == HostState.Error) return ErrorEcho(f, rec.Reason ?? "renewal_rejected", rec.CleanupVerified);
            }
            if (renewTask.IsFaulted)
            {
                string exCode = ExtractDiagnosticCode(renewTask);
                string mapped = exCode == null ? "renewal_rejected" : MapLibraryFailureCode(exCode);
                rec.ForcedReason = mapped;
                bool done = WaitBounded(renewTask, _options.StopTimeoutMs);
                if (!done) ObserveTask(renewTask);
                SyncRecordLocked(rec);
                if (rec.State == HostState.Stopping) return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", "cleanup_unverified", false, EvidenceSnapshot.Empty(), _pairing);
                return ErrorEcho(f, rec.Reason ?? mapped, rec.CleanupVerified);
            }
            if (!renewTask.IsCompleted)
                return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", "cleanup_unverified", false, EvidenceSnapshot.Empty(), _pairing);

            rec.LeaseSequence++;
            rec.LastLeaseIssuedMs = f.IssuedMs;
            rec.DeadlineTickMs = newDeadline;
            rec.LastLeaseUtc = leaseTime;
            BridgeMonitorGuardian renewGuardian = _guardian;
            if (renewGuardian == null
                || !renewGuardian.ArmActiveHeartbeat(f.IssuedMs, _clock.TickNowMs))
                return FailClosedActiveLocked(rec, f, renewGuardian != null && renewGuardian.FailureReason != null
                    ? renewGuardian.FailureReason : "heartbeat_stale");

            SyncRecordLocked(rec);
            if (rec.State == HostState.Connected)
            {
                EvidenceSnapshot evidence;
                string fatal;
                if (!TryBuildEvidenceLocked(rec, out evidence, out fatal))
                    return FailClosedActiveLocked(rec, f, fatal);
                // A concurrent guardian cancellation/teardown may have completed
                // while the evidence probe ran outside the library lock. Never
                // emit connected after the session has stopped.
                SyncRecordLocked(rec);
                if (rec.State == HostState.Connected)
                    return ProtocolReply.Build(f.Session, f.Config, f.Seq, "connected", "ok", false, evidence, _pairing);
                if (rec.State == HostState.Stopping)
                    return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", "cleanup_unverified", false, EvidenceSnapshot.Empty(), _pairing);
                return ErrorEcho(f, rec.Reason ?? "invalid_state", rec.CleanupVerified);
            }
            if (rec.State == HostState.Starting)
                return ProtocolReply.Build(f.Session, f.Config, f.Seq, "starting", "ok", false, EvidenceSnapshot.Empty(), _pairing);
            if (rec.State == HostState.Error) return ErrorEcho(f, rec.Reason ?? "renewal_rejected", rec.CleanupVerified);
            if (rec.State == HostState.Stopping) return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", "cleanup_unverified", false, EvidenceSnapshot.Empty(), _pairing);
            return ErrorEcho(f, "invalid_state", CurrentCleanupVerifiedLocked());
        }

        private void FailDormantSessionOnGuardianLocked(SessionRecord rec)
        {
            if (rec.LibrarySession != null) return;
            if (rec.State != HostState.Ready && rec.State != HostState.Pending) return;
            BridgeMonitorGuardian guardian = _guardian;
            string failure = guardian != null ? guardian.FailureReason : null;
            if (failure == null) return;
            rec.State = HostState.Error;
            rec.Reason = failure;
            rec.ForcedReason = failure;
            rec.CleanupVerified = true;
            StopSessionResourcesLocked();
        }

        private string StatusLocked(SessionRecord rec, RequestFields f)
        {
            SyncRecordLocked(rec);
            FailDormantSessionOnGuardianLocked(rec);
            if (rec.ForcedReason != null && (rec.State == HostState.Starting || rec.State == HostState.Connected))
                return FailClosedActiveLocked(rec, f, rec.ForcedReason);
            switch (rec.State)
            {
                case HostState.Pending:
                    return ProtocolReply.Build(f.Session, f.Config, f.Seq, "pending", "pending_consent", true, EvidenceSnapshot.Empty(), _pairing);
                case HostState.Ready:
                    return ProtocolReply.Build(f.Session, f.Config, f.Seq, "ready", "ok", true, EvidenceSnapshot.Empty(), _pairing);
                case HostState.Starting:
                    return ProtocolReply.Build(f.Session, f.Config, f.Seq, "starting", "ok", false, EvidenceSnapshot.Empty(), _pairing);
                case HostState.Connected:
                {
                    EvidenceSnapshot evidence;
                    string fatal;
                    if (!TryBuildEvidenceLocked(rec, out evidence, out fatal))
                        return FailClosedActiveLocked(rec, f, fatal);
                    // Re-sync after a blocking topology probe so a concurrent
                    // emergency cancellation cannot be answered as connected.
                    SyncRecordLocked(rec);
                    if (rec.State == HostState.Connected)
                        return ProtocolReply.Build(f.Session, f.Config, f.Seq, "connected", "ok", false, evidence, _pairing);
                    if (rec.State == HostState.Stopping)
                        return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", "cleanup_unverified", false, EvidenceSnapshot.Empty(), _pairing);
                    return ErrorEcho(f, rec.Reason ?? "invalid_state", rec.CleanupVerified);
                }
                case HostState.Stopping:
                    return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", rec.ForcedReason == null ? "ok" : ProtocolReason.Map(rec.ForcedReason), false, EvidenceSnapshot.Empty(), _pairing);
                case HostState.Stopped:
                    return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopped", "ok", rec.CleanupVerified, EvidenceSnapshot.Empty(), _pairing);
                default:
                    return ErrorEcho(f, rec.Reason ?? "internal_error", rec.CleanupVerified);
            }
        }

        private string StopLocked(SessionRecord rec, RequestFields f)
        {
            SyncRecordLocked(rec);
            if (!rec.Started || rec.LibrarySession == null)
            {
                rec.State = HostState.Stopped;
                rec.Reason = null;
                rec.ForcedReason = null;
                rec.CleanupVerified = true;
                rec.PreparedApprovalHash = null;
                StopSessionResourcesLocked();
                return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopped", "ok", true, EvidenceSnapshot.Empty(), _pairing);
            }
            if (rec.State == HostState.Stopped)
            {
                StopSessionResourcesLocked();
                return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopped", "ok", rec.CleanupVerified, EvidenceSnapshot.Empty(), _pairing);
            }
            if (rec.State == HostState.Error && rec.CleanupVerified)
            {
                rec.State = HostState.Stopped;
                rec.Reason = null;
                rec.ForcedReason = null;
                rec.CleanupVerified = true;
                rec.PreparedApprovalHash = null;
                StopSessionResourcesLocked();
                return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopped", "ok", true, EvidenceSnapshot.Empty(), _pairing);
            }
            if (rec.State == HostState.Error && !rec.CleanupVerified)
            {
                StopSessionResourcesLocked();
                return ErrorEcho(f, "cleanup_failed", false);
            }

            rec.State = HostState.Stopping;
            rec.CleanupVerified = false;
            Task stopTask;
            try
            {
                stopTask = rec.LibrarySession.StopAsync("operator_stop");
            }
            catch (Exception)
            {
                return ErrorEcho(f, "internal_error", false);
            }
            bool done = WaitBounded(stopTask, _options.StopTimeoutMs);
            if (!done) ObserveTask(stopTask);
            SyncRecordLocked(rec);
            if (rec.State == HostState.Stopping)
                return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", "cleanup_unverified", false, EvidenceSnapshot.Empty(), _pairing);
            if ((rec.State == HostState.Stopped || rec.State == HostState.Error) && rec.CleanupVerified)
            {
                // Explicit stop is idempotent and may acknowledge an automatic failure
                // once real cleanup is verified; unverified cleanup is never masked.
                rec.State = HostState.Stopped;
                rec.Reason = null;
                rec.ForcedReason = null;
                rec.CleanupVerified = true;
                rec.PreparedApprovalHash = null;
                StopSessionResourcesLocked();
                return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopped", "ok", true, EvidenceSnapshot.Empty(), _pairing);
            }
            if (rec.State == HostState.Error)
            {
                StopSessionResourcesLocked();
                return ErrorEcho(f, rec.Reason ?? "cleanup_failed", rec.CleanupVerified);
            }
            return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", "cleanup_unverified", false, EvidenceSnapshot.Empty(), _pairing);
        }

        private string FailClosedActiveLocked(SessionRecord rec, RequestFields f, string reason)
        {
            string normalized = SafeProtocolCode(reason, "internal_error");
            rec.ForcedReason = normalized;
            DiagnosticSession lib = rec.LibrarySession;
            if (lib == null)
            {
                rec.State = HostState.Error;
                rec.Reason = normalized;
                rec.CleanupVerified = true;
                StopSessionResourcesLocked();
                return ErrorEcho(f, normalized, true);
            }
            rec.State = HostState.Stopping;
            rec.CleanupVerified = false;
            Task stopTask;
            try
            {
                stopTask = lib.StopAsync(normalized);
            }
            catch (Exception)
            {
                SyncRecordLocked(rec);
                return ErrorEcho(f, rec.Reason ?? normalized, rec.CleanupVerified);
            }
            bool done = WaitBounded(stopTask, _options.StopTimeoutMs);
            if (!done) ObserveTask(stopTask);
            SyncRecordLocked(rec);
            if (rec.State == HostState.Stopping)
                return ProtocolReply.Build(f.Session, f.Config, f.Seq, "stopping", "cleanup_unverified", false, EvidenceSnapshot.Empty(), _pairing);
            if (rec.State == HostState.Error)
            {
                StopSessionResourcesLocked();
                return ErrorEcho(f, rec.Reason ?? normalized, rec.CleanupVerified);
            }
            StopSessionResourcesLocked();
            return ErrorEcho(f, normalized, rec.CleanupVerified);
        }

        private bool TryBuildEvidenceLocked(SessionRecord rec, out EvidenceSnapshot snapshot, out string fatalCode)
        {
            snapshot = EvidenceSnapshot.Empty();
            fatalCode = null;
            DiagnosticSession lib = rec.LibrarySession;
            if (lib == null) { fatalCode = "endpoint_unavailable"; return false; }
            IReadOnlyList<RawEndpointPair> pairs;
            try { pairs = lib.GetEndpointPairs(); }
            catch (Exception) { fatalCode = "endpoint_unavailable"; return false; }
            if (pairs == null || pairs.Count != 1) { fatalCode = "endpoint_unavailable"; return false; }
            RawEndpointPair pair = pairs[0];
            IPAddress local;
            IPAddress peer;
            if (pair == null || !IPAddress.TryParse(pair.LocalAddress ?? string.Empty, out local) || !IPAddress.TryParse(pair.RemoteAddress ?? string.Empty, out peer))
            {
                fatalCode = "endpoint_invalid";
                return false;
            }
            if (local.AddressFamily != peer.AddressFamily) { fatalCode = "endpoint_family_mismatch"; return false; }
            if (IPAddress.IsLoopback(local) || IPAddress.IsLoopback(peer)) { fatalCode = "endpoint_invalid"; return false; }

            TopologyProbeResult probe;
            try { probe = _topology.Observe(local.ToString(), peer.ToString()); }
            catch (Exception) { fatalCode = "probe_unavailable"; return false; }
            if (probe == null) { fatalCode = "probe_unavailable"; return false; }
            if (!probe.Success)
            {
                fatalCode = NormalizeProbeFailure(probe.Code);
                return false;
            }
            if (!string.Equals(probe.Code, "matched", StringComparison.Ordinal))
            {
                fatalCode = NormalizeProbeFailure(probe.Code);
                return false;
            }
            if (probe.RouteCheck == "mismatch") { fatalCode = "route_mismatch"; return false; }
            // A connected reply requires a positively matched route, a unique active
            // interface and known interface counters. Unavailable/unknown/failed
            // route or counter evidence is never accepted as connected.
            if (!string.Equals(probe.RouteCheck, "matched", StringComparison.Ordinal))
            {
                fatalCode = "route_unavailable";
                return false;
            }
            if (!probe.InterfaceIndex.HasValue || probe.InterfaceIndex.Value <= 0)
            {
                fatalCode = "interface_not_found";
                return false;
            }
            if (!probe.TxBytes.HasValue || !probe.RxBytes.HasValue)
            {
                fatalCode = "counters_unavailable";
                return false;
            }

            // Require the library-observed active connection to be bound to the
            // exact approved/selected peer before asking an independent observer
            // for current Windows Direct membership evidence.
            DiagnosticReport report;
            try { report = lib.GetReport(); }
            catch { fatalCode = "membership_unavailable"; return false; }
            if (report == null || report.Observed == null
                || report.Observed.ConnectedDeviceMatchesApprovedPeer != true)
            {
                fatalCode = "peer_unapproved";
                return false;
            }
            if (string.IsNullOrEmpty(rec.Peer))
            {
                fatalCode = "membership_peer_mismatch";
                return false;
            }

            // Fresh synchronous live WinRT device status for this observation.
            bool? liveDeviceConnected = null;
            try { liveDeviceConnected = lib.ProbeConnectionStatus(); }
            catch { liveDeviceConnected = null; }
            if (liveDeviceConnected != true)
            {
                fatalCode = liveDeviceConnected.HasValue ? "wifi_direct_not_connected" : "wifi_direct_status_unknown";
                return false;
            }

            DirectPeerWatcherSnapshot watcherSnapshot = SafeWatcherSnapshot(_peerWatcher);

            IDirectMembershipProbe membership = _directMembershipProbe;
            if (membership == null)
            {
                fatalCode = "membership_unavailable";
                return false;
            }
            DirectMembershipObservation observation;
            try
            {
                observation = membership.Observe(new DirectMembershipQuery
                {
                    SelectedPeer = rec.Peer,
                    LocalIp = local.ToString(),
                    PeerIp = peer.ToString(),
                    InterfaceIndex = probe.InterfaceIndex.Value,
                    Role = rec.Role.IsDefined() ? rec.Role : BridgeConfig.RoleFor(rec.Config),
                    PeerWatcher = watcherSnapshot,
                    LiveDeviceConnected = liveDeviceConnected
                });
            }
            catch
            {
                fatalCode = "membership_unavailable";
                return false;
            }
            if (observation == null)
            {
                fatalCode = "membership_unavailable";
                return false;
            }
            if (!observation.Member)
            {
                fatalCode = NormalizeMembershipFailure(observation.Code);
                return false;
            }
            if (!string.Equals(observation.Code, "member", StringComparison.Ordinal))
            {
                fatalCode = "membership_unavailable";
                return false;
            }
            if (!string.Equals(observation.SelectedPeer, rec.Peer, StringComparison.Ordinal))
            {
                fatalCode = "membership_peer_mismatch";
                return false;
            }
            if (!observation.InterfaceIndex.HasValue || observation.InterfaceIndex.Value != probe.InterfaceIndex.Value
                || !SameAddress(observation.LocalIp, local) || !SameAddress(observation.PeerIp, peer))
            {
                fatalCode = "membership_binding_mismatch";
                return false;
            }

            snapshot = new EvidenceSnapshot
            {
                LocalIp = local.ToString(),
                PeerIp = peer.ToString(),
                InterfaceIndex = probe.InterfaceIndex,
                TxBytes = probe.TxBytes,
                RxBytes = probe.RxBytes,
                RouteCheck = "matched",
                GroupMember = true
            };
            return true;
        }

        private static bool SameAddress(string text, IPAddress expected)
        {
            IPAddress parsed;
            return IPAddress.TryParse(text ?? string.Empty, out parsed) && parsed.Equals(expected);
        }

        private static string NormalizeMembershipFailure(string code)
        {
            switch (code)
            {
                case "membership_unavailable":
                case "membership_not_member":
                case "membership_peer_mismatch":
                case "membership_peer_ambiguous":
                case "membership_interface_mismatch":
                case "membership_interface_ambiguous":
                case "membership_address_mismatch":
                case "membership_not_direct":
                case "membership_wrong_mode":
                case "membership_mode_ambiguous":
                case "membership_binding_mismatch":
                case "membership_query_invalid":
                case "membership_watcher_unavailable":
                case "membership_watcher_not_ready":
                case "membership_watcher_revoked":
                case "membership_watcher_lost":
                case "membership_watcher_removed":
                case "membership_watcher_stopped":
                case "membership_watcher_ambiguous":
                case "membership_watcher_not_paired":
                case "membership_no_post_start_transition":
                    return code;
                default:
                    return "membership_unavailable";
            }
        }

        private static string NormalizeProbeFailure(string code)
        {
            switch (code)
            {
                case "interface_not_found":
                case "interface_ambiguous":
                case "route_mismatch":
                case "probe_unavailable":
                case "endpoint_invalid":
                case "endpoint_family_mismatch":
                case "endpoint_unavailable":
                    return code;
                default:
                    return "probe_unavailable";
            }
        }

        private void SyncCurrentLocked()
        {
            if (_current != null) SyncRecordLocked(_current);
        }

        private void SyncRecordLocked(SessionRecord rec)
        {
            DiagnosticSession lib = rec.LibrarySession;
            if (lib == null) return;
            BridgeMonitorGuardian guardian = _guardian;
            string guardianFailure = guardian != null ? guardian.FailureReason : null;
            if (guardianFailure == null && rec.Started
                && (rec.State == HostState.Starting || rec.State == HostState.Connected))
            {
                DirectPeerWatcherSnapshot watcherState = SafeWatcherSnapshot(_peerWatcher);
                if (watcherState != null && watcherState.Revoked)
                {
                    guardianFailure = NormalizeWatcherFailure(watcherState.RevokeCode);
                    if (guardian != null) guardian.FailClosed(guardianFailure);
                }
            }
            if (guardianFailure == null && rec.Started && rec.LibrarySession != null
                && (rec.State == HostState.Starting || rec.State == HostState.Connected))
            {
                long heartbeatNow = _clock.TickNowMs;
                if (heartbeatNow - rec.LastLeaseIssuedMs >= _options.PassiveOptions.HeartbeatTimeoutMs)
                {
                    guardianFailure = "supervisor_heartbeat_lost";
                    if (guardian != null) guardian.FailClosed(guardianFailure);
                }
            }
            if (guardianFailure != null)
            {
                Volatile.Write(ref _lastGuardianFailure, guardianFailure);
                if (rec.ForcedReason == null
                    && (rec.State == HostState.Starting || rec.State == HostState.Connected))
                    rec.ForcedReason = guardianFailure;
            }
            if (rec.State == HostState.Error) return;
            SessionState state = lib.State;
            if (state == SessionState.Created)
            {
                if (rec.State != HostState.Stopping) rec.State = HostState.Starting;
                return;
            }
            if (state == SessionState.Starting || state == SessionState.Advertising)
            {
                if (rec.State != HostState.Stopping && rec.State != HostState.Stopped) rec.State = HostState.Starting;
                return;
            }
            if (state == SessionState.Connected)
            {
                if (rec.State == HostState.Starting)
                {
                    rec.State = HostState.Connected;
                    rec.Reason = null;
                }
                return;
            }
            if (state == SessionState.Stopping)
            {
                if (rec.State != HostState.Stopped)
                {
                    if (rec.State != HostState.Stopping)
                    {
                        if (rec.ForcedReason == null)
                        {
                            // The library began teardown without host StopLocked or
                            // FailClosedActiveLocked (for example lease expiry). Capture
                            // the failure now so it cannot later be mistaken for a clean stop.
                            DiagnosticReport stoppingReport = null;
                            try { stoppingReport = lib.GetReport(); }
                            catch { }
                            rec.ForcedReason = DeriveLibraryFailureCode(rec, stoppingReport);
                        }
                    }
                    rec.State = HostState.Stopping;
                    rec.CleanupVerified = false;
                }
                return;
            }

            // SessionState.Stopped
            DiagnosticReport report = null;
            try { report = lib.GetReport(); }
            catch { }
            bool cleanupOk = report != null
                && report.Teardown.Completed
                && report.Teardown.CleanupFailures.Count == 0
                && report.Teardown.GroupOwnerReleased != false
                && report.Teardown.ConnectionReleased != false;

            if (rec.State == HostState.Stopped)
            {
                if (!cleanupOk) rec.CleanupVerified = false;
                StopSessionResourcesLocked();
                return;
            }
            if (rec.ForcedReason != null)
            {
                rec.State = HostState.Error;
                rec.Reason = rec.ForcedReason;
                rec.CleanupVerified = cleanupOk;
                StopSessionResourcesLocked();
                return;
            }
            if (rec.State == HostState.Stopping)
            {
                if (cleanupOk)
                {
                    rec.State = HostState.Stopped;
                    rec.Reason = null;
                    rec.CleanupVerified = true;
                }
                else
                {
                    rec.State = HostState.Error;
                    rec.Reason = "cleanup_failed";
                    rec.CleanupVerified = false;
                }
                StopSessionResourcesLocked();
                return;
            }

            string failure = DeriveLibraryFailureCode(rec, report);
            rec.State = HostState.Error;
            rec.Reason = failure;
            rec.CleanupVerified = cleanupOk;
            StopSessionResourcesLocked();
        }

        private string DeriveLibraryFailureCode(SessionRecord rec, DiagnosticReport report)
        {
            if (rec.StartTask != null && rec.StartTask.IsFaulted)
            {
                string code = ExtractDiagnosticCode(rec.StartTask);
                if (code != null) return MapLibraryFailureCode(code);
                return "internal_error";
            }
            if (rec.StartTask != null && rec.StartTask.IsCanceled) return "cancelled";
            if (report != null)
            {
                if (!string.IsNullOrEmpty(report.Lifecycle.FailureReason))
                    return MapLibraryFailureCode(report.Lifecycle.FailureReason);
                if (!string.IsNullOrEmpty(report.Lifecycle.StopReason))
                    return MapLibraryFailureCode(report.Lifecycle.StopReason);
            }
            return "internal_error";
        }

        private static string ExtractDiagnosticCode(Task task)
        {
            if (task == null || !task.IsFaulted) return null;
            AggregateException aggregate = task.Exception;
            if (aggregate == null) return null;
            WiFiDirectDiagnosticException exception = aggregate.GetBaseException() as WiFiDirectDiagnosticException;
            return exception != null ? exception.Code : null;
        }

        private static string MapLibraryFailureCode(string code)
        {
            if (string.IsNullOrEmpty(code)) return "internal_error";
            if (code == "preservation_lease_expired") return "lease_expired";
            if (code == "cancelled") return "cancelled";
            if (code == "operator_stop" || code == "eof") return "stopped";
            return SafeProtocolCode(code, "internal_error");
        }

        private bool IsTerminalAllowingNewSession(SessionRecord rec)
        {
            return (rec.State == HostState.Stopped || rec.State == HostState.Error) && rec.CleanupVerified;
        }

        private bool CurrentCleanupVerifiedLocked()
        {
            if (_current == null) return true;
            SessionRecord rec = _current;
            switch (rec.State)
            {
                case HostState.Pending:
                case HostState.Ready:
                    return true;
                case HostState.Stopped:
                case HostState.Error:
                    return rec.CleanupVerified;
                default:
                    return false;
            }
        }

        private string ValidateFreshAuthorization(RequestFields f, out long deadline)
        {
            deadline = 0;
            long now = _clock.TickNowMs;
            if (f.IssuedMs > now) return "issued_in_future";
            deadline = f.IssuedMs + f.TtlMs;
            if (now >= deadline) return "authorization_stale";
            if (deadline - now <= _options.MinimumRemainingMs) return "authorization_stale";
            return null;
        }

        private static string NewLeaseId()
        {
            byte[] bytes = new byte[16];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
            StringBuilder sb = new StringBuilder(32);
            for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }

        private static DateTimeOffset NextLeaseTimestamp(DateTimeOffset utcNow, DateTimeOffset? previous)
        {
            DateTimeOffset candidate = utcNow;
            if (previous.HasValue && candidate <= previous.Value) candidate = previous.Value.AddMilliseconds(1);
            return candidate;
        }

        private static byte[] HashApproval(string approvalReference)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return sha.ComputeHash(Encoding.UTF8.GetBytes(approvalReference));
            }
        }

        private static bool FixedTimeEquals(byte[] left, byte[] right)
        {
            if (left == null || right == null) return false;
            int diff = left.Length ^ right.Length;
            int length = Math.Min(left.Length, right.Length);
            for (int i = 0; i < length; i++) diff |= left[i] ^ right[i];
            return diff == 0;
        }

        private static bool WaitBounded(Task task, long timeoutMs)
        {
            if (task == null) return true;
            if (task.IsCompleted) return true;
            int milliseconds = ClampTimeout(timeoutMs);
            try { return task.Wait(milliseconds); }
            catch (AggregateException) { return true; }
        }

        private static int ClampTimeout(long timeoutMs)
        {
            if (timeoutMs <= 0) return 0;
            if (timeoutMs > int.MaxValue) return int.MaxValue;
            return (int)timeoutMs;
        }

        private static void ObserveTask(Task task)
        {
            if (task == null) return;
            _ = task.ContinueWith(
                t => { Exception ignored = t.Exception; },
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        private static bool IsAllowedRequestKey(string key)
        {
            switch (key)
            {
                case "session":
                case "config":
                case "seq":
                case "op":
                case "ttl_ms":
                case "peer":
                case "issued_ms":
                case "approval_reference":
                    return true;
                default:
                    return false;
            }
        }

        private static bool IsOperation(string op)
        {
            return op == "prepare" || op == "start" || op == "renew" || op == "status" || op == "stop";
        }

        private static bool IsSessionHex(string session)
        {
            if (string.IsNullOrEmpty(session) || session.Length != 32) return false;
            for (int i = 0; i < session.Length; i++)
            {
                char c = session[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            }
            return true;
        }

        private static bool IsUsablePeer(string peer)
        {
            if (string.IsNullOrWhiteSpace(peer) || peer.Length > 1024) return false;
            for (int i = 0; i < peer.Length; i++) if (char.IsControl(peer[i])) return false;
            return true;
        }

        private static bool IsUsableApproval(string approval)
        {
            if (approval == null || approval.Length > MaxApprovalLength) return false;
            for (int i = 0; i < approval.Length; i++) if (char.IsControl(approval[i])) return false;
            return approval.Trim().Length > 0;
        }

        private static bool TryGetString(Dictionary<string, object> obj, string key, out string value)
        {
            object raw;
            if (obj.TryGetValue(key, out raw) && raw is string)
            {
                value = (string)raw;
                return true;
            }
            value = null;
            return false;
        }

        private static bool TryGetLong(Dictionary<string, object> obj, string key, out long value)
        {
            object raw;
            if (obj.TryGetValue(key, out raw) && raw is long)
            {
                value = (long)raw;
                return true;
            }
            value = 0;
            return false;
        }

        private static string SafeProtocolCode(string code, string fallback)
        {
            if (string.IsNullOrEmpty(code) || code.Length > 64) return fallback;
            for (int i = 0; i < code.Length; i++)
            {
                char c = code[i];
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return fallback;
            }
            return code;
        }

        private string ErrorEcho(RequestFields f, string code, bool cleanupVerified)
        {
            return ProtocolReply.Build(
                f.EchoSession ?? DefaultSession,
                f.EchoConfig ?? DefaultConfig,
                f.EchoSeq,
                "error",
                ProtocolReason.Map(code),
                cleanupVerified,
                EvidenceSnapshot.Empty(),
                _pairing);
        }

        private string Fallback(Dictionary<string, object> obj, string code)
        {
            string session = DefaultSession;
            string config = DefaultConfig;
            long seq = 0;
            if (obj != null)
            {
                string s;
                if (TryGetString(obj, "session", out s)) session = s;
                if (TryGetString(obj, "config", out s)) config = s;
                object raw;
                if (obj.TryGetValue("seq", out raw) && raw is long) seq = (long)raw;
            }
            bool cleanup = CurrentCleanupVerifiedLocked();
            return ProtocolReply.Build(session, config, seq, "error", ProtocolReason.Map(code), cleanup, EvidenceSnapshot.Empty(), _pairing);
        }

        /// <summary>
        /// EOF cleanup path. Performs bounded teardown if a library session exists
        /// and emits no stdout line (EOF is not a request).
        /// </summary>
        public void Shutdown()
        {
            lock (_gate)
            {
                try
                {
                    SyncCurrentLocked();
                    SessionRecord rec = _current;
                    if (rec != null && rec.LibrarySession != null
                        && rec.State != HostState.Stopped && rec.State != HostState.Error)
                    {
                        rec.State = HostState.Stopping;
                        rec.CleanupVerified = false;
                        Task cancelTask = null;
                        try { cancelTask = rec.LibrarySession.CancelAsync(); }
                        catch { }
                        if (cancelTask != null)
                        {
                            bool done = WaitBounded(cancelTask, _options.StopTimeoutMs);
                            if (!done) ObserveTask(cancelTask);
                        }
                        SyncRecordLocked(rec);
                    }
                }
                catch
                {
                    // Bounded cleanup is best effort on EOF; no output is permitted.
                }
                finally
                {
                    StopSessionResourcesLocked();
                }
            }
        }
    }
}
