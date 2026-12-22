using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;

namespace FastShare.Windows
{
    internal enum DirectLabPhase
    {
        Disarmed = 0,
        Armed = 1,
        AwaitingConfirmation = 2,
        Confirmed = 3,
        Starting = 4,
        Listening = 5,
        OfferPending = 6,
        Accepted = 7,
        Transferring = 8,
        Declining = 9,
        Verified = 10,
        Declined = 11,
        Cancelled = 12,
        Error = 13,
        Closed = 14
    }

    internal sealed class DirectLabTimings
    {
        internal int WorkerTickMs = 20;
        internal int EvidenceIntervalMs = 100;
        internal int EvidenceMaxAgeMs = 500;
        internal int ActiveHeartbeatMs = 500;
        internal int ConfirmTimeoutMs = 60000;
        internal int StartTimeoutMs = 30000;
        internal int StatusPollMs = 50;
        internal int StatusLostMs = 1500;
        internal int CancelGraceMs = 1500;
        internal int JoinTimeoutMs = 3000;
    }

    internal sealed class DirectLabSnapshot
    {
        internal bool Armed;
        internal DirectLabPhase Phase;
        internal string StatusResult;
        internal string SessionId;
        internal bool Send;
        internal string LocalIp;
        internal string PeerIp;
        internal int Port;
        internal long Bytes;
        internal string LocalPin;
        internal string PeerPin;
        internal bool Confirmed;
        internal string OfferName;
        internal long OfferBytes;
        internal long OfferToken;
        internal long ProgressDone;
        internal long ProgressTotal;
        internal bool Verified;
        internal long ResultBytes;
        internal long ElapsedNs;
        internal string Sha256;
        internal string ReceiptText;
        internal string ErrorDetail;
        internal string LastIgnored;
        internal int IgnoredCount;
        internal bool EvidenceHealthy;
        internal string EvidenceReason;
        internal long EvidenceAgeMs;
        internal string ArtifactPath;
        internal string NativeError;
        internal string NativeCloseError;
        internal bool NativeClosed;
        internal bool TimingAvailable;
        internal long TimingPayloadNs;
        internal long TimingVerifiedNs;
        internal double TimingPayloadMBps;
        internal double TimingVerifiedMBps;
        internal string WriteError;

        // Selected-file mode snapshot fields. Generated mode leaves Selected false
        // and the selection fields null.
        internal bool Selected;
        internal string SelectionName;
        internal string SelectionSha256;
        internal bool LocalSelectionConsumed;
        // True only after the supervisor's matching terminal close was acknowledged
        // "ok" following a verified native close. Selected receive Save As waits for this.
        internal bool CloseAcknowledged;

        internal bool HasSession { get { return !string.IsNullOrEmpty(SessionId); } }

        internal bool IsTerminal
        {
            get
            {
                return Phase == DirectLabPhase.Verified || Phase == DirectLabPhase.Declined || Phase == DirectLabPhase.Cancelled
                    || Phase == DirectLabPhase.Error || Phase == DirectLabPhase.Closed;
            }
        }

        internal bool IsActive
        {
            get
            {
                return HasSession && !IsTerminal && Phase != DirectLabPhase.Disarmed && Phase != DirectLabPhase.Armed;
            }
        }
    }

    /// <summary>
    /// Debug-only, user-armed bridge between the trusted local supervisor
    /// (app-private file-request.json / file-status.json) and the engine's
    /// fastshare_direct_command ABI. One worker thread owns all file, native,
    /// evidence and timer work. The app never executes IPC text as a command,
    /// never accepts a path from IPC, and never starts anything at startup.
    /// </summary>
    internal sealed class DirectLabBridge : IDisposable
    {
        private sealed class PendingOffer
        {
            internal long Token;
            internal string Name;
            internal long Bytes;
            internal string Signature;
        }

        private sealed class OfferDecision
        {
            internal long Token;
            internal bool Accept;
            internal OfferDecision(long token, bool accept) { Token = token; Accept = accept; }
        }

        private sealed class Session
        {
            internal string Id;
            internal long Seq;
            internal bool Send;
            internal bool Selected;
            internal string NameHex;
            internal string OriginalName;
            internal string Sha256;
            internal string StagedSnapshotPath;
            internal string LocalIp;
            internal string PeerIp;
            internal int Port;
            internal long Bytes;
            internal string PeerPin = string.Empty;
            internal string LocalPin = string.Empty;
            internal long LastAndroidSeq;
            internal long LastWindowsSeq;
            internal bool Confirmed;
            internal bool Started;
            internal bool Terminal;
            internal DirectLabPhase Phase;
            internal string Result = string.Empty;
            internal string LastNativeRaw;
            internal string ErrorDetail;
            internal string NativeError;
            internal long LastAcceptedAtMs;
            internal long HeartbeatDeadlineMs;
            internal long LastEvidenceAtMs;
            internal long LastEvidenceSequence;
            internal DirectEvidenceSample LastEvidence;
            internal long LastDone;
            internal PendingOffer PendingOffer;
            internal string AcceptedOfferSignature;
            internal bool DeclineInProgress;
            internal long DeclineDeadlineMs;
            internal string ArtifactPath;
            internal string GeneratedSha256;
            internal bool Verified;
            internal long DoneBytes;
            internal long ElapsedNs;
            internal string Sha256Hex;
            internal string ReceiptHex;
            internal string ReceiptText;
            internal long LastStatusPollMs;
            internal long LastStatusOkMs;
            internal bool NativeClosed;
            internal string NativeCloseError;
            internal bool TimingAvailable;
            internal long TimingPayloadNs;
            internal long TimingVerifiedNs;
            internal double TimingPayloadMBps;
            internal double TimingVerifiedMBps;
        }

        private readonly EnginePaths _paths;
        private readonly string _appDataRoot;
        private readonly IDirectNativeClient _native;
        private readonly IDirectEvidenceSource _evidence;
        private readonly DirectLabTimings _timings;
        private readonly Action<DirectLabSnapshot> _onChanged;
        private readonly object _gate = new object();
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly HashSet<string> _retiredSessions = new HashSet<string>(StringComparer.Ordinal);

        private Thread _worker;
        private bool _armed;
        private bool _stopRequested;
        private bool _disposed;
        private bool _pendingConfirm;
        private bool _pendingDeny;
        private bool _pendingCancel;
        private OfferDecision _pendingOfferDecision;
        private Session _session;
        private DirectLabSnapshot _latest;
        private string _lastPublishedKey;
        private int _ignoredCount;
        private string _lastIgnored;
        private string _lastWriteError;
        private long _offerTokenCounter;
        private string _lastStatusWrittenSession;
        private long _lastStatusWrittenSeq = -1;
        private string _lastStatusWrittenResult;
        // Process-wide positive sequence so a re-arm in the same process never repeats
        // or lowers the published heartbeat sequence.
        private static long _heartbeatSequence;
        private readonly int _workerProcessId = Process.GetCurrentProcess().Id;
        private long _lastHeartbeatAttemptTickMs;
        private long _lastHeartbeatSuccessTickMs;
        private bool _heartbeatAttempted;

        internal DirectLabBridge(EnginePaths paths, IDirectNativeClient native, IDirectEvidenceSource evidence,
            DirectLabTimings timings, Action<DirectLabSnapshot> onChanged)
        {
            if (paths == null) throw new ArgumentNullException("paths");
            if (native == null) throw new ArgumentNullException("native");
            if (evidence == null) throw new ArgumentNullException("evidence");
            _paths = paths;
            _appDataRoot = paths.AppDataRoot;
            _native = native;
            _evidence = evidence;
            _timings = timings ?? new DirectLabTimings();
            _onChanged = onChanged;
            _latest = BuildSnapshotLocked();
        }

        internal bool Armed
        {
            get { lock (_gate) { return _armed; } }
        }

        internal DirectLabSnapshot Snapshot
        {
            get { lock (_gate) { return _latest ?? BuildSnapshotLocked(); } }
        }

        internal bool TryArm(out string error)
        {
            error = null;
            lock (_gate)
            {
                if (_disposed) { error = "disposed"; return false; }
                if (_armed) return true;
            }
            try
            {
                Directory.CreateDirectory(DirectLabPaths.BridgeDirectory(_appDataRoot));
                // Only requests written after this explicit user action may activate anything.
                TryDelete(DirectLabPaths.RequestPath(_appDataRoot));
                TryDelete(DirectLabPaths.ClaimedPath(_appDataRoot));
                TryDelete(DirectLabPaths.StatusPath(_appDataRoot));
                TryDelete(DirectLabPaths.WorkerPath(_appDataRoot));
            }
            catch (Exception)
            {
                error = "bridge_folder_unavailable";
                return false;
            }
            lock (_gate)
            {
                _armed = true;
                _stopRequested = false;
                _pendingConfirm = false;
                _pendingDeny = false;
                _pendingCancel = false;
                _pendingOfferDecision = null;
                _session = null;
                _ignoredCount = 0;
                _lastIgnored = null;
                _lastWriteError = null;
                _lastPublishedKey = null;
                _lastStatusWrittenSession = null;
                _lastStatusWrittenSeq = -1;
                _lastStatusWrittenResult = null;
                _lastHeartbeatAttemptTickMs = 0;
                _lastHeartbeatSuccessTickMs = 0;
                _heartbeatAttempted = false;
                _latest = BuildSnapshotLocked();
            }
            Thread thread = new Thread(WorkerMain);
            thread.IsBackground = true;
            thread.Name = "FastShare Direct lab";
            _worker = thread;
            thread.Start();
            Publish();
            return true;
        }

        internal void Disarm()
        {
            Thread thread;
            lock (_gate)
            {
                if (!_armed && _worker == null)
                {
                    // Already stopped: still make sure no stale fixed heartbeat file remains.
                    InvalidateHeartbeat();
                    return;
                }
                _stopRequested = true;
                thread = _worker;
            }
            if (thread != null && thread != Thread.CurrentThread)
            {
                try { thread.Join(_timings.JoinTimeoutMs); } catch (Exception) { }
            }
            lock (_gate)
            {
                _armed = false;
                _worker = null;
                _pendingConfirm = false;
                _pendingDeny = false;
                _pendingCancel = false;
                _pendingOfferDecision = null;
                _latest = BuildSnapshotLocked();
                _lastPublishedKey = null;
            }
            InvalidateHeartbeat();
            Publish();
        }

        public void Dispose()
        {
            if (_disposed) return;
            try { Disarm(); } catch (Exception) { }
            lock (_gate) { _disposed = true; }
            try { _evidence.Dispose(); } catch (Exception) { }
            try { _native.Dispose(); } catch (Exception) { }
        }

        // ------------------------------ UI actions ------------------------------

        internal void ConfirmSession()
        {
            lock (_gate)
            {
                Session s = _session;
                if (_armed && s != null && !s.Terminal && s.Phase == DirectLabPhase.AwaitingConfirmation && !s.Confirmed) _pendingConfirm = true;
            }
        }

        internal void DenySession()
        {
            lock (_gate)
            {
                Session s = _session;
                if (_armed && s != null && !s.Terminal && s.Phase == DirectLabPhase.AwaitingConfirmation && !s.Confirmed) _pendingDeny = true;
            }
        }

        internal void AcceptOffer(long token)
        {
            lock (_gate)
            {
                Session s = _session;
                if (_armed && s != null && !s.Terminal && s.Phase == DirectLabPhase.OfferPending
                    && s.PendingOffer != null && s.PendingOffer.Token == token && _pendingOfferDecision == null)
                    _pendingOfferDecision = new OfferDecision(token, true);
            }
        }

        internal void DeclineOffer(long token)
        {
            lock (_gate)
            {
                Session s = _session;
                if (_armed && s != null && !s.Terminal && s.Phase == DirectLabPhase.OfferPending
                    && s.PendingOffer != null && s.PendingOffer.Token == token && _pendingOfferDecision == null)
                    _pendingOfferDecision = new OfferDecision(token, false);
            }
        }

        internal void CancelSession()
        {
            lock (_gate)
            {
                Session s = _session;
                if (_armed && s != null && !s.Terminal) _pendingCancel = true;
            }
        }

        // ------------------------------ Worker ------------------------------

        private long Now()
        {
            return _clock.ElapsedMilliseconds;
        }

        private void WorkerMain()
        {
            try
            {
                while (true)
                {
                    lock (_gate) { if (_stopRequested) break; }
                    // The heartbeat is published only from this background worker loop, never
                    // from the UI thread, and is bounded to <=100 ms while armed.
                    long tickMs = DirectLabClock.NowMs();
                    bool stalled = _heartbeatAttempted && tickMs - _lastHeartbeatAttemptTickMs >= DirectLabWorkerHeartbeat.MaxAgeMs;
                    bool due = !_heartbeatAttempted || tickMs - _lastHeartbeatAttemptTickMs >= DirectLabWorkerHeartbeat.WriteIntervalMs || stalled;
                    if (due)
                    {
                        bool written = WriteHeartbeat(tickMs);
                        _lastHeartbeatAttemptTickMs = tickMs;
                        _heartbeatAttempted = true;
                        if (written) _lastHeartbeatSuccessTickMs = tickMs;
                        bool fresh = _lastHeartbeatSuccessTickMs > 0 && tickMs - _lastHeartbeatSuccessTickMs < DirectLabWorkerHeartbeat.MaxAgeMs;
                        if (stalled)
                        {
                            try { FailActive("heartbeat_stalled"); } catch (Exception) { }
                        }
                        else if (!fresh)
                        {
                            // Never fail on a single transient write collision while the last
                            // published heartbeat is still fresh; only a stale/missing heartbeat fails closed.
                            try { FailActive("heartbeat_unavailable"); } catch (Exception) { }
                        }
                    }
                    try { Tick(); }
                    catch (Exception) { try { FailActive("worker_error"); } catch (Exception) { } }
                    int sleepMs = Math.Max(1, Math.Min(_timings.WorkerTickMs, DirectLabWorkerHeartbeat.MaxLoopSleepMs));
                    Thread.Sleep(sleepMs);
                }
            }
            finally
            {
                try
                {
                    Session session = _session;
                    if (session != null && !session.Terminal) FailActive("disarmed");
                    lock (_gate) { _pendingOfferDecision = null; }
                    Publish();
                }
                catch (Exception) { }
                InvalidateHeartbeat();
            }
        }

        private bool WriteHeartbeat(long tickMs)
        {
            try
            {
                long seq = Interlocked.Increment(ref _heartbeatSequence);
                byte[] payload = DirectLabWorkerHeartbeat.BuildPayload(_workerProcessId, seq, tickMs);
                AtomicFile.WriteAllBytesAtomicFast(DirectLabPaths.WorkerPath(_appDataRoot), payload);
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private void InvalidateHeartbeat()
        {
            try { File.Delete(DirectLabPaths.WorkerPath(_appDataRoot)); }
            catch (Exception) { }
            try
            {
                string directory = DirectLabPaths.BridgeDirectory(_appDataRoot);
                if (!Directory.Exists(directory)) return;
                foreach (string temp in Directory.GetFiles(directory, DirectLabPaths.WorkerFileName + ".tmp-*"))
                {
                    try { File.Delete(temp); } catch (Exception) { }
                }
            }
            catch (Exception) { }
        }

        private void Tick()
        {
            ConsumeRequest();
            ProcessUserDecisions();
            MaintainSession();
            Publish();
        }

        private void ConsumeRequest()
        {
            string requestPath = DirectLabPaths.RequestPath(_appDataRoot);
            string claimedPath = DirectLabPaths.ClaimedPath(_appDataRoot);
            if (!File.Exists(requestPath)) return;
            try
            {
                if (File.Exists(claimedPath))
                {
                    try { File.Delete(claimedPath); }
                    catch (Exception) { return; }
                }
                File.Move(requestPath, claimedPath);
            }
            catch (IOException) { return; }
            catch (UnauthorizedAccessException) { return; }

            byte[] data = null;
            try
            {
                using (FileStream stream = new FileStream(claimedPath, FileMode.Open, FileAccess.Read, FileShare.None))
                {
                    if (stream.Length > 0 && stream.Length <= DirectLabRequestParser.MaxRequestBytes)
                    {
                        byte[] buffer = new byte[(int)stream.Length];
                        int read = 0;
                        while (read < buffer.Length)
                        {
                            int count = stream.Read(buffer, read, buffer.Length - read);
                            if (count <= 0) break;
                            read += count;
                        }
                        if (read == buffer.Length) data = buffer;
                    }
                }
            }
            catch (Exception) { data = null; }
            finally { try { File.Delete(claimedPath); } catch (Exception) { } }

            if (data == null) { Ignore("unreadable_or_oversize_request"); return; }
            DirectLabRequest request;
            string error;
            if (!DirectLabRequestParser.TryParse(data, DirectLabClock.NowMs(), out request, out error))
            {
                Ignore(error ?? "invalid_request");
                return;
            }
            switch (request.Op)
            {
                case "open": HandleOpen(request); break;
                case "start": HandleStart(request); break;
                case "renew": HandleRenew(request); break;
                case "cancel": HandleCancel(request); break;
                case "close": HandleClose(request); break;
                default: Ignore("invalid_op"); break;
            }
        }

        private void Ignore(string reason)
        {
            _ignoredCount++;
            _lastIgnored = reason;
        }

        private static bool ImmutableMatches(Session s, DirectLabRequest r)
        {
            // The mode and the full selection binding are immutable for the whole session:
            // a selected session can never be continued as the generated fixture and vice versa.
            return string.Equals(r.Session, s.Id, StringComparison.Ordinal) && r.Send == s.Send
                && string.Equals(r.LocalIp, s.LocalIp, StringComparison.Ordinal)
                && string.Equals(r.PeerIp, s.PeerIp, StringComparison.Ordinal)
                && r.Port == s.Port && r.Bytes == s.Bytes
                && r.Selected == s.Selected
                && string.Equals(r.NameHex, s.NameHex, StringComparison.Ordinal)
                && string.Equals(r.Sha256, s.Sha256, StringComparison.Ordinal);
        }

        private static long EffectiveAge(DirectLabRequest r, long nowMs)
        {
            if (r.IssuedMs > nowMs) return long.MaxValue;
            long elapsed = nowMs - r.IssuedMs;
            long age = r.AgeMs + elapsed;
            if (age < r.AgeMs) return long.MaxValue;
            return age;
        }

        private Session CreateSession(DirectLabRequest r, string localPin)
        {
            return new Session
            {
                Id = r.Session,
                Seq = r.Seq,
                Send = r.Send,
                LocalIp = r.LocalIp,
                PeerIp = r.PeerIp,
                Port = r.Port,
                Bytes = r.Bytes,
                Selected = r.Selected,
                NameHex = r.NameHex,
                OriginalName = r.OriginalName,
                Sha256 = r.Sha256,
                LocalPin = localPin ?? string.Empty,
                LastAndroidSeq = r.AndroidSeq,
                LastWindowsSeq = r.WindowsSeq,
                LastAcceptedAtMs = Now(),
                Phase = DirectLabPhase.AwaitingConfirmation
            };
        }

        private void HandleOpen(DirectLabRequest request)
        {
            if (!request.Fresh) { Ignore(request.FutureIssued ? "future_request" : "stale_request"); return; }
            Session current = _session;
            if (current != null && !current.Terminal)
            {
                if (!current.Started && string.Equals(current.Id, request.Session, StringComparison.Ordinal)
                    && ImmutableMatches(current, request) && request.Seq > current.Seq)
                {
                    current.Seq = request.Seq;
                    current.LastAcceptedAtMs = Now();
                    current.LastAndroidSeq = request.AndroidSeq;
                    current.LastWindowsSeq = request.WindowsSeq;
                    WriteStatus(current, current.Result);
                    return;
                }
                Ignore("session_busy_or_mismatch");
                return;
            }
            if (_retiredSessions.Contains(request.Session)) { Ignore("session_retired"); return; }
            if (DirectLabGeneratedFile.SessionDirectoryExists(_appDataRoot, request.Session)) { Ignore("session_directory_exists"); return; }

            // A selected send requires a locally staged, hash-verified snapshot that matches
            // the IPC binding exactly. The selection is consumed once here; the staged snapshot
            // remains private until the user confirms and the session artifact is created.
            string stagedSnapshot = null;
            if (request.Selected && request.Send)
            {
                string selectionError;
                if (!DirectLabSelectionStore.TryConsumeForSend(_appDataRoot, request.NameHex, request.Sha256, request.Bytes, out stagedSnapshot, out selectionError))
                {
                    Ignore(selectionError ?? "selection_required");
                    return;
                }
            }

            string command, error;
            if (!DirectLabCommands.TryOpen(request.Session, out command, out error))
            {
                CleanupConsumedSelection(stagedSnapshot);
                Ignore("command_" + error);
                return;
            }
            string response;
            if (!Execute(command, out response, out error))
            {
                CleanupConsumedSelection(stagedSnapshot);
                Session failed = CreateSession(request, null);
                failed.Terminal = true;
                failed.Phase = DirectLabPhase.Error;
                failed.Result = "error open_failed";
                failed.ErrorDetail = "open_failed";
                failed.NativeError = error;
                _retiredSessions.Add(request.Session);
                _session = failed;
                WriteStatus(failed, failed.Result);
                return;
            }
            string pin = response.StartsWith("pin ", StringComparison.Ordinal) ? response.Substring(4) : null;
            if (!DirectLabText.IsLowerHex(pin, DirectLabText.PinHexLength))
            {
                Session failed = CreateSession(request, null);
                failed.Terminal = true;
                failed.Phase = DirectLabPhase.Error;
                failed.Result = "error open_failed";
                failed.ErrorDetail = "open_bad_pin";
                failed.NativeError = "bad_open_response";
                CleanupConsumedSelection(stagedSnapshot);
                TryNativeClose(failed);
                _retiredSessions.Add(request.Session);
                _session = failed;
                WriteStatus(failed, failed.Result);
                return;
            }
            Session session = CreateSession(request, pin);
            session.StagedSnapshotPath = stagedSnapshot;
            session.Result = "pending";
            _session = session;
            WriteStatus(session, "pending");
        }

        private void HandleStart(DirectLabRequest request)
        {
            if (!request.Fresh) { Ignore(request.FutureIssued ? "future_request" : "stale_request"); return; }
            Session s = _session;
            if (s == null || !string.Equals(s.Id, request.Session, StringComparison.Ordinal)) { Ignore("unknown_session"); return; }
            if (s.Terminal) { Ignore("session_terminal"); return; }
            if (s.Started) { Ignore("already_started"); return; }
            if (!s.Confirmed) { Ignore("not_confirmed"); return; }
            if (!ImmutableMatches(s, request)) { Ignore("session_mismatch"); return; }
            if (request.Seq <= s.Seq) { Ignore("stale_seq"); return; }
            if (request.AndroidSeq <= s.LastAndroidSeq || request.WindowsSeq <= s.LastWindowsSeq) { Ignore("stale_samples"); return; }
            if (s.PeerPin.Length != 0 && !string.Equals(s.PeerPin, request.PeerPin, StringComparison.Ordinal)) { Ignore("peer_pin_mismatch"); return; }

            long nowMs = DirectLabClock.NowMs();
            long age = EffectiveAge(request, nowMs);
            if (age < 0 || age >= DirectLabText.RequestMaxAgeMs || request.IssuedMs > nowMs) { Ignore("stale_request"); return; }

            DirectEvidenceSample sample = TakeEvidence(s.LocalIp, s.PeerIp);
            if (sample == null || !sample.Healthy || sample.DurationMs > _timings.EvidenceMaxAgeMs || sample.Sequence <= s.LastEvidenceSequence)
            {
                s.Seq = request.Seq;
                FailActive(sample == null ? "evidence_error" : (sample.Healthy ? "evidence_stale" : sample.Reason));
                return;
            }
            nowMs = DirectLabClock.NowMs();
            age = EffectiveAge(request, nowMs);
            if (age < 0 || age >= DirectLabText.RequestMaxAgeMs || request.IssuedMs > nowMs) { Ignore("stale_request"); return; }

            string artifact = s.Send
                ? (s.Selected ? DirectLabSelectionPaths.SessionSendPath(_appDataRoot, s.Id, s.OriginalName) : DirectLabGeneratedFile.SendFilePath(_appDataRoot, s.Id))
                : DirectLabGeneratedFile.ReceiveDirectoryPath(_appDataRoot, s.Id);
            if (!ArtifactReady(s, artifact))
            {
                s.Seq = request.Seq;
                FailActive("artifact_missing");
                return;
            }

            string command, error, response;
            if (!DirectLabCommands.TryStart(s.Id, s.Send, s.LocalIp, s.PeerIp, s.Port, request.PeerPin, s.Bytes, artifact,
                request.AndroidSeq, request.WindowsSeq, age, request.Flags, s.Selected ? s.NameHex : null, s.Selected ? s.Sha256 : null,
                out command, out error))
            {
                s.Seq = request.Seq;
                FailActive("start_rejected");
                return;
            }
            if (!Execute(command, out response, out error) || response != "ok")
            {
                s.Seq = request.Seq;
                s.NativeError = error ?? (response == null ? "bad_response" : "unexpected_response");
                FailActive("start_failed");
                return;
            }
            s.PeerPin = request.PeerPin;
            s.Started = true;
            s.Seq = request.Seq;
            s.LastAndroidSeq = request.AndroidSeq;
            s.LastWindowsSeq = request.WindowsSeq;
            s.LastAcceptedAtMs = Now();
            s.HeartbeatDeadlineMs = Now() + _timings.ActiveHeartbeatMs;
            s.LastEvidence = sample;
            s.LastEvidenceSequence = sample.Sequence;
            s.LastEvidenceAtMs = Now();
            s.LastStatusOkMs = Now();
            s.Phase = DirectLabPhase.Starting;
            s.Result = "starting";
            WriteStatus(s, s.Result);
            ApplyStatusPoll(true);
            EnsureStatusWritten(s);
        }

        private bool ArtifactReady(Session s, string artifact)
        {
            if (string.IsNullOrEmpty(artifact)) return false;
            try
            {
                if (s.Send)
                {
                    if (!File.Exists(artifact)) return false;
                    if (new FileInfo(artifact).Length != s.Bytes) return false;
                    if (s.Selected)
                    {
                        string verifyError;
                        if (!DirectLabSelectionStore.TryVerifyFile(artifact, s.Bytes, s.Sha256, out verifyError)) return false;
                    }
                    return true;
                }
                if (!Directory.Exists(artifact)) return false;
                return Directory.GetFileSystemEntries(artifact).Length == 0;
            }
            catch (Exception) { return false; }
        }

        private void HandleRenew(DirectLabRequest request)
        {
            if (!request.Fresh) { Ignore(request.FutureIssued ? "future_request" : "stale_request"); return; }
            Session s = _session;
            if (s == null || !string.Equals(s.Id, request.Session, StringComparison.Ordinal)) { Ignore("unknown_session"); return; }
            if (s.Terminal) { Ignore("session_terminal"); return; }
            if (!ImmutableMatches(s, request)) { Ignore("session_mismatch"); return; }
            if (request.PeerPin.Length != 0 && s.PeerPin.Length != 0 && !string.Equals(s.PeerPin, request.PeerPin, StringComparison.Ordinal))
            { Ignore("peer_pin_mismatch"); return; }
            if (request.Seq <= s.Seq) { Ignore("stale_seq"); return; }
            if (request.AndroidSeq <= s.LastAndroidSeq || request.WindowsSeq <= s.LastWindowsSeq) { Ignore("stale_samples"); return; }

            if (!s.Started)
            {
                if (s.PeerPin.Length == 0 && request.PeerPin.Length != 0) s.PeerPin = request.PeerPin;
                s.Seq = request.Seq;
                s.LastAndroidSeq = request.AndroidSeq;
                s.LastWindowsSeq = request.WindowsSeq;
                s.LastAcceptedAtMs = Now();
                WriteStatus(s, s.Result);
                return;
            }

            long nowMs = DirectLabClock.NowMs();
            long age = EffectiveAge(request, nowMs);
            if (age < 0 || age >= DirectLabText.RequestMaxAgeMs || request.IssuedMs > nowMs) { Ignore("stale_request"); return; }

            DirectEvidenceSample sample = TakeEvidence(s.LocalIp, s.PeerIp);
            if (sample == null || !sample.Healthy || sample.DurationMs > _timings.EvidenceMaxAgeMs || sample.Sequence <= s.LastEvidenceSequence)
            {
                s.Seq = request.Seq;
                FailActive(sample == null ? "evidence_error" : (sample.Healthy ? "evidence_stale" : sample.Reason));
                return;
            }
            nowMs = DirectLabClock.NowMs();
            age = EffectiveAge(request, nowMs);
            if (age < 0 || age >= DirectLabText.RequestMaxAgeMs || request.IssuedMs > nowMs) { Ignore("stale_request"); return; }

            string command, error, response;
            if (!DirectLabCommands.TryRenew(s.Id, request.AndroidSeq, request.WindowsSeq, age, request.Flags, out command, out error))
            {
                s.Seq = request.Seq;
                FailActive("renew_rejected");
                return;
            }
            if (!Execute(command, out response, out error) || response != "ok")
            {
                s.Seq = request.Seq;
                s.NativeError = error ?? (response == null ? "bad_response" : "unexpected_response");
                // The native session may have just completed; report its actual terminal
                // status (with independent verification) instead of masking it.
                string statusCommand, statusError, statusResponse;
                if (DirectLabCommands.TryStatus(s.Id, out statusCommand, out statusError)
                    && Execute(statusCommand, out statusResponse, out statusError))
                {
                    DirectLabNativeStatus terminal;
                    string parseError;
                    if (DirectLabStatusParser.TryParse(statusResponse, out terminal, out parseError)
                        && (terminal.Kind == DirectLabNativeStatusKind.Done || terminal.Kind == DirectLabNativeStatusKind.Error || terminal.Kind == DirectLabNativeStatusKind.Idle))
                    {
                        ApplyStatus(s, terminal);
                        return;
                    }
                }
                FailActive("renew_failed");
                return;
            }
            s.Seq = request.Seq;
            s.LastAndroidSeq = request.AndroidSeq;
            s.LastWindowsSeq = request.WindowsSeq;
            s.LastAcceptedAtMs = Now();
            s.HeartbeatDeadlineMs = Now() + _timings.ActiveHeartbeatMs;
            s.LastEvidence = sample;
            s.LastEvidenceSequence = sample.Sequence;
            s.LastEvidenceAtMs = Now();
            ApplyStatusPoll(true);
            EnsureStatusWritten(s);
        }

        private void HandleCancel(DirectLabRequest request)
        {
            Session s = _session;
            if (s == null || !string.Equals(s.Id, request.Session, StringComparison.Ordinal)) { Ignore("unknown_session"); return; }
            if (!ImmutableMatches(s, request)) { Ignore("session_mismatch"); return; }
            if (request.PeerPin.Length != 0 && s.PeerPin.Length != 0 && !string.Equals(s.PeerPin, request.PeerPin, StringComparison.Ordinal))
            { Ignore("peer_pin_mismatch"); return; }
            if (s.Terminal) { Ignore("session_terminal"); return; }
            if (request.Seq > s.Seq) s.Seq = request.Seq;
            FailActive("cancelled");
        }

        private void HandleClose(DirectLabRequest request)
        {
            Session s = _session;
            if (s == null || !string.Equals(s.Id, request.Session, StringComparison.Ordinal)) { Ignore("unknown_session"); return; }
            if (!ImmutableMatches(s, request)) { Ignore("session_mismatch"); return; }
            if (request.PeerPin.Length != 0 && s.PeerPin.Length != 0 && !string.Equals(s.PeerPin, request.PeerPin, StringComparison.Ordinal))
            { Ignore("peer_pin_mismatch"); return; }
            if (s.Terminal)
            {
                // Terminal close: only a strictly newer matching seq may acknowledge "ok",
                // and only after a verified native close (now or previously verified).
                if (request.Seq <= s.Seq) { Ignore("stale_seq"); return; }
                s.Seq = request.Seq;
                if (!TryNativeClose(s))
                {
                    // Never swallow a native close failure and never acknowledge "ok" for it.
                    s.Result = "error close_failed";
                    WriteStatus(s, s.Result);
                    return;
                }
                s.Result = "ok";
                WriteStatus(s, "ok");
                return;
            }
            if (request.Seq > s.Seq) s.Seq = request.Seq;
            CloseSessionNative(s);
            s.Terminal = true;
            s.Verified = false;
            s.PendingOffer = null;
            s.Phase = DirectLabPhase.Closed;
            s.Result = "idle";
            _retiredSessions.Add(s.Id);
            CleanupSessionStaging(s);
            WriteStatus(s, s.Result);
        }

        private void ProcessUserDecisions()
        {
            bool confirm, deny, cancel;
            OfferDecision offer;
            lock (_gate)
            {
                confirm = _pendingConfirm;
                deny = _pendingDeny;
                cancel = _pendingCancel;
                offer = _pendingOfferDecision;
                _pendingConfirm = false;
                _pendingDeny = false;
                _pendingCancel = false;
                _pendingOfferDecision = null;
            }
            Session s = _session;
            if (cancel && s != null && !s.Terminal)
            {
                FailActive("user_cancelled");
                return;
            }
            if (s == null || s.Terminal) return;

            if ((confirm || deny) && s.Phase == DirectLabPhase.AwaitingConfirmation && !s.Confirmed)
            {
                if (deny)
                {
                    FailActive("denied");
                    return;
                }
                string path, sha, error;
                bool ok;
                if (s.Send)
                {
                    if (s.Selected)
                    {
                        ok = DirectLabSelectionStore.TryCreateSendArtifactFromSnapshot(_appDataRoot, s.Id, s.OriginalName, s.Bytes, s.Sha256,
                            s.StagedSnapshotPath, out path, out sha, out error);
                        s.ArtifactPath = path;
                        s.GeneratedSha256 = sha;
                        if (ok && s.StagedSnapshotPath != null)
                        {
                            DirectLabSelectionStore.DeleteStagedSnapshot(_appDataRoot, s.StagedSnapshotPath);
                            s.StagedSnapshotPath = null;
                        }
                    }
                    else
                    {
                        ok = DirectLabGeneratedFile.TryWriteSendArtifact(_appDataRoot, s.Id, s.Bytes, out path, out sha, out error);
                        s.ArtifactPath = path;
                        s.GeneratedSha256 = sha;
                    }
                }
                else
                {
                    ok = DirectLabGeneratedFile.TryCreateReceiveDirectory(_appDataRoot, s.Id, out path, out error);
                    s.ArtifactPath = path;
                }
                if (!ok)
                {
                    s.NativeError = error;
                    FailActive("artifact_failed");
                    return;
                }
                s.Confirmed = true;
                s.Phase = DirectLabPhase.Confirmed;
                s.Result = "pin " + s.LocalPin;
                s.LastAcceptedAtMs = Now();
                WriteStatus(s, s.Result);
                return;
            }

            if (offer != null && s.Phase == DirectLabPhase.OfferPending && s.PendingOffer != null && s.PendingOffer.Token == offer.Token)
            {
                PendingOffer pending = s.PendingOffer;
                string command, error;
                string response = null;
                if (offer.Accept)
                {
                    if (!DirectLabCommands.TryAccept(s.Id, out command, out error)
                        || !Execute(command, out response, out error) || response != "ok")
                    {
                        s.NativeError = error ?? (response == null ? "bad_response" : "unexpected_response");
                        FailActive("accept_failed");
                        return;
                    }
                    s.AcceptedOfferSignature = pending.Signature;
                    s.PendingOffer = null;
                    s.Phase = DirectLabPhase.Accepted;
                }
                else
                {
                    if (!DirectLabCommands.TryDecline(s.Id, out command, out error)
                        || !Execute(command, out response, out error) || response != "ok")
                    {
                        s.NativeError = error ?? (response == null ? "bad_response" : "unexpected_response");
                        FailActive("decline_failed");
                        return;
                    }
                    s.AcceptedOfferSignature = pending.Signature;
                    s.DeclineInProgress = true;
                    s.DeclineDeadlineMs = Now() + _timings.CancelGraceMs;
                    s.PendingOffer = null;
                    s.Phase = DirectLabPhase.Declining;
                }
            }
        }

        private void MaintainSession()
        {
            Session s = _session;
            if (s == null || s.Terminal) return;
            long now = Now();
            if (!s.Started)
            {
                if (s.Phase == DirectLabPhase.AwaitingConfirmation && now - s.LastAcceptedAtMs >= _timings.ConfirmTimeoutMs)
                    FailActive("approval_timeout");
                else if (s.Phase == DirectLabPhase.Confirmed && now - s.LastAcceptedAtMs >= _timings.StartTimeoutMs)
                    FailActive("start_timeout");
                return;
            }
            if (s.Phase == DirectLabPhase.Declining)
            {
                ApplyStatusPoll(true);
                s = _session;
                if (s == null || s.Terminal) return;
                if (Now() >= s.DeclineDeadlineMs) FailActive("declined");
                return;
            }
            if (now >= s.HeartbeatDeadlineMs) { FailActive("inactivity"); return; }
            if (s.LastEvidenceAtMs > 0 && now - s.LastEvidenceAtMs > _timings.EvidenceMaxAgeMs) { FailActive("evidence_stale"); return; }
            if (now - s.LastEvidenceAtMs >= _timings.EvidenceIntervalMs)
            {
                DirectEvidenceSample sample = TakeEvidence(s.LocalIp, s.PeerIp);
                if (sample == null || !sample.Healthy || sample.DurationMs > _timings.EvidenceMaxAgeMs || sample.Sequence <= s.LastEvidenceSequence)
                {
                    FailActive(sample == null ? "evidence_error" : (sample.Healthy ? "evidence_stale" : sample.Reason));
                    return;
                }
                s.LastEvidence = sample;
                s.LastEvidenceSequence = sample.Sequence;
                s.LastEvidenceAtMs = Now();
            }
            ApplyStatusPoll(false);
            if (_session == s && !s.Terminal && Now() - s.LastStatusOkMs > _timings.StatusLostMs) FailActive("status_lost");
        }

        private DirectEvidenceSample TakeEvidence(string localIp, string peerIp)
        {
            try { return _evidence.Sample(localIp, peerIp); }
            catch (Exception) { return new DirectEvidenceSample { Reason = "evidence_error", Sequence = 0 }; }
        }

        private void ApplyStatusPoll(bool force)
        {
            Session s = _session;
            if (s == null || s.Terminal || !s.Started) return;
            long now = Now();
            if (!force && now - s.LastStatusPollMs < _timings.StatusPollMs) return;
            s.LastStatusPollMs = now;
            string command, error, response;
            if (!DirectLabCommands.TryStatus(s.Id, out command, out error)) return;
            if (!Execute(command, out response, out error))
            {
                s.NativeError = error;
                if (now - s.LastStatusOkMs > _timings.StatusLostMs) FailActive("status_lost");
                return;
            }
            DirectLabNativeStatus status;
            if (!DirectLabStatusParser.TryParse(response, out status, out error))
            {
                FailActive("status_invalid");
                return;
            }
            s.LastStatusOkMs = now;
            ApplyStatus(s, status);
        }

        private DirectLabTiming TryQueryTiming(Session s, long overallNs)
        {
            string command, error, response;
            if (!DirectLabCommands.TryTiming(s.Id, out command, out error)) return null;
            if (!Execute(command, out response, out error)) return null;
            DirectLabTiming timing;
            if (!DirectLabTimingParser.TryParse(response, out timing, out error)) return null;
            if (!timing.IsValidFor(overallNs)) return null;
            return timing;
        }

        private void ApplyStatus(Session s, DirectLabNativeStatus status)
        {
            s.LastNativeRaw = status.Raw;
            switch (status.Kind)
            {
                case DirectLabNativeStatusKind.Idle:
                    s.Terminal = true;
                    s.Verified = false;
                    s.PendingOffer = null;
                    s.Phase = s.DeclineInProgress ? DirectLabPhase.Declined : DirectLabPhase.Error;
                    s.Result = "idle";
                    s.ErrorDetail = s.DeclineInProgress ? "declined" : "session_lost";
                    _retiredSessions.Add(s.Id);
                    CleanupSessionStaging(s);
                    TryNativeClose(s);
                    WriteStatus(s, s.Result);
                    return;
                case DirectLabNativeStatusKind.Starting:
                    s.Phase = DirectLabPhase.Starting;
                    s.PendingOffer = null;
                    s.Result = status.Raw;
                    WriteStatus(s, s.Result);
                    return;
                case DirectLabNativeStatusKind.Listening:
                    s.Phase = DirectLabPhase.Listening;
                    s.PendingOffer = null;
                    s.Result = status.Raw;
                    WriteStatus(s, s.Result);
                    return;
                case DirectLabNativeStatusKind.Offer:
                    {
                        string signature = status.OfferName + "|" + status.OfferBytes.ToString(CultureInfo.InvariantCulture);
                        // Selected mode requires the exact original basename that was bound at open;
                        // generated mode keeps the direct-test.bin fixture offer.
                        string expectedOfferName = s.Selected ? s.OriginalName : DirectLabGeneratedFile.FileName;
                        if (s.Send || !string.Equals(status.OfferName, expectedOfferName, StringComparison.Ordinal) || status.OfferBytes != s.Bytes)
                        {
                            // A mismatched offer is never shown for approval and is never accepted
                            // or declined on the user's behalf; it is cancelled and closed.
                            FailActive("offer_mismatch");
                            return;
                        }
                        if (s.DeclineInProgress)
                        {
                            s.Phase = DirectLabPhase.Declining;
                            s.Result = status.Raw;
                            WriteStatus(s, s.Result);
                            return;
                        }
                        if (s.AcceptedOfferSignature != null && s.AcceptedOfferSignature == signature)
                        {
                            s.Phase = DirectLabPhase.Accepted;
                            s.Result = status.Raw;
                            WriteStatus(s, s.Result);
                            return;
                        }
                        if (s.PendingOffer == null || s.PendingOffer.Signature != signature)
                        {
                            s.PendingOffer = new PendingOffer { Token = ++_offerTokenCounter, Name = status.OfferName, Bytes = status.OfferBytes, Signature = signature };
                        }
                        s.Phase = DirectLabPhase.OfferPending;
                        s.Result = status.Raw;
                        WriteStatus(s, s.Result);
                        return;
                    }
                case DirectLabNativeStatusKind.Progress:
                    {
                        if (status.ProgressTotal != s.Bytes || status.ProgressDone < s.LastDone || status.ProgressDone > status.ProgressTotal)
                        {
                            FailActive("progress_mismatch");
                            return;
                        }
                        s.LastDone = status.ProgressDone;
                        s.PendingOffer = null;
                        s.Phase = DirectLabPhase.Transferring;
                        s.Result = status.Raw;
                        WriteStatus(s, s.Result);
                        return;
                    }
                case DirectLabNativeStatusKind.Done:
                    {
                        if (status.DoneBytes != s.Bytes)
                        {
                            FailActive("verification_failed");
                            return;
                        }
                        if (s.Selected && !string.Equals(status.Sha256Hex, s.Sha256, StringComparison.Ordinal))
                        {
                            // Selected mode verifies against the SHA-256 bound at open, never
                            // against whatever hash the native done status happens to carry.
                            s.NativeError = "done_hash_mismatch";
                            FailActive("verification_failed");
                            return;
                        }
                        string verifyError;
                        bool ok;
                        if (s.Selected)
                        {
                            ok = s.Send
                                ? DirectLabSelectionStore.TryVerifySendArtifact(_appDataRoot, s.Id, s.OriginalName, s.Bytes, s.Sha256, out verifyError)
                                : DirectLabSelectionStore.TryVerifyReceivedArtifact(_appDataRoot, s.Id, s.OriginalName, s.Bytes, s.Sha256, out verifyError);
                        }
                        else
                        {
                            ok = s.Send
                                ? DirectLabGeneratedFile.TryVerifySendArtifact(_appDataRoot, s.Id, s.Bytes, status.Sha256Hex, out verifyError)
                                : DirectLabGeneratedFile.TryVerifyReceivedArtifact(_appDataRoot, s.Id, s.Bytes, status.Sha256Hex, out verifyError);
                        }
                        if (!ok)
                        {
                            s.NativeError = verifyError;
                            FailActive("verification_failed");
                            return;
                        }
                        s.Verified = true;
                        s.DoneBytes = status.DoneBytes;
                        s.ElapsedNs = status.ElapsedNs;
                        s.Sha256Hex = status.Sha256Hex;
                        s.ReceiptHex = status.ReceiptHex;
                        s.ReceiptText = status.ReceiptText;
                        s.PendingOffer = null;
                        s.LastDone = status.DoneBytes;
                        s.Terminal = true;
                        s.Phase = DirectLabPhase.Verified;
                        s.Result = status.Raw;
                        s.TimingAvailable = false;
                        if (!s.Send)
                        {
                            // Optional receiver-only timing query after independent verification and
                            // before close. Absent, unsupported or invalid replies leave the verified
                            // result unchanged with no timing shown.
                            DirectLabTiming timing = TryQueryTiming(s, status.ElapsedNs);
                            if (timing != null)
                            {
                                s.TimingAvailable = true;
                                s.TimingPayloadNs = timing.PayloadNs;
                                s.TimingVerifiedNs = timing.VerifiedNs;
                                s.TimingPayloadMBps = DirectLabTiming.DecimalMegabytesPerSecond(s.Bytes, timing.PayloadNs);
                                s.TimingVerifiedMBps = DirectLabTiming.DecimalMegabytesPerSecond(s.Bytes, timing.VerifiedNs);
                            }
                        }
                        _retiredSessions.Add(s.Id);
                        CleanupSessionStaging(s);
                        TryNativeClose(s);
                        WriteStatus(s, s.Result);
                        return;
                    }
                case DirectLabNativeStatusKind.Error:
                    s.Terminal = true;
                    s.Verified = false;
                    s.PendingOffer = null;
                    s.Phase = s.DeclineInProgress ? DirectLabPhase.Declined : DirectLabPhase.Error;
                    s.Result = status.Raw;
                    s.ErrorDetail = status.ErrorCode;
                    _retiredSessions.Add(s.Id);
                    CleanupSessionStaging(s);
                    TryNativeClose(s);
                    WriteStatus(s, s.Result);
                    return;
            }
        }

        private void FailActive(string reason)
        {
            Session s = _session;
            if (s == null || s.Terminal) return;
            s.Terminal = true;
            s.Verified = false;
            s.PendingOffer = null;
            s.Result = "error " + reason;
            s.ErrorDetail = reason;
            if (reason == "cancelled" || reason == "user_cancelled") s.Phase = DirectLabPhase.Cancelled;
            else if (reason == "declined" || reason == "denied") s.Phase = DirectLabPhase.Declined;
            else s.Phase = DirectLabPhase.Error;
            CleanupSessionStaging(s);
            if (s.Started)
            {
                string command, error, response;
                if (DirectLabCommands.TryCancel(s.Id, out command, out error)) Execute(command, out response, out error);
            }
            TryNativeClose(s);
            _retiredSessions.Add(s.Id);
            WriteStatus(s, s.Result);
        }

        private void CleanupSessionStaging(Session s)
        {
            if (s == null || s.StagedSnapshotPath == null) return;
            DirectLabSelectionStore.DeleteStagedSnapshot(_appDataRoot, s.StagedSnapshotPath);
            s.StagedSnapshotPath = null;
        }

        private void CleanupConsumedSelection(string stagedSnapshot)
        {
            if (stagedSnapshot == null) return;
            DirectLabSelectionStore.DeleteStagedSnapshot(_appDataRoot, stagedSnapshot);
        }

        private void CloseSessionNative(Session s)
        {
            if (s.Started)
            {
                string command, error, response;
                if (DirectLabCommands.TryCancel(s.Id, out command, out error)) Execute(command, out response, out error);
            }
            TryNativeClose(s);
        }

        // A native close is verified only by the exact "ok" response from close SESSION.
        // A session already closed successfully is never closed a second time: the native
        // contract is one-shot and answers "error session" for a removed session.
        private bool TryNativeClose(Session s)
        {
            if (s == null) return false;
            if (s.NativeClosed) return true;
            string command, error, response;
            if (!DirectLabCommands.TryClose(s.Id, out command, out error))
            {
                s.NativeCloseError = error ?? "close_command_invalid";
                return false;
            }
            if (!Execute(command, out response, out error))
            {
                s.NativeCloseError = error ?? "close_failed";
                return false;
            }
            if (!string.Equals(response, "ok", StringComparison.Ordinal))
            {
                s.NativeCloseError = DescribeNativeCloseFailure(response);
                return false;
            }
            s.NativeClosed = true;
            s.NativeCloseError = null;
            return true;
        }

        private static string DescribeNativeCloseFailure(string response)
        {
            if (string.IsNullOrEmpty(response)) return "empty_response";
            StringBuilder builder = new StringBuilder(Math.Min(response.Length, 80));
            for (int i = 0; i < response.Length && builder.Length < 80; i++)
            {
                char c = response[i];
                builder.Append(c >= 0x20 && c <= 0x7E ? c : '?');
            }
            return builder.ToString();
        }

        private bool Execute(string command, out string response, out string error)
        {
            try { return _native.TryExecute(command, out response, out error); }
            catch (Exception)
            {
                response = null;
                error = "native_exception";
                return false;
            }
        }

        private void EnsureStatusWritten(Session s)
        {
            if (s == null) return;
            if (_lastStatusWrittenSession == s.Id && _lastStatusWrittenSeq == s.Seq && _lastStatusWrittenResult == s.Result) return;
            WriteStatus(s, s.Result);
        }

        private void WriteStatus(Session s, string result)
        {
            if (s == null || result == null) return;
            if (_lastStatusWrittenSession == s.Id && _lastStatusWrittenSeq == s.Seq && _lastStatusWrittenResult == result) return;
            string json = "{\"session\":\"" + s.Id + "\",\"seq\":" + s.Seq.ToString(CultureInfo.InvariantCulture)
                + ",\"result\":\"" + EscapeJson(result) + "\"}";
            try
            {
                AtomicFile.WriteAllBytesAtomic(DirectLabPaths.StatusPath(_appDataRoot), new UTF8Encoding(false).GetBytes(json));
                _lastStatusWrittenSession = s.Id;
                _lastStatusWrittenSeq = s.Seq;
                _lastStatusWrittenResult = result;
                _lastWriteError = null;
            }
            catch (Exception)
            {
                _lastWriteError = "status_write_failed";
            }
        }

        private static string EscapeJson(string value)
        {
            StringBuilder builder = new StringBuilder(value.Length + 8);
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c == '\\') builder.Append("\\\\");
                else if (c == '"') builder.Append("\\\"");
                else if (c < 0x20 || c > 0x7E) builder.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                else builder.Append(c);
            }
            return builder.ToString();
        }

        private static void TryDelete(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); }
            catch (Exception) { }
        }

        private DirectLabSnapshot BuildSnapshotLocked()
        {
            DirectLabSnapshot snapshot = new DirectLabSnapshot();
            snapshot.Armed = _armed;
            snapshot.Phase = _armed ? DirectLabPhase.Armed : DirectLabPhase.Disarmed;
            snapshot.LastIgnored = _lastIgnored;
            snapshot.IgnoredCount = _ignoredCount;
            snapshot.WriteError = _lastWriteError;
            Session s = _session;
            if (s != null)
            {
                snapshot.Phase = s.Phase;
                snapshot.StatusResult = s.Result;
                snapshot.SessionId = s.Id;
                snapshot.Send = s.Send;
                snapshot.LocalIp = s.LocalIp;
                snapshot.PeerIp = s.PeerIp;
                snapshot.Port = s.Port;
                snapshot.Bytes = s.Bytes;
                snapshot.Selected = s.Selected;
                snapshot.SelectionName = s.Selected ? s.OriginalName : null;
                snapshot.SelectionSha256 = s.Selected ? s.Sha256 : null;
                snapshot.LocalSelectionConsumed = s.Selected && s.Send;
                snapshot.CloseAcknowledged = s.Terminal && s.NativeClosed && string.Equals(s.Result, "ok", StringComparison.Ordinal);
                snapshot.LocalPin = s.LocalPin;
                snapshot.PeerPin = s.PeerPin;
                snapshot.Confirmed = s.Confirmed;
                snapshot.ProgressDone = s.LastDone;
                snapshot.ProgressTotal = s.Started ? s.Bytes : 0;
                snapshot.Verified = s.Verified;
                snapshot.ResultBytes = s.DoneBytes;
                snapshot.ElapsedNs = s.ElapsedNs;
                snapshot.Sha256 = s.Sha256Hex;
                snapshot.ReceiptText = s.ReceiptText;
                snapshot.ErrorDetail = s.ErrorDetail;
                snapshot.ArtifactPath = s.ArtifactPath;
                snapshot.NativeError = s.NativeError;
                snapshot.NativeCloseError = s.NativeCloseError;
                snapshot.NativeClosed = s.NativeClosed;
                snapshot.TimingAvailable = s.TimingAvailable;
                snapshot.TimingPayloadNs = s.TimingPayloadNs;
                snapshot.TimingVerifiedNs = s.TimingVerifiedNs;
                snapshot.TimingPayloadMBps = s.TimingPayloadMBps;
                snapshot.TimingVerifiedMBps = s.TimingVerifiedMBps;
                if (s.PendingOffer != null)
                {
                    snapshot.OfferName = s.PendingOffer.Name;
                    snapshot.OfferBytes = s.PendingOffer.Bytes;
                    snapshot.OfferToken = s.PendingOffer.Token;
                }
                if (s.LastEvidence != null)
                {
                    snapshot.EvidenceHealthy = s.LastEvidence.Healthy;
                    snapshot.EvidenceReason = s.LastEvidence.Reason;
                }
                else
                {
                    snapshot.EvidenceReason = "none";
                }
                snapshot.EvidenceAgeMs = s.LastEvidenceAtMs > 0 ? Math.Max(0, Now() - s.LastEvidenceAtMs) : 0;
            }
            else
            {
                snapshot.EvidenceReason = "none";
            }
            return snapshot;
        }

        private static string SnapshotKey(DirectLabSnapshot s)
        {
            StringBuilder builder = new StringBuilder(256);
            builder.Append(s.Armed ? '1' : '0').Append('|').Append((int)s.Phase).Append('|').Append(s.StatusResult).Append('|')
                .Append(s.SessionId).Append('|').Append(s.Send ? '1' : '0').Append('|').Append(s.LocalIp).Append('|').Append(s.PeerIp)
                .Append('|').Append(s.Port).Append('|').Append(s.Bytes).Append('|').Append(s.LocalPin).Append('|').Append(s.PeerPin)
                .Append('|').Append(s.Confirmed ? '1' : '0').Append('|').Append(s.OfferName).Append('|').Append(s.OfferBytes)
                .Append('|').Append(s.OfferToken).Append('|').Append(s.ProgressDone).Append('|').Append(s.ProgressTotal)
                .Append('|').Append(s.Verified ? '1' : '0').Append('|').Append(s.ResultBytes).Append('|').Append(s.ElapsedNs)
                .Append('|').Append(s.Sha256).Append('|').Append(s.ReceiptText).Append('|').Append(s.ErrorDetail)
                .Append('|').Append(s.LastIgnored).Append('|').Append(s.IgnoredCount).Append('|').Append(s.EvidenceHealthy ? '1' : '0')
                .Append('|').Append(s.EvidenceReason).Append('|').Append(s.ArtifactPath).Append('|').Append(s.NativeError)
                .Append('|').Append(s.NativeCloseError).Append('|').Append(s.NativeClosed ? '1' : '0')
                .Append('|').Append(s.TimingAvailable ? '1' : '0').Append('|').Append(s.TimingPayloadNs)
                .Append('|').Append(s.TimingVerifiedNs).Append('|').Append(s.TimingPayloadMBps.ToString("R", CultureInfo.InvariantCulture))
                .Append('|').Append(s.TimingVerifiedMBps.ToString("R", CultureInfo.InvariantCulture)).Append('|').Append(s.WriteError)
                .Append('|').Append(s.Selected ? '1' : '0').Append('|').Append(s.SelectionName).Append('|').Append(s.SelectionSha256)
                .Append('|').Append(s.LocalSelectionConsumed ? '1' : '0').Append('|').Append(s.CloseAcknowledged ? '1' : '0');
            return builder.ToString();
        }

        private void Publish()
        {
            DirectLabSnapshot snapshot;
            lock (_gate)
            {
                snapshot = BuildSnapshotLocked();
                _latest = snapshot;
            }
            string key = SnapshotKey(snapshot);
            if (key == _lastPublishedKey) return;
            _lastPublishedKey = key;
            Action<DirectLabSnapshot> callback = _onChanged;
            if (callback != null)
            {
                try { callback(snapshot); }
                catch (Exception) { }
            }
        }
    }
}
