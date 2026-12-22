package com.fastshare.app;

import com.fastshare.app.WifiDirectContract.Authorization;
import com.fastshare.app.WifiDirectContract.Config;
import com.fastshare.app.WifiDirectContract.MonitoringLease;
import com.fastshare.app.WifiDirectContract.Outcome;
import com.fastshare.app.WifiDirectContract.StartResult;
import com.fastshare.app.WifiDirectBridgeProtocol.Request;

import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_ADAPTER_ERROR;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_ADAPTER_REFUSED;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_ADAPTER_TIMEOUT;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_APPROVED;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_APPROVAL_DENIED;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_AWAITING_APPROVAL;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_CLEANUP_UNVERIFIED;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_CONNECTED;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_EVIDENCE_EXPIRED;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_EVIDENCE_LOST;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_EVIDENCE_TIMEOUT;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_EXPIRED;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_HOST_HEARTBEAT_LOST;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_NOT_APPROVED;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_PAUSED;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_PRESERVATION_UNSAFE;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_STARTING;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_STOPPED;
import static com.fastshare.app.WifiDirectBridgeProtocol.REASON_STOPPING;
import static com.fastshare.app.WifiDirectBridgeProtocol.STATE_CONNECTED;
import static com.fastshare.app.WifiDirectBridgeProtocol.STATE_ERROR;
import static com.fastshare.app.WifiDirectBridgeProtocol.STATE_PENDING;
import static com.fastshare.app.WifiDirectBridgeProtocol.STATE_READY;
import static com.fastshare.app.WifiDirectBridgeProtocol.STATE_STARTING;
import static com.fastshare.app.WifiDirectBridgeProtocol.STATE_STOPPED;
import static com.fastshare.app.WifiDirectBridgeProtocol.STATE_STOPPING;

import java.util.HashSet;
import java.util.Set;

/**
 * Pure-Java state machine for the v0.6B debug Wi-Fi Direct bridge. Owns the
 * single active session, strict per-session authorization/approval, monotonic
 * deadlines, atomic-inbox request semantics (parsing/validation; file I/O is
 * in WifiDirectBridgeFiles), command replay/freshness gate and idempotent
 * cleanup orchestration around one {@link Radio} (the real adapter on device).
 *
 * <p>Time is always local monotonic elapsedRealtime from the injected clock.
 * Host issued_ms is used only for freshness; every deadline is computed from
 * local receipt time and never extends without a fresh, in-time renew.
 */
final class WifiDirectBridgeCore {
    interface Clock {
        long elapsedRealtimeMs();
    }

    /**
     * Active-service evidence (armed foreground service + fresh verified
     * worker heartbeat). Runtime wiring must read the monotonic clock at the
     * liveness check itself (heartbeat.isActiveNow) rather than trusting the
     * core-captured {@code nowElapsedMs}, which may predate a concurrent worker
     * beat. Activity focus/resume is never an implementation of this interface.
     */
    interface ServiceEvidence {
        boolean isActive(long nowElapsedMs);
    }

    interface OutcomeCallback {
        void onFinished(Outcome outcome);
    }

    interface EvidenceCallback {
        void onEvidence(String session, long generation, long requestedAtMs,
                WifiDirectEvidence evidence);
    }

    /**
     * Optional join-peer approval gate. When supplied, a join configuration
     * (B1-B/B1-D) can be locally approved only if this returns true for the
     * current session id and requested peer MAC. Android GO configurations
     * never consult it. Existing pure-core tests without a gate keep their
     * original behavior; the Android lab service wires the manual discovered
     * peer selection here.
     */
    interface PeerSelectionGate {
        boolean allowJoinApproval(String sessionId, String peer);
    }

    /** Thin radio facade; Activity implements this over WifiDirectBenchAdapter. */
    interface Radio {
        StartResult start(Config config, Authorization authorization, MonitoringLease lease,
                String peer, OutcomeCallback callback);

        void refreshLease(MonitoringLease lease, long nowElapsedMs, long ttlMs);

        void cancel(String reason);

        boolean isActive();

        Outcome currentOutcome();

        void requestEvidence(String session, long generation, long requestedAtMs,
                EvidenceCallback callback);
    }

    /**
     * Optional v0.6B.1 preservation-monitor hook. Android's native monitor
     * implements this over its dedicated collector HandlerThread and
     * independent scheduled guard; null keeps the original v0.6B behavior
     * for pure core tests.
     */
    interface PreservationMonitor {
        /**
         * Gate + arm before any radio.start. Returns false (and does not arm)
         * when active-service baseline evidence is missing/unhealthy; the start
         * command is then refused without touching the radio. The host
         * deadline is the independent 500 ms active heartbeat from command
         * issuance; the establishment deadline is the fixed unextendable 30 s
         * wait for first validated connected evidence.
         */
        boolean armBeforeStart(long nowElapsedMs, long hostDeadlineMs,
                long establishmentDeadlineMs);

        /** Bounded active heartbeat deadline (issued_ms + 500 ms), never now+ttl. */
        void updateHostDeadline(long hostDeadlineMs);

        /**
         * Validated connected P2P evidence timestamp; only called once
         * membership is validated for connected state. Loss during teardown
         * is signalled via onStopping instead.
         */
        void onP2pEvidence(boolean valid, long validatedAtElapsedMs);

        /**
         * Entered teardown/stopping: stop requiring P2P membership, clear the
         * establishment deadline, keep watching infrastructure + host deadline.
         */
        void onStopping();

        /** Disarm only after terminal cleanup outcome (or refusal before radio). */
        void disarmAfterCleanup(long nowElapsedMs);
    }

    static final long STARTING_OR_CLEANUP_STOP_TIMEOUT_MS = 45_000L;
    static final long EVIDENCE_POLL_INTERVAL_MS = 300L;
    /** Independent active host heartbeat from start/renew command issuance. */
    static final long ACTIVE_HEARTBEAT_MS = 500L;
    /** Connected evidence expires 500 ms from its sample request time. */
    static final long MAX_EVIDENCE_AGE_MS = 500L;
    /** Fixed unextendable wait for first validated connected evidence after start. */
    static final long ESTABLISHMENT_TIMEOUT_MS = 30_000L;
    private static final long AUTHORIZATION_TTL_MS = 30_000L;

    private final Radio radio;
    private final Clock clock;
    private final PreservationMonitor monitor;
    private final ServiceEvidence serviceEvidence;
    private final PeerSelectionGate peerSelectionGate;
    private final Set<String> retiredSessions = new HashSet<>();

    /**
     * Service runtime evidence supplied by the owning debug lab service. It is
     * never Activity focus/resume. False means the service is stopped/inactive
     * and the bridge fails closed (stop/cleanup still handled).
     */
    private boolean active = true;
    private boolean dirty;

    private String sessionId;
    private Config config;
    private String peer;
    private String state;
    private String reason;
    private boolean cleanupVerified;
    private WifiDirectEvidence evidence = WifiDirectEvidence.unknown();
    private int lastAcceptedSeq;
    private int replySeq;
    /** Human consent/staging TTL for pending/ready only (from prepare ttl_ms). */
    private long approvalDeadlineMs;
    /** Active session host heartbeat: start/renew issued_ms + 500 ms. */
    private long heartbeatDeadlineMs;
    private boolean approved;
    private MonitoringLease lease;
    private boolean adapterStarted;
    private boolean adapterOutcomeApplied;
    private String adapterCause;
    private long stoppingSinceMs;
    private boolean everConnected;
    private long establishmentDeadlineMs;
    private long evidenceGenerationIssued;
    private long pendingEvidenceGeneration;
    private long pendingEvidenceRequestedAtMs;
    private long lastEvidenceGenerationProcessed;
    private long evidenceValidUntilMs;
    private long lastEvidenceRequestCompletedAtMs;

    WifiDirectBridgeCore(Radio radio, Clock clock) {
        this(radio, clock, null, null);
    }

    WifiDirectBridgeCore(Radio radio, Clock clock, PreservationMonitor monitor) {
        this(radio, clock, monitor, null);
    }

    WifiDirectBridgeCore(Radio radio, Clock clock, PreservationMonitor monitor,
            ServiceEvidence serviceEvidence) {
        this(radio, clock, monitor, serviceEvidence, null);
    }

    WifiDirectBridgeCore(Radio radio, Clock clock, PreservationMonitor monitor,
            ServiceEvidence serviceEvidence, PeerSelectionGate peerSelectionGate) {
        this.radio = radio;
        this.clock = clock;
        this.monitor = monitor;
        this.serviceEvidence = serviceEvidence;
        this.peerSelectionGate = peerSelectionGate;
    }

    /**
     * Android GO (B1-A/B1-C) needs no peer selection. Join configs require
     * the wired gate to prove a matching manually selected discovered peer.
     */
    private boolean joinPeerApprovalAllowed() {
        if (config == null || !config.isJoin()) {
            return true;
        }
        if (peerSelectionGate == null) {
            return serviceEvidence == null;
        }
        try {
            return peerSelectionGate.allowJoinApproval(sessionId, peer);
        } catch (RuntimeException error) {
            return false;
        }
    }

    /** Service inactive latch AND (when wired) fresh verified service evidence. */
    private boolean serviceActive(long nowElapsedMs) {
        if (!active) {
            return false;
        }
        if (serviceEvidence == null) {
            return true;
        }
        try {
            return serviceEvidence.isActive(nowElapsedMs);
        } catch (RuntimeException error) {
            return false;
        }
    }

    // ------------------------------------------------------------------ UI-facing accessors

    synchronized boolean hasSession() {
        return sessionId != null;
    }

    synchronized String sessionId() {
        return sessionId;
    }

    synchronized Config config() {
        return config;
    }

    synchronized String peerForUi() {
        return peer;
    }

    synchronized String state() {
        return state;
    }

    synchronized String reason() {
        return reason;
    }

    synchronized boolean isApproved() {
        return approved;
    }

    synchronized boolean cleanupVerified() {
        return cleanupVerified;
    }

    synchronized boolean canApprove() {
        return canApprove(true);
    }

    /**
     * Explicit local radio approval gate. Both the service active evidence and
     * a genuine visible UI action are required; no remote request can pass.
     */
    synchronized boolean canApprove(boolean uiVisible) {
        long now = clock.elapsedRealtimeMs();
        expireIfDue(now);
        return serviceActive(now) && uiVisible && STATE_PENDING.equals(state)
                && joinPeerApprovalAllowed();
    }

    synchronized boolean canDeny() {
        return canDeny(true);
    }

    synchronized boolean canDeny(boolean uiVisible) {
        long now = clock.elapsedRealtimeMs();
        expireIfDue(now);
        return serviceActive(now) && uiVisible
                && (STATE_PENDING.equals(state) || STATE_READY.equals(state));
    }

    synchronized WifiDirectEvidence evidence() {
        return evidence;
    }

    /**
     * Guard input for the debug direct-file diagnostic. True only for the
     * current locally approved, connected session whose adapter is still
     * active, whose monitoring lease is fresh and whose start/renew heartbeat
     * deadline has not elapsed. The file bridge additionally requires exact
     * local/peer evidence and group_member=true.
     */
    synchronized boolean directFileBridgeAlive(long nowElapsedMs) {
        return serviceActive(nowElapsedMs) && sessionId != null
                && STATE_CONNECTED.equals(state) && approved
                && adapterStarted && !adapterOutcomeApplied
                && lease != null && lease.isFresh(nowElapsedMs)
                && evidenceValidUntilMs > nowElapsedMs
                && heartbeatDeadlineMs > nowElapsedMs;
    }

    synchronized boolean isDirty() {
        return dirty;
    }

    synchronized boolean consumeDirty() {
        boolean value = dirty;
        dirty = false;
        return value;
    }

    /** Null until the first accepted prepare. */
    synchronized String statusJson() {
        if (sessionId == null || config == null || state == null) {
            return null;
        }
        DiagJson j = new DiagJson();
        j.put("session", sessionId);
        j.put("config", config.code);
        j.put("seq", replySeq);
        j.put("state", state);
        j.put("reason", reason);
        j.put("cleanup_verified", cleanupVerified);
        DiagJson snapshot = evidence.toDiagJson();
        if (STATE_CONNECTED.equals(state) && evidenceValidUntilMs > 0L) {
            // A new command sequence may still cover the same asynchronous
            // group query. Expose its actual generation and original deadline.
            snapshot.put("group_seq", lastEvidenceGenerationProcessed);
            snapshot.put("group_sampled_ms", evidenceValidUntilMs - MAX_EVIDENCE_AGE_MS);
        }
        j.put("evidence", snapshot);
        return j.done();
    }

    // ------------------------------------------------------------------ UI actions

    synchronized boolean approve() {
        return approve(true);
    }

    synchronized boolean approve(boolean uiVisible) {
        long now = clock.elapsedRealtimeMs();
        expireIfDue(now);
        if (!serviceActive(now) || !uiVisible || sessionId == null
                || !STATE_PENDING.equals(state) || !joinPeerApprovalAllowed()) {
            return false;
        }
        approved = true;
        state = STATE_READY;
        reason = WifiDirectBridgeProtocol.REASON_APPROVED;
        cleanupVerified = true;
        dirty = true;
        return true;
    }

    synchronized boolean deny() {
        return deny(true);
    }

    synchronized boolean deny(boolean uiVisible) {
        long now = clock.elapsedRealtimeMs();
        expireIfDue(now);
        if (!serviceActive(now) || !uiVisible || sessionId == null
                || !(STATE_PENDING.equals(state) || STATE_READY.equals(state))) {
            return false;
        }
        approved = false;
        state = STATE_ERROR;
        reason = WifiDirectBridgeProtocol.REASON_APPROVAL_DENIED;
        cleanupVerified = true;
        approvalDeadlineMs = 0L;
        heartbeatDeadlineMs = 0L;
        clearEvidenceTracking();
        retireSession();
        dirty = true;
        return true;
    }

    /**
     * Service runtime inactive/stopped evidence: abort immediately; active
     * cleanup continues idempotently. Never called merely because the Activity
     * paused or lost focus: the foreground service owns the bridge across
     * Activity background/rebind.
     */
    synchronized void onServiceInactive() {
        active = false;
        if (sessionId == null || state == null) {
            return;
        }
        long now = clock.elapsedRealtimeMs();
        if (STATE_PENDING.equals(state) || STATE_READY.equals(state)) {
            approved = false;
            state = WifiDirectBridgeProtocol.STATE_STOPPED;
            reason = WifiDirectBridgeProtocol.REASON_PAUSED;
            cleanupVerified = true;
            approvalDeadlineMs = 0L;
            heartbeatDeadlineMs = 0L;
            clearEvidenceTracking();
            retireSession();
            dirty = true;
        } else if (STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state)) {
            adapterCause = WifiDirectBridgeProtocol.REASON_PAUSED;
            state = WifiDirectBridgeProtocol.STATE_STOPPING;
            reason = WifiDirectBridgeProtocol.REASON_PAUSED;
            cleanupVerified = false;
            approvalDeadlineMs = 0L;
            heartbeatDeadlineMs = 0L;
            stoppingSinceMs = now;
            dirty = true;
            clearEvidenceTracking();
            monitorStopping();
            if (adapterStarted && !adapterOutcomeApplied) {
                radio.cancel("paused");
            }
        }
        // Stopping/terminal sessions keep their cleanup progress; no new work.
    }

    /** Legacy name for service-inactive evidence; keeps the fixed paused code. */
    synchronized void onPause() {
        onServiceInactive();
    }

    /** Explicit new service runtime may become active; never revives a session. */
    synchronized void onServiceActive() {
        active = true;
        // Never reactivates an aborted/expired session; new prepare required.
    }

    /** Legacy name for service-active evidence; does not mean Activity resumed. */
    synchronized void onResume() {
        onServiceActive();
    }

    synchronized boolean isActive() {
        return active;
    }

    // ------------------------------------------------------------------ request handling

    /**
     * Parses and handles one JSON request. Returns true when the command was
     * accepted (matching/cleanup for stop) and may have updated status. Invalid,
     * stale, future or replayed non-stop requests return false and leave
     * status.json unchanged.
     */
    synchronized boolean handleRequestJson(String json) {
        Request request = WifiDirectBridgeProtocol.parseRequest(json);
        if (request == null) {
            return false;
        }
        long now = clock.elapsedRealtimeMs();

        if (WifiDirectBridgeProtocol.OP_STOP.equals(request.op)) {
            if (sessionId == null || !sessionId.equals(request.session)
                    || config != request.config) {
                return false;
            }
            return handleStop(request, now);
        }
        if (!serviceActive(now)) {
            return false;
        }
        if (!WifiDirectBridgeProtocol.isFresh(request, now)) {
            return false;
        }
        expireIfDue(now);
        // Evidence age/pending timeout is enforced on every command (incl. renew/status).
        checkEvidenceWatchdog(now);
        if (sessionId != null && sessionId.equals(request.session)
                && request.seq <= lastAcceptedSeq) {
            return false;
        }
        if (WifiDirectBridgeProtocol.OP_PREPARE.equals(request.op)) {
            return handlePrepare(request, now);
        }
        if (WifiDirectBridgeProtocol.OP_START.equals(request.op)) {
            return handleStart(request, now);
        }
        if (WifiDirectBridgeProtocol.OP_RENEW.equals(request.op)) {
            return handleRenew(request, now);
        }
        if (WifiDirectBridgeProtocol.OP_STATUS.equals(request.op)) {
            return handleStatus(request, now);
        }
        return false;
    }

    private boolean handlePrepare(Request request, long now) {
        if (sessionId != null && sessionId.equals(request.session)) {
            if (config != request.config || !peerMatches(request.peer)) {
                return false;
            }
            if (retiredSessions.contains(sessionId)) {
                return false;
            }
            if (!(STATE_PENDING.equals(state) || STATE_READY.equals(state))) {
                return false;
            }
            approvalDeadlineMs = now + request.ttlMs;
            heartbeatDeadlineMs = 0L;
            lastAcceptedSeq = request.seq;
            replySeq = request.seq;
            reason = STATE_PENDING.equals(state)
                    ? WifiDirectBridgeProtocol.REASON_AWAITING_APPROVAL
                    : WifiDirectBridgeProtocol.REASON_APPROVED;
            dirty = true;
            return true;
        }

        // New session: allowed only when nothing is active and any previous
        // terminal session cleanup was verified.
        if (sessionId != null) {
            boolean terminal = STATE_STOPPED.equals(state) || STATE_ERROR.equals(state);
            if (!terminal || !cleanupVerified) {
                return false;
            }
        }
        if (retiredSessions.contains(request.session)) {
            return false;
        }
        sessionId = request.session;
        config = request.config;
        peer = request.peer;
        state = WifiDirectBridgeProtocol.STATE_PENDING;
        reason = WifiDirectBridgeProtocol.REASON_AWAITING_APPROVAL;
        cleanupVerified = true;
        approved = false;
        evidence = WifiDirectEvidence.unknown();
        lease = null;
        adapterStarted = false;
        adapterOutcomeApplied = false;
        adapterCause = null;
        stoppingSinceMs = 0L;
        resetEvidenceTracking();
        approvalDeadlineMs = now + request.ttlMs;
        heartbeatDeadlineMs = 0L;
        lastAcceptedSeq = request.seq;
        replySeq = request.seq;
        dirty = true;
        return true;
    }

    private boolean handleStart(Request request, long now) {
        if (!matchesCurrent(request)) {
            return false;
        }
        if (STATE_PENDING.equals(state)) {
            // Explicit approval is mandatory; report the refusal through status.
            lastAcceptedSeq = request.seq;
            replySeq = request.seq;
            reason = WifiDirectBridgeProtocol.REASON_NOT_APPROVED;
            dirty = true;
            return true;
        }
        if (STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state)) {
            lastAcceptedSeq = request.seq;
            replySeq = request.seq;
            reason = WifiDirectBridgeProtocol.REASON_ALREADY_STARTED;
            dirty = true;
            return true;
        }
        if (!STATE_READY.equals(state) || !approved || now >= approvalDeadlineMs) {
            return false;
        }
        // Independent active host heartbeat deadline is 500 ms from command
        // issuance (never receipt now+ttl). Older active commands are rejected
        // BEFORE arming, authorization, state mutation or any radio.start.
        long startHeartbeatDeadlineMs = request.issuedMs + ACTIVE_HEARTBEAT_MS;
        if (startHeartbeatDeadlineMs <= now) {
            return false;
        }
        long leaseTtlMs = startHeartbeatDeadlineMs - now;
        if (leaseTtlMs <= 0L || leaseTtlMs > WifiDirectContract.MAX_LEASE_TTL_MS) {
            return false;
        }
        long establishmentDeadline = now + ESTABLISHMENT_TIMEOUT_MS;

        // Native preservation baseline/policy gate. It must arm BEFORE any
        // radio.start; missing/unhealthy mandatory evidence blocks the start
        // command without changing state and without touching the adapter.
        if (monitor != null) {
            boolean armed = false;
            try {
                armed = monitor.armBeforeStart(now, startHeartbeatDeadlineMs,
                        establishmentDeadline);
            } catch (RuntimeException ignored) {
                armed = false;
            }
            if (!armed) {
                return false;
            }
        }

        lease = new MonitoringLease(now, leaseTtlMs);
        heartbeatDeadlineMs = startHeartbeatDeadlineMs;
        approvalDeadlineMs = 0L;
        lastAcceptedSeq = request.seq;
        replySeq = request.seq;
        resetEvidenceTracking();
        establishmentDeadlineMs = establishmentDeadline;
        adapterStarted = true;
        adapterOutcomeApplied = false;
        adapterCause = null;
        stoppingSinceMs = 0L;
        approved = true;
        state = WifiDirectBridgeProtocol.STATE_STARTING;
        reason = WifiDirectBridgeProtocol.REASON_STARTING;
        cleanupVerified = false;
        dirty = true;

        Authorization authorization = Authorization.issue(config.role, now, AUTHORIZATION_TTL_MS);
        final String startedSession = sessionId;
        StartResult result;
        try {
            result = radio.start(config, authorization, lease, peer,
                    outcome -> handleAdapterOutcome(startedSession, outcome));
        } catch (RuntimeException error) {
            result = StartResult.refused("start_exception");
        }
        if (result == null || !result.accepted) {
            if (!adapterOutcomeApplied) {
                adapterStarted = false;
                lease = null;
                approved = false;
                approvalDeadlineMs = 0L;
                heartbeatDeadlineMs = 0L;
                state = WifiDirectBridgeProtocol.STATE_ERROR;
                reason = WifiDirectBridgeProtocol.REASON_ADAPTER_REFUSED;
                cleanupVerified = true;
                clearEvidenceTracking();
                retireSession();
                monitorDisarm(now);
                dirty = true;
            }
            return true;
        }
        if (!adapterOutcomeApplied) {
            // Connected proof requires validated evidence, never adapter ACTIVE alone.
            maybeRequestEvidence(now, true);
        }
        return true;
    }

    private boolean handleRenew(Request request, long now) {
        if (!matchesCurrent(request)) {
            return false;
        }
        if (STATE_PENDING.equals(state) || STATE_READY.equals(state)) {
            // Human approval/staging TTL is separate and remains bounded by
            // command issued_ms+ttl_ms, never receipt now+ttl_ms.
            if (now >= approvalDeadlineMs) {
                expireApproval(now);
                return false;
            }
            long commandDeadlineMs = request.issuedMs + request.ttlMs;
            if (commandDeadlineMs <= now) {
                return false;
            }
            approvalDeadlineMs = Math.max(approvalDeadlineMs, commandDeadlineMs);
            lastAcceptedSeq = request.seq;
            replySeq = request.seq;
            reason = WifiDirectBridgeProtocol.REASON_RENEWED;
            dirty = true;
            return true;
        }
        if (STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state)) {
            // An active session's independent host heartbeat is 500 ms from
            // start/renew command issuance. status never extends it; a stalled/
            // expired heartbeat cannot be revived by a late renew.
            if (now >= heartbeatDeadlineMs) {
                expireActiveHeartbeat(now);
                return false;
            }
            long commandHeartbeatMs = request.issuedMs + ACTIVE_HEARTBEAT_MS;
            if (commandHeartbeatMs <= now) {
                return false;
            }
            long updatedDeadlineMs = Math.max(heartbeatDeadlineMs, commandHeartbeatMs);
            heartbeatDeadlineMs = updatedDeadlineMs;
            long remainingTtlMs = updatedDeadlineMs - now;
            if (lease != null && remainingTtlMs > 0L
                    && remainingTtlMs <= WifiDirectContract.MAX_LEASE_TTL_MS) {
                try {
                    lease.refresh(now, remainingTtlMs);
                } catch (RuntimeException ignored) {
                    // Core deadline remains authoritative.
                }
                if (adapterStarted && !adapterOutcomeApplied) {
                    radio.refreshLease(lease, now, remainingTtlMs);
                }
            }
            monitorUpdateHostDeadline(updatedDeadlineMs);
            lastAcceptedSeq = request.seq;
            replySeq = request.seq;
            reason = WifiDirectBridgeProtocol.REASON_RENEWED;
            dirty = true;
            return true;
        }
        return false;
    }

    private boolean handleStatus(Request request, long now) {
        if (!matchesCurrent(request)) {
            return false;
        }
        lastAcceptedSeq = request.seq;
        replySeq = request.seq;
        dirty = true;
        if (adapterStarted && !adapterOutcomeApplied
                && (STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state))) {
            maybeRequestEvidence(now, false);
        }
        return true;
    }

    /**
     * Stop always cleans up a matching session (session + config), even when
     * stale, future, replayed or lower-seq, for local safety. Sequence never
     * regresses; state/cleanup evidence is never cleared or faked.
     */
    private boolean handleStop(Request request, long now) {
        boolean changed = false;
        if (request.seq > lastAcceptedSeq) {
            lastAcceptedSeq = request.seq;
            replySeq = request.seq;
            changed = true;
        }
        if (STATE_PENDING.equals(state) || STATE_READY.equals(state)) {
            approved = false;
            state = WifiDirectBridgeProtocol.STATE_STOPPED;
            reason = WifiDirectBridgeProtocol.REASON_STOPPED;
            cleanupVerified = true;
            approvalDeadlineMs = 0L;
            heartbeatDeadlineMs = 0L;
            clearEvidenceTracking();
            retireSession();
            changed = true;
        } else if (STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state)) {
            adapterCause = WifiDirectBridgeProtocol.REASON_STOPPED;
            state = WifiDirectBridgeProtocol.STATE_STOPPING;
            reason = WifiDirectBridgeProtocol.REASON_STOPPING;
            cleanupVerified = false;
            approvalDeadlineMs = 0L;
            heartbeatDeadlineMs = 0L;
            stoppingSinceMs = now;
            changed = true;
            clearEvidenceTracking();
            monitorStopping();
            if (adapterStarted && !adapterOutcomeApplied) {
                radio.cancel("host_stop");
            }
        } else if (STATE_STOPPING.equals(state)) {
            // Idempotent; bounded cleanup + adapter outcome still own completion.
        } else if (STATE_STOPPED.equals(state)) {
            if (!WifiDirectBridgeProtocol.REASON_STOPPED.equals(reason)) {
                reason = WifiDirectBridgeProtocol.REASON_STOPPED;
                changed = true;
            }
        } else if (STATE_ERROR.equals(state)) {
            if (cleanupVerified) {
                state = WifiDirectBridgeProtocol.STATE_STOPPED;
                reason = WifiDirectBridgeProtocol.REASON_STOPPED;
                retireSession();
                changed = true;
            }
            // Unverified cleanup stays error/cleanup_unverified: never claim success.
        }
        if (changed) {
            dirty = true;
        }
        return true;
    }

    // ------------------------------------------------------------------ adapter / time events

    private void handleAdapterOutcome(String outcomeSession, Outcome outcome) {
        if (outcomeSession == null || sessionId == null
                || !sessionId.equals(outcomeSession)) {
            return; // late callback from another/retired session
        }
        if (outcome == null || adapterOutcomeApplied) {
            return;
        }
        long now = clock.elapsedRealtimeMs();
        adapterOutcomeApplied = true;
        adapterStarted = false;
        lease = null;
        approved = false;
        approvalDeadlineMs = 0L;
        heartbeatDeadlineMs = 0L;
        cleanupVerified = WifiDirectBridgeProtocol.cleanupVerified(outcome);
        String cause = adapterCause;
        adapterCause = null;
        if (cause != null) {
            boolean evidenceFailure = REASON_EVIDENCE_LOST.equals(cause)
                    || REASON_EVIDENCE_EXPIRED.equals(cause)
                    || REASON_EVIDENCE_TIMEOUT.equals(cause);
            boolean preservationFailure = REASON_PRESERVATION_UNSAFE.equals(cause);
            if (cleanupVerified) {
                state = (evidenceFailure || preservationFailure)
                        ? WifiDirectBridgeProtocol.STATE_ERROR
                        : WifiDirectBridgeProtocol.STATE_STOPPED;
                reason = cause;
            } else {
                state = WifiDirectBridgeProtocol.STATE_ERROR;
                reason = WifiDirectBridgeProtocol.REASON_CLEANUP_UNVERIFIED;
            }
        } else if ("lease_expired".equals(outcome.status)) {
            state = cleanupVerified ? WifiDirectBridgeProtocol.STATE_STOPPED
                    : WifiDirectBridgeProtocol.STATE_ERROR;
            reason = cleanupVerified ? WifiDirectBridgeProtocol.REASON_EXPIRED
                    : WifiDirectBridgeProtocol.REASON_CLEANUP_UNVERIFIED;
        } else if ("cancelled".equals(outcome.status)) {
            state = cleanupVerified ? WifiDirectBridgeProtocol.STATE_STOPPED
                    : WifiDirectBridgeProtocol.STATE_ERROR;
            reason = cleanupVerified ? WifiDirectBridgeProtocol.REASON_STOPPED
                    : WifiDirectBridgeProtocol.REASON_CLEANUP_UNVERIFIED;
        } else {
            state = WifiDirectBridgeProtocol.STATE_ERROR;
            reason = cleanupVerified ? adapterErrorCode(outcome)
                    : WifiDirectBridgeProtocol.REASON_CLEANUP_UNVERIFIED;
        }
        // State is already terminal before evidence is invalidated: monitor
        // notification cannot overwrite the terminal reason via emergency stop.
        clearEvidenceTracking();
        retireSession();
        monitorDisarm(now);
        dirty = true;
    }

    private static String adapterErrorCode(Outcome outcome) {
        if ("timeout".equals(outcome.status)) {
            return WifiDirectBridgeProtocol.REASON_ADAPTER_TIMEOUT;
        }
        if ("refused".equals(outcome.status)) {
            return WifiDirectBridgeProtocol.REASON_ADAPTER_REFUSED;
        }
        return WifiDirectBridgeProtocol.REASON_ADAPTER_ERROR;
    }

    private void markConnected() {
        everConnected = true;
        establishmentDeadlineMs = 0L;
        state = WifiDirectBridgeProtocol.STATE_CONNECTED;
        reason = WifiDirectBridgeProtocol.REASON_CONNECTED;
        cleanupVerified = false;
        dirty = true;
    }

    /**
     * Serialized evidence sampling: at most one outstanding query. Each query
     * has a monotonic generation and a request timestamp; responses older than
     * MAX_EVIDENCE_AGE_MS, duplicate, out-of-order or generation-mismatched are
     * rejected. A stalled query is bounded by checkEvidenceWatchdog().
     */
    private void maybeRequestEvidence(long now, boolean force) {
        if (!adapterStarted || adapterOutcomeApplied || sessionId == null) {
            return;
        }
        if (!(STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state))) {
            return;
        }
        if (pendingEvidenceGeneration != 0L) {
            return; // one outstanding sample at a time
        }
        boolean nearingExpiry = STATE_CONNECTED.equals(state)
                && evidenceValidUntilMs > 0L
                && evidenceValidUntilMs - now <= EVIDENCE_POLL_INTERVAL_MS;
        if (!force && !nearingExpiry && lastEvidenceRequestCompletedAtMs > 0L
                && now - lastEvidenceRequestCompletedAtMs < EVIDENCE_POLL_INTERVAL_MS) {
            return;
        }
        long generation = ++evidenceGenerationIssued;
        pendingEvidenceGeneration = generation;
        pendingEvidenceRequestedAtMs = now;
        final String requestSession = sessionId;
        radio.requestEvidence(requestSession, generation, now,
                (callbackSession, callbackGeneration, callbackRequestedAt, callbackEvidence) ->
                        onEvidence(callbackSession, callbackGeneration, callbackRequestedAt,
                                callbackEvidence));
    }

    /**
     * Accepts only the single pending generation, newer than every processed
     * generation and within 500 ms of its request. Starting tolerates absent/
     * invalid evidence only until the bounded 30 s establishment deadline;
     * connected evidence expires 500 ms from sample request and any loss/
     * unknown/ambiguous sample after a validated connection immediately starts
     * scoped cancellation (no grace, no silent reacquire).
     */
    synchronized void onEvidence(String callbackSession, long generation, long requestedAtMs,
            WifiDirectEvidence newEvidence) {
        long now = clock.elapsedRealtimeMs();
        if (callbackSession == null || sessionId == null
                || !sessionId.equals(callbackSession)) {
            return; // stale evidence from an older session
        }
        if (!(STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state))) {
            return;
        }
        checkEvidenceWatchdog(now);
        if (!(STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state))) {
            return;
        }
        if (pendingEvidenceGeneration == 0L
                || generation != pendingEvidenceGeneration
                || generation <= lastEvidenceGenerationProcessed
                || requestedAtMs != pendingEvidenceRequestedAtMs) {
            return; // duplicate, out-of-order, stale or mismatched callback
        }
        if (now - requestedAtMs >= MAX_EVIDENCE_AGE_MS) {
            // Response itself arrived too late: expire/consume the generation.
            lastEvidenceGenerationProcessed = generation;
            pendingEvidenceGeneration = 0L;
            pendingEvidenceRequestedAtMs = 0L;
            lastEvidenceRequestCompletedAtMs = now;
            if (STATE_CONNECTED.equals(state)) {
                startEvidenceCancellation(REASON_EVIDENCE_EXPIRED, "evidence_expired", now);
            } else {
                boolean wasUnknown = WifiDirectEvidence.unknown().toJson().equals(evidence.toJson());
                evidence = WifiDirectEvidence.unknown();
                evidenceValidUntilMs = 0L;
                if (!wasUnknown) {
                    dirty = true;
                }
            }
            return;
        }
        lastEvidenceGenerationProcessed = generation;
        pendingEvidenceGeneration = 0L;
        pendingEvidenceRequestedAtMs = 0L;
        lastEvidenceRequestCompletedAtMs = now;
        WifiDirectEvidence safe = newEvidence == null
                ? WifiDirectEvidence.unknown() : newEvidence;
        boolean validated = Boolean.TRUE.equals(safe.groupMember);
        if (STATE_STARTING.equals(state)) {
            if (!validated) {
                // Before first connected, unknown/lost/ambiguous is tolerated
                // only until the bounded establishment deadline.
                if (!WifiDirectEvidence.unknown().toJson().equals(evidence.toJson())) {
                    evidence = WifiDirectEvidence.unknown();
                    evidenceValidUntilMs = 0L;
                    dirty = true;
                }
                return;
            }
            evidence = safe;
            evidenceValidUntilMs = requestedAtMs + MAX_EVIDENCE_AGE_MS;
            markConnected();
            monitorP2p(true, requestedAtMs);
            return;
        }
        // STATE_CONNECTED (previously connected): validated sample refreshes proof.
        if (validated) {
            evidenceValidUntilMs = requestedAtMs + MAX_EVIDENCE_AGE_MS;
            if (!safe.toJson().equals(evidence.toJson())) {
                evidence = safe;
                dirty = true;
            }
            monitorP2p(true, requestedAtMs);
            return;
        }
        // Lost/unknown/ambiguous after connection: immediate scoped cancellation.
        startEvidenceCancellation(REASON_EVIDENCE_LOST, "evidence_lost", now);
    }

    /**
     * Evidence watchdog: called every tick and on every command (including
     * renew/status). While starting, a stalled evidence query is consumed but
     * group membership is not required before connected; only the fixed 30 s
     * establishment deadline ends it. Once connected, evidence expires 500 ms
     * from its sample request and stalled pending queries cancel immediately;
     * status/renew never extend evidence freshness.
     */
    private void checkEvidenceWatchdog(long now) {
        if (sessionId == null || state == null) {
            return;
        }
        if (STATE_STARTING.equals(state)) {
            if (pendingEvidenceGeneration != 0L
                    && now - pendingEvidenceRequestedAtMs >= MAX_EVIDENCE_AGE_MS) {
                // Consume timed-out query; startup formation continues until
                // the fixed unextendable establishment deadline.
                lastEvidenceGenerationProcessed = Math.max(lastEvidenceGenerationProcessed,
                        pendingEvidenceGeneration);
                pendingEvidenceGeneration = 0L;
                pendingEvidenceRequestedAtMs = 0L;
                lastEvidenceRequestCompletedAtMs = now;
            }
            if (now >= establishmentDeadlineMs) {
                startEvidenceCancellation(REASON_EVIDENCE_TIMEOUT, "evidence_timeout", now);
            }
            return;
        }
        if (STATE_CONNECTED.equals(state)) {
            if (pendingEvidenceGeneration != 0L
                    && now - pendingEvidenceRequestedAtMs >= MAX_EVIDENCE_AGE_MS) {
                lastEvidenceGenerationProcessed = Math.max(lastEvidenceGenerationProcessed,
                        pendingEvidenceGeneration);
                pendingEvidenceGeneration = 0L;
                pendingEvidenceRequestedAtMs = 0L;
                startEvidenceCancellation(REASON_EVIDENCE_EXPIRED, "evidence_expired", now);
                return;
            }
            if (evidenceValidUntilMs > 0L && now >= evidenceValidUntilMs) {
                startEvidenceCancellation(REASON_EVIDENCE_EXPIRED, "evidence_expired", now);
            }
        }
    }

    private void startEvidenceCancellation(String reasonCode, String cancelCode, long now) {
        if (!(STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state))) {
            return;
        }
        adapterCause = reasonCode;
        if (pendingEvidenceGeneration != 0L) {
            lastEvidenceGenerationProcessed = Math.max(lastEvidenceGenerationProcessed,
                    pendingEvidenceGeneration);
        }
        pendingEvidenceGeneration = 0L;
        pendingEvidenceRequestedAtMs = 0L;
        evidence = WifiDirectEvidence.unknown();
        evidenceValidUntilMs = 0L;
        establishmentDeadlineMs = 0L;
        state = WifiDirectBridgeProtocol.STATE_STOPPING;
        reason = reasonCode;
        cleanupVerified = false;
        approvalDeadlineMs = 0L;
        heartbeatDeadlineMs = 0L;
        stoppingSinceMs = now;
        dirty = true;
        // Loss/expiry after connected is observed immediately by the monitor;
        // then teardown stops requiring P2P membership while still watching
        // infrastructure and host heartbeat.
        if (REASON_EVIDENCE_LOST.equals(reasonCode) || REASON_EVIDENCE_EXPIRED.equals(reasonCode)) {
            monitorP2p(false, 0L);
        }
        monitorStopping();
        if (adapterStarted && !adapterOutcomeApplied) {
            radio.cancel(cancelCode);
        }
    }

    /**
     * Emergency latch callback from the independent monitor guard (any
     * thread). Only an active unconnected/connected session transitions to
     * scoped stopping; already stopping/terminal states keep their reason.
     * The monitor's fixed reason maps to the matching bridge reason/cancel so
     * establishment timeout, connected P2P loss/staleness and host heartbeat
     * loss keep the same semantics as core/tick detection.
     */
    synchronized void onPreservationUnsafe() {
        onPreservationUnsafe(null);
    }

    synchronized void onPreservationUnsafe(String monitorReason) {
        long now = clock.elapsedRealtimeMs();
        if (!(STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state))) {
            return;
        }
        String cause;
        String cancelCode;
        if (WifiDirectMonitorEngine.REASON_EVIDENCE_TIMEOUT.equals(monitorReason)) {
            cause = REASON_EVIDENCE_TIMEOUT;
            cancelCode = "evidence_timeout";
        } else if (WifiDirectMonitorEngine.REASON_P2P_EVIDENCE_LOST.equals(monitorReason)) {
            cause = REASON_EVIDENCE_LOST;
            cancelCode = "evidence_lost";
        } else if (WifiDirectMonitorEngine.REASON_P2P_EVIDENCE_STALE.equals(monitorReason)) {
            cause = REASON_EVIDENCE_EXPIRED;
            cancelCode = "evidence_expired";
        } else if (WifiDirectMonitorEngine.REASON_HOST_LOST.equals(monitorReason)) {
            cause = REASON_HOST_HEARTBEAT_LOST;
            cancelCode = "host_heartbeat_lost";
        } else {
            cause = REASON_PRESERVATION_UNSAFE;
            cancelCode = "preservation_unsafe";
        }
        adapterCause = cause;
        state = WifiDirectBridgeProtocol.STATE_STOPPING;
        reason = cause;
        cleanupVerified = false;
        approvalDeadlineMs = 0L;
        heartbeatDeadlineMs = 0L;
        stoppingSinceMs = now;
        dirty = true;
        clearEvidenceTracking();
        monitorStopping();
        if (adapterStarted && !adapterOutcomeApplied) {
            radio.cancel(cancelCode);
        }
    }

    private void resetEvidenceTracking() {
        evidence = WifiDirectEvidence.unknown();
        evidenceValidUntilMs = 0L;
        pendingEvidenceGeneration = 0L;
        pendingEvidenceRequestedAtMs = 0L;
        lastEvidenceGenerationProcessed = 0L;
        evidenceGenerationIssued = 0L;
        lastEvidenceRequestCompletedAtMs = 0L;
        establishmentDeadlineMs = 0L;
        everConnected = false;
    }

    private void clearEvidenceTracking() {
        if (pendingEvidenceGeneration != 0L) {
            lastEvidenceGenerationProcessed = Math.max(lastEvidenceGenerationProcessed,
                    pendingEvidenceGeneration);
        }
        pendingEvidenceGeneration = 0L;
        pendingEvidenceRequestedAtMs = 0L;
        evidenceValidUntilMs = 0L;
        establishmentDeadlineMs = 0L;
        evidence = WifiDirectEvidence.unknown();
    }

    private void monitorP2p(boolean valid, long validatedAtElapsedMs) {
        if (monitor == null) {
            return;
        }
        try {
            monitor.onP2pEvidence(valid, validatedAtElapsedMs);
        } catch (RuntimeException ignored) {
            // Monitor notification failures never block scoped cleanup.
        }
    }

    private void monitorUpdateHostDeadline(long hostDeadlineMs) {
        if (monitor == null) {
            return;
        }
        try {
            monitor.updateHostDeadline(hostDeadlineMs);
        } catch (RuntimeException ignored) {
            // Core deadline remains authoritative.
        }
    }

    private void monitorStopping() {
        if (monitor == null) {
            return;
        }
        try {
            monitor.onStopping();
        } catch (RuntimeException ignored) {
            // Core teardown remains authoritative.
        }
    }

    private void monitorDisarm(long now) {
        if (monitor == null) {
            return;
        }
        try {
            monitor.disarmAfterCleanup(now);
        } catch (RuntimeException ignored) {
            // Cleanup result is still published by the core.
        }
    }

    /** Periodic service tick (service posts ~100 ms) and deterministic test driver. */
    synchronized void onTick() {
        long now = clock.elapsedRealtimeMs();
        if (sessionId == null || state == null) {
            return;
        }
        expireIfDue(now);
        checkEvidenceWatchdog(now);
        if (adapterStarted && !adapterOutcomeApplied) {
            Outcome current = radio.currentOutcome();
            if (current != null) {
                handleAdapterOutcome(sessionId, current);
                return;
            }
            if (STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state)) {
                maybeRequestEvidence(now, false);
            }
        }
        if (STATE_STOPPING.equals(state)
                && now - stoppingSinceMs >= STARTING_OR_CLEANUP_STOP_TIMEOUT_MS) {
            // Bounded bridge-side cleanup wait; adapter should normally finish
            // within its 8 s cleanup steps. Report unverified, never fake success.
            adapterStarted = false;
            adapterOutcomeApplied = true;
            lease = null;
            approvalDeadlineMs = 0L;
            heartbeatDeadlineMs = 0L;
            cleanupVerified = false;
            state = WifiDirectBridgeProtocol.STATE_ERROR;
            reason = WifiDirectBridgeProtocol.REASON_CLEANUP_UNVERIFIED;
            adapterCause = null;
            clearEvidenceTracking();
            retireSession();
            monitorDisarm(now);
            dirty = true;
        }
    }

    private void expireIfDue(long now) {
        if (sessionId == null || state == null) {
            return;
        }
        if (STATE_PENDING.equals(state) || STATE_READY.equals(state)) {
            if (now >= approvalDeadlineMs) {
                expireApproval(now);
            }
        } else if (STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state)) {
            if (now >= heartbeatDeadlineMs) {
                expireActiveHeartbeat(now);
            }
        }
    }

    private void expireApproval(long now) {
        if (!(STATE_PENDING.equals(state) || STATE_READY.equals(state))) {
            return;
        }
        approved = false;
        state = WifiDirectBridgeProtocol.STATE_STOPPED;
        reason = WifiDirectBridgeProtocol.REASON_EXPIRED;
        cleanupVerified = true;
        approvalDeadlineMs = 0L;
        heartbeatDeadlineMs = 0L;
        clearEvidenceTracking();
        retireSession();
        dirty = true;
    }

    private void expireActiveHeartbeat(long now) {
        if (!(STATE_STARTING.equals(state) || STATE_CONNECTED.equals(state))) {
            return;
        }
        adapterCause = REASON_HOST_HEARTBEAT_LOST;
        state = WifiDirectBridgeProtocol.STATE_STOPPING;
        reason = REASON_HOST_HEARTBEAT_LOST;
        cleanupVerified = false;
        approvalDeadlineMs = 0L;
        heartbeatDeadlineMs = 0L;
        stoppingSinceMs = now;
        dirty = true;
        clearEvidenceTracking();
        monitorStopping();
        if (adapterStarted && !adapterOutcomeApplied) {
            radio.cancel("host_heartbeat_lost");
        }
    }

    private boolean matchesCurrent(Request request) {
        if (sessionId == null || config == null) {
            return false;
        }
        return sessionId.equals(request.session) && config == request.config
                && peerMatches(request.peer);
    }

    private boolean peerMatches(String requestedPeer) {
        if (peer == null) {
            return false;
        }
        if (config != null && config.isJoin()) {
            return peer.equalsIgnoreCase(requestedPeer);
        }
        return peer.isEmpty() && requestedPeer.isEmpty();
    }

    private void retireSession() {
        if (sessionId != null) {
            retiredSessions.add(sessionId);
        }
        approved = false;
    }
}
