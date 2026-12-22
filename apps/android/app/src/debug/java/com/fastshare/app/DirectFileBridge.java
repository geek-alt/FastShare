package com.fastshare.app;

import java.io.File;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure-Java state machine and file adapter for the debug direct-file test.
 * All methods are synchronous; the debug lab service invokes every method on
 * one dedicated background worker, never on the UI thread. Android supplies
 * real elapsed time, the connected core/evidence snapshot, the
 * preservation-monitor sample and {@code NativeBridge::directCommand}; JVM
 * tests supply fakes. The worker keeps running across Activity pause/background
 * and rebind while the foreground service's verified heartbeat is active.
 *
 * <p>Safety model:
 * <ul>
 *   <li>open/start/renew require the current locally approved connected core
 *       session, exact local/peer IPs, group_member=true, an alive bridge
 *       heartbeat, a healthy monitor sample younger than 500 ms and a monitor
 *       sequence at least the request's android_seq.</li>
 *   <li>start/renew independently require request seq, android_seq and
 *       windows_seq to advance; retired sessions are never revived.</li>
 *   <li>the effective age passed to native adds elapsedRealtime - issued_ms to
 *       the prior age_ms and must remain below 500 ms.</li>
 *   <li>a send start stays result "pending" until a separate local visible-UI
 *       confirmation; a receive start also waits for local confirmation, and
 *       native accept/decline is reachable only from genuine visible-UI offer
 *       buttons after an actual native offer. No remote request accepts an
 *       offer.</li>
 *   <li>inactive service evidence, ownership loss, stale/unhealthy monitor,
 *       heartbeat loss or core session change cancels the native session
 *       immediately (off UI) and retires it.</li>
 *   <li>paths are restricted to the deterministic generated send fixture and
 *       the empty private receive folder under direct-files/&lt;session&gt;.</li>
 * </ul>
 */
final class DirectFileBridge {
    static final String PHASE_IDLE = "idle";
    static final String PHASE_OPENED = "opened";
    static final String PHASE_SEND_PENDING = "send_pending";
    static final String PHASE_STARTING = "starting";
    static final String PHASE_LISTENING = "listening";
    static final String PHASE_OFFER_WAITING = "offer_waiting";
    static final String PHASE_TRANSFERRING = "transferring";
    static final String PHASE_DONE = "done";
    static final String PHASE_CANCELLED = "cancelled";
    static final String PHASE_ERROR = "error";
    static final String PHASE_CLOSED = "closed";

    private static final Pattern SAFE_CODE = Pattern.compile("^[a-z0-9_.-]{1,64}$");

    interface Clock {
        long elapsedRealtimeMs();
    }

    interface NativeCommand {
        String run(String command);
    }

    interface BridgeProvider {
        BridgeSample sample(long nowElapsedMs);
    }

    interface MonitorProvider {
        MonitorSample sample(long nowElapsedMs);
    }

    static final class BridgeSample {
        final String sessionId;
        final boolean alive;
        final String localIp;
        final String peerIp;
        final boolean groupMember;

        BridgeSample(String sessionId, boolean alive, String localIp, String peerIp,
                boolean groupMember) {
            this.sessionId = sessionId;
            this.alive = alive;
            this.localIp = localIp;
            this.peerIp = peerIp;
            this.groupMember = groupMember;
        }
    }

    static final class MonitorSample {
        final long seq;
        final long sampledMs;
        final long elapsedMs;
        final boolean healthy;

        MonitorSample(long seq, long sampledMs, long elapsedMs, boolean healthy) {
            this.seq = seq;
            this.sampledMs = sampledMs;
            this.elapsedMs = elapsedMs;
            this.healthy = healthy;
        }
    }

    /** Immutable copy for UI rendering; contains no request credential. */
    static final class Snapshot {
        final String phase;
        /** Current IPC/native result line; after close this is exactly ok. */
        final String result;
        final String session;
        final int seq;
        final boolean send;
        final long bytes;
        final String offerName;
        final long progressDone;
        final long progressTotal;
        final String sha256;
        final String receipt;
        final boolean verified;
        final String errorCode;
        /** Raw verified done line retained independently of a later close ok. */
        final String verifiedResult;
        /** Overall native done ELAPSED_NS, or 0 when not verified. */
        final long verifiedElapsedNs;
        /** Optional receiver timing: approval to durable write, nanoseconds. 0 = unavailable. */
        final long timingPayloadNs;
        /** Optional receiver timing: approval to verification, nanoseconds. 0 = unavailable. */
        final long timingVerifiedNs;
        /** Decimal MB/s (1,000,000 bytes) for the short receiver test; null when absent. */
        final String timingPayloadMbps;
        final String timingVerifiedMbps;
        /** True when the session is bound to a locally selected single-file contract. */
        final boolean selected;
        /** Original validated basename of a selected session; null for generated mode. */
        final String fileName;
        /** Contract SHA-256 of a selected session; null for generated mode. */
        final String expectedSha256;

        Snapshot(String phase, String result, String session, int seq, boolean send, long bytes,
                String offerName, long progressDone, long progressTotal, String sha256,
                String receipt, boolean verified, String errorCode, String verifiedResult,
                long verifiedElapsedNs, long timingPayloadNs, long timingVerifiedNs,
                String timingPayloadMbps, String timingVerifiedMbps, boolean selected,
                String fileName, String expectedSha256) {
            this.phase = phase;
            this.result = result;
            this.session = session;
            this.seq = seq;
            this.send = send;
            this.bytes = bytes;
            this.offerName = offerName;
            this.progressDone = progressDone;
            this.progressTotal = progressTotal;
            this.sha256 = sha256;
            this.receipt = receipt;
            this.verified = verified;
            this.errorCode = errorCode;
            this.verifiedResult = verifiedResult;
            this.verifiedElapsedNs = verifiedElapsedNs;
            this.timingPayloadNs = timingPayloadNs;
            this.timingVerifiedNs = timingVerifiedNs;
            this.timingPayloadMbps = timingPayloadMbps;
            this.timingVerifiedMbps = timingVerifiedMbps;
            this.selected = selected;
            this.fileName = fileName;
            this.expectedSha256 = expectedSha256;
        }

        static Snapshot idle() {
            return new Snapshot(PHASE_IDLE, "", null, 0, false, 0, null, 0L, 0L,
                    null, null, false, null, null, 0L, 0L, 0L, null, null,
                    false, null, null);
        }

        boolean same(Snapshot other) {
            if (other == null) {
                return false;
            }
            return phase.equals(other.phase) && result.equals(other.result)
                    && equal(session, other.session) && seq == other.seq
                    && send == other.send && bytes == other.bytes
                    && equal(offerName, other.offerName)
                    && progressDone == other.progressDone
                    && progressTotal == other.progressTotal
                    && equal(sha256, other.sha256) && equal(receipt, other.receipt)
                    && verified == other.verified && equal(errorCode, other.errorCode)
                    && equal(verifiedResult, other.verifiedResult)
                    && verifiedElapsedNs == other.verifiedElapsedNs
                    && timingPayloadNs == other.timingPayloadNs
                    && timingVerifiedNs == other.timingVerifiedNs
                    && equal(timingPayloadMbps, other.timingPayloadMbps)
                    && equal(timingVerifiedMbps, other.timingVerifiedMbps)
                    && selected == other.selected && equal(fileName, other.fileName)
                    && equal(expectedSha256, other.expectedSha256);
        }

        private static boolean equal(Object a, Object b) {
            return a == null ? b == null : a.equals(b);
        }
    }

    private static final class PendingStart {
        final boolean send;
        final String localIp;
        final String peerIp;
        final int port;
        final String peerPin;
        final long bytes;
        final String flags;
        long androidSeq;
        long windowsSeq;
        long issuedMs;
        long ageMs;

        PendingStart(DirectFileProtocol.Request request) {
            this.send = request.send;
            this.localIp = request.localIp;
            this.peerIp = request.peerIp;
            this.port = request.port;
            this.peerPin = request.peerPin;
            this.bytes = request.bytes;
            this.flags = request.flags;
            this.androidSeq = request.androidSeq;
            this.windowsSeq = request.windowsSeq;
            this.issuedMs = request.issuedMs;
            this.ageMs = request.ageMs;
        }

        boolean sameTarget(DirectFileProtocol.Request request) {
            return send == request.send && localIp.equals(request.localIp)
                    && peerIp.equals(request.peerIp) && port == request.port
                    && peerPin.equals(request.peerPin) && bytes == request.bytes
                    && flags.equals(request.flags);
        }

        void refreshGuard(DirectFileProtocol.Request request) {
            this.androidSeq = request.androidSeq;
            this.windowsSeq = request.windowsSeq;
            this.issuedMs = request.issuedMs;
            this.ageMs = request.ageMs;
        }
    }

    private final File filesDir;
    private final BridgeProvider bridge;
    private final MonitorProvider monitor;
    private final Clock clock;
    private final NativeCommand nativeCommand;
    private final Set<String> retiredSessions = new HashSet<>();

    private String sessionId;
    private String phase = PHASE_IDLE;
    private String result = "";
    private int lastRequestSeq;
    private int lastReplySeq;
    private long lastAndroidSeq;
    private long lastWindowsSeq;
    private boolean retired;
    private String boundLocalIp;
    private String boundPeerIp;
    private String pinResponse;
    private PendingStart pendingStart;
    private boolean sendActive;
    private long activeBytes;
    private int activePort;
    private String activePeerPin;
    private boolean nativeStarted;
    private boolean selectedActive;
    private boolean selectedSend;
    private long selectedBytes;
    private String selectedLocalIp;
    private String selectedPeerIp;
    private int selectedPort;
    private String selectedName;
    private String selectedNameHex;
    private String selectedSha256;

    private String offerName;
    private String offerHexName;
    private long offerBytes;
    private long progressDone;
    private long progressTotal;
    private String verifiedSha256;
    private String receipt;
    private String receiptHex;
    private boolean verifiedDone;
    private String verifiedResult;
    private long verifiedElapsedNs;
    private long timingPayloadNs;
    private long timingVerifiedNs;
    private String timingPayloadMbps;
    private String timingVerifiedMbps;
    private String errorCode;

    private boolean dirty;
    private volatile Snapshot snapshot = Snapshot.idle();

    DirectFileBridge(File filesDir, BridgeProvider bridge, MonitorProvider monitor,
            Clock clock, NativeCommand nativeCommand) {
        if (filesDir == null || bridge == null || monitor == null || clock == null
                || nativeCommand == null) {
            throw new IllegalArgumentException("dependency_required");
        }
        this.filesDir = filesDir;
        this.bridge = bridge;
        this.monitor = monitor;
        this.clock = clock;
        this.nativeCommand = nativeCommand;
    }

    Snapshot snapshot() {
        return snapshot;
    }

    synchronized boolean isDirty() {
        return dirty;
    }

    synchronized boolean hasLiveSession() {
        return isGuardedPhase(phase) && sessionId != null && !retired;
    }

    /** Called once on the worker before the first tick to drop a stale reply. */
    synchronized void clearStaleReply() {
        if (phase == PHASE_IDLE && sessionId == null) {
            // Worker startup / Activity restart invalidates any staged local
            // selection so a prior instance can never be reused.
            DirectFileSelection.invalidate(filesDir);
            WifiDirectBridgeFiles.clearStaleFileReply(filesDir);
        }
    }

    /**
     * One background worker step. {@code serviceActive} is verified service
     * runtime evidence (foreground service active + fresh worker heartbeat),
     * NOT Activity resume/focus. Inactive service evidence cancels fail-closed
     * with the fixed "paused" code. While active it atomically consumes one
     * request and asynchronously refreshes native status, then publishes one
     * atomic reply if anything changed.
     */
    synchronized void tick(boolean serviceActive) {
        tick(serviceActive, "paused");
    }

    /** Service-owned variant allowing a fixed safe inactive reason code. */
    synchronized void tick(boolean serviceActive, String inactiveReason) {
        String inactiveCode = safeCode(inactiveReason, "paused");
        enforceGuardsLocked(serviceActive, inactiveCode);
        boolean handled = false;
        if (serviceActive) {
            try {
                String json = WifiDirectBridgeFiles.consumeFileRequest(filesDir,
                        DirectFileProtocol.MAX_REQUEST_CHARS);
                if (json != null) {
                    handled = handleRequestLocked(json);
                }
            } catch (IOException ignored) {
                // Claim/read failed closed; no native call and no reply change.
            }
        }
        if (!handled) {
            refreshNativeStatusLocked();
        }
        enforceGuardsLocked(serviceActive, inactiveCode);
        publishIfDirtyQuietly();
    }

    /** Atomically writes file-status.json when dirty; keeps dirty on I/O failure. */
    synchronized boolean publishIfDirty() {
        if (!dirty || sessionId == null || result == null || result.isEmpty()) {
            return false;
        }
        try {
            WifiDirectBridgeFiles.writeFileStatus(filesDir,
                    DirectFileProtocol.responseJson(sessionId, lastReplySeq, result));
            dirty = false;
            return true;
        } catch (IOException error) {
            return false;
        }
    }

    private void publishIfDirtyQuietly() {
        publishIfDirty();
    }

    // ------------------------------------------------------------------ local user actions

    /**
     * Explicit local confirmation for a pending send fixture or receive
     * listener setup. {@code uiVisible} must be true only for a genuine
     * visible UI action (Activity resumed, window-focused, foreground process
     * importance, not destroyed); nothing remote can supply it and service
     * active evidence is checked separately by every guard. Revalidates every
     * guard, the monitor sequence and the effective age immediately before
     * native start. The send fixture is generated here, off the UI thread.
     */
    synchronized boolean approvePending(boolean uiVisible) {
        if (!uiVisible || pendingStart == null || retired || sessionId == null
                || !PHASE_SEND_PENDING.equals(phase)) {
            return false;
        }
        if (!selectedActive && DirectFileSelection.hasLocalSelection(filesDir)) {
            // Never downgrade to the generated fixture after a local pick.
            failBeforeNativeStartLocked("selection_pending");
            return false;
        }
        PendingStart pending = pendingStart;
        long now = clock.elapsedRealtimeMs();
        String failure = guardFailureLocked(now, pending.androidSeq);
        if (failure != null) {
            failBeforeNativeStartLocked(failure);
            return false;
        }
        if (!ageAcceptable(pending.ageMs, pending.issuedMs, now)) {
            failBeforeNativeStartLocked("approval_expired");
            return false;
        }
        String path;
        try {
            if (selectedActive) {
                // The only selected-mode payload is the session-owned private
                // snapshot; re-read it against the negotiated name/size/hash.
                DirectFileTestFiles.verifySelectedSend(filesDir, sessionId, pending.bytes,
                        selectedSha256, selectedName);
                path = DirectFileTestFiles.selectedSnapshot(filesDir, sessionId)
                        .getAbsolutePath().toString();
            } else {
                Path fixture = DirectFileTestFiles.prepareSendFixture(filesDir, sessionId,
                        pending.bytes);
                path = fixture.toAbsolutePath().toString();
            }
        } catch (IOException error) {
            failBeforeNativeStartLocked(safeCode(error.getMessage(), "fixture_error"));
            return false;
        }
        // Recompute time, monitor freshness/sequence and guards immediately
        // before crossing JNI; the fixture write is not covered by old proof.
        long nowBeforeNative = clock.elapsedRealtimeMs();
        failure = guardFailureLocked(nowBeforeNative, pending.androidSeq);
        if (failure != null) {
            failBeforeNativeStartLocked(failure);
            return false;
        }
        if (!ageAcceptable(pending.ageMs, pending.issuedMs, nowBeforeNative)) {
            failBeforeNativeStartLocked("approval_expired");
            return false;
        }
        long effectiveAge = pending.ageMs + (nowBeforeNative - pending.issuedMs);
        String command = "start " + sessionId + " " + (pending.send ? "send" : "receive")
                + " " + pending.localIp + " " + pending.peerIp + " " + pending.port
                + " " + pending.peerPin + " " + pending.bytes + " "
                + DirectFileProtocol.utf8Hex(path) + " " + pending.androidSeq + " "
                + pending.windowsSeq + " " + effectiveAge + " " + pending.flags
                + (selectedActive ? " " + selectedNameHex + " " + selectedSha256 : "");
        String raw = runNative(command);
        if (DirectFileProtocol.isOk(raw)) {
            phase = PHASE_STARTING;
            result = DirectFileProtocol.RESULT_OK;
            pendingStart = null;
            pinResponse = null;
            nativeStarted = true;
            offerName = null;
            offerHexName = null;
            offerBytes = 0L;
            progressDone = 0L;
            progressTotal = 0L;
            clearVerifiedStatsLocked();
            errorCode = null;
            commitLocked(true);
            return true;
        }
        if (DirectFileProtocol.isError(raw)) {
            failNativeStartErrorLocked(raw);
            return true;
        }
        failNativeStartErrorLocked(DirectFileProtocol.errorResult("native_response"));
        return true;
    }

    /** Local denial while awaiting confirmation; never calls native decline. */
    synchronized boolean denyPending(boolean uiVisible) {
        if (!uiVisible || pendingStart == null || retired
                || !PHASE_SEND_PENDING.equals(phase)) {
            return false;
        }
        runNative("cancel " + sessionId);
        clearPendingSecretsLocked();
        phase = PHASE_CANCELLED;
        result = DirectFileProtocol.errorResult("denied");
        errorCode = "denied";
        nativeStarted = false;
        retireCurrentLocked();
        commitLocked(true);
        return true;
    }

    /**
     * Local acceptance of an actual native offer. It is intentionally
     * impossible before an offer has been observed and never callable from the
     * request-op handler. Guards are rechecked at click time.
     */
    synchronized boolean acceptOffer(boolean uiVisible) {
        if (!uiVisible || retired || !PHASE_OFFER_WAITING.equals(phase)
                || !nativeStarted || sessionId == null) {
            return false; // decline/accept only after an actual offer
        }
        long now = clock.elapsedRealtimeMs();
        String failure = guardFailureLocked(now, -1L);
        if (failure != null) {
            cancelActiveForFailureLocked(failure);
            return false;
        }
        String raw = runNative("accept " + sessionId);
        if (DirectFileProtocol.isOk(raw)) {
            phase = PHASE_STARTING;
            result = DirectFileProtocol.RESULT_OK;
            errorCode = null;
            commitLocked(true);
            return true;
        }
        if (DirectFileProtocol.isError(raw)) {
            failAfterNativeErrorLocked(raw);
            return true;
        }
        cancelActiveForProtocolErrorLocked("native_response");
        return false;
    }

    /** Local refusal of an offer. Only legal after an actual native offer. */
    synchronized boolean declineOffer(boolean uiVisible) {
        if (!uiVisible || retired || !PHASE_OFFER_WAITING.equals(phase)
                || !nativeStarted || sessionId == null) {
            return false;
        }
        String raw = runNative("decline " + sessionId);
        clearPendingSecretsLocked();
        nativeStarted = false;
        phase = PHASE_CANCELLED;
        errorCode = "declined";
        if (DirectFileProtocol.isOk(raw) || DirectFileProtocol.isError(raw)) {
            result = raw;
        } else {
            result = DirectFileProtocol.errorResult("native_response");
        }
        retireCurrentLocked();
        commitLocked(true);
        return true;
    }

    /** Explicit local cancel button from any live nonterminal phase. */
    synchronized boolean cancelByLocalUser() {
        cancelForSafety("cancelled");
        return true;
    }

    /**
     * Forced safety cancellation from service stop/inactive evidence, the
     * monitor emergency latch or teardown. It does not require current guards
     * because it is the fail-safe cleanup path. A verified DONE reply is
     * preserved while native cleanup still runs; every other live state becomes
     * a terminal error/cancelled.
     */
    synchronized void cancelForSafety(String reasonCode) {
        if (sessionId == null) {
            return;
        }
        if (PHASE_DONE.equals(phase)) {
            // Verified completion stays visible; still release any native state.
            runNative("cancel " + sessionId);
            nativeStarted = false;
            retired = true;
            retiredSessions.add(sessionId);
            return;
        }
        if (!isGuardedPhase(phase) || retired) {
            return;
        }
        String code = safeCode(reasonCode, "cancelled");
        runNative("cancel " + sessionId);
        clearPendingSecretsLocked();
        nativeStarted = false;
        phase = ("paused".equals(code) || "cancelled".equals(code))
                ? PHASE_CANCELLED : PHASE_ERROR;
        result = DirectFileProtocol.errorResult(code);
        errorCode = code;
        retireCurrentLocked();
        commitLocked(true);
    }

    /**
     * Final Activity teardown cleanup on the worker: first apply the normal
     * pause cancellation, then close any native session still current so a
     * later Activity in the same process cannot inherit a busy native slot.
     */
    synchronized void releaseAfterDestroy() {
        cancelForSafety("paused");
        if (sessionId == null || PHASE_IDLE.equals(phase) || PHASE_CLOSED.equals(phase)) {
            return;
        }
        if (nativeStarted) {
            runNative("cancel " + sessionId);
        }
        runNative("close " + sessionId);
        nativeStarted = false;
    }

    // ------------------------------------------------------------------ request handling

    private boolean handleRequestLocked(String json) {
        DirectFileProtocol.Request request = DirectFileProtocol.parseRequest(json);
        if (request == null) {
            return false;
        }
        // Once a session is bound, every request for it (including cleanup and
        // open retries) must carry the same selected contract: both keys with
        // identical name_hex/sha256 for selected mode, neither for generated.
        if (sessionId != null && sessionId.equals(request.session)
                && !matchesSessionSelection(request)) {
            return false;
        }
        long now = clock.elapsedRealtimeMs();
        if (DirectFileProtocol.OP_CANCEL.equals(request.op)
                || DirectFileProtocol.OP_CLOSE.equals(request.op)) {
            return handleCleanupRequestLocked(request);
        }
        if (!(DirectFileProtocol.OP_OPEN.equals(request.op)
                || DirectFileProtocol.OP_START.equals(request.op)
                || DirectFileProtocol.OP_RENEW.equals(request.op))) {
            return false;
        }
        // Freshness is checked independently before any native call or mutation.
        if (request.issuedMs > now || !ageAcceptable(request.ageMs, request.issuedMs, now)) {
            return false;
        }
        BridgeSample bridgeSample = bridge.sample(now);
        if (!bridgeMatchesRequest(request, bridgeSample)) {
            return false;
        }
        MonitorSample monitorSample = monitor.sample(now);
        if (!monitorFreshForRequest(monitorSample, request, now)) {
            return false;
        }
        if (retiredSessions.contains(request.session)) {
            return false; // no revival, even for open
        }
        if (DirectFileProtocol.OP_OPEN.equals(request.op)) {
            return handleOpenLocked(request, now);
        }
        if (!request.session.equals(sessionId) || retired) {
            return false; // same sessionId as the opened/native session only
        }
        if (PHASE_CLOSED.equals(phase) || PHASE_CANCELLED.equals(phase)
                || PHASE_ERROR.equals(phase) || PHASE_DONE.equals(phase)
                || PHASE_IDLE.equals(phase)) {
            return false; // terminal sessions are never restarted/renewed
        }
        if (request.seq <= lastRequestSeq) {
            return false; // request replay/out-of-order
        }
        if (request.androidSeq <= lastAndroidSeq || request.windowsSeq <= lastWindowsSeq) {
            return false; // both sequences must advance on activation/renewals
        }
        if (DirectFileProtocol.OP_START.equals(request.op)) {
            return handleStartLocked(request);
        }
        return handleRenewLocked(request, now);
    }

    private boolean handleOpenLocked(DirectFileProtocol.Request request, long now) {
        if (request.seq <= 0) {
            return false;
        }
        if (sessionId != null && sessionId.equals(request.session)) {
            // Preserve the exact open PIN response until start. A retry with a
            // higher request/sequence pair returns the original native pin and
            // never creates a second native open or another session.
            if (!PHASE_OPENED.equals(phase) || retired || pinResponse == null) {
                return false;
            }
            if (request.seq <= lastRequestSeq
                    || request.androidSeq <= lastAndroidSeq
                    || request.windowsSeq <= lastWindowsSeq) {
                return false;
            }
            lastRequestSeq = request.seq;
            lastReplySeq = request.seq;
            lastAndroidSeq = request.androidSeq;
            lastWindowsSeq = request.windowsSeq;
            boundLocalIp = request.localIp;
            boundPeerIp = request.peerIp;
            result = pinResponse;
            commitLocked(true);
            return true;
        }
        if (sessionId != null) {
            if (isGuardedPhase(phase) && !retired) {
                return false; // one file session at a time while live
            }
            if (!(PHASE_CLOSED.equals(phase) || PHASE_CANCELLED.equals(phase)
                    || PHASE_ERROR.equals(phase) || PHASE_DONE.equals(phase))) {
                return false;
            }
        }
        if (request.selected()) {
            if (request.send) {
                // Selected send requires the matching local user selection; it
                // is consumed exactly once and its private snapshot is bound
                // to this session before any native open call.
                try {
                    DirectFileSelection.consumeForSend(filesDir, request.session,
                            request.bytes, request.nameHex, request.sha256);
                } catch (IOException error) {
                    DirectFileSelection.invalidate(filesDir);
                    DirectFileTestFiles.deleteSelectedSnapshot(filesDir, request.session);
                    return false;
                }
            }
        } else if (DirectFileSelection.hasLocalSelection(filesDir)) {
            // A locally selected send file is never silently downgraded to
            // the generated direct-test.bin fixture.
            return false;
        }
        if (sessionId != null && !PHASE_CLOSED.equals(phase)) {
            // Release a terminal previous native session before opening a new
            // one; native allows only one live session and rejects reuse.
            runNative("close " + sessionId);
        }
        String raw = runNative("open " + request.session);
        if (DirectFileProtocol.isPinResponse(raw)) {
            beginNewSessionLocked(request);
            pinResponse = raw;
            result = raw; // raw native 'pin HEX64' until start
            phase = PHASE_OPENED;
            commitLocked(true);
            return true;
        }
        beginNewSessionLocked(request);
        retireCurrentLocked();
        phase = PHASE_ERROR;
        if (DirectFileProtocol.isError(raw)) {
            result = raw;
            errorCode = raw.substring(6);
        } else {
            result = DirectFileProtocol.errorResult("native_response");
            errorCode = "native_response";
        }
        commitLocked(true);
        return true;
    }

    private void beginNewSessionLocked(DirectFileProtocol.Request request) {
        sessionId = request.session;
        selectedActive = request.selected();
        selectedSend = request.send;
        selectedBytes = request.bytes;
        selectedLocalIp = request.localIp;
        selectedPeerIp = request.peerIp;
        selectedPort = request.port;
        selectedNameHex = selectedActive ? request.nameHex : null;
        selectedName = selectedActive ? request.selectedName() : null;
        selectedSha256 = selectedActive ? request.sha256 : null;
        phase = PHASE_IDLE;
        result = "";
        lastRequestSeq = request.seq;
        lastReplySeq = request.seq;
        lastAndroidSeq = request.androidSeq;
        lastWindowsSeq = request.windowsSeq;
        retired = false;
        boundLocalIp = request.localIp;
        boundPeerIp = request.peerIp;
        pinResponse = null;
        pendingStart = null;
        sendActive = request.send;
        activeBytes = selectedActive ? request.bytes : 0;
        activePort = 0;
        activePeerPin = null;
        nativeStarted = false;
        offerName = null;
        offerHexName = null;
        offerBytes = 0L;
        progressDone = 0L;
        progressTotal = 0L;
        clearVerifiedStatsLocked();
        errorCode = null;
    }

    private boolean handleStartLocked(DirectFileProtocol.Request request) {
        if (!selectedActive && DirectFileSelection.hasLocalSelection(filesDir)) {
            return false; // generated fixture mode is blocked by a staged local selection
        }
        if (PHASE_OPENED.equals(phase)) {
            if (request.seq <= lastRequestSeq) {
                return false;
            }
            if (request.send) {
                if (selectedActive && request.bytes != selectedBytes) {
                    return false; // selected send must match the local selection size
                }
                // The open pin is preserved in pinResponse until start is accepted.
                // A send start stays pending until a separate local confirmation;
                // nothing is sent and native start is not called before that.
                pendingStart = new PendingStart(request);
                sendActive = true;
                activeBytes = request.bytes;
                activePort = request.port;
                activePeerPin = request.peerPin;
                phase = PHASE_SEND_PENDING;
                result = DirectFileProtocol.RESULT_PENDING;
                errorCode = null;
                lastRequestSeq = request.seq;
                lastReplySeq = request.seq;
                lastAndroidSeq = request.androidSeq;
                lastWindowsSeq = request.windowsSeq;
                boundLocalIp = request.localIp;
                boundPeerIp = request.peerIp;
                commitLocked(true);
                return true;
            }
            return startReceiveLocked(request);
        }
        if (PHASE_SEND_PENDING.equals(phase)) {
            if (pendingStart == null || !pendingStart.sameTarget(request)) {
                return false;
            }
            pendingStart.refreshGuard(request);
            lastRequestSeq = request.seq;
            lastReplySeq = request.seq;
            lastAndroidSeq = request.androidSeq;
            lastWindowsSeq = request.windowsSeq;
            result = DirectFileProtocol.RESULT_PENDING; // approval cannot be bypassed by retry
            commitLocked(true);
            return true;
        }
        if (PHASE_STARTING.equals(phase) || PHASE_LISTENING.equals(phase)
                || PHASE_OFFER_WAITING.equals(phase) || PHASE_TRANSFERRING.equals(phase)) {
            // Duplicate start is not a second activation/restart.
            if (!targetMatchesActive(request)) {
                return false;
            }
            lastRequestSeq = request.seq;
            lastReplySeq = request.seq;
            lastAndroidSeq = request.androidSeq;
            lastWindowsSeq = request.windowsSeq;
            commitLocked(true);
            return true;
        }
        return false;
    }

    /**
     * Starts a receive listener immediately after independent guard/freshness
     * checks. Listening receives no bytes and accepts no offer; actual receipt
     * still requires a later native offer plus a separate local Accept click.
     */
    private boolean startReceiveLocked(DirectFileProtocol.Request request) {
        lastRequestSeq = request.seq;
        lastReplySeq = request.seq;
        lastAndroidSeq = request.androidSeq;
        lastWindowsSeq = request.windowsSeq;
        boundLocalIp = request.localIp;
        boundPeerIp = request.peerIp;
        sendActive = false;
        activeBytes = request.bytes;
        activePort = request.port;
        activePeerPin = request.peerPin;
        long now = clock.elapsedRealtimeMs();
        String failure = guardFailureLocked(now, request.androidSeq);
        if (failure != null) {
            failBeforeNativeStartLocked(failure);
            return true;
        }
        if (!ageAcceptable(request.ageMs, request.issuedMs, now)) {
            failBeforeNativeStartLocked("approval_expired");
            return true;
        }
        String path;
        try {
            path = DirectFileTestFiles.prepareReceiveDir(filesDir, sessionId)
                    .toAbsolutePath().toString();
        } catch (IOException error) {
            failBeforeNativeStartLocked(safeCode(error.getMessage(), "receive_dir_error"));
            return true;
        }
        // Recheck guards and effective age immediately before crossing JNI.
        long beforeNative = clock.elapsedRealtimeMs();
        failure = guardFailureLocked(beforeNative, request.androidSeq);
        if (failure != null) {
            failBeforeNativeStartLocked(failure);
            return true;
        }
        if (!ageAcceptable(request.ageMs, request.issuedMs, beforeNative)) {
            failBeforeNativeStartLocked("approval_expired");
            return true;
        }
        long effectiveAge = request.ageMs + (beforeNative - request.issuedMs);
        String raw = runNative("start " + sessionId + " receive " + request.localIp + " "
                + request.peerIp + " " + request.port + " " + request.peerPin + " "
                + request.bytes + " " + DirectFileProtocol.utf8Hex(path) + " "
                + request.androidSeq + " " + request.windowsSeq + " " + effectiveAge + " "
                + request.flags
                + (selectedActive ? " " + selectedNameHex + " " + selectedSha256 : ""));
        if (DirectFileProtocol.isOk(raw)) {
            phase = PHASE_STARTING;
            result = DirectFileProtocol.RESULT_OK;
            pendingStart = null;
            pinResponse = null;
            nativeStarted = true;
            offerName = null;
            offerHexName = null;
            offerBytes = 0L;
            progressDone = 0L;
            progressTotal = 0L;
            clearVerifiedStatsLocked();
            errorCode = null;
            commitLocked(true);
            return true;
        }
        failNativeStartErrorLocked(DirectFileProtocol.isError(raw) ? raw
                : DirectFileProtocol.errorResult("native_response"));
        return true;
    }

    private boolean handleRenewLocked(DirectFileProtocol.Request request, long now) {
        if (!(PHASE_OPENED.equals(phase) || PHASE_SEND_PENDING.equals(phase)
                || PHASE_STARTING.equals(phase)
                || PHASE_LISTENING.equals(phase) || PHASE_OFFER_WAITING.equals(phase)
                || PHASE_TRANSFERRING.equals(phase))) {
            return false;
        }
        if (!targetMatchesActive(request)
                && !(PHASE_OPENED.equals(phase) && boundMatches(request))) {
            return false;
        }
        if (!nativeStarted) {
            // Native renew is legal only after native start (native phase Idle
            // before start rejects it). Java still verifies every activation
            // guard above and advances both sequences here. The open pin and
            // pending send responses stay preserved; pending send guard inputs
            // are refreshed so a later local approval uses a fresh age.
            if (!(PHASE_OPENED.equals(phase) || PHASE_SEND_PENDING.equals(phase))) {
                return false;
            }
            lastRequestSeq = request.seq;
            lastReplySeq = request.seq;
            lastAndroidSeq = request.androidSeq;
            lastWindowsSeq = request.windowsSeq;
            if (PHASE_OPENED.equals(phase)) {
                result = pinResponse;
            } else {
                if (pendingStart != null) {
                    pendingStart.refreshGuard(request);
                }
                result = DirectFileProtocol.RESULT_PENDING;
            }
            commitLocked(true);
            return true;
        }
        long effectiveAge = request.ageMs + (now - request.issuedMs);
        String raw = runNative("renew " + sessionId + " " + request.androidSeq + " "
                + request.windowsSeq + " " + effectiveAge + " " + request.flags);
        if (DirectFileProtocol.isOk(raw)) {
            lastRequestSeq = request.seq;
            lastReplySeq = request.seq;
            lastAndroidSeq = request.androidSeq;
            lastWindowsSeq = request.windowsSeq;
            // The raw native renew acknowledgement; the next worker tick
            // refreshes status asynchronously.
            result = DirectFileProtocol.RESULT_OK;
            commitLocked(true);
            return true;
        }
        lastRequestSeq = request.seq;
        lastReplySeq = request.seq;
        lastAndroidSeq = request.androidSeq;
        lastWindowsSeq = request.windowsSeq;
        if (DirectFileProtocol.isError(raw)) {
            failAfterNativeErrorLocked(raw);
        } else {
            cancelActiveForProtocolErrorLocked("native_response");
        }
        return true;
    }

    private boolean handleCleanupRequestLocked(DirectFileProtocol.Request request) {
        if (sessionId == null || !sessionId.equals(request.session)) {
            return false;
        }
        if (DirectFileProtocol.OP_CLOSE.equals(request.op)) {
            if (PHASE_CLOSED.equals(phase)) {
                if (request.seq > lastReplySeq) {
                    lastReplySeq = request.seq;
                    commitLocked(true);
                }
                return true;
            }
            if (nativeStarted) {
                // Native close rejects an active session; cancel its worker first.
                runNative("cancel " + sessionId);
            }
            String raw = runNative("close " + sessionId);
            clearPendingSecretsLocked();
            nativeStarted = false;
            retireCurrentLocked();
            if (DirectFileProtocol.isOk(raw)) {
                phase = PHASE_CLOSED;
                result = raw;
                errorCode = null;
            } else if (DirectFileProtocol.isError(raw)) {
                // e.g. native close busy waiting for its worker: keep it
                // non-closed so a later matching close retry can finish release.
                phase = PHASE_ERROR;
                result = raw;
                errorCode = raw.substring(6);
            } else {
                phase = PHASE_ERROR;
                result = DirectFileProtocol.errorResult("native_response");
                errorCode = "native_response";
            }
            if (request.seq > lastReplySeq) {
                lastReplySeq = request.seq;
            }
            commitLocked(true);
            return true;
        }
        // cancel
        if (PHASE_CLOSED.equals(phase) || PHASE_IDLE.equals(phase)) {
            return false;
        }
        if (PHASE_DONE.equals(phase)) {
            // A verified completion is never erased by a late remote cancel;
            // still ask native to release the session.
            runNative("cancel " + sessionId);
            nativeStarted = false;
            retireCurrentLocked();
            if (request.seq > lastReplySeq) {
                lastReplySeq = request.seq;
                commitLocked(true);
            }
            return true;
        }
        if (PHASE_CANCELLED.equals(phase)) {
            if (request.seq > lastReplySeq) {
                lastReplySeq = request.seq;
                commitLocked(true);
            }
            return true;
        }
        String raw = runNative("cancel " + sessionId);
        clearPendingSecretsLocked();
        nativeStarted = false;
        retireCurrentLocked();
        if (DirectFileProtocol.isOk(raw)) {
            phase = PHASE_CANCELLED;
            result = raw;
            errorCode = "cancelled";
        } else if (DirectFileProtocol.isError(raw)) {
            phase = PHASE_ERROR;
            result = raw;
            errorCode = raw.substring(6);
        } else {
            phase = PHASE_ERROR;
            result = DirectFileProtocol.errorResult("native_response");
            errorCode = "native_response";
        }
        if (request.seq > lastReplySeq) {
            lastReplySeq = request.seq;
        }
        commitLocked(true);
        return true;
    }

    // ------------------------------------------------------------------ native status

    private void refreshNativeStatusLocked() {
        if (!nativeStarted || retired || sessionId == null) {
            return;
        }
        if (!(PHASE_STARTING.equals(phase) || PHASE_LISTENING.equals(phase)
                || PHASE_OFFER_WAITING.equals(phase) || PHASE_TRANSFERRING.equals(phase))) {
            return;
        }
        String raw = runNative("status " + sessionId);
        if (raw == null) {
            cancelActiveForProtocolErrorLocked("native_response");
            return;
        }
        if (DirectFileProtocol.isError(raw)) {
            failAfterNativeErrorLocked(raw);
            return;
        }
        DirectFileProtocol.Status status = DirectFileProtocol.parseStatus(raw);
        if (status == null) {
            cancelActiveForProtocolErrorLocked("native_response");
            return;
        }
        switch (status.kind) {
            case DirectFileProtocol.KIND_IDLE:
                // idle after a successful native start is not a valid active
                // state; fail closed rather than treating it as completion.
                cancelActiveForProtocolErrorLocked("native_idle");
                return;
            case DirectFileProtocol.KIND_STARTING:
                applyProgressStatusLocked(PHASE_STARTING, raw);
                return;
            case DirectFileProtocol.KIND_LISTENING:
                applyProgressStatusLocked(PHASE_LISTENING, raw);
                return;
            case DirectFileProtocol.KIND_OFFER:
                if (sendActive || PHASE_SEND_PENDING.equals(phase)) {
                    cancelActiveForProtocolErrorLocked("unexpected_offer");
                    return;
                }
                if (status.total != activeBytes) {
                    cancelActiveForProtocolErrorLocked("offer_size_mismatch");
                    return;
                }
                String expectedOfferName = selectedActive ? selectedName
                        : DirectFileTestFiles.SEND_NAME;
                if (!expectedOfferName.equals(status.offerName)
                        || (selectedActive && !selectedNameHex.equals(status.offerHexName))) {
                    cancelActiveForProtocolErrorLocked("offer_name_mismatch");
                    return;
                }
                offerName = status.offerName;
                offerHexName = status.offerHexName;
                offerBytes = status.total;
                applyProgressStatusLocked(PHASE_OFFER_WAITING, raw);
                return;
            case DirectFileProtocol.KIND_PROGRESS:
                if (status.total != activeBytes) {
                    cancelActiveForProtocolErrorLocked("progress_mismatch");
                    return;
                }
                progressDone = status.done;
                progressTotal = status.total;
                applyProgressStatusLocked(PHASE_TRANSFERRING, raw);
                return;
            case DirectFileProtocol.KIND_DONE:
                verifyAndFinishLocked(status);
                return;
            case DirectFileProtocol.KIND_ERROR:
                failAfterNativeErrorLocked(raw);
                return;
            default:
                cancelActiveForProtocolErrorLocked("native_response");
        }
    }

    private void applyProgressStatusLocked(String newPhase, String raw) {
        boolean changed = !newPhase.equals(phase) || !raw.equals(result)
                || offerName != null && !offerName.equals(snapshot.offerName)
                || progressDone != snapshot.progressDone
                || progressTotal != snapshot.progressTotal;
        phase = newPhase;
        result = raw;
        if (changed) {
            commitLocked(true);
        }
    }

    private void verifyAndFinishLocked(DirectFileProtocol.Status status) {
        if (status.bytes != activeBytes) {
            cancelActiveForProtocolErrorLocked("verify_bytes_mismatch");
            return;
        }
        if (selectedActive && !selectedSha256.equals(status.sha256)) {
            // A selected trial's native done hash must equal the negotiated
            // contract SHA-256, not merely the bytes found on disk.
            cancelActiveForProtocolErrorLocked("verify_failed");
            return;
        }
        DirectFileTestFiles.VerifiedFixture verified;
        try {
            if (sendActive) {
                verified = selectedActive
                        ? DirectFileTestFiles.verifySelectedSend(filesDir, sessionId,
                                activeBytes, selectedSha256, selectedName)
                        : DirectFileTestFiles.verifySend(filesDir, sessionId, activeBytes,
                                status.sha256);
            } else {
                verified = selectedActive
                        ? DirectFileTestFiles.verifyReceived(filesDir, sessionId, activeBytes,
                                selectedSha256, selectedName, status.receipt)
                        : DirectFileTestFiles.verifyReceived(filesDir, sessionId, activeBytes,
                                status.sha256, status.receipt);
            }
        } catch (IOException error) {
            cancelActiveForProtocolErrorLocked("verify_failed");
            return;
        }
        // Native completion is accepted only after the exact bytes and SHA-256
        // of the private fixture have been independently re-read and matched.
        phase = PHASE_DONE;
        result = status.raw;
        progressDone = status.bytes;
        progressTotal = status.bytes;
        verifiedSha256 = verified.sha256;
        receipt = status.receipt;
        receiptHex = status.receiptHex;
        verifiedDone = true;
        verifiedResult = status.raw;
        verifiedElapsedNs = status.elapsedNs;
        clearTimingLocked();
        if (!sendActive) {
            // Receiver only, after independent verification and before close.
            // The timing command is optional: old native/JNI builds return an
            // error or nothing, which leaves the verified completion intact
            // with no timing shown.
            fetchReceiverTimingLocked(status.elapsedNs);
        }
        errorCode = null;
        pendingStart = null;
        pinResponse = null;
        nativeStarted = false;
        retireCurrentLocked();
        commitLocked(true);
    }

    private void fetchReceiverTimingLocked(long overallElapsedNs) {
        String raw = runNative("timing " + sessionId);
        DirectFileProtocol.Timing timing = DirectFileProtocol.parseTiming(raw,
                overallElapsedNs);
        if (timing == null) {
            clearTimingLocked();
            return;
        }
        String payloadMbps = formatDecimalMbps(activeBytes, timing.payloadNs);
        String verifiedMbps = formatDecimalMbps(activeBytes, timing.verifiedNs);
        if (payloadMbps == null || verifiedMbps == null) {
            clearTimingLocked();
            return;
        }
        timingPayloadNs = timing.payloadNs;
        timingVerifiedNs = timing.verifiedNs;
        timingPayloadMbps = payloadMbps;
        timingVerifiedMbps = verifiedMbps;
    }

    private void clearTimingLocked() {
        timingPayloadNs = 0L;
        timingVerifiedNs = 0L;
        timingPayloadMbps = null;
        timingVerifiedMbps = null;
    }

    private void clearVerifiedStatsLocked() {
        verifiedSha256 = null;
        receipt = null;
        receiptHex = null;
        verifiedDone = false;
        verifiedResult = null;
        verifiedElapsedNs = 0L;
        clearTimingLocked();
    }

    /**
     * Decimal MB/s (1 MB = 1,000,000 bytes) for a short diagnostic interval.
     * Returns a plain decimal string with up to six fractional digits, or null
     * for non-positive inputs. This is a test estimate, never sustained rate.
     */
    static String formatDecimalMbps(long bytes, long elapsedNs) {
        if (bytes <= 0L || elapsedNs <= 0L) {
            return null;
        }
        BigDecimal value = new BigDecimal(bytes).multiply(new BigDecimal(1000L))
                .divide(new BigDecimal(elapsedNs), 6, RoundingMode.HALF_UP)
                .stripTrailingZeros();
        if (value.signum() == 0) {
            return "0";
        }
        return value.toPlainString();
    }

    // ------------------------------------------------------------------ guard/safety helpers

    private void enforceGuardsLocked(boolean serviceActive, String inactiveCode) {
        if (!isGuardedPhase(phase) || retired || sessionId == null) {
            return;
        }
        if (!serviceActive) {
            cancelForSafety(inactiveCode);
            return;
        }
        long now = clock.elapsedRealtimeMs();
        if (bridgeGuardFailureLocked(now) != null) {
            cancelActiveForFailureLocked("ownership_lost");
            return;
        }
        if (!monitorFreshNowLocked(now)) {
            cancelActiveForFailureLocked("guard_lost");
        }
    }

    /**
     * Returns null when the full activation guard is currently true; otherwise
     * a fixed error code. {@code minMonitorSeq < 0} skips only the request
     * sequence lower bound (used for local offer buttons, not start/renew).
     */
    private String guardFailureLocked(long now, long minMonitorSeq) {
        if (bridgeGuardFailureLocked(now) != null) {
            return "ownership_lost";
        }
        MonitorSample monitorSample = monitor.sample(now);
        if (!monitorFresh(monitorSample, now)
                || (minMonitorSeq >= 0L && monitorSample.seq < minMonitorSeq)) {
            return "guard_lost";
        }
        return null;
    }

    /** Core bridge/ownership checks only; monitor freshness is separate. */
    private String bridgeGuardFailureLocked(long now) {
        BridgeSample bridgeSample = bridge.sample(now);
        if (bridgeSample == null || sessionId == null
                || !sessionId.equals(bridgeSample.sessionId) || !bridgeSample.alive
                || !bridgeSample.groupMember
                || boundLocalIp == null || boundPeerIp == null
                || !boundLocalIp.equals(bridgeSample.localIp)
                || !boundPeerIp.equals(bridgeSample.peerIp)) {
            return "ownership_lost";
        }
        return null;
    }

    private boolean bridgeEligibleNowLocked(long now) {
        return bridgeGuardFailureLocked(now) == null;
    }

    private boolean monitorFreshNowLocked(long now) {
        return monitorFresh(monitor.sample(now), now);
    }

    private static boolean monitorFresh(MonitorSample sample, long now) {
        if (sample == null || !sample.healthy) {
            return false;
        }
        if (sample.sampledMs < 0L || sample.sampledMs > now) {
            return false;
        }
        long age = now - sample.sampledMs;
        return age >= 0L && age < DirectFileProtocol.MAX_MONITOR_AGE_MS
                && sample.elapsedMs >= 0L
                && sample.elapsedMs < DirectFileProtocol.MAX_MONITOR_AGE_MS;
    }

    private static boolean monitorFreshForRequest(MonitorSample sample,
            DirectFileProtocol.Request request, long now) {
        return monitorFresh(sample, now) && sample.seq >= request.androidSeq;
    }

    private static boolean ageAcceptable(long priorAgeMs, long issuedMs, long now) {
        if (issuedMs < 0L || priorAgeMs < 0L || now < issuedMs) {
            return false;
        }
        long delta = now - issuedMs;
        if (priorAgeMs > Long.MAX_VALUE - delta) {
            return false;
        }
        long effective = priorAgeMs + delta;
        return effective >= 0L && effective < DirectFileProtocol.MAX_MONITOR_AGE_MS;
    }

    private static boolean bridgeMatchesRequest(DirectFileProtocol.Request request,
            BridgeSample sample) {
        return sample != null && sample.alive && sample.groupMember
                && request.session.equals(sample.sessionId)
                && request.localIp.equals(sample.localIp)
                && request.peerIp.equals(sample.peerIp);
    }

    private boolean boundMatches(DirectFileProtocol.Request request) {
        return boundLocalIp != null && boundPeerIp != null
                && boundLocalIp.equals(request.localIp) && boundPeerIp.equals(request.peerIp);
    }

    private boolean targetMatchesActive(DirectFileProtocol.Request request) {
        return request.send == sendActive && request.bytes == activeBytes
                && request.port == activePort && request.peerPin.equals(activePeerPin)
                && boundMatches(request);
    }

    private static boolean isGuardedPhase(String value) {
        return PHASE_OPENED.equals(value) || PHASE_SEND_PENDING.equals(value)
                || PHASE_STARTING.equals(value)
                || PHASE_LISTENING.equals(value) || PHASE_OFFER_WAITING.equals(value)
                || PHASE_TRANSFERRING.equals(value) || PHASE_DONE.equals(value);
    }

    private void failBeforeNativeStartLocked(String code) {
        // Native open already exists, but start was never called. Cancel
        // releases native state; remote accept/decline is never invoked.
        runNative("cancel " + sessionId);
        clearPendingSecretsLocked();
        nativeStarted = false;
        phase = PHASE_ERROR;
        result = DirectFileProtocol.errorResult(code);
        errorCode = code;
        retireCurrentLocked();
        commitLocked(true);
    }

    private void failNativeStartErrorLocked(String raw) {
        clearPendingSecretsLocked();
        nativeStarted = false;
        phase = PHASE_ERROR;
        result = raw;
        errorCode = DirectFileProtocol.isError(raw) ? raw.substring(6) : "native_response";
        retireCurrentLocked();
        commitLocked(true);
    }

    private void failAfterNativeErrorLocked(String raw) {
        clearPendingSecretsLocked();
        nativeStarted = false;
        phase = PHASE_ERROR;
        result = raw;
        errorCode = DirectFileProtocol.isError(raw) ? raw.substring(6) : "native_error";
        retireCurrentLocked();
        commitLocked(true);
    }

    private void cancelActiveForFailureLocked(String code) {
        // Reached on monitor/ownership loss during tick or local offer action.
        runNative("cancel " + sessionId);
        clearPendingSecretsLocked();
        nativeStarted = false;
        phase = PHASE_ERROR;
        result = DirectFileProtocol.errorResult(code);
        errorCode = code;
        retireCurrentLocked();
        commitLocked(true);
    }

    private void cancelActiveForProtocolErrorLocked(String code) {
        runNative("cancel " + sessionId);
        clearPendingSecretsLocked();
        nativeStarted = false;
        phase = PHASE_ERROR;
        result = DirectFileProtocol.errorResult(code);
        errorCode = code;
        retireCurrentLocked();
        commitLocked(true);
    }

    /**
     * True when the request carries exactly the session contract bound at
     * open. Selected mode binds the complete tuple (direction/send flag, size,
     * local/peer IPv4, port and both selection keys) for start, renew, cancel,
     * close and open retries. Generated mode keeps its existing rules and only
     * rejects the selected-mode keys.
     */
    private boolean matchesSessionSelection(DirectFileProtocol.Request request) {
        if (selectedActive) {
            return request.selected() && request.send == selectedSend
                    && request.bytes == selectedBytes
                    && selectedLocalIp.equals(request.localIp)
                    && selectedPeerIp.equals(request.peerIp)
                    && request.port == selectedPort
                    && selectedNameHex.equals(request.nameHex)
                    && selectedSha256.equals(request.sha256);
        }
        return !request.selected();
    }

    private void retireCurrentLocked() {
        retired = true;
        if (sessionId != null) {
            retiredSessions.add(sessionId);
            if (selectedActive && sendActive) {
                // The private send snapshot is single-use session material.
                DirectFileTestFiles.deleteSelectedSnapshot(filesDir, sessionId);
            }
        }
    }

    private void clearPendingSecretsLocked() {
        pendingStart = null;
        pinResponse = null;
    }

    private void commitLocked(boolean forceDirty) {
        Snapshot next = buildSnapshotLocked();
        if (!next.same(snapshot)) {
            snapshot = next;
            dirty = true;
        }
        if (forceDirty) {
            dirty = true;
        }
    }

    private Snapshot buildSnapshotLocked() {
        return new Snapshot(phase, result == null ? "" : result, sessionId, lastReplySeq,
                sendActive, activeBytes, offerName, progressDone, progressTotal,
                verifiedSha256, receipt, verifiedDone, errorCode, verifiedResult,
                verifiedElapsedNs, timingPayloadNs, timingVerifiedNs,
                timingPayloadMbps, timingVerifiedMbps, selectedActive,
                selectedActive ? selectedName : null,
                selectedActive ? selectedSha256 : null);
    }

    private String runNative(String command) {
        try {
            return nativeCommand.run(command);
        } catch (RuntimeException | LinkageError error) {
            return DirectFileProtocol.errorResult("native_unavailable");
        }
    }

    private static String safeCode(String value, String fallback) {
        if (value != null && SAFE_CODE.matcher(value).matches()) {
            return value;
        }
        return fallback;
    }
}
