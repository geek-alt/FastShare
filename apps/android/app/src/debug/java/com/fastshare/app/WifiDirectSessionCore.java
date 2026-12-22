package com.fastshare.app;

import com.fastshare.app.WifiDirectContract.Authorization;
import com.fastshare.app.WifiDirectContract.Config;
import com.fastshare.app.WifiDirectContract.Environment;
import com.fastshare.app.WifiDirectContract.GroupFacts;
import com.fastshare.app.WifiDirectContract.MonitoringLease;
import com.fastshare.app.WifiDirectContract.Outcome;
import com.fastshare.app.WifiDirectContract.Role;
import com.fastshare.app.WifiDirectContract.StartResult;

import java.util.regex.Pattern;

/**
 * Pure-Java lifecycle core for the debug-only Wi-Fi Direct bench adapter.
 * All asynchronous framework results enter as explicit callbacks; time is
 * injected, so JVM tests drive authorization, lease expiry, timeouts,
 * consent wait, scoped teardown and late callbacks deterministically.
 *
 * <p>Fail-closed rules:
 * <ul>
 *   <li>One explicit single-use {@link Authorization} bound to exactly one role.</li>
 *   <li>One fresh caller-refreshed {@link MonitoringLease}; staleness cancels.</li>
 *   <li>Environment/permission checks run before any framework call.</li>
 *   <li>No pre-existing group or connection may exist; the core refuses and
 *       never tears down a pre-existing group.</li>
 *   <li>Teardown calls {@code removeGroup()} only after fresh group facts match
 *       the session scope (B1: local GO + ephemeral credentials; B2: selected
 *       peer is owner, or local GO with the selected peer as connected client).</li>
 *   <li>Every cleanup step is bounded; timeouts/cancels/late results cannot
 *       reactivate a session.</li>
 * </ul>
 */
final class WifiDirectSessionCore {
    enum State {
        IDLE, CHECKING_GROUP, CHECKING_CONNECTION, CHECKING_PEER,
        CREATING_GROUP, CONNECTING, VERIFYING_GROUP, ACTIVE, CLEANING, DONE
    }

    private enum CleanupPhase {
        NONE, WAIT_CANCEL, VERIFY_SCOPE, REMOVING_GROUP, FINAL_VERIFY
    }

    interface Clock {
        long elapsedRealtimeMs();
    }

    interface Listener {
        void onFinished(Outcome outcome);
    }

    interface Backend {
        void requestGroupFacts();
        void requestConnectionState();
        void requestSelectedPeerPresence(String selectedPeerAddress);
        void createTemporaryGo5Ghz();
        void connectSelectedPeer(String selectedPeerAddress);
        void cancelConnect();
        void removeGroup();
    }

    static final long CHECK_TIMEOUT_MS = 6_000L;
    static final long GROUP_CREATE_TIMEOUT_MS = 20_000L;
    static final long CONNECT_REQUEST_TIMEOUT_MS = 10_000L;
    static final long CONSENT_CONNECTION_TIMEOUT_MS = 30_000L;
    static final long GROUP_VERIFY_TIMEOUT_MS = 10_000L;
    static final long CLEANUP_STEP_TIMEOUT_MS = 8_000L;
    static final long GROUP_POLL_INTERVAL_MS = 500L;

    private static final Pattern MAC = Pattern.compile("^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$");
    private static final Pattern SAFE_REASON = Pattern.compile("^[a-z][a-z0-9_]{0,31}$");

    private final Backend backend;
    private final Clock clock;
    private final Listener listener;

    private State state = State.IDLE;
    private Config config;
    private Role role;
    private MonitoringLease lease;
    private String selectedPeerAddress;
    private Environment environment;

    private long phaseStartedAtMs;
    private long lastGroupPollAtMs;

    private boolean createRequested;
    private boolean createResultPending;
    private boolean createSucceeded;
    private boolean connectRequested;
    private boolean connectResultReceived;
    private boolean connectAccepted;
    private boolean groupEstablished;

    private String cancelReason;
    private String cancelStatus;
    private long cleanupStartedAtMs;
    private CleanupPhase cleanupPhase = CleanupPhase.NONE;
    private String cleanupResult = "pending";
    private boolean scopeVerifiedBeforeTeardown;
    private boolean cancelConnectRequested;
    private boolean cancelConnectCompleted;
    private boolean cancelConnectSucceeded;
    private boolean removeGroupRequested;
    private boolean removeGroupCompleted;
    private boolean removeGroupSucceeded;

    private int lateCallbacksIgnored;
    private Outcome outcome;

    WifiDirectSessionCore(Backend backend, Clock clock, Listener listener) {
        this.backend = backend;
        this.clock = clock;
        this.listener = listener;
    }

    /**
     * The bridge wire uses an empty string for an Android group-owner session
     * (no selected peer); the pure core requires null for that case. Join peers
     * are returned unchanged.
     */
    static String normalizeWirePeer(String selectedPeer) {
        return selectedPeer == null || selectedPeer.isEmpty() ? null : selectedPeer;
    }

    State state() {
        return state;
    }

    Config config() {
        return config;
    }

    Outcome outcome() {
        return outcome;
    }

    boolean isActive() {
        return state == State.ACTIVE;
    }

    int lateCallbacksIgnored() {
        return lateCallbacksIgnored;
    }

    /** Backwards-compatible role entry: B1 maps to B1-A (5 GHz GO), B2 to B1-B (5 GHz join). */
    StartResult start(Role requestedRole, Authorization authorization, MonitoringLease monitoringLease,
            String selectedPeer, Environment env) {
        if (requestedRole == null) {
            return StartResult.refused("role_required");
        }
        return start(requestedRole == Role.B1_CREATE_TEMPORARY_GO_5GHZ
                ? Config.B1_A_ANDROID_GO_5GHZ : Config.B1_B_JOIN_5GHZ_IF_SUPPORTED,
                authorization, monitoringLease, selectedPeer, env);
    }

    /** Synchronous fail-closed gate; no framework call occurs on refusal. */
    StartResult start(Config requestedConfig, Authorization authorization,
            MonitoringLease monitoringLease, String selectedPeer, Environment env) {
        if (state != State.IDLE) {
            return StartResult.refused("session_already_started");
        }
        long now = clock.elapsedRealtimeMs();
        if (requestedConfig == null) {
            return StartResult.refused("config_required");
        }
        Role requestedRole = requestedConfig.role;
        if (authorization == null) {
            return StartResult.refused("authorization_required");
        }
        String authError = authorization.validateAndConsume(requestedRole, now);
        if (authError != null) {
            return StartResult.refused(authError);
        }
        if (monitoringLease == null) {
            return StartResult.refused("monitoring_lease_required");
        }
        if (!monitoringLease.isFresh(now)) {
            return StartResult.refused("monitoring_lease_stale");
        }
        if (env == null) {
            return StartResult.refused("environment_required");
        }
        String envError = validateEnvironment(env);
        if (envError != null) {
            return StartResult.refused(envError);
        }
        if (requestedConfig.requires5GhzBand && !env.fiveGhzSupported) {
            return StartResult.refused("unsupported_5ghz");
        }
        if (requestedConfig.isJoin() && !env.locationModeEnabled) {
            // requestPeers requires system Location Mode; never changed by the app.
            return StartResult.refused("location_mode_unavailable");
        }
        if (requestedRole == Role.B1_CREATE_TEMPORARY_GO_5GHZ) {
            if (selectedPeer != null) {
                return StartResult.refused("selected_peer_not_allowed_for_b1");
            }
        } else if (selectedPeer == null || !MAC.matcher(selectedPeer).matches()) {
            return StartResult.refused("selected_peer_address_required");
        }

        this.config = requestedConfig;
        this.role = requestedRole;
        this.lease = monitoringLease;
        this.selectedPeerAddress = selectedPeer;
        this.environment = env;
        this.phaseStartedAtMs = now;
        this.lastGroupPollAtMs = now;
        this.state = State.CHECKING_GROUP;
        backend.requestGroupFacts();
        return StartResult.accepted();
    }

    private static String validateEnvironment(Environment env) {
        if (env.sdkInt < 29) {
            return "unsupported_api_below_29";
        }
        if (!env.wifiDirectFeature) {
            return "wifi_direct_feature_unavailable";
        }
        if (!env.changeWifiStateGranted) {
            return "permission_missing:CHANGE_WIFI_STATE";
        }
        if (!env.accessWifiStateGranted) {
            return "permission_missing:ACCESS_WIFI_STATE";
        }
        if (env.sdkInt >= 33) {
            if (!env.nearbyWifiDevicesGranted) {
                return "permission_missing:NEARBY_WIFI_DEVICES";
            }
        } else if (!env.fineLocationGranted) {
            return "permission_missing:ACCESS_FINE_LOCATION";
        }
        return null;
    }

    /**
     * Gate for callbacks. Returns false when the event must not be processed
     * normally (terminal, or it just triggered cleanup due to stale lease or
     * phase timeout).
     */
    private boolean prepareEvent(long now) {
        if (state == State.DONE) {
            lateCallbacksIgnored++;
            return false;
        }
        if (state == State.CLEANING || state == State.IDLE) {
            return true;
        }
        if (lease == null || !lease.isFresh(now)) {
            beginCleanup("lease_expired", "lease_expired", now);
            return false;
        }
        String timeout = phaseTimeoutReason(now);
        if (timeout != null) {
            beginCleanup(timeout, "timeout", now);
            return false;
        }
        return true;
    }

    private String phaseTimeoutReason(long now) {
        long elapsed = now - phaseStartedAtMs;
        switch (state) {
            case CHECKING_GROUP:
            case CHECKING_CONNECTION:
            case CHECKING_PEER:
                return elapsed > CHECK_TIMEOUT_MS ? "check_timeout" : null;
            case CREATING_GROUP:
                return elapsed > GROUP_CREATE_TIMEOUT_MS ? "create_group_timeout" : null;
            case CONNECTING:
                return elapsed > CONNECT_REQUEST_TIMEOUT_MS ? "connect_request_timeout" : null;
            case VERIFYING_GROUP:
                if (role == Role.B2_JOIN_SELECTED_WINDOWS_GO) {
                    return elapsed > CONSENT_CONNECTION_TIMEOUT_MS
                            ? "consent_or_connection_timeout" : null;
                }
                return elapsed > GROUP_VERIFY_TIMEOUT_MS ? "group_verify_timeout" : null;
            default:
                return null;
        }
    }

    // ------------------------------------------------------------------ callbacks from backend

    void onGroupFacts(GroupFacts facts) {
        long now = clock.elapsedRealtimeMs();
        if (state == State.DONE) {
            lateCallbacksIgnored++;
            return;
        }
        if (state == State.CLEANING) {
            handleCleanupFacts(facts == null ? GroupFacts.absent() : facts, now);
            return;
        }
        if (!prepareEvent(now)) {
            return;
        }
        GroupFacts safe = facts == null ? GroupFacts.absent() : facts;
        switch (state) {
            case CHECKING_GROUP:
                if (safe.groupPresent) {
                    finishRefused("preexisting_group");
                    return;
                }
                state = State.CHECKING_CONNECTION;
                phaseStartedAtMs = now;
                backend.requestConnectionState();
                break;
            case VERIFYING_GROUP:
                if (safe.groupPresent && scopeMatches(safe)) {
                    groupEstablished = true;
                    state = State.ACTIVE;
                    phaseStartedAtMs = now;
                } else if (safe.groupPresent) {
                    finishScopeMismatch();
                }
                break;
            default:
                lateCallbacksIgnored++;
                break;
        }
    }

    void onConnectionState(boolean groupFormed) {
        long now = clock.elapsedRealtimeMs();
        if (state == State.DONE) {
            lateCallbacksIgnored++;
            return;
        }
        if (!prepareEvent(now)) {
            return;
        }
        if (state != State.CHECKING_CONNECTION) {
            lateCallbacksIgnored++;
            return;
        }
        if (groupFormed) {
            finishRefused("preexisting_connection");
            return;
        }
        if (role == Role.B1_CREATE_TEMPORARY_GO_5GHZ) {
            createRequested = true;
            createResultPending = true;
            state = State.CREATING_GROUP;
            phaseStartedAtMs = now;
            backend.createTemporaryGo5Ghz();
        } else {
            state = State.CHECKING_PEER;
            phaseStartedAtMs = now;
            backend.requestSelectedPeerPresence(selectedPeerAddress);
        }
    }

    /** Live re-check right before requestPeers: refuse join without Location Mode. */
    void onLocationModeUnavailable() {
        long now = clock.elapsedRealtimeMs();
        if (state == State.DONE) {
            lateCallbacksIgnored++;
            return;
        }
        if (!prepareEvent(now)) {
            return;
        }
        if (state != State.CHECKING_PEER) {
            lateCallbacksIgnored++;
            return;
        }
        finishRefused("location_mode_unavailable");
    }

    void onSelectedPeerPresence(boolean present) {
        long now = clock.elapsedRealtimeMs();
        if (state == State.DONE) {
            lateCallbacksIgnored++;
            return;
        }
        if (!prepareEvent(now)) {
            return;
        }
        if (state != State.CHECKING_PEER) {
            lateCallbacksIgnored++;
            return;
        }
        if (!present) {
            finishRefused("selected_peer_not_in_current_peer_list");
            return;
        }
        connectRequested = true;
        connectResultReceived = false;
        state = State.CONNECTING;
        phaseStartedAtMs = now;
        backend.connectSelectedPeer(selectedPeerAddress);
    }

    void onCreateGroupResult(boolean success, int errorCode) {
        long now = clock.elapsedRealtimeMs();
        if (state == State.DONE) {
            lateCallbacksIgnored++;
            return;
        }
        boolean normal = prepareEvent(now);
        if (state == State.CLEANING) {
            handleCreateResultInCleanup(success, now);
            return;
        }
        if (!normal) {
            return;
        }
        if (state != State.CREATING_GROUP) {
            lateCallbacksIgnored++;
            return;
        }
        createResultPending = false;
        if (!success) {
            beginCleanup("create_group_failed:error=" + errorCode, "error", now);
            return;
        }
        createSucceeded = true;
        state = State.VERIFYING_GROUP;
        phaseStartedAtMs = now;
        lastGroupPollAtMs = now;
        backend.requestGroupFacts();
    }

    void onConnectResult(boolean success, int errorCode) {
        long now = clock.elapsedRealtimeMs();
        if (state == State.DONE) {
            lateCallbacksIgnored++;
            return;
        }
        boolean normal = prepareEvent(now);
        if (state == State.CLEANING) {
            handleConnectResultInCleanup(success);
            return;
        }
        if (!normal) {
            return;
        }
        if (state != State.CONNECTING) {
            lateCallbacksIgnored++;
            return;
        }
        connectResultReceived = true;
        if (!success) {
            beginCleanup("connect_request_failed:error=" + errorCode, "error", now);
            return;
        }
        // ActionListener.onSuccess only means the framework accepted the request.
        // Normal system/peer consent and group formation are still pending.
        connectAccepted = true;
        state = State.VERIFYING_GROUP;
        phaseStartedAtMs = now;
        lastGroupPollAtMs = now;
        backend.requestGroupFacts();
    }

    void onCancelConnectResult(boolean success, int errorCode) {
        if (state == State.DONE) {
            lateCallbacksIgnored++;
            return;
        }
        if (state != State.CLEANING || cleanupPhase != CleanupPhase.WAIT_CANCEL) {
            lateCallbacksIgnored++;
            return;
        }
        long now = clock.elapsedRealtimeMs();
        cancelConnectCompleted = true;
        cancelConnectSucceeded = success;
        beginScopeVerify(now);
    }

    void onRemoveGroupResult(boolean success, int errorCode) {
        if (state == State.DONE) {
            lateCallbacksIgnored++;
            return;
        }
        if (state != State.CLEANING || cleanupPhase != CleanupPhase.REMOVING_GROUP) {
            lateCallbacksIgnored++;
            return;
        }
        long now = clock.elapsedRealtimeMs();
        removeGroupCompleted = true;
        removeGroupSucceeded = success;
        cleanupPhase = CleanupPhase.FINAL_VERIFY;
        phaseStartedAtMs = now;
        lastGroupPollAtMs = now;
        backend.requestGroupFacts();
    }

    /** Backend/channel lost: no further framework calls are possible. */
    void onBackendUnavailable(String reason) {
        if (state == State.DONE || state == State.IDLE) {
            return;
        }
        String safe = reason == null || !SAFE_REASON.matcher(reason).matches()
                ? "backend_unavailable" : reason;
        finishTerminal("error", safe, "backend_unavailable_unconfirmed");
    }

    // ------------------------------------------------------------------ cancel / tick

    boolean cancel(String reason) {
        long now = clock.elapsedRealtimeMs();
        if (state == State.IDLE || state == State.DONE) {
            return false;
        }
        String safe = reason != null && SAFE_REASON.matcher(reason).matches()
                ? reason : "user_cancel";
        if (state == State.CLEANING) {
            return true;
        }
        beginCleanup(safe, "cancelled", now);
        return true;
    }

    void onTick() {
        long now = clock.elapsedRealtimeMs();
        if (state == State.DONE || state == State.IDLE) {
            return;
        }
        if (state == State.CLEANING) {
            tickCleanup(now);
            return;
        }
        if (lease == null || !lease.isFresh(now)) {
            beginCleanup("lease_expired", "lease_expired", now);
            return;
        }
        String timeout = phaseTimeoutReason(now);
        if (timeout != null) {
            beginCleanup(timeout, "timeout", now);
            return;
        }
        if (state == State.VERIFYING_GROUP && now - lastGroupPollAtMs >= GROUP_POLL_INTERVAL_MS) {
            lastGroupPollAtMs = now;
            backend.requestGroupFacts();
        }
    }

    // ------------------------------------------------------------------ cleanup machinery

    private void beginCleanup(String reason, String status, long now) {
        if (state == State.DONE || state == State.CLEANING || state == State.IDLE) {
            return;
        }
        State before = state;
        cancelReason = reason;
        cancelStatus = status;
        state = State.CLEANING;
        cleanupStartedAtMs = now;
        phaseStartedAtMs = now;
        lastGroupPollAtMs = now;
        cleanupPhase = CleanupPhase.NONE;
        cleanupResult = "pending";

        boolean radioOpIssued = createRequested || connectRequested || groupEstablished;
        if (!radioOpIssued && (before == State.CHECKING_GROUP
                || before == State.CHECKING_CONNECTION || before == State.CHECKING_PEER)) {
            finishTerminal(status, reason, "not_needed_no_radio_operation");
            return;
        }
        if (role == Role.B2_JOIN_SELECTED_WINDOWS_GO && connectRequested && !groupEstablished
                && ((before == State.CONNECTING && !connectResultReceived)
                        || before == State.VERIFYING_GROUP)) {
            cancelConnectRequested = true;
            cleanupPhase = CleanupPhase.WAIT_CANCEL;
            backend.cancelConnect();
            return;
        }
        beginScopeVerify(now);
    }

    private void beginScopeVerify(long now) {
        cleanupPhase = CleanupPhase.VERIFY_SCOPE;
        phaseStartedAtMs = now;
        lastGroupPollAtMs = now;
        backend.requestGroupFacts();
    }

    private void handleCreateResultInCleanup(boolean success, long now) {
        createResultPending = false;
        if (success) {
            createSucceeded = true;
        }
        // A late create result may reveal the group; re-check scope before teardown.
        if (cleanupPhase == CleanupPhase.VERIFY_SCOPE) {
            beginScopeVerify(now);
        }
    }

    private void handleConnectResultInCleanup(boolean success) {
        connectResultReceived = true;
        if (success) {
            connectAccepted = true;
        }
        // Never activates from cleanup; scope verification decides teardown.
    }

    private void handleCleanupFacts(GroupFacts facts, long now) {
        if (cleanupPhase != CleanupPhase.VERIFY_SCOPE
                && cleanupPhase != CleanupPhase.FINAL_VERIFY) {
            lateCallbacksIgnored++;
            return;
        }
        boolean owned = facts.groupPresent && scopeMatches(facts);
        if (facts.groupPresent && owned) {
            if (cleanupPhase == CleanupPhase.VERIFY_SCOPE) {
                // Fresh facts verified the session scope immediately before teardown.
                scopeVerifiedBeforeTeardown = true;
                cleanupPhase = CleanupPhase.REMOVING_GROUP;
                phaseStartedAtMs = now;
                removeGroupRequested = true;
                removeGroupCompleted = false;
                removeGroupSucceeded = false;
                backend.removeGroup();
            } else {
                cleanupResult = "remove_not_confirmed";
                finishCleanup();
            }
        } else if (facts.groupPresent) {
            // Current group does not match this session: never remove it.
            cleanupResult = "scope_mismatch_not_removed";
            finishCleanup();
        } else if (cleanupPhase == CleanupPhase.VERIFY_SCOPE) {
            if (createResultPending) {
                // Wait (bounded by tick timeout) for the in-flight create result.
                return;
            }
            if (createRequested && createSucceeded && !groupEstablished) {
                // createGroup success can arrive just before the new group is
                // visible in requestGroupInfo. Do not declare verified absence
                // while a late test-owned group may still appear; tickCleanup
                // keeps polling for the bounded cleanup step.
                return;
            }
            cleanupResult = "verified_no_owned_group";
            finishCleanup();
        } else {
            cleanupResult = removeGroupRequested ? "owned_group_absent_confirmed"
                    : "verified_no_owned_group";
            finishCleanup();
        }
    }

    private void tickCleanup(long now) {
        long elapsed = now - phaseStartedAtMs;
        switch (cleanupPhase) {
            case WAIT_CANCEL:
                if (elapsed >= CLEANUP_STEP_TIMEOUT_MS) {
                    beginScopeVerify(now);
                }
                break;
            case VERIFY_SCOPE:
                boolean waitingForLateGroup = createResultPending
                        || (createRequested && createSucceeded && !groupEstablished);
                if (waitingForLateGroup) {
                    if (elapsed >= CLEANUP_STEP_TIMEOUT_MS) {
                        cleanupResult = createResultPending
                                ? "scope_verification_timeout_create_pending"
                                : "scope_verification_timeout";
                        finishCleanup();
                    } else if (now - lastGroupPollAtMs >= GROUP_POLL_INTERVAL_MS) {
                        lastGroupPollAtMs = now;
                        backend.requestGroupFacts();
                    }
                } else if (elapsed >= CLEANUP_STEP_TIMEOUT_MS) {
                    cleanupResult = "scope_verification_timeout";
                    finishCleanup();
                }
                break;
            case REMOVING_GROUP:
                if (elapsed >= CLEANUP_STEP_TIMEOUT_MS) {
                    cleanupPhase = CleanupPhase.FINAL_VERIFY;
                    phaseStartedAtMs = now;
                    lastGroupPollAtMs = now;
                    backend.requestGroupFacts();
                }
                break;
            case FINAL_VERIFY:
                if (elapsed >= CLEANUP_STEP_TIMEOUT_MS) {
                    cleanupResult = "final_verify_timeout";
                    finishCleanup();
                }
                break;
            default:
                break;
        }
    }

    private void finishCleanup() {
        finishTerminal(cancelStatus, cancelReason, cleanupResult);
    }

    /** Scoped ownership check. Fresh facts required before any removeGroup. */
    private boolean scopeMatches(GroupFacts facts) {
        if (!facts.groupPresent) {
            return false;
        }
        if (role == Role.B1_CREATE_TEMPORARY_GO_5GHZ) {
            return facts.localIsGroupOwner && facts.ephemeralCredentialsMatch;
        }
        return (!facts.localIsGroupOwner && facts.ownerMatchesSelectedPeer)
                || (facts.localIsGroupOwner && facts.connectedClientsContainSelectedPeer);
    }

    private void finishRefused(String reason) {
        finishTerminal("refused", reason, "not_applicable_no_radio_operation");
    }

    private void finishScopeMismatch() {
        finishTerminal("error", "group_scope_mismatch", "scope_mismatch_not_removed");
    }

    private void finishTerminal(String status, String reason, String cleanup) {
        if (state == State.DONE) {
            return;
        }
        state = State.DONE;
        outcome = new Outcome(role, status, reason, cleanup, scopeVerifiedBeforeTeardown,
                removeGroupRequested, removeGroupSucceeded, cancelConnectRequested,
                cancelConnectSucceeded, consentEvidence(), groupEstablished,
                lateCallbacksIgnored);
        if (listener != null) {
            try {
                listener.onFinished(outcome);
            } catch (RuntimeException ignored) {
                // Observer failure must not prevent terminal cleanup reporting.
            }
        }
    }

    private String consentEvidence() {
        if (role == Role.B1_CREATE_TEMPORARY_GO_5GHZ) {
            return "not_applicable_b1_android_go";
        }
        if (role == Role.B2_JOIN_SELECTED_WINDOWS_GO) {
            // connect onSuccess is only a request; group formation is the only
            // observed evidence that normal consent/connection completed.
            return groupEstablished ? "observed_group_connection" : "not_observed";
        }
        return "not_applicable";
    }
}
