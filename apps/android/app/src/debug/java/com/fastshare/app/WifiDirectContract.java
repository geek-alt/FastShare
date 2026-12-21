package com.fastshare.app;

/**
 * Pure-Java contract types for the debug-only Wi-Fi Direct bench adapter.
 * No Android imports so JVM tests exercise the same authorization, lease and
 * outcome objects the device uses.
 */
public final class WifiDirectContract {
    /** Authorization for one role is valid for at most 60 s and can be used once. */
    public static final long MAX_AUTHORIZATION_TTL_MS = 60_000L;
    /** A caller-refreshed monitoring lease is valid for at most 10 s. */
    public static final long MAX_LEASE_TTL_MS = 10_000L;

    private WifiDirectContract() {
    }

    public enum Role {
        B1_CREATE_TEMPORARY_GO_5GHZ("B1"),
        B2_JOIN_SELECTED_WINDOWS_GO("B2");

        public final String code;

        Role(String code) {
            this.code = code;
        }
    }

    /** Bridge configuration names shared with the Windows host. */
    public enum Config {
        B1_A_ANDROID_GO_5GHZ("B1-A", Role.B1_CREATE_TEMPORARY_GO_5GHZ, true),
        B1_B_JOIN_5GHZ_IF_SUPPORTED("B1-B", Role.B2_JOIN_SELECTED_WINDOWS_GO, true),
        B1_C_ANDROID_GO_AUTO("B1-C", Role.B1_CREATE_TEMPORARY_GO_5GHZ, false),
        B1_D_JOIN_AUTO("B1-D", Role.B2_JOIN_SELECTED_WINDOWS_GO, false);

        public final String code;
        public final Role role;
        /** True when the command requests the 5 GHz band and requires device support. */
        public final boolean requires5GhzBand;

        Config(String code, Role role, boolean requires5GhzBand) {
            this.code = code;
            this.role = role;
            this.requires5GhzBand = requires5GhzBand;
        }

        public boolean isJoin() {
            return role == Role.B2_JOIN_SELECTED_WINDOWS_GO;
        }

        public static Config fromCode(String code) {
            if (code != null) {
                for (Config config : values()) {
                    if (config.code.equals(code)) {
                        return config;
                    }
                }
            }
            return null;
        }
    }

    /**
     * Explicit, single-use, per-role authorization. Created only by the future
     * watchdog caller after separate approval; the adapter never creates one.
     */
    public static final class Authorization {
        public final Role role;
        public final long issuedAtElapsedMs;
        public final long expiresAtElapsedMs;
        private boolean consumed;

        private Authorization(Role role, long issuedAtElapsedMs, long expiresAtElapsedMs) {
            this.role = role;
            this.issuedAtElapsedMs = issuedAtElapsedMs;
            this.expiresAtElapsedMs = expiresAtElapsedMs;
        }

        public static Authorization issue(Role role, long nowElapsedMs, long ttlMs) {
            if (role == null) {
                throw new IllegalArgumentException("role_required");
            }
            if (ttlMs <= 0L || ttlMs > MAX_AUTHORIZATION_TTL_MS) {
                throw new IllegalArgumentException("invalid_authorization_ttl");
            }
            return new Authorization(role, nowElapsedMs, nowElapsedMs + ttlMs);
        }

        /** Returns null when the authorization is consumed, otherwise a refusal code. */
        synchronized String validateAndConsume(Role requestedRole, long nowElapsedMs) {
            if (role != requestedRole) {
                return "authorization_role_mismatch";
            }
            if (consumed) {
                return "authorization_consumed";
            }
            if (nowElapsedMs < issuedAtElapsedMs || nowElapsedMs > expiresAtElapsedMs) {
                return "authorization_expired";
            }
            consumed = true;
            return null;
        }

        public synchronized boolean isConsumed() {
            return consumed;
        }
    }

    /**
     * Fresh monitoring lease. The future watchdog caller must refresh it (at
     * most {@link #MAX_LEASE_TTL_MS} per refresh) while a session is active.
     * If the lease is missing, stale or revoked, the core cancels and cleans up.
     */
    public static final class MonitoringLease {
        private long expiresAtElapsedMs;
        private boolean revoked;

        public MonitoringLease(long nowElapsedMs, long ttlMs) {
            this.expiresAtElapsedMs = nowElapsedMs + validTtl(ttlMs);
        }

        public synchronized boolean refresh(long nowElapsedMs, long ttlMs) {
            if (revoked) {
                return false;
            }
            this.expiresAtElapsedMs = nowElapsedMs + validTtl(ttlMs);
            return true;
        }

        public synchronized void revoke() {
            revoked = true;
        }

        public synchronized boolean isFresh(long nowElapsedMs) {
            return !revoked && nowElapsedMs <= expiresAtElapsedMs;
        }

        public synchronized boolean isRevoked() {
            return revoked;
        }

        public synchronized long expiresAtElapsedMs() {
            return expiresAtElapsedMs;
        }

        private static long validTtl(long ttlMs) {
            if (ttlMs <= 0L || ttlMs > MAX_LEASE_TTL_MS) {
                throw new IllegalArgumentException("invalid_lease_ttl");
            }
            return ttlMs;
        }
    }

    /** Device/platform facts checked fail-closed before any radio operation. */
    public static final class Environment {
        public final int sdkInt;
        public final boolean wifiDirectFeature;
        public final boolean nearbyWifiDevicesGranted;
        public final boolean fineLocationGranted;
        public final boolean changeWifiStateGranted;
        public final boolean accessWifiStateGranted;
        /** WifiManager.is5GHzBandSupported(); required only for the 5 GHz configs. */
        public final boolean fiveGhzSupported;
        /**
         * LocationManager available and Location Mode enabled. Checked before
         * any join that uses WifiP2pManager.requestPeers; never changed by app.
         */
        public final boolean locationModeEnabled;

        public Environment(int sdkInt, boolean wifiDirectFeature,
                boolean nearbyWifiDevicesGranted, boolean fineLocationGranted,
                boolean changeWifiStateGranted, boolean accessWifiStateGranted) {
            this(sdkInt, wifiDirectFeature, nearbyWifiDevicesGranted, fineLocationGranted,
                    changeWifiStateGranted, accessWifiStateGranted, true, true);
        }

        public Environment(int sdkInt, boolean wifiDirectFeature,
                boolean nearbyWifiDevicesGranted, boolean fineLocationGranted,
                boolean changeWifiStateGranted, boolean accessWifiStateGranted,
                boolean fiveGhzSupported) {
            this(sdkInt, wifiDirectFeature, nearbyWifiDevicesGranted, fineLocationGranted,
                    changeWifiStateGranted, accessWifiStateGranted, fiveGhzSupported, true);
        }

        public Environment(int sdkInt, boolean wifiDirectFeature,
                boolean nearbyWifiDevicesGranted, boolean fineLocationGranted,
                boolean changeWifiStateGranted, boolean accessWifiStateGranted,
                boolean fiveGhzSupported, boolean locationModeEnabled) {
            this.sdkInt = sdkInt;
            this.wifiDirectFeature = wifiDirectFeature;
            this.nearbyWifiDevicesGranted = nearbyWifiDevicesGranted;
            this.fineLocationGranted = fineLocationGranted;
            this.changeWifiStateGranted = changeWifiStateGranted;
            this.accessWifiStateGranted = accessWifiStateGranted;
            this.fiveGhzSupported = fiveGhzSupported;
            this.locationModeEnabled = locationModeEnabled;
        }
    }

    public static final class StartResult {
        public final boolean accepted;
        public final String reason;

        private StartResult(boolean accepted, String reason) {
            this.accepted = accepted;
            this.reason = reason;
        }

        static StartResult accepted() {
            return new StartResult(true, null);
        }

        public static StartResult refused(String reason) {
            return new StartResult(false, reason);
        }
    }

    /**
     * Privacy-safe boolean facts read from the current framework group for
     * scoped ownership checks. No addresses, names or credentials.
     */
    public static final class GroupFacts {
        public final boolean groupPresent;
        public final boolean localIsGroupOwner;
        /** Current group name/passphrase match the ephemeral B1 credentials generated for this session. */
        public final boolean ephemeralCredentialsMatch;
        /** Current group owner device address equals the caller-selected B2 peer. */
        public final boolean ownerMatchesSelectedPeer;
        /** Connected client list contains the caller-selected B2 peer. */
        public final boolean connectedClientsContainSelectedPeer;

        private GroupFacts(boolean groupPresent, boolean localIsGroupOwner,
                boolean ephemeralCredentialsMatch, boolean ownerMatchesSelectedPeer,
                boolean connectedClientsContainSelectedPeer) {
            this.groupPresent = groupPresent;
            this.localIsGroupOwner = localIsGroupOwner;
            this.ephemeralCredentialsMatch = ephemeralCredentialsMatch;
            this.ownerMatchesSelectedPeer = ownerMatchesSelectedPeer;
            this.connectedClientsContainSelectedPeer = connectedClientsContainSelectedPeer;
        }

        public static GroupFacts absent() {
            return new GroupFacts(false, false, false, false, false);
        }

        public static GroupFacts present(boolean localIsGroupOwner,
                boolean ephemeralCredentialsMatch, boolean ownerMatchesSelectedPeer,
                boolean connectedClientsContainSelectedPeer) {
            return new GroupFacts(true, localIsGroupOwner, ephemeralCredentialsMatch,
                    ownerMatchesSelectedPeer, connectedClientsContainSelectedPeer);
        }
    }

    /** Terminal, privacy-safe outcome of one authorized session. */
    public static final class Outcome {
        public final Role role;
        public final String status;
        public final String reason;
        public final String cleanup;
        public final boolean scopeVerifiedBeforeTeardown;
        public final boolean removeGroupCalled;
        public final boolean removeGroupSucceeded;
        public final boolean cancelConnectCalled;
        public final boolean cancelConnectSucceeded;
        public final String consentEvidence;
        public final boolean reachedActive;
        public final int lateCallbacksIgnored;

        Outcome(Role role, String status, String reason, String cleanup,
                boolean scopeVerifiedBeforeTeardown, boolean removeGroupCalled,
                boolean removeGroupSucceeded, boolean cancelConnectCalled,
                boolean cancelConnectSucceeded, String consentEvidence,
                boolean reachedActive, int lateCallbacksIgnored) {
            this.role = role;
            this.status = status;
            this.reason = reason;
            this.cleanup = cleanup;
            this.scopeVerifiedBeforeTeardown = scopeVerifiedBeforeTeardown;
            this.removeGroupCalled = removeGroupCalled;
            this.removeGroupSucceeded = removeGroupSucceeded;
            this.cancelConnectCalled = cancelConnectCalled;
            this.cancelConnectSucceeded = cancelConnectSucceeded;
            this.consentEvidence = consentEvidence;
            this.reachedActive = reachedActive;
            this.lateCallbacksIgnored = lateCallbacksIgnored;
        }

        public String toJson() {
            DiagJson j = new DiagJson();
            j.put("schema", "fastshare.wifi_direct_session.v1");
            j.put("role", role == null ? null : role.code);
            j.put("status", status);
            j.put("reason", reason);
            j.put("cleanup", cleanup);
            j.put("scope_verified_before_teardown", scopeVerifiedBeforeTeardown);
            j.put("remove_group_called", removeGroupCalled);
            j.put("remove_group_succeeded", removeGroupSucceeded);
            j.put("cancel_connect_called", cancelConnectCalled);
            j.put("cancel_connect_succeeded", cancelConnectSucceeded);
            j.put("consent_evidence", consentEvidence);
            j.put("reached_active", reachedActive);
            j.put("late_callbacks_ignored", lateCallbacksIgnored);
            return j.done();
        }
    }
}
