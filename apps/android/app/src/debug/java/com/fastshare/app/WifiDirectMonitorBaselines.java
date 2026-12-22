package com.fastshare.app;

import java.util.Collection;
import java.util.HashSet;
import java.util.Set;

/**
 * Pure preservation-baseline state for the debug lab monitor collector.
 *
 * <p>Before a session is armed (!frozen), the collector continuously tracks
 * the current healthy platform state: valid Wi-Fi identity, validated VPN
 * handle/routes, mobile counters and the initial thermal baseline. Ordinary
 * background changes before the session starts must not poison readiness.
 * Missing, invalid or ambiguous evidence is never used to anchor a baseline
 * and still fails closed at the caller.
 *
 * <p>{@link #freeze(long, long)} is called once at session start after the
 * fresh verified worker heartbeat and healthy baseline checks pass. It
 * snapshots the current mobile counters; once frozen no baseline can change.
 * Any later Wi-Fi identity, VPN handle, route set, mobile counter or thermal
 * regression returns false/null as before, so changes after session start
 * remain fail-closed.
 */
final class WifiDirectMonitorBaselines {
    private boolean frozen;
    private String wifiIdentityHash;
    private boolean hasVpnBaseline;
    private long vpnHandle;
    private Set<Object> vpnRoutes;
    private int thermalBaseline = -1;
    private long mobileTx = -1L;
    private long mobileRx = -1L;

    synchronized void reset() {
        frozen = false;
        wifiIdentityHash = null;
        hasVpnBaseline = false;
        vpnHandle = 0L;
        vpnRoutes = null;
        thermalBaseline = -1;
        mobileTx = -1L;
        mobileRx = -1L;
    }

    synchronized boolean isFrozen() {
        return frozen;
    }

    /**
     * Freezes the pre-session baseline at session start. Idempotent while
     * frozen: an already-frozen baseline is never re-anchored. Returns true
     * only when the frozen mobile counter pair is readable (both >= 0), so
     * callers arming a session can fail closed before touching the radio.
     * Direct callers that ignore the result still get the poisoned baseline
     * for unreadable counters.
     */
    synchronized boolean freeze(long currentMobileTx, long currentMobileRx) {
        if (frozen) {
            return mobileTx >= 0L && mobileRx >= 0L;
        }
        frozen = true;
        if (currentMobileTx >= 0L && currentMobileRx >= 0L) {
            mobileTx = currentMobileTx;
            mobileRx = currentMobileRx;
            return true;
        }
        // Unreadable counters at freeze poison the frozen baseline so later
        // samples report unknown rather than inventing equality.
        mobileTx = -1L;
        mobileRx = -1L;
        return false;
    }

    /** True only when a frozen baseline holds a readable counter pair. */
    synchronized boolean frozenCountersReadable() {
        return frozen && mobileTx >= 0L && mobileRx >= 0L;
    }

    /**
     * Returns association health for the current Wi-Fi identity and wifi
     * check. While unfrozen, only valid current evidence (wifi==TRUE and an
     * explicit identity hash) re-anchors the baseline. Once frozen the
     * baseline never changes.
     */
    synchronized Boolean wifiAssociation(String identityHash, Boolean wifi) {
        if (!frozen && Boolean.TRUE.equals(wifi) && identityHash != null) {
            wifiIdentityHash = identityHash;
        }
        if (identityHash == null || wifiIdentityHash == null) {
            return null;
        }
        if (!identityHash.equals(wifiIdentityHash)) {
            return Boolean.FALSE;
        }
        if (wifi == null) {
            return null;
        }
        return wifi;
    }

    /**
     * Returns {vpn, routes} for the current app default network. While
     * unfrozen, only valid current evidence (VPN transport, validated,
     * internet, link properties with a default route and readable route set)
     * re-anchors the VPN handle and exact route set. Once frozen, no baseline
     * can change and any handle/route difference fails closed.
     */
    synchronized Boolean[] vpnAndRoutes(boolean hasVpn, long handle, boolean validated,
            boolean internet, boolean linkPropertiesPresent, boolean defaultRoute,
            Collection<?> currentRoutes) {
        if (!hasVpn) {
            return new Boolean[]{Boolean.FALSE, Boolean.FALSE};
        }
        if (handle <= 0L) {
            return new Boolean[]{null, null};
        }
        boolean routeEvidence = linkPropertiesPresent && currentRoutes != null;
        boolean validEvidence = validated && internet && routeEvidence && defaultRoute;
        if (!frozen && validEvidence) {
            hasVpnBaseline = true;
            vpnHandle = handle;
            vpnRoutes = new HashSet<Object>(currentRoutes);
        }
        if (!hasVpnBaseline) {
            return new Boolean[]{null, null};
        }
        Boolean vpn = validated && handle == vpnHandle;
        Boolean routes;
        if (!routeEvidence) {
            routes = null;
        } else if (!validated || !internet || handle != vpnHandle) {
            routes = Boolean.FALSE;
        } else {
            routes = defaultRoute && vpnRoutes != null
                    && vpnRoutes.equals(new HashSet<Object>(currentRoutes));
        }
        return new Boolean[]{vpn, routes};
    }

    /**
     * Thermal status must not rise above the earliest valid baseline; the
     * baseline is captured only while unfrozen and never creeps upward.
     */
    synchronized Boolean thermal(int status) {
        if (status < 0) {
            return null;
        }
        if (!frozen && thermalBaseline < 0) {
            thermalBaseline = status;
        }
        if (thermalBaseline < 0) {
            return null;
        }
        return status <= thermalBaseline;
    }

    /**
     * While unfrozen, every readable counter pair becomes the current
     * baseline and reports healthy. Once frozen, readable counters must match
     * the frozen pair exactly; unreadable counters remain null (unknown).
     */
    synchronized Boolean mobile(long tx, long rx) {
        if (tx < 0L || rx < 0L) {
            return null;
        }
        if (!frozen) {
            mobileTx = tx;
            mobileRx = rx;
            return Boolean.TRUE;
        }
        if (mobileTx < 0L || mobileRx < 0L) {
            return null;
        }
        return tx == mobileTx && rx == mobileRx;
    }
}
