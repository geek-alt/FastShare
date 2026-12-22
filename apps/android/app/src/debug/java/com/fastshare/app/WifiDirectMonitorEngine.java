package com.fastshare.app;

/**
 * Pure, thread-safe v0.6B.1 preservation monitor/guard engine. Android wraps
 * it with a dedicated HandlerThread collector and an independent scheduled
 * guard; JVM tests drive the same logic with a manual clock/callbacks.
 *
 * <p>All freshness/cancellation decisions use caller-supplied monotonic
 * elapsedRealtime milliseconds. Every checker supplied by the collector is
 * nullable: a missing/unknown mandatory check makes {@code healthy=false}
 * with a fixed reason code. Unknown/false checks fail closed immediately on
 * the next guard tick; missing/stalled/stale sampling, stalled guard
 * heartbeats, host-lease loss and P2P evidence loss/staleness are bounded by
 * {@link #MAX_STALE_MS} (500 ms). Once armed, an unsafe latch dispatches the
 * emergency cancel callback exactly once. Baseline mode (not armed) is
 * read-only: it never dispatches cancellation and only reports safety.
 */
final class WifiDirectMonitorEngine {
    static final int VERSION = 1;
    static final String ENDPOINT = "android";
    static final long MAX_STALE_MS = 500L;
    static final long MIN_PUBLISH_INTERVAL_MS = 50L;

    /* Fixed reason codes. */
    static final String REASON_OK = "ok";
    static final String REASON_SAMPLING_MISSING = "sampling_missing";
    static final String REASON_SAMPLING_STALE = "sampling_stale";
    static final String REASON_COLLECTOR_STALLED = "collector_stalled";
    static final String REASON_GUARD_STALLED = "guard_stalled";
    static final String REASON_HOST_LOST = "host_lost";
    static final String REASON_EVIDENCE_TIMEOUT = "evidence_timeout";
    static final String REASON_P2P_EVIDENCE_LOST = "p2p_evidence_lost";
    static final String REASON_P2P_EVIDENCE_STALE = "p2p_evidence_stale";
    static final String REASON_WIFI_UNKNOWN = "wifi_unknown";
    static final String REASON_WIFI_FAILED = "wifi_failed";
    static final String REASON_VPN_UNKNOWN = "vpn_unknown";
    static final String REASON_VPN_FAILED = "vpn_failed";
    static final String REASON_ROUTES_UNKNOWN = "routes_unknown";
    static final String REASON_ROUTES_FAILED = "routes_failed";
    static final String REASON_FOREGROUND_UNKNOWN = "foreground_unknown";
    static final String REASON_FOREGROUND_LOST = "foreground_lost";
    static final String REASON_THERMAL_UNKNOWN = "thermal_unknown";
    static final String REASON_THERMAL_EXCEEDED = "thermal_exceeded";
    static final String REASON_MOBILE_UNKNOWN = "mobile_unknown";
    static final String REASON_MOBILE_CHANGED = "mobile_changed";
    static final String REASON_ASSOCIATION_UNKNOWN = "association_unknown";
    static final String REASON_ASSOCIATION_CHANGED = "association_changed";

    interface EmergencyCancel {
        void cancel(String reason);
    }

    /** Seven mandatory checks; null = unknown/unavailable. */
    static final class Checks {
        final Boolean wifi;
        final Boolean vpn;
        final Boolean routes;
        final Boolean foreground;
        final Boolean thermal;
        final Boolean mobile;
        final Boolean association;

        Checks(Boolean wifi, Boolean vpn, Boolean routes, Boolean foreground, Boolean thermal,
                Boolean mobile, Boolean association) {
            this.wifi = wifi;
            this.vpn = vpn;
            this.routes = routes;
            this.foreground = foreground;
            this.thermal = thermal;
            this.mobile = mobile;
            this.association = association;
        }

        static Checks allTrue() {
            return new Checks(true, true, true, true, true, true, true);
        }

        static Checks unknown() {
            return new Checks(null, null, null, null, null, null, null);
        }

        boolean allExplicitlyTrue() {
            return Boolean.TRUE.equals(wifi) && Boolean.TRUE.equals(vpn)
                    && Boolean.TRUE.equals(routes) && Boolean.TRUE.equals(foreground)
                    && Boolean.TRUE.equals(thermal) && Boolean.TRUE.equals(mobile)
                    && Boolean.TRUE.equals(association);
        }

        String failureReason() {
            String reason = oneCheck(wifi, REASON_WIFI_UNKNOWN, REASON_WIFI_FAILED);
            if (reason != null) {
                return reason;
            }
            reason = oneCheck(vpn, REASON_VPN_UNKNOWN, REASON_VPN_FAILED);
            if (reason != null) {
                return reason;
            }
            reason = oneCheck(routes, REASON_ROUTES_UNKNOWN, REASON_ROUTES_FAILED);
            if (reason != null) {
                return reason;
            }
            reason = oneCheck(foreground, REASON_FOREGROUND_UNKNOWN, REASON_FOREGROUND_LOST);
            if (reason != null) {
                return reason;
            }
            reason = oneCheck(thermal, REASON_THERMAL_UNKNOWN, REASON_THERMAL_EXCEEDED);
            if (reason != null) {
                return reason;
            }
            reason = oneCheck(mobile, REASON_MOBILE_UNKNOWN, REASON_MOBILE_CHANGED);
            if (reason != null) {
                return reason;
            }
            return oneCheck(association, REASON_ASSOCIATION_UNKNOWN,
                    REASON_ASSOCIATION_CHANGED);
        }

        private static String oneCheck(Boolean value, String unknown, String failed) {
            if (value == null) {
                return unknown;
            }
            return value.booleanValue() ? null : failed;
        }

        boolean sameAs(Checks other) {
            if (other == null) {
                return false;
            }
            return equal(wifi, other.wifi) && equal(vpn, other.vpn) && equal(routes, other.routes)
                    && equal(foreground, other.foreground) && equal(thermal, other.thermal)
                    && equal(mobile, other.mobile) && equal(association, other.association);
        }

        private static boolean equal(Boolean a, Boolean b) {
            return a == null ? b == null : a.equals(b);
        }
    }

    /** Bridge-supplied safety inputs; all timestamps are elapsedRealtime ms. */
    static final class BridgeState {
        final boolean hostLeaseActive;
        final long hostDeadlineMs;
        /** >0 only while starting before first validated connected evidence. */
        final long establishmentDeadlineMs;
        /** True only while a connected session is active (never during teardown). */
        final boolean p2pRequired;
        final boolean p2pValid;
        final long p2pLastValidatedAtMs;

        /** Backward-compatible 5-argument form (no establishment deadline). */
        BridgeState(boolean hostLeaseActive, long hostDeadlineMs, boolean p2pRequired,
                boolean p2pValid, long p2pLastValidatedAtMs) {
            this(hostLeaseActive, hostDeadlineMs, 0L, p2pRequired, p2pValid,
                    p2pLastValidatedAtMs);
        }

        BridgeState(boolean hostLeaseActive, long hostDeadlineMs,
                long establishmentDeadlineMs, boolean p2pRequired, boolean p2pValid,
                long p2pLastValidatedAtMs) {
            this.hostLeaseActive = hostLeaseActive;
            this.hostDeadlineMs = hostDeadlineMs;
            this.establishmentDeadlineMs = establishmentDeadlineMs;
            this.p2pRequired = p2pRequired;
            this.p2pValid = p2pValid;
            this.p2pLastValidatedAtMs = p2pLastValidatedAtMs;
        }

        static BridgeState none() {
            return new BridgeState(false, 0L, 0L, false, false, 0L);
        }
    }

    static final class Status {
        final int seq;
        final long sampledMs;
        final long elapsedMs;
        final boolean healthy;
        final String reason;
        final Checks checks;

        Status(int seq, long sampledMs, long elapsedMs, boolean healthy, String reason,
                Checks checks) {
            this.seq = seq;
            this.sampledMs = sampledMs;
            this.elapsedMs = elapsedMs;
            this.healthy = healthy;
            this.reason = reason;
            this.checks = checks;
        }
    }

    private final EmergencyCancel emergencyCancel;

    private boolean armed;
    private boolean latchedUnsafe;
    private String latchReason;
    private boolean cancelDispatched;
    private String pendingCancelReason;

    private boolean hasSample;
    private long sampledMs;
    private long elapsedMs;
    private Checks checks = Checks.unknown();
    private long lastSampleGeneration;
    private boolean hasCollectorHeartbeat;
    private long lastCollectorHeartbeatMs;
    private boolean hasGuardTick;
    private long lastGuardTickMs;

    private boolean hasUnpublished;
    private int publishSeq;
    private long lastPublishMs;

    private boolean hasPublished;
    private boolean publishedHealthy;
    private String publishedReason = "";
    private long publishedSampledMs = -1L;
    private long publishedElapsedMs = -1L;
    private Checks publishedChecks = Checks.unknown();

    private boolean latestHealthy;
    private String latestReason = REASON_SAMPLING_MISSING;
    private Checks latestChecks = Checks.unknown();
    private long latestSampledMs;
    private long latestElapsedMs;

    WifiDirectMonitorEngine(EmergencyCancel emergencyCancel) {
        this.emergencyCancel = emergencyCancel;
    }

    /**
     * Clears per-run samples/latches but keeps seq and the publish rate-limit
     * anchor monotonic across foreground baseline runs.
     */
    synchronized void resetForNewMonitoring() {
        armed = false;
        latchedUnsafe = false;
        latchReason = null;
        cancelDispatched = false;
        pendingCancelReason = null;
        hasSample = false;
        sampledMs = 0L;
        elapsedMs = 0L;
        checks = Checks.unknown();
        lastSampleGeneration = 0L;
        hasCollectorHeartbeat = false;
        lastCollectorHeartbeatMs = 0L;
        hasGuardTick = false;
        lastGuardTickMs = 0L;
        hasUnpublished = false;
        hasPublished = false;
        publishedHealthy = false;
        publishedReason = "";
        publishedSampledMs = -1L;
        publishedElapsedMs = -1L;
        publishedChecks = Checks.unknown();
        latestHealthy = false;
        latestReason = REASON_SAMPLING_MISSING;
        latestChecks = Checks.unknown();
        latestSampledMs = 0L;
        latestElapsedMs = 0L;
    }

    synchronized void armSession() {
        armed = true;
        latchedUnsafe = false;
        latchReason = null;
        cancelDispatched = false;
        pendingCancelReason = null;
        hasUnpublished = true;
    }

    synchronized void disarmSession(long now, BridgeState bridge) {
        armed = false;
        latchedUnsafe = false;
        latchReason = null;
        cancelDispatched = false;
        pendingCancelReason = null;
        hasUnpublished = true;
        evaluate(now, bridge == null ? BridgeState.none() : bridge, false);
    }

    synchronized boolean isArmed() {
        return armed;
    }

    synchronized boolean isLatchedUnsafe() {
        return latchedUnsafe;
    }

    synchronized String latchReason() {
        return latchReason;
    }

    synchronized void onCollectorHeartbeat(long now) {
        if (now >= 0L && (!hasCollectorHeartbeat || now > lastCollectorHeartbeatMs)) {
            hasCollectorHeartbeat = true;
            lastCollectorHeartbeatMs = now;
        }
    }

    /**
     * Collector sample callback. Generation must strictly increase and the
     * collection timestamp must be monotonic. Duplicate, older, future or
     * delayed (>500 ms) callbacks are rejected: a delayed callback can only
     * latch {@code sampling_stale} (armed) or report unhealthy baseline; it
     * never overwrites a newer stored sample or clears a latch.
     */
    boolean onSample(long now, long generation, long collectedAtMs, long elapsed,
            Checks sampleChecks, BridgeState bridge) {
        return onSample(() -> now, generation, collectedAtMs, elapsed, sampleChecks, bridge);
    }

    boolean onSample(WifiDirectBridgeCore.Clock clock, long generation, long collectedAtMs,
            long elapsed, Checks sampleChecks, BridgeState bridge) {
        boolean accepted = false;
        synchronized (this) {
            // A guard tick can run during platform.json publication. Evaluate
            // under the same lock as the tick, retaining the original sample age.
            long now = clock.elapsedRealtimeMs();
            if (generation <= lastSampleGeneration) {
                // Duplicate or out-of-order generation: fully ignored.
            } else {
                lastSampleGeneration = generation;
                boolean invalidTimestamp = collectedAtMs < 0L || collectedAtMs > now;
                if (invalidTimestamp) {
                    // Reject impossible timestamps without altering state.
                } else if (now - collectedAtMs > MAX_STALE_MS) {
                    // A delayed callback older than 500 ms from collection never
                    // overwrites a stored sample; armed it latches unsafe.
                    if (armed) {
                        if (!latchedUnsafe) {
                            latchUnsafe(REASON_SAMPLING_STALE);
                        }
                    } else {
                        latestHealthy = false;
                        latestReason = REASON_SAMPLING_STALE;
                        markUnpublishedIfChanged();
                    }
                } else if (hasSample && collectedAtMs < sampledMs) {
                    // Out-of-order fresh callback for an older sample: reject.
                } else {
                    hasCollectorHeartbeat = true;
                    lastCollectorHeartbeatMs = Math.max(lastCollectorHeartbeatMs, now);
                    hasSample = true;
                    sampledMs = collectedAtMs;
                    elapsedMs = Math.max(0L, elapsed);
                    checks = sampleChecks == null ? Checks.unknown() : sampleChecks;
                    evaluate(now, bridge == null ? BridgeState.none() : bridge, false);
                    accepted = true;
                }
            }
        }
        dispatchPendingCancel();
        return accepted;
    }

    /**
     * Independent scheduled guard tick. Delayed/duplicate ticks (now not
     * greater than the last tick) are ignored; a gap larger than 500 ms is
     * itself unsafe. Also refreshes health when bridge lease/P2P state
     * changed since the last sample.
     */
    void onGuardTick(long now, BridgeState bridge) {
        boolean valid = false;
        synchronized (this) {
            if (hasGuardTick && now <= lastGuardTickMs) {
                valid = false;
            } else {
                boolean guardGap = hasGuardTick && now - lastGuardTickMs > MAX_STALE_MS;
                hasGuardTick = true;
                lastGuardTickMs = now;
                evaluate(now, bridge == null ? BridgeState.none() : bridge, guardGap);
                valid = true;
            }
        }
        if (valid) {
            dispatchPendingCancel();
        }
    }

    /**
     * Immediate bridge-state re-evaluation (lease renewal, host lease loss,
     * P2P evidence loss/freshness) without waiting for the next tick.
     */
    void onBridgeState(long now, BridgeState bridge) {
        synchronized (this) {
            evaluate(now, bridge == null ? BridgeState.none() : bridge, false);
        }
        dispatchPendingCancel();
    }

    private void evaluate(long now, BridgeState bridge, boolean guardGap) {
        Checks currentChecks = hasSample ? checks : Checks.unknown();
        latestChecks = currentChecks;
        latestSampledMs = hasSample ? sampledMs : 0L;
        latestElapsedMs = hasSample ? elapsedMs : 0L;
        String reason = null;
        if (guardedHeartbeatStale(now) || guardGap) {
            reason = REASON_GUARD_STALLED;
        } else if (!hasSample) {
            reason = REASON_SAMPLING_MISSING;
        } else if (!hasCollectorHeartbeat
                || now - lastCollectorHeartbeatMs > MAX_STALE_MS) {
            reason = REASON_COLLECTOR_STALLED;
        } else if (now < sampledMs || now - sampledMs > MAX_STALE_MS
                || elapsedMs > MAX_STALE_MS) {
            reason = REASON_SAMPLING_STALE;
        } else {
            reason = currentChecks.failureReason();
        }
        if (reason == null && armed) {
            if (!bridge.hostLeaseActive || now >= bridge.hostDeadlineMs) {
                reason = REASON_HOST_LOST;
            } else if (bridge.establishmentDeadlineMs > 0L
                    && now >= bridge.establishmentDeadlineMs) {
                reason = REASON_EVIDENCE_TIMEOUT;
            } else if (bridge.p2pRequired) {
                if (!bridge.p2pValid || bridge.p2pLastValidatedAtMs <= 0L) {
                    // Connected loss latches immediately; no initial grace.
                    reason = REASON_P2P_EVIDENCE_LOST;
                } else if (bridge.p2pLastValidatedAtMs > now
                        || now - bridge.p2pLastValidatedAtMs >= MAX_STALE_MS) {
                    reason = REASON_P2P_EVIDENCE_STALE;
                }
            }
        }
        if (armed && latchedUnsafe) {
            latestHealthy = false;
            latestReason = latchReason;
        } else if (reason != null) {
            latestHealthy = false;
            latestReason = reason;
            if (armed) {
                latchUnsafe(reason);
            }
        } else {
            latestHealthy = true;
            latestReason = REASON_OK;
        }
        markUnpublishedIfChanged();
    }

    private boolean guardedHeartbeatStale(long now) {
        return hasGuardTick && (now < lastGuardTickMs
                || now - lastGuardTickMs > MAX_STALE_MS);
    }

    private void latchUnsafe(String reason) {
        latchedUnsafe = true;
        latchReason = reason;
        latestHealthy = false;
        latestReason = reason;
        hasUnpublished = true;
        if (!cancelDispatched) {
            cancelDispatched = true;
            pendingCancelReason = reason;
        }
    }

    /** Runs outside the engine monitor so cancellation never nests locks. */
    private void dispatchPendingCancel() {
        String reason;
        synchronized (this) {
            reason = pendingCancelReason;
            pendingCancelReason = null;
        }
        if (reason == null) {
            return;
        }
        if (emergencyCancel != null) {
            try {
                emergencyCancel.cancel(reason);
            } catch (RuntimeException ignored) {
                // Cancellation dispatch is best effort at this boundary.
            }
        }
    }

    private void markUnpublishedIfChanged() {
        boolean changed = !hasPublished
                || latestHealthy != publishedHealthy
                || !latestReason.equals(publishedReason)
                || latestSampledMs != publishedSampledMs
                || latestElapsedMs != publishedElapsedMs
                || !latestChecks.sameAs(publishedChecks);
        if (changed) {
            hasUnpublished = true;
        }
    }

    /**
     * Returns the latest monitor JSON when there is an unpublished change and
     * at least 50 ms passed since the previous publish; otherwise null.
     * Callers atomically write the returned string to monitor.json.
     */
    synchronized String pollPublishJson(long now) {
        if (!hasUnpublished) {
            return null;
        }
        if (lastPublishMs > 0L && now - lastPublishMs < MIN_PUBLISH_INTERVAL_MS) {
            return null;
        }
        publishSeq++;
        lastPublishMs = now;
        hasUnpublished = false;
        hasPublished = true;
        publishedHealthy = latestHealthy;
        publishedReason = latestReason;
        publishedSampledMs = latestSampledMs;
        publishedElapsedMs = latestElapsedMs;
        publishedChecks = latestChecks;
        return buildJson(publishSeq, latestSampledMs, latestElapsedMs, latestHealthy,
                latestReason, latestChecks);
    }

    /**
     * Read-only baseline gate (foreground before prepare): all mandatory
     * checks explicitly true from fresh, non-stalled sampling and guard
     * heartbeats, with no armed latch active.
     */
    synchronized boolean isBaselineHealthy(long now) {
        if (armed || latchedUnsafe || !hasSample) {
            return false;
        }
        if (!hasGuardTick || now < lastGuardTickMs
                || now - lastGuardTickMs > MAX_STALE_MS) {
            return false;
        }
        if (!hasCollectorHeartbeat
                || now - lastCollectorHeartbeatMs > MAX_STALE_MS) {
            return false;
        }
        if (now < sampledMs || now - sampledMs > MAX_STALE_MS || elapsedMs > MAX_STALE_MS) {
            return false;
        }
        return checks.allExplicitlyTrue();
    }

    synchronized Status latestStatus() {
        return new Status(publishSeq, latestSampledMs, latestElapsedMs, latestHealthy,
                latestReason, latestChecks);
    }

    synchronized int publishedSeq() {
        return publishSeq;
    }

    synchronized long lastPublishMs() {
        return lastPublishMs;
    }

    static String buildJson(int seq, long sampledMs, long elapsedMs, boolean healthy,
            String reason, Checks value) {
        Checks c = value == null ? Checks.unknown() : value;
        DiagJson j = new DiagJson();
        j.put("version", VERSION);
        j.put("endpoint", ENDPOINT);
        j.put("seq", seq);
        j.put("sampled_ms", sampledMs);
        j.put("elapsed_ms", elapsedMs);
        j.put("healthy", healthy);
        j.put("reason", reason == null ? REASON_SAMPLING_MISSING : reason);
        DiagJson checksJson = new DiagJson();
        putNullableBool(checksJson, "wifi", c.wifi);
        putNullableBool(checksJson, "vpn", c.vpn);
        putNullableBool(checksJson, "routes", c.routes);
        putNullableBool(checksJson, "foreground", c.foreground);
        putNullableBool(checksJson, "thermal", c.thermal);
        putNullableBool(checksJson, "mobile", c.mobile);
        putNullableBool(checksJson, "association", c.association);
        j.put("checks", checksJson);
        return j.done();
    }

    private static void putNullableBool(DiagJson j, String key, Boolean value) {
        if (value == null) {
            j.put(key, (String) null);
        } else {
            j.put(key, value.booleanValue());
        }
    }
}
