package com.fastshare.app;

/**
 * Pure-Java service-active evidence for the debug-only Direct lab.
 *
 * <p>Runtime evidence is not the Activity focus/resume state. The debug lab
 * service arms this evidence only after startForeground() succeeded, and a
 * dedicated worker thread records a heartbeat only after verifying that the
 * service is still permitted to run (precise while-in-use location grant,
 * Location enabled, notifications enabled) and while the service is not
 * stopping. {@link #isActive(long)} is true only while armed, not deactivated,
 * and the last verified worker heartbeat is strictly younger than the fixed
 * age bound. A stopped, never-beating or stalled worker therefore fails closed.
 */
final class WifiDirectLabHeartbeat {
    /** A verified worker heartbeat older than this is stale/inactive. */
    static final long MAX_HEARTBEAT_AGE_MS = 300L;

    private final long maxAgeMs;
    private boolean armed;
    private boolean enabled;
    private boolean hadBeat;
    private long armedAtMs;
    private long lastBeatMs;

    WifiDirectLabHeartbeat() {
        this(MAX_HEARTBEAT_AGE_MS);
    }

    WifiDirectLabHeartbeat(long maxAgeMs) {
        if (maxAgeMs <= 0L) {
            throw new IllegalArgumentException("invalid_heartbeat_age");
        }
        this.maxAgeMs = maxAgeMs;
    }

    /** Called once after startForeground() returned and before worker start. */
    synchronized void arm(long nowElapsedMs) {
        if (nowElapsedMs < 0L) {
            throw new IllegalArgumentException("invalid_heartbeat_time");
        }
        armed = true;
        enabled = true;
        hadBeat = false;
        armedAtMs = nowElapsedMs;
        lastBeatMs = 0L;
    }

    /**
     * Records one worker heartbeat only while armed and still enabled. A
     * deactivated/stopped service can never be revived by a late beat.
     */
    synchronized boolean beat(long nowElapsedMs) {
        if (!armed || !enabled || nowElapsedMs < 0L) {
            return false;
        }
        if (hadBeat && nowElapsedMs < lastBeatMs) {
            return false; // non-monotonic clock reading is not trusted
        }
        if (nowElapsedMs < armedAtMs) {
            return false;
        }
        hadBeat = true;
        lastBeatMs = nowElapsedMs;
        return true;
    }

    /** Permanent fail-closed deactivation until an explicit new arm(). */
    synchronized void deactivate() {
        enabled = false;
    }

    synchronized boolean isArmed() {
        return armed;
    }

    synchronized boolean hadBeat() {
        return hadBeat;
    }

    synchronized long lastBeatMs() {
        return hadBeat ? lastBeatMs : -1L;
    }

    /**
     * Fresh verified worker heartbeat only: armed + enabled + at least one
     * beat + monotonic age strictly below the fixed bound.
     */
    synchronized boolean isActive(long nowElapsedMs) {
        if (!armed || !enabled || !hadBeat || nowElapsedMs < lastBeatMs) {
            return false;
        }
        long age = nowElapsedMs - lastBeatMs;
        return age >= 0L && age < maxAgeMs;
    }

    /**
     * True when armed runtime has no acceptable heartbeat: either a previous
     * beat aged out or no first beat arrived within the same fixed bound.
     * Used to stop the service fail-closed on worker startup stall/loss.
     */
    synchronized boolean isOverdue(long nowElapsedMs) {
        if (!armed || !enabled) {
            return false;
        }
        if (hadBeat) {
            return !isActive(nowElapsedMs);
        }
        return nowElapsedMs >= armedAtMs && nowElapsedMs - armedAtMs >= maxAgeMs;
    }

    synchronized long maxAgeMs() {
        return maxAgeMs;
    }
}
