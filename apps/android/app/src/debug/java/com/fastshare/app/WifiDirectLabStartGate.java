package com.fastshare.app;

/**
 * Fail-closed startup gate for the debug Direct lab preservation monitor.
 *
 * <p>The service arms {@link WifiDirectLabHeartbeat} before the file worker
 * starts, but a first worker tick can be delayed by executor scheduling. The
 * monitor collector/guard must not immediately sample "armed without any beat"
 * and latch active_lost. This gate records only a real verified worker beat
 * (never a fake beat) and permits monitor startup only after that beat has
 * completed. If the worker never beats, the existing heartbeat overdue check
 * in the service loop stops the runtime within the fixed heartbeat bound.
 */
final class WifiDirectLabStartGate {
    private final WifiDirectLabHeartbeat heartbeat;
    private boolean armed;
    private boolean firstBeatVerified;
    private boolean monitorStartPosted;

    WifiDirectLabStartGate(WifiDirectLabHeartbeat heartbeat) {
        if (heartbeat == null) {
            throw new IllegalArgumentException("heartbeat_required");
        }
        this.heartbeat = heartbeat;
    }

    /** Arms a fresh service runtime; monitor startup is never yet permitted. */
    synchronized void arm(long nowElapsedMs) {
        if (nowElapsedMs < 0L) {
            throw new IllegalArgumentException("invalid_start_time");
        }
        armed = true;
        firstBeatVerified = false;
        monitorStartPosted = false;
    }

    /** Retires the runtime; late worker ticks can no longer signal startup. */
    synchronized void disarm() {
        armed = false;
        firstBeatVerified = false;
        monitorStartPosted = false;
    }

    /**
     * Worker-thread entry point. Records one real heartbeat beat in the
     * shared heartbeat evidence and returns true exactly once when a fresh
     * verified beat permits the service to post monitor startup.
     */
    synchronized boolean onWorkerHeartbeat(long nowElapsedMs) {
        if (!armed) {
            return false;
        }
        // Both checks use the same just-captured worker timestamp. beat()
        // rejects a first beat at/after the fixed armed+maxAge deadline, so a
        // delayed worker start can never open the start gate.
        if (!heartbeat.beat(nowElapsedMs)) {
            return false;
        }
        if (!heartbeat.isActive(nowElapsedMs)) {
            return false;
        }
        firstBeatVerified = true;
        if (monitorStartPosted) {
            return false;
        }
        monitorStartPosted = true;
        return true;
    }

    /**
     * Main-thread check immediately before starting monitor threads/guard.
     * Permitted only for the armed runtime after a verified worker beat AND
     * while that heartbeat is still fresh on a clock read inside the heartbeat
     * lock; a stalled worker cannot start a monitor on stale evidence, and a
     * concurrent worker beat cannot falsely make fresh evidence look stale.
     */
    synchronized boolean monitorStartPermitted(WifiDirectBridgeCore.Clock clock) {
        return armed && firstBeatVerified && monitorStartPosted
                && heartbeat.isActiveNow(clock);
    }

    synchronized boolean isMonitorStartPosted() {
        return armed && monitorStartPosted;
    }

    synchronized boolean isFirstBeatVerified() {
        return armed && firstBeatVerified;
    }
}
