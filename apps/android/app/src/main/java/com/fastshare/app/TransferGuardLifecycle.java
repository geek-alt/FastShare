package com.fastshare.app;

/**
 * Tracks one transfer guard start/stop cycle without Android framework classes.
 *
 * <p>State transitions are synchronized and testable offline. A stop requested
 * before the service reports STARTED is deferred so the service can call
 * startForeground() in onStartCommand() and stop itself safely.
 */
final class TransferGuardLifecycle {
    private enum State { IDLE, STARTING, ACTIVE, STOP_AFTER_START }

    private State state = State.IDLE;

    synchronized boolean active() { return state == State.ACTIVE; }

    synchronized void starting() {
        state = State.STARTING;
    }

    synchronized void startFailed() {
        if (state == State.STARTING || state == State.STOP_AFTER_START) {
            state = State.IDLE;
        }
    }

    /** Called by the service after startForeground(). True means call stopSelf(). */
    synchronized boolean started() {
        if (state == State.STOP_AFTER_START) {
            state = State.IDLE;
            return true;
        }
        if (state == State.STARTING) {
            state = State.ACTIVE;
        }
        return false;
    }

    /** True when the caller must call stopService() now. False means deferred or idle. */
    synchronized boolean requestStop() {
        if (state == State.ACTIVE) {
            state = State.IDLE;
            return true;
        }
        if (state == State.STARTING) {
            state = State.STOP_AFTER_START;
        }
        return false;
    }
}
