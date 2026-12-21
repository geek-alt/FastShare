package com.fastshare.app;

/**
 * Pure motion-state mapping for the transfer visual. Byte/packet streaks are
 * allowed only when actual transfer bytes are moving (TRANSFERRING and not
 * stalled). Preflight, waiting, stalled and terminal states never move bytes;
 * they show at most a subtle pending pulse (PENDING) or a static frame.
 */
final class TransferMotion {
    enum Mode {
        HIDDEN,
        PENDING,
        SENDING,
        RECEIVING,
        STALLED,
        FAILED
    }

    static final class State {
        final Mode mode;
        final boolean receiving;

        State(Mode mode, boolean receiving) {
            this.mode = mode;
            this.receiving = receiving;
        }

        /** True only when real transfer bytes are moving. */
        boolean byteMotion() {
            return mode == Mode.SENDING || mode == Mode.RECEIVING;
        }

        /** Subtle waiting/preflight pulse, distinct from byte/packet streaks. */
        boolean pendingPulse() {
            return mode == Mode.PENDING;
        }

        boolean terminal() {
            return mode == Mode.FAILED || mode == Mode.HIDDEN;
        }

        /**
         * Value animation may run only for active byte motion or pending pulse,
         * only with OS motion enabled and the view attached, foreground and visible.
         */
        boolean shouldAnimate(boolean motionEnabled, boolean attachedVisible) {
            return motionEnabled && attachedVisible && (byteMotion() || pendingPulse());
        }
    }

    private static final State HIDDEN_STATE = new State(Mode.HIDDEN, false);

    private TransferMotion() {
    }

    static State hidden() {
        return HIDDEN_STATE;
    }

    static State failed(boolean receiving) {
        return new State(Mode.FAILED, receiving);
    }

    static State pending(boolean receiving) {
        return new State(Mode.PENDING, receiving);
    }

    /** Maps live native transfer snapshot to visual motion. Never invents byte motion. */
    static State fromSnapshot(TransferProgressTracker.Snapshot snapshot, boolean receiving) {
        if (snapshot == null) {
            return HIDDEN_STATE;
        }
        switch (snapshot.stage) {
            case TRANSFERRING:
                if (snapshot.stalled) {
                    return new State(Mode.STALLED, receiving);
                }
                return new State(receiving ? Mode.RECEIVING : Mode.SENDING, receiving);
            case CONNECTING:
            case CHECKING:
            case AWAITING:
            case FINALIZING:
                return new State(Mode.PENDING, receiving);
            default:
                return HIDDEN_STATE;
        }
    }

    /** Local staging is preflight: pending pulse only, never byte streaks. */
    static State fromStagingSnapshot(LocalCopyProgressTracker.Snapshot snapshot) {
        if (snapshot == null) {
            return HIDDEN_STATE;
        }
        if (snapshot.stalled) {
            return new State(Mode.STALLED, false);
        }
        return new State(Mode.PENDING, false);
    }
}
