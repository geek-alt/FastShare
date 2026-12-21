package com.fastshare.app;

/**
 * Pure callback collector for the temporary read-only WifiP2pManager probe.
 *
 * <p>Callbacks carry the token captured when that session was created. Late,
 * duplicate, foreign or post-timeout callbacks are ignored. Completion occurs
 * once after all three responses arrived, on timeout, or after a channel
 * loss; exactly one close action runs for the owned temporary channel.
 */
final class WifiDirectLiveEvidence {
    /** Bound for the temporary read-only probe; the dialog updates after this at most. */
    static final long DEFAULT_TIMEOUT_MS = 1500L;

    interface Listener {
        void onComplete(WifiDirectReadiness.LiveEvidence evidence);
    }

    private final int token;
    private final Runnable closeAction;
    private final Listener listener;
    private boolean active = true;
    private boolean closed;
    private boolean gotP2pState;
    private boolean gotGroupInfo;
    private boolean gotConnectionInfo;
    private Boolean p2pEnabled;
    private Boolean groupInfoPresent;
    private Boolean connectionGroupFormed;

    WifiDirectLiveEvidence(int token, Runnable closeAction, Listener listener) {
        if (listener == null) {
            throw new IllegalArgumentException("listener required");
        }
        this.token = token;
        this.closeAction = closeAction;
        this.listener = listener;
    }

    int token() {
        return token;
    }

    boolean isActive() {
        return active;
    }

    void onP2pState(int callbackToken, Boolean enabled) {
        if (!accepts(callbackToken) || gotP2pState) {
            return;
        }
        gotP2pState = true;
        p2pEnabled = enabled;
        completeIfReady();
    }

    void onGroupInfo(int callbackToken, Boolean present) {
        if (!accepts(callbackToken) || gotGroupInfo) {
            return;
        }
        gotGroupInfo = true;
        groupInfoPresent = present;
        completeIfReady();
    }

    void onConnectionInfo(int callbackToken, Boolean groupFormed) {
        if (!accepts(callbackToken) || gotConnectionInfo) {
            return;
        }
        gotConnectionInfo = true;
        connectionGroupFormed = groupFormed;
        completeIfReady();
    }

    /** Bound elapsed: missing answers remain unknown and complete the probe. */
    void timeout() {
        if (!active) {
            return;
        }
        finish();
    }

    /** Dismissal/stop/destroy: close once and never deliver a late result. */
    void cancel() {
        if (!active) {
            return;
        }
        active = false;
        closeOnce();
    }

    private boolean accepts(int callbackToken) {
        return active && callbackToken == token;
    }

    private void completeIfReady() {
        if (gotP2pState && gotGroupInfo && gotConnectionInfo) {
            finish();
        }
    }

    private void finish() {
        if (!active) {
            return;
        }
        active = false;
        closeOnce();
        listener.onComplete(new WifiDirectReadiness.LiveEvidence(
                p2pEnabled, groupInfoPresent, connectionGroupFormed));
    }

    private void closeOnce() {
        if (closed) {
            return;
        }
        closed = true;
        if (closeAction != null) {
            try {
                closeAction.run();
            } catch (RuntimeException ignored) {
                // Cleanup errors must not suppress the bounded result.
            }
        }
    }
}
