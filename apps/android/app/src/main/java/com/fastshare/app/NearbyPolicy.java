package com.fastshare.app;

/** Pure bounded-nearby timing, labels and honest empty/ready guidance. */
final class NearbyPolicy {
    /** Sender Find nearby runs to completion for up to eight seconds, never a two-second empty. */
    static final long SCAN_BUDGET_MS = 8000L;
    /** One-tap nearby visibility expires after ten minutes without interrupting receive/transfer. */
    static final long RECEIVE_NEARBY_BUDGET_MS = 10L * 60L * 1000L;
    static final String RECEIVE_NEARBY_LABEL = "Receive nearby";
    static final String STOP_NEARBY_LABEL = "Stop nearby";
    static final String RECEIVE_PRIVATELY_LABEL = "Receive privately";
    static final String RECEIVE_PRIVATELY_DESCRIPTION =
            "Start receiving without nearby visibility";
    static final String MANUAL_INVITATION_LABEL = "Enter invitation";

    private NearbyPolicy() {
    }

    static String receiveNearbyHelper(String selectedName) {
        if (selectedName == null || selectedName.trim().isEmpty()) {
            return "Pair or choose a saved device first. For up to 10 minutes, anyone on this Wi-Fi can see this phone's name; only your selected saved device can send, and every offer still asks you.";
        }
        return "For up to 10 minutes, anyone on this Wi-Fi can see this phone's name; only "
                + selectedName + " can send, and every offer still asks you.";
    }

    static String scanTimeoutMessage(int distinctResults, boolean matchedSelected,
                                     String matchedName, boolean hasSavedPeers) {
        if (distinctResults <= 0) {
            if (hasSavedPeers) {
                return "Search finished — no FastShare devices found nearby. On the other device, choose Receive → Receive nearby. Check both devices are on the same Wi-Fi.";
            }
            return "Search finished — no FastShare devices found nearby. Tap Pair device to pair a PC or another Android, and keep FastShare open on the other device on the same Wi-Fi.";
        }
        if (matchedSelected && matchedName != null && !matchedName.isEmpty()) {
            return "Search finished — fresh address for " + matchedName + " found. Ready to send.";
        }
        return "Search finished — found " + distinctResults + " nearby FastShare device"
                + (distinctResults == 1 ? "" : "s")
                + ". Choose a saved device or tap a card to use or pair.";
    }

    /**
     * True while an explicit Find nearby refresh is still running and the
     * selected PC has no result from THIS scan yet; sending waits instead of
     * reusing an older saved address.
     */
    static boolean shouldWaitForFreshHint(boolean scanning, long scanStartedAtElapsedMs,
                                          NearbyPeers.Hint hint) {
        if (!scanning) {
            return false;
        }
        if (hint == null || scanStartedAtElapsedMs < 0L) {
            return true;
        }
        return hint.seenAtMs < scanStartedAtElapsedMs;
    }
}
