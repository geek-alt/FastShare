package com.fastshare.app;

/**
 * Pure rules for the bounded foreground "Ready for files" trusted-device
 * receive mode on standard Wi-Fi.
 *
 * <p>The window is a single absolute deadline measured in elapsed-realtime
 * milliseconds. Rearming after a verified delivery never creates a new
 * deadline. Only explicit foreground eligibility, saved peers, the LAN
 * transport and an unexpired original window allow listening or rearming.
 */
final class ReadyForFiles {
    /** Absolute foreground window; identical to the existing Receive nearby budget. */
    static final long WINDOW_MS = 10L * 60L * 1000L;
    /** Exact idle action label: U+00B7 middle dot with single spaces. */
    static final String IDLE_LABEL = "Ready for files \u00b7 10 min";
    static final String STOP_LABEL = "Stop";
    static final String IDLE_HELPER =
            "Keep FastShare open. Approve each offer from saved devices.";
    static final String ACTIVE_HELPER = IDLE_HELPER;
    static final String IDLE_DESCRIPTION =
            "Ready for files for 10 minutes. Keep FastShare open. Approve each offer from saved devices.";

    /** Result of one foreground receiver attempt. */
    enum DeliveryOutcome {
        VERIFIED,
        DECLINED,
        FAILED,
        STOPPED
    }

    /** What the UI/transport layer must do next. */
    enum Action {
        NONE,
        REARM,
        DISARM,
        DISARM_KEEP_TRANSFER
    }

    private ReadyForFiles() {
    }

    /**
     * One opt-in window. arm() only opens a fresh window when none is open, so
     * calling it again can never extend the original absolute deadline.
     */
    static final class Session {
        private boolean armed;
        private long deadlineMs;

        boolean isArmed() {
            return armed;
        }

        /** Absolute elapsed-realtime deadline, or 0 when not armed. */
        long deadlineMs() {
            return armed ? deadlineMs : 0L;
        }

        void arm(long nowMs) {
            if (armed) {
                return;
            }
            armed = true;
            deadlineMs = Math.max(0L, nowMs) + WINDOW_MS;
        }

        void disarm() {
            armed = false;
            deadlineMs = 0L;
        }

        /** True only while armed and strictly before the original deadline. */
        boolean inWindow(long nowMs) {
            return armed && nowMs < deadlineMs;
        }

        /** Remaining time clamped to the original window (0 at/after deadline). */
        long remainingMs(long nowMs) {
            return armed ? Math.max(0L, deadlineMs - nowMs) : 0L;
        }

        /** A verified delivery may rearm only inside the original window. */
        boolean canRearm(long nowMs) {
            return inWindow(nowMs);
        }
    }

    /**
     * Idle eligibility: foreground, standard Wi-Fi/LAN, no Offline Wi-Fi
     * session, at least one saved peer, and no busy send/receive/save/pair/scan.
     */
    static boolean eligible(boolean foreground, boolean lanMode, boolean offlineSessionBusy,
                            boolean savedPeers, boolean busy) {
        return foreground && lanMode && !offlineSessionBusy && savedPeers && !busy;
    }

    /**
     * Decides the next step after an attempt ends. Only an approved, verified
     * delivery inside the original window rearms; decline, failure, stop,
     * expiry or any disarmed state ends ready mode.
     */
    static Action afterAttempt(Session session, DeliveryOutcome outcome, long nowMs) {
        if (session == null || !session.isArmed()) {
            return Action.NONE;
        }
        if (outcome == DeliveryOutcome.VERIFIED && session.canRearm(nowMs)) {
            return Action.REARM;
        }
        return Action.DISARM;
    }

    /**
     * Deadline timer decision. Before the deadline nothing happens. At/after
     * the deadline ready mode disarms; an already authenticated transfer is
     * left running (only advertising/visibility stops), otherwise the idle
     * receiver stops.
     */
    static Action onDeadline(Session session, long nowMs, boolean transferActive) {
        if (session == null || !session.isArmed() || session.inWindow(nowMs)) {
            return Action.NONE;
        }
        return transferActive ? Action.DISARM_KEEP_TRANSFER : Action.DISARM;
    }

    /** Any Wi-Fi LAN fingerprint change (including disconnect) disarms ready mode. */
    static boolean networkChanged(String armedFingerprint, String currentFingerprint) {
        return armedFingerprint == null || !armedFingerprint.equals(currentFingerprint);
    }

    /** Ceiling-style mm:ss so a fresh window shows 10:00 and expiry shows 0:00. */
    static String formatRemaining(long remainingMs) {
        long seconds = remainingMs <= 0L ? 0L : (remainingMs + 999L) / 1000L;
        long minutes = seconds / 60L;
        long rest = seconds % 60L;
        return minutes + ":" + (rest < 10L ? "0" : "") + rest;
    }

    /** Active-state headline shown with the separate Stop control. */
    static String activeStatus(long remainingMs) {
        return "Ready for files \u00b7 " + formatRemaining(remainingMs) + " left";
    }

    /** Spoken remaining time without ticking every second. */
    static String remainingPhrase(long remainingMs) {
        long seconds = remainingMs <= 0L ? 0L : (remainingMs + 999L) / 1000L;
        long minutes = seconds / 60L;
        long rest = seconds % 60L;
        if (minutes > 0L && rest > 0L) {
            return minutes + " min " + rest + " s remaining";
        }
        if (minutes > 0L) {
            return minutes + " min remaining";
        }
        return rest + " s remaining";
    }
}
