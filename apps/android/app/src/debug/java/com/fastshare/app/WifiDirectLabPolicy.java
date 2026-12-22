package com.fastshare.app;

/**
 * Pure policy for the debug-only background-capable Direct lab.
 *
 * <p>The lab service uses Android's {@code connectedDevice|location}
 * foreground service type. AP identity evidence uses
 * {@code FLAG_INCLUDE_LOCATION_INFO} and precise while-in-use location, so a
 * continuous background service must hold the location foreground-service
 * type while it is visibly started. Starting is allowed only when the user
 * already granted precise location, Location is enabled, and notifications
 * are enabled so the ongoing notification and its Stop action are visible.
 * The app never grants permissions, never asks for background location and
 * never requests GPS fixes.
 *
 * <p>Explicit approvals and document pickers are restricted to genuine
 * visible UI actions: resumed AND window-focused AND foreground process
 * importance AND not destroyed. Service-active evidence is separate and never
 * pretends the Activity is resumed.
 */
final class WifiDirectLabPolicy {
    static final String BLOCKER_PRECISE_LOCATION = "precise_location_not_granted";
    static final String BLOCKER_LOCATION_DISABLED = "location_disabled";
    static final String BLOCKER_NOTIFICATIONS_DISABLED = "notifications_disabled";
    static final String BLOCKER_NOTIFICATION_CHANNEL_BLOCKED = "notification_channel_blocked";
    static final String BLOCKER_NEARBY_NOT_GRANTED = "nearby_devices_not_granted";
    static final String BLOCKER_LOCAL_NETWORK_NOT_GRANTED = "local_network_not_granted";

    private WifiDirectLabPolicy() {
    }

    /**
     * Returns null only when the visible user may start the debug lab service.
     * Otherwise returns a fixed explanation code. Precise (fine) while-in-use
     * location is required; approximate access is insufficient and no
     * background-location permission exists in the manifest.
     */
    static String startBlocker(boolean preciseLocationGranted, boolean locationEnabled,
            boolean notificationsEnabled) {
        if (!preciseLocationGranted) {
            return BLOCKER_PRECISE_LOCATION;
        }
        if (!locationEnabled) {
            return BLOCKER_LOCATION_DISABLED;
        }
        if (!notificationsEnabled) {
            return BLOCKER_NOTIFICATIONS_DISABLED;
        }
        return null;
    }

    /**
     * Specific ongoing-lab channel must exist and not be silenced/blocked by
     * the user. App-level notifications can remain enabled while this one
     * channel has IMPORTANCE_NONE; the lab must still fail closed.
     */
    static String notificationChannelBlocker(boolean channelPresent, int importance) {
        if (!channelPresent || importance <= android.app.NotificationManager.IMPORTANCE_NONE) {
            return BLOCKER_NOTIFICATION_CHANNEL_BLOCKED;
        }
        return null;
    }

    /**
     * Additional required runtime grants for the Wi-Fi Direct lab. nearbyOk is
     * required on API 33+ (NEARBY_WIFI_DEVICES); localNetworkOk is required on
     * API 37+ (ACCESS_LOCAL_NETWORK). Neither has a silent or background
     * bypass.
     */
    static String runtimePermissionBlocker(boolean nearbyOk, boolean localNetworkOk) {
        if (!nearbyOk) {
            return BLOCKER_NEARBY_NOT_GRANTED;
        }
        if (!localNetworkOk) {
            return BLOCKER_LOCAL_NETWORK_NOT_GRANTED;
        }
        return null;
    }

    /**
     * True only for a genuine visible UI action. IMPORTANCE_FOREGROUND is the
     * ActivityManager.RunningAppProcessInfo value 100.
     */
    static boolean genuineUiVisible(boolean resumed, boolean windowFocused, boolean destroyed,
            int processImportance) {
        return resumed && windowFocused && !destroyed
                && processImportance == android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND;
    }

    /** User-facing actionable explanation for a fixed blocker code. */
    static String explanation(String blocker) {
        if (BLOCKER_PRECISE_LOCATION.equals(blocker)) {
            return "Precise location is not granted to this debug lab app. In Android "
                    + "Settings open this app's Location permission and choose Allow only "
                    + "while using the app with Use precise location enabled. The app does "
                    + "not grant permissions or request background location.";
        }
        if (BLOCKER_LOCATION_DISABLED.equals(blocker)) {
            return "Location is turned off. Turn Location on in Quick Settings so Android "
                    + "can include access-point identity in the debug evidence. No GPS "
                    + "fixes are requested.";
        }
        if (BLOCKER_NOTIFICATIONS_DISABLED.equals(blocker)) {
            return "Notifications are disabled for this debug lab app. Allow notifications "
                    + "in Android Settings so the ongoing background-lab notification and "
                    + "its Stop action stay visible. The app never grants this silently.";
        }
        if (BLOCKER_NOTIFICATION_CHANNEL_BLOCKED.equals(blocker)) {
            return "The FastShare Direct lab notification channel is missing or blocked. In "
                    + "Android Settings open this debug lab app's Notifications and allow the "
                    + "FastShare Direct lab channel so its ongoing Stop action stays visible. "
                    + "The app never changes channel settings or grants this silently.";
        }
        if (BLOCKER_NEARBY_NOT_GRANTED.equals(blocker)) {
            return "Nearby devices permission is not granted. In Android Settings allow "
                    + "Nearby devices for this debug lab app (without location derivation); "
                    + "the app does not grant it automatically.";
        }
        if (BLOCKER_LOCAL_NETWORK_NOT_GRANTED.equals(blocker)) {
            return "Local network access is not granted. In Android Settings allow Local "
                    + "network access for this debug lab app; the app does not grant it "
                    + "automatically.";
        }
        return "The background lab cannot start until the required existing grants are "
                + "enabled in Android Settings.";
    }
}
