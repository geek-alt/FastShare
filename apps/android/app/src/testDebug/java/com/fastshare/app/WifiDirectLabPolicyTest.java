package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.app.ActivityManager;

import org.junit.Test;

/** Pure policy tests for visible-UI approvals and service start prerequisites. */
public final class WifiDirectLabPolicyTest {
    @Test public void startRequiresExistingPreciseLocationLocationModeAndNotifications() {
        assertNull(WifiDirectLabPolicy.startBlocker(true, true, true));
        assertEquals(WifiDirectLabPolicy.BLOCKER_PRECISE_LOCATION,
                WifiDirectLabPolicy.startBlocker(false, true, true));
        assertEquals(WifiDirectLabPolicy.BLOCKER_LOCATION_DISABLED,
                WifiDirectLabPolicy.startBlocker(true, false, true));
        assertEquals(WifiDirectLabPolicy.BLOCKER_NOTIFICATIONS_DISABLED,
                WifiDirectLabPolicy.startBlocker(true, true, false));
        // Never accept missing precise access just because other preconditions pass.
        assertEquals(WifiDirectLabPolicy.BLOCKER_PRECISE_LOCATION,
                WifiDirectLabPolicy.startBlocker(false, false, false));
    }

    @Test public void specificLabNotificationChannelMustExistAndNotBeBlocked() {
        assertNull(WifiDirectLabPolicy.notificationChannelBlocker(true,
                android.app.NotificationManager.IMPORTANCE_LOW));
        assertNull(WifiDirectLabPolicy.notificationChannelBlocker(true,
                android.app.NotificationManager.IMPORTANCE_DEFAULT));
        assertEquals(WifiDirectLabPolicy.BLOCKER_NOTIFICATION_CHANNEL_BLOCKED,
                WifiDirectLabPolicy.notificationChannelBlocker(false,
                        android.app.NotificationManager.IMPORTANCE_LOW));
        assertEquals(WifiDirectLabPolicy.BLOCKER_NOTIFICATION_CHANNEL_BLOCKED,
                WifiDirectLabPolicy.notificationChannelBlocker(true,
                        android.app.NotificationManager.IMPORTANCE_NONE));
        assertEquals(WifiDirectLabPolicy.BLOCKER_NOTIFICATION_CHANNEL_BLOCKED,
                WifiDirectLabPolicy.notificationChannelBlocker(true, -1));
    }

    @Test public void runtimePermissionsAlsoFailClosed() {
        assertNull(WifiDirectLabPolicy.runtimePermissionBlocker(true, true));
        assertEquals(WifiDirectLabPolicy.BLOCKER_NEARBY_NOT_GRANTED,
                WifiDirectLabPolicy.runtimePermissionBlocker(false, true));
        assertEquals(WifiDirectLabPolicy.BLOCKER_LOCAL_NETWORK_NOT_GRANTED,
                WifiDirectLabPolicy.runtimePermissionBlocker(true, false));
    }

    @Test public void explanationsAreActionableAndNeverSuggestAutoGrant() {
        for (String code : new String[] {
                WifiDirectLabPolicy.BLOCKER_PRECISE_LOCATION,
                WifiDirectLabPolicy.BLOCKER_LOCATION_DISABLED,
                WifiDirectLabPolicy.BLOCKER_NOTIFICATIONS_DISABLED,
                WifiDirectLabPolicy.BLOCKER_NOTIFICATION_CHANNEL_BLOCKED,
                WifiDirectLabPolicy.BLOCKER_NEARBY_NOT_GRANTED,
                WifiDirectLabPolicy.BLOCKER_LOCAL_NETWORK_NOT_GRANTED}) {
            String text = WifiDirectLabPolicy.explanation(code);
            assertNotNull(text);
            assertTrue(text.length() > 30);
            assertFalse(text.contains("requestPermissions"));
            assertFalse(text.toLowerCase().contains("automatically grant"));
        }
        assertTrue(WifiDirectLabPolicy.explanation(
                WifiDirectLabPolicy.BLOCKER_PRECISE_LOCATION).contains("Precise"));
        assertNotNull(WifiDirectLabPolicy.explanation("something_else"));
    }

    @Test public void genuineVisibleUiRequiresAllRealForegroundSignals() {
        int foreground = ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND;
        assertTrue(WifiDirectLabPolicy.genuineUiVisible(true, true, false, foreground));
        assertFalse(WifiDirectLabPolicy.genuineUiVisible(false, true, false, foreground));
        assertFalse(WifiDirectLabPolicy.genuineUiVisible(true, false, false, foreground));
        assertFalse(WifiDirectLabPolicy.genuineUiVisible(true, true, true, foreground));
        assertFalse(WifiDirectLabPolicy.genuineUiVisible(true, true, false,
                ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE));
        assertFalse(WifiDirectLabPolicy.genuineUiVisible(true, true, false,
                ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE));
        assertFalse(WifiDirectLabPolicy.genuineUiVisible(true, true, false, -1));
    }
}
