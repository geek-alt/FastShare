package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Pure JVM tests for service-active verified worker heartbeat evidence. */
public final class WifiDirectLabHeartbeatTest {
    @Test public void unarmedBeatCannotActivate() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat(300L);
        assertFalse(heartbeat.beat(100L));
        assertFalse(heartbeat.isActive(100L));
        assertFalse(heartbeat.isOverdue(1000L));
        assertEquals(-1L, heartbeat.lastBeatMs());
    }

    @Test public void activeOnlyAfterArmAndFreshVerifiedBeat() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat(300L);
        heartbeat.arm(1000L);
        assertFalse("armed without beat is not active", heartbeat.isActive(1000L));
        assertFalse(heartbeat.isOverdue(1299L));
        assertTrue(heartbeat.isOverdue(1300L));
        assertTrue(heartbeat.beat(1000L));
        assertTrue(heartbeat.isActive(1000L));
        assertTrue(heartbeat.isActive(1299L));
        assertFalse("age equal to bound is stale", heartbeat.isActive(1300L));
        assertTrue(heartbeat.isOverdue(1300L));
        assertTrue(heartbeat.beat(1200L));
        assertTrue(heartbeat.isActive(1299L));
        assertTrue(heartbeat.isActive(1499L));
        assertFalse(heartbeat.isActive(1500L));
        assertFalse("non-monotonic beat ignored", heartbeat.beat(1199L));
        assertEquals(1200L, heartbeat.lastBeatMs());
    }

    @Test public void deactivateIsPermanentUntilExplicitRearm() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat(300L);
        heartbeat.arm(100L);
        assertTrue(heartbeat.beat(100L));
        assertTrue(heartbeat.isActive(150L));
        heartbeat.deactivate();
        assertFalse(heartbeat.isActive(150L));
        assertFalse("late beat cannot revive stopped service", heartbeat.beat(160L));
        assertFalse(heartbeat.isOverdue(1000L));
        heartbeat.arm(2000L);
        assertFalse(heartbeat.isActive(2000L));
        assertTrue(heartbeat.beat(2000L));
        assertTrue(heartbeat.isActive(2100L));
    }

    @Test public void invalidConfigurationRejected() {
        try {
            new WifiDirectLabHeartbeat(0L);
            org.junit.Assert.fail("zero age accepted");
        } catch (IllegalArgumentException expected) {
            // Expected.
        }
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat(300L);
        try {
            heartbeat.arm(-1L);
            org.junit.Assert.fail("negative time accepted");
        } catch (IllegalArgumentException expected) {
            // Expected.
        }
        heartbeat.arm(10L);
        assertFalse(heartbeat.beat(9L));
        assertFalse(heartbeat.isActive(10L));
    }
}
