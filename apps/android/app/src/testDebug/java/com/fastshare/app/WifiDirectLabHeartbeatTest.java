package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Pure JVM tests for service-active verified worker heartbeat evidence. */
public final class WifiDirectLabHeartbeatTest {
    private static final class ManualClock implements WifiDirectBridgeCore.Clock {
        long now;

        ManualClock(long now) {
            this.now = now;
        }

        @Override
        public long elapsedRealtimeMs() {
            return now;
        }
    }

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

    @Test public void staleTimestampRaceNeverMarksFreshHeartbeatInactive() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat(300L);
        ManualClock clock = new ManualClock(1000L);
        heartbeat.arm(1000L);
        assertTrue(heartbeat.beat(1000L));

        // A collector captured staleNow at the start of sampling, then spent
        // several ms in binder queries; the worker beats on the monotonic clock
        // before the heartbeat check runs.
        long staleNow = clock.now;
        clock.now = 1050L;
        assertTrue(heartbeat.beat(1050L));
        assertFalse("old strict check on a pre-beat timestamp sees active_lost",
                heartbeat.isActive(staleNow));
        assertTrue("fresh clock read inside the heartbeat lock stays active",
                heartbeat.isActiveNow(clock));
        assertTrue("old overdue check on a pre-beat timestamp falsely trips",
                heartbeat.isOverdue(staleNow));
        assertFalse(heartbeat.isOverdueNow(clock));

        // Freshness is not weakened: the strict 300 ms boundary still applies.
        clock.now = 1349L;
        assertTrue(heartbeat.isActiveNow(clock));
        assertFalse(heartbeat.isOverdueNow(clock));
        clock.now = 1350L;
        assertFalse("age equal to bound is still stale", heartbeat.isActiveNow(clock));
        assertTrue(heartbeat.isOverdueNow(clock));
        clock.now = 1360L;
        assertTrue(heartbeat.beat(1360L));
        clock.now = 1375L;
        assertTrue(heartbeat.isActiveNow(clock));
        heartbeat.deactivate();
        assertFalse("deactivated service fails closed even with fresh beat",
                heartbeat.isActiveNow(clock));
        assertFalse(heartbeat.isOverdueNow(clock));
    }

    @Test public void isActiveNowSameInstantStrictBoundaryAndMissingBeatFailClosed() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat(300L);
        ManualClock clock = new ManualClock(1000L);
        assertFalse("unarmed clock check fails closed", heartbeat.isActiveNow(clock));
        heartbeat.arm(1000L);
        assertFalse("armed without beat fails closed", heartbeat.isActiveNow(clock));
        assertTrue(heartbeat.beat(1000L));

        clock.now = 999L;
        assertFalse("clock behind last beat is not active", heartbeat.isActiveNow(clock));
        clock.now = 1000L;
        assertTrue(heartbeat.isActiveNow(clock));
        clock.now = 1299L;
        assertTrue("age one millisecond below bound is active", heartbeat.isActiveNow(clock));
        clock.now = 1300L;
        assertFalse("age equal to bound is inactive", heartbeat.isActiveNow(clock));
        assertFalse("null clock fails closed", heartbeat.isActiveNow(null));
        assertFalse("unreadable clock fails closed", heartbeat.isActiveNow(() -> {
            throw new IllegalStateException("clock_unavailable");
        }));
    }

    @Test public void firstBeatDeadlineRejectsDeadlineAndLaterBeats() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat(300L);
        heartbeat.arm(1000L);
        assertFalse(heartbeat.isOverdue(1299L));
        assertTrue("armed deadline is exactly armedAt + maxAge",
                heartbeat.isOverdue(1300L));

        assertFalse("first beat exactly at deadline is rejected", heartbeat.beat(1300L));
        assertFalse("rejected first beat must not mark hadBeat", heartbeat.hadBeat());
        assertEquals(-1L, heartbeat.lastBeatMs());
        assertFalse(heartbeat.isActive(1300L));
        assertFalse(heartbeat.isActiveNow(() -> 1300L));
        assertTrue(heartbeat.isOverdue(1300L));

        assertFalse("any later first beat is also rejected", heartbeat.beat(1301L));
        assertFalse("far later first beat cannot revive runtime", heartbeat.beat(1600L));
        assertFalse(heartbeat.hadBeat());
        assertFalse(heartbeat.isActiveNow(() -> 1301L));
        assertTrue(heartbeat.isOverdueNow(() -> 1301L));
    }

    @Test public void firstBeatJustBeforeDeadlineIsAccepted() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat(300L);
        heartbeat.arm(1000L);
        assertTrue("first beat at armedAt + maxAge - 1 is accepted", heartbeat.beat(1299L));
        assertTrue(heartbeat.hadBeat());
        assertEquals(1299L, heartbeat.lastBeatMs());
        assertTrue(heartbeat.isActive(1299L));
        assertTrue(heartbeat.isActive(1598L));
        assertFalse(heartbeat.isActive(1599L));
        assertFalse(heartbeat.isOverdue(1598L));
        assertTrue(heartbeat.isOverdue(1599L));
        assertTrue(heartbeat.isActiveNow(() -> 1598L));
        assertFalse(heartbeat.isActiveNow(() -> 1599L));
    }
}
