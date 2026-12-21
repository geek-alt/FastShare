package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline tests for local staging copy progress (actual copied bytes). */
public class LocalCopyProgressTrackerTest {
    private static final long MS = 1_000_000L;

    @Test
    public void reportsRealCopiedBytesAndPercentWhenSizeIsDeclared() {
        LocalCopyProgressTracker tracker = new LocalCopyProgressTracker();
        long total = 5_000_000_000L;

        LocalCopyProgressTracker.Snapshot start = tracker.update(0, total, 0);
        assertTrue(start.totalKnown);
        assertEquals(0, start.percent);
        assertEquals(0, start.permille);
        assertFalse(start.hasRate);

        LocalCopyProgressTracker.Snapshot early = tracker.update(250_000_000L, total, 200 * MS);
        assertEquals(250_000_000L, early.copiedBytes);
        assertEquals(total, early.totalBytes);
        assertEquals(5, early.percent);
        assertEquals(50, early.permille);
        assertFalse(early.hasRate);

        LocalCopyProgressTracker.Snapshot moving = tracker.update(500_000_000L, total, 500 * MS);
        assertEquals(10, moving.percent);
        assertTrue(moving.hasRate);
        assertEquals(1_000_000_000.0, moving.bytesPerSecond, 10.0);
        assertTrue(moving.hasEta);
        assertEquals((long) Math.ceil((total - 500_000_000.0) / 1_000_000_000.0), moving.etaSeconds);
    }

    @Test
    public void unknownSizeIsIndeterminateButStillShowsBytesAndRate() {
        LocalCopyProgressTracker tracker = new LocalCopyProgressTracker();
        LocalCopyProgressTracker.Snapshot start = tracker.update(0, -1, 0);
        assertFalse(start.totalKnown);
        assertEquals(0, start.percent);
        assertEquals(0, start.permille);
        assertFalse(start.hasRate);

        tracker.update(4_000_000, -1, 250 * MS);
        LocalCopyProgressTracker.Snapshot moving = tracker.update(8_000_000, -1, 500 * MS);
        assertFalse(moving.totalKnown);
        assertEquals(8_000_000, moving.copiedBytes);
        assertEquals(0, moving.percent);
        assertEquals(0, moving.permille);
        assertTrue(moving.hasRate);
        assertEquals(16_000_000.0, moving.bytesPerSecond, 10.0);
        assertFalse("no ETA without a declared size", moving.hasEta);
    }

    @Test
    public void slowProviderStallDropsStaleRateAndEta() {
        LocalCopyProgressTracker tracker = new LocalCopyProgressTracker();
        long total = 1_000_000_000L;
        tracker.update(0, total, 0);
        tracker.update(10_000_000, total, 250 * MS);
        LocalCopyProgressTracker.Snapshot live = tracker.update(20_000_000, total, 500 * MS);
        assertTrue(live.hasRate);

        long t = 500 * MS;
        for (int i = 0; i < 12; i++) {
            t += 250 * MS;
            tracker.update(20_000_000, total, t);
        }
        LocalCopyProgressTracker.Snapshot stalled = tracker.update(20_000_000, total, t);
        assertTrue(stalled.stalled);
        assertFalse(stalled.hasRate);
        assertFalse(stalled.hasEta);
        assertEquals(2, stalled.percent);
    }

    @Test
    public void percentIsCappedWhenTheProviderUnderReportsItsSize() {
        LocalCopyProgressTracker tracker = new LocalCopyProgressTracker();
        tracker.update(0, 1000, 0);
        LocalCopyProgressTracker.Snapshot over = tracker.update(1500, 1000, 250 * MS);
        assertTrue(over.totalKnown);
        assertEquals(100, over.percent);
        assertEquals(1000, over.permille);
        assertEquals(1500, over.copiedBytes);
    }

    @Test
    public void resetStartsAFreshCopyMeasurement() {
        LocalCopyProgressTracker tracker = new LocalCopyProgressTracker();
        tracker.update(0, 100, 0);
        tracker.update(50, 100, 250 * MS);
        assertTrue(tracker.update(100, 100, 500 * MS).hasRate);
        tracker.reset();
        LocalCopyProgressTracker.Snapshot fresh = tracker.update(0, 100, 600 * MS);
        assertFalse(fresh.hasRate);
        assertFalse(fresh.stalled);
    }
}
