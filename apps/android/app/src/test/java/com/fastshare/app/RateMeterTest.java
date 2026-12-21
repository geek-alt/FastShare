package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline tests for the sliding-window rate and stall detector. */
public class RateMeterTest {
    private static final long MS = 1_000_000L;
    private static final long S = 1_000_000_000L;

    @Test
    public void needsAWindowBeforeReportingARate() {
        RateMeter meter = new RateMeter();
        meter.sample(0, 0);
        assertFalse(meter.hasRate());
        assertEquals(0.0, meter.bytesPerSecond(), 0.0001);

        meter.sample(500_000, 100 * MS);
        assertFalse("under 250 ms of history has no rate yet", meter.hasRate());

        meter.sample(1_000_000, 250 * MS);
        assertTrue(meter.hasRate());
        assertEquals(4_000_000.0, meter.bytesPerSecond(), 1.0);
        assertFalse(meter.isStalled());
    }

    @Test
    public void rateUsesOnlyTheRecentWindow() {
        RateMeter meter = new RateMeter();
        // Slow start: 1 MB/s for 1 s.
        for (int i = 0; i <= 4; i++) {
            meter.sample((long) i * 250_000L, i * 250 * MS);
        }
        assertEquals(1_000_000.0, meter.bytesPerSecond(), 1_000.0);
        // Burst: 10 MB per 250 ms for 3 s; old slow samples leave the 2 s window.
        long now = 4 * 250 * MS;
        long value = 1_000_000L;
        for (int i = 0; i < 12; i++) {
            now += 250 * MS;
            value += 10_000_000L;
            meter.sample(value, now);
        }
        assertTrue(meter.hasRate());
        assertTrue("rate should reflect the recent burst, was " + meter.bytesPerSecond(),
                meter.bytesPerSecond() > 30_000_000.0);
        assertTrue(meter.bytesPerSecond() < 45_000_000.0);
    }

    @Test
    public void stallRemovesStaleSpeedAndEta() {
        RateMeter meter = new RateMeter();
        meter.sample(0, 0);
        meter.sample(10_000_000, 250 * MS);
        meter.sample(20_000_000, 500 * MS);
        assertTrue(meter.hasRate());
        assertTrue(meter.etaSeconds(100_000_000L) > 0);

        // No movement for 2.25 s: still just under the stall threshold.
        long now = 500 * MS;
        for (int i = 0; i < 9; i++) {
            now += 250 * MS;
            meter.sample(20_000_000, now);
        }
        assertFalse(meter.isStalled());

        now += 250 * MS; // 2.5 s without movement
        meter.sample(20_000_000, now);
        assertTrue(meter.isStalled());
        assertFalse("stalled transfer must not report a rate", meter.hasRate());
        assertEquals(0.0, meter.bytesPerSecond(), 0.0001);
        assertEquals(-1L, meter.etaSeconds(100_000_000L));
    }

    @Test
    public void resumedMovementAfterStallRestartsMeasurement() {
        RateMeter meter = new RateMeter();
        meter.sample(0, 0);
        meter.sample(10_000_000, 250 * MS);
        meter.sample(20_000_000, 500 * MS);
        long now = 500 * MS;
        for (int i = 0; i < 12; i++) {
            now += 250 * MS;
            meter.sample(20_000_000, now);
        }
        assertTrue(meter.isStalled());

        now += 250 * MS;
        meter.sample(30_000_000, now); // first byte after the stall: fresh baseline
        assertFalse(meter.isStalled());
        assertFalse("old samples must not be reused after a stall", meter.hasRate());
        now += 250 * MS;
        meter.sample(32_000_000, now);
        assertTrue(meter.hasRate());
        assertEquals(8_000_000.0, meter.bytesPerSecond(), 10.0);
    }

    @Test
    public void backwardsCounterOrBackwardsClockRestartsMeasurement() {
        RateMeter meter = new RateMeter();
        meter.sample(5_000_000, 0);
        meter.sample(10_000_000, 250 * MS);
        assertTrue(meter.hasRate());

        meter.sample(2_000_000, 500 * MS); // counter reset (new transfer)
        assertFalse(meter.hasRate());
        meter.sample(4_000_000, 750 * MS);
        assertEquals(8_000_000.0, meter.bytesPerSecond(), 10.0);

        meter.sample(6_000_000, 100 * MS); // clock went backwards
        assertFalse(meter.hasRate());
    }

    @Test
    public void stopClearsStateUntilTheNextSample() {
        RateMeter meter = new RateMeter();
        meter.sample(0, 0);
        meter.sample(10_000_000, 250 * MS);
        assertTrue(meter.hasRate());
        meter.stop();
        assertFalse(meter.hasRate());
        assertFalse(meter.isActive());
        assertFalse(meter.isStalled());
        meter.sample(4_000_000, S);
        assertFalse(meter.hasRate());
        meter.sample(6_000_000, S + 250 * MS);
        assertEquals(8_000_000.0, meter.bytesPerSecond(), 10.0);
    }

    @Test
    public void etaIsRoundedUpAndBounded() {
        RateMeter meter = new RateMeter();
        meter.sample(0, 0);
        meter.sample(1_000_000, 500 * MS);
        assertEquals(2_000_000.0, meter.bytesPerSecond(), 1.0);
        assertEquals(1L, meter.etaSeconds(1L));
        assertEquals(1L, meter.etaSeconds(2_000_000L));
        assertEquals(2L, meter.etaSeconds(2_000_001L));
        assertEquals(50L, meter.etaSeconds(100_000_000L));
        assertEquals(-1L, meter.etaSeconds(0L));
        assertEquals(-1L, meter.etaSeconds(-5L));

        RateMeter huge = new RateMeter();
        huge.sample(0, 0);
        huge.sample(1_000_000, 250 * MS);
        assertEquals(RateMeter.MAX_ETA_SECONDS, huge.etaSeconds(10L * 1024 * 1024 * 1024 * 1024));
    }

    @Test
    public void formatsDecimalRatesAndClockStyleEta() {
        assertEquals("", RateMeter.formatRate(0));
        assertEquals("", RateMeter.formatRate(-5));
        assertEquals("", RateMeter.formatRate(Double.NaN));
        assertEquals("850 B/s", RateMeter.formatRate(850));
        assertEquals("4 KB/s", RateMeter.formatRate(4_000));
        assertEquals("0.01 MB/s", RateMeter.formatRate(12_345));
        assertEquals("12.3 MB/s", RateMeter.formatRate(12_345_678));
        assertEquals("0.25 MB/s", RateMeter.formatRate(250_000));
        assertEquals("0.10 MB/s", RateMeter.formatRate(100_000));
        assertEquals("1.0 MB/s", RateMeter.formatRate(1_000_000));
        assertEquals("58.6 MB/s", RateMeter.formatRate(58_630_000));
        assertEquals("125.0 MB/s", RateMeter.formatRate(125_000_000));

        assertEquals("", RateMeter.formatEta(-1));
        assertEquals("0:00", RateMeter.formatEta(0));
        assertEquals("0:07", RateMeter.formatEta(7));
        assertEquals("0:59", RateMeter.formatEta(59));
        assertEquals("1:01", RateMeter.formatEta(61));
        assertEquals("59:59", RateMeter.formatEta(3599));
        assertEquals("1:00:00", RateMeter.formatEta(3600));
        assertEquals("1:01:01", RateMeter.formatEta(3661));
        assertEquals("99:59:59", RateMeter.formatEta(359_999));
        assertEquals("99:59:59", RateMeter.formatEta(999_999));
    }
}
