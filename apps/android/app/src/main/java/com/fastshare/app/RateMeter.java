package com.fastshare.app;

import java.util.ArrayDeque;

/**
 * Sliding-window byte rate and stall detector for one live transfer or copy.
 *
 * <p>Only advances while the caller feeds samples from its live byte phase.
 * The rate is measured over at most {@link #WINDOW_NANOS} of recent samples,
 * needs at least {@link #MIN_WINDOW_NANOS} of history, and becomes zero as
 * soon as no movement has been observed for {@link #STALL_NANOS} so a stalled
 * transfer never keeps showing a stale speed or ETA. After a stall or a
 * backwards/restarted counter the window is cleared and measurement starts
 * again from the first fresh byte, so old speed never leaks into a new phase.
 */
final class RateMeter {
    static final long WINDOW_NANOS = 2_000_000_000L;
    static final long MIN_WINDOW_NANOS = 250_000_000L;
    static final long STALL_NANOS = 2_500_000_000L;
    static final long MAX_ETA_SECONDS = 359_999L;

    private final ArrayDeque<long[]> samples = new ArrayDeque<>();
    private boolean active;
    private long lastValue = -1L;
    private long lastSampleNanos = -1L;
    private long lastAdvanceNanos = -1L;
    private boolean stalled;
    private double rate;

    void reset() {
        samples.clear();
        active = false;
        lastValue = -1L;
        lastSampleNanos = -1L;
        lastAdvanceNanos = -1L;
        stalled = false;
        rate = 0.0;
    }

    /** Stop measuring without discarding configuration; the next sample restarts. */
    void stop() {
        reset();
    }

    /** Feed one cumulative byte counter sample taken at {@code nowNanos}. */
    void sample(long value, long nowNanos) {
        long bytes = Math.max(0L, value);
        long now = Math.max(0L, nowNanos);
        if (!active || now < lastSampleNanos || bytes < lastValue) {
            restart(bytes, now);
            return;
        }
        if (bytes > lastValue) {
            if (now - lastAdvanceNanos >= STALL_NANOS) {
                // Resumed after a stall: start a fresh window from this byte.
                samples.clear();
            }
            lastAdvanceNanos = now;
        }
        lastValue = bytes;
        lastSampleNanos = now;
        if (!samples.isEmpty() && samples.peekLast()[0] == now) {
            samples.peekLast()[1] = bytes;
        } else {
            samples.addLast(new long[]{now, bytes});
        }
        while (samples.size() > 1 && now - samples.peekFirst()[0] > WINDOW_NANOS) {
            samples.removeFirst();
        }
        stalled = now - lastAdvanceNanos >= STALL_NANOS;
        if (stalled || samples.size() < 2) {
            rate = 0.0;
            return;
        }
        long[] first = samples.peekFirst();
        long[] last = samples.peekLast();
        long elapsed = last[0] - first[0];
        long moved = last[1] - first[1];
        if (elapsed >= MIN_WINDOW_NANOS && moved > 0) {
            double measured = (double) moved * 1_000_000_000.0 / (double) elapsed;
            rate = Double.isNaN(measured) || Double.isInfinite(measured) ? 0.0 : measured;
        } else {
            rate = 0.0;
        }
    }

    private void restart(long bytes, long now) {
        samples.clear();
        samples.addLast(new long[]{now, bytes});
        active = true;
        lastValue = bytes;
        lastSampleNanos = now;
        lastAdvanceNanos = now;
        stalled = false;
        rate = 0.0;
    }

    boolean isActive() {
        return active;
    }

    boolean hasRate() {
        return active && !stalled && rate > 0.0;
    }

    double bytesPerSecond() {
        return hasRate() ? rate : 0.0;
    }

    boolean isStalled() {
        return active && stalled;
    }

    /** ETA for the remaining bytes, or -1 when no live rate is available. */
    long etaSeconds(long remainingBytes) {
        if (!hasRate() || remainingBytes <= 0) {
            return -1L;
        }
        double seconds = (double) remainingBytes / rate;
        if (Double.isNaN(seconds) || Double.isInfinite(seconds)) {
            return -1L;
        }
        long eta = (long) Math.ceil(seconds);
        if (eta < 1L) {
            eta = 1L;
        }
        return Math.min(eta, MAX_ETA_SECONDS);
    }

    // ------------------------------------------------------------------
    // Display formatting (pure, locale-stable)
    // ------------------------------------------------------------------

    /** Decimal MB/s (1 MB = 1,000,000 bytes) for live display; empty when unknown. */
    static String formatRate(double bytesPerSecond) {
        if (Double.isNaN(bytesPerSecond) || Double.isInfinite(bytesPerSecond)
                || bytesPerSecond <= 0.0) {
            return "";
        }
        if (bytesPerSecond >= 1_000_000.0) {
            return String.format(java.util.Locale.US, "%.1f MB/s", bytesPerSecond / 1_000_000.0);
        }
        if (bytesPerSecond >= 10_000.0) {
            return String.format(java.util.Locale.US, "%.2f MB/s", bytesPerSecond / 1_000_000.0);
        }
        if (bytesPerSecond >= 1_000.0) {
            return String.format(java.util.Locale.US, "%.0f KB/s", bytesPerSecond / 1_000.0);
        }
        return String.format(java.util.Locale.US, "%.0f B/s", bytesPerSecond);
    }

    /** {@code m:ss} or {@code h:mm:ss}; empty when unknown. */
    static String formatEta(long seconds) {
        if (seconds < 0L) {
            return "";
        }
        long clamped = Math.min(seconds, MAX_ETA_SECONDS);
        long hours = clamped / 3600L;
        long minutes = (clamped % 3600L) / 60L;
        long secs = clamped % 60L;
        if (hours > 0L) {
            return String.format(java.util.Locale.US, "%d:%02d:%02d", hours, minutes, secs);
        }
        return String.format(java.util.Locale.US, "%d:%02d", clamped / 60L, secs);
    }
}
