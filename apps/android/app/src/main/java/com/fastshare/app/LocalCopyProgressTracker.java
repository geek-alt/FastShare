package com.fastshare.app;

/**
 * Progress model for the local staging copy ({@code LocalStager.prepare}).
 * Uses the actual bytes copied so far; the percent/ETA are only determinate
 * when the content provider declared a positive size. Speed and ETA drop out
 * when the copy stalls (for example a slow provider), and the measurement is
 * independent of the later native send.
 */
final class LocalCopyProgressTracker {
    static final class Snapshot {
        final boolean totalKnown;
        final long copiedBytes;
        final long totalBytes;
        final int percent;
        final int permille;
        final boolean hasRate;
        final double bytesPerSecond;
        final boolean hasEta;
        final long etaSeconds;
        final boolean stalled;

        Snapshot(boolean totalKnown, long copiedBytes, long totalBytes, int percent,
                 int permille, boolean hasRate, double bytesPerSecond, boolean hasEta,
                 long etaSeconds, boolean stalled) {
            this.totalKnown = totalKnown;
            this.copiedBytes = copiedBytes;
            this.totalBytes = totalBytes;
            this.percent = percent;
            this.permille = permille;
            this.hasRate = hasRate;
            this.bytesPerSecond = bytesPerSecond;
            this.hasEta = hasEta;
            this.etaSeconds = etaSeconds;
            this.stalled = stalled;
        }
    }

    private final RateMeter meter = new RateMeter();

    void reset() {
        meter.reset();
    }

    /** {@code rawTotal <= 0} means the provider did not declare a usable size. */
    Snapshot update(long rawCopied, long rawTotal, long nowNanos) {
        long copied = Math.max(0L, rawCopied);
        long total = rawTotal > 0 ? rawTotal : 0L;
        boolean totalKnown = total > 0;
        meter.sample(copied, Math.max(0L, nowNanos));
        int percent = 0;
        int permille = 0;
        if (totalKnown) {
            long bounded = Math.min(copied, total);
            percent = scaled(bounded, total, 100, 100);
            permille = scaled(bounded, total, 1000, 1000);
        }
        boolean hasRate = meter.hasRate();
        double rate = hasRate ? meter.bytesPerSecond() : 0.0;
        long eta = -1L;
        if (hasRate && totalKnown && total > copied) {
            eta = meter.etaSeconds(total - copied);
        }
        return new Snapshot(totalKnown, copied, totalKnown ? total : 0L, percent, permille,
                hasRate, rate, eta >= 0L, eta, meter.isStalled());
    }

    private static int scaled(long value, long total, int scale, int max) {
        if (value <= 0 || total <= 0) {
            return 0;
        }
        long result = value <= Long.MAX_VALUE / scale
                ? (value * scale) / total
                : (long) Math.floor((double) value * (double) scale / (double) total);
        if (result < 0L) {
            return 0;
        }
        return result > max ? max : (int) result;
    }
}
