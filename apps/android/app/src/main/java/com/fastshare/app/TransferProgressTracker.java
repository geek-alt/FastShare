package com.fastshare.app;

/**
 * Stage and live-progress model for one regular native send or receive.
 * Pure Java so every transition can be tested offline without JNI.
 *
 * <p>Inputs come from two cheap JNI polls taken together every 250 ms:
 * {@code progress()} = {@code [doneBytes, totalBytes]} for actual transfer
 * bytes and {@code preparation()} = {@code [authenticated, hashedBytes,
 * totalBytes]} for the pinned connection and the sender's pre-transfer file
 * hashing.
 *
 * <p>Stages:
 * <ul>
 *   <li>{@link Stage#CONNECTING}: not authenticated yet.</li>
 *   <li>{@link Stage#CHECKING} (send): authenticated and still hashing or
 *       measuring the file; reports real hashing bytes/percent when known.</li>
 *   <li>{@link Stage#AWAITING}: authenticated, before byte progress. On a
 *       receive the UI shows "Connected · Waiting for file"; on a send it means
 *       checking is complete ({@code hashed >= total > 0}) and the UI shows
 *       "Waiting for receiver" until the receiver accepts and bytes move.</li>
 *   <li>{@link Stage#TRANSFERRING}: actual transfer bytes are moving. Rate and
 *       ETA are measured only from these bytes, starting fresh when this stage
 *       begins, and are suppressed while stalled.</li>
 *   <li>{@link Stage#FINALIZING}: all bytes reported done; waiting for the
 *       authenticated native result. Never shown as success.</li>
 * </ul>
 */
final class TransferProgressTracker {
    enum Stage {
        CONNECTING,
        CHECKING,
        AWAITING,
        TRANSFERRING,
        FINALIZING
    }

    static final class Snapshot {
        final Stage stage;

        /** True in {@link Stage#TRANSFERRING}: live byte progress exists. */
        final boolean byteProgress;
        /** True when the byte total is known (determinate percent/bar). */
        final boolean byteTotalKnown;
        final long doneBytes;
        final long totalBytes;
        /** Floor(done * 100 / total), 0..99; 0 unless byteTotalKnown. */
        final int bytePercent;
        /** Floor(done * 1000 / total), 0..999; 0 unless byteTotalKnown. */
        final int bytePermille;
        final boolean hasRate;
        final double bytesPerSecond;
        final boolean hasEta;
        final long etaSeconds;
        final boolean stalled;

        /** True in {@link Stage#CHECKING}: the sender is hashing its file. */
        final boolean checking;
        final boolean checkingKnown;
        final long hashedBytes;
        final long hashTotalBytes;
        final int checkingPercent;
        final int checkingPermille;

        Snapshot(Stage stage, boolean byteProgress, boolean byteTotalKnown,
                 long doneBytes, long totalBytes, int bytePercent, int bytePermille,
                 boolean hasRate, double bytesPerSecond, boolean hasEta, long etaSeconds,
                 boolean stalled, boolean checking, boolean checkingKnown,
                 long hashedBytes, long hashTotalBytes, int checkingPercent,
                 int checkingPermille) {
            this.stage = stage;
            this.byteProgress = byteProgress;
            this.byteTotalKnown = byteTotalKnown;
            this.doneBytes = doneBytes;
            this.totalBytes = totalBytes;
            this.bytePercent = bytePercent;
            this.bytePermille = bytePermille;
            this.hasRate = hasRate;
            this.bytesPerSecond = bytesPerSecond;
            this.hasEta = hasEta;
            this.etaSeconds = etaSeconds;
            this.stalled = stalled;
            this.checking = checking;
            this.checkingKnown = checkingKnown;
            this.hashedBytes = hashedBytes;
            this.hashTotalBytes = hashTotalBytes;
            this.checkingPercent = checkingPercent;
            this.checkingPermille = checkingPermille;
        }
    }

    private final RateMeter byteMeter = new RateMeter();

    void reset() {
        byteMeter.reset();
    }

    /**
     * Feeds one poll taken at {@code nowNanos} (monotonic).
     *
     * @param rawDone       bytes done from {@code progress()[0]}
     * @param rawTotal      total bytes from {@code progress()[1]}
     * @param authenticated {@code preparation()[0] == 1}
     * @param rawHashed     sender hashed bytes from {@code preparation()[1]}
     * @param rawHashTotal  sender hashing total from {@code preparation()[2]}
     * @param receiving     true for a receive, false for a send
     */
    Snapshot update(long rawDone, long rawTotal, boolean authenticated,
                    long rawHashed, long rawHashTotal, boolean receiving, long nowNanos) {
        long total = Math.max(0L, rawTotal);
        long done = Math.max(0L, rawDone);
        if (total > 0 && done > total) {
            done = total;
        }
        long hashTotal = Math.max(0L, rawHashTotal);
        long hashed = Math.max(0L, rawHashed);
        if (hashTotal > 0 && hashed > hashTotal) {
            hashed = hashTotal;
        }
        long now = Math.max(0L, nowNanos);

        Stage stage;
        if (total > 0 && done >= total) {
            stage = Stage.FINALIZING;
        } else if (done > 0) {
            stage = Stage.TRANSFERRING;
        } else if (!authenticated) {
            stage = Stage.CONNECTING;
        } else if (receiving) {
            stage = Stage.AWAITING;
        } else if (hashTotal > 0 && hashed >= hashTotal) {
            // Checking is complete and no payload bytes exist yet: the sender is
            // now waiting for the receiver to accept the offer.
            stage = Stage.AWAITING;
        } else {
            stage = Stage.CHECKING;
        }

        boolean byteProgress = stage == Stage.TRANSFERRING;
        boolean byteTotalKnown = byteProgress && total > 0;
        int bytePercent = 0;
        int bytePermille = 0;
        if (byteTotalKnown) {
            bytePercent = scaled(done, total, 100, 99);
            bytePermille = scaled(done, total, 1000, 999);
        }

        if (byteProgress) {
            byteMeter.sample(done, now);
        } else {
            byteMeter.stop();
        }
        boolean hasRate = byteProgress && byteMeter.hasRate();
        double rate = hasRate ? byteMeter.bytesPerSecond() : 0.0;
        boolean stalled = byteProgress && byteMeter.isStalled();
        long eta = -1L;
        if (hasRate && byteTotalKnown && total > done) {
            eta = byteMeter.etaSeconds(total - done);
        }
        boolean hasEta = eta >= 0L;

        boolean checking = stage == Stage.CHECKING;
        boolean checkingKnown = checking && hashTotal > 0;
        long displayHashed = checkingKnown ? hashed : 0L;
        long displayHashTotal = checkingKnown ? hashTotal : 0L;
        int checkingPercent = 0;
        int checkingPermille = 0;
        if (checkingKnown) {
            checkingPercent = scaled(hashed, hashTotal, 100, 100);
            checkingPermille = scaled(hashed, hashTotal, 1000, 1000);
        }

        return new Snapshot(stage, byteProgress, byteTotalKnown,
                byteProgress ? done : 0L, byteTotalKnown ? total : (byteProgress ? 0L : 0L),
                bytePercent, bytePermille, hasRate, rate, hasEta, eta, stalled,
                checking, checkingKnown, displayHashed, displayHashTotal,
                checkingPercent, checkingPermille);
    }

    /** Exact floor(value * scale / total) clamped to 0..max, avoiding rounding drift. */
    private static int scaled(long value, long total, int scale, int max) {
        if (value <= 0 || total <= 0) {
            return 0;
        }
        long result;
        if (value <= Long.MAX_VALUE / scale) {
            result = (value * scale) / total;
        } else {
            result = (long) Math.floor((double) value * (double) scale / (double) total);
        }
        if (result < 0L) {
            return 0;
        }
        return result > max ? max : (int) result;
    }
}
