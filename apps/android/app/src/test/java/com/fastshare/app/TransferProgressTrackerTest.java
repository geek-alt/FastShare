package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline tests for the connected/checking/transferring/finalizing stage model. */
public class TransferProgressTrackerTest {
    private static final long MS = 1_000_000L;
    private static final long GB = 1024L * 1024L * 1024L;

    @Test
    public void sendStagesFollowAuthenticationHashingBytesAndFinalizing() {
        TransferProgressTracker tracker = new TransferProgressTracker();
        long t = 0;
        // TCP + pinned TLS in progress.
        TransferProgressTracker.Snapshot connecting = tracker.update(0, 0, false, 0, 0, false, t);
        assertEquals(TransferProgressTracker.Stage.CONNECTING, connecting.stage);
        assertFalse(connecting.byteProgress);
        assertFalse(connecting.checking);

        // Connected, the native side has not yet reported its hashing total.
        t += 250 * MS;
        TransferProgressTracker.Snapshot measuring = tracker.update(0, 0, true, 0, 0, false, t);
        assertEquals(TransferProgressTracker.Stage.CHECKING, measuring.stage);
        assertTrue(measuring.checking);
        assertFalse(measuring.checkingKnown);
        assertFalse(measuring.byteProgress);

        // Connected and hashing a 5 GB movie: real hashing count and percent.
        long total = 5 * GB;
        t += 250 * MS;
        TransferProgressTracker.Snapshot checking = tracker.update(0, 0, true, total / 4, total, false, t);
        assertEquals(TransferProgressTracker.Stage.CHECKING, checking.stage);
        assertTrue(checking.checkingKnown);
        assertEquals(total / 4, checking.hashedBytes);
        assertEquals(total, checking.hashTotalBytes);
        assertEquals(25, checking.checkingPercent);
        assertEquals(250, checking.checkingPermille);
        assertFalse("hashing must not report a transfer rate", checking.hasRate);
        assertFalse(checking.hasEta);
        assertFalse(checking.byteProgress);

        // Checking finished but no payload bytes yet: "Waiting for receiver".
        t += 250 * MS;
        TransferProgressTracker.Snapshot checked = tracker.update(0, 0, true, total, total, false, t);
        assertEquals(TransferProgressTracker.Stage.AWAITING, checked.stage);
        assertFalse(checked.byteProgress);
        assertFalse(checked.checking);
        assertFalse(checked.hasRate);
        assertFalse(checked.hasEta);

        // Live byte progress: "Connected · Sending". Rate starts fresh from here.
        t += 250 * MS;
        TransferProgressTracker.Snapshot firstBytes = tracker.update(10_000_000, total, true, total, total, false, t);
        assertEquals(TransferProgressTracker.Stage.TRANSFERRING, firstBytes.stage);
        assertTrue(firstBytes.byteProgress);
        assertTrue(firstBytes.byteTotalKnown);
        assertEquals(10_000_000, firstBytes.doneBytes);
        assertEquals(total, firstBytes.totalBytes);
        assertEquals(0, firstBytes.bytePercent); // 0.19% floors to 0%
        assertEquals(1, firstBytes.bytePermille);
        assertFalse("first sample is only a baseline", firstBytes.hasRate);
        assertFalse(firstBytes.hasEta);

        // 250 ms later: hashing speed must not leak into sending; rate is byte-based.
        t += 250 * MS;
        TransferProgressTracker.Snapshot moving = tracker.update(20_000_000, total, true, total, total, false, t);
        assertTrue(moving.hasRate);
        assertEquals(40_000_000.0, moving.bytesPerSecond, 10.0);
        assertTrue(moving.hasEta);
        assertEquals((long) Math.ceil((total - 20_000_000.0) / 40_000_000.0), moving.etaSeconds);
        assertEquals(0, moving.bytePercent);
        assertEquals(3, moving.bytePermille);

        t += 250 * MS;
        TransferProgressTracker.Snapshot half = tracker.update(total / 2, total, true, total, total, false, t);
        assertEquals(50, half.bytePercent);
        assertEquals(500, half.bytePermille);

        // All bytes reported: finalizing (indeterminate, no rate/eta claim).
        t += 250 * MS;
        TransferProgressTracker.Snapshot finalizing = tracker.update(total, total, true, total, total, false, t);
        assertEquals(TransferProgressTracker.Stage.FINALIZING, finalizing.stage);
        assertFalse(finalizing.byteProgress);
        assertFalse(finalizing.hasRate);
        assertFalse(finalizing.hasEta);
        assertFalse(finalizing.checking);
    }

    @Test
    public void receiveShowsConnectingThenAwaitingThenReceiving() {
        TransferProgressTracker tracker = new TransferProgressTracker();
        long t = 0;
        TransferProgressTracker.Snapshot waiting = tracker.update(0, 0, false, 0, 0, true, t);
        assertEquals(TransferProgressTracker.Stage.CONNECTING, waiting.stage);

        // Sender connected and authenticated (e.g. still hashing a 5 GB movie on the PC).
        t += 250 * MS;
        TransferProgressTracker.Snapshot connected = tracker.update(0, 0, true, 0, 5 * GB, true, t);
        assertEquals(TransferProgressTracker.Stage.AWAITING, connected.stage);
        assertFalse(connected.checking);
        assertFalse(connected.byteProgress);
        assertFalse(connected.hasRate);

        // First bytes arrive.
        t += 250 * MS;
        TransferProgressTracker.Snapshot first = tracker.update(1_000_000, 100_000_000, true, 0, 0, true, t);
        assertEquals(TransferProgressTracker.Stage.TRANSFERRING, first.stage);
        assertEquals(1, first.bytePercent);
        assertEquals(10, first.bytePermille);
        assertFalse(first.hasRate);

        t += 250 * MS;
        TransferProgressTracker.Snapshot moving = tracker.update(12_000_000, 100_000_000, true, 0, 0, true, t);
        assertTrue(moving.hasRate);
        assertEquals(12, moving.bytePercent);
        assertEquals(120, moving.bytePermille);
        assertTrue(moving.hasEta);

        t += 250 * MS;
        TransferProgressTracker.Snapshot done = tracker.update(100_000_000, 100_000_000, true, 0, 0, true, t);
        assertEquals(TransferProgressTracker.Stage.FINALIZING, done.stage);
    }

    @Test
    public void stalledTransferHidesSpeedAndEtaUntilBytesMoveAgain() {
        TransferProgressTracker tracker = new TransferProgressTracker();
        long total = 1_000_000_000L;
        long t = 0;
        tracker.update(0, 0, true, 0, 0, false, t);
        t += 250 * MS;
        tracker.update(10_000_000, total, true, 0, 0, false, t);
        t += 250 * MS;
        TransferProgressTracker.Snapshot live = tracker.update(20_000_000, total, true, 0, 0, false, t);
        assertTrue(live.hasRate);
        assertTrue(live.hasEta);
        assertFalse(live.stalled);

        long done = 20_000_000;
        for (int i = 0; i < 10; i++) {
            t += 250 * MS;
            tracker.update(done, total, true, 0, 0, false, t);
        }
        TransferProgressTracker.Snapshot stalled = tracker.update(done, total, true, 0, 0, false, t);
        assertTrue(stalled.stalled);
        assertFalse(stalled.hasRate);
        assertEquals(0.0, stalled.bytesPerSecond, 0.0001);
        assertFalse(stalled.hasEta);
        assertEquals(-1L, stalled.etaSeconds);
        assertEquals(2, stalled.bytePercent); // progress itself stays real

        // Bytes resume: new rate is computed only from fresh movement.
        t += 250 * MS;
        TransferProgressTracker.Snapshot resumed = tracker.update(24_000_000, total, true, 0, 0, false, t);
        assertFalse(resumed.stalled);
        assertFalse(resumed.hasRate);
        t += 250 * MS;
        TransferProgressTracker.Snapshot moving = tracker.update(28_000_000, total, true, 0, 0, false, t);
        assertTrue(moving.hasRate);
        assertEquals(16_000_000.0, moving.bytesPerSecond, 100.0);
    }

    @Test
    public void unknownTotalStaysIndeterminateButStillMeasuresLiveBytes() {
        TransferProgressTracker tracker = new TransferProgressTracker();
        long t = 0;
        tracker.update(0, 0, true, 0, 0, false, t);
        t += 250 * MS;
        TransferProgressTracker.Snapshot first = tracker.update(5_000_000, 0, true, 0, 0, false, t);
        assertEquals(TransferProgressTracker.Stage.TRANSFERRING, first.stage);
        assertTrue(first.byteProgress);
        assertFalse(first.byteTotalKnown);
        assertEquals(0, first.bytePercent);
        assertEquals(0, first.bytePermille);
        assertFalse(first.hasRate);
        assertFalse(first.hasEta);

        t += 250 * MS;
        TransferProgressTracker.Snapshot second = tracker.update(9_000_000, 0, true, 0, 0, false, t);
        assertTrue(second.hasRate);
        assertEquals(16_000_000.0, second.bytesPerSecond, 10.0);
        assertFalse("no ETA without a known total", second.hasEta);
        assertEquals(0, second.bytePercent);
        assertEquals(0, second.bytePermille);
    }

    @Test
    public void counterResetOrTotalChangeRestartsByteMeasurement() {
        TransferProgressTracker tracker = new TransferProgressTracker();
        long t = 0;
        tracker.update(0, 0, true, 0, 0, false, t);
        t += 250 * MS;
        tracker.update(10_000_000, 100_000_000, true, 0, 0, false, t);
        t += 250 * MS;
        TransferProgressTracker.Snapshot live = tracker.update(20_000_000, 100_000_000, true, 0, 0, false, t);
        assertTrue(live.hasRate);

        t += 250 * MS;
        TransferProgressTracker.Snapshot reset = tracker.update(1_000_000, 100_000_000, true, 0, 0, false, t);
        assertEquals(TransferProgressTracker.Stage.TRANSFERRING, reset.stage);
        assertFalse(reset.hasRate);
        assertEquals(1, reset.bytePercent);
        t += 250 * MS;
        TransferProgressTracker.Snapshot fresh = tracker.update(5_000_000, 100_000_000, true, 0, 0, false, t);
        assertEquals(16_000_000.0, fresh.bytesPerSecond, 10.0);
    }

    @Test
    public void hashingCountIsClampedAndNeverDeterminateWithoutATotal() {
        TransferProgressTracker tracker = new TransferProgressTracker();
        TransferProgressTracker.Snapshot odd =
                tracker.update(0, 0, true, 5_000_000, 0, false, 0);
        assertEquals(TransferProgressTracker.Stage.CHECKING, odd.stage);
        assertFalse(odd.checkingKnown);
        assertEquals(0, odd.checkingPercent);
        assertEquals(0, odd.checkingPermille);

        TransferProgressTracker.Snapshot near =
                tracker.update(0, 0, true, 9_999_999, 10_000_000, false, 250 * MS);
        assertEquals(TransferProgressTracker.Stage.CHECKING, near.stage);
        assertEquals(9_999_999, near.hashedBytes);
        assertEquals(10_000_000, near.hashTotalBytes);
        assertEquals(99, near.checkingPercent);
        assertEquals(999, near.checkingPermille);

        // A hashed count at or beyond the total means checking is complete.
        TransferProgressTracker.Snapshot complete =
                tracker.update(0, 0, true, 12_000_000, 10_000_000, false, 500 * MS);
        assertEquals(TransferProgressTracker.Stage.AWAITING, complete.stage);
        assertFalse(complete.checking);
        assertFalse(complete.checkingKnown);
        assertEquals(0, complete.checkingPercent);
        assertEquals(0, complete.checkingPermille);

        TransferProgressTracker.Snapshot tiny =
                tracker.update(0, 0, true, 1, 1000, false, 750 * MS);
        assertEquals(TransferProgressTracker.Stage.CHECKING, tiny.stage);
        assertEquals(0, tiny.checkingPercent);
        assertEquals(1, tiny.checkingPermille);
    }

    @Test
    public void sendCheckingCompleteWaitsForReceiverAndByteRateStartsFresh() {
        TransferProgressTracker tracker = new TransferProgressTracker();
        long total = 5L * 1024 * 1024 * 1024;
        long t = 0;
        tracker.update(0, 0, false, 0, 0, false, t);

        t += 250 * MS;
        TransferProgressTracker.Snapshot checking =
                tracker.update(0, 0, true, total / 2, total, false, t);
        assertEquals(TransferProgressTracker.Stage.CHECKING, checking.stage);
        assertEquals(50, checking.checkingPercent);

        t += 250 * MS;
        TransferProgressTracker.Snapshot checked =
                tracker.update(0, 0, true, total, total, false, t);
        assertEquals(TransferProgressTracker.Stage.AWAITING, checked.stage);

        // The receiver takes 10 s to accept. The sender shows "Waiting for
        // receiver" the whole time: no speed, no ETA, no false stall or error.
        for (int i = 0; i < 40; i++) {
            t += 250 * MS;
            TransferProgressTracker.Snapshot waiting =
                    tracker.update(0, 0, true, total, total, false, t);
            assertEquals(TransferProgressTracker.Stage.AWAITING, waiting.stage);
            assertFalse(waiting.byteProgress);
            assertFalse(waiting.hasRate);
            assertFalse(waiting.hasEta);
            assertFalse(waiting.stalled);
        }

        // Payload begins: "Connected · Sending" and a fresh byte meter (none of
        // the hashing time or waiting time leaks into speed/ETA).
        t += 250 * MS;
        TransferProgressTracker.Snapshot first =
                tracker.update(4_000_000, total, true, total, total, false, t);
        assertEquals(TransferProgressTracker.Stage.TRANSFERRING, first.stage);
        assertFalse(first.hasRate);
        t += 250 * MS;
        TransferProgressTracker.Snapshot moving =
                tracker.update(14_000_000, total, true, total, total, false, t);
        assertTrue(moving.hasRate);
        assertEquals(40_000_000.0, moving.bytesPerSecond, 10.0);
        assertTrue(moving.hasEta);
    }

    @Test
    public void sendWithoutAHashingTotalStaysCheckingUntilPayloadOrCompletion() {
        TransferProgressTracker tracker = new TransferProgressTracker();
        TransferProgressTracker.Snapshot checking = tracker.update(0, 0, true, 0, 0, false, 0);
        assertEquals(TransferProgressTracker.Stage.CHECKING, checking.stage);
        assertTrue(checking.checking);
        assertFalse(checking.checkingKnown);
        assertFalse(checking.hasRate);
        TransferProgressTracker.Snapshot still = tracker.update(0, 0, true, 0, 0, false, 250 * MS);
        assertEquals(TransferProgressTracker.Stage.CHECKING, still.stage);
    }

    @Test
    public void doneIsBoundedByTotalAndResetClearsRateHistory() {
        TransferProgressTracker tracker = new TransferProgressTracker();
        long t = 0;
        tracker.update(0, 0, true, 0, 0, true, t);
        t += 250 * MS;
        tracker.update(10_000_000, 50_000_000, true, 0, 0, true, t);
        t += 250 * MS;
        TransferProgressTracker.Snapshot overrun = tracker.update(70_000_000, 50_000_000, true, 0, 0, true, t);
        assertEquals(TransferProgressTracker.Stage.FINALIZING, overrun.stage);

        tracker.reset();
        TransferProgressTracker.Snapshot afterReset = tracker.update(0, 0, false, 0, 0, true, t + 250 * MS);
        assertEquals(TransferProgressTracker.Stage.CONNECTING, afterReset.stage);
    }
}
