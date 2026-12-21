package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Pure offline tests for the transfer visual motion state machine. */
public class TransferMotionTest {
    private static TransferProgressTracker.Snapshot snapshot(long done, long total,
                                                              boolean authenticated,
                                                              long hashed, long hashTotal,
                                                              boolean receiving, long now) {
        TransferProgressTracker tracker = new TransferProgressTracker();
        return tracker.update(done, total, authenticated, hashed, hashTotal, receiving, now);
    }

    @Test
    public void connectingCheckingAwaitingFinalizingArePendingOnly() {
        TransferProgressTracker.Snapshot connecting = snapshot(0, 0, false, 0, 0, false, 0);
        TransferMotion.State state = TransferMotion.fromSnapshot(connecting, false);
        assertEquals(TransferMotion.Mode.PENDING, state.mode);
        assertFalse(state.byteMotion());
        assertTrue(state.pendingPulse());
        assertFalse(state.receiving);

        TransferProgressTracker.Snapshot checking = snapshot(0, 1000, true, 100, 1000, false, 0);
        assertEquals(TransferMotion.Mode.PENDING, TransferMotion.fromSnapshot(checking, false).mode);

        TransferProgressTracker.Snapshot awaiting = snapshot(0, 1000, true, 1000, 1000, false, 0);
        assertEquals(TransferMotion.Mode.PENDING, TransferMotion.fromSnapshot(awaiting, false).mode);

        TransferProgressTracker.Snapshot receivingAwait = snapshot(0, 1000, true, 0, 0, true, 0);
        TransferMotion.State receivePending = TransferMotion.fromSnapshot(receivingAwait, true);
        assertEquals(TransferMotion.Mode.PENDING, receivePending.mode);
        assertTrue(receivePending.receiving);
        assertFalse(receivePending.byteMotion());

        TransferProgressTracker.Snapshot finalizing = snapshot(1000, 1000, true, 1000, 1000, true, 0);
        TransferMotion.State done = TransferMotion.fromSnapshot(finalizing, true);
        assertEquals(TransferMotion.Mode.PENDING, done.mode);
        assertFalse("finalizing is not byte motion", done.byteMotion());
        assertTrue("finalizing is not complete until native verification", done.pendingPulse());
    }

    @Test
    public void transferringMovesBytesInTheCorrectDirection() {
        TransferProgressTracker.Snapshot moving = snapshot(500, 1000, true, 1000, 1000, false, 0);
        TransferMotion.State send = TransferMotion.fromSnapshot(moving, false);
        assertEquals(TransferMotion.Mode.SENDING, send.mode);
        assertTrue(send.byteMotion());
        assertFalse(send.pendingPulse());
        assertFalse(send.receiving);

        TransferMotion.State receive = TransferMotion.fromSnapshot(moving, true);
        assertEquals(TransferMotion.Mode.RECEIVING, receive.mode);
        assertTrue(receive.byteMotion());
        assertTrue(receive.receiving);
        assertFalse(receive.pendingPulse());
    }

    @Test
    public void stalledTransferNeverMovesBytesOrPulses() {
        TransferProgressTracker tracker = new TransferProgressTracker();
        TransferProgressTracker.Snapshot moving = tracker.update(500, 1000, true, 1000, 1000,
                false, 0L);
        assertEquals(TransferProgressTracker.Stage.TRANSFERRING, moving.stage);
        TransferProgressTracker.Snapshot stalled = tracker.update(500, 1000, true, 1000, 1000,
                false, 3_000_000_000L);
        assertTrue(stalled.stalled);
        TransferMotion.State state = TransferMotion.fromSnapshot(stalled, false);
        assertEquals(TransferMotion.Mode.STALLED, state.mode);
        assertFalse(state.byteMotion());
        assertFalse(state.pendingPulse());
        assertFalse(state.shouldAnimate(true, true));
    }

    @Test
    public void stagingCopyIsPreflightPendingOrStalledNeverByteMotion() {
        LocalCopyProgressTracker tracker = new LocalCopyProgressTracker();
        LocalCopyProgressTracker.Snapshot moving = tracker.update(100, 1000, 0L);
        TransferMotion.State copy = TransferMotion.fromStagingSnapshot(moving);
        assertEquals(TransferMotion.Mode.PENDING, copy.mode);
        assertFalse("local staging copy must not show packet streaks", copy.byteMotion());
        assertTrue(copy.pendingPulse());

        LocalCopyProgressTracker stalledTracker = new LocalCopyProgressTracker();
        stalledTracker.update(100, 1000, 0L);
        LocalCopyProgressTracker.Snapshot stalled = stalledTracker.update(100, 1000,
                3_000_000_000L);
        assertTrue(stalled.stalled);
        TransferMotion.State stalledState = TransferMotion.fromStagingSnapshot(stalled);
        assertEquals(TransferMotion.Mode.STALLED, stalledState.mode);
        assertFalse(stalledState.byteMotion());
        assertFalse(stalledState.pendingPulse());
    }

    @Test
    public void failedHiddenAndNullStatesAreQuietTerminals() {
        TransferMotion.State failed = TransferMotion.failed(true);
        assertEquals(TransferMotion.Mode.FAILED, failed.mode);
        assertTrue(failed.receiving);
        assertFalse(failed.byteMotion());
        assertFalse(failed.pendingPulse());
        assertTrue(failed.terminal());
        assertFalse(failed.shouldAnimate(true, true));

        TransferMotion.State hidden = TransferMotion.hidden();
        assertEquals(TransferMotion.Mode.HIDDEN, hidden.mode);
        assertFalse(hidden.byteMotion());
        assertFalse(hidden.pendingPulse());
        assertFalse(hidden.shouldAnimate(true, true));
        assertEquals(TransferMotion.Mode.HIDDEN, TransferMotion.fromSnapshot(null, false).mode);
        assertEquals(TransferMotion.Mode.HIDDEN, TransferMotion.fromStagingSnapshot(null).mode);
    }

    @Test
    public void animationRequiresMotionEnabledAndAttachedVisibleState() {
        TransferMotion.State sending = TransferMotion.pending(false);
        assertTrue(TransferMotion.pending(false).shouldAnimate(true, true));
        assertFalse(sending.shouldAnimate(false, true));
        assertFalse(sending.shouldAnimate(true, false));
        TransferMotion.State byteState = TransferMotion.fromSnapshot(
                snapshot(500, 1000, true, 1000, 1000, true, 0), true);
        assertTrue(byteState.shouldAnimate(true, true));
        assertFalse("reduced motion disables packet streaks", byteState.shouldAnimate(false, true));
        assertFalse("background/detach disables packet streaks", byteState.shouldAnimate(true, false));
        assertFalse(TransferMotion.failed(false).shouldAnimate(true, true));
    }
}
