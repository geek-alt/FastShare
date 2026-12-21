package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

/** Pure offline tests for bounded read-only P2P callback collection. */
public class WifiDirectLiveEvidenceTest {
    @Test
    public void completesOnlyAfterAllThreeMatchingResponses() {
        AtomicInteger closes = new AtomicInteger();
        AtomicReference<WifiDirectReadiness.LiveEvidence> got = new AtomicReference<>();
        WifiDirectLiveEvidence collector = new WifiDirectLiveEvidence(7,
                closes::incrementAndGet, got::set);
        assertTrue(collector.isActive());
        assertEquals(7, collector.token());

        collector.onP2pState(7, Boolean.TRUE);
        assertNull(got.get());
        assertTrue(collector.isActive());
        assertEquals(0, closes.get());

        collector.onGroupInfo(7, Boolean.FALSE);
        assertNull(got.get());
        assertTrue(collector.isActive());

        collector.onConnectionInfo(7, Boolean.FALSE);
        assertNotNull(got.get());
        assertFalse(collector.isActive());
        assertEquals(1, closes.get());
        assertTrue(got.get().p2pEnabled);
        assertFalse(got.get().groupInfoPresent);
        assertFalse(got.get().connectionGroupFormed);
    }

    @Test
    public void foreignStaleAndDuplicateCallbacksAreIgnored() {
        AtomicInteger closes = new AtomicInteger();
        AtomicReference<WifiDirectReadiness.LiveEvidence> got = new AtomicReference<>();
        WifiDirectLiveEvidence collector = new WifiDirectLiveEvidence(11,
                closes::incrementAndGet, got::set);

        collector.onP2pState(10, Boolean.FALSE);
        collector.onGroupInfo(99, Boolean.TRUE);
        collector.onConnectionInfo(0, Boolean.TRUE);
        assertTrue(collector.isActive());
        assertEquals(0, closes.get());
        assertNull(got.get());

        collector.onP2pState(11, Boolean.TRUE);
        collector.onP2pState(11, Boolean.FALSE);
        collector.onGroupInfo(11, Boolean.FALSE);
        collector.onGroupInfo(11, Boolean.TRUE);
        collector.onConnectionInfo(11, Boolean.FALSE);
        assertNotNull(got.get());
        assertEquals(1, closes.get());
        assertTrue("first response wins", got.get().p2pEnabled);
        assertFalse("duplicate ignored", got.get().groupInfoPresent);
        assertFalse(got.get().connectionGroupFormed);

        // Everything after completion is stale and must not re-close or mutate.
        collector.onP2pState(11, Boolean.FALSE);
        collector.onGroupInfo(11, Boolean.TRUE);
        collector.onConnectionInfo(11, Boolean.TRUE);
        collector.timeout();
        collector.cancel();
        assertEquals(1, closes.get());
        assertTrue(got.get().p2pEnabled);
        assertFalse(got.get().groupInfoPresent);
    }

    @Test
    public void timeoutCompletesWithUnknownsAndClosesOnce() {
        AtomicInteger closes = new AtomicInteger();
        AtomicReference<WifiDirectReadiness.LiveEvidence> got = new AtomicReference<>();
        WifiDirectLiveEvidence collector = new WifiDirectLiveEvidence(3,
                closes::incrementAndGet, got::set);

        collector.onP2pState(3, Boolean.TRUE);
        collector.timeout();
        assertNotNull(got.get());
        assertFalse(collector.isActive());
        assertEquals(1, closes.get());
        assertTrue(got.get().p2pEnabled);
        assertNull("missing group callback stays unknown", got.get().groupInfoPresent);
        assertNull("missing connection callback stays unknown", got.get().connectionGroupFormed);

        // Late callbacks after timeout are ignored.
        collector.onGroupInfo(3, Boolean.FALSE);
        collector.onConnectionInfo(3, Boolean.FALSE);
        collector.timeout();
        assertEquals(1, closes.get());
        assertNull(got.get().groupInfoPresent);
        assertNull(got.get().connectionGroupFormed);
    }

    @Test
    public void cancelClosesWithoutResultAndRejectsLateCallbacks() {
        AtomicInteger closes = new AtomicInteger();
        AtomicInteger results = new AtomicInteger();
        WifiDirectLiveEvidence collector = new WifiDirectLiveEvidence(5,
                closes::incrementAndGet, evidence -> results.incrementAndGet());

        collector.cancel();
        assertFalse(collector.isActive());
        assertEquals(1, closes.get());
        assertEquals(0, results.get());

        collector.onP2pState(5, Boolean.TRUE);
        collector.onGroupInfo(5, Boolean.FALSE);
        collector.onConnectionInfo(5, Boolean.FALSE);
        collector.timeout();
        collector.cancel();
        assertEquals(0, results.get());
        assertEquals(1, closes.get());
    }

    @Test
    public void cleanupFailureStillDeliversBoundedResultOnce() {
        AtomicInteger closes = new AtomicInteger();
        AtomicReference<WifiDirectReadiness.LiveEvidence> got = new AtomicReference<>();
        WifiDirectLiveEvidence collector = new WifiDirectLiveEvidence(9, () -> {
            closes.incrementAndGet();
            throw new IllegalStateException("cleanup failed");
        }, got::set);
        collector.onP2pState(9, null);
        collector.onGroupInfo(9, null);
        collector.onConnectionInfo(9, Boolean.TRUE);
        assertNotNull(got.get());
        assertEquals(1, closes.get());
        assertNull(got.get().p2pEnabled);
        assertNull(got.get().groupInfoPresent);
        assertTrue(got.get().connectionGroupFormed);
    }

    @Test
    public void defaultTimeoutIsBounded() {
        assertTrue(WifiDirectLiveEvidence.DEFAULT_TIMEOUT_MS > 0L);
        assertTrue(WifiDirectLiveEvidence.DEFAULT_TIMEOUT_MS <= 2000L);
    }
}
