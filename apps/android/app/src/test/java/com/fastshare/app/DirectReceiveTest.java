package com.fastshare.app;
import org.junit.Test;
import static org.junit.Assert.*;

public class DirectReceiveTest {
    @Test public void mobileIncreasesAreDiagnosticButResetsFailClosed() {
        assertTrue(DirectReceive.countersValid(100, 404));
        assertTrue(DirectReceive.countersValid(404, 404));
        assertFalse(DirectReceive.countersValid(404, 403));
        assertFalse(DirectReceive.countersValid(-1, 0));
        assertFalse(DirectReceive.countersValid(404, -1));
    }

    @Test public void directClientMustMatchAuthenticatedSocketWhenReported() {
        assertTrue(DirectReceive.samePeer("192.168.49.6", "192.168.49.6"));
        assertTrue(DirectReceive.samePeer(null, "192.168.49.6"));
        assertFalse(DirectReceive.samePeer("192.168.49.8", "192.168.49.6"));
        assertFalse(DirectReceive.samePeer(null, null));
        assertFalse(DirectReceive.samePeer(null, ""));
    }

    @Test public void acceptsOnlyJoinedSingleFileInRange() {
        assertFalse(DirectReceive.accepts(1, 123, false));
        assertFalse(DirectReceive.accepts(2, 123, true));
        assertFalse(DirectReceive.accepts(1, 0, true));
        for (long size : new long[]{100000000L,500000000L,1000000000L,5000000000L,10000000000L,100000000000L})
            assertTrue(DirectReceive.accepts(1, size, true));
        assertFalse(DirectReceive.accepts(1, 100000000001L, true));
    }
}
