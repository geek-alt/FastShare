package com.fastshare.app;
import org.junit.Test;
import static org.junit.Assert.*;

public class DirectReceiveTest {
    @Test public void acceptsOnlyJoinedSingleFileInRange() {
        assertFalse(DirectReceive.accepts(1, 123, false));
        assertFalse(DirectReceive.accepts(2, 123, true));
        assertFalse(DirectReceive.accepts(1, 0, true));
        for (long size : new long[]{100000000L,500000000L,1000000000L,5000000000L,10000000000L,100000000000L})
            assertTrue(DirectReceive.accepts(1, size, true));
        assertFalse(DirectReceive.accepts(1, 100000000001L, true));
    }
}
