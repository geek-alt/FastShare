package com.fastshare.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Radio-idle gate used before either local SAF picker may pause the Activity. */
public final class WifiDirectBridgeRadioGateTest {
    @Test public void pickerAllowedOnlyWhenRadioUnusedOrTerminallyShutDownWithVerifiedCleanup() {
        assertTrue("no radio session yet", WifiDirectBridgeProtocol.radioIdleForLocalPicker(
                null, false, false));
        assertFalse("adapter still running blocks even before bridge state",
                WifiDirectBridgeProtocol.radioIdleForLocalPicker(null, true, true));
        assertFalse("adapter running blocks terminal state",
                WifiDirectBridgeProtocol.radioIdleForLocalPicker(
                        WifiDirectBridgeProtocol.STATE_STOPPED, true, true));
        assertFalse("adapter running blocks error state",
                WifiDirectBridgeProtocol.radioIdleForLocalPicker(
                        WifiDirectBridgeProtocol.STATE_ERROR, true, true));

        String[] activeOrTearingDown = {
                WifiDirectBridgeProtocol.STATE_PENDING,
                WifiDirectBridgeProtocol.STATE_READY,
                WifiDirectBridgeProtocol.STATE_STARTING,
                WifiDirectBridgeProtocol.STATE_CONNECTED,
                WifiDirectBridgeProtocol.STATE_STOPPING
        };
        for (String state : activeOrTearingDown) {
            for (boolean cleanup : new boolean[] {false, true}) {
                for (boolean running : new boolean[] {false, true}) {
                    assertFalse(state + " cleanup=" + cleanup + " running=" + running,
                            WifiDirectBridgeProtocol.radioIdleForLocalPicker(state, cleanup,
                                    running));
                }
            }
        }

        assertTrue("clean stopped terminal with verified cleanup",
                WifiDirectBridgeProtocol.radioIdleForLocalPicker(
                        WifiDirectBridgeProtocol.STATE_STOPPED, true, false));
        assertFalse("cleanup unverified is never idle",
                WifiDirectBridgeProtocol.radioIdleForLocalPicker(
                        WifiDirectBridgeProtocol.STATE_STOPPED, false, false));
        assertTrue("terminally failed radio whose cleanup was verified is shut down",
                WifiDirectBridgeProtocol.radioIdleForLocalPicker(
                        WifiDirectBridgeProtocol.STATE_ERROR, true, false));
        assertFalse("error with unverified cleanup is still unsafe/tearing down",
                WifiDirectBridgeProtocol.radioIdleForLocalPicker(
                        WifiDirectBridgeProtocol.STATE_ERROR, false, false));
        assertFalse("unknown state fails closed",
                WifiDirectBridgeProtocol.radioIdleForLocalPicker("unknown", true, false));
    }
}
