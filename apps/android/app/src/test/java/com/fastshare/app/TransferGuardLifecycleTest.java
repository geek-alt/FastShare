package com.fastshare.app;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/** Regression tests for the startForeground/stopService race on short transfers. */
public class TransferGuardLifecycleTest {
    @Test
    public void stopRequestedBeforeServiceStartsMustWaitForStartForeground() {
        TransferGuardLifecycle lifecycle = new TransferGuardLifecycle();
        lifecycle.starting();
        assertFalse("must not call stopService before service starts", lifecycle.requestStop());
        assertTrue("service must stop itself after startForeground", lifecycle.started());
        assertFalse("already stopped", lifecycle.requestStop());
        assertFalse("no second self-stop", lifecycle.started());
    }

    @Test
    public void activeGuardStopsNormally() {
        TransferGuardLifecycle lifecycle = new TransferGuardLifecycle();
        lifecycle.starting();
        assertFalse(lifecycle.started());
        assertTrue(lifecycle.requestStop());
        assertFalse(lifecycle.requestStop());
    }

    @Test
    public void startFailureClearsPendingState() {
        TransferGuardLifecycle lifecycle = new TransferGuardLifecycle();
        lifecycle.starting();
        lifecycle.startFailed();
        assertFalse(lifecycle.requestStop());
        assertFalse(lifecycle.started());
    }

    @Test
    public void startFailureAfterStopRequestKeepsSafeState() {
        TransferGuardLifecycle lifecycle = new TransferGuardLifecycle();
        lifecycle.starting();
        assertFalse(lifecycle.requestStop());
        lifecycle.startFailed();
        assertFalse(lifecycle.started());
        assertFalse(lifecycle.requestStop());
    }
}
