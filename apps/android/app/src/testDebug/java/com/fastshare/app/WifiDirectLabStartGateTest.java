package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;

/**
 * Deterministic JVM regressions for the service startup gate: monitor
 * collector/guard must not sample armed-without-beat as active_lost; they
 * start only after the real first worker heartbeat and still fail closed
 * within the fixed heartbeat bound when the worker never beats.
 */
public final class WifiDirectLabStartGateTest {
    private static WifiDirectMonitorEngine.Checks activeChecks(boolean active) {
        return new WifiDirectMonitorEngine.Checks(true, true, true, active,
                true, true, true);
    }

    @Test
    public void delayedFirstWorkerTickNeverLatchesActiveLostThenBecomesHealthyActive() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat();
        WifiDirectLabStartGate gate = new WifiDirectLabStartGate(heartbeat);
        List<String> cancels = new ArrayList<>();
        WifiDirectMonitorEngine engine = new WifiDirectMonitorEngine(cancels::add);
        long t0 = 1000L;
        heartbeat.arm(t0);
        gate.arm(t0);

        // Delayed worker tick: immediate collector/guard startup is refused
        // because no verified worker beat exists yet (active would be false).
        assertFalse(heartbeat.isActive(t0));
        assertFalse(gate.monitorStartPermitted(t0));
        assertFalse(gate.isMonitorStartPosted());
        assertFalse(gate.isFirstBeatVerified());

        // Real first worker beat arrives later; gate signals monitor startup once.
        long firstBeat = t0 + 200L;
        assertTrue(gate.onWorkerHeartbeat(firstBeat));
        assertFalse(gate.onWorkerHeartbeat(firstBeat)); // one startup signal only
        assertTrue(gate.isFirstBeatVerified());
        assertTrue(gate.isMonitorStartPosted());
        assertTrue(gate.monitorStartPermitted(firstBeat));
        assertTrue(heartbeat.isActive(firstBeat));

        // Main starts monitor after beat: baseline/guard sample sees active=true,
        // healthy and never latches active_lost.
        engine.resetForNewMonitoring();
        engine.onGuardTick(firstBeat, WifiDirectMonitorEngine.BridgeState.none());
        engine.onCollectorHeartbeat(firstBeat);
        assertTrue(engine.onSample(firstBeat, 1L, firstBeat, 0L,
                activeChecks(heartbeat.isActive(firstBeat)),
                WifiDirectMonitorEngine.BridgeState.none()));
        assertTrue(engine.latestStatus().healthy);
        assertEquals("ok", engine.latestStatus().reason);
        assertFalse(engine.isLatchedUnsafe());
        assertTrue(cancels.isEmpty());

        // Normal subsequent beats sustain healthy active evidence.
        long nextBeat = t0 + 250L;
        assertFalse(gate.onWorkerHeartbeat(nextBeat));
        assertTrue(heartbeat.isActive(nextBeat));
        long nextSample = t0 + 300L;
        engine.onCollectorHeartbeat(nextSample);
        assertTrue(engine.onSample(nextSample, 2L, nextSample, 0L,
                activeChecks(heartbeat.isActive(nextSample)),
                WifiDirectMonitorEngine.BridgeState.none()));
        assertTrue(engine.latestStatus().healthy);
        assertEquals("ok", engine.latestStatus().reason);
        assertFalse(engine.isLatchedUnsafe());
        assertTrue(cancels.isEmpty());
    }

    @Test
    public void workerNeverBeatsFailsClosedBoundedWithoutStartingMonitor() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat();
        WifiDirectLabStartGate gate = new WifiDirectLabStartGate(heartbeat);
        long t0 = 2000L;
        heartbeat.arm(t0);
        gate.arm(t0);
        boolean monitorStarted = false;
        for (long t = t0; t < t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS; t += 50L) {
            assertFalse(heartbeat.isActive(t));
            assertFalse(heartbeat.isOverdue(t));
            if (gate.monitorStartPermitted(t)) {
                monitorStarted = true;
            }
        }
        assertFalse("monitor must not start before any worker beat", monitorStarted);
        assertFalse(gate.isFirstBeatVerified());
        // Existing service loop bound: overdue at the fixed 300 ms heartbeat age.
        assertTrue(heartbeat.isOverdue(t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS));
        assertFalse(gate.monitorStartPermitted(
                t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS));
        // Service teardown disarms/deactivates; late worker beats cannot revive
        // startup or start a monitor on stale/stopped evidence.
        gate.disarm();
        heartbeat.deactivate();
        assertFalse(gate.onWorkerHeartbeat(
                t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS + 20L));
        assertFalse(gate.monitorStartPermitted(
                t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS + 20L));
        assertFalse(gate.isMonitorStartPosted());
        assertFalse(heartbeat.isActive(
                t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS + 20L));
    }
}
