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
    private static WifiDirectBridgeCore.Clock at(long now) {
        return () -> now;
    }

    private static final class ManualClock implements WifiDirectBridgeCore.Clock {
        long now;

        ManualClock(long now) {
            this.now = now;
        }

        @Override
        public long elapsedRealtimeMs() {
            return now;
        }
    }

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
        assertFalse(gate.monitorStartPermitted(at(t0)));
        assertFalse(gate.isMonitorStartPosted());
        assertFalse(gate.isFirstBeatVerified());

        // Real first worker beat arrives later; gate signals monitor startup once.
        long firstBeat = t0 + 200L;
        assertTrue(gate.onWorkerHeartbeat(firstBeat));
        assertFalse(gate.onWorkerHeartbeat(firstBeat)); // one startup signal only
        assertTrue(gate.isFirstBeatVerified());
        assertTrue(gate.isMonitorStartPosted());
        assertTrue(gate.monitorStartPermitted(at(firstBeat)));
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
            if (gate.monitorStartPermitted(at(t))) {
                monitorStarted = true;
            }
        }
        assertFalse("monitor must not start before any worker beat", monitorStarted);
        assertFalse(gate.isFirstBeatVerified());
        // Existing service loop bound: overdue at the fixed 300 ms heartbeat age.
        assertTrue(heartbeat.isOverdue(t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS));
        assertFalse(gate.monitorStartPermitted(
                at(t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS)));
        // Service teardown disarms/deactivates; late worker beats cannot revive
        // startup or start a monitor on stale/stopped evidence.
        gate.disarm();
        heartbeat.deactivate();
        assertFalse(gate.onWorkerHeartbeat(
                t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS + 20L));
        assertFalse(gate.monitorStartPermitted(
                at(t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS + 20L)));
        assertFalse(gate.isMonitorStartPosted());
        assertFalse(heartbeat.isActive(
                t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS + 20L));
    }

    @Test
    public void lateFirstBeatAtDeadlineCannotOpenStartGate() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat();
        WifiDirectLabStartGate gate = new WifiDirectLabStartGate(heartbeat);
        long t0 = 3000L;
        heartbeat.arm(t0);
        gate.arm(t0);
        ManualClock clock = new ManualClock(t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS);

        // Main-thread overdue tick was delayed, but the deadline is fixed from
        // arm time: a first beat arriving exactly at t0+300 is rejected.
        assertTrue(heartbeat.isOverdueNow(clock));
        assertFalse(gate.onWorkerHeartbeat(clock.now));
        assertFalse(heartbeat.hadBeat());
        assertFalse(gate.isFirstBeatVerified());
        assertFalse(gate.isMonitorStartPosted());
        assertFalse(gate.monitorStartPermitted(clock));

        // Later first beats cannot revive the start gate either.
        clock.now = t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS + 1L;
        assertFalse(gate.onWorkerHeartbeat(clock.now));
        clock.now = t0 + 1000L;
        assertFalse(gate.onWorkerHeartbeat(clock.now));
        assertFalse(gate.monitorStartPermitted(clock));
        assertFalse(heartbeat.isActiveNow(clock));
        assertTrue(heartbeat.isOverdueNow(clock));
    }

    @Test
    public void firstBeatAtDeadlineMinusOneStillStartsMonitor() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat();
        WifiDirectLabStartGate gate = new WifiDirectLabStartGate(heartbeat);
        long t0 = 4000L;
        heartbeat.arm(t0);
        gate.arm(t0);
        ManualClock clock = new ManualClock(
                t0 + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS - 1L);

        assertTrue(gate.onWorkerHeartbeat(clock.now));
        assertTrue(gate.isFirstBeatVerified());
        assertTrue(gate.isMonitorStartPosted());
        assertTrue(gate.monitorStartPermitted(clock));
        assertTrue(heartbeat.isActiveNow(clock));
    }

    @Test
    public void freshClockMonitorStartSurvivesBeatBetweenOperations() {
        WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat();
        WifiDirectLabStartGate gate = new WifiDirectLabStartGate(heartbeat);
        long t0 = 5000L;
        heartbeat.arm(t0);
        gate.arm(t0);
        ManualClock clock = new ManualClock(t0 + 50L);
        assertTrue(gate.onWorkerHeartbeat(clock.now));

        // Main thread samples a stale timestamp, then the worker beats again
        // before monitorStartPermitted evaluates liveness.
        long staleNow = clock.now;
        clock.now = t0 + 100L;
        assertTrue(heartbeat.beat(clock.now));
        assertFalse("old timestamp check would falsely deny monitor start",
                heartbeat.isActive(staleNow));
        assertTrue("fresh clock still permits monitor start after concurrent beat",
                gate.monitorStartPermitted(clock));

        // Genuinely stale evidence still fails closed.
        clock.now = t0 + 100L + WifiDirectLabHeartbeat.MAX_HEARTBEAT_AGE_MS;
        assertFalse(gate.monitorStartPermitted(clock));
    }
}
