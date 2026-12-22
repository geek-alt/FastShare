package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.fastshare.app.WifiDirectBridgeCore.PreservationMonitor;
import com.fastshare.app.WifiDirectContract.Config;
import com.fastshare.app.WifiDirectContract.MonitoringLease;
import com.fastshare.app.WifiDirectContract.Outcome;
import com.fastshare.app.WifiDirectContract.Role;
import com.fastshare.app.WifiDirectContract.StartResult;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure JVM tests for v0.6B.1 preservation monitoring/guard and its bridge
 * wiring: fixed-schema rate-limited monitor.json, fail-closed unknown checks,
 * read-only baseline, stalled sampling/collector/guard, host lease loss,
 * delayed/out-of-order/duplicate callbacks, P2P freshness, arm-before-start,
 * and independent guard emergency cancellation.
 */
public class WifiDirectPreservationMonitorTest {
    @Rule
    public TemporaryFolder temp = new TemporaryFolder();

    private static final String SESSION_A = "0123456789abcdef0123456789abcdef";
    private static final String SESSION_B = "fedcba9876543210fedcba9876543210";
    private static final long NOW0 = 500_000L;

    private static final Set<String> ROOT_KEYS = new HashSet<>(Arrays.asList(
            "version", "endpoint", "seq", "sampled_ms", "elapsed_ms", "healthy", "reason",
            "checks"));
    private static final Set<String> CHECK_KEYS = new HashSet<>(Arrays.asList(
            "wifi", "vpn", "routes", "active", "thermal", "mobile", "association"));
    private static final Set<String> CHECK_REASON_PREFIXES = new HashSet<>(Arrays.asList(
            "ok", "sampling_missing", "sampling_stale", "collector_stalled", "guard_stalled",
            "host_lost", "p2p_evidence_lost", "p2p_evidence_stale", "wifi_unknown",
            "wifi_failed", "vpn_unknown", "vpn_failed", "routes_unknown", "routes_failed",
            "active_unknown", "active_lost", "thermal_unknown", "thermal_exceeded",
            "mobile_unknown", "mobile_changed", "association_unknown", "association_changed"));

    private static JsonObject parseStrict(String json) throws IOException {
        JsonReader reader = new JsonReader(new StringReader(json));
        reader.setStrictness(Strictness.STRICT);
        JsonElement element = JsonParser.parseReader(reader);
        assertEquals("trailing tokens", JsonToken.END_DOCUMENT, reader.peek());
        return element.getAsJsonObject();
    }

    private static void assertPublishSchema(String json) throws IOException {
        JsonObject obj = parseStrict(json);
        assertEquals(ROOT_KEYS, obj.keySet());
        assertEquals(1, obj.get("version").getAsInt());
        assertEquals("android", obj.get("endpoint").getAsString());
        assertTrue(obj.get("seq").getAsInt() >= 1);
        assertTrue(obj.get("sampled_ms").isJsonPrimitive());
        assertTrue(obj.get("elapsed_ms").isJsonPrimitive());
        assertTrue(obj.get("healthy").isJsonPrimitive());
        String reason = obj.get("reason").getAsString();
        assertTrue("unexpected reason " + reason, CHECK_REASON_PREFIXES.contains(reason));
        assertFalse(json.contains("session"));
        assertFalse(json.contains("ssid"));
        assertFalse(json.contains("bssid"));
        assertFalse(json.contains("192.168."));
        JsonObject checks = obj.getAsJsonObject("checks");
        assertEquals(CHECK_KEYS, checks.keySet());
        for (String key : CHECK_KEYS) {
            JsonElement value = checks.get(key);
            assertTrue(key + " must be boolean or null",
                    value.isJsonNull() || value.isJsonPrimitive()
                            && value.getAsJsonPrimitive().isBoolean());
        }
    }

    private static WifiDirectMonitorEngine.Checks checks(Boolean wifi, Boolean vpn,
            Boolean routes, Boolean active, Boolean thermal, Boolean mobile,
            Boolean association) {
        return new WifiDirectMonitorEngine.Checks(wifi, vpn, routes, active, thermal,
                mobile, association);
    }

    private static WifiDirectMonitorEngine.BridgeState state(boolean hostLeaseActive,
            long hostDeadlineMs, boolean p2pRequired, boolean p2pValid, long p2pAt,
            long ignored) {
        return new WifiDirectMonitorEngine.BridgeState(hostLeaseActive, hostDeadlineMs, 0L,
                p2pRequired, p2pValid, p2pAt);
    }

    private static WifiDirectMonitorEngine.BridgeState startingState(long hostDeadlineMs,
            long establishmentDeadlineMs) {
        return new WifiDirectMonitorEngine.BridgeState(true, hostDeadlineMs,
                establishmentDeadlineMs, false, false, 0L);
    }

    private static WifiDirectMonitorEngine.BridgeState connectedState(long hostDeadlineMs,
            boolean p2pValid, long p2pLastValidatedAtMs) {
        return new WifiDirectMonitorEngine.BridgeState(true, hostDeadlineMs, 0L, true,
                p2pValid, p2pLastValidatedAtMs);
    }

    private static WifiDirectMonitorEngine.BridgeState stoppingState(long hostDeadlineMs) {
        return new WifiDirectMonitorEngine.BridgeState(true, hostDeadlineMs, 0L, false,
                false, 0L);
    }

    private static final class EngineHarness {
        final List<String> cancels = new ArrayList<>();
        final WifiDirectMonitorEngine engine = new WifiDirectMonitorEngine(cancels::add);

        void seedBaselineHealthy(long now) {
            engine.resetForNewMonitoring();
            engine.onGuardTick(now, WifiDirectMonitorEngine.BridgeState.none());
            engine.onCollectorHeartbeat(now);
            engine.onSample(now, 1L, now, 0L, WifiDirectMonitorEngine.Checks.allTrue(),
                    WifiDirectMonitorEngine.BridgeState.none());
        }
    }

    // ------------------------------------------------------------------ monitor.json / baseline

    @Test
    public void guardTickDuringPlatformWriteDoesNotBackdateEvaluation() throws Exception {
        EngineHarness h = new EngineHarness();
        h.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState idle = WifiDirectMonitorEngine.BridgeState.none();
        h.engine.onGuardTick(1108L, idle);
        assertTrue(h.engine.onSample(() -> 1110L, 2L, 1100L, 5L,
                WifiDirectMonitorEngine.Checks.allTrue(), idle));
        JsonObject sample = parseStrict(h.engine.pollPublishJson(1110L));
        assertTrue(sample.get("healthy").getAsBoolean());
        assertEquals(1100L, sample.get("sampled_ms").getAsLong());
        assertEquals(5L, sample.get("elapsed_ms").getAsLong());
        assertFalse(h.engine.onSample(() -> 1701L, 3L, 1200L, 5L,
                WifiDirectMonitorEngine.Checks.allTrue(), idle));
    }

    @Test
    public void monitorJsonSchemaNullableChecksAndPublishRateLimit() throws Exception {
        EngineHarness h = new EngineHarness();
        h.engine.resetForNewMonitoring();
        h.engine.onGuardTick(1000L, WifiDirectMonitorEngine.BridgeState.none());

        String first = h.engine.pollPublishJson(1000L);
        assertNotNull(first);
        assertPublishSchema(first);
        JsonObject obj = parseStrict(first);
        assertEquals(1, obj.get("seq").getAsInt());
        assertEquals(0L, obj.get("sampled_ms").getAsLong());
        assertEquals(0L, obj.get("elapsed_ms").getAsLong());
        assertFalse(obj.get("healthy").getAsBoolean());
        assertEquals("sampling_missing", obj.get("reason").getAsString());
        for (String key : CHECK_KEYS) {
            assertEquals(JsonNull.INSTANCE, obj.getAsJsonObject("checks").get(key));
        }
        // No change -> no publish; rate limit is strictly at least 50 ms.
        assertNull(h.engine.pollPublishJson(1049L));
        assertNull(h.engine.pollPublishJson(2000L));

        // Mixed known/unknown mandatory check: vpn unknown -> unhealthy, null stays null.
        h.engine.onSample(1020L, 2L, 1010L, 10L,
                checks(true, null, true, true, true, true, true),
                WifiDirectMonitorEngine.BridgeState.none());
        assertNull(h.engine.pollPublishJson(1049L));
        String second = h.engine.pollPublishJson(1050L);
        assertNotNull(second);
        assertPublishSchema(second);
        JsonObject secondObj = parseStrict(second);
        assertEquals(2, secondObj.get("seq").getAsInt());
        assertEquals(1010L, secondObj.get("sampled_ms").getAsLong());
        assertEquals(10L, secondObj.get("elapsed_ms").getAsLong());
        assertFalse(secondObj.get("healthy").getAsBoolean());
        assertEquals("vpn_unknown", secondObj.get("reason").getAsString());
        JsonObject c = secondObj.getAsJsonObject("checks");
        assertTrue(c.get("wifi").getAsBoolean());
        assertEquals(JsonNull.INSTANCE, c.get("vpn"));
        assertTrue(c.get("routes").getAsBoolean());
        assertTrue(c.get("active").getAsBoolean());
        assertTrue(c.get("thermal").getAsBoolean());
        assertTrue(c.get("mobile").getAsBoolean());
        assertTrue(c.get("association").getAsBoolean());

        // Healthy change publishes once after the 50 ms window from seq 2.
        h.engine.onSample(1080L, 3L, 1080L, 5L,
                WifiDirectMonitorEngine.Checks.allTrue(),
                WifiDirectMonitorEngine.BridgeState.none());
        assertNull(h.engine.pollPublishJson(1090L));
        String third = h.engine.pollPublishJson(1100L);
        assertNotNull(third);
        assertPublishSchema(third);
        JsonObject thirdObj = parseStrict(third);
        assertEquals(3, thirdObj.get("seq").getAsInt());
        assertEquals(1080L, thirdObj.get("sampled_ms").getAsLong());
        assertEquals(5L, thirdObj.get("elapsed_ms").getAsLong());
        assertTrue(thirdObj.get("healthy").getAsBoolean());
        assertEquals("ok", thirdObj.get("reason").getAsString());
    }

    @Test
    public void monitorJsonUsesActiveServiceCheckAndActiveLossLatchesWithoutForegroundKey()
            throws Exception {
        EngineHarness h = new EngineHarness();
        h.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState st = state(true, 100_000L, false, false, 0L, 0L);
        h.engine.armSession();
        h.engine.onCollectorHeartbeat(1100L);
        h.engine.onSample(1100L, 2L, 1100L, 0L,
                checks(true, true, true, false, true, true, true), st);
        assertTrue(h.engine.isLatchedUnsafe());
        assertEquals("active_lost", h.engine.latchReason());
        assertEquals(Arrays.asList("active_lost"), h.cancels);
        String json = h.engine.pollPublishJson(1200L);
        assertNotNull(json);
        assertFalse("monitor.json must not carry the replaced foreground key",
                json.contains("foreground"));
        assertTrue(json.contains("\"active\":false"));
        assertPublishSchema(json);
    }

    @Test
    public void baselineIsReadOnlyAndUnknownMandatoryNeverCancels() {
        EngineHarness h = new EngineHarness();
        h.engine.resetForNewMonitoring();
        assertFalse(h.engine.isBaselineHealthy(1000L));
        h.seedBaselineHealthy(1000L);
        assertTrue(h.engine.isBaselineHealthy(1000L));
        assertTrue(h.engine.latestStatus().healthy);
        assertEquals("ok", h.engine.latestStatus().reason);

        // Unknown mandatory check in baseline: unhealthy, no cancel, gate blocked.
        h.engine.onCollectorHeartbeat(1100L);
        h.engine.onSample(1100L, 2L, 1100L, 0L,
                checks(true, true, true, true, null, true, true),
                WifiDirectMonitorEngine.BridgeState.none());
        assertFalse(h.engine.latestStatus().healthy);
        assertEquals("thermal_unknown", h.engine.latestStatus().reason);
        assertFalse(h.engine.isBaselineHealthy(1100L));
        assertTrue(h.cancels.isEmpty());
        assertFalse(h.engine.isLatchedUnsafe());

        // Missing sample after >500 ms baseline is unhealthy, still no cancel.
        h.engine.onGuardTick(1200L, WifiDirectMonitorEngine.BridgeState.none());
        h.engine.onGuardTick(1500L, WifiDirectMonitorEngine.BridgeState.none());
        h.engine.onCollectorHeartbeat(1700L);
        h.engine.onGuardTick(1700L, WifiDirectMonitorEngine.BridgeState.none());
        assertFalse(h.engine.latestStatus().healthy);
        assertEquals("sampling_stale", h.engine.latestStatus().reason);
        assertTrue(h.cancels.isEmpty());
    }

    @Test
    public void armedUnknownOrFailedChecksLatchAndCancelExactlyOnce() {
        EngineHarness h = new EngineHarness();
        h.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState st = state(true, 10_000L, false, false, 0L, 0L);
        h.engine.armSession();
        h.engine.onCollectorHeartbeat(1000L);
        h.engine.onSample(1000L, 2L, 1000L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), st);
        assertTrue(h.engine.isLatchedUnsafe() == false);
        assertTrue(h.cancels.isEmpty());

        // A failed mandatory check latches on that sample and cancels once.
        h.engine.onCollectorHeartbeat(1100L);
        h.engine.onSample(1100L, 3L, 1100L, 0L,
                checks(true, false, true, true, true, true, true), st);
        assertTrue(h.engine.isLatchedUnsafe());
        assertEquals("vpn_failed", h.engine.latchReason());
        assertEquals(Arrays.asList("vpn_failed"), h.cancels);
        assertFalse(h.engine.latestStatus().healthy);
        assertEquals("vpn_failed", h.engine.latestStatus().reason);

        // Later healthy samples/ticks never clear the latch or re-cancel.
        h.engine.onGuardTick(1150L, st);
        h.engine.onCollectorHeartbeat(1200L);
        h.engine.onSample(1200L, 4L, 1200L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), st);
        assertEquals(1, h.cancels.size());
        assertFalse(h.engine.latestStatus().healthy);
        assertEquals("vpn_failed", h.engine.latestStatus().reason);
    }

    // ------------------------------------------------------------------ independent guard timing

    @Test
    public void stalledSamplingCollectorAndGuardGapsLatchUnsafe() {
        // Sampling stalled while collector heartbeat/guard are alive.
        EngineHarness sampling = new EngineHarness();
        sampling.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState st = state(true, 100_000L, false, false, 0L, 0L);
        sampling.engine.armSession();
        sampling.engine.onCollectorHeartbeat(1000L);
        sampling.engine.onSample(1000L, 2L, 1000L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), st);
        for (long t = 1100L; t <= 1500L; t += 100L) {
            sampling.engine.onCollectorHeartbeat(t);
            sampling.engine.onGuardTick(t, st);
        }
        assertTrue(sampling.cancels.isEmpty());
        sampling.engine.onCollectorHeartbeat(1501L);
        sampling.engine.onGuardTick(1501L, st);
        assertEquals(Arrays.asList("sampling_stale"), sampling.cancels);
        assertTrue(sampling.engine.isLatchedUnsafe());
        sampling.engine.onGuardTick(1550L, st);
        assertEquals(1, sampling.cancels.size());

        // Collector heartbeat stalls: guard only ticks, no samples/heartbeats.
        EngineHarness collector = new EngineHarness();
        collector.seedBaselineHealthy(1000L);
        collector.engine.armSession();
        collector.engine.onCollectorHeartbeat(1000L);
        collector.engine.onSample(1000L, 2L, 1000L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), st);
        for (long t = 1100L; t <= 1500L; t += 100L) {
            collector.engine.onGuardTick(t, st);
        }
        assertTrue(collector.cancels.isEmpty());
        collector.engine.onGuardTick(1501L, st);
        assertEquals(Arrays.asList("collector_stalled"), collector.cancels);

        // Guard scheduler stall > 500 ms is itself detected on resume.
        EngineHarness guard = new EngineHarness();
        guard.seedBaselineHealthy(1000L);
        guard.engine.armSession();
        guard.engine.onSample(1000L, 2L, 1000L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), st);
        guard.engine.onGuardTick(1600L, st);
        assertEquals(Arrays.asList("guard_stalled"), guard.cancels);
        assertTrue(guard.engine.isLatchedUnsafe());
    }

    @Test
    public void hostLeaseLossAndRenewedDeadlineAreDetectedByGuard() {
        EngineHarness h = new EngineHarness();
        h.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState before = state(true, 1400L, false, false, 0L, 0L);
        h.engine.armSession();
        h.engine.onCollectorHeartbeat(1000L);
        h.engine.onSample(1000L, 2L, 1000L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), before);
        long gen = 2L;
        h.engine.onCollectorHeartbeat(1200L);
        h.engine.onSample(1200L, ++gen, 1200L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), before);
        h.engine.onGuardTick(1200L, before);
        h.engine.onGuardTick(1399L, before);
        assertTrue(h.cancels.isEmpty());
        // At the exact host deadline (now >= hostDeadlineMs) the guard latches.
        h.engine.onGuardTick(1400L, before);
        assertEquals(Arrays.asList("host_lost"), h.cancels);
        assertEquals("host_lost", h.engine.latchReason());

        // Renewal extends only to its issued+500 ms host deadline.
        EngineHarness renewed = new EngineHarness();
        renewed.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState oldState = state(true, 1400L, false, false, 0L, 0L);
        WifiDirectMonitorEngine.BridgeState newState = state(true, 3000L, false, false, 0L, 0L);
        renewed.engine.armSession();
        long rgen = 1L;
        for (long t = 1400L; t <= 2800L; t += 400L) {
            renewed.engine.onCollectorHeartbeat(t);
            renewed.engine.onSample(t, ++rgen, t, 0L,
                    WifiDirectMonitorEngine.Checks.allTrue(), newState);
            renewed.engine.onGuardTick(t, newState);
        }
        assertTrue(renewed.cancels.isEmpty());
        renewed.engine.onGuardTick(3000L, newState);
        assertEquals(Arrays.asList("host_lost"), renewed.cancels);
    }

    // ------------------------------------------------------------------ delayed/OOO callbacks

    @Test
    public void delayedOutOfOrderAndDuplicateSamplesCannotOverwriteOrUnlatch() {
        // Read-only baseline: rejected callbacks do not overwrite a newer sample.
        EngineHarness baseline = new EngineHarness();
        baseline.seedBaselineHealthy(1000L);
        assertFalse(baseline.engine.onSample(1010L, 1L, 1000L, 0L,
                checks(false, false, false, false, false, false, false),
                WifiDirectMonitorEngine.BridgeState.none())); // duplicate generation
        assertFalse(baseline.engine.onSample(1010L, 2L, 990L, 0L,
                checks(false, false, false, false, false, false, false),
                WifiDirectMonitorEngine.BridgeState.none())); // older timestamp
        assertTrue(baseline.engine.latestStatus().healthy);
        assertTrue(baseline.cancels.isEmpty());

        // Delayed >500 ms callback in baseline is unhealthy and does not store.
        assertFalse(baseline.engine.onSample(1600L, 3L, 1090L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(),
                WifiDirectMonitorEngine.BridgeState.none()));
        assertFalse(baseline.engine.latestStatus().healthy);
        assertEquals("sampling_stale", baseline.engine.latestStatus().reason);
        assertTrue(baseline.cancels.isEmpty());

        // Armed: delayed callback latches sampling_stale and cannot be undone by
        // late old/duplicate callbacks or by later healthy samples.
        EngineHarness armed = new EngineHarness();
        armed.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState st = state(true, 100_000L, false, false, 0L, 0L);
        armed.engine.armSession();
        armed.engine.onCollectorHeartbeat(1000L);
        armed.engine.onSample(1000L, 2L, 1000L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), st);
        assertFalse(armed.engine.onSample(1100L, 3L, 500L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), st));
        assertEquals(Arrays.asList("sampling_stale"), armed.cancels);
        assertTrue(armed.engine.isLatchedUnsafe());
        // Out-of-order timestamp with a higher generation is rejected.
        assertFalse(armed.engine.onSample(1150L, 4L, 900L, 0L,
                checks(false, false, false, false, false, false, false), st));
        // Newer fresh healthy sample cannot clear the latch or re-dispatch.
        assertTrue(armed.engine.onSample(1200L, 5L, 1200L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), st));
        assertEquals(1, armed.cancels.size());
        assertFalse(armed.engine.latestStatus().healthy);
        assertEquals("sampling_stale", armed.engine.latestStatus().reason);
        assertEquals("sampling_stale", armed.engine.latchReason());
        // Duplicate of accepted generation is ignored.
        assertFalse(armed.engine.onSample(1200L, 5L, 1200L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), st));
    }

    @Test
    public void p2pNotRequiredDuringFormationButEstablishmentTimeoutStillLatches() {
        // Starting/formation: P2P membership is not required; all mandatory
        // checks and the host heartbeat still apply immediately.
        EngineHarness forming = new EngineHarness();
        forming.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState starting =
                startingState(100_000L, 2000L);
        forming.engine.armSession();
        forming.engine.onCollectorHeartbeat(1100L);
        forming.engine.onSample(1100L, 2L, 1100L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), starting);
        assertTrue(forming.engine.latestStatus().healthy);
        assertEquals("ok", forming.engine.latestStatus().reason);
        assertTrue(forming.cancels.isEmpty());
        forming.engine.onGuardTick(1500L, starting);
        assertTrue(forming.engine.latestStatus().healthy);
        assertTrue(forming.cancels.isEmpty());

        // Host heartbeat is still immediate during formation.
        EngineHarness host = new EngineHarness();
        host.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState shortHost = startingState(1500L, 100_000L);
        host.engine.armSession();
        host.engine.onCollectorHeartbeat(1100L);
        host.engine.onSample(1100L, 2L, 1100L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), shortHost);
        host.engine.onGuardTick(1500L, shortHost);
        assertEquals(Arrays.asList("host_lost"), host.cancels);

        // Formation continues to the fixed unextendable 30 s establishment
        // deadline; no P2P loss fires before it, then evidence_timeout latches.
        EngineHarness timeout = new EngineHarness();
        timeout.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState longStart =
                startingState(100_000L, 31_000L);
        timeout.engine.armSession();
        long gen = 1L;
        for (long t = 1400L; t <= 30_600L; t += 400L) {
            timeout.engine.onCollectorHeartbeat(t);
            timeout.engine.onSample(t, ++gen, t, 0L,
                    WifiDirectMonitorEngine.Checks.allTrue(), longStart);
            timeout.engine.onGuardTick(t, longStart);
        }
        assertTrue(timeout.cancels.isEmpty());
        assertTrue(timeout.engine.latestStatus().healthy);
        timeout.engine.onGuardTick(31_000L, longStart);
        assertEquals(Arrays.asList("evidence_timeout"), timeout.cancels);
        assertEquals("evidence_timeout", timeout.engine.latchReason());
    }

    @Test
    public void connectedP2pStaleAt500msAndLossLatchesWithoutGrace() {
        // Connected P2P evidence expires 500 ms from its sample request time.
        EngineHarness stale = new EngineHarness();
        stale.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState valid = connectedState(100_000L, true, 1250L);
        stale.engine.armSession();
        stale.engine.onCollectorHeartbeat(1300L);
        stale.engine.onSample(1300L, 2L, 1300L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), valid);
        stale.engine.onGuardTick(1300L, valid);
        assertTrue(stale.engine.latestStatus().healthy);
        stale.engine.onGuardTick(1749L, valid);
        assertTrue(stale.cancels.isEmpty());
        stale.engine.onGuardTick(1750L, valid);
        assertEquals(Arrays.asList("p2p_evidence_stale"), stale.cancels);

        // Explicit loss after valid latches immediately (no 500 ms grace).
        EngineHarness loss = new EngineHarness();
        loss.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState validNow = connectedState(100_000L, true, 1050L);
        loss.engine.armSession();
        loss.engine.onCollectorHeartbeat(1100L);
        loss.engine.onSample(1100L, 2L, 1100L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), validNow);
        loss.engine.onGuardTick(1100L, validNow);
        assertTrue(loss.engine.latestStatus().healthy);
        loss.engine.onBridgeState(1101L, connectedState(100_000L, false, 0L));
        assertEquals(Arrays.asList("p2p_evidence_lost"), loss.cancels);
        assertTrue(loss.engine.isLatchedUnsafe());
    }

    @Test
    public void teardownWatchesInfrastructureWithoutRequiringP2pMembership() {
        EngineHarness teardown = new EngineHarness();
        teardown.seedBaselineHealthy(1000L);
        WifiDirectMonitorEngine.BridgeState stopping = stoppingState(100_000L);
        teardown.engine.armSession();
        teardown.engine.onCollectorHeartbeat(1100L);
        teardown.engine.onSample(1100L, 2L, 1100L, 0L,
                WifiDirectMonitorEngine.Checks.allTrue(), stopping);
        teardown.engine.onGuardTick(1100L, stopping);
        assertTrue(teardown.engine.latestStatus().healthy);
        // Long after connection-style 500 ms P2P freshness would matter, no
        // P2P membership is required while removing the group.
        teardown.engine.onGuardTick(1600L, stopping);
        assertTrue(teardown.engine.latestStatus().healthy);
        assertTrue(teardown.cancels.isEmpty());

        // Infrastructure checks are still watched during teardown.
        teardown.engine.onCollectorHeartbeat(1601L);
        teardown.engine.onSample(1601L, 3L, 1601L, 0L,
                checks(true, false, true, true, true, true, true), stopping);
        assertEquals(Arrays.asList("vpn_failed"), teardown.cancels);
        assertTrue(teardown.engine.isLatchedUnsafe());
    }

    @Test
    public void monitorFileIsWrittenAtomicallyUnderDirectBridge() throws Exception {
        File files = temp.newFolder("files");
        String first = WifiDirectMonitorEngine.buildJson(1, 1234L, 7L, true, "ok",
                WifiDirectMonitorEngine.Checks.allTrue());
        WifiDirectBridgeFiles.writeMonitor(files, first);
        File monitor = new File(new File(files, WifiDirectBridgeFiles.DIR),
                WifiDirectBridgeFiles.MONITOR);
        assertTrue(monitor.isFile());
        assertFalse(new File(new File(files, WifiDirectBridgeFiles.DIR),
                WifiDirectBridgeFiles.MONITOR_TMP).exists());
        assertPublishSchema(new String(java.nio.file.Files.readAllBytes(monitor.toPath()),
                java.nio.charset.StandardCharsets.UTF_8));

        String second = WifiDirectMonitorEngine.buildJson(2, 1450L, 3L, false, "host_lost",
                WifiDirectMonitorEngine.Checks.unknown());
        WifiDirectBridgeFiles.writeMonitor(files, second);
        String read = new String(java.nio.file.Files.readAllBytes(monitor.toPath()),
                java.nio.charset.StandardCharsets.UTF_8);
        assertPublishSchema(read);
        JsonObject obj = parseStrict(read);
        assertEquals(2, obj.get("seq").getAsInt());
        assertFalse(obj.get("healthy").getAsBoolean());
        assertEquals("host_lost", obj.get("reason").getAsString());
        assertFalse(new File(new File(files, WifiDirectBridgeFiles.DIR),
                WifiDirectBridgeFiles.MONITOR_TMP).exists());
    }

    // ------------------------------------------------------------------ bridge wiring

    private static final class FakeClock implements WifiDirectBridgeCore.Clock {
        long now = NOW0;

        @Override
        public long elapsedRealtimeMs() {
            return now;
        }

        void advance(long ms) {
            now += ms;
        }
    }

    private static String request(String session, String config, int seq, String op, int ttl,
            String peer, long issuedMs) {
        return String.format(Locale.US,
                "{\"session\":\"%s\",\"config\":\"%s\",\"seq\":%d,\"op\":\"%s\","
                        + "\"ttl_ms\":%d,\"peer\":\"%s\",\"issued_ms\":%d}",
                session, config, seq, op, ttl, peer, issuedMs);
    }

    private static Outcome verifiedOutcome(Role role) {
        return new Outcome(role, "cancelled", "preservation_unsafe",
                "owned_group_absent_confirmed", true, true, true, false, false,
                role == Role.B1_CREATE_TEMPORARY_GO_5GHZ
                        ? "not_applicable_b1_android_go" : "observed_group_connection",
                true, 0);
    }

    private static WifiDirectEvidence sampleEvidence() {
        return new WifiDirectEvidence("192.168.49.1", "192.168.49.2", 7, 1000L, 2000L,
                5745, 160, null, null, Boolean.TRUE);
    }

    private static final class FakeRadio implements WifiDirectBridgeCore.Radio {
        final List<String> calls = new ArrayList<>();
        final List<String> timeline;
        final List<WifiDirectBridgeCore.EvidenceCallback> evidenceCallbacks = new ArrayList<>();
        final List<Long> evidenceGenerations = new ArrayList<>();
        final List<Long> requestedAt = new ArrayList<>();
        final List<WifiDirectBridgeCore.OutcomeCallback> outcomeCallbacks = new ArrayList<>();
        StartResult nextStart = StartResult.accepted();
        String lastCancelReason;
        boolean active;
        int refreshCalls;
        long lastRefreshTtl;
        MonitoringLease lastLease;

        FakeRadio(List<String> timeline) {
            this.timeline = timeline;
        }

        @Override
        public StartResult start(Config config, WifiDirectContract.Authorization authorization,
                MonitoringLease lease, String peer,
                WifiDirectBridgeCore.OutcomeCallback callback) {
            calls.add("start");
            timeline.add("radio.start");
            lastLease = lease;
            if (nextStart != null && nextStart.accepted) {
                outcomeCallbacks.add(callback);
            }
            return nextStart;
        }

        @Override
        public void refreshLease(MonitoringLease lease, long nowElapsedMs, long ttlMs) {
            calls.add("refreshLease");
            refreshCalls++;
            lastRefreshTtl = ttlMs;
        }

        @Override
        public void cancel(String reason) {
            calls.add("cancel");
            lastCancelReason = reason;
        }

        @Override
        public boolean isActive() {
            return active;
        }

        @Override
        public Outcome currentOutcome() {
            return null;
        }

        @Override
        public void requestEvidence(String session, long generation, long requestedAtMs,
                WifiDirectBridgeCore.EvidenceCallback callback) {
            calls.add("requestEvidence");
            evidenceCallbacks.add(callback);
            evidenceGenerations.add(generation);
            requestedAt.add(requestedAtMs);
        }

        void deliverValidated(String session) {
            int i = evidenceCallbacks.size() - 1;
            evidenceCallbacks.get(i).onEvidence(session, evidenceGenerations.get(i),
                    requestedAt.get(i), sampleEvidence());
        }

        void finish(Outcome outcome) {
            outcomeCallbacks.get(outcomeCallbacks.size() - 1).onFinished(outcome);
        }

        int count(String call) {
            int total = 0;
            for (String item : calls) {
                if (item.equals(call)) {
                    total++;
                }
            }
            return total;
        }
    }

    private static final class FakeMonitor implements PreservationMonitor {
        final List<String> events = new ArrayList<>();
        final List<String> timeline;
        boolean baselineHealthy = true;
        boolean armed;
        long hostDeadline;
        long establishmentDeadline;
        boolean p2pRequired;
        boolean p2pValid;
        long p2pAt;
        int armCalls;
        int disarmCalls;

        FakeMonitor() {
            this(null);
        }

        FakeMonitor(List<String> timeline) {
            this.timeline = timeline;
        }

        @Override
        public boolean armBeforeStart(long nowElapsedMs, long hostDeadlineMs,
                long establishmentDeadlineMs) {
            armCalls++;
            events.add("arm");
            if (!baselineHealthy) {
                return false;
            }
            if (timeline != null) {
                timeline.add("arm");
            }
            armed = true;
            hostDeadline = hostDeadlineMs;
            establishmentDeadline = establishmentDeadlineMs;
            p2pRequired = false;
            p2pValid = false;
            p2pAt = 0L;
            return true;
        }

        @Override
        public void updateHostDeadline(long hostDeadlineMs) {
            hostDeadline = hostDeadlineMs;
            events.add("host:" + hostDeadlineMs);
        }

        @Override
        public void onP2pEvidence(boolean valid, long validatedAtElapsedMs) {
            if (!armed) {
                return;
            }
            if (valid && validatedAtElapsedMs > 0L) {
                p2pRequired = true;
                p2pValid = true;
                p2pAt = validatedAtElapsedMs;
                establishmentDeadline = 0L;
            } else {
                p2pValid = false;
                p2pAt = 0L;
            }
            events.add("p2p:" + valid + ":" + validatedAtElapsedMs);
        }

        @Override
        public void onStopping() {
            if (!armed) {
                return;
            }
            p2pRequired = false;
            p2pValid = false;
            p2pAt = 0L;
            establishmentDeadline = 0L;
            events.add("stopping");
        }

        @Override
        public void disarmAfterCleanup(long nowElapsedMs) {
            armed = false;
            p2pRequired = false;
            p2pValid = false;
            p2pAt = 0L;
            establishmentDeadline = 0L;
            disarmCalls++;
            events.add("disarm");
        }
    }

    @Test
    public void bridgeMonitorGateArmsBeforeRadioStartAndDisarmsAfterCleanup() throws Exception {
        List<String> timeline = new ArrayList<>();
        FakeClock clock = new FakeClock();
        FakeRadio radio = new FakeRadio(timeline);
        FakeMonitor monitor = new FakeMonitor(timeline);
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);

        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        monitor.baselineHealthy = false;
        // Missing baseline evidence blocks start without state change/radio.
        assertFalse(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", clock.now)));
        assertEquals("ready", core.state());
        assertEquals(1, monitor.armCalls);
        assertFalse(monitor.armed);
        assertEquals(0, radio.count("start"));
        assertTrue(timeline.isEmpty());

        // Healthy baseline arms BEFORE the real radio.start.
        monitor.baselineHealthy = true;
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 3, "start", 8000, "", clock.now)));
        assertEquals("starting", core.state());
        assertEquals(Arrays.asList("arm", "radio.start"), timeline);
        assertTrue(monitor.armed);
        assertEquals(clock.now + 500L, monitor.hostDeadline);
        assertEquals(clock.now + 30_000L, monitor.establishmentDeadline);
        assertEquals(clock.now + 500L, radio.lastLease.expiresAtElapsedMs());
        assertTrue(radio.count("start") == 1);

        // Validated evidence forwards its request-time freshness to the monitor
        // and ends the establishment deadline only after connection proof.
        radio.active = true;
        radio.deliverValidated(SESSION_A);
        assertEquals("connected", core.state());
        assertTrue(monitor.events.contains("p2p:true:" + radio.requestedAt.get(0)));
        assertTrue(monitor.p2pRequired);
        assertTrue(monitor.p2pValid);
        assertEquals(0L, monitor.establishmentDeadline);

        // Renewal is bounded by issued_ms + 500 ms, not now + ttl_ms.
        clock.advance(200L);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 4, "renew", 8000, "", clock.now)));
        assertEquals(clock.now + 500L, monitor.hostDeadline);
        assertTrue(monitor.events.contains("host:" + (clock.now + 500L)));
        assertEquals(500L, radio.lastRefreshTtl);

        // Status never extends the host heartbeat.
        long hostBeforeStatus = monitor.hostDeadline;
        clock.advance(100L);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 5, "status", 8000, "", clock.now)));
        assertEquals(hostBeforeStatus, monitor.hostDeadline);

        // Terminal outcome disarms only after cleanup result is applied.
        core.onPreservationUnsafe();
        assertEquals("stopping", core.state());
        assertTrue(monitor.armed);
        assertEquals("preservation_unsafe", radio.lastCancelReason);
        radio.finish(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ));
        assertEquals("error", core.state());
        assertEquals("preservation_unsafe", core.reason());
        assertTrue(core.cleanupVerified());
        assertFalse(monitor.armed);
        assertEquals(1, monitor.disarmCalls);
    }

    @Test
    public void bridgeDisarmsMonitorWhenAdapterRefusesStart() throws Exception {
        List<String> timeline = new ArrayList<>();
        FakeClock clock = new FakeClock();
        FakeRadio radio = new FakeRadio(timeline);
        radio.nextStart = StartResult.refused("session_active");
        FakeMonitor monitor = new FakeMonitor();
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", clock.now)));
        assertEquals("error", core.state());
        assertEquals("adapter_refused", core.reason());
        assertTrue(core.cleanupVerified());
        assertTrue(monitor.armed == false);
        assertEquals(1, monitor.disarmCalls);
    }

    /** Real engine guard drives a bridge emergency cancel with zero UI/core ticks. */
    private static final class EngineBackedMonitor implements PreservationMonitor {
        final FakeClock clock;
        final List<String> cancels = new ArrayList<>();
        final WifiDirectMonitorEngine engine;
        WifiDirectBridgeCore core;
        boolean armed;
        long hostDeadline;
        long establishmentDeadline;
        boolean p2pRequired;
        boolean p2pValid;
        long p2pAt;
        long sampleGeneration;
        int disarmCalls;

        EngineBackedMonitor(FakeClock clock) {
            this.clock = clock;
            this.engine = new WifiDirectMonitorEngine(reason -> {
                cancels.add(reason);
                if (core != null) {
                    core.onPreservationUnsafe(reason);
                }
            });
            this.engine.resetForNewMonitoring();
            this.engine.onGuardTick(clock.now, WifiDirectMonitorEngine.BridgeState.none());
            this.engine.onCollectorHeartbeat(clock.now);
            this.engine.onSample(clock.now, ++sampleGeneration, clock.now, 0L,
                    WifiDirectMonitorEngine.Checks.allTrue(),
                    WifiDirectMonitorEngine.BridgeState.none());
        }

        WifiDirectMonitorEngine.BridgeState bridgeState() {
            return new WifiDirectMonitorEngine.BridgeState(armed, hostDeadline,
                    establishmentDeadline, armed && p2pRequired, p2pValid, p2pAt);
        }

        void freshSample(long now, WifiDirectMonitorEngine.Checks checks) {
            engine.onCollectorHeartbeat(now);
            engine.onSample(now, ++sampleGeneration, now, 0L, checks, bridgeState());
        }

        void freshSampleAndP2p(long now) {
            freshSample(now, WifiDirectMonitorEngine.Checks.allTrue());
            if (armed && p2pRequired) {
                onP2pEvidence(true, now);
            }
        }

        @Override
        public boolean armBeforeStart(long nowElapsedMs, long hostDeadlineMs,
                long establishmentDeadlineMs) {
            if (armed || !engine.isBaselineHealthy(nowElapsedMs)) {
                return false;
            }
            armed = true;
            hostDeadline = hostDeadlineMs;
            establishmentDeadline = establishmentDeadlineMs;
            p2pRequired = false;
            p2pValid = false;
            p2pAt = 0L;
            engine.armSession();
            return true;
        }

        @Override
        public void updateHostDeadline(long hostDeadlineMs) {
            if (!armed) {
                return;
            }
            hostDeadline = hostDeadlineMs;
            engine.onBridgeState(clock.now, bridgeState());
        }

        @Override
        public void onP2pEvidence(boolean valid, long validatedAtElapsedMs) {
            if (!armed) {
                return;
            }
            if (valid && validatedAtElapsedMs > 0L) {
                p2pRequired = true;
                p2pValid = true;
                p2pAt = validatedAtElapsedMs;
                establishmentDeadline = 0L;
            } else {
                p2pValid = false;
                p2pAt = 0L;
            }
            engine.onBridgeState(clock.now, bridgeState());
        }

        @Override
        public void onStopping() {
            if (!armed) {
                return;
            }
            p2pRequired = false;
            p2pValid = false;
            p2pAt = 0L;
            establishmentDeadline = 0L;
            engine.onBridgeState(clock.now, bridgeState());
        }

        @Override
        public void disarmAfterCleanup(long nowElapsedMs) {
            armed = false;
            p2pRequired = false;
            p2pValid = false;
            p2pAt = 0L;
            establishmentDeadline = 0L;
            hostDeadline = 0L;
            disarmCalls++;
            engine.disarmSession(nowElapsedMs, WifiDirectMonitorEngine.BridgeState.none());
        }
    }

    @Test
    public void independentGuardStalledSamplingEmergencyStopsBridgeWithoutUiTicks()
            throws Exception {
        FakeClock clock = new FakeClock();
        List<String> timeline = new ArrayList<>();
        FakeRadio radio = new FakeRadio(timeline);
        EngineBackedMonitor monitor = new EngineBackedMonitor(clock);
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);
        monitor.core = core;

        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", clock.now)));
        radio.active = true;
        core.onTick();
        radio.deliverValidated(SESSION_A);
        assertEquals("connected", core.state());
        assertTrue(monitor.engine.latestStatus().healthy);

        // Simulate a fresh host heartbeat + fresh P2P evidence before the
        // collector stalls, so this test isolates stalled collector sampling
        // from host-heartbeat/P2P expiry.
        long base = clock.now;
        monitor.updateHostDeadline(base + 10_000L);
        clock.now = base + 400L;
        monitor.onP2pEvidence(true, clock.now);

        // From here on NO core.onTick()/UI ticks run. Simulate guard scheduler
        // alone while collector sampling/heartbeat has stalled.
        clock.now = base + 500L;
        monitor.engine.onGuardTick(clock.now, monitor.bridgeState());
        assertTrue(radio.count("cancel") == 0);
        clock.now = base + 501L;
        monitor.engine.onGuardTick(clock.now, monitor.bridgeState());

        assertFalse(monitor.cancels.isEmpty());
        assertEquals("collector_stalled", monitor.cancels.get(0));
        assertEquals("stopping", core.state());
        assertEquals("preservation_unsafe", core.reason());
        assertEquals("preservation_unsafe", radio.lastCancelReason);
        assertEquals(1, radio.count("cancel"));

        radio.finish(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ));
        assertEquals("error", core.state());
        assertEquals("preservation_unsafe", core.reason());
        assertTrue(core.cleanupVerified());
        assertEquals(1, monitor.disarmCalls);
        assertFalse(monitor.armed);
    }

    @Test
    public void independentGuardHostHeartbeatLossEmergencyStopsBridgeWithoutUiTicks()
            throws Exception {
        FakeClock clock = new FakeClock();
        List<String> timeline = new ArrayList<>();
        FakeRadio radio = new FakeRadio(timeline);
        EngineBackedMonitor monitor = new EngineBackedMonitor(clock);
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);
        monitor.core = core;

        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", clock.now)));
        radio.active = true;
        core.onTick();
        radio.deliverValidated(SESSION_A);
        assertEquals("connected", core.state());
        assertTrue(monitor.engine.latestStatus().healthy);

        // Active host heartbeat deadline is start issued_ms + 500 ms even
        // though ttl_ms was 8000 ms.
        long base = clock.now;
        assertEquals(base + 500L, monitor.hostDeadline);
        for (long delta = 100L; delta <= 400L; delta += 100L) {
            clock.now = base + delta;
            monitor.freshSampleAndP2p(clock.now);
            monitor.engine.onGuardTick(clock.now, monitor.bridgeState());
        }
        assertTrue(radio.count("cancel") == 0);
        assertTrue(monitor.engine.latestStatus().healthy);

        // No core.onTick/host renew; guard ticks alone observe the 500 ms
        // heartbeat expiry and emergency-stop the bridge independently.
        clock.now = base + 500L;
        monitor.engine.onGuardTick(clock.now, monitor.bridgeState());
        assertEquals(Arrays.asList("host_lost"), monitor.cancels);
        assertEquals("stopping", core.state());
        assertEquals("host_heartbeat_lost", core.reason());
        assertEquals("host_heartbeat_lost", radio.lastCancelReason);
        assertEquals(1, radio.count("cancel"));

        radio.finish(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ));
        assertEquals("stopped", core.state());
        assertEquals("host_heartbeat_lost", core.reason());
        assertTrue(core.cleanupVerified());
        assertEquals("host_heartbeat_lost", core.reason());
        assertEquals(1, monitor.disarmCalls);
    }

    @Test
    public void independentGuardEstablishmentTimeoutStopsStartingWithoutUiTicks()
            throws Exception {
        FakeClock clock = new FakeClock();
        List<String> timeline = new ArrayList<>();
        FakeRadio radio = new FakeRadio(timeline);
        EngineBackedMonitor monitor = new EngineBackedMonitor(clock);
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);
        monitor.core = core;

        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        long base = clock.now;
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", base)));
        radio.active = true;
        core.onTick();
        assertEquals("starting", core.state());
        assertEquals(base + 30_000L, monitor.establishmentDeadline);
        assertFalse(monitor.p2pRequired);

        // Formation: no P2P membership requirement. Keep host heartbeat and
        // collector sampling alive via monitor callbacks only; no UI/core ticks.
        for (long delta = 400L; delta <= 29_600L; delta += 400L) {
            clock.now = base + delta;
            monitor.updateHostDeadline(clock.now + 500L);
            monitor.freshSample(clock.now, WifiDirectMonitorEngine.Checks.allTrue());
            monitor.engine.onGuardTick(clock.now, monitor.bridgeState());
        }
        assertTrue(radio.count("cancel") == 0);
        assertTrue(monitor.cancels.isEmpty());
        assertTrue(monitor.engine.latestStatus().healthy);
        assertEquals("starting", core.state());

        // At the fixed 30 s establishment deadline the guard latches
        // evidence_timeout and independently dispatches emergency cancel.
        clock.now = base + 30_000L;
        monitor.engine.onGuardTick(clock.now, monitor.bridgeState());
        assertEquals(Arrays.asList("evidence_timeout"), monitor.cancels);
        assertEquals("stopping", core.state());
        assertEquals("evidence_timeout", core.reason());
        assertEquals("evidence_timeout", radio.lastCancelReason);
        assertEquals(1, radio.count("cancel"));

        radio.finish(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ));
        assertEquals("error", core.state());
        assertEquals("evidence_timeout", core.reason());
        assertTrue(core.cleanupVerified());
        assertEquals(1, monitor.disarmCalls);
    }

    @Test
    public void normalTeardownWatchesInfrastructureWithoutRequiringP2p() throws Exception {
        FakeClock clock = new FakeClock();
        List<String> timeline = new ArrayList<>();
        FakeRadio radio = new FakeRadio(timeline);
        EngineBackedMonitor monitor = new EngineBackedMonitor(clock);
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);
        monitor.core = core;

        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", clock.now)));
        radio.active = true;
        core.onTick();
        radio.deliverValidated(SESSION_A);
        assertEquals("connected", core.state());
        long base = clock.now;

        // Normal host stop enters teardown; monitor no longer requires P2P
        // membership while removing the group.
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 3, "stop", 8000, "", base)));
        assertEquals("stopping", core.state());
        assertEquals("stopping", core.reason());
        assertEquals("host_stop", radio.lastCancelReason);
        assertEquals(1, radio.count("cancel"));
        assertFalse(monitor.p2pRequired);
        assertEquals(0L, monitor.establishmentDeadline);

        monitor.updateHostDeadline(base + 10_000L);
        for (long delta = 200L; delta <= 1000L; delta += 200L) {
            clock.now = base + delta;
            monitor.freshSample(clock.now, WifiDirectMonitorEngine.Checks.allTrue());
            monitor.engine.onGuardTick(clock.now, monitor.bridgeState());
        }
        assertTrue(monitor.cancels.isEmpty());
        assertTrue(monitor.engine.latestStatus().healthy);

        // Infrastructure failure is still watched/latches independently during
        // teardown, but the already-scoped host-stop cleanup reason is kept.
        clock.now = base + 1200L;
        monitor.freshSample(clock.now,
                checks(true, false, true, true, true, true, true));
        assertEquals(Arrays.asList("vpn_failed"), monitor.cancels);
        assertEquals("stopping", core.state());
        assertEquals("stopping", core.reason());
        assertEquals(1, radio.count("cancel"));

        radio.finish(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ));
        assertEquals("stopped", core.state());
        assertEquals("stopped", core.reason());
        assertTrue(core.cleanupVerified());
        assertEquals(1, monitor.disarmCalls);
    }

    @Test
    public void activeHeartbeatRejectsOldStartBeforeActivationAndStatusCannotExtend()
            throws Exception {
        List<String> timeline = new ArrayList<>();
        FakeClock clock = new FakeClock();
        FakeRadio radio = new FakeRadio(timeline);
        FakeMonitor monitor = new FakeMonitor(timeline);
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        assertEquals("ready", core.state());

        // Active command older than 500 ms from issuance is rejected BEFORE
        // arming, authorization, state mutation or radio.start (even though
        // it is fresh against ttl_ms=8000).
        assertFalse(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", clock.now - 500)));
        assertFalse(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", clock.now - 501)));
        assertEquals("ready", core.state());
        assertEquals(1, core.statusJson().contains("\"seq\":1") ? 1 : 0);
        assertEquals(0, radio.count("start"));
        assertEquals(0, radio.refreshCalls);
        assertEquals(0, monitor.armCalls);
        assertTrue(timeline.isEmpty());

        // A start at 499 ms age is accepted, with a 1 ms remaining heartbeat.
        FakeClock boundaryClock = new FakeClock();
        List<String> boundaryTimeline = new ArrayList<>();
        FakeRadio boundaryRadio = new FakeRadio(boundaryTimeline);
        FakeMonitor boundaryMonitor = new FakeMonitor(boundaryTimeline);
        WifiDirectBridgeCore boundaryCore =
                new WifiDirectBridgeCore(boundaryRadio, boundaryClock, boundaryMonitor);
        assertTrue(boundaryCore.handleRequestJson(
                request(SESSION_B, "B1-A", 1, "prepare", 8000, "", boundaryClock.now)));
        assertTrue(boundaryCore.approve());
        assertTrue(boundaryCore.handleRequestJson(
                request(SESSION_B, "B1-A", 2, "start", 8000, "", boundaryClock.now - 499)));
        assertEquals("starting", boundaryCore.state());
        assertEquals(boundaryClock.now + 1L, boundaryMonitor.hostDeadline);
        assertEquals(boundaryClock.now + 1L,
                boundaryRadio.lastLease.expiresAtElapsedMs());
        boundaryClock.advance(1L);
        boundaryCore.onTick();
        assertEquals("stopping", boundaryCore.state());
        assertEquals("host_heartbeat_lost", boundaryCore.reason());

        // Start now: heartbeat deadline is issued_ms + 500, not now + ttl.
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 3, "start", 8000, "", clock.now)));
        assertEquals("starting", core.state());
        assertEquals(clock.now + 500L, monitor.hostDeadline);
        assertEquals(clock.now + 500L, radio.lastLease.expiresAtElapsedMs());
        assertEquals(clock.now + 30_000L, monitor.establishmentDeadline);
        assertEquals(Arrays.asList("arm", "radio.start"), timeline);

        // Status does not extend the active heartbeat deadline.
        clock.advance(300L);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 4, "status", 8000, "", clock.now)));
        assertEquals("starting", core.state());
        assertEquals(NOW0 + 500L, monitor.hostDeadline);

        // At issued+500 ms the heartbeat expires even though ttl_ms=8000.
        clock.advance(200L);
        core.onTick();
        assertEquals("stopping", core.state());
        assertEquals("host_heartbeat_lost", core.reason());
        assertEquals("host_heartbeat_lost", radio.lastCancelReason);
        assertEquals(1, radio.count("cancel"));
        assertFalse(core.cleanupVerified());

        // A fresh-looking renew after expiry cannot revive the stalled loop.
        assertFalse(core.handleRequestJson(
                request(SESSION_A, "B1-A", 5, "renew", 8000, "", clock.now)));
        assertEquals("stopping", core.state());
        assertEquals("host_heartbeat_lost", core.reason());
        assertEquals(0, radio.refreshCalls);
        assertEquals(1, radio.count("cancel"));

        radio.finish(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ));
        assertEquals("stopped", core.state());
        assertEquals("host_heartbeat_lost", core.reason());
        assertTrue(core.cleanupVerified());
    }

    @Test
    public void delayedRenewDeadlineUsesIssuedPlus500AndStalledLoopCannotRevive()
            throws Exception {
        FakeClock clock = new FakeClock();
        List<String> timeline = new ArrayList<>();
        FakeRadio radio = new FakeRadio(timeline);
        FakeMonitor monitor = new FakeMonitor(timeline);
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        long t0 = clock.now;
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", t0)));
        assertEquals(t0 + 500L, monitor.hostDeadline);

        clock.advance(300L);
        // Renew issued 200 ms ago: its heartbeat deadline is issued+500=t0+600,
        // not receipt now+500=t0+800.
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 3, "renew", 8000, "", t0 + 100L)));
        assertEquals("starting", core.state());
        assertEquals(t0 + 600L, monitor.hostDeadline);
        assertEquals(t0 + 600L, radio.lastLease.expiresAtElapsedMs());
        assertEquals(300L, radio.lastRefreshTtl);
        assertEquals(1, radio.refreshCalls);

        clock.now = t0 + 600L;
        core.onTick();
        assertEquals("stopping", core.state());
        assertEquals("host_heartbeat_lost", core.reason());
        assertEquals("host_heartbeat_lost", radio.lastCancelReason);
        assertFalse(core.handleRequestJson(
                request(SESSION_A, "B1-A", 4, "renew", 8000, "", t0 + 600L)));
        assertEquals("stopping", core.state());
        assertEquals(1, radio.refreshCalls);
        assertEquals(1, radio.count("cancel"));
    }

    @Test
    public void connectedEvidenceExpires500msFromSampleRequestDespiteHeartbeatRenew()
            throws Exception {
        FakeClock clock = new FakeClock();
        List<String> timeline = new ArrayList<>();
        FakeRadio radio = new FakeRadio(timeline);
        FakeMonitor monitor = new FakeMonitor(timeline);
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        long t0 = clock.now;
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", t0)));
        radio.active = true;
        core.onTick();
        radio.deliverValidated(SESSION_A);
        assertEquals("connected", core.state());
        assertTrue(monitor.p2pRequired);
        assertTrue(monitor.events.contains("p2p:true:" + t0));

        // Renew host heartbeat well before expiry; evidence is independent and
        // still expires 500 ms from the sample request t0.
        clock.advance(300L);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 3, "renew", 8000, "", clock.now)));
        assertEquals("connected", core.state());
        assertEquals(t0 + 800L, monitor.hostDeadline);
        clock.advance(199L); // t0 + 499
        core.onTick();
        assertEquals("connected", core.state());
        clock.advance(1L); // t0 + 500
        core.onTick();
        assertEquals("stopping", core.state());
        assertEquals("evidence_expired", core.reason());
        assertEquals("evidence_expired", radio.lastCancelReason);
        assertEquals(1, radio.count("cancel"));
        assertFalse(core.cleanupVerified());

        // Status answers while stopping but cannot revive; late callbacks ignored.
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 4, "status", 8000, "", clock.now)));
        assertEquals("stopping", core.state());
        assertEquals("evidence_expired", core.reason());
        radio.deliverValidated(SESSION_A);
        assertEquals("stopping", core.state());
        assertNull(core.evidence().groupMember);
        assertFalse(core.handleRequestJson(
                request(SESSION_A, "B1-A", 5, "renew", 8000, "", clock.now)));
        assertEquals("stopping", core.state());

        radio.finish(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ));
        assertEquals("error", core.state());
        assertEquals("evidence_expired", core.reason());
        assertTrue(core.cleanupVerified());
    }

    @Test
    public void humanApprovalTtlStaysSeparateFromActiveHeartbeat() throws Exception {
        FakeClock clock = new FakeClock();
        List<String> timeline = new ArrayList<>();
        FakeRadio radio = new FakeRadio(timeline);
        FakeMonitor monitor = new FakeMonitor(timeline);
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        clock.advance(1000L); // still well within 8 s human approval TTL
        assertEquals("ready", core.state());
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", clock.now)));
        assertEquals("starting", core.state());
        assertEquals(clock.now + 500L, monitor.hostDeadline);
        clock.advance(500L);
        core.onTick();
        assertEquals("stopping", core.state());
        assertEquals("host_heartbeat_lost", core.reason());
        assertEquals("host_heartbeat_lost", radio.lastCancelReason);
    }

    @Test
    public void preservationUnsafeUnverifiedCleanupStaysErrorAndRetiresSession() throws Exception {
        FakeClock clock = new FakeClock();
        List<String> timeline = new ArrayList<>();
        FakeRadio radio = new FakeRadio(timeline);
        FakeMonitor monitor = new FakeMonitor();
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, monitor);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        assertTrue(core.approve());
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", clock.now)));
        radio.active = true;
        core.onTick();
        radio.deliverValidated(SESSION_A);
        assertEquals("connected", core.state());

        core.onPreservationUnsafe();
        assertEquals("stopping", core.state());
        core.onPreservationUnsafe(); // idempotent while stopping
        assertEquals(1, radio.count("cancel"));
        // Old positive evidence callbacks are ignored while stopping.
        int before = core.evidence().toJson().length();
        radio.deliverValidated(SESSION_A);
        assertEquals("stopping", core.state());
        assertEquals(before, core.evidence().toJson().length());

        Outcome unverified = new Outcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ, "cancelled",
                "preservation_unsafe", "scope_mismatch_not_removed", false, false, false,
                false, false, "not_observed", false, 0);
        radio.finish(unverified);
        assertEquals("error", core.state());
        assertEquals("cleanup_unverified", core.reason());
        assertFalse(core.cleanupVerified());

        // Retired session cannot be reused; new prepare refused while cleanup unverified.
        assertFalse(core.handleRequestJson(
                request(SESSION_A, "B1-A", 3, "prepare", 8000, "", clock.now)));
        assertEquals("error", core.state());
    }
}
