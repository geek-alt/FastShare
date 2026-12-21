package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.net.wifi.WifiManager;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;

/**
 * JVM coverage for the debug v0.4 Wi-Fi lock experiment: policy selection,
 * strict one-time config validation, DatagramSocket route guard, fixture
 * verification, atomic report writing and strict JSON report parsing.
 */
public class WifiLockExperimentTest {
    private static final String PIN =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String TEST_SHA256 =
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    @Rule
    public TemporaryFolder temp = new TemporaryFolder();

    @After
    public void resetOverride() {
        WifiLockPolicy.setExperimentOverride(null);
    }

    // ------------------------------------------------------------------ helpers

    private static String baseConfig() {
        return "schema=" + LockExperimentConfig.SCHEMA + "\n"
                + "experiment=E1\n"
                + "policy=low-latency\n"
                + "duration_s=60\n"
                + "sample_interval_s=5\n"
                + "expected_local_ip=192.168.1.50\n"
                + "peer_ip=192.168.1.20\n"
                + "peer_port=9440\n"
                + "subnet_prefix=24\n"
                + "peer_fingerprint=" + PIN + "\n"
                + "fixture_file=fixture.bin\n"
                + "fixture_bytes=4\n"
                + "fixture_sha256=" + TEST_SHA256 + "\n";
    }

    private static String set(String config, String key, String value) {
        StringBuilder out = new StringBuilder();
        boolean replaced = false;
        for (String line : config.split("\n")) {
            if (line.isEmpty()) {
                continue;
            }
            if (line.startsWith(key + "=")) {
                if (value != null) {
                    out.append(key).append('=').append(value).append('\n');
                }
                replaced = true;
            } else {
                out.append(line).append('\n');
            }
        }
        if (!replaced && value != null) {
            out.append(key).append('=').append(value).append('\n');
        }
        return out.toString();
    }

    private static String without(String config, String key) {
        return set(config, key, null);
    }

    private static void assertRejected(String config, String expectedCode) {
        try {
            LockExperimentConfig.parse(config);
            fail("expected rejection " + expectedCode);
        } catch (IllegalArgumentException error) {
            assertEquals(expectedCode, error.getMessage());
        }
    }

    private static JsonObject parseStrict(String json) throws IOException {
        JsonReader reader = new JsonReader(new StringReader(json));
        reader.setStrictness(Strictness.STRICT);
        JsonElement element = JsonParser.parseReader(reader);
        assertEquals("trailing tokens in report", JsonToken.END_DOCUMENT, reader.peek());
        assertTrue("report must be a JSON object", element.isJsonObject());
        return element.getAsJsonObject();
    }

    private static String reportString(LockExperimentReport.Data data) throws IOException {
        String json = LockExperimentReport.build(data).done();
        parseStrict(json);
        return json;
    }

    // ------------------------------------------------------------------ policy

    @Test
    public void policyParsesResolvesModesAndDefaultsToProductionCurrent() {
        assertEquals(WifiLockPolicy.NONE, WifiLockPolicy.parseConfig("none"));
        assertEquals(WifiLockPolicy.LOW_LATENCY, WifiLockPolicy.parseConfig("low-latency"));
        assertEquals(WifiLockPolicy.CURRENT, WifiLockPolicy.parseConfig("current"));
        for (String bad : new String[]{"bogus", "low_latency", "Low-Latency", "", null}) {
            try {
                WifiLockPolicy.parseConfig(bad);
                fail("policy should be rejected: " + bad);
            } catch (IllegalArgumentException error) {
                assertEquals("bad_policy", error.getMessage());
            }
        }

        // Default production behavior: CURRENT, with no override installed.
        assertEquals(WifiLockPolicy.CURRENT, WifiLockPolicy.active());
        assertNull(WifiLockPolicy.experimentOverride());

        // Values match the platform constants the production code used before.
        assertEquals(WifiManager.WIFI_MODE_FULL_LOW_LATENCY, WifiLockPolicy.MODE_FULL_LOW_LATENCY);
        assertEquals(WifiManager.WIFI_MODE_FULL_HIGH_PERF, WifiLockPolicy.MODE_FULL_HIGH_PERF);
        assertEquals(WifiManager.WIFI_MODE_FULL, WifiLockPolicy.MODE_FULL);

        assertEquals(WifiManager.WIFI_MODE_FULL_LOW_LATENCY, WifiLockPolicy.CURRENT.resolveMode(29));
        assertEquals(WifiManager.WIFI_MODE_FULL_LOW_LATENCY, WifiLockPolicy.CURRENT.resolveMode(37));
        assertEquals(WifiManager.WIFI_MODE_FULL_HIGH_PERF, WifiLockPolicy.CURRENT.resolveMode(28));
        assertEquals(WifiManager.WIFI_MODE_FULL_LOW_LATENCY, WifiLockPolicy.LOW_LATENCY.resolveMode(34));
        assertEquals(WifiManager.WIFI_MODE_FULL_HIGH_PERF, WifiLockPolicy.LOW_LATENCY.resolveMode(28));
        assertEquals(WifiLockPolicy.MODE_NONE, WifiLockPolicy.NONE.resolveMode(37));

        assertEquals("NONE", WifiLockPolicy.modeName(0));
        assertEquals("WIFI_MODE_FULL", WifiLockPolicy.modeName(1));
        assertEquals("WIFI_MODE_FULL_HIGH_PERF", WifiLockPolicy.modeName(3));
        assertEquals("WIFI_MODE_FULL_LOW_LATENCY", WifiLockPolicy.modeName(4));
        assertTrue(WifiLockPolicy.modeName(99).startsWith("UNKNOWN"));

        WifiLockPolicy.setExperimentOverride(WifiLockPolicy.NONE);
        assertEquals(WifiLockPolicy.NONE, WifiLockPolicy.active());
        assertEquals(WifiLockPolicy.NONE, WifiLockPolicy.experimentOverride());
        WifiLockPolicy.setExperimentOverride(WifiLockPolicy.LOW_LATENCY);
        assertEquals(WifiLockPolicy.LOW_LATENCY, WifiLockPolicy.active());
        WifiLockPolicy.setExperimentOverride(null);
        assertEquals(WifiLockPolicy.CURRENT, WifiLockPolicy.active());
    }

    // ------------------------------------------------------------------ config

    @Test
    public void validRequestParsesAndOptionalFieldsDefault() {
        LockExperimentConfig c = LockExperimentConfig.parse(baseConfig());
        assertEquals("E1", c.experiment);
        assertEquals(WifiLockPolicy.LOW_LATENCY, c.policy);
        assertEquals(60, c.durationSeconds);
        assertEquals(5, c.sampleIntervalSeconds);
        assertEquals("192.168.1.50", c.expectedLocalIp);
        assertEquals("192.168.1.20", c.peerIp);
        assertEquals(9440, c.peerPort);
        assertEquals(24, c.subnetPrefix);
        assertEquals(PIN, c.peerFingerprint);
        assertEquals("fixture.bin", c.fixtureFile);
        assertEquals(4L, c.fixtureBytes);
        assertEquals(TEST_SHA256, c.fixtureSha256);

        String minimal = without(without(without(baseConfig(), "sample_interval_s"),
                "subnet_prefix"), "fixture_sha256");
        LockExperimentConfig d = LockExperimentConfig.parse(minimal);
        assertEquals(LockExperimentConfig.DEFAULT_SAMPLE_INTERVAL_S, d.sampleIntervalSeconds);
        assertEquals(LockExperimentConfig.DEFAULT_SUBNET_PREFIX, d.subnetPrefix);
        assertNull(d.fixtureSha256);

        // CRLF, blank lines, comments and upper-case hex are accepted.
        String decorated = "# comment\n\n" + set(baseConfig(), "peer_fingerprint", PIN.toUpperCase())
                .replace("\n", "\r\n");
        LockExperimentConfig e = LockExperimentConfig.parse(decorated);
        assertEquals(PIN, e.peerFingerprint);

        for (String policy : new String[]{"none", "low-latency", "current"}) {
            LockExperimentConfig p = LockExperimentConfig.parse(set(baseConfig(), "policy", policy));
            assertEquals(WifiLockPolicy.parseConfig(policy), p.policy);
        }
        for (String experiment : new String[]{"E1", "E2", "E3", "E4", "E5"}) {
            assertEquals(experiment,
                    LockExperimentConfig.parse(set(baseConfig(), "experiment", experiment)).experiment);
        }
        // Private /16 and link-local /24 peers inside the declared subnet.
        LockExperimentConfig big = LockExperimentConfig.parse(set(set(set(set(baseConfig(),
                "expected_local_ip", "172.16.4.10"), "peer_ip", "172.16.99.20"),
                "subnet_prefix", "16"), "fixture_sha256", TEST_SHA256));
        assertEquals(16, big.subnetPrefix);
        LockExperimentConfig linkLocal = LockExperimentConfig.parse(set(set(baseConfig(),
                "expected_local_ip", "169.254.1.5"), "peer_ip", "169.254.1.9"));
        assertEquals("169.254.1.9", linkLocal.peerIp);
    }

    @Test
    public void invalidRequestsAreRejectedWithStableCodes() {
        assertRejected(set(baseConfig(), "schema", "fastshare.other"), "bad_schema");
        assertRejected(set(baseConfig(), "experiment", "E0"), "bad_experiment");
        assertRejected(set(baseConfig(), "experiment", "E6"), "bad_experiment");
        assertRejected(set(baseConfig(), "experiment", "e1"), "bad_experiment");
        assertRejected(set(baseConfig(), "policy", "bogus"), "bad_policy");
        assertRejected(set(baseConfig(), "policy", "LOW_LATENCY"), "bad_policy");
        assertRejected(set(baseConfig(), "duration_s", "4"), "bad_duration");
        assertRejected(set(baseConfig(), "duration_s", "301"), "bad_duration");
        assertRejected(set(baseConfig(), "duration_s", "60s"), "bad_duration");
        assertRejected(set(baseConfig(), "duration_s", "-5"), "bad_duration");
        assertRejected(set(baseConfig(), "sample_interval_s", "0"), "bad_sample_interval");
        assertRejected(set(baseConfig(), "sample_interval_s", "61"), "bad_sample_interval");
        assertRejected(set(baseConfig(), "subnet_prefix", "7"), "bad_subnet_prefix");
        assertRejected(set(baseConfig(), "subnet_prefix", "31"), "bad_subnet_prefix");

        assertRejected(set(baseConfig(), "expected_local_ip", "8.8.8.8"),
                "expected_local_ip_not_local");
        assertRejected(set(baseConfig(), "expected_local_ip", "127.0.0.1"),
                "expected_local_ip_not_local");
        assertRejected(set(baseConfig(), "expected_local_ip", "192.168.1.0"),
                "expected_local_ip_not_usable_host");
        assertRejected(set(baseConfig(), "expected_local_ip", "192.168.01.50"),
                "bad_expected_local_ip");
        assertRejected(set(baseConfig(), "expected_local_ip", "phone.local"),
                "bad_expected_local_ip");

        assertRejected(set(baseConfig(), "peer_ip", "8.8.8.8"), "peer_ip_not_local");
        assertRejected(set(baseConfig(), "peer_ip", "127.0.0.1"), "peer_ip_not_local");
        assertRejected(set(baseConfig(), "peer_ip", "0.0.0.0"), "peer_ip_not_local");
        assertRejected(set(baseConfig(), "peer_ip", "192.168.1.50"), "peer_ip_equals_local");
        assertRejected(set(baseConfig(), "peer_ip", "192.168.2.20"), "peer_ip_outside_subnet");
        assertRejected(set(baseConfig(), "peer_ip", "192.168.1.255"), "peer_ip_not_usable_host");
        assertRejected(set(baseConfig(), "peer_ip", "192.168.1"), "bad_peer_ip");
        assertRejected(set(baseConfig(), "peer_ip", "peer.local"), "bad_peer_ip");

        assertRejected(set(baseConfig(), "peer_port", "1023"), "bad_peer_port");
        assertRejected(set(baseConfig(), "peer_port", "65536"), "bad_peer_port");
        assertRejected(set(baseConfig(), "peer_port", "x"), "bad_peer_port");

        assertRejected(set(baseConfig(), "peer_fingerprint", PIN.substring(1)),
                "bad_peer_fingerprint");
        assertRejected(set(baseConfig(), "peer_fingerprint", "g".repeat(64)),
                "bad_peer_fingerprint");
        assertRejected(without(baseConfig(), "peer_fingerprint"), "missing:peer_fingerprint");

        assertRejected(set(baseConfig(), "fixture_file", ".."), "bad_fixture_file");
        assertRejected(set(baseConfig(), "fixture_file", ".hidden"), "bad_fixture_file");
        assertRejected(set(baseConfig(), "fixture_file", "a".repeat(65)), "bad_fixture_file");
        assertRejected(set(baseConfig(), "fixture_file", "a/b"), "bad_value_line:11");
        assertRejected(set(baseConfig(), "fixture_bytes", "0"), "bad_fixture_bytes");
        assertRejected(set(baseConfig(), "fixture_bytes", "4294967297"), "bad_fixture_bytes");
        assertRejected(set(baseConfig(), "fixture_bytes", "x"), "bad_fixture_bytes");
        assertRejected(set(baseConfig(), "fixture_sha256", "z".repeat(64)), "bad_fixture_sha256");

        assertRejected(without(baseConfig(), "policy"), "missing:policy");
        assertRejected(baseConfig() + "foo=bar\n", "unknown_key:foo");
        assertRejected(baseConfig() + "policy=none\n", "duplicate_key:policy");
        assertRejected(baseConfig() + "policy\n", "bad_line:14");
        assertRejected(set(baseConfig(), "policy", "low-latency "), "bad_value_line:3");
        assertRejected(set(baseConfig(), "policy", ""), "bad_value_line:3");
        assertRejected("schema=" + "a".repeat(260) + "\n", "line_too_long:1");
        assertRejected("#\n".repeat(26), "config_too_many_lines");
        assertRejected("#" + "a".repeat(5000) + "\n", "config_too_large");
        assertRejected("", "config_empty");
        assertRejected("# only a comment\n", "config_empty");
        assertRejected(null, "config_empty");
    }

    @Test
    public void ipv4HelpersRejectHostnamesAndNonLocalRanges() {
        byte[] ip = LockExperimentConfig.parseIpv4("192.168.1.50");
        assertNotNull(ip);
        assertEquals("192.168.1.50", LockExperimentConfig.formatIpv4(ip));
        for (String bad : new String[]{"", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.-1",
                "1.2.3.4 ", "host.local", "01.2.3.4", "1.2.3.4.", null}) {
            assertNull("should reject " + bad, LockExperimentConfig.parseIpv4(bad));
        }
        assertTrue(LockExperimentConfig.isPrivateOrLinkLocal(
                LockExperimentConfig.parseIpv4("10.0.0.1")));
        assertTrue(LockExperimentConfig.isPrivateOrLinkLocal(
                LockExperimentConfig.parseIpv4("172.16.0.1")));
        assertTrue(LockExperimentConfig.isPrivateOrLinkLocal(
                LockExperimentConfig.parseIpv4("172.31.255.1")));
        assertFalse(LockExperimentConfig.isPrivateOrLinkLocal(
                LockExperimentConfig.parseIpv4("172.32.0.1")));
        assertFalse(LockExperimentConfig.isPrivateOrLinkLocal(
                LockExperimentConfig.parseIpv4("172.15.0.1")));
        assertTrue(LockExperimentConfig.isPrivateOrLinkLocal(
                LockExperimentConfig.parseIpv4("192.168.4.1")));
        assertTrue(LockExperimentConfig.isPrivateOrLinkLocal(
                LockExperimentConfig.parseIpv4("169.254.1.1")));
        assertFalse(LockExperimentConfig.isPrivateOrLinkLocal(
                LockExperimentConfig.parseIpv4("169.253.1.1")));
        byte[] a = LockExperimentConfig.parseIpv4("192.168.1.50");
        byte[] b = LockExperimentConfig.parseIpv4("192.168.1.20");
        byte[] c = LockExperimentConfig.parseIpv4("192.168.2.20");
        assertTrue(LockExperimentConfig.sameSubnet(a, b, 24));
        assertFalse(LockExperimentConfig.sameSubnet(a, c, 24));
        assertTrue(LockExperimentConfig.sameSubnet(a, c, 16));
        assertFalse(LockExperimentConfig.isUsableHost(
                LockExperimentConfig.parseIpv4("192.168.1.255"), 24));
        assertFalse(LockExperimentConfig.isUsableHost(
                LockExperimentConfig.parseIpv4("192.168.1.0"), 24));
        assertTrue(LockExperimentConfig.isUsableHost(a, 24));
    }

    // ------------------------------------------------------------------ route guard

    @Test
    public void routeGuardAcceptsMatchingDatagramSourceAndRefusesMismatch() {
        RouteGuard.Result ok = RouteGuard.check("127.0.0.1", 9, "127.0.0.1");
        assertTrue("status=" + ok.status + " error=" + ok.error, ok.ok);
        assertEquals("ok", ok.status);
        assertEquals("127.0.0.1", ok.selectedLocalIp);
        assertEquals("127.0.0.1", ok.expectedLocalIp);
        assertEquals("127.0.0.1", ok.peerIp);
        assertEquals(9, ok.peerPort);
        assertNull(ok.error);

        RouteGuard.Result mismatch = RouteGuard.check("127.0.0.1", 9, "127.0.0.2");
        assertFalse(mismatch.ok);
        assertEquals("mismatch", mismatch.status);
        assertEquals("127.0.0.1", mismatch.selectedLocalIp);
        assertEquals("127.0.0.2", mismatch.expectedLocalIp);

        // Hostnames are refused before any socket is created.
        assertEquals("invalid_input", RouteGuard.check("peer.local", 9, "127.0.0.1").status);
        assertEquals("invalid_input", RouteGuard.check("127.0.0.1", 0, "127.0.0.1").status);
    }

    // ------------------------------------------------------------------ report

    private static LockExperimentReport.Obs startObs() {
        LockExperimentReport.Obs o = new LockExperimentReport.Obs();
        o.tMs = 0;
        o.screenInteractive = true;
        o.keyguardLocked = false;
        o.activityResumed = true;
        o.powerSaveMode = false;
        o.deviceIdleMode = false;
        o.processImportance = 100;
        o.processCpuMs = 100;
        o.loadavg1m = "1.50";
        o.thermalStatus = 0;
        o.thermalHeadroom = 0.4;
        o.batteryPercent = 87;
        o.batteryTempC = 27.1;
        o.batteryVoltageMv = 4100;
        o.batteryPlugged = "none";
        return o;
    }

    private static LockExperimentReport.Obs endObs() {
        LockExperimentReport.Obs o = startObs();
        o.tMs = 60250;
        o.processCpuMs = 350;
        o.thermalStatus = 1;
        o.thermalHeadroom = 0.5;
        o.batteryPercent = 86;
        o.batteryTempC = 28.0;
        o.batteryVoltageMv = 4090;
        o.batteryPlugged = "usb";
        return o;
    }

    private static LockExperimentReport.Data completedData(String policyName, int mode) {
        LockExperimentReport.Data d = new LockExperimentReport.Data();
        d.experiment = "E2";
        d.status = "completed";
        d.haveConfig = true;
        d.policyName = policyName;
        d.resolvedWifiMode = mode;
        d.durationS = 60;
        d.sampleIntervalS = 5;
        d.subnetPrefix = 24;
        d.expectedLocalIp = "192.168.1.50";
        d.peerIp = "192.168.1.20";
        d.peerPort = 9440;
        d.peerPinConfigured = true;
        d.fixtureFile = "fixture.bin";
        d.fixtureBytes = 4;
        d.fixtureSha256Verified = Boolean.TRUE;
        d.startWallMs = 1_800_000_000_000L;
        d.endWallMs = 1_800_000_000_000L + 60_250L;
        d.startElapsedRealtimeMs = 1_000L;
        d.endElapsedRealtimeMs = 61_250L;
        d.routeStart = new RouteGuard.Result(true, "ok", "192.168.1.50", "192.168.1.20", 9440,
                "192.168.1.50", null);
        d.routeEnd = new RouteGuard.Result(true, "ok", "192.168.1.50", "192.168.1.20", 9440,
                "192.168.1.50", null);
        d.wifiRequested = mode != 0;
        d.wifiAcquireCalled = mode != 0;
        d.wifiHeldAtStart = mode != 0;
        d.wifiHeldAtEnd = mode != 0;
        d.wifiReleased = mode != 0;
        d.cpuRequested = true;
        d.cpuTimeoutMs = 65_000L;
        d.cpuAcquireCalled = true;
        d.cpuHeldAtStart = true;
        d.cpuHeldAtEnd = true;
        d.cpuReleased = true;
        d.serviceStartedForeground = true;
        d.start = startObs();
        d.end = endObs();
        LockExperimentReport.Obs mid = startObs();
        mid.tMs = 30_000L;
        mid.processCpuMs = 220;
        mid.batteryPercent = 87;
        mid.batteryTempC = 27.6;
        d.samples.add(d.start);
        d.samples.add(mid);
        d.samples.add(d.end);
        d.cores = 8;
        d.sdkInt = 37;
        d.model = "Test Model";
        d.debuggable = true;
        return d;
    }

    @Test
    public void completedReportIsStrictJsonAndFlagsLockOnlyLimitations() throws Exception {
        LockExperimentReport.Data d = completedData("low-latency",
                WifiLockPolicy.MODE_FULL_LOW_LATENCY);
        String json = reportString(d);
        assertFalse("pin must never appear in a report", json.contains(PIN));

        JsonObject r = parseStrict(json);
        assertEquals(LockExperimentReport.SCHEMA, r.get("schema").getAsString());
        assertEquals("E2", r.get("experiment").getAsString());
        assertEquals("lock-only", r.get("mode").getAsString());
        assertEquals("completed", r.get("status").getAsString());
        assertTrue(r.get("reason").isJsonNull());
        assertFalse(r.get("send_performed").getAsBoolean());
        assertFalse(r.get("jni_guarded_route").getAsBoolean());
        JsonArray limitations = r.getAsJsonArray("limitations");
        assertEquals(LockExperimentReport.LIMITATIONS.size(), limitations.size());
        boolean hasRouteLimitation = false;
        for (JsonElement item : limitations) {
            if (LockExperimentReport.LIMITATION_NO_JNI_ROUTE_GUARD.equals(item.getAsString())) {
                hasRouteLimitation = true;
            }
        }
        assertTrue(hasRouteLimitation);

        JsonObject times = r.getAsJsonObject("times");
        assertTrue(times.get("started_utc").getAsString().endsWith("Z"));
        assertEquals(1_800_000_000_000L, times.get("start_wall_ms").getAsLong());
        assertEquals(60_250L, times.get("wall_elapsed_ms").getAsLong());
        assertEquals(60_250L, times.get("elapsed_realtime_ms").getAsLong());
        assertEquals(60, times.get("requested_duration_s").getAsInt());
        assertEquals(60.25, times.get("actual_duration_s").getAsDouble(), 0.0001);

        JsonObject config = r.getAsJsonObject("config");
        assertEquals("low-latency", config.get("policy_requested").getAsString());
        assertEquals("WIFI_MODE_FULL_LOW_LATENCY", config.get("resolved_wifi_mode").getAsString());
        assertEquals(4, config.get("resolved_wifi_mode_id").getAsInt());
        assertEquals("192.168.1.50", config.get("expected_local_ip").getAsString());
        assertEquals("192.168.1.20", config.get("peer_ip").getAsString());
        assertEquals(9440, config.get("peer_port").getAsInt());
        assertTrue(config.get("peer_pin_configured").getAsBoolean());
        JsonObject fixture = config.getAsJsonObject("fixture");
        assertEquals("fixture.bin", fixture.get("file").getAsString());
        assertEquals(4L, fixture.get("bytes").getAsLong());
        assertTrue(fixture.get("sha256_verified").getAsBoolean());

        JsonObject route = r.getAsJsonObject("route_check");
        assertEquals(RouteGuard.METHOD, route.get("method").getAsString());
        assertEquals("ok", route.getAsJsonObject("start").get("status").getAsString());
        assertEquals("192.168.1.50",
                route.getAsJsonObject("start").get("selected_local_ip").getAsString());

        JsonObject wifi = r.getAsJsonObject("wifi_lock");
        assertEquals("low-latency", wifi.get("policy").getAsString());
        assertTrue(wifi.get("requested").getAsBoolean());
        assertEquals("WIFI_MODE_FULL_LOW_LATENCY", wifi.get("mode").getAsString());
        assertEquals(4, wifi.get("mode_id").getAsInt());
        assertTrue(wifi.get("acquire_called").getAsBoolean());
        assertTrue(wifi.get("held_at_start").getAsBoolean());
        assertTrue(wifi.get("held_at_end").getAsBoolean());
        assertTrue(wifi.get("released").getAsBoolean());
        assertEquals(LockExperimentReport.EFFECTIVE_WIFI_LOCK_UNKNOWN,
                wifi.get("effective").getAsString());
        assertTrue(wifi.get("effective").getAsString().startsWith("UNKNOWN"));

        JsonObject cpuLock = r.getAsJsonObject("cpu_wake_lock");
        assertTrue(cpuLock.get("requested").getAsBoolean());
        assertEquals("fastshare:lock-experiment", cpuLock.get("tag").getAsString());
        assertTrue(cpuLock.get("partial").getAsBoolean());
        assertEquals(65_000L, cpuLock.get("timeout_ms").getAsLong());
        assertTrue(cpuLock.get("held_at_start").getAsBoolean());
        assertTrue(cpuLock.get("released").getAsBoolean());

        JsonObject fg = r.getAsJsonObject("foreground");
        assertTrue(fg.get("service_started_foreground").getAsBoolean());
        assertTrue(fg.get("activity_resumed_at_start").getAsBoolean());
        assertFalse(fg.get("ever_background").getAsBoolean());
        assertEquals(100, fg.get("process_importance_at_start").getAsInt());
        assertEquals("FOREGROUND", fg.get("process_importance_name_at_start").getAsString());

        JsonObject screen = r.getAsJsonObject("screen");
        assertTrue(screen.get("interactive_at_start").getAsBoolean());
        assertFalse(screen.get("keyguard_locked_at_start").getAsBoolean());

        JsonObject cpu = r.getAsJsonObject("cpu");
        assertEquals(100L, cpu.get("process_cpu_ms_at_start").getAsLong());
        assertEquals(350L, cpu.get("process_cpu_ms_at_end").getAsLong());
        assertEquals(250L, cpu.get("process_cpu_ms_delta").getAsLong());
        assertEquals(0.41, cpu.get("process_cpu_pct_of_one_core").getAsDouble(), 0.001);
        assertEquals(8, cpu.get("cores").getAsInt());
        assertEquals("1.50", cpu.get("loadavg_1m_at_start").getAsString());

        JsonObject thermal = r.getAsJsonObject("thermal");
        assertEquals(0, thermal.get("status_at_start").getAsInt());
        assertEquals("NONE", thermal.get("status_name_at_start").getAsString());
        assertEquals(1, thermal.get("status_at_end").getAsInt());
        assertEquals("LIGHT", thermal.get("status_name_at_end").getAsString());
        assertEquals(0.4, thermal.get("headroom_10s_at_start").getAsDouble(), 0.001);

        JsonObject battery = r.getAsJsonObject("battery");
        assertEquals(87, battery.get("percent_at_start").getAsInt());
        assertEquals(86, battery.get("percent_at_end").getAsInt());
        assertEquals(27.1, battery.get("temp_c_at_start").getAsDouble(), 0.001);
        assertEquals(28.0, battery.get("temp_c_at_end").getAsDouble(), 0.001);
        assertEquals(4100, battery.get("voltage_mv_at_start").getAsInt());
        assertEquals("usb", battery.get("plugged_at_end").getAsString());

        JsonArray samples = r.getAsJsonArray("samples");
        assertEquals(3, samples.size());
        assertEquals(30_000L, samples.get(1).getAsJsonObject().get("t_ms").getAsLong());
        assertEquals(27.6, samples.get(1).getAsJsonObject().get("battery_temp_c").getAsDouble(), 0.001);
        assertEquals("LIGHT", samples.get(2).getAsJsonObject().get("thermal_status_name").getAsString());

        JsonObject device = r.getAsJsonObject("device");
        assertEquals(37, device.get("android_sdk_int").getAsInt());
        assertEquals("Test Model", device.get("model").getAsString());
        assertTrue(device.get("debuggable").getAsBoolean());
    }

    @Test
    public void nonePolicyReportAndRefusalReportsAreStrictJson() throws Exception {
        // Policy none: no Wi-Fi lock requested, CPU lock still held and bounded.
        LockExperimentReport.Data none = completedData("none", WifiLockPolicy.MODE_NONE);
        JsonObject r = parseStrict(reportString(none));
        JsonObject wifi = r.getAsJsonObject("wifi_lock");
        assertFalse(wifi.get("requested").getAsBoolean());
        assertFalse(wifi.get("acquire_called").getAsBoolean());
        assertFalse(wifi.get("held_at_start").getAsBoolean());
        assertEquals("NONE", wifi.get("mode").getAsString());
        assertEquals(0, wifi.get("mode_id").getAsInt());
        assertEquals(LockExperimentReport.EFFECTIVE_WIFI_LOCK_NONE,
                wifi.get("effective").getAsString());
        assertTrue(r.getAsJsonObject("cpu_wake_lock").get("held_at_start").getAsBoolean());

        // Refusal before a valid config exists.
        LockExperimentReport.Data bad = new LockExperimentReport.Data();
        bad.status = "refused";
        bad.reason = "bad_policy";
        bad.startWallMs = 1_800_000_000_000L;
        bad.endWallMs = 1_800_000_000_000L;
        bad.startElapsedRealtimeMs = 5L;
        bad.endElapsedRealtimeMs = 5L;
        bad.sdkInt = 37;
        bad.model = "Test Model";
        bad.debuggable = true;
        bad.cores = 8;
        JsonObject refused = parseStrict(reportString(bad));
        assertEquals("refused", refused.get("status").getAsString());
        assertEquals("bad_policy", refused.get("reason").getAsString());
        assertTrue(refused.get("experiment").isJsonNull());
        assertFalse(refused.get("send_performed").getAsBoolean());
        assertTrue(refused.getAsJsonObject("config").get("policy_requested").isJsonNull());
        assertEquals(LockExperimentReport.EFFECTIVE_NOT_RUN,
                refused.getAsJsonObject("wifi_lock").get("effective").getAsString());
        assertEquals("not_run",
                refused.getAsJsonObject("route_check").getAsJsonObject("start").get("status").getAsString());
        assertEquals(0, refused.getAsJsonArray("samples").size());

        // Refusal at the route guard: config valid, no lock ever acquired.
        LockExperimentReport.Data mismatch = new LockExperimentReport.Data();
        mismatch.experiment = "E1";
        mismatch.status = "refused";
        mismatch.reason = "route_mismatch";
        mismatch.haveConfig = true;
        mismatch.policyName = "low-latency";
        mismatch.resolvedWifiMode = WifiLockPolicy.MODE_FULL_LOW_LATENCY;
        mismatch.durationS = 60;
        mismatch.sampleIntervalS = 5;
        mismatch.subnetPrefix = 24;
        mismatch.expectedLocalIp = "192.168.1.50";
        mismatch.peerIp = "192.168.1.20";
        mismatch.peerPort = 9440;
        mismatch.peerPinConfigured = true;
        mismatch.fixtureFile = "fixture.bin";
        mismatch.fixtureBytes = 4;
        mismatch.routeStart = new RouteGuard.Result(false, "mismatch", "192.168.1.50",
                "192.168.1.20", 9440, "192.168.1.99", null);
        mismatch.startWallMs = 1_800_000_000_000L;
        mismatch.endWallMs = 1_800_000_000_000L;
        mismatch.startElapsedRealtimeMs = 10L;
        mismatch.endElapsedRealtimeMs = 10L;
        mismatch.sdkInt = 37;
        mismatch.model = "Test Model";
        mismatch.debuggable = true;
        mismatch.cores = 8;
        JsonObject refusedRoute = parseStrict(reportString(mismatch));
        assertEquals("route_mismatch", refusedRoute.get("reason").getAsString());
        JsonObject routeStart = refusedRoute.getAsJsonObject("route_check").getAsJsonObject("start");
        assertEquals("mismatch", routeStart.get("status").getAsString());
        assertEquals("192.168.1.99", routeStart.get("selected_local_ip").getAsString());
        JsonObject refusedWifi = refusedRoute.getAsJsonObject("wifi_lock");
        assertFalse(refusedWifi.get("requested").getAsBoolean());
        assertFalse(refusedWifi.get("acquire_called").getAsBoolean());
        assertEquals("NOT_ACQUIRED", refusedWifi.get("effective").getAsString());
        assertFalse(refusedRoute.getAsJsonObject("cpu_wake_lock").get("acquire_called").getAsBoolean());
    }

    // ------------------------------------------------------------------ files & fixture

    @Test
    public void fixtureValidationAndFileHelpersEnforceLimits() throws Exception {
        File filesDir = temp.newFolder("files");
        File staged = new File(LockExperimentFiles.dir(filesDir), LockExperimentFiles.STAGED);
        assertTrue(staged.mkdirs());
        File fixture = new File(staged, "fixture.bin");
        try (FileOutputStream out = new FileOutputStream(fixture)) {
            out.write("test".getBytes(StandardCharsets.UTF_8));
        }

        LockExperimentConfig good = LockExperimentConfig.parse(baseConfig());
        assertNull(LockExperimentFiles.verifyFixture(filesDir, good));

        LockExperimentConfig wrongSize = LockExperimentConfig.parse(
                set(baseConfig(), "fixture_bytes", "5"));
        assertEquals("fixture_size_mismatch", LockExperimentFiles.verifyFixture(filesDir, wrongSize));

        LockExperimentConfig wrongSha = LockExperimentConfig.parse(
                set(baseConfig(), "fixture_sha256", "0".repeat(64)));
        assertEquals("fixture_sha256_mismatch", LockExperimentFiles.verifyFixture(filesDir, wrongSha));

        LockExperimentConfig missing = LockExperimentConfig.parse(
                set(baseConfig(), "fixture_file", "other.bin"));
        assertEquals("fixture_missing", LockExperimentFiles.verifyFixture(filesDir, missing));

        LockExperimentConfig noSha = LockExperimentConfig.parse(without(baseConfig(), "fixture_sha256"));
        assertNull(LockExperimentFiles.verifyFixture(filesDir, noSha));

        assertEquals("test", LockExperimentFiles.readSmallText(fixture, 4));
        try {
            LockExperimentFiles.readSmallText(fixture, 3);
            fail("oversized read should fail");
        } catch (IOException expected) {
            assertEquals("too_large", expected.getMessage());
        }
        try {
            LockExperimentFiles.readSmallText(new File(staged, "absent"), 10);
            fail("missing file should fail");
        } catch (IOException expected) {
            assertEquals("not_a_file", expected.getMessage());
        }

        File report = LockExperimentFiles.writeReport(filesDir, "E1", "{\"a\":1}");
        assertTrue(report.isFile());
        assertTrue(report.getName().matches("lock-E1-\\d{8}-\\d{6}-[0-9a-f]{8}\\.json"));
        assertEquals("{\"a\":1}", LockExperimentFiles.readSmallText(report, 1024));
        File reportsDir = new File(LockExperimentFiles.dir(filesDir), LockExperimentFiles.REPORTS);
        assertEquals(reportsDir.getCanonicalFile(), report.getCanonicalFile().getParentFile());

        File refused = LockExperimentFiles.writeReport(filesDir, "../evil", "{}");
        assertTrue(refused.getName().startsWith("lock-refused-"));
        assertEquals(reportsDir.getCanonicalFile(), refused.getCanonicalFile().getParentFile());
        assertNotNull(LockExperimentFiles.sha256Hex(fixture));
        assertEquals(TEST_SHA256, LockExperimentFiles.sha256Hex(fixture));
    }

    @Test
    public void endRouteCheckFailureStillCompletesAndReleasesLocks() throws Exception {
        LockExperimentReport.Data d = completedData("low-latency",
                WifiLockPolicy.MODE_FULL_LOW_LATENCY);
        d.routeEnd = new RouteGuard.Result(false, "error", "192.168.1.50", "192.168.1.20",
                9440, null, "timeout");
        JsonObject r = parseStrict(reportString(d));
        assertEquals("completed", r.get("status").getAsString());
        assertEquals("ok",
                r.getAsJsonObject("route_check").getAsJsonObject("start").get("status").getAsString());
        JsonObject end = r.getAsJsonObject("route_check").getAsJsonObject("end");
        assertEquals("error", end.get("status").getAsString());
        assertEquals("timeout", end.get("error").getAsString());
        assertFalse(end.get("ok").getAsBoolean());
        assertTrue(r.getAsJsonObject("wifi_lock").get("released").getAsBoolean());
        assertTrue(r.getAsJsonObject("cpu_wake_lock").get("released").getAsBoolean());
        assertFalse(r.get("send_performed").getAsBoolean());
    }
}
