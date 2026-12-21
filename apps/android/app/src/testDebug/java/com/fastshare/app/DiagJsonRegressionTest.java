package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import org.junit.Test;

import java.io.IOException;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Regression coverage for the wireless diagnostics JSONL stream.
 *
 * <p>Bug history: nested objects were copied into their parent before the
 * child emitted its closing brace, so records with nested objects
 * (activity_start.permissions, capabilities.capabilities, every sample, ...)
 * were invalid JSONL. These tests build records with the same nesting the
 * activity uses and parse every emitted line with Gson in strict mode, a real
 * JSON parser independent of the builder.
 */
public class DiagJsonRegressionTest {

    private static JsonElement parseStrictLine(String line) throws IOException {
        JsonReader reader = new JsonReader(new StringReader(line));
        reader.setStrictness(Strictness.STRICT);
        JsonElement element = JsonParser.parseReader(reader);
        assertEquals("trailing tokens after JSON value in: " + line, JsonToken.END_DOCUMENT, reader.peek());
        return element;
    }

    private static JsonObject parseObjectLine(String line) throws IOException {
        assertTrue("line must start with '{': " + line, line.startsWith("{"));
        assertTrue("line must end with '}': " + line, line.endsWith("}"));
        JsonElement element = parseStrictLine(line);
        assertTrue("line must parse as a JSON object: " + line, element.isJsonObject());
        return element.getAsJsonObject();
    }

    private static DiagJson envelope(String type, String trigger) {
        DiagJson j = new DiagJson();
        j.put("schema", "fastshare.wireless_diag.v1");
        j.put("session", "s-0123abcd");
        j.put("seq", 7L);
        j.put("ts_utc", "2026-12-20T12:00:00.000Z");
        j.put("elapsed_ms", 1234L);
        j.put("type", type);
        if (trigger != null) {
            j.put("trigger", trigger);
        }
        return j;
    }

    private static DiagJson permissions() {
        DiagJson p = new DiagJson();
        p.put("access_local_network", "granted");
        p.put("nearby_wifi_devices", "denied");
        p.put("change_wifi_state", "granted");
        p.put("access_wifi_state", "granted");
        p.put("access_network_state", "granted");
        return p;
    }

    @Test
    public void activityStartWithNestedPermissionsIsValidStrictJson() throws Exception {
        DiagJson started = envelope("diag", null);
        started.put("mode", "debug_only_wireless_concurrency_diagnostics");
        started.put("sdk_int", 37);
        started.put("read_only_default", true);
        started.put("permissions", permissions());
        started.put("identity_redaction", "per_activity_salted_SHA256_first_12_hex");

        String line = started.done();
        JsonObject root = parseObjectLine(line);
        assertEquals("diag", root.get("type").getAsString());
        assertTrue(root.get("permissions").isJsonObject());
        JsonObject perms = root.getAsJsonObject("permissions");
        assertEquals("granted", perms.get("access_local_network").getAsString());
        assertEquals("denied", perms.get("nearby_wifi_devices").getAsString());
        assertEquals("granted", perms.get("access_network_state").getAsString());
        assertEquals(37, root.get("sdk_int").getAsInt());
    }

    @Test
    public void capabilitiesRecordWithNestedCapabilitiesIsValidStrictJson() throws Exception {
        DiagJson caps = new DiagJson();
        caps.put("wifi_direct_feature", "true");
        caps.put("wifi_manager_present", true);
        caps.put("p2p_service_present", true);
        caps.put("tdls_supported", "true");
        caps.put("tdls_operation_currently_available", "true");
        caps.put("tdls_enabled_sessions", "0");
        caps.put("tdls_max_concurrent_sessions", "1");
        caps.put("sta_p2p_concurrency_evidence",
                "UNKNOWN(no_public_read_only_api_proves_concurrent_STA_and_P2P_operation;P2P_formation_not_attempted)");
        DiagJson j = envelope("capabilities", "activity_start");
        j.put("sdk_int", 37);
        j.put("capabilities", caps);

        String line = j.done();
        JsonObject root = parseObjectLine(line);
        assertEquals("capabilities", root.get("type").getAsString());
        JsonObject parsedCaps = root.getAsJsonObject("capabilities");
        assertNotNull(parsedCaps);
        assertEquals("true", parsedCaps.get("tdls_supported").getAsString());
        assertEquals("0", parsedCaps.get("tdls_enabled_sessions").getAsString());
        assertTrue(parsedCaps.get("sta_p2p_concurrency_evidence").getAsString().startsWith("UNKNOWN("));
    }

    @Test
    public void sampleWithAllNestedSnapshotsIsValidStrictJson() throws Exception {
        DiagJson wifi = new DiagJson();
        wifi.put("enabled", true);
        wifi.put("state", "ENABLED");
        wifi.put("associated", true);
        wifi.put("ap_id", "ap-0123456789ab");
        wifi.put("frequency_mhz", 5180);
        wifi.put("band", "5ghz");
        wifi.put("wifi_standard", "11ax");
        wifi.put("rssi_dbm", -55);
        wifi.put("rx_link_mbps", 1200);
        wifi.put("tx_link_mbps", 1200);

        DiagJson continuity = new DiagJson();
        continuity.put("baseline_established", false);
        continuity.put("same_as_baseline", true);
        continuity.put("ap_id_changed", false);
        continuity.put("frequency_changed", false);
        continuity.put("band_changed", false);
        continuity.put("wifi_standard_changed", false);

        DiagJson visible0 = new DiagJson();
        visible0.put("slot", "visible-0");
        visible0.put("is_default", true);
        visible0.putStrings("transports", Arrays.asList("WIFI"));
        visible0.put("internet", true);
        visible0.put("validated", true);
        visible0.put("vpn", false);
        DiagJson visible1 = new DiagJson();
        visible1.put("slot", "visible-1");
        visible1.put("is_default", false);
        visible1.putStrings("transports", Arrays.asList("VPN", "WIFI"));
        visible1.put("internet", true);
        visible1.put("validated", true);
        visible1.put("vpn", true);
        List<DiagJson> visible = new ArrayList<>();
        visible.add(visible0);
        visible.add(visible1);

        DiagJson network = new DiagJson();
        network.put("present", true);
        network.putStrings("transports", Arrays.asList("WIFI"));
        network.put("wifi_transport", true);
        network.put("vpn_transport", false);
        network.put("cellular_transport", false);
        network.put("validated_internet", true);
        network.putArray("visible_networks", visible);
        network.put("underlying_vpn", "NOT_APPLICABLE(default_is_not_vpn)");
        network.put("active_probes_allowed", true);

        DiagJson tdls = new DiagJson();
        tdls.put("service_present", true);
        tdls.put("supported", "true");
        tdls.put("operation_currently_available", "true");
        tdls.put("enabled_sessions", "0");
        tdls.put("max_concurrent_sessions", "1");
        tdls.put("tracked_peer_state", "NONE");
        tdls.put("path_verified", false);

        DiagJson usage = new DiagJson();
        usage.put("scope", "own_uid_all_interfaces");
        usage.put("uid_tx_bytes", 1000L);
        usage.put("uid_rx_bytes", 2000L);
        usage.put("session_baseline_available", true);
        usage.put("uid_tx_bytes_delta_since_session", 10L);
        usage.put("device_mobile_tx_bytes", 0L);

        DiagJson thermal = new DiagJson();
        thermal.put("status_code", 0);
        thermal.put("status", "NONE");
        thermal.put("headroom_10s", 0.85);
        thermal.put("power_save_mode", false);

        DiagJson cpu = new DiagJson();
        cpu.put("process_cpu_ms", 120L);
        cpu.put("cores", 8);
        cpu.put("process_cpu_pct_one_core_equivalent", 1.25);
        cpu.put("device_cpu_usage", "UNKNOWN(not_exposed_by_public_android_api)");

        DiagJson memory = new DiagJson();
        memory.put("system_avail_bytes", 4000000000L);
        memory.put("system_low_memory", false);
        memory.put("app_total_pss_kb", 42000);
        memory.put("app_java_heap_used_bytes", 8000000L);

        DiagJson control = new DiagJson();
        control.put("tracked", true);
        control.put("state", "OPEN_ALIVE");
        control.put("port", 443);
        control.put("connect_ms", 12.5);
        control.put("alive_ms", 5000L);
        control.put("payload_sent_bytes", 0);

        DiagJson sample = envelope("sample", "interval");
        sample.put("phase", "during");
        sample.put("sample_seq", 2L);
        sample.put("session_elapsed_ms", 5000L);
        sample.put("wifi", wifi);
        sample.put("continuity", continuity);
        sample.put("network", network);
        sample.put("permissions", permissions());
        sample.put("tdls", tdls);
        sample.put("sta_p2p_concurrency_evidence", "UNKNOWN(no_public_read_only_api)");
        sample.put("usage", usage);
        sample.put("thermal", thermal);
        sample.put("cpu", cpu);
        sample.put("memory", memory);
        sample.put("tcp_control", control);

        String line = sample.done();
        JsonObject root = parseObjectLine(line);
        assertEquals("sample", root.get("type").getAsString());
        assertEquals("during", root.get("phase").getAsString());
        assertEquals("ap-0123456789ab", root.getAsJsonObject("wifi").get("ap_id").getAsString());
        assertEquals(5180, root.getAsJsonObject("wifi").get("frequency_mhz").getAsInt());
        assertTrue(root.getAsJsonObject("continuity").get("same_as_baseline").getAsBoolean());
        JsonObject parsedNetwork = root.getAsJsonObject("network");
        JsonArray parsedVisible = parsedNetwork.getAsJsonArray("visible_networks");
        assertEquals(2, parsedVisible.size());
        assertEquals("visible-0", parsedVisible.get(0).getAsJsonObject().get("slot").getAsString());
        assertEquals("visible-1", parsedVisible.get(1).getAsJsonObject().get("slot").getAsString());
        assertTrue(parsedVisible.get(1).getAsJsonObject().getAsJsonArray("transports").size() == 2);
        assertEquals("granted", root.getAsJsonObject("permissions").get("access_local_network").getAsString());
        assertFalse(root.getAsJsonObject("tdls").get("path_verified").getAsBoolean());
        assertEquals(0, root.getAsJsonObject("tcp_control").get("payload_sent_bytes").getAsInt());
        assertEquals(8, root.getAsJsonObject("cpu").get("cores").getAsInt());
        assertEquals("NONE", root.getAsJsonObject("thermal").get("status").getAsString());
    }

    @Test
    public void sessionStartAndEndWithNestedObjectsAreValidStrictJson() throws Exception {
        DiagJson start = envelope("session_start", "start_button");
        start.put("phase", "before");
        start.put("sampling_interval_ms", 5000L);
        start.put("permissions", permissions());
        start.put("guarantees", "passive_sampling_only");
        JsonObject parsedStart = parseObjectLine(start.done());
        assertEquals("granted", parsedStart.getAsJsonObject("permissions").get("change_wifi_state").getAsString());

        DiagJson continuity = new DiagJson();
        continuity.put("samples_counted", 4);
        continuity.put("sta_associated_samples", 4);
        continuity.put("association_continuous", true);
        continuity.put("ap_identity_continuity", "true");
        continuity.putInts("distinct_frequencies_mhz", Arrays.asList(5180));
        continuity.putStrings("distinct_bands", Arrays.asList("5ghz"));

        DiagJson deltas = new DiagJson();
        deltas.put("available", true);
        deltas.put("uid_tx_bytes_delta", 123L);
        deltas.put("uid_rx_bytes_delta", 456L);

        DiagJson end = envelope("session_end", "button");
        end.put("phase", "after");
        end.put("continuity", continuity);
        end.put("usage_deltas_since_session_start", deltas);
        end.put("tdls_path_verified", false);

        JsonObject parsedEnd = parseObjectLine(end.done());
        assertTrue(parsedEnd.getAsJsonObject("continuity").get("association_continuous").getAsBoolean());
        assertEquals(5180, parsedEnd.getAsJsonObject("continuity")
                .getAsJsonArray("distinct_frequencies_mhz").get(0).getAsInt());
        assertEquals(123L, parsedEnd.getAsJsonObject("usage_deltas_since_session_start")
                .get("uid_tx_bytes_delta").getAsLong());
    }

    @Test
    public void nestedObjectsAndArraysAtArbitraryDepthAreClosedExactlyOnce() throws Exception {
        DiagJson leafA = new DiagJson();
        leafA.put("v", 1);
        DiagJson leafB = new DiagJson();
        leafB.put("v", 2);
        DiagJson mid = new DiagJson();
        mid.put("name", "mid2");
        mid.putArray("leaves", Arrays.asList(leafA, leafB));

        DiagJson withEmptyArray = new DiagJson();
        withEmptyArray.putArray("items", new ArrayList<DiagJson>());

        DiagJson root = new DiagJson();
        root.put("mid", mid);
        root.put("empty", new DiagJson());
        root.put("emptyArrayHolder", withEmptyArray);
        String line = root.done();

        JsonObject parsed = parseObjectLine(line);
        JsonObject parsedMid = parsed.getAsJsonObject("mid");
        assertEquals("mid2", parsedMid.get("name").getAsString());
        JsonArray leaves = parsedMid.getAsJsonArray("leaves");
        assertEquals(2, leaves.size());
        assertEquals(1, leaves.get(0).getAsJsonObject().get("v").getAsInt());
        assertEquals(2, leaves.get(1).getAsJsonObject().get("v").getAsInt());
        assertTrue(parsed.get("empty").isJsonObject());
        assertEquals(0, parsed.getAsJsonObject("empty").entrySet().size());
        JsonArray emptyItems = parsed.getAsJsonObject("emptyArrayHolder").getAsJsonArray("items");
        assertNotNull(emptyItems);
        assertEquals(0, emptyItems.size());
    }

    @Test
    public void escapingProducesValidJsonAndRoundTrips() throws Exception {
        String tricky = "quote\" backslash\\ slash/ newline\n tab\t cr\r ctrl" + (char) 1 + " unicode-" + (char) 0x00e6 + (char) 0x00f8 + (char) 0x00e5;
        DiagJson nested = new DiagJson();
        nested.put("text", tricky);
        DiagJson root = envelope("escape", "test");
        root.put("nested", nested);
        JsonObject parsed = parseObjectLine(root.done());
        assertEquals(tricky, parsed.getAsJsonObject("nested").get("text").getAsString());
    }

    @Test
    public void doneIsIdempotentAndClosedObjectsRejectMutation() throws Exception {
        DiagJson child = new DiagJson();
        child.put("a", 1);
        DiagJson parent = new DiagJson();
        parent.put("child", child);

        // Embedding closes the child; further child mutation must fail loudly.
        try {
            child.put("late", 2);
            fail("expected IllegalStateException when mutating an embedded child");
        } catch (IllegalStateException expected) {
            // Expected.
        }
        String childText = child.done();
        assertEquals("{\"a\":1}", childText);

        String once = parent.done();
        String twice = parent.done();
        assertEquals(once, twice);
        assertEquals("{\"child\":{\"a\":1}}", once);
        parseObjectLine(once);

        try {
            parent.put("late", 2);
            fail("expected IllegalStateException when mutating a finished object");
        } catch (IllegalStateException expected) {
            // Expected.
        }
    }

    @Test
    public void oldBugShapeIsRejectedByStrictParserWhenClosingBraceMissing() {
        // Sanity check that the parser really rejects the historical failure mode:
        // an unterminated nested object copied from an open builder buffer.
        String broken = "{\"type\":\"diag\",\"permissions\":{\"access_local_network\":\"granted\"}";
        try {
            parseStrictLine(broken);
            fail("strict parser accepted unterminated nested object");
        } catch (IOException | JsonSyntaxException expected) {
            // Expected: strict parsing fails on malformed JSON (EOF / missing brace).
        }
    }
}
