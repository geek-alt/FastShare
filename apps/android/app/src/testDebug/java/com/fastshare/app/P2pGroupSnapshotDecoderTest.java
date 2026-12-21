package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import android.net.wifi.ScanResult;
import android.net.wifi.p2p.WifiP2pConnectionInfo;
import android.net.wifi.p2p.WifiP2pDevice;
import android.net.wifi.p2p.WifiP2pGroup;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import org.junit.Test;

import java.io.IOException;
import java.io.StringReader;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * JVM coverage for the debug-only, offline API 37 WifiP2pGroup snapshot
 * decoder. No Android method is invoked at decode time; platform constants
 * and API 37 signatures are checked against the compile SDK stubs.
 */
public class P2pGroupSnapshotDecoderTest {

    private static JsonObject parseStrict(String json) throws IOException {
        JsonReader reader = new JsonReader(new StringReader(json));
        reader.setStrictness(Strictness.STRICT);
        JsonElement element = JsonParser.parseReader(reader);
        assertEquals("trailing tokens in report", JsonToken.END_DOCUMENT, reader.peek());
        assertTrue("report must be a JSON object", element.isJsonObject());
        return element.getAsJsonObject();
    }

    private static JsonObject decode(P2pGroupSnapshotDecoder.GroupSnapshot snapshot) throws IOException {
        return parseStrict(P2pGroupSnapshotDecoder.decodeToJson(snapshot));
    }

    private static P2pGroupSnapshotDecoder.ConnectionInfo info(int width, int tx, int rx, int std) {
        return new P2pGroupSnapshotDecoder.ConnectionInfo(width, tx, rx, std);
    }

    private static P2pGroupSnapshotDecoder.GroupSnapshot client(int freq, int width, int tx, int rx,
            int std) {
        return P2pGroupSnapshotDecoder.GroupSnapshot.of(freq, false, info(width, tx, rx, std),
                Collections.emptyList(), 0, 0, null);
    }

    private static JsonObject observed(JsonObject root) {
        return root.getAsJsonObject("observed");
    }

    private static JsonObject clientInfo(JsonObject root) {
        return observed(root).getAsJsonObject("client_connection_info");
    }

    private static JsonObject widthOf(int raw) throws IOException {
        return clientInfo(decode(client(5180, raw, 2, 2, 6))).getAsJsonObject("channel_width");
    }

    // ------------------------------------------------------------------ API 37 contract

    @Test
    public void api37ConstantsAndMethodSignaturesMatchCompiledSdk() throws Exception {
        // ScanResult.CHANNEL_WIDTH_* on API 37.
        assertEquals(ScanResult.CHANNEL_WIDTH_20MHZ, P2pGroupSnapshotDecoder.WIDTH_20MHZ);
        assertEquals(ScanResult.CHANNEL_WIDTH_40MHZ, P2pGroupSnapshotDecoder.WIDTH_40MHZ);
        assertEquals(ScanResult.CHANNEL_WIDTH_80MHZ, P2pGroupSnapshotDecoder.WIDTH_80MHZ);
        assertEquals(ScanResult.CHANNEL_WIDTH_160MHZ, P2pGroupSnapshotDecoder.WIDTH_160MHZ);
        assertEquals(ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ,
                P2pGroupSnapshotDecoder.WIDTH_80MHZ_PLUS_MHZ);
        assertEquals(ScanResult.CHANNEL_WIDTH_320MHZ, P2pGroupSnapshotDecoder.WIDTH_320MHZ);
        assertEquals(0, P2pGroupSnapshotDecoder.WIDTH_20MHZ);
        assertEquals(3, P2pGroupSnapshotDecoder.WIDTH_160MHZ);
        assertEquals(4, P2pGroupSnapshotDecoder.WIDTH_80MHZ_PLUS_MHZ);
        assertEquals(5, P2pGroupSnapshotDecoder.WIDTH_320MHZ);

        // ScanResult.WIFI_STANDARD_* on API 37.
        assertEquals(ScanResult.WIFI_STANDARD_UNKNOWN, P2pGroupSnapshotDecoder.STANDARD_UNKNOWN);
        assertEquals(ScanResult.WIFI_STANDARD_LEGACY, P2pGroupSnapshotDecoder.STANDARD_LEGACY);
        assertEquals(ScanResult.WIFI_STANDARD_11N, P2pGroupSnapshotDecoder.STANDARD_11N);
        assertEquals(ScanResult.WIFI_STANDARD_11AC, P2pGroupSnapshotDecoder.STANDARD_11AC);
        assertEquals(ScanResult.WIFI_STANDARD_11AX, P2pGroupSnapshotDecoder.STANDARD_11AX);
        assertEquals(ScanResult.WIFI_STANDARD_11AD, P2pGroupSnapshotDecoder.STANDARD_11AD);
        assertEquals(ScanResult.WIFI_STANDARD_11BE, P2pGroupSnapshotDecoder.STANDARD_11BE);

        // WifiP2pConnectionInfo.UNSPECIFIED == 0 and WifiP2pDevice.CONNECTED == 0 on API 37.
        assertEquals(0, WifiP2pConnectionInfo.UNSPECIFIED);
        assertEquals(0, P2pGroupSnapshotDecoder.NSS_UNSPECIFIED);
        assertEquals(0, WifiP2pDevice.CONNECTED);
        assertEquals(4, P2pGroupSnapshotDecoder.NSS_MAX_STREAMS);

        // API 37 methods consumed by the reader (names and return types).
        assertEquals(WifiP2pConnectionInfo.class,
                WifiP2pGroup.class.getMethod("getWifiP2pGroupClientConnectionInfo").getReturnType());
        assertEquals(int.class, WifiP2pGroup.class.getMethod("getFrequency").getReturnType());
        assertEquals(boolean.class, WifiP2pGroup.class.getMethod("isGroupOwner").getReturnType());
        assertEquals(java.util.Collection.class,
                WifiP2pGroup.class.getMethod("getClientList").getReturnType());
        assertEquals(WifiP2pConnectionInfo.class,
                WifiP2pDevice.class.getMethod("getWifiP2pConnectionInfo").getReturnType());
        assertEquals(int.class, WifiP2pConnectionInfo.class.getMethod("getChannelWidth").getReturnType());
        assertEquals(int.class, WifiP2pConnectionInfo.class.getMethod("getTxNss").getReturnType());
        assertEquals(int.class, WifiP2pConnectionInfo.class.getMethod("getRxNss").getReturnType());
        assertEquals(int.class, WifiP2pConnectionInfo.class.getMethod("getWifiStandard").getReturnType());

        // The reader never references WifiP2pManager (no discovery/initialize/radio APIs).
        for (Field field : WifiP2pGroupSnapshotReader.class.getDeclaredFields()) {
            assertNotEquals(WifiP2pGroup.class, field.getType());
        }
        for (Method method : WifiP2pGroupSnapshotReader.class.getDeclaredMethods()) {
            if (method.getParameterCount() == 1 && method.getParameterTypes()[0] == WifiP2pGroup.class) {
                assertEquals(P2pGroupSnapshotDecoder.GroupSnapshot.class, method.getReturnType());
            }
        }
    }

    // ------------------------------------------------------------------ client role

    @Test
    public void clientDecodesFrequencyRoleAndConnectionInfoWithRequestedSeparate() throws Exception {
        JsonObject root = decode(client(5180, P2pGroupSnapshotDecoder.WIDTH_160MHZ, 2, 3,
                P2pGroupSnapshotDecoder.STANDARD_11AX));

        assertEquals(P2pGroupSnapshotDecoder.SCHEMA, root.get("schema").getAsString());
        assertEquals(37, root.get("api").getAsInt());
        assertTrue(root.get("debug_only").getAsBoolean());
        assertEquals("decode_supplied_snapshot_only", root.get("decoder_action").getAsString());
        assertFalse(root.get("radio_requests_made").getAsBoolean());
        assertEquals("supplied_wifi_p2p_group_snapshot", root.get("source").getAsString());

        JsonObject requested = root.getAsJsonObject("requested");
        assertEquals("NOT_AVAILABLE_IN_SNAPSHOT", requested.get("status").getAsString());
        assertTrue(requested.get("fields").isJsonNull());
        assertFalse(requested.get("reason").getAsString().isEmpty());

        JsonObject observed = observed(root);
        assertTrue(observed.get("snapshot_available").getAsBoolean());
        JsonObject freq = observed.getAsJsonObject("group_frequency");
        assertEquals("observed", freq.get("status").getAsString());
        assertEquals(5180, freq.get("mhz").getAsInt());
        assertEquals("client", observed.get("group_role").getAsString());
        assertEquals("WifiP2pGroup.isGroupOwner", observed.get("group_role_source").getAsString());

        JsonObject info = observed.getAsJsonObject("client_connection_info");
        assertEquals("observed", info.get("status").getAsString());
        assertEquals("WifiP2pGroup.getWifiP2pGroupClientConnectionInfo",
                info.get("source").getAsString());
        assertEquals("observed_framework_report_not_requested",
                info.get("source_kind").getAsString());
        JsonObject width = info.getAsJsonObject("channel_width");
        assertEquals("observed", width.get("status").getAsString());
        assertEquals(3, width.get("raw").getAsInt());
        assertEquals("CHANNEL_WIDTH_160MHZ", width.get("enum").getAsString());
        assertEquals("160MHz", width.get("label").getAsString());
        JsonObject tx = info.getAsJsonObject("max_tx_nss");
        assertEquals("observed", tx.get("status").getAsString());
        assertEquals(2, tx.get("raw").getAsInt());
        assertEquals(2, tx.get("max_streams").getAsInt());
        JsonObject rx = info.getAsJsonObject("max_rx_nss");
        assertEquals(3, rx.get("max_streams").getAsInt());
        JsonObject std = info.getAsJsonObject("wifi_standard");
        assertEquals("observed", std.get("status").getAsString());
        assertEquals(6, std.get("raw").getAsInt());
        assertEquals("WIFI_STANDARD_11AX", std.get("enum").getAsString());
        assertEquals("11ax", std.get("label").getAsString());
        assertEquals("NOT_INFERRED", info.get("rates").getAsString());

        JsonObject goPeers = observed.getAsJsonObject("group_owner_peer_connection_infos");
        assertEquals("NOT_APPLICABLE", goPeers.get("status").getAsString());
        assertEquals("WifiP2pDevice.getWifiP2pConnectionInfo", goPeers.get("source").getAsString());
        assertEquals("local_device_is_client", goPeers.get("reason").getAsString());

        JsonObject notInferred = root.getAsJsonObject("not_inferred");
        assertEquals("NOT_INFERRED", notInferred.get("status").getAsString());
        assertTrue(notInferred.get("data_rate").isJsonNull());
        assertTrue(notInferred.get("width_from_frequency").isJsonNull());

        JsonObject semantics = root.getAsJsonObject("semantics");
        assertTrue(semantics.get("channel_width_enum").getAsString().contains("160MHz=3"));
        assertTrue(semantics.get("channel_width_enum").getAsString().contains("80+80MHz=4"));
        assertTrue(semantics.get("channel_width_enum").getAsString().contains("320MHz=5"));
        assertTrue(semantics.get("unspecified_zero").getAsString().contains("UNSPECIFIED=0"));
    }

    @Test
    public void widthEnumCoversAllSixValuesAndKeeps160DistinctFrom80Plus80() throws Exception {
        String[] enums = {
                "CHANNEL_WIDTH_20MHZ", "CHANNEL_WIDTH_40MHZ", "CHANNEL_WIDTH_80MHZ",
                "CHANNEL_WIDTH_160MHZ", "CHANNEL_WIDTH_80MHZ_PLUS_MHZ", "CHANNEL_WIDTH_320MHZ"
        };
        String[] labels = {"20MHz", "40MHz", "80MHz", "160MHz", "80+80MHz", "320MHz"};
        for (int raw = 0; raw <= 5; raw++) {
            JsonObject width = widthOf(raw);
            assertEquals("observed", width.get("status").getAsString());
            assertEquals(raw, width.get("raw").getAsInt());
            assertEquals(enums[raw], width.get("enum").getAsString());
            assertEquals(labels[raw], width.get("label").getAsString());
            assertFalse(width.has("reason"));
        }

        JsonObject w160 = widthOf(3);
        JsonObject w80p80 = widthOf(4);
        JsonObject w320 = widthOf(5);
        assertEquals("CHANNEL_WIDTH_160MHZ", w160.get("enum").getAsString());
        assertEquals("CHANNEL_WIDTH_80MHZ_PLUS_MHZ", w80p80.get("enum").getAsString());
        assertNotEquals(w160.get("enum").getAsString(), w80p80.get("enum").getAsString());
        assertNotEquals(w160.get("label").getAsString(), w80p80.get("label").getAsString());
        assertEquals("CHANNEL_WIDTH_320MHZ", w320.get("enum").getAsString());
        assertEquals("320MHz", w320.get("label").getAsString());
        // 80+80 is not flattened into contiguous 160 MHz or a numeric width guess.
        assertFalse(w80p80.get("label").getAsString().equals("160MHz"));

        for (int raw : new int[]{-1, 6, 7, 99}) {
            JsonObject unknown = widthOf(raw);
            assertEquals("unknown", unknown.get("status").getAsString());
            assertEquals(raw, unknown.get("raw").getAsInt());
            assertEquals("UNKNOWN", unknown.get("enum").getAsString());
            assertEquals("UNKNOWN(raw=" + raw + ")", unknown.get("label").getAsString());
            assertEquals("unrecognized_channel_width_raw", unknown.get("reason").getAsString());
            assertFalse(unknown.has("width_mhz"));
        }
    }

    @Test
    public void nssAndWifiStandardDecodeObservedAndUnavailableValues() throws Exception {
        // NSS 0 is UNSPECIFIED (unavailable); 1..4 are observed maxima; others unknown.
        for (int nss : new int[]{0, 1, 2, 3, 4, 5, -1}) {
            JsonObject info = clientInfo(decode(client(5180, 2, nss, nss, 6)));
            for (String key : new String[]{"max_tx_nss", "max_rx_nss"}) {
                JsonObject n = info.getAsJsonObject(key);
                assertEquals(nss, n.get("raw").getAsInt());
                if (nss == 0) {
                    assertEquals("unavailable", n.get("status").getAsString());
                    assertEquals("UNSPECIFIED", n.get("reason").getAsString());
                    assertFalse("NSS 0 must not be reported as a stream count", n.has("max_streams"));
                } else if (nss >= 1 && nss <= 4) {
                    assertEquals("observed", n.get("status").getAsString());
                    assertEquals(nss, n.get("max_streams").getAsInt());
                    assertFalse(n.has("reason"));
                } else {
                    assertEquals("unknown", n.get("status").getAsString());
                    assertEquals("OUT_OF_RANGE_1_TO_4", n.get("reason").getAsString());
                    assertFalse(n.has("max_streams"));
                }
            }
        }
        // Tx and Rx maxima are independent.
        JsonObject asymmetric = clientInfo(decode(client(5180, 2, 1, 4, 5)));
        assertEquals(1, asymmetric.getAsJsonObject("max_tx_nss").get("max_streams").getAsInt());
        assertEquals(4, asymmetric.getAsJsonObject("max_rx_nss").get("max_streams").getAsInt());

        int[] codes = {0, 1, 4, 5, 6, 7, 8};
        String[] enums = {"WIFI_STANDARD_UNKNOWN", "WIFI_STANDARD_LEGACY", "WIFI_STANDARD_11N",
                "WIFI_STANDARD_11AC", "WIFI_STANDARD_11AX", "WIFI_STANDARD_11AD",
                "WIFI_STANDARD_11BE"};
        String[] labels = {"unknown", "legacy", "11n", "11ac", "11ax", "11ad", "11be"};
        for (int i = 0; i < codes.length; i++) {
            JsonObject s = clientInfo(decode(client(5180, 2, 2, 2, codes[i])))
                    .getAsJsonObject("wifi_standard");
            assertEquals(codes[i], s.get("raw").getAsInt());
            assertEquals(enums[i], s.get("enum").getAsString());
            assertEquals(labels[i], s.get("label").getAsString());
            assertEquals(codes[i] == 0 ? "unknown" : "observed", s.get("status").getAsString());
            if (codes[i] == 0) {
                assertFalse(s.has("reason"));
            }
        }
        for (int raw : new int[]{2, 3, 9, -1}) {
            JsonObject s = clientInfo(decode(client(5180, 2, 2, 2, raw)))
                    .getAsJsonObject("wifi_standard");
            assertEquals("unknown", s.get("status").getAsString());
            assertEquals(raw, s.get("raw").getAsInt());
            assertEquals("UNKNOWN", s.get("enum").getAsString());
            assertEquals("UNKNOWN(raw=" + raw + ")", s.get("label").getAsString());
            assertEquals("unrecognized_wifi_standard_raw", s.get("reason").getAsString());
        }
    }

    // ------------------------------------------------------------------ group owner role

    @Test
    public void groupOwnerDecodesSpecificConnectedPeerConnectionInfos() throws Exception {
        P2pGroupSnapshotDecoder.GroupSnapshot go = P2pGroupSnapshotDecoder.GroupSnapshot.of(
                5745, true, null,
                Arrays.asList(
                        new P2pGroupSnapshotDecoder.PeerLink(0,
                                info(P2pGroupSnapshotDecoder.WIDTH_320MHZ, 4, 4,
                                        P2pGroupSnapshotDecoder.STANDARD_11BE)),
                        new P2pGroupSnapshotDecoder.PeerLink(1,
                                info(P2pGroupSnapshotDecoder.WIDTH_80MHZ, 2, 2,
                                        P2pGroupSnapshotDecoder.STANDARD_11AC))),
                3, 1, null);
        JsonObject root = decode(go);
        JsonObject observed = observed(root);
        assertEquals("group_owner", observed.get("group_role").getAsString());
        JsonObject client = observed.getAsJsonObject("client_connection_info");
        assertEquals("NOT_APPLICABLE", client.get("status").getAsString());
        assertEquals("WifiP2pGroup.getWifiP2pGroupClientConnectionInfo",
                client.get("source").getAsString());
        assertEquals("local_device_is_group_owner_api_returns_null", client.get("reason").getAsString());

        JsonObject peers = observed.getAsJsonObject("group_owner_peer_connection_infos");
        assertEquals("partial", peers.get("status").getAsString());
        assertEquals("WifiP2pDevice.getWifiP2pConnectionInfo", peers.get("method").getAsString());
        assertTrue(peers.get("selection").getAsString().contains("status_CONNECTED"));
        assertEquals(3, peers.get("connected_peer_count").getAsInt());
        assertEquals(1, peers.get("connected_peers_without_info").getAsInt());
        assertEquals(2, peers.getAsJsonArray("peers").size());

        JsonObject first = peers.getAsJsonArray("peers").get(0).getAsJsonObject();
        assertEquals(0, first.get("peer_slot").getAsInt());
        JsonObject firstInfo = first.getAsJsonObject("connection_info");
        assertEquals("observed", firstInfo.get("status").getAsString());
        assertEquals("WifiP2pDevice.getWifiP2pConnectionInfo",
                firstInfo.get("source").getAsString());
        assertEquals("CHANNEL_WIDTH_320MHZ",
                firstInfo.getAsJsonObject("channel_width").get("enum").getAsString());
        assertEquals(4, firstInfo.getAsJsonObject("max_tx_nss").get("max_streams").getAsInt());
        assertEquals(4, firstInfo.getAsJsonObject("max_rx_nss").get("max_streams").getAsInt());
        assertEquals("WIFI_STANDARD_11BE",
                firstInfo.getAsJsonObject("wifi_standard").get("enum").getAsString());

        JsonObject second = peers.getAsJsonArray("peers").get(1).getAsJsonObject();
        assertEquals(1, second.get("peer_slot").getAsInt());
        assertEquals("CHANNEL_WIDTH_80MHZ",
                second.getAsJsonObject("connection_info").getAsJsonObject("channel_width")
                        .get("enum").getAsString());
        assertEquals("WIFI_STANDARD_11AC",
                second.getAsJsonObject("connection_info").getAsJsonObject("wifi_standard")
                        .get("enum").getAsString());

        // Complete GO peer info.
        JsonObject complete = observed(decode(P2pGroupSnapshotDecoder.GroupSnapshot.of(
                5180, true, null,
                Collections.singletonList(new P2pGroupSnapshotDecoder.PeerLink(0,
                        info(P2pGroupSnapshotDecoder.WIDTH_80MHZ_PLUS_MHZ, 2, 2,
                                P2pGroupSnapshotDecoder.STANDARD_11AX))),
                1, 0, null))).getAsJsonObject("group_owner_peer_connection_infos");
        assertEquals("observed", complete.get("status").getAsString());
        assertEquals(0, complete.get("connected_peers_without_info").getAsInt());

        // No connected peers: unavailable, no guessed width/standard.
        JsonObject empty = observed(decode(P2pGroupSnapshotDecoder.GroupSnapshot.of(
                5180, true, null, Collections.emptyList(), 0, 0, null)))
                .getAsJsonObject("group_owner_peer_connection_infos");
        assertEquals("unavailable", empty.get("status").getAsString());
        assertEquals("no_connected_peer_with_connection_info", empty.get("reason").getAsString());
        assertEquals(0, empty.getAsJsonArray("peers").size());

        // Connected peers exist but all reported null connection info.
        JsonObject nullInfo = observed(decode(P2pGroupSnapshotDecoder.GroupSnapshot.of(
                5180, true, null, Collections.emptyList(), 2, 2, null)))
                .getAsJsonObject("group_owner_peer_connection_infos");
        assertEquals("unavailable", nullInfo.get("status").getAsString());
        assertEquals("connected_peers_reported_null_connection_info",
                nullInfo.get("reason").getAsString());
        assertEquals(2, nullInfo.get("connected_peers_without_info").getAsInt());

        // API below 37 / getter failure from the reader yields unavailable reason.
        JsonObject below37 = observed(decode(P2pGroupSnapshotDecoder.GroupSnapshot.of(
                5180, true, null, Collections.emptyList(), 0, 0, "api_below_37")))
                .getAsJsonObject("group_owner_peer_connection_infos");
        assertEquals("unavailable", below37.get("status").getAsString());
        assertEquals("api_below_37", below37.get("reason").getAsString());
    }

    // ------------------------------------------------------------------ missing data / no inference

    @Test
    public void unavailableInputsNeverInferWidthStandardNssOrRate() throws Exception {
        // Null snapshot reference is still strict JSON with everything unavailable.
        JsonObject nullRoot = decode(null);
        JsonObject nullObserved = observed(nullRoot);
        assertFalse(nullObserved.get("snapshot_available").getAsBoolean());
        assertEquals("unavailable", nullObserved.get("group_role").getAsString());
        assertEquals("snapshot_not_supplied",
                nullObserved.getAsJsonObject("group_frequency").get("reason").getAsString());
        JsonObject nullClient = nullObserved.getAsJsonObject("client_connection_info");
        assertEquals("unavailable", nullClient.get("status").getAsString());
        assertFalse(nullClient.has("channel_width"));
        assertFalse(nullClient.has("max_tx_nss"));
        assertFalse(nullClient.has("max_rx_nss"));
        assertFalse(nullClient.has("wifi_standard"));
        assertFalse(nullClient.has("rates"));
        JsonObject nullPeers = nullObserved.getAsJsonObject("group_owner_peer_connection_infos");
        assertEquals("unavailable", nullPeers.get("status").getAsString());
        assertEquals(0, nullPeers.getAsJsonArray("peers").size());
        assertEquals("NOT_INFERRED", nullRoot.getAsJsonObject("not_inferred").get("status").getAsString());

        // Explicitly unavailable snapshot carries its reason.
        JsonObject unavailable = observed(decode(
                P2pGroupSnapshotDecoder.GroupSnapshot.unavailable("null_group")));
        assertFalse(unavailable.get("snapshot_available").getAsBoolean());
        assertEquals("null_group",
                unavailable.getAsJsonObject("group_frequency").get("reason").getAsString());
        assertEquals("snapshot_unavailable:null_group",
                unavailable.getAsJsonObject("client_connection_info").get("reason").getAsString());

        // Client role with null getWifiP2pGroupClientConnectionInfo(): no guessed fields.
        JsonObject clientNull = decode(P2pGroupSnapshotDecoder.GroupSnapshot.of(
                5180, false, null, Collections.emptyList(), 0, 0, null));
        JsonObject clientNullInfo = clientInfo(clientNull);
        assertEquals("unavailable", clientNullInfo.get("status").getAsString());
        assertEquals("null_from_framework_or_not_updated",
                clientNullInfo.get("reason").getAsString());
        for (String field : new String[]{"channel_width", "max_tx_nss", "max_rx_nss",
                "wifi_standard", "rates"}) {
            assertFalse("missing connection info must not expose " + field,
                    clientNullInfo.has(field));
        }
        assertEquals("NOT_APPLICABLE",
                observed(clientNull).getAsJsonObject("group_owner_peer_connection_infos")
                        .get("status").getAsString());

        // API < 37 reason overrides even if a caller supplied fields.
        JsonObject below37 = clientInfo(decode(P2pGroupSnapshotDecoder.GroupSnapshot.of(
                5180, false, info(3, 2, 2, 6), Collections.emptyList(), 0, 0, "api_below_37")));
        assertEquals("unavailable", below37.get("status").getAsString());
        assertEquals("api_below_37", below37.get("reason").getAsString());
        assertFalse(below37.has("channel_width"));

        // Non-positive frequency and missing connection info.
        JsonObject noFreq = decode(P2pGroupSnapshotDecoder.GroupSnapshot.of(
                0, false, null, Collections.emptyList(), 0, 0, "api_below_37"));
        JsonObject freq = observed(noFreq).getAsJsonObject("group_frequency");
        assertEquals("unavailable", freq.get("status").getAsString());
        assertEquals(0, freq.get("raw").getAsInt());
        assertEquals("non_positive_frequency", freq.get("reason").getAsString());
        assertEquals("client", observed(noFreq).get("group_role").getAsString());
        assertEquals("NOT_APPLICABLE",
                observed(noFreq).getAsJsonObject("group_owner_peer_connection_infos")
                        .get("status").getAsString());
        assertEquals("api_below_37",
                clientInfo(noFreq).get("reason").getAsString());
        JsonObject negativeFreq = observed(decode(P2pGroupSnapshotDecoder.GroupSnapshot.of(
                -5, true, null, Collections.emptyList(), 0, 0, null)))
                .getAsJsonObject("group_frequency");
        assertEquals(-5, negativeFreq.get("raw").getAsInt());
        assertEquals("non_positive_frequency", negativeFreq.get("reason").getAsString());

        // Frequency unavailable below API 29 (getFrequency was added in API 29).
        JsonObject below29 = observed(decode(P2pGroupSnapshotDecoder.GroupSnapshot
                .ofWithFrequencyUnavailable("api_below_29", 0, false, null,
                        Collections.emptyList(), 0, 0, "api_below_37")));
        JsonObject f29 = below29.getAsJsonObject("group_frequency");
        assertEquals("unavailable", f29.get("status").getAsString());
        assertEquals("api_below_29", f29.get("reason").getAsString());
        assertFalse(f29.has("raw"));
        assertEquals("client", below29.get("group_role").getAsString());

        // When info exists but NSS/standard are unspecified, width still comes only from channelWidth.
        JsonObject partial = clientInfo(decode(client(5180, 0, 0, 0, 0)));
        assertEquals("CHANNEL_WIDTH_20MHZ",
                partial.getAsJsonObject("channel_width").get("enum").getAsString());
        assertEquals("unavailable", partial.getAsJsonObject("max_tx_nss").get("status").getAsString());
        assertEquals("unavailable", partial.getAsJsonObject("max_rx_nss").get("status").getAsString());
        assertEquals("WIFI_STANDARD_UNKNOWN",
                partial.getAsJsonObject("wifi_standard").get("enum").getAsString());
        assertEquals("NOT_INFERRED", partial.get("rates").getAsString());
    }

    // ------------------------------------------------------------------ privacy

    @Test
    public void decodedReportContainsNoIdentifierKeysOrValues() throws Exception {
        String[] identifierKeys = {
                "device_address", "deviceAddress", "device_name", "deviceName", "ssid",
                "network_name", "networkName", "passphrase", "bssid", "interface",
                "mac_address", "macAddress", "ip_address", "ipAddress", "network_id",
                "networkId", "owner_address", "ownerAddress", "client_address", "vendor_data"
        };
        String clientJson = P2pGroupSnapshotDecoder.decodeToJson(
                client(5180, 3, 2, 2, 6));
        String goJson = P2pGroupSnapshotDecoder.decodeToJson(P2pGroupSnapshotDecoder.GroupSnapshot.of(
                5745, true, null,
                Collections.singletonList(new P2pGroupSnapshotDecoder.PeerLink(0, info(4, 2, 2, 5))),
                1, 0, null));
        for (String json : new String[]{clientJson, goJson}) {
            String lower = json.toLowerCase(Locale.US);
            for (String key : identifierKeys) {
                assertFalse("identifier key leaked: " + key, lower.contains(key.toLowerCase(Locale.US)));
            }
            assertFalse("MAC-like value leaked", json.matches("(?s).*([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}.*"));
        }

        // The snapshot DTOs themselves declare no identifier fields.
        String[] forbiddenFieldTokens = {"address", "name", "ssid", "passphrase", "bssid",
                "interface", "mac", "ip", "networkid", "vendordata"};
        for (Class<?> type : new Class<?>[]{
                P2pGroupSnapshotDecoder.ConnectionInfo.class,
                P2pGroupSnapshotDecoder.PeerLink.class,
                P2pGroupSnapshotDecoder.GroupSnapshot.class}) {
            for (Field field : type.getDeclaredFields()) {
                String fieldName = field.getName().toLowerCase(Locale.US);
                for (String token : forbiddenFieldTokens) {
                    assertFalse(type.getSimpleName() + "." + field.getName()
                            + " must not carry identifier token " + token,
                            fieldName.contains(token));
                }
            }
        }
    }
}
