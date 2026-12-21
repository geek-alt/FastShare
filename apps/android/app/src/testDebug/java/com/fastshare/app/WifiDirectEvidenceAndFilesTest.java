package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** Pure tests for validated session evidence JSON and atomic bridge files. */
public class WifiDirectEvidenceAndFilesTest {
    @Rule
    public TemporaryFolder temp = new TemporaryFolder();

    private static JsonObject parseStrict(String json) throws IOException {
        JsonReader reader = new JsonReader(new StringReader(json));
        reader.setStrictness(Strictness.STRICT);
        JsonElement element = JsonParser.parseReader(reader);
        assertEquals(JsonToken.END_DOCUMENT, reader.peek());
        return element.getAsJsonObject();
    }

    private static P2pGroupSnapshotDecoder.GroupSnapshot clientSnapshot(int width) {
        return P2pGroupSnapshotDecoder.GroupSnapshot.of(5180, false,
                new P2pGroupSnapshotDecoder.ConnectionInfo(width, 2, 3,
                        P2pGroupSnapshotDecoder.STANDARD_11AX),
                Collections.emptyList(), 0, 0, null);
    }

    private static P2pGroupSnapshotDecoder.GroupSnapshot goSnapshot(int width) {
        return P2pGroupSnapshotDecoder.GroupSnapshot.of(5745, true, null,
                Collections.singletonList(new P2pGroupSnapshotDecoder.PeerLink(0,
                        new P2pGroupSnapshotDecoder.ConnectionInfo(width, 4, 4,
                                P2pGroupSnapshotDecoder.STANDARD_11BE))),
                1, 0, null);
    }

    private static WifiDirectEvidence.Facts clientFacts(P2pGroupSnapshotDecoder.GroupSnapshot snapshot) {
        return new WifiDirectEvidence.Facts(snapshot, false, false, false, true, true,
                Boolean.FALSE, "192.168.49.2", false, 0, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 7, 1234L, 5678L);
    }

    private static WifiDirectEvidence.Facts goFacts(P2pGroupSnapshotDecoder.GroupSnapshot snapshot) {
        return new WifiDirectEvidence.Facts(snapshot, true, true, true, false, true,
                Boolean.TRUE, null, false, 1, Collections.singletonList("192.168.49.20"), 1,
                Collections.singletonList("192.168.49.1"), 9, 100L, 200L);
    }

    private static void assertAllUnknown(WifiDirectEvidence evidence) {
        assertNull(evidence.localIp);
        assertNull(evidence.peerIp);
        assertNull(evidence.interfaceIndex);
        assertNull(evidence.txBytes);
        assertNull(evidence.rxBytes);
        assertNull(evidence.frequencyMhz);
        assertNull(evidence.widthMhz);
        assertNull(evidence.txMbps);
        assertNull(evidence.rxMbps);
        assertNull(evidence.groupMember);
    }

    @Test
    public void validatedClientEvidenceUsesClientRadioAndUnambiguousLinkFacts() throws Exception {
        WifiDirectEvidence ev = WifiDirectEvidence.from(
                clientFacts(clientSnapshot(P2pGroupSnapshotDecoder.WIDTH_160MHZ)));
        JsonObject json = parseStrict(ev.toJson());
        Set<String> keys = new HashSet<>();
        for (String key : json.keySet()) {
            keys.add(key);
        }
        assertEquals(new HashSet<>(Arrays.asList("local_ip", "peer_ip", "interface_index",
                "tx_bytes", "rx_bytes", "frequency_mhz", "width_mhz", "tx_mbps", "rx_mbps",
                "group_member")), keys);
        assertEquals("192.168.49.1", json.get("local_ip").getAsString());
        assertEquals("192.168.49.2", json.get("peer_ip").getAsString());
        assertEquals(7, json.get("interface_index").getAsInt());
        assertEquals(1234L, json.get("tx_bytes").getAsLong());
        assertEquals(5678L, json.get("rx_bytes").getAsLong());
        assertEquals(5180, json.get("frequency_mhz").getAsInt());
        assertEquals(160, json.get("width_mhz").getAsInt());
        assertTrue(json.get("tx_mbps").isJsonNull());
        assertTrue(json.get("rx_mbps").isJsonNull());
        assertTrue("group_member true only after validation",
                json.get("group_member").getAsBoolean());
        assertFalse(ev.toJson().toLowerCase().contains("ssid"));
        assertFalse(ev.toJson().toLowerCase().contains("passphrase"));
        assertFalse(ev.toJson().matches("(?s).*([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}.*"));

        // Width enum mapping: 80+80 stays unknown (not flattened into 160).
        int[] widths = {0, 1, 2, 3, 5, 4, 9};
        Integer[] expected = {20, 40, 80, 160, 320, null, null};
        for (int i = 0; i < widths.length; i++) {
            WifiDirectEvidence item = WifiDirectEvidence.from(
                    clientFacts(clientSnapshot(widths[i])));
            if (expected[i] == null) {
                assertNull(item.widthMhz);
                assertTrue(item.toJson().contains("\"width_mhz\":null"));
            } else {
                assertEquals(expected[i].intValue(), item.widthMhz.intValue());
            }
        }
    }

    @Test
    public void validatedGoEvidenceRequiresExactlyOneConnectedClientAndEndpoint() throws Exception {
        WifiDirectEvidence ev = WifiDirectEvidence.from(
                goFacts(goSnapshot(P2pGroupSnapshotDecoder.WIDTH_320MHZ)));
        assertEquals("192.168.49.20", ev.peerIp);
        assertEquals("192.168.49.1", ev.localIp);
        assertEquals(Integer.valueOf(9), ev.interfaceIndex);
        assertEquals(Integer.valueOf(5745), ev.frequencyMhz);
        assertEquals(Integer.valueOf(320), ev.widthMhz);
        assertEquals(Boolean.TRUE, ev.groupMember);
        assertEquals(Boolean.TRUE, parseStrict(ev.toJson()).get("group_member").getAsBoolean());

        // Zero connected clients -> no connected proof, evidence unknown.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                goSnapshot(P2pGroupSnapshotDecoder.WIDTH_320MHZ), true, true, true, false,
                true, Boolean.TRUE, null, false, 0, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 9, 100L, 200L)));
        // One client but no attributable endpoint IP -> unknown.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                goSnapshot(P2pGroupSnapshotDecoder.WIDTH_320MHZ), true, true, true, false,
                true, Boolean.TRUE, null, false, 1, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 9, 100L, 200L)));
        // Two connected clients / two endpoints -> ambiguous, never pick first.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                goSnapshot(P2pGroupSnapshotDecoder.WIDTH_320MHZ), true, true, true, false,
                true, Boolean.TRUE, null, false, 2,
                Arrays.asList("192.168.49.20", "192.168.49.21"), 1,
                Collections.singletonList("192.168.49.1"), 9, 100L, 200L)));
        // Two connected clients even with one listed IP is still ambiguous.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                goSnapshot(P2pGroupSnapshotDecoder.WIDTH_320MHZ), true, true, true, false,
                true, Boolean.TRUE, null, false, 2,
                Collections.singletonList("192.168.49.20"), 1,
                Collections.singletonList("192.168.49.1"), 9, 100L, 200L)));
        // Role/groupFormed/credentials consistency required.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                goSnapshot(P2pGroupSnapshotDecoder.WIDTH_320MHZ), true, true, true, false,
                false, Boolean.TRUE, null, false, 1,
                Collections.singletonList("192.168.49.20"), 1,
                Collections.singletonList("192.168.49.1"), 9, 100L, 200L)));
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                goSnapshot(P2pGroupSnapshotDecoder.WIDTH_320MHZ), true, true, true, false,
                true, Boolean.FALSE, null, false, 1,
                Collections.singletonList("192.168.49.20"), 1,
                Collections.singletonList("192.168.49.1"), 9, 100L, 200L)));
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                goSnapshot(P2pGroupSnapshotDecoder.WIDTH_320MHZ), true, true, false, false,
                true, Boolean.TRUE, null, false, 1,
                Collections.singletonList("192.168.49.20"), 1,
                Collections.singletonList("192.168.49.1"), 9, 100L, 200L)));
        // GO snapshot claiming client role is inconsistent with local GO -> unknown.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(P2pGroupSnapshotDecoder.WIDTH_160MHZ), true, true, true, false,
                true, Boolean.TRUE, null, false, 1,
                Collections.singletonList("192.168.49.20"), 1,
                Collections.singletonList("192.168.49.1"), 9, 100L, 200L)));
    }

    @Test
    public void clientValidationRejectsRolePeerGroupConflictsAndMismatch() {
        // Valid baseline.
        assertEquals(Boolean.TRUE,
                WifiDirectEvidence.from(clientFacts(clientSnapshot(3))).groupMember);

        // Owner does not match selected Windows GO peer.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(3), false, false, false, false, true, Boolean.FALSE,
                "192.168.49.2", false, 0, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 7, 1234L, 5678L)));
        // Local role is GO, not client.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(3), false, true, false, true, true, Boolean.FALSE,
                "192.168.49.2", false, 0, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 7, 1234L, 5678L)));
        // Group not formed or role info inconsistent/missing.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(3), false, false, false, true, false, Boolean.FALSE,
                "192.168.49.2", false, 0, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 7, 1234L, 5678L)));
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(3), false, false, false, true, true, Boolean.TRUE,
                "192.168.49.2", false, 0, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 7, 1234L, 5678L)));
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(3), false, false, false, true, true, null,
                "192.168.49.2", false, 0, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 7, 1234L, 5678L)));
        // Missing group-owner endpoint IP or conflicting owner device IP.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(3), false, false, false, true, true, Boolean.FALSE,
                null, false, 0, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 7, 1234L, 5678L)));
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(3), false, false, false, true, true, Boolean.FALSE,
                "192.168.49.2", true, 0, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 7, 1234L, 5678L)));
        // Snapshot role mismatch (snapshot says GO while local facts say client).
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                goSnapshot(3), false, false, false, true, true, Boolean.FALSE,
                "192.168.49.2", false, 0, Collections.emptyList(), 1,
                Collections.singletonList("192.168.49.1"), 7, 1234L, 5678L)));
        // Unavailable snapshot is unknown.
        assertAllUnknown(WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                P2pGroupSnapshotDecoder.GroupSnapshot.unavailable("null_group"), false, false,
                false, true, true, Boolean.FALSE, "192.168.49.2", false, 0,
                Collections.emptyList(), 1, Collections.singletonList("192.168.49.1"), 7,
                1234L, 5678L)));
        assertAllUnknown(WifiDirectEvidence.from(null));
    }

    @Test
    public void ambiguousInterfacesOrIpv4CandidatesAreNullNotFirstPick() {
        // Two matching LinkProperties -> link/interface fields null; group proof still valid.
        WifiDirectEvidence twoLinks = WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(3), false, false, false, true, true, Boolean.FALSE,
                "192.168.49.2", false, 0, Collections.emptyList(), 2,
                Arrays.asList("192.168.49.1", "192.168.50.1"), 7, 1234L, 5678L));
        assertEquals(Boolean.TRUE, twoLinks.groupMember);
        assertEquals("192.168.49.2", twoLinks.peerIp);
        assertEquals(Integer.valueOf(5180), twoLinks.frequencyMhz);
        assertNull(twoLinks.localIp);
        assertNull(twoLinks.interfaceIndex);
        assertNull(twoLinks.txBytes);
        assertNull(twoLinks.rxBytes);

        // One interface but two IPv4 candidates -> local_ip null, never first.
        WifiDirectEvidence twoIps = WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(3), false, false, false, true, true, Boolean.FALSE,
                "192.168.49.2", false, 0, Collections.emptyList(), 1,
                Arrays.asList("192.168.49.1", "169.254.1.1"), 7, 1234L, 5678L));
        assertEquals(Boolean.TRUE, twoIps.groupMember);
        assertNull(twoIps.localIp);
        assertEquals(Integer.valueOf(7), twoIps.interfaceIndex);
        assertEquals(Long.valueOf(1234L), twoIps.txBytes);

        // No matching LinkProperties -> link fields null.
        WifiDirectEvidence noLinks = WifiDirectEvidence.from(new WifiDirectEvidence.Facts(
                clientSnapshot(3), false, false, false, true, true, Boolean.FALSE,
                "192.168.49.2", false, 0, Collections.emptyList(), 0,
                Collections.emptyList(), 7, 1234L, 5678L));
        assertEquals(Boolean.TRUE, noLinks.groupMember);
        assertNull(noLinks.localIp);
        assertNull(noLinks.interfaceIndex);
        assertNull(noLinks.txBytes);
        assertNull(noLinks.rxBytes);

        // Negative counters and invalid values stay unknown.
        WifiDirectEvidence clamped = new WifiDirectEvidence(null, null, -1, -5L, -6L, null, null,
                null, null, null);
        assertNull(clamped.interfaceIndex);
        assertNull(clamped.txBytes);
        assertNull(clamped.rxBytes);
        assertNull(clamped.groupMember);
    }

    @Test
    public void bridgeFilesConsumeAtomicallyAndWriteStatusAtomically() throws Exception {
        File filesDir = temp.newFolder("files");
        assertNull(WifiDirectBridgeFiles.consumeRequest(filesDir, 1024));
        WifiDirectBridgeFiles.ensureDir(filesDir);
        File dir = WifiDirectBridgeFiles.dir(filesDir);
        assertTrue(dir.isDirectory());
        File request = new File(dir, WifiDirectBridgeFiles.REQUEST);
        String contents = "{\"session\":\"" + "0123456789abcdef0123456789abcdef" + "\"}";
        try (FileOutputStream out = new FileOutputStream(request)) {
            out.write(contents.getBytes(StandardCharsets.UTF_8));
        }
        assertEquals(contents, WifiDirectBridgeFiles.consumeRequest(filesDir, 1024));
        assertFalse(request.exists());
        assertFalse(new File(dir, WifiDirectBridgeFiles.CLAIMED).exists());
        assertNull("request is consumed once", WifiDirectBridgeFiles.consumeRequest(filesDir, 1024));

        // A stale claim from a crash is discarded; a new request is still consumed.
        File claimed = new File(dir, WifiDirectBridgeFiles.CLAIMED);
        try (FileOutputStream out = new FileOutputStream(claimed)) {
            out.write("stale".getBytes(StandardCharsets.UTF_8));
        }
        try (FileOutputStream out = new FileOutputStream(request)) {
            out.write("fresh".getBytes(StandardCharsets.UTF_8));
        }
        assertEquals("fresh", WifiDirectBridgeFiles.consumeRequest(filesDir, 1024));
        assertFalse(claimed.exists());

        // Oversized request is claimed, rejected and deleted (at-most-once).
        try (FileOutputStream out = new FileOutputStream(request)) {
            out.write(new byte[64]);
        }
        try {
            WifiDirectBridgeFiles.consumeRequest(filesDir, 32);
            fail("oversized request should fail");
        } catch (IOException expected) {
            assertEquals("too_large", expected.getMessage());
        }
        assertFalse(request.exists());
        assertFalse(claimed.exists());

        // Status writes replace atomically and leave no temp file.
        WifiDirectBridgeFiles.writeStatus(filesDir, "{\"a\":1}");
        File status = new File(dir, WifiDirectBridgeFiles.STATUS);
        assertEquals("{\"a\":1}", WifiDirectBridgeFiles.readSmall(status, 1024));
        WifiDirectBridgeFiles.writeStatus(filesDir, "{\"a\":2}");
        assertEquals("{\"a\":2}", WifiDirectBridgeFiles.readSmall(status, 1024));
        assertFalse(new File(dir, WifiDirectBridgeFiles.STATUS_TMP).exists());
    }
}
