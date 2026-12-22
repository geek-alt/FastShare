package com.fastshare.app;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

public final class DirectFileSelectedBridgeTest {
    private static final String SESSION = "0123456789abcdef0123456789abcdef";
    private static final String SESSION2 = "fedcba9876543210fedcba9876543210";
    private static final String SESSION3 = "11112222333344445555666677778888";
    private static final String LOCAL = "192.168.49.1";
    private static final String PEER = "192.168.49.2";
    private static final String OPEN_PIN = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String PEER_PIN = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String RECEIPT = "signed-receipt|selected-ok";

    @Rule public TemporaryFolder temporary = new TemporaryFolder();

    private File filesDir;
    private long now;
    private String bridgeSession;
    private boolean bridgeAlive;
    private String bridgeLocal;
    private String bridgePeer;
    private boolean bridgeGroup;
    private long monitorSeq;
    private long monitorSampled;
    private long monitorElapsed;
    private boolean monitorHealthy;
    private final List<String> commands = new ArrayList<>();
    private String openResponse;
    private String startResponse;
    private String renewResponse;
    private String cancelResponse;
    private String closeResponse;
    private String acceptResponse;
    private String declineResponse;
    private String timingResponse;
    private String statusResponse;
    private DirectFileBridge bridge;

    @Before public void setUp() throws Exception {
        filesDir = temporary.newFolder();
        commands.clear();
        now = 1_000_000L;
        bridgeSession = SESSION;
        bridgeAlive = true;
        bridgeLocal = LOCAL;
        bridgePeer = PEER;
        bridgeGroup = true;
        monitorSeq = 20L;
        monitorSampled = now - 10L;
        monitorElapsed = 5L;
        monitorHealthy = true;
        openResponse = "pin " + OPEN_PIN;
        startResponse = "ok";
        renewResponse = "ok";
        cancelResponse = "ok";
        closeResponse = "ok";
        acceptResponse = "ok";
        declineResponse = "ok";
        timingResponse = "error invalid";
        statusResponse = "starting";
        bridge = new DirectFileBridge(filesDir,
                nowMs -> new DirectFileBridge.BridgeSample(bridgeSession, bridgeAlive,
                        bridgeLocal, bridgePeer, bridgeGroup),
                nowMs -> new DirectFileBridge.MonitorSample(monitorSeq, monitorSampled,
                        monitorElapsed, monitorHealthy),
                () -> now,
                command -> {
                    commands.add(command);
                    String op = command.split(" ", 2)[0];
                    switch (op) {
                        case "open": return openResponse;
                        case "start": return startResponse;
                        case "renew": return renewResponse;
                        case "cancel": return cancelResponse;
                        case "close": return closeResponse;
                        case "accept": return acceptResponse;
                        case "decline": return declineResponse;
                        case "timing": return timingResponse;
                        case "status": return statusResponse;
                        default: return "error unknown_command";
                    }
                });
    }

    // ------------------------------------------------------------------ helpers

    private static String withSelection(String base, String nameHex, String sha256) {
        StringBuilder out = new StringBuilder(base);
        out.setLength(out.length() - 1);
        if (nameHex != null) {
            out.append(",\"name_hex\":\"").append(nameHex).append("\"");
        }
        if (sha256 != null) {
            out.append(",\"sha256\":\"").append(sha256).append("\"");
        }
        return out.append("}").toString();
    }

    private static String req(String session, int seq, String op, boolean send, int port,
            String pin, int bytes, long androidSeq, long windowsSeq, long issued, long age,
            String nameHex, String sha256) {
        String base = DirectFileProtocolTest.request(session, seq, op, send, LOCAL, PEER, port,
                pin, bytes, androidSeq, windowsSeq, issued, age, "11111");
        return nameHex == null && sha256 == null ? base : withSelection(base, nameHex, sha256);
    }

    private String openGenerated(int seq, boolean send, long aseq, long wseq, long issued,
            long age) {
        return req(SESSION, seq, "open", send, 47800, "", 1024, aseq, wseq, issued, age,
                null, null);
    }

    private String openSelected(int seq, boolean send, int bytes, long aseq, long wseq,
            String nameHex, String sha256) {
        return req(SESSION, seq, "open", send, 47800, "", bytes, aseq, wseq, now, 10L,
                nameHex, sha256);
    }

    private String start(String session, int seq, boolean send, int bytes, long aseq,
            long wseq, long issued, long age, String nameHex, String sha256) {
        return req(session, seq, "start", send, 47800, PEER_PIN, bytes, aseq, wseq, issued,
                age, nameHex, sha256);
    }

    private String renew(String session, int seq, boolean send, int bytes, long aseq,
            long wseq, long issued, long age, String nameHex, String sha256) {
        return req(session, seq, "renew", send, 47800, PEER_PIN, bytes, aseq, wseq, issued,
                age, nameHex, sha256);
    }

    private String cleanup(String op, int seq, boolean send, int bytes, String nameHex,
            String sha256) {
        return req(SESSION, seq, op, send, 47800, PEER_PIN, bytes, 99999L, 99999L, 0L, 9999L,
                nameHex, sha256);
    }

    private String req(String session, int seq, String op, boolean send, String localIp,
            String peerIp, int port, String pin, int bytes, long androidSeq, long windowsSeq,
            long issued, long age, String nameHex, String sha256) {
        String base = DirectFileProtocolTest.request(session, seq, op, send, localIp, peerIp, port,
                pin, bytes, androidSeq, windowsSeq, issued, age, "11111");
        return nameHex == null && sha256 == null ? base : withSelection(base, nameHex, sha256);
    }

    private File statusFile() {
        return new File(WifiDirectBridgeFiles.dir(filesDir), WifiDirectBridgeFiles.FILE_STATUS);
    }

    private void writeRequest(String json) throws IOException {
        WifiDirectBridgeFiles.ensureDir(filesDir);
        Files.write(new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.FILE_REQUEST).toPath(),
                json.getBytes(StandardCharsets.UTF_8));
    }

    private String result() throws IOException {
        File status = statusFile();
        assertTrue("file-status.json must exist", status.isFile());
        String text = new String(Files.readAllBytes(status.toPath()), StandardCharsets.UTF_8);
        assertFalse("reply must not echo name_hex", text.contains("name_hex"));
        assertFalse("reply must not echo sha256", text.contains("\"sha256\""));
        assertFalse("reply must not echo peer_pin", text.contains(PEER_PIN));
        int key = text.indexOf("\"result\":\"");
        assertTrue(text, key >= 0);
        int start = key + "\"result\":\"".length();
        int end = text.indexOf('"', start);
        assertTrue(text, end > start);
        return text.substring(start, end);
    }

    private void feedback(String json) throws IOException {
        writeRequest(json);
        bridge.tick(true);
    }

    private void advance(long ms, long newMonitorSeq) {
        now += ms;
        monitorSeq = newMonitorSeq;
        monitorSampled = now - 10L;
        monitorElapsed = 5L;
        monitorHealthy = true;
    }

    private int countCommands(String prefix) {
        int count = 0;
        for (String command : commands) {
            if (command.startsWith(prefix)) {
                count++;
            }
        }
        return count;
    }

    private DirectFileSelection.Selection stage(byte[] content, String name) throws IOException {
        return DirectFileSelection.stage(filesDir, name, new ByteArrayInputStream(content));
    }

    private static String hex(byte[] value) {
        StringBuilder out = new StringBuilder(value.length * 2);
        for (byte b : value) {
            out.append(Character.forDigit((b >>> 4) & 0xf, 16));
            out.append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }

    private static String sha256(byte[] value) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(value));
    }

    private static String done(int bytes, long elapsedNs, String hash, String receipt) {
        return "done " + bytes + " " + elapsedNs + " " + hash + " "
                + DirectFileProtocol.utf8Hex(receipt);
    }

    private void writeSavedReceipt(File receiveDir, String receipt) throws Exception {
        File receipts = new File(receiveDir, "receipts");
        assertTrue(receipts.mkdirs());
        byte[] bytes = receipt.getBytes(StandardCharsets.UTF_8);
        Files.write(new File(receipts, sha256(bytes) + ".fsreceipt").toPath(), bytes);
    }

    // ------------------------------------------------------------------ selected send

    @Test public void selectedSendConsumesLocalSelectionAppendsTokensAndVerifiesSnapshot()
            throws Exception {
        byte[] content = "selected payload bytes for debug lab 2026".getBytes(StandardCharsets.UTF_8);
        String name = "Field Notes 2026.txt";
        DirectFileSelection.Selection staged = stage(content, name);
        String nameHex = staged.nameHex;
        String hash = staged.sha256;
        int len = content.length;

        feedback(openSelected(1, true, len, 10L, 10L, nameHex, hash));
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals(1, commands.size());
        assertEquals("open " + SESSION, commands.get(0));
        assertFalse("selection.json is consumed by open",
                DirectFileSelection.selectionFile(filesDir).exists());
        assertFalse(DirectFileSelection.hasLocalSelection(filesDir));
        File snapshot = DirectFileTestFiles.selectedSnapshot(filesDir, SESSION);
        assertArrayEquals(content, Files.readAllBytes(snapshot.toPath()));
        assertTrue(bridge.snapshot().selected);
        assertEquals(name, bridge.snapshot().fileName);
        assertEquals(hash, bridge.snapshot().expectedSha256);
        assertEquals(len, bridge.snapshot().bytes);

        advance(20L, 21L);
        feedback(start(SESSION, 2, true, len, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals("pending", result());
        assertEquals(DirectFileBridge.PHASE_SEND_PENDING, bridge.snapshot().phase);
        assertEquals("nothing starts without local consent", 0, countCommands("start "));
        assertArrayEquals(content, Files.readAllBytes(snapshot.toPath()));

        advance(50L, 22L);
        long issued = now - 50L;
        assertTrue("local consent starts the selected snapshot",
                bridge.approvePending(true));
        assertEquals(DirectFileBridge.PHASE_STARTING, bridge.snapshot().phase);
        String expectedStart = "start " + SESSION + " send " + LOCAL + " " + PEER
                + " 47800 " + PEER_PIN + " " + len + " "
                + DirectFileProtocol.utf8Hex(snapshot.getAbsolutePath()) + " 11 11 "
                + (10L + (now - issued)) + " 11111 " + nameHex + " " + hash;
        assertEquals(expectedStart, commands.get(commands.size() - 1));
        assertFalse("generated fixture is never created in selected mode",
                Files.exists(DirectFileTestFiles.sendFile(filesDir, SESSION).toPath()));

        statusResponse = "progress 10 " + len;
        bridge.tick(true);
        assertEquals("progress 10 " + len, result());
        assertEquals(DirectFileBridge.PHASE_TRANSFERRING, bridge.snapshot().phase);
        assertEquals(10L, bridge.snapshot().progressDone);

        advance(20L, 23L);
        String done = done(len, 600_000_000L, hash, RECEIPT);
        statusResponse = done;
        bridge.tick(true);
        assertEquals(done, result());
        assertEquals(DirectFileBridge.PHASE_DONE, bridge.snapshot().phase);
        assertTrue(bridge.snapshot().verified);
        assertEquals(hash, bridge.snapshot().sha256);
        assertEquals(RECEIPT, bridge.snapshot().receipt);
        assertEquals(name, bridge.snapshot().fileName);
        assertEquals(hash, bridge.snapshot().expectedSha256);
        assertFalse("single-use send snapshot is removed after completion",
                snapshot.exists());
        assertEquals("sender never calls receiver timing", 0, countCommands("timing "));

        advance(20L, 24L);
        feedback(cleanup("close", 3, true, len, nameHex, hash));
        assertEquals("ok", result());
        assertEquals(DirectFileBridge.PHASE_CLOSED, bridge.snapshot().phase);
        assertTrue(bridge.snapshot().verified);
        assertEquals(done, bridge.snapshot().verifiedResult);
        assertEquals("close " + SESSION, commands.get(commands.size() - 1));
        assertFalse(DirectFileSelection.hasLocalSelection(filesDir));
    }

    @Test public void selectedSendRequiresMatchingLocalSelectionAndConsumesOnce()
            throws Exception {
        byte[] content = "match this local selection".getBytes(StandardCharsets.UTF_8);
        String name = "Match.bin";
        String nameHex = DirectFileProtocol.utf8Hex(name);
        String hash = sha256(content);
        String otherHash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        String otherNameHex = DirectFileProtocol.utf8Hex("Other.bin");
        int len = content.length;

        // No local selection -> selected send cannot open.
        feedback(openSelected(1, true, len, 10L, 10L, nameHex, hash));
        assertEquals(0, commands.size());
        assertFalse(statusFile().exists());

        // Wrong hash, wrong name and wrong bytes each reject and discard staging.
        String[][] mismatches = {
                {nameHex, otherHash, Integer.toString(len)},
                {otherNameHex, hash, Integer.toString(len)},
                {nameHex, hash, Integer.toString(len + 1)}
        };
        for (String[] mismatch : mismatches) {
            stage(content, name);
            feedback(openSelected(1, true, Integer.parseInt(mismatch[2]), 10L, 10L,
                    mismatch[0], mismatch[1]));
            assertEquals(0, commands.size());
            assertFalse(statusFile().exists());
            assertFalse("mismatch discards selection.json",
                    DirectFileSelection.selectionFile(filesDir).exists());
            assertFalse("mismatch discards the staged snapshot",
                    DirectFileTestFiles.stagedSnapshot(filesDir).exists());
        }

        // Matching selection opens and is consumed exactly once.
        stage(content, name);
        feedback(openSelected(1, true, len, 10L, 10L, nameHex, hash));
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals(1, countCommands("open "));
        assertFalse(DirectFileSelection.selectionFile(filesDir).exists());
        advance(20L, 21L);
        feedback(cleanup("close", 2, true, len, nameHex, hash));
        assertEquals("ok", result());

        // A second session cannot reuse the consumed selection.
        bridgeSession = SESSION2;
        advance(20L, 50L);
        feedback(req(SESSION2, 1, "open", true, 47800, "", len, 40L, 40L, now, 10L,
                nameHex, hash));
        assertEquals(1, countCommands("open "));
        assertEquals("ok", result());
    }

    @Test public void restartInvalidatesStagedSelectionBeforeAnyFrame() throws Exception {
        stage("restart clears me".getBytes(StandardCharsets.UTF_8), "Restart.bin");
        assertTrue(DirectFileSelection.hasLocalSelection(filesDir));
        bridge.clearStaleReply();
        assertFalse("worker startup/restart invalidates selection.json",
                DirectFileSelection.selectionFile(filesDir).exists());
        assertFalse("worker startup/restart discards the staged snapshot",
                DirectFileTestFiles.stagedSnapshot(filesDir).exists());
        assertFalse(DirectFileSelection.hasLocalSelection(filesDir));
        feedback(openGenerated(1, true, 10L, 10L, now, 10L));
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals("open " + SESSION, commands.get(0));
    }

    @Test public void localSelectionBlocksGeneratedFixtureDowngradeUntilCleared()
            throws Exception {
        byte[] content = "never downgrade me".getBytes(StandardCharsets.UTF_8);
        String name = "Keep.txt";
        stage(content, name);

        feedback(openGenerated(1, true, 10L, 10L, now, 10L));
        assertEquals("generated send open is rejected while selection staged",
                0, commands.size());
        assertFalse(statusFile().exists());
        feedback(openGenerated(1, false, 10L, 10L, now, 10L));
        assertEquals("generated receive open is rejected while selection staged",
                0, commands.size());
        assertTrue("staged selection stays intact", DirectFileSelection.hasLocalSelection(filesDir));

        // Explicit clear/restart invalidation restores generated mode.
        DirectFileSelection.invalidate(filesDir);
        assertFalse(DirectFileSelection.hasLocalSelection(filesDir));
        feedback(openGenerated(1, true, 10L, 10L, now, 10L));
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals("open " + SESSION, commands.get(0));

        advance(20L, 21L);
        feedback(start(SESSION, 2, true, 1024, 11L, 11L, now, 10L, null, null));
        assertEquals("pending", result());
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        String start = commands.get(commands.size() - 1);
        assertEquals("start " + SESSION + " send " + LOCAL + " " + PEER + " 47800 "
                + PEER_PIN + " 1024 "
                + DirectFileProtocol.utf8Hex(DirectFileTestFiles.sendFile(filesDir, SESSION)
                .getAbsolutePath())
                + " 11 11 60 11111", start);
        assertArrayEquals(fixturePattern(1024),
                Files.readAllBytes(DirectFileTestFiles.sendFile(filesDir, SESSION).toPath()));
    }

    private static byte[] fixturePattern(int bytes) {
        byte[] out = new byte[bytes];
        for (int i = 0; i < bytes; i++) {
            out[i] = (byte) (i % 251);
        }
        return out;
    }

    // ------------------------------------------------------------------ contract immutability

    @Test public void selectedContractIsImmutableAcrossEverySessionRequest() throws Exception {
        byte[] content = "immutable contract".getBytes(StandardCharsets.UTF_8);
        String name = "Contract.dat";
        DirectFileSelection.Selection staged = stage(content, name);
        String nameHex = staged.nameHex;
        String hash = staged.sha256;
        String wrongHash = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        String wrongNameHex = DirectFileProtocol.utf8Hex("Contract2.dat");
        int len = content.length;

        feedback(openSelected(1, true, len, 10L, 10L, nameHex, hash));
        assertEquals("pin " + OPEN_PIN, result());
        advance(20L, 21L);

        // Missing keys, half keys, changed sha/name/bytes are all rejected.
        feedback(start(SESSION, 2, true, len, 11L, 11L, now, 10L, null, null));
        feedback(start(SESSION, 2, true, len, 11L, 11L, now, 10L, nameHex, null));
        feedback(start(SESSION, 2, true, len, 11L, 11L, now, 10L, nameHex, wrongHash));
        feedback(start(SESSION, 2, true, len, 11L, 11L, now, 10L, wrongNameHex, hash));
        feedback(start(SESSION, 2, true, len + 1, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals(0, countCommands("start "));
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals(DirectFileBridge.PHASE_OPENED, bridge.snapshot().phase);

        // Matching contract is required to reach pending.
        feedback(start(SESSION, 2, true, len, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals("pending", result());
        feedback(renew(SESSION, 3, true, len, 12L, 12L, now, 10L, null, null));
        feedback(renew(SESSION, 3, true, len, 12L, 12L, now, 10L, nameHex, wrongHash));
        assertEquals(0, countCommands("renew "));
        assertEquals("pending", result());
        assertEquals(DirectFileBridge.PHASE_SEND_PENDING, bridge.snapshot().phase);

        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        assertEquals(DirectFileBridge.PHASE_STARTING, bridge.snapshot().phase);

        // Cleanup requests must also carry the exact selected contract.
        advance(20L, 23L);
        feedback(cleanup("cancel", 4, true, len, null, null));
        feedback(cleanup("cancel", 4, true, len, nameHex, wrongHash));
        assertEquals(0, countCommands("cancel "));
        assertEquals(DirectFileBridge.PHASE_STARTING, bridge.snapshot().phase);
        feedback(cleanup("cancel", 4, true, len, nameHex, hash));
        assertEquals("ok", result());
        assertEquals(DirectFileBridge.PHASE_CANCELLED, bridge.snapshot().phase);
    }

    @Test public void generatedSessionRejectsSelectedUpgradeAndKeepsFixtureContract()
            throws Exception {
        feedback(openGenerated(1, true, 10L, 10L, now, 10L));
        assertEquals("pin " + OPEN_PIN, result());
        advance(20L, 21L);
        String nameHex = DirectFileProtocol.utf8Hex("Inject.bin");
        String hash = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        feedback(start(SESSION, 2, true, 1024, 11L, 11L, now, 10L, nameHex, hash));
        feedback(renew(SESSION, 3, true, 1024, 12L, 12L, now, 10L, nameHex, hash));
        feedback(cleanup("close", 4, true, 1024, nameHex, hash));
        assertEquals(0, countCommands("start "));
        assertEquals(0, countCommands("renew "));
        assertEquals(0, countCommands("close "));
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals(DirectFileBridge.PHASE_OPENED, bridge.snapshot().phase);
        // Generated start without extra keys still works.
        feedback(start(SESSION, 5, true, 1024, 13L, 13L, now, 10L, null, null));
        assertEquals("pending", result());
        assertFalse(bridge.snapshot().selected);
        assertNull(bridge.snapshot().fileName);
        assertNull(bridge.snapshot().expectedSha256);
    }

    @Test public void selectedBindingRejectsChangedRoleSizeAddressesAndPortBeforeStart()
            throws Exception {
        String name = "Binding Neg.bin";
        byte[] content = "negative selected binding checks".getBytes(StandardCharsets.UTF_8);
        DirectFileSelection.Selection staged = stage(content, name);
        String nameHex = staged.nameHex;
        String hash = staged.sha256;
        int len = content.length;
        String otherLocal = "192.168.49.7";
        String otherPeer = "192.168.49.8";

        // Selected send: every changed field is rejected before any native start.
        feedback(openSelected(1, true, len, 10L, 10L, nameHex, hash));
        assertEquals("pin " + OPEN_PIN, result());
        advance(20L, 21L);
        String[] badSendStarts = {
                req(SESSION, 2, "start", false, LOCAL, PEER, 47800, PEER_PIN, len,
                        11L, 11L, now, 10L, nameHex, hash),
                req(SESSION, 2, "start", true, LOCAL, PEER, 47800, PEER_PIN, len + 1,
                        11L, 11L, now, 10L, nameHex, hash),
                req(SESSION, 2, "start", true, otherLocal, PEER, 47800, PEER_PIN, len,
                        11L, 11L, now, 10L, nameHex, hash),
                req(SESSION, 2, "start", true, LOCAL, otherPeer, 47800, PEER_PIN, len,
                        11L, 11L, now, 10L, nameHex, hash),
                req(SESSION, 2, "start", true, LOCAL, PEER, 47801, PEER_PIN, len,
                        11L, 11L, now, 10L, nameHex, hash)
        };
        for (String bad : badSendStarts) {
            feedback(bad);
            assertEquals("no native start for changed send binding", 0, countCommands("start "));
            assertEquals("pin " + OPEN_PIN, result());
            assertEquals(DirectFileBridge.PHASE_OPENED, bridge.snapshot().phase);
        }
        String[] badSendRenews = {
                req(SESSION, 2, "renew", false, LOCAL, PEER, 47800, PEER_PIN, len,
                        11L, 11L, now, 10L, nameHex, hash),
                req(SESSION, 2, "renew", true, LOCAL, PEER, 47800, PEER_PIN, len + 1,
                        11L, 11L, now, 10L, nameHex, hash),
                req(SESSION, 2, "renew", true, otherLocal, PEER, 47800, PEER_PIN, len,
                        11L, 11L, now, 10L, nameHex, hash),
                req(SESSION, 2, "renew", true, LOCAL, otherPeer, 47800, PEER_PIN, len,
                        11L, 11L, now, 10L, nameHex, hash),
                req(SESSION, 2, "renew", true, LOCAL, PEER, 47801, PEER_PIN, len,
                        11L, 11L, now, 10L, nameHex, hash)
        };
        for (String bad : badSendRenews) {
            feedback(bad);
            assertEquals("no native renew for changed send binding", 0, countCommands("renew "));
            assertEquals("pin " + OPEN_PIN, result());
            assertEquals(DirectFileBridge.PHASE_OPENED, bridge.snapshot().phase);
        }
        String[] badSendCleanup = {
                cleanup("cancel", 2, false, len, nameHex, hash),
                cleanup("cancel", 2, true, len + 1, nameHex, hash),
                req(SESSION, 2, "cancel", true, otherLocal, PEER, 47800, PEER_PIN, len,
                        99999L, 99999L, 0L, 9999L, nameHex, hash),
                req(SESSION, 2, "cancel", true, LOCAL, otherPeer, 47800, PEER_PIN, len,
                        99999L, 99999L, 0L, 9999L, nameHex, hash),
                req(SESSION, 2, "cancel", true, LOCAL, PEER, 47801, PEER_PIN, len,
                        99999L, 99999L, 0L, 9999L, nameHex, hash)
        };
        for (String bad : badSendCleanup) {
            feedback(bad);
            assertEquals("no native cleanup for changed send binding", 0, countCommands("cancel "));
            assertEquals("pin " + OPEN_PIN, result());
            assertEquals(DirectFileBridge.PHASE_OPENED, bridge.snapshot().phase);
        }
        // Matching binding still reaches local pending consent, and cleanup
        // must keep matching the open tuple through close.
        feedback(start(SESSION, 2, true, len, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals("pending", result());
        feedback(cleanup("close", 3, false, len, nameHex, hash));
        feedback(cleanup("close", 3, true, len + 1, nameHex, hash));
        assertEquals(0, countCommands("close "));
        assertEquals("pending", result());
        feedback(cleanup("close", 3, true, len, nameHex, hash));
        assertEquals("ok", result());
        assertEquals(DirectFileBridge.PHASE_CLOSED, bridge.snapshot().phase);

        // Selected receive: same immutable tuple before listener start and cleanup.
        setUp();
        String receiveName = "Receive Neg.dat";
        byte[] receiveBytes = "receive binding negative".getBytes(StandardCharsets.UTF_8);
        String receiveNameHex = DirectFileProtocol.utf8Hex(receiveName);
        String receiveHash = sha256(receiveBytes);
        int receiveLen = receiveBytes.length;
        feedback(req(SESSION, 1, "open", false, LOCAL, PEER, 47800, "", receiveLen,
                10L, 10L, now, 10L, receiveNameHex, receiveHash));
        assertEquals("pin " + OPEN_PIN, result());
        advance(20L, 21L);
        String[] badReceiveStarts = {
                req(SESSION, 2, "start", true, LOCAL, PEER, 47800, PEER_PIN, receiveLen,
                        11L, 11L, now, 10L, receiveNameHex, receiveHash),
                req(SESSION, 2, "start", false, LOCAL, PEER, 47800, PEER_PIN, receiveLen + 1,
                        11L, 11L, now, 10L, receiveNameHex, receiveHash),
                req(SESSION, 2, "start", false, otherLocal, PEER, 47800, PEER_PIN, receiveLen,
                        11L, 11L, now, 10L, receiveNameHex, receiveHash),
                req(SESSION, 2, "start", false, LOCAL, otherPeer, 47800, PEER_PIN, receiveLen,
                        11L, 11L, now, 10L, receiveNameHex, receiveHash),
                req(SESSION, 2, "start", false, LOCAL, PEER, 47801, PEER_PIN, receiveLen,
                        11L, 11L, now, 10L, receiveNameHex, receiveHash)
        };
        for (String bad : badReceiveStarts) {
            feedback(bad);
            assertEquals("no native start for changed receive binding", 0,
                    countCommands("start "));
            assertEquals("pin " + OPEN_PIN, result());
            assertEquals(DirectFileBridge.PHASE_OPENED, bridge.snapshot().phase);
            assertFalse("rejected receive start must not create a listen folder",
                    DirectFileTestFiles.receiveDir(filesDir, SESSION).exists());
        }
        String[] badReceiveRenews = {
                req(SESSION, 2, "renew", true, LOCAL, PEER, 47800, PEER_PIN, receiveLen,
                        11L, 11L, now, 10L, receiveNameHex, receiveHash),
                req(SESSION, 2, "renew", false, LOCAL, PEER, 47800, PEER_PIN, receiveLen + 1,
                        11L, 11L, now, 10L, receiveNameHex, receiveHash),
                req(SESSION, 2, "renew", false, otherLocal, PEER, 47800, PEER_PIN, receiveLen,
                        11L, 11L, now, 10L, receiveNameHex, receiveHash),
                req(SESSION, 2, "renew", false, LOCAL, otherPeer, 47800, PEER_PIN, receiveLen,
                        11L, 11L, now, 10L, receiveNameHex, receiveHash),
                req(SESSION, 2, "renew", false, LOCAL, PEER, 47801, PEER_PIN, receiveLen,
                        11L, 11L, now, 10L, receiveNameHex, receiveHash)
        };
        for (String bad : badReceiveRenews) {
            feedback(bad);
            assertEquals("no native renew for changed receive binding", 0,
                    countCommands("renew "));
            assertEquals("pin " + OPEN_PIN, result());
            assertEquals(DirectFileBridge.PHASE_OPENED, bridge.snapshot().phase);
        }
        String[] badReceiveCleanup = {
                cleanup("cancel", 2, true, receiveLen, receiveNameHex, receiveHash),
                cleanup("cancel", 2, false, receiveLen + 1, receiveNameHex, receiveHash),
                req(SESSION, 2, "cancel", false, otherLocal, PEER, 47800, PEER_PIN, receiveLen,
                        99999L, 99999L, 0L, 9999L, receiveNameHex, receiveHash),
                req(SESSION, 2, "cancel", false, LOCAL, otherPeer, 47800, PEER_PIN, receiveLen,
                        99999L, 99999L, 0L, 9999L, receiveNameHex, receiveHash),
                req(SESSION, 2, "cancel", false, LOCAL, PEER, 47801, PEER_PIN, receiveLen,
                        99999L, 99999L, 0L, 9999L, receiveNameHex, receiveHash)
        };
        for (String bad : badReceiveCleanup) {
            feedback(bad);
            assertEquals("no native cleanup for changed receive binding", 0,
                    countCommands("cancel "));
            assertEquals("pin " + OPEN_PIN, result());
            assertEquals(DirectFileBridge.PHASE_OPENED, bridge.snapshot().phase);
        }
        feedback(start(SESSION, 2, false, receiveLen, 11L, 11L, now, 10L, receiveNameHex,
                receiveHash));
        assertEquals("ok", result());
        assertEquals(DirectFileBridge.PHASE_STARTING, bridge.snapshot().phase);
        assertEquals("start " + SESSION + " receive " + LOCAL + " " + PEER + " 47800 "
                + PEER_PIN + " " + receiveLen + " "
                + DirectFileProtocol.utf8Hex(DirectFileTestFiles.receiveDir(filesDir, SESSION)
                .getAbsolutePath())
                + " 11 11 10 11111 " + receiveNameHex + " " + receiveHash,
                commands.get(commands.size() - 1));
        feedback(cleanup("close", 3, true, receiveLen, receiveNameHex, receiveHash));
        feedback(cleanup("close", 3, false, receiveLen + 1, receiveNameHex, receiveHash));
        assertEquals(0, countCommands("close "));
        feedback(cleanup("close", 3, false, receiveLen, receiveNameHex, receiveHash));
        assertEquals("ok", result());
        assertEquals(DirectFileBridge.PHASE_CLOSED, bridge.snapshot().phase);
    }

    // ------------------------------------------------------------------ selected send tamper

    @Test public void selectedSendTamperedSnapshotNeverStartsAndPendingDenyCleansUp()
            throws Exception {
        byte[] content = "tamper target payload".getBytes(StandardCharsets.UTF_8);
        String name = "Tamper.bin";
        DirectFileSelection.Selection staged = stage(content, name);
        String nameHex = staged.nameHex;
        String hash = staged.sha256;
        int len = content.length;
        feedback(openSelected(1, true, len, 10L, 10L, nameHex, hash));
        assertEquals("pin " + OPEN_PIN, result());
        advance(20L, 21L);
        feedback(start(SESSION, 2, true, len, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals("pending", result());
        File snapshot = DirectFileTestFiles.selectedSnapshot(filesDir, SESSION);
        byte[] tampered = content.clone();
        tampered[0] ^= 1;
        Files.write(snapshot.toPath(), tampered);
        advance(50L, 22L);
        assertFalse(bridge.approvePending(true));
        assertEquals(0, countCommands("start "));
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
        assertTrue(bridge.publishIfDirty());
        assertEquals("error hash_mismatch", result());
        assertFalse("failed snapshot is cleaned up", snapshot.exists());
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));

        // Local denial of a pending selected send also removes the snapshot.
        setUp();
        stage(content, name);
        feedback(openSelected(1, true, len, 10L, 10L, nameHex, hash));
        assertEquals("pin " + OPEN_PIN, result());
        advance(20L, 21L);
        feedback(start(SESSION, 2, true, len, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals("pending", result());
        assertTrue(bridge.denyPending(true));
        assertEquals(DirectFileBridge.PHASE_CANCELLED, bridge.snapshot().phase);
        assertTrue(bridge.publishIfDirty());
        assertEquals("error denied", result());
        assertFalse(DirectFileTestFiles.selectedSnapshot(filesDir, SESSION).exists());
        assertEquals(0, countCommands("start "));
    }

    // ------------------------------------------------------------------ selected receive

    private String openSelectedReceive(String nameHex, String hash, int bytes)
            throws IOException {
        feedback(openSelected(1, false, bytes, 10L, 10L, nameHex, hash));
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals("open " + SESSION, commands.get(commands.size() - 1));
        return bridge.snapshot().phase;
    }

    @Test public void selectedReceiveRequiresOriginalOfferNameAndVerifiesThenKeepsForSave()
            throws Exception {
        byte[] content = "selected receiver payload 2026".getBytes(StandardCharsets.UTF_8);
        String name = "Scan 001.pdf";
        String nameHex = DirectFileProtocol.utf8Hex(name);
        String hash = sha256(content);
        int len = content.length;

        assertEquals(DirectFileBridge.PHASE_OPENED, openSelectedReceive(nameHex, hash, len));
        assertFalse("selected receive needs no local send selection",
                DirectFileSelection.hasLocalSelection(filesDir));
        assertTrue(bridge.snapshot().selected);
        assertEquals(name, bridge.snapshot().fileName);
        assertEquals(hash, bridge.snapshot().expectedSha256);
        assertEquals(len, bridge.snapshot().bytes);

        advance(20L, 21L);
        feedback(start(SESSION, 2, false, len, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals("ok", result());
        assertEquals(DirectFileBridge.PHASE_STARTING, bridge.snapshot().phase);
        File receiveDir = DirectFileTestFiles.receiveDir(filesDir, SESSION);
        assertTrue(receiveDir.isDirectory());
        assertEquals(0, receiveDir.listFiles().length);
        String expectedStart = "start " + SESSION + " receive " + LOCAL + " " + PEER
                + " 47800 " + PEER_PIN + " " + len + " "
                + DirectFileProtocol.utf8Hex(receiveDir.getAbsolutePath())
                + " 11 11 10 11111 " + nameHex + " " + hash;
        assertEquals(expectedStart, commands.get(commands.size() - 1));
        assertFalse(bridge.acceptOffer(true));
        assertEquals(0, countCommands("accept "));

        statusResponse = "listening";
        bridge.tick(true);
        assertEquals("listening", result());
        assertEquals(DirectFileBridge.PHASE_LISTENING, bridge.snapshot().phase);

        advance(30L, 23L);
        String offer = "offer " + nameHex + " " + len;
        statusResponse = offer;
        bridge.tick(true);
        assertEquals(offer, result());
        assertEquals(DirectFileBridge.PHASE_OFFER_WAITING, bridge.snapshot().phase);
        assertEquals(name, bridge.snapshot().offerName);
        assertEquals(0, countCommands("accept "));

        // Remote renew may refresh guards while the offer waits, never accept.
        feedback(renew(SESSION, 3, false, len, 12L, 12L, now, 10L, nameHex, hash));
        assertEquals("ok", result());
        bridge.tick(true);
        assertEquals(offer, result());
        assertEquals(0, countCommands("accept "));
        assertFalse(bridge.acceptOffer(false));
        assertTrue(bridge.acceptOffer(true));
        assertEquals("accept " + SESSION, commands.get(commands.size() - 1));
        assertEquals(DirectFileBridge.PHASE_STARTING, bridge.snapshot().phase);

        byte[] received = content.clone();
        Files.write(new File(receiveDir, name).toPath(), received);
        writeSavedReceipt(receiveDir, RECEIPT);
        timingResponse = "timing 400000000 500000000";
        String done = done(len, 700_000_000L, hash, RECEIPT);
        statusResponse = done;
        bridge.tick(true);
        assertEquals(done, result());
        assertEquals(DirectFileBridge.PHASE_DONE, bridge.snapshot().phase);
        assertTrue(bridge.snapshot().verified);
        assertEquals(hash, bridge.snapshot().sha256);
        assertEquals(RECEIPT, bridge.snapshot().receipt);
        assertEquals(name, bridge.snapshot().fileName);
        assertEquals(hash, bridge.snapshot().expectedSha256);
        assertEquals(400_000_000L, bridge.snapshot().timingPayloadNs);
        assertEquals(500_000_000L, bridge.snapshot().timingVerifiedNs);
        assertEquals("timing " + SESSION, commands.get(commands.size() - 1));
        File payload = DirectFileTestFiles.receivedPayload(filesDir, SESSION, name);
        assertTrue("private payload is retained for the optional save", payload.isFile());
        ByteArrayOutputStream exported = new ByteArrayOutputStream();
        DirectFileTestFiles.saveVerifiedReceived(filesDir, SESSION, len, hash, name, RECEIPT,
                exported);
        assertArrayEquals(content, exported.toByteArray());

        advance(20L, 24L);
        feedback(cleanup("close", 4, false, len, nameHex, hash));
        assertEquals("ok", result());
        assertEquals(DirectFileBridge.PHASE_CLOSED, bridge.snapshot().phase);
        assertTrue("verified result survives close", bridge.snapshot().verified);
        assertEquals(done, bridge.snapshot().verifiedResult);
        assertTrue("private payload remains available after close", payload.isFile());
    }

    @Test public void selectedReceiveRejectsFixtureOrWrongOfferAndWrongDoneHash() throws Exception {
        byte[] content = "offer checks".getBytes(StandardCharsets.UTF_8);
        String name = "Offer Check.txt";
        String nameHex = DirectFileProtocol.utf8Hex(name);
        String hash = sha256(content);
        int len = content.length;

        openSelectedReceive(nameHex, hash, len);
        advance(20L, 21L);
        feedback(start(SESSION, 2, false, len, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals("ok", result());
        advance(30L, 22L);
        // A fixture offer name is never accepted for a selected receive.
        statusResponse = "offer " + DirectFileProtocol.utf8Hex("direct-test.bin") + " " + len;
        bridge.tick(true);
        assertEquals("error offer_name_mismatch", result());
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
        assertEquals(0, countCommands("accept "));
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));

        // Different name with the right size is also rejected.
        setUp();
        openSelectedReceive(nameHex, hash, len);
        advance(20L, 21L);
        feedback(start(SESSION, 2, false, len, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals("ok", result());
        advance(30L, 22L);
        statusResponse = "offer " + DirectFileProtocol.utf8Hex("Other.txt") + " " + len;
        bridge.tick(true);
        assertEquals("error offer_name_mismatch", result());
        assertEquals(0, countCommands("accept "));

        // Native done hash must equal the negotiated selected SHA-256.
        setUp();
        openSelectedReceive(nameHex, hash, len);
        advance(20L, 21L);
        feedback(start(SESSION, 2, false, len, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals("ok", result());
        advance(30L, 22L);
        statusResponse = "offer " + nameHex + " " + len;
        bridge.tick(true);
        assertTrue(bridge.acceptOffer(true));
        File receiveDir = DirectFileTestFiles.receiveDir(filesDir, SESSION);
        Files.write(new File(receiveDir, name).toPath(), content);
        writeSavedReceipt(receiveDir, RECEIPT);
        statusResponse = done(len, 700_000_000L,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", RECEIPT);
        bridge.tick(true);
        assertEquals("error verify_failed", result());
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
        assertFalse(bridge.snapshot().verified);

        // The received payload must carry the original name, not another file.
        setUp();
        openSelectedReceive(nameHex, hash, len);
        advance(20L, 21L);
        feedback(start(SESSION, 2, false, len, 11L, 11L, now, 10L, nameHex, hash));
        assertEquals("ok", result());
        advance(30L, 22L);
        statusResponse = "offer " + nameHex + " " + len;
        bridge.tick(true);
        assertTrue(bridge.acceptOffer(true));
        File wrongDir = DirectFileTestFiles.receiveDir(filesDir, SESSION);
        Files.write(new File(wrongDir, "wrong-name.txt").toPath(), content);
        writeSavedReceipt(wrongDir, RECEIPT);
        statusResponse = done(len, 700_000_000L, hash, RECEIPT);
        bridge.tick(true);
        assertEquals("error verify_failed", result());
        assertFalse(bridge.snapshot().verified);
    }

    @Test public void selectedRequestWithoutLocalSelectionNeverCallsNative() throws Exception {
        byte[] content = "missing".getBytes(StandardCharsets.UTF_8);
        String hash = sha256(content);
        feedback(openSelected(1, true, content.length, 10L, 10L,
                DirectFileProtocol.utf8Hex("Missing.bin"), hash));
        assertEquals(0, commands.size());
        assertFalse(statusFile().exists());
        // Generated receive that carries a stray extra key is malformed, not selected.
        String malformed = openGenerated(1, false, 10L, 10L, now, 10L);
        feedback(withSelection(malformed, DirectFileProtocol.utf8Hex("Missing.bin"), null));
        assertEquals(0, commands.size());
        assertFalse(statusFile().exists());
    }
}
