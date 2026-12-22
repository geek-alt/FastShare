package com.fastshare.app;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

public final class DirectFileBridgeTest {
    private static final String SESSION = "0123456789abcdef0123456789abcdef";
    private static final String SESSION2 = "fedcba9876543210fedcba9876543210";
    private static final String LOCAL = "192.168.49.1";
    private static final String PEER = "192.168.49.2";
    private static final String OPEN_PIN = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String PEER_PIN = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String RECEIPT = "signed-receipt|ok";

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
    private boolean nativeThrows;
    private DirectFileBridge bridge;

    @Before public void setUp() throws Exception {
        filesDir = temporary.newFolder();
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
        timingResponse = "error invalid"; // old native/JNI behaviour by default
        statusResponse = "starting";
        nativeThrows = false;
        bridge = new DirectFileBridge(filesDir,
                nowMs -> new DirectFileBridge.BridgeSample(bridgeSession, bridgeAlive,
                        bridgeLocal, bridgePeer, bridgeGroup),
                nowMs -> new DirectFileBridge.MonitorSample(monitorSeq, monitorSampled,
                        monitorElapsed, monitorHealthy),
                () -> now,
                command -> {
                    commands.add(command);
                    if (nativeThrows) {
                        throw new UnsatisfiedLinkError("no native");
                    }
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

    private static String req(String session, int seq, String op, boolean send, String local,
            String peer, int port, String pin, int bytes, long androidSeq, long windowsSeq,
            long issued, long age) {
        return DirectFileProtocolTest.request(session, seq, op, send, local, peer, port, pin,
                bytes, androidSeq, windowsSeq, issued, age, "11111");
    }

    private String openReq(int seq, long androidSeq, long windowsSeq) {
        return req(SESSION, seq, "open", true, LOCAL, PEER, 47800, "", 1024,
                androidSeq, windowsSeq, now, 10L);
    }

    private String startReq(String session, int seq, boolean send, int bytes, long aseq,
            long wseq, long issued, long age) {
        return req(session, seq, "start", send, LOCAL, PEER, 47800, PEER_PIN, bytes,
                aseq, wseq, issued, age);
    }

    private String renewReq(String session, int seq, boolean send, int bytes, long aseq,
            long wseq, long issued, long age) {
        return req(session, seq, "renew", send, LOCAL, PEER, 47800, PEER_PIN, bytes,
                aseq, wseq, issued, age);
    }

    private String cleanupReq(String op, int seq) {
        return req(SESSION, seq, op, true, LOCAL, PEER, 47800, PEER_PIN, 1024,
                99999L, 99999L, 0L, 9999L);
    }

    private void writeRequest(String json) throws IOException {
        WifiDirectBridgeFiles.ensureDir(filesDir);
        Files.write(new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.FILE_REQUEST).toPath(),
                json.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private JsonObject readReply() throws IOException {
        File status = new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.FILE_STATUS);
        assertTrue("file-status.json must exist", status.isFile());
        JsonObject object = JsonParser.parseString(new String(Files.readAllBytes(status.toPath()),
                java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
        assertEquals("reply must contain exactly three keys", 3, object.keySet().size());
        assertTrue(object.has("session"));
        assertTrue(object.has("seq"));
        assertTrue(object.has("result"));
        assertTrue(object.get("result").isJsonPrimitive());
        assertTrue(object.get("result").getAsJsonPrimitive().isString());
        return object;
    }

    private String result() throws IOException {
        return readReply().get("result").getAsString();
    }

    private int replySeq() throws IOException {
        return readReply().get("seq").getAsInt();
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

    private void openOk() throws IOException {
        writeRequest(openReq(1, 10L, 10L));
        bridge.tick(true);
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals(1, replySeq());
    }

    private void startSendPending(int requestSeq, int bytes, long aseq, long wseq)
            throws IOException {
        writeRequest(startReq(SESSION, requestSeq, true, bytes, aseq, wseq, now, 10L));
        bridge.tick(true);
        assertEquals("pending", result());
        assertEquals(requestSeq, replySeq());
    }

    private void startReceiveOk(int requestSeq, int bytes, long aseq, long wseq)
            throws IOException {
        writeRequest(startReq(SESSION, requestSeq, false, bytes, aseq, wseq, now, 10L));
        bridge.tick(true);
        assertEquals("ok", result());
        assertEquals(DirectFileBridge.PHASE_STARTING, bridge.snapshot().phase);
    }

    private static byte[] pattern(int bytes) {
        byte[] out = new byte[bytes];
        for (int i = 0; i < bytes; i++) {
            out[i] = (byte) (i % 251);
        }
        return out;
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

    private static String done(int bytes, String hash, String receipt) {
        return done(bytes, 123456789L, hash, receipt);
    }

    private static String done(int bytes, long elapsedNs, String hash, String receipt) {
        return "done " + bytes + " " + elapsedNs + " " + hash + " "
                + DirectFileProtocol.utf8Hex(receipt);
    }

    private static void writeSavedReceipt(File receiveDir, String receipt) throws Exception {
        File receipts = new File(receiveDir, "receipts");
        assertTrue(receipts.mkdirs());
        byte[] bytes = receipt.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Files.write(new File(receipts, sha256(bytes) + ".fsreceipt").toPath(), bytes);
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

    // ------------------------------------------------------------------ tests

    @Test public void sendFlowKeepsPendingUntilLocalApprovalThenVerifiesDone() throws Exception {
        openOk();
        assertEquals("open " + SESSION, commands.get(0));
        assertFalse("reply must not echo peer_pin", readReply().toString().contains(PEER_PIN));
        assertEquals(WifiDirectBridgeFiles.FILE_STATUS, "file-status.json");

        // Async open/status activity must preserve the pin response until start.
        advance(40L, 21L);
        writeRequest(renewReq(SESSION, 2, true, 1024, 16L, 16L, now, 5L));
        bridge.tick(true);
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals(2, replySeq());
        assertEquals("no native renew before native start", 0, countCommands("renew "));
        assertEquals(1, commands.size());
        advance(40L, 22L);
        statusResponse = "idle";
        bridge.tick(true); // no request: async refresh must not call status while OPENED
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals(0, countCommands("status "));

        advance(20L, 23L);
        startSendPending(3, 1024, 17L, 17L);
        assertFalse(Files.exists(DirectFileTestFiles.sendFile(filesDir, SESSION).toPath()));
        assertEquals(0, countCommands("start "));
        assertEquals(0, countCommands("status "));

        // Renew while pending keeps the exact pending response and nothing starts.
        advance(50L, 24L);
        long pendingRenewIssued = now;
        writeRequest(renewReq(SESSION, 4, true, 1024, 18L, 18L, now, 7L));
        bridge.tick(true);
        assertEquals("pending", result());
        assertEquals("no native renew before native start", 0, countCommands("renew "));
        assertEquals(0, countCommands("start "));
        // Repeated start while pending cannot bypass local approval.
        advance(10L, 25L);
        writeRequest(startReq(SESSION, 5, true, 1024, 19L, 19L, now, 8L));
        bridge.tick(true);
        assertEquals("pending", result());
        assertEquals(0, countCommands("start "));
        long lastGuardIssued = now;

        advance(100L, 26L);
        assertTrue(bridge.approvePending(true));
        assertEquals(DirectFileBridge.PHASE_STARTING, bridge.snapshot().phase);
        assertEquals("ok", bridge.snapshot().result);
        String start = commands.get(commands.size() - 1);
        File fixture = DirectFileTestFiles.sendFile(filesDir, SESSION);
        long expectedAge = 8L + (now - lastGuardIssued);
        String expectedStart = "start " + SESSION + " send " + LOCAL + " " + PEER + " 47800 "
                + PEER_PIN + " 1024 " + DirectFileProtocol.utf8Hex(fixture.getAbsolutePath())
                + " 19 19 " + expectedAge + " 11111";
        assertEquals(expectedStart, start);
        assertArrayEquals(pattern(1024), Files.readAllBytes(fixture.toPath()));
        assertEquals(expectedAge, 108L);

        // Next worker tick refreshes status asynchronously.
        statusResponse = "progress 512 1024";
        bridge.tick(true);
        assertEquals("progress 512 1024", result());
        assertEquals(DirectFileBridge.PHASE_TRANSFERRING, bridge.snapshot().phase);
        assertEquals(512L, bridge.snapshot().progressDone);
        assertEquals(1024L, bridge.snapshot().progressTotal);

        String hash = sha256(pattern(1024));
        timingResponse = "timing 400000000 500000000";
        statusResponse = done(1024, 600000000L, hash, RECEIPT);
        bridge.tick(true);
        assertEquals(statusResponse, result());
        assertEquals(DirectFileBridge.PHASE_DONE, bridge.snapshot().phase);
        assertTrue(bridge.snapshot().verified);
        assertEquals(hash, bridge.snapshot().sha256);
        assertEquals(RECEIPT, bridge.snapshot().receipt);
        assertEquals(1024L, bridge.snapshot().progressDone);
        assertEquals("sender never calls receiver timing", 0, countCommands("timing "));
        assertEquals(statusResponse, bridge.snapshot().verifiedResult);
        assertEquals(600000000L, bridge.snapshot().verifiedElapsedNs);
        assertEquals(0L, bridge.snapshot().timingPayloadNs);
        assertNull(bridge.snapshot().timingPayloadMbps);
        assertNull(bridge.snapshot().timingVerifiedMbps);
        assertFalse(new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.FILE_STATUS_TMP).exists());

        // Done is terminal: neither start nor renew may revive the session.
        advance(60L, 27L);
        int before = commands.size();
        feedback(renewReq(SESSION, 6, true, 1024, 20L, 20L, now, 5L));
        feedback(startReq(SESSION, 7, true, 1024, 21L, 21L, now, 5L));
        assertEquals(before, commands.size());
        assertEquals(statusResponse, result());

        // Close is allowed after completion and permanently retires the id.
        feedback(cleanupReq("close", 8));
        assertEquals("close " + SESSION, commands.get(commands.size() - 1));
        assertEquals("ok", result());
        assertEquals(DirectFileBridge.PHASE_CLOSED, bridge.snapshot().phase);
        feedback(openReq(9, 30L, 30L));
        assertEquals("ok", result());
        assertEquals(1, countCommands("open "));
    }

    @Test public void receiveFlowRequiresLocalStartAndSeparateOfferAcceptance() throws Exception {
        // The open request's send flag is not an activation.
        writeRequest(req(SESSION, 1, "open", false, LOCAL, PEER, 47800, "", 700,
                10L, 10L, now, 10L));
        bridge.tick(true);
        assertEquals("pin " + OPEN_PIN, result());

        advance(20L, 21L);
        startReceiveOk(2, 700, 11L, 11L);
        assertEquals(1, countCommands("start "));
        File receiveDir = DirectFileTestFiles.receiveDir(filesDir, SESSION);
        assertTrue(receiveDir.isDirectory());
        assertEquals(0, receiveDir.listFiles().length);
        String start = commands.get(commands.size() - 1);
        assertTrue(start.startsWith("start " + SESSION + " receive " + LOCAL + " " + PEER
                + " 47800 " + PEER_PIN + " 700 "
                + DirectFileProtocol.utf8Hex(receiveDir.getAbsolutePath()) + " 11 11 "));
        assertFalse(start.contains("accept"));

        // No acceptance can happen before an actual native offer, even locally.
        assertFalse(bridge.acceptOffer(true));
        assertEquals(0, countCommands("accept "));

        statusResponse = "listening";
        bridge.tick(true);
        assertEquals("listening", result());
        assertEquals(DirectFileBridge.PHASE_LISTENING, bridge.snapshot().phase);
        assertFalse(bridge.acceptOffer(true));

        // Native offer changes status asynchronously; remote traffic cannot accept.
        advance(30L, 23L);
        String offer = "offer " + DirectFileProtocol.utf8Hex("direct-test.bin") + " 700";
        statusResponse = offer;
        bridge.tick(true);
        assertEquals(offer, result());
        assertEquals(DirectFileBridge.PHASE_OFFER_WAITING, bridge.snapshot().phase);
        assertEquals("direct-test.bin", bridge.snapshot().offerName);
        assertEquals(0, countCommands("accept "));
        assertEquals(0, countCommands("decline "));
        // Remote renew while an offer waits still does not accept it.
        feedback(renewReq(SESSION, 3, false, 700, 12L, 12L, now, 5L));
        assertEquals("ok", result());
        bridge.tick(true);
        assertEquals(offer, result());
        assertEquals(0, countCommands("accept "));

        assertFalse("hidden UI gate must block approval", bridge.acceptOffer(false));
        assertEquals(0, countCommands("accept "));
        assertTrue(bridge.acceptOffer(true));
        assertEquals("accept " + SESSION, commands.get(commands.size() - 1));
        assertEquals(DirectFileBridge.PHASE_STARTING, bridge.snapshot().phase);

        statusResponse = "progress 350 700";
        bridge.tick(true);
        assertEquals("progress 350 700", result());
        assertEquals(350L, bridge.snapshot().progressDone);

        byte[] received = pattern(700);
        Files.write(new File(receiveDir, "direct-test.bin").toPath(), received);
        writeSavedReceipt(receiveDir, RECEIPT);
        String hash = sha256(received);
        statusResponse = done(700, hash, RECEIPT);
        bridge.tick(true);
        assertEquals(statusResponse, result());
        assertTrue(bridge.snapshot().verified);
        assertEquals(hash, bridge.snapshot().sha256);
        assertEquals(RECEIPT, bridge.snapshot().receipt);
        assertEquals("direct-test.bin", receiveDir.listFiles()[0].getName());
    }

    @Test public void localOfferDeclineUsesNativeDeclineOnlyAfterOffer() throws Exception {
        openOk();
        assertFalse(bridge.declineOffer(true));
        assertEquals(0, countCommands("decline "));
        advance(20L, 21L);
        startReceiveOk(2, 1024, 11L, 11L);
        assertFalse(bridge.declineOffer(true));
        assertFalse(bridge.declineOffer(true));
        advance(30L, 22L);
        statusResponse = "offer " + DirectFileProtocol.utf8Hex("direct-test.bin") + " 1024";
        bridge.tick(true);
        assertEquals(DirectFileBridge.PHASE_OFFER_WAITING, bridge.snapshot().phase);
        assertTrue(bridge.declineOffer(true));
        assertTrue(bridge.publishIfDirty());
        assertEquals("decline " + SESSION, commands.get(commands.size() - 1));
        assertEquals(DirectFileBridge.PHASE_CANCELLED, bridge.snapshot().phase);
        assertEquals("ok", result());
        assertFalse(bridge.acceptOffer(true));
        assertEquals(0, countCommands("accept "));
    }

    private String badStart(int seq, int bytes, long aseq, long wseq, long issued, long age) {
        return req(SESSION, seq, "start", true, LOCAL, PEER, 47800, PEER_PIN, bytes,
                aseq, wseq, issued, age);
    }

    @Test public void activationRejectsStaleMonitorSequencesAgeAndWrongBridge() throws Exception {
        openOk();
        advance(20L, 50L);
        long beforeCommands = commands.size();
        // Monitor sequence below android_seq.
        feedback(badStart(2, 1024, 51L, 11L, now, 10L));
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals(1, replySeq());
        // Prior age already 500 ms.
        feedback(badStart(2, 1024, 12L, 11L, now, 500L));
        assertEquals("pin " + OPEN_PIN, result());
        // Future issued_ms cannot shrink the effective age.
        feedback(badStart(2, 1024, 12L, 11L, now + 1L, 0L));
        assertEquals("pin " + OPEN_PIN, result());
        // Both activation sequences must advance.
        feedback(badStart(2, 1024, 10L, 11L, now, 10L));
        feedback(badStart(2, 1024, 11L, 10L, now, 10L));
        // Request seq replay.
        feedback(badStart(1, 1024, 12L, 11L, now, 10L));
        assertEquals("rejected starts make no native call", beforeCommands, commands.size());
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals(1, replySeq());

        // Effective age: 450 + 60 elapsed = 510 and 440 + 60 = 500 are rejected.
        long issued = now;
        advance(60L, 51L);
        feedback(badStart(2, 1024, 12L, 11L, issued, 450L));
        assertEquals("pin " + OPEN_PIN, result());
        feedback(badStart(2, 1024, 12L, 11L, issued, 440L));
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals(beforeCommands, commands.size());
        // 439 + 60 = 499 is under the strict bound and reaches pending.
        feedback(badStart(2, 1024, 12L, 11L, issued, 439L));
        assertEquals("pending", result());
        assertEquals(2, replySeq());
        assertEquals(0, countCommands("start "));

        // Losing the monitor guard cancels even an opened session; a queued
        // start request is still rejected and never reaches native.
        setUp();
        openOk();
        advance(20L, 51L);
        monitorHealthy = false;
        feedback(startReq(SESSION, 2, true, 1024, 11L, 11L, now, 10L));
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));
        assertEquals("error guard_lost", result());
        assertEquals(0, countCommands("start "));
        feedback(startReq(SESSION, 3, true, 1024, 12L, 12L, now, 10L));
        assertEquals(0, countCommands("start "));
        assertEquals("error guard_lost", result());

        // Each ownership/bridge guard mismatch cancels with ownership_lost.
        assertBridgeGuardRejects(0);
        assertBridgeGuardRejects(1);
        assertBridgeGuardRejects(2);
        assertBridgeGuardRejects(3);
        assertBridgeGuardRejects(4);
    }

    private void assertBridgeGuardRejects(int kind) throws Exception {
        setUp();
        openOk();
        advance(20L, 51L);
        switch (kind) {
            case 0: bridgeSession = SESSION2; break;
            case 1: bridgeGroup = false; break;
            case 2: bridgeAlive = false; break;
            case 3: bridgePeer = "192.168.49.9"; break;
            default: bridgeLocal = "192.168.49.8"; break;
        }
        feedback(startReq(SESSION, 2, true, 1024, 11L, 11L, now, 10L));
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));
        assertEquals("error ownership_lost", result());
        assertEquals(0, countCommands("start "));
        feedback(startReq(SESSION, 3, true, 1024, 12L, 12L, now, 10L));
        assertEquals(0, countCommands("start "));
        assertEquals("error ownership_lost", result());
    }

    @Test public void effectiveRequestAgeAddsElapsedBeforeNativeRenewAndRejectsAt500()
            throws Exception {
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(80L, 22L);
        assertTrue(bridge.approvePending(true));
        statusResponse = "listening";
        bridge.tick(true);

        advance(20L, 23L);
        long issued = now;
        // 30 prior + 70 elapsed before tick = 100 in native renew.
        advance(70L, 24L);
        feedback(renewReq(SESSION, 3, true, 1024, 12L, 12L, issued, 30L));
        assertEquals("ok", result());
        assertEquals("renew " + SESSION + " 12 12 100 11111",
                commands.get(commands.size() - 1));
        // The request handler wrote raw 'ok'; the next worker tick is the async update.
        bridge.tick(true);
        assertEquals("listening", result());

        advance(20L, 25L);
        issued = now;
        advance(60L, 26L);
        feedback(renewReq(SESSION, 4, true, 1024, 13L, 13L, issued, 440L));
        assertEquals("listening", result());
        assertEquals(1, countCommands("renew "));
    }

    @Test public void pendingApprovalExpiresWithoutStartThenCancels() throws Exception {
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(600L, 22L);
        assertFalse(bridge.approvePending(true));
        assertEquals(0, countCommands("start "));
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
        assertTrue(bridge.publishIfDirty());
        assertEquals("error approval_expired", result());
        // Retired: a fresh start cannot revive it.
        advance(20L, 23L);
        int before = commands.size();
        feedback(startReq(SESSION, 3, true, 1024, 12L, 12L, now, 10L));
        assertEquals(before, commands.size());
        assertEquals("error approval_expired", result());
    }

    @Test public void serviceActiveTickContinuesWhileUiHiddenButApprovalNeedsVisibleUi() throws Exception {
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertFalse("hidden UI cannot confirm a pending send", bridge.approvePending(false));
        assertEquals(DirectFileBridge.PHASE_SEND_PENDING, bridge.snapshot().phase);
        assertTrue(bridge.approvePending(true));
        bridge.publishIfDirty();
        // Activity may now be paused/background: the service-active worker
        // tick keeps refreshing the native session without UI focus.
        statusResponse = "progress 10 1024";
        bridge.tick(true);
        assertEquals(DirectFileBridge.PHASE_TRANSFERRING, bridge.snapshot().phase);
        assertEquals("progress 10 1024", result());
        // Hidden UI cannot accept/decline offers even while service is active.
        assertFalse(bridge.acceptOffer(false));
        assertFalse(bridge.declineOffer(false));
        // Service inactive/stopped evidence fails closed immediately.
        bridge.tick(false);
        assertEquals(DirectFileBridge.PHASE_CANCELLED, bridge.snapshot().phase);
        assertEquals("error paused", result());
    }

    @Test public void pauseCancelsActiveNativeSessionAndBlocksLocalApproval() throws Exception {
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        bridge.publishIfDirty();
        bridge.tick(false); // service inactive/stopped: cancellation uses worker path
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));
        assertEquals(DirectFileBridge.PHASE_CANCELLED, bridge.snapshot().phase);
        assertEquals("error paused", result());
        assertFalse(bridge.approvePending(true));
        assertFalse(bridge.acceptOffer(true));
        // No async native status or new start after pause cancellation.
        int before = commands.size();
        bridge.tick(true);
        assertEquals(before, commands.size());
        assertEquals("error paused", result());
    }

    @Test public void monitorAndOwnershipLossCancelImmediatelyAndRetire() throws Exception {
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        bridge.publishIfDirty();
        // Monitor becomes stale (500 ms sample age): guard loss on next tick.
        monitorSampled = now - 500L;
        bridge.tick(true);
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
        assertEquals("error guard_lost", result());
        int before = commands.size();
        feedback(renewReq(SESSION, 3, true, 1024, 12L, 12L, now, 5L));
        assertEquals(before, commands.size());
        assertEquals("error guard_lost", result());

        // New controller/session: ownership loss via group_member=false.
        setUp();
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        bridgeGroup = false;
        bridge.tick(true);
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));
        assertEquals("error ownership_lost", result());
        assertTrue(bridge.snapshot().phase.equals(DirectFileBridge.PHASE_ERROR));

        // An active receive listener is also cancelled when the core heartbeat/session dies.
        setUp();
        openOk();
        advance(20L, 21L);
        startReceiveOk(2, 1024, 11L, 11L);
        bridgeAlive = false;
        bridge.tick(true);
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));
        assertEquals("error ownership_lost", result());
        assertFalse(bridge.acceptOffer(true));
    }

    @Test public void closeRetiresSessionButNewCoreSessionCanOpen() throws Exception {
        openOk();
        advance(20L, 21L);
        feedback(cleanupReq("close", 2));
        assertEquals("close " + SESSION, commands.get(commands.size() - 1));
        assertEquals("ok", result());
        assertEquals(2, replySeq());
        assertEquals(DirectFileBridge.PHASE_CLOSED, bridge.snapshot().phase);

        int before = commands.size();
        advance(20L, 22L);
        feedback(openReq(3, 30L, 30L));
        feedback(startReq(SESSION, 4, true, 1024, 31L, 31L, now, 5L));
        feedback(renewReq(SESSION, 5, true, 1024, 32L, 32L, now, 5L));
        assertEquals("closed session cannot revive", before, commands.size());
        assertEquals("ok", result());

        // Only a new core session id (different from every retired id) may open.
        bridgeSession = SESSION2;
        advance(20L, 50L);
        String newOpen = req(SESSION2, 1, "open", true, LOCAL, PEER, 47800, "", 1024,
                40L, 40L, now, 5L);
        feedback(newOpen);
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals("open " + SESSION2, commands.get(commands.size() - 1));
        assertEquals(DirectFileBridge.PHASE_OPENED, bridge.snapshot().phase);
    }

    @Test public void verificationFailureNeverReportsDone() throws Exception {
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        byte[] bytes = pattern(1024);
        String hash = sha256(bytes);
        // Wrong native SHA-256: bytes exist but hash differs.
        String wrong = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        statusResponse = done(1024, wrong, RECEIPT);
        bridge.tick(true);
        assertEquals("error verify_failed", result());
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
        assertFalse(bridge.snapshot().verified);
        assertNull(bridge.snapshot().receipt);
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));

        // Received folder with the wrong content also fails verification.
        setUp();
        openOk();
        advance(20L, 21L);
        startReceiveOk(2, 700, 11L, 11L);
        advance(50L, 22L);
        statusResponse = "offer " + DirectFileProtocol.utf8Hex("direct-test.bin") + " 700";
        bridge.tick(true);
        assertTrue(bridge.acceptOffer(true));
        File received = new File(DirectFileTestFiles.receiveDir(filesDir, SESSION), "direct-test.bin");
        byte[] corrupt = pattern(700);
        corrupt[0] ^= 1;
        Files.write(received.toPath(), corrupt);
        timingResponse = "timing 500000000 800000000";
        statusResponse = done(700, 900000000L, sha256(pattern(700)), RECEIPT);
        bridge.tick(true);
        assertEquals("error verify_failed", result());
        assertFalse(bridge.snapshot().verified);
        assertEquals("timing is called only after independent verification", 0,
                countCommands("timing "));
        assertEquals(0L, bridge.snapshot().timingPayloadNs);
        assertNull(bridge.snapshot().timingPayloadMbps);
        // Missing file also fails.
        setUp();
        openOk();
        advance(20L, 21L);
        startReceiveOk(2, 700, 11L, 11L);
        advance(50L, 22L);
        statusResponse = "offer " + DirectFileProtocol.utf8Hex("direct-test.bin") + " 700";
        bridge.tick(true);
        assertTrue(bridge.acceptOffer(true));
        statusResponse = done(700, sha256(pattern(700)), RECEIPT);
        bridge.tick(true);
        assertEquals("error verify_failed", result());
    }

    @Test public void receiveFolderMustBePrivateAndEmptyAndOfferSizeMustMatch() throws Exception {
        openOk();
        advance(20L, 21L);
        File receiveDir = DirectFileTestFiles.receiveDir(filesDir, SESSION);
        assertTrue(receiveDir.mkdirs());
        Files.write(new File(receiveDir, "existing.txt").toPath(), new byte[] {1});
        feedback(startReq(SESSION, 2, false, 700, 11L, 11L, now, 10L));
        assertEquals(0, countCommands("start "));
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));
        assertEquals("error receive_dir_not_empty", result());
        assertTrue(new File(receiveDir, "existing.txt").isFile());

        // Mismatched offer size is rejected automatically, never accepted.
        setUp();
        openOk();
        advance(20L, 21L);
        startReceiveOk(2, 700, 11L, 11L);
        advance(50L, 22L);
        statusResponse = "offer " + DirectFileProtocol.utf8Hex("big.bin") + " 701";
        bridge.tick(true);
        assertEquals("error offer_size_mismatch", result());
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
        assertEquals(0, countCommands("accept "));
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));
    }

    @Test public void otherFileNamesNeverReachLocalApproval() throws Exception {
        openOk();
        advance(20L, 21L);
        startReceiveOk(2, 700, 11L, 11L);
        advance(50L, 22L);
        statusResponse = "offer " + DirectFileProtocol.utf8Hex("other.bin") + " 700";
        bridge.tick(true);
        assertEquals("error offer_name_mismatch", result());
        assertEquals(0, countCommands("accept "));
    }

    @Test public void nativeErrorsInvalidRepliesAndExceptionsFailClosed() throws Exception {
        // Invalid open response is never surfaced raw and retires the session.
        openResponse = "pin short";
        writeRequest(openReq(1, 10L, 10L));
        bridge.tick(true);
        assertEquals("error native_response", result());
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
        feedback(openReq(2, 11L, 11L));
        assertEquals("error native_response", result());
        assertEquals(1, countCommands("open "));

        // Native start error is preserved raw and retired.
        setUp();
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        startResponse = "error busy";
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        bridge.publishIfDirty();
        assertEquals("error busy", result());
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
        assertFalse(bridge.approvePending(true));

        // Invalid status line triggers cancel and fixed error, never raw text.
        setUp();
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        statusResponse = "done forged\n";
        bridge.tick(true);
        assertEquals("error native_response", result());
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 1));

        // idle after a successful start is not accepted as active/completion.
        setUp();
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        statusResponse = "idle";
        bridge.tick(true);
        assertEquals("error native_idle", result());

        // Missing native or thrown JNI error fails closed with no crash.
        setUp();
        nativeThrows = true;
        writeRequest(openReq(1, 10L, 10L));
        bridge.tick(true);
        assertEquals("error native_unavailable", result());
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
    }

    @Test public void inboxIsConsumedAtomicallyAndMalformedInputNeverCallsNative() throws Exception {
        // Stale reply from a prior run is removed by the worker initializer.
        WifiDirectBridgeFiles.ensureDir(filesDir);
        File stale = new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.FILE_STATUS);
        Files.write(stale.toPath(), "{\"stale\":true}".getBytes(
                java.nio.charset.StandardCharsets.UTF_8));
        bridge.clearStaleReply();
        assertFalse(stale.exists());

        // Malformed JSON and syntactically valid but unopened commands are consumed
        // without invoking native or fabricating a reply.
        writeRequest("{not json}");
        bridge.tick(true);
        assertFalse(stale.exists());
        assertEquals(0, commands.size());
        assertFalse(new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.FILE_REQUEST).exists());
        assertFalse(new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.FILE_CLAIMED).exists());

        writeRequest(startReq(SESSION, 1, true, 1024, 10L, 10L, now, 5L));
        bridge.tick(true);
        assertFalse(stale.exists());
        assertEquals(0, commands.size());

        // A valid request is claimed and answered; no temp/claim artifacts remain.
        openOk();
        assertFalse(new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.FILE_REQUEST).exists());
        assertFalse(new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.FILE_CLAIMED).exists());
        assertFalse(new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.FILE_STATUS_TMP).exists());
        assertEquals(SESSION, readReply().get("session").getAsString());
        assertEquals(1, replySeq());

        // An open request carrying malformed extra keys is rejected fail-closed.
        advance(20L, 21L);
        String extra = openReq(2, 11L, 11L).replace("}", ",\"x\":1}");
        feedback(extra);
        assertEquals(1, countCommands("open "));
        assertEquals("pin " + OPEN_PIN, result());
    }

    @Test public void closeWhileActiveCancelsNativeWorkerBeforeClose() throws Exception {
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        statusResponse = "progress 10 1024";
        bridge.tick(true);
        feedback(cleanupReq("close", 3));
        assertEquals("close " + SESSION, commands.get(commands.size() - 1));
        assertEquals("cancel " + SESSION, commands.get(commands.size() - 2));
        assertEquals("ok", result());
        assertEquals(DirectFileBridge.PHASE_CLOSED, bridge.snapshot().phase);
    }

    @Test public void newSessionAfterDoneReleasesPreviousNativeSessionFirst() throws Exception {
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        String hash = sha256(pattern(1024));
        statusResponse = done(1024, hash, RECEIPT);
        bridge.tick(true);
        assertEquals(DirectFileBridge.PHASE_DONE, bridge.snapshot().phase);
        bridgeSession = SESSION2;
        advance(20L, 50L);
        feedback(req(SESSION2, 1, "open", true, LOCAL, PEER, 47800, "", 1024,
                40L, 40L, now, 10L));
        assertEquals("pin " + OPEN_PIN, result());
        assertEquals("open " + SESSION2, commands.get(commands.size() - 1));
        assertEquals("close " + SESSION, commands.get(commands.size() - 2));
        assertEquals(DirectFileBridge.PHASE_OPENED, bridge.snapshot().phase);
    }

    @Test public void activityDestroyCancelsAndClosesCurrentNativeSession() throws Exception {
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        bridge.releaseAfterDestroy();
        assertEquals("close " + SESSION, commands.get(commands.size() - 1));
        assertTrue(countCommands("cancel ") >= 1);
        assertFalse(bridge.hasLiveSession());
        assertTrue(bridge.publishIfDirty() || result().equals("error paused"));
        assertEquals("error paused", result());
        // A DONE session also releases native state without erasing verified done.
        setUp();
        openOk();
        advance(20L, 21L);
        startSendPending(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertTrue(bridge.approvePending(true));
        String hash = sha256(pattern(1024));
        String doneReply = done(1024, hash, RECEIPT);
        statusResponse = doneReply;
        bridge.tick(true);
        bridge.releaseAfterDestroy();
        assertEquals("close " + SESSION, commands.get(commands.size() - 1));
        assertEquals(doneReply, result());
        assertEquals(DirectFileBridge.PHASE_DONE, bridge.snapshot().phase);
        assertTrue(bridge.snapshot().verified);
    }

    private String finishReceiverWithTiming(int bytes, long overallNs, String timing)
            throws Exception {
        openOk();
        advance(20L, 21L);
        startReceiveOk(2, bytes, 11L, 11L);
        statusResponse = "offer " + DirectFileProtocol.utf8Hex(DirectFileTestFiles.SEND_NAME)
                + " " + bytes;
        bridge.tick(true);
        assertEquals(DirectFileBridge.PHASE_OFFER_WAITING, bridge.snapshot().phase);
        assertTrue(bridge.acceptOffer(true));
        byte[] received = pattern(bytes);
        Files.write(new File(DirectFileTestFiles.receiveDir(filesDir, SESSION),
                DirectFileTestFiles.SEND_NAME).toPath(), received);
        timingResponse = timing;
        statusResponse = done(bytes, overallNs, sha256(received), RECEIPT);
        bridge.tick(true);
        return statusResponse;
    }

    @Test public void receiverTimingIsValidatedAndRetainedAfterExactOkClose() throws Exception {
        int bytes = 1_000_000;
        long overallNs = 900_000_000L;
        String doneReply = finishReceiverWithTiming(bytes, overallNs,
                "timing 500000000 800000000");
        assertEquals(doneReply, result());
        DirectFileBridge.Snapshot done = bridge.snapshot();
        assertTrue(done.verified);
        assertEquals(doneReply, done.verifiedResult);
        assertEquals(overallNs, done.verifiedElapsedNs);
        assertEquals(500_000_000L, done.timingPayloadNs);
        assertEquals(800_000_000L, done.timingVerifiedNs);
        assertEquals("2", done.timingPayloadMbps); // 1,000,000 bytes / 0.5 s
        assertEquals("1.25", done.timingVerifiedMbps); // 1,000,000 bytes / 0.8 s
        assertEquals("timing " + SESSION, commands.get(commands.size() - 1));
        assertEquals(1, countCommands("timing "));

        // Close is handled after timing; IPC reply is exactly ok while the
        // verified done result and short-test stats stay retained in memory.
        advance(20L, 22L);
        feedback(cleanupReq("close", 3));
        assertEquals("ok", result());
        assertEquals(3, replySeq());
        assertEquals("{\"session\":\"" + SESSION
                + "\",\"seq\":3,\"result\":\"ok\"}", readReply().toString());
        DirectFileBridge.Snapshot closed = bridge.snapshot();
        assertEquals(DirectFileBridge.PHASE_CLOSED, closed.phase);
        assertEquals("ok", closed.result);
        assertTrue(closed.verified);
        assertEquals(doneReply, closed.verifiedResult);
        assertEquals(closed.sha256, done.sha256);
        assertEquals(RECEIPT, closed.receipt);
        assertEquals(overallNs, closed.verifiedElapsedNs);
        assertEquals(500_000_000L, closed.timingPayloadNs);
        assertEquals(800_000_000L, closed.timingVerifiedNs);
        assertEquals("2", closed.timingPayloadMbps);
        assertEquals("1.25", closed.timingVerifiedMbps);
        int timingIndex = commands.indexOf("timing " + SESSION);
        int closeIndex = commands.indexOf("close " + SESSION);
        assertTrue(timingIndex > 0 && timingIndex < closeIndex);
        assertEquals(closeIndex, commands.size() - 1);
    }

    @Test public void oldOrInvalidTimingLeavesVerifiedReceiverUnchangedWithNoTiming()
            throws Exception {
        String[] unsupported = {
                "error invalid", // old JNI/native without timing command
                "error state",
                null, // absent reply
                "",
                "ok",
                "timing 0 800000000",
                "timing 500000000 0",
                "timing 900000001 900000000",
                "timing 500000000 900000001",
                "timing 800000000 500000000", // verification earlier than payload
                "timing 0500000000 800000000", // non-canonical decimal
                "timing 500000000",
                "timing 500000000 800000000 1",
                "timing -1 800000000"
        };
        int timingCalls = 0;
        for (String timing : unsupported) {
            setUp();
            String doneReply = finishReceiverWithTiming(700, 900_000_000L, timing);
            timingCalls++;
            DirectFileBridge.Snapshot snapshot = bridge.snapshot();
            assertTrue("verified must stay true for " + timing, snapshot.verified);
            assertEquals(doneReply, snapshot.result);
            assertEquals(doneReply, snapshot.verifiedResult);
            assertEquals(900_000_000L, snapshot.verifiedElapsedNs);
            assertEquals(sha256(pattern(700)), snapshot.sha256);
            assertEquals(RECEIPT, snapshot.receipt);
            assertEquals("no timing for " + timing, 0L, snapshot.timingPayloadNs);
            assertEquals(0L, snapshot.timingVerifiedNs);
            assertNull(snapshot.timingPayloadMbps);
            assertNull(snapshot.timingVerifiedMbps);
            assertEquals(timingCalls, countCommands("timing "));

            advance(20L, 22L);
            feedback(cleanupReq("close", 3));
            assertEquals("ok", result());
            DirectFileBridge.Snapshot closed = bridge.snapshot();
            assertTrue(closed.verified);
            assertEquals(doneReply, closed.verifiedResult);
            assertEquals(0L, closed.timingPayloadNs);
            assertNull(closed.timingPayloadMbps);
            assertNull(closed.timingVerifiedMbps);
        }
    }

    @Test public void decimalMegabytesPerSecondUsesDecimalMegabytes() {
        assertEquals("2", DirectFileBridge.formatDecimalMbps(1_000_000L, 500_000_000L));
        assertEquals("1.25", DirectFileBridge.formatDecimalMbps(1_000_000L, 800_000_000L));
        assertEquals("100", DirectFileBridge.formatDecimalMbps(10_000_000L, 100_000_000L));
        assertEquals("0.002048", DirectFileBridge.formatDecimalMbps(1024L, 500_000_000L));
        assertNull(DirectFileBridge.formatDecimalMbps(0L, 1L));
        assertNull(DirectFileBridge.formatDecimalMbps(1L, 0L));
    }

    @Test public void renewNativeErrorRetiresSessionAndNoRevival() throws Exception {
        openOk();
        advance(20L, 21L);
        startReceiveOk(2, 1024, 11L, 11L);
        advance(50L, 22L);
        assertEquals("ok", result());
        statusResponse = "listening";
        bridge.tick(true);
        advance(20L, 23L);
        renewResponse = "error stale";
        feedback(renewReq(SESSION, 3, false, 1024, 12L, 12L, now, 5L));
        assertEquals("error stale", result());
        assertEquals(DirectFileBridge.PHASE_ERROR, bridge.snapshot().phase);
        int before = commands.size();
        advance(20L, 24L);
        feedback(renewReq(SESSION, 4, false, 1024, 13L, 13L, now, 5L));
        assertEquals(before, commands.size());
        assertEquals("error stale", result());
    }
}
