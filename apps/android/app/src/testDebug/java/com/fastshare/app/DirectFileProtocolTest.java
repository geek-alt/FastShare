package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public final class DirectFileProtocolTest {
    private static final String SESSION = "0123456789abcdef0123456789abcdef";
    private static final String PIN = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String HASH = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    static String request(String session, int seq, String op, boolean send, String localIp,
            String peerIp, int port, String pin, int bytes, long androidSeq, long windowsSeq,
            long issued, long age, String flags) {
        return "{\"session\":\"" + session + "\",\"seq\":" + seq + ",\"op\":\"" + op
                + "\",\"send\":" + send + ",\"local_ip\":\"" + localIp
                + "\",\"peer_ip\":\"" + peerIp + "\",\"port\":" + port
                + ",\"peer_pin\":\"" + pin + "\",\"bytes\":" + bytes
                + ",\"android_seq\":" + androidSeq + ",\"windows_seq\":" + windowsSeq
                + ",\"issued_ms\":" + issued + ",\"age_ms\":" + age + ",\"flags\":\""
                + flags + "\"}";
    }

    @Test public void largePayloadRequiresSelection() {
        String generated = openRequest().replace("\"bytes\":1024", "\"bytes\":100000000000");
        String selected = generated.replace("}", ",\"name_hex\":\"612e6d6b76\",\"sha256\":\"" + HASH + "\"}");
        assertEquals(100_000_000_000L, DirectFileProtocol.parseRequest(selected).bytes);
        assertNull(DirectFileProtocol.parseRequest(selected.replace("100000000000", "100000000001")));
        assertEquals(2_147_483_648L, DirectFileProtocol.parseRequest(selected.replace("100000000000", "2147483648")).bytes);
        assertNull(DirectFileProtocol.parseRequest(generated.replace("true", "false")));
        assertNotNull(DirectFileProtocol.parseRequest(selected.replace("true", "false")));
    }

    private static String openRequest() {
        return request(SESSION, 1, "open", true, "192.168.49.1", "192.168.49.2", 47800,
                "", 1024, 10, 10, 1000, 20, "11111");
    }

    @Test public void parsesAllExactOperationsAndTypes() {
        for (String op : new String[] {"open", "start", "renew", "cancel", "close"}) {
            String pin = "open".equals(op) ? "" : PIN;
            boolean send = !"close".equals(op);
            DirectFileProtocol.Request parsed = DirectFileProtocol.parseRequest(request(SESSION,
                    7, op, send, "192.168.49.1", "192.168.49.2", 65535, pin, 10_000_000,
                    123456789L, 987654321L, 9999999999L, 499L, "11111"));
            assertNotNull(op, parsed);
            assertEquals(op, parsed.op);
            assertEquals(send, parsed.send);
            assertEquals(7, parsed.seq);
            assertEquals(10_000_000, parsed.bytes);
            assertEquals(123456789L, parsed.androidSeq);
            assertEquals(987654321L, parsed.windowsSeq);
            assertEquals("11111", parsed.flags);
        }
    }

    @Test public void rejectsExtraMissingWrongTypeAndRanges() {
        String valid = openRequest();
        assertNotNull(DirectFileProtocol.parseRequest(valid));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("}",
                ",\"extra\":1}")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace(",\"flags\":\"11111\"", "")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"send\":true", "\"send\":1")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"seq\":1", "\"seq\":0")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"seq\":1", "\"seq\":2147483648")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"bytes\":1024", "\"bytes\":0")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"bytes\":1024", "\"bytes\":10000001")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"port\":47800", "\"port\":0")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"port\":47800", "\"port\":65536")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"android_seq\":10", "\"android_seq\":0")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"windows_seq\":10", "\"windows_seq\":-1")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"issued_ms\":1000", "\"issued_ms\":-1")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"age_ms\":20", "\"age_ms\":-1")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("11111", "11110")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"op\":\"open\"", "\"op\":\"status\"")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"op\":\"open\"", "\"op\":\"accept\"")));
    }

    @Test public void enforcesCanonicalIpAndPinRules() {
        String valid = openRequest();
        assertNull(DirectFileProtocol.parseRequest(valid.replace("192.168.49.1", "192.168.049.1")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("192.168.49.1", "192.168.49.256")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("192.168.49.1", "192.168.49")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("192.168.49.1", "192.168.49.2")));
        assertNull(DirectFileProtocol.parseRequest(valid.replace("\"peer_pin\":\"\"", "\"peer_pin\":\"x\"")));
        String start = request(SESSION, 2, "start", true, "192.168.49.1", "192.168.49.2",
                47800, PIN, 1024, 11, 11, 1000, 20, "11111");
        assertNotNull(DirectFileProtocol.parseRequest(start));
        assertNull(DirectFileProtocol.parseRequest(start.replace(PIN, "")));
        assertNull(DirectFileProtocol.parseRequest(start.replace(PIN, PIN.toUpperCase())));
        assertNull(DirectFileProtocol.parseRequest(start.replace(PIN, PIN.substring(1))));
        // Cleanup may precede the peer pin exchange; renew still requires it.
        for (String op : new String[] {"renew", "cancel", "close"}) {
            String json = request(SESSION, 2, op, true, "192.168.49.1", "192.168.49.2",
                    47800, PIN, 1024, 11, 11, 1000, 20, "11111");
            assertNotNull(op, DirectFileProtocol.parseRequest(json));
            if ("renew".equals(op)) {
                assertNull(op, DirectFileProtocol.parseRequest(json.replace(PIN, "")));
            } else {
                assertNotNull(op, DirectFileProtocol.parseRequest(json.replace(PIN, "")));
                assertNull(op, DirectFileProtocol.parseRequest(json.replace(PIN, "bad")));
            }
        }
    }

    @Test public void responseHasExactlyThreeKeysAndRawResult() {
        String json = DirectFileProtocol.responseJson(SESSION, 42, "progress 10 20");
        assertEquals("{\"session\":\"" + SESSION + "\",\"seq\":42,\"result\":\"progress 10 20\"}",
                json);
        assertTrue(DirectFileProtocol.isRawResult("idle"));
        assertTrue(DirectFileProtocol.isRawResult("starting"));
        assertTrue(DirectFileProtocol.isRawResult("listening"));
        assertTrue(DirectFileProtocol.isRawResult("offer 666f6f2e747874 1024"));
        assertTrue(DirectFileProtocol.isRawResult("progress 0 1024"));
        assertTrue(DirectFileProtocol.isRawResult("done 1024 1234 " + HASH + " 7b7d"));
        assertTrue(DirectFileProtocol.isRawResult("error busy"));
        assertTrue(DirectFileProtocol.isRawResult("ok"));
        assertTrue(DirectFileProtocol.isRawResult("pin " + PIN));
    }

    @Test public void parsesNativeStatusesStrictly() {
        DirectFileProtocol.Status offer = DirectFileProtocol.parseStatus("offer 666f6f2e747874 1024");
        assertNotNull(offer);
        assertEquals("offer", offer.kind);
        assertEquals("foo.txt", offer.offerName);
        assertEquals(1024L, offer.total);
        DirectFileProtocol.Status progress = DirectFileProtocol.parseStatus("progress 25 1024");
        assertNotNull(progress);
        assertEquals(25L, progress.done);
        assertEquals(1024L, progress.total);
        DirectFileProtocol.Status done = DirectFileProtocol.parseStatus(
                "done 1024 999 " + HASH + " " + DirectFileProtocol.utf8Hex("receipt-ok"));
        assertNotNull(done);
        assertEquals("done", done.kind);
        assertEquals("receipt-ok", done.receipt);
        assertEquals(HASH, done.sha256);
        assertNull(DirectFileProtocol.parseStatus("done 1024 999 " + HASH + " zz"));
        assertNull(DirectFileProtocol.parseStatus("progress 1025 1024"));
        assertNull(DirectFileProtocol.parseStatus("offer ff 10"));
        assertNull(DirectFileProtocol.parseStatus("offer 666f6f2e747874 0"));
        assertNull(DirectFileProtocol.parseStatus("error bad/code"));
        assertNull(DirectFileProtocol.parseStatus("error bad code"));
        assertNull(DirectFileProtocol.parseStatus("done 0 1 " + HASH + " 7b7d"));
        assertNull(DirectFileProtocol.parseStatus("idle\n"));
        assertNull(DirectFileProtocol.parseStatus("pin " + PIN));
    }

    @Test public void hexEncodingIsLowercaseUtf8() {
        assertEquals("666f6f2e747874", DirectFileProtocol.utf8Hex("foo.txt"));
        assertEquals("foo.txt", DirectFileProtocol.decodeUtf8Hex("666f6f2e747874"));
        assertNull(DirectFileProtocol.decodeUtf8Hex("ff"));
        assertEquals("A", DirectFileProtocol.decodeUtf8Hex("41"));
        assertNull(DirectFileProtocol.decodeUtf8Hex(""));
        assertFalse(DirectFileProtocol.isPinResponse("pin " + PIN.toUpperCase()));
        assertTrue(DirectFileProtocol.isPinResponse("pin " + PIN));
    }

    @Test public void parsesOptionalReceiverTimingStrictly() {
        DirectFileProtocol.Timing valid = DirectFileProtocol.parseTiming(
                "timing 500000000 800000000", 900_000_000L);
        assertNotNull(valid);
        assertEquals(500_000_000L, valid.payloadNs);
        assertEquals(800_000_000L, valid.verifiedNs);
        assertNotNull(DirectFileProtocol.parseTiming("timing 900 900", 900L));
        String[] invalid = {
                null, "", "ok", "error invalid", "error state", "timing",
                "timing 0 800", "timing 500 0", "timing -1 800", "timing 500 -1",
                "timing 500 800 1", "timing  500 800", "timing 500 800 ",
                "timing 0500 800", "timing 500 0800", "timing 500", "timing +500 800",
                "timing 800 500", "timing 901 900", "timing 500 901",
                "timing 500 800\n", "timing 50000000000000000000 50000000000000000000"
        };
        for (String raw : invalid) {
            assertNull("must reject " + raw,
                    DirectFileProtocol.parseTiming(raw, 900L));
        }
        assertNull(DirectFileProtocol.parseTiming("timing 500 800", 0L));
        assertNull(DirectFileProtocol.parseTiming("timing 500 800", -1L));
    }
}
