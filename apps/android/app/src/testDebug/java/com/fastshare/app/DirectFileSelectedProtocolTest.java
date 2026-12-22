package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public final class DirectFileSelectedProtocolTest {
    private static final String SESSION = "0123456789abcdef0123456789abcdef";
    private static final String PIN = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String HASH = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String NAME = "Field Notes 2026.txt";
    private static final String NAME_HEX = DirectFileProtocol.utf8Hex(NAME);

    private static String selectedRequest(String op, boolean send, String nameHex, String sha) {
        String base = DirectFileProtocolTest.request(SESSION, 7, op, send,
                "192.168.49.1", "192.168.49.2", 47800, "open".equals(op) ? "" : PIN,
                1024, 123L, 456L, 1000L, 20L, "11111");
        StringBuilder out = new StringBuilder(base);
        out.setLength(out.length() - 1); // drop closing brace
        if (nameHex != null) {
            out.append(",\"name_hex\":\"").append(nameHex).append("\"");
        }
        if (sha != null) {
            out.append(",\"sha256\":\"").append(sha).append("\"");
        }
        return out.append("}").toString();
    }

    @Test public void parsesSelectedRequestsForEveryOperation() {
        for (String op : new String[] {"open", "start", "renew", "cancel", "close"}) {
            boolean send = !"close".equals(op);
            DirectFileProtocol.Request parsed = DirectFileProtocol.parseRequest(
                    selectedRequest(op, send, NAME_HEX, HASH));
            assertNotNull(op, parsed);
            assertTrue(parsed.selected());
            assertEquals(NAME, parsed.selectedName());
            assertEquals(NAME_HEX, parsed.nameHex);
            assertEquals(HASH, parsed.sha256);
            assertEquals(op, parsed.op);
            assertEquals(SESSION, parsed.session);
            assertEquals(1024, parsed.bytes);
        }
        // Generated mode keeps both keys absent.
        String generated = DirectFileProtocolTest.request(SESSION, 7, "start", true,
                "192.168.49.1", "192.168.49.2", 47800, PIN, 1024, 123L, 456L, 1000L, 20L,
                "11111");
        DirectFileProtocol.Request plain = DirectFileProtocol.parseRequest(generated);
        assertNotNull(plain);
        assertFalse(plain.selected());
        assertNull(plain.selectedName());
        assertNull(plain.nameHex);
        assertNull(plain.sha256);
    }

    @Test public void rejectsHalfContractsUnknownKeysAndMalformedValues() {
        String valid = selectedRequest("start", true, NAME_HEX, HASH);
        assertNotNull(DirectFileProtocol.parseRequest(valid));
        String[] invalid = {
                selectedRequest("start", true, NAME_HEX, null),
                selectedRequest("start", true, null, HASH),
                valid.replace("}", ",\"extra\":1}"),
                valid.replace(NAME_HEX, NAME_HEX.toUpperCase()),
                valid.replace(NAME_HEX, ""),
                valid.replace(NAME_HEX, "zz"),
                valid.replace(HASH, HASH.toUpperCase()),
                valid.replace(HASH, HASH.substring(1)),
                valid.replace(HASH, ""),
                valid.replace("\"sha256\":\"" + HASH + "\"", "\"sha256\":5"),
                valid.replace("\"name_hex\":\"" + NAME_HEX + "\"", "\"name_hex\":5")
        };
        for (String json : invalid) {
            assertNull("must reject: " + json, DirectFileProtocol.parseRequest(json));
        }
        for (String op : new String[] {"open", "renew", "cancel", "close"}) {
            assertNull(DirectFileProtocol.parseRequest(selectedRequest(op, true, NAME_HEX, null)));
            assertNull(DirectFileProtocol.parseRequest(selectedRequest(op, true, null, HASH)));
        }
    }

    @Test public void rejectsNonPortableOrReservedSelectedNamesInRequests() {
        String[] badNames = {
                "direct-test.bin", "DiReCt-TeSt.BiN", "CON", "con.txt", "PRN.log", "AUX",
                "NUL", "COM1", "com9.txt", "LPT1.bin", "lpt9", "CON .txt", "trail.",
                "trail ", " leading", "-dash", ".dot", "_under", "a/b", "a\\b",
                "caf\u00e9.txt", repeat('a', 121)
        };
        for (String name : badNames) {
            String hex = DirectFileProtocol.utf8Hex(name);
            assertNull("must reject name " + name,
                    DirectFileProtocol.parseRequest(selectedRequest("start", true, hex, HASH)));
        }
        String[] goodNames = {
                "a", "Report.pdf", "Field Notes 2026.txt", "COM0.txt",
                "direct-test.bin.txt", repeat('a', 120)
        };
        for (String name : goodNames) {
            assertNotNull("must accept name " + name, DirectFileProtocol.parseRequest(
                    selectedRequest("start", true, DirectFileProtocol.utf8Hex(name), HASH)));
        }
    }

    @Test public void selectedNameRulesArePortableAsciiOnly() {
        assertTrue(DirectFileProtocol.isSelectedName("a"));
        assertTrue(DirectFileProtocol.isSelectedName("A b-c_d.e"));
        assertTrue(DirectFileProtocol.isSelectedName("COM0"));
        assertTrue(DirectFileProtocol.isSelectedName("direct-test.bin.txt"));
        assertTrue(DirectFileProtocol.isSelectedName(repeat('a', 120)));
        assertFalse(DirectFileProtocol.isSelectedName(repeat('a', 121)));
        assertFalse(DirectFileProtocol.isSelectedName(null));
        assertFalse(DirectFileProtocol.isSelectedName(""));
        assertFalse(DirectFileProtocol.isSelectedName("direct-test.bin"));
        assertFalse(DirectFileProtocol.isSelectedName("DiReCt-TeSt.biN"));
        for (String reserved : new String[] {"con", "PRN", "aux", "NUL", "com1", "COM9",
                "lpt1", "LPT9"}) {
            assertFalse(reserved, DirectFileProtocol.isSelectedName(reserved));
            assertFalse(reserved + ".txt", DirectFileProtocol.isSelectedName(reserved + ".txt"));
            assertFalse(reserved + " .txt",
                    DirectFileProtocol.isSelectedName(reserved + " .txt"));
        }
        assertTrue(DirectFileProtocol.isSelectedName("COM10"));
        assertFalse(DirectFileProtocol.isSelectedName("COM1.txt"));
    }

    private static String repeat(char c, int count) {
        StringBuilder out = new StringBuilder(count);
        for (int i = 0; i < count; i++) {
            out.append(c);
        }
        return out.toString();
    }

    @Test public void replyFormatIsUnchangedForSelectedRequests() {
        String json = DirectFileProtocol.responseJson(SESSION, 9, "pending");
        assertEquals("{\"session\":\"" + SESSION
                + "\",\"seq\":9,\"result\":\"pending\"}", json);
        assertFalse(json.contains("name_hex"));
        assertFalse(json.contains("sha256"));
    }
}
