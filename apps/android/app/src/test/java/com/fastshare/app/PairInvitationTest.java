package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Offline validation tests for the Windows ftx://pair invitation format. */
public class PairInvitationTest {
    private static final long NOW = 1_797_801_810L;
    private static final String SECRET_B64 = "AAECAwQFBgcICQoLDA0ODw";
    private static final String NONCE_B64 = "EBESExQVFhcYGRobHB0eHw";

    private static byte[] bytes(int start, int length) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) {
            out[i] = (byte) (start + i);
        }
        return out;
    }

    private static String b64(byte[] raw) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    private static byte[] fingerprint() {
        byte[] fp = new byte[32];
        java.util.Arrays.fill(fp, (byte) 0xAB);
        return fp;
    }

    private static String encode(String value) {
        StringBuilder out = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xFF;
            boolean plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
            if (plain) {
                out.append((char) c);
            } else {
                out.append('%').append(String.format("%02X", c));
            }
        }
        return out.toString();
    }

    private static String validUri(String host, int port, String name, long expiresAt) {
        return "ftx://pair?v=1&h=" + encode(host) + "&p=" + port
                + "&s=" + SECRET_B64 + "&n=" + NONCE_B64
                + "&f=" + b64(fingerprint()) + "&e=" + expiresAt + "&name=" + encode(name);
    }

    private static void expectInvalid(String uri) {
        try {
            PairInvitation invitation = PairInvitation.parse(uri);
            fail("expected rejection for " + uri + " but parsed " + (invitation == null ? "null" : "an invitation"));
        } catch (PairInvitation.InvalidInvitationException expected) {
            assertNotNull(expected.getMessage());
            assertFalse(expected.getMessage().isEmpty());
        }
    }

    @Test
    public void parsesTheRustInvitationLayout() throws Exception {
        String uri = validUri("192.168.1.20", 9450, "My PC (office)", NOW + 120);
        PairInvitation invitation = PairInvitation.parse(uri);
        assertEquals("192.168.1.20", invitation.host());
        assertEquals(9450, invitation.port());
        assertEquals("abababababababababababababababababababababababababababababababab",
                invitation.fingerprintHex());
        assertEquals("My PC (office)", invitation.name());
        assertEquals(NOW + 120, invitation.expiresAtSeconds());
        assertEquals(uri, invitation.rawUri());
        assertEquals("192.168.1.20:9450", invitation.displayAddress());
        assertFalse(invitation.isExpired(NOW));
        assertFalse(invitation.isExpired(NOW + 120));
        assertTrue(invitation.isExpired(NOW + 121));
    }

    @Test
    public void trimsOuterWhitespaceAndAcceptsAnyParameterOrder() throws Exception {
        String uri = "ftx://pair?name=Work%20PC&e=" + (NOW + 60) + "&f=" + b64(fingerprint())
                + "&p=9440&n=" + NONCE_B64 + "&h=10.0.0.5&s=" + SECRET_B64 + "&v=1";
        PairInvitation invitation = PairInvitation.parse("  \n" + uri + "\r\n");
        assertEquals("Work PC", invitation.name());
        assertEquals("10.0.0.5", invitation.host());
        assertEquals(uri, invitation.rawUri());
    }

    @Test
    public void acceptsBracketedCompactIpv4HostAndRawUnreservedCharacters() throws Exception {
        String uri = "ftx://pair?v=1&h=192.168.1.20&p=9440&s=" + SECRET_B64 + "&n=" + NONCE_B64
                + "&f=" + b64(fingerprint()) + "&e=2000000000&name=Office_PC-01";
        PairInvitation invitation = PairInvitation.parse(uri);
        assertEquals("192.168.1.20", invitation.host());
        assertEquals("Office_PC-01", invitation.name());
    }

    @Test
    public void rejectsWrongSchemeVersionAndShape() {
        expectInvalid(null);
        expectInvalid("");
        expectInvalid("   ");
        expectInvalid("https://example.com/?v=1");
        expectInvalid("FTX://pair?v=1");
        expectInvalid("ftx://pair");
        expectInvalid("ftx://pair?");
        expectInvalid("ftx://pair?v=1&");
        expectInvalid("ftx://pair?&&v=1");
        expectInvalid("ftx://pair?v");
        expectInvalid(validUri("192.168.1.20", 9450, "PC", NOW + 120).replace("v=1", "v=2"));
        expectInvalid(validUri("192.168.1.20", 9450, "PC", NOW + 120).replace("v=1", "v=01"));
    }

    @Test
    public void rejectsMissingUnknownAndDuplicateParameters() {
        String base = validUri("192.168.1.20", 9450, "PC", NOW + 120);
        for (String key : new String[]{"v", "h", "p", "s", "n", "f", "e", "name"}) {
            expectInvalid(removeParam(base, key));
        }
        expectInvalid(base + "&x=1");
        expectInvalid(base + "&p=9440");
        expectInvalid(base + "&v=1");
        expectInvalid(base + "&name=Other");
    }

    private static String removeParam(String uri, String key) {
        String prefix = "ftx://pair?";
        String query = uri.substring(prefix.length());
        StringBuilder out = new StringBuilder(prefix);
        boolean first = true;
        for (String part : query.split("&", -1)) {
            if (part.startsWith(key + "=")) {
                continue;
            }
            if (!first) {
                out.append('&');
            }
            out.append(part);
            first = false;
        }
        return out.toString();
    }

    @Test
    public void rejectsMalformedPortHostEncodingAndExpiry() {
        String good = validUri("192.168.1.20", 9450, "PC", NOW + 120);
        expectInvalid(good.replace("&p=9450", "&p=0"));
        expectInvalid(good.replace("&p=9450", "&p=65536"));
        expectInvalid(good.replace("&p=9450", "&p=abc"));
        expectInvalid(good.replace("&p=9450", "&p=+9450"));
        expectInvalid(good.replace("&p=9450", "&p=09450"));
        expectInvalid(good.replace("&h=192%2E168%2E1%2E20", "&h="));
        expectInvalid(good.replace("&h=192%2E168%2E1%2E20", "&h=192%2E168%2E1%2E20%2Fevil"));
        expectInvalid(good.replace("&h=192%2E168%2E1%2E20", "&h=host%20name"));
        expectInvalid(good + "%2");
        expectInvalid(good + "%ZZ");
        expectInvalid(good.replace("name=PC", "name=%FF"));
        expectInvalid(good.replace("name=PC", "name="));
        expectInvalid(good.replace("name=PC", "name=%20%20"));
        expectInvalid(good.replace("name=PC", "name=bad%01name"));
        expectInvalid(good.replace("&e=" + (NOW + 120), "&e=abc"));
        expectInvalid(good.replace("&e=" + (NOW + 120), "&e=-1"));
        expectInvalid(good.replace("&e=" + (NOW + 120), "&e=99999999999999999999"));
        StringBuilder longName = new StringBuilder();
        for (int i = 0; i < 129; i++) {
            longName.append('a');
        }
        expectInvalid("ftx://pair?v=1&h=192.168.1.20&p=9450&s=" + SECRET_B64 + "&n=" + NONCE_B64
                + "&f=" + b64(fingerprint()) + "&e=" + (NOW + 120) + "&name=" + longName);
        StringBuilder overlong = new StringBuilder(good);
        while (overlong.length() <= 4096) {
            overlong.append('a');
        }
        expectInvalid(overlong.toString());
    }

    @Test
    public void rejectsNonCanonicalOrWrongLengthBase64Url() {
        String good = validUri("192.168.1.20", 9450, "PC", NOW + 120);
        // Padding, standard-alphabet characters and wrong lengths are invalid.
        expectInvalid(good.replace("s=" + SECRET_B64, "s=" + SECRET_B64 + "=="));
        expectInvalid(good.replace("s=" + SECRET_B64, "s=" + SECRET_B64.substring(0, 21)));
        expectInvalid(good.replace("s=" + SECRET_B64, "s=" + SECRET_B64 + "A"));
        expectInvalid(good.replace("n=" + NONCE_B64, "n=" + b64(bytes(0, 15))));
        expectInvalid(good.replace("f=" + b64(fingerprint()), "f=" + b64(bytes(0, 31))));
        expectInvalid(good.replace("f=" + b64(fingerprint()), "f=" + b64(bytes(0, 16))));
        // The final character carries two zero padding bits; '+' or 'B' sets them.
        expectInvalid(good.replace("s=" + SECRET_B64, "s=AAECAwQFBgcICQoLDA0ODx"));
        expectInvalid(good.replace("s=" + SECRET_B64, "s=AAECAwQFBgcICQoLDA0OD+"));
    }

    @Test
    public void expiryBoundaryMatchesRustRule() throws Exception {
        PairInvitation invitation = PairInvitation.parse(validUri("10.0.0.2", 9000, "Phone", 1));
        assertFalse(invitation.isExpired(0));
        assertFalse(invitation.isExpired(1));
        assertTrue(invitation.isExpired(2));
    }

    @Test
    public void errorMessagesNeverContainTheSecret() {
        String secret = "AAECAwQFBgcICQoLDA0ODw";
        String bad = "ftx://pair?v=1&h=192.168.1.20&p=0&s=" + secret + "&n=" + NONCE_B64
                + "&f=" + b64(fingerprint()) + "&e=2000000000&name=PC";
        try {
            PairInvitation.parse(bad);
            fail("expected rejection");
        } catch (PairInvitation.InvalidInvitationException error) {
            assertFalse(error.getMessage().contains(secret));
        }
        assertNull(PeerPin.normalizeClipboard("ftx://pair?v=1"));
    }
}
