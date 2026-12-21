package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline parsing tests for the NativeBridge.joinInvitation result contract. */
public class PairingResultTest {
    private static final String PIN =
            "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789ABCDEF";

    @Test
    public void acceptsTheExactOkShapeWithOptionalTrailingNewline() {
        PairingResult first = PairingResult.parse("OK\n" + PIN + "\n192.168.1.20");
        assertTrue(first.ok);
        assertEquals(PIN.toLowerCase(java.util.Locale.US), first.pin);
        assertEquals("192.168.1.20", first.host);
        assertNull(first.error);

        PairingResult second = PairingResult.parse("OK\r\n" + PIN + "\r\n10.0.0.7\r\n\r\n");
        assertTrue(second.ok);
        assertEquals("10.0.0.7", second.host);

        PairingResult ipv6 = PairingResult.parse("OK\n" + PIN.toLowerCase(java.util.Locale.US) + "\n::1\n");
        assertTrue(ipv6.ok);
        assertEquals("::1", ipv6.host);
    }

    @Test
    public void rejectsEveryMalformedOrUnsafeSuccessShape() {
        String[] bad = {
                null, "", "   ", "OK", "OK\n" + PIN, "OK\n" + PIN + "\n",
                "OK\n" + PIN + "\nnot-a-number",
                "OK\n" + PIN.substring(1) + "\n192.168.1.20",
                "OK\n" + PIN + "0\n192.168.1.20",
                "OK\n" + PIN + "\n192.168.1.20\nextra",
                "OK extra\n" + PIN + "\n192.168.1.20",
                "ok\n" + PIN + "\n192.168.1.20",
                "OK\n\n192.168.1.20",
                "OK\n" + PIN + "\n192.168.1.20/24",
                "OK\n" + PIN + "\nExample.com"
        };
        for (String output : bad) {
            PairingResult result = PairingResult.parse(output);
            assertFalse("must fail: " + output, result.ok);
            assertNull(result.pin);
            assertNull(result.host);
            assertTrue(result.error != null && !result.error.isEmpty());
        }
    }

    @Test
    public void guidanceMapsNativeFailuresToActionableMessages() {
        String expired = PairingResult.guidanceForError("invitation expired");
        assertTrue(expired.contains("expired"));
        assertTrue(expired.contains("fresh QR code"));
        assertTrue(expired.contains("nothing was paired"));

        String timedOut = PairingResult.guidanceForError("pairing timed out");
        assertTrue(timedOut.contains("timed out"));
        assertTrue(timedOut.contains("same Wi-Fi"));

        String unreachable = PairingResult.guidanceForError("connection failed");
        assertTrue(unreachable.contains("Couldn't reach your PC"));
        assertTrue(unreachable.contains("local-network access"));
        assertTrue(unreachable.contains("VPN"));

        String declined = PairingResult.guidanceForError("pairing declined");
        assertTrue(declined.contains("codes didn't match") || declined.contains("confirmation"));
        assertTrue(declined.contains("nothing was saved"));

        String rejected = PairingResult.guidanceForError("pairing rejected");
        assertTrue(rejected.contains("PC declined"));
        assertTrue(PairingResult.guidanceForError("invalid device name").contains("shorten"));
        assertTrue(PairingResult.guidanceForError("invalid invitation").contains("QR code"));

        // Unknown fixed errors still produce a bounded, explicit failure message.
        assertEquals("Pairing failed — pairing failed.",
                PairingResult.guidanceForError("pairing failed"));
        assertEquals("Pairing failed — pairing failed.", PairingResult.guidanceForError(null));
        assertTrue(PairingResult.guidanceForError("weird error").contains("Pairing failed — weird error."));
    }

    @Test
    public void reportsFixedErrorTextWithoutControlCharacters() {
        PairingResult expired = PairingResult.parse("ERR\ninvitation expired");
        assertFalse(expired.ok);
        assertEquals("invitation expired", expired.error);
        assertNull(expired.pin);

        PairingResult bare = PairingResult.parse("ERR");
        assertFalse(bare.ok);
        assertEquals("pairing failed", bare.error);

        PairingResult messy = PairingResult.parse("ERR\nfirst\u0000line\n\nsecond\r\n");
        assertFalse(messy.ok);
        assertEquals("firstline | second", messy.error);

        StringBuilder huge = new StringBuilder("ERR\n");
        for (int i = 0; i < 500; i++) {
            huge.append('x');
        }
        PairingResult capped = PairingResult.parse(huge.toString());
        assertFalse(capped.ok);
        assertEquals(PairingResult.MAX_ERROR_CHARS, capped.error.length());
    }
}
