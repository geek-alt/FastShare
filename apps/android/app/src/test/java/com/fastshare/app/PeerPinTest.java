package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline JVM tests for explicit Paste fingerprint normalization. */
public class PeerPinTest {
    private static final String KEY =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    public void acceptsPlainLowerAndUpperCase64Hex() {
        assertEquals(KEY, PeerPin.normalizeClipboard(KEY));
        assertEquals(KEY.toUpperCase(java.util.Locale.ROOT),
                PeerPin.normalizeClipboard(KEY.toUpperCase(java.util.Locale.ROOT)));
        assertTrue(PeerPin.isHex64(KEY));
        assertTrue(PeerPin.isHex64(KEY.toUpperCase(java.util.Locale.ROOT)));
    }

    @Test
    public void removesOnlySafeSpacesAndLineBreaks() {
        String grouped = "0123 4567 89ab cdef\n0123 4567 89ab cdef\n"
                + "0123 4567 89ab cdef\n0123 4567 89ab cdef";
        assertEquals(KEY, PeerPin.normalizeClipboard(grouped));
        assertEquals(KEY, PeerPin.normalizeClipboard("  " + KEY + "  "));
        assertEquals(KEY, PeerPin.normalizeClipboard("0123\t4567\r\n89ab cdef"
                + "0123456789abcdef0123456789abcdef0123456789abcdef"));
    }

    @Test
    public void rejectsWrongLengthAndUnexpectedCharacters() {
        assertNull(PeerPin.normalizeClipboard(null));
        assertNull(PeerPin.normalizeClipboard(""));
        assertNull(PeerPin.normalizeClipboard(KEY.substring(0, 63)));
        assertNull(PeerPin.normalizeClipboard(KEY + "0"));
        assertNull(PeerPin.normalizeClipboard("0x" + KEY.substring(2)));
        assertNull(PeerPin.normalizeClipboard(KEY.replace('a', 'g')));
        assertNull(PeerPin.normalizeClipboard(KEY.substring(0, 32) + "-" + KEY.substring(33)));
        assertNull(PeerPin.normalizeClipboard(KEY.substring(0, 32) + ":" + KEY.substring(33)));
        assertNull(PeerPin.normalizeClipboard(KEY.substring(0, 32) + "\u00a0" + KEY.substring(32)));
        assertNull(PeerPin.normalizeClipboard(KEY.substring(0, 32) + "\u3000" + KEY.substring(32)));
        assertNull(PeerPin.normalizeClipboard(" " + KEY + "\n" + "extra"));
        assertFalse(PeerPin.isHex64(KEY + " "));
        assertFalse(PeerPin.isHex64(KEY.substring(1)));
        assertFalse(PeerPin.isHex64(null));
    }

    @Test
    public void normalizesStrictAsciiTxtFingerprintBytes() {
        java.nio.charset.Charset ascii = java.nio.charset.StandardCharsets.US_ASCII;
        assertEquals(KEY, PeerPin.normalizeTxtFingerprint(KEY.getBytes(ascii)));
        assertEquals(KEY, PeerPin.normalizeTxtFingerprint(
                KEY.toUpperCase(java.util.Locale.ROOT).getBytes(ascii)));
        assertNull(PeerPin.normalizeTxtFingerprint(null));
        assertNull(PeerPin.normalizeTxtFingerprint(new byte[0]));
        assertNull(PeerPin.normalizeTxtFingerprint(KEY.substring(0, 63).getBytes(ascii)));
        assertNull(PeerPin.normalizeTxtFingerprint((KEY + "0").getBytes(ascii)));
        assertNull(PeerPin.normalizeTxtFingerprint((KEY.substring(0, 63) + "g").getBytes(ascii)));
        assertNull(PeerPin.normalizeTxtFingerprint((" " + KEY.substring(1)).getBytes(ascii)));
        byte[] nonAscii = KEY.getBytes(ascii);
        nonAscii[10] = (byte) 0xB0;
        assertNull(PeerPin.normalizeTxtFingerprint(nonAscii));
        byte[] nul = KEY.getBytes(ascii);
        nul[0] = 0;
        assertNull(PeerPin.normalizeTxtFingerprint(nul));
    }

    @Test
    public void rejectsNonAsciiDigitsAndLetters() {
        String fullwidthA = "\uff41" + KEY.substring(1);
        assertNull(PeerPin.normalizeClipboard(fullwidthA));
        String arabicIndicZero = "\u0660" + KEY.substring(1);
        assertNull(PeerPin.normalizeClipboard(arabicIndicZero));
        assertFalse(PeerPin.isHex64(fullwidthA));
        assertFalse(PeerPin.isHex64(arabicIndicZero));
    }
}
