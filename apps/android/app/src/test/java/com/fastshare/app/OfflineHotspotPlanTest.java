package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/** Offline tests for ephemeral hotspot SSID/passphrase generation and validation. */
public class OfflineHotspotPlanTest {
    @Test
    public void generatesEphemeralRandomSsidWithFastSharePrefix() {
        SecureRandom random = new SecureRandom();
        String first = OfflineHotspotPlan.newSsid(random);
        String second = OfflineHotspotPlan.newSsid(random);
        assertTrue(first.startsWith("FastShare-"));
        assertEquals("FastShare-".length() + OfflineHotspotPlan.SSID_RANDOM_CHARS, first.length());
        assertEquals(OfflineHotspotPlan.SSID_PREFIX.length() + OfflineHotspotPlan.SSID_RANDOM_CHARS, first.length());
        assertTrue(first.matches("FastShare-[A-Za-z0-9]{8}"));
        assertTrue(second.matches("FastShare-[A-Za-z0-9]{8}"));
        assertNotEquals(first, second);
        assertTrue(first.getBytes(StandardCharsets.UTF_8).length <= OfflineHotspotPlan.SSID_MAX_BYTES);
        assertTrue(OfflineHotspotPlan.validSsid(first));
    }

    @Test
    public void generatesStrongAlphanumericPassphraseAtLeast16Chars() {
        SecureRandom random = new SecureRandom();
        for (int attempt = 0; attempt < 5; attempt++) {
            String passphrase = OfflineHotspotPlan.newPassphrase(random);
            assertEquals(OfflineHotspotPlan.PASSPHRASE_CHARS, passphrase.length());
            assertTrue(passphrase.length() >= OfflineHotspotPlan.MIN_PASSPHRASE_CHARS);
            assertTrue(passphrase.length() >= 16);
            assertTrue(passphrase.matches("[A-Za-z0-9]{24}"));
            assertTrue(OfflineHotspotPlan.validPassphrase(passphrase));
            assertNotEquals(passphrase, OfflineHotspotPlan.newPassphrase(random));
        }
    }

    @Test
    public void generationUsesInjectedSecureRandomValuesOnlyInMemory() {
        // Deterministic subclass: values are derived from the injected stream, never constants.
        final SecureRandom predictable = new SecureRandom() {
            private int next;
            @Override public int nextInt(int bound) {
                next = (next + 7) % bound;
                return next;
            }
        };
        String ssid = OfflineHotspotPlan.newSsid(predictable);
        String passphrase = OfflineHotspotPlan.newPassphrase(predictable);
        assertTrue(ssid.matches("FastShare-[A-Za-z0-9]{8}"));
        assertNotEquals("FastShare-00000000", ssid);
        assertTrue(passphrase.matches("[A-Za-z0-9]{24}"));
        assertNotEquals("000000000000000000000000", passphrase);
        assertNotEquals("AAAAAAAAAAAAAAAAAAAAAAAA", passphrase);
    }

    @Test
    public void rejectsMissingRandomSource() {
        try {
            OfflineHotspotPlan.newSsid(null);
            throw new AssertionError("expected rejection");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("SecureRandom"));
        }
        try {
            OfflineHotspotPlan.newPassphrase(null);
            throw new AssertionError("expected rejection");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("SecureRandom"));
        }
    }

    @Test
    public void fiveGhzIsRequestOnlyOnApi36_1PlusWithSupport() {
        // Public SoftApConfiguration.Builder setters are API 36.1 (SDK_INT_FULL 3600001).
        assertFalse(OfflineHotspotPlan.supports5GhzRequest(35, 3500000, true));
        assertFalse(OfflineHotspotPlan.supports5GhzRequest(33, 3300000, true));
        assertFalse("Android 16.0 lacks the public builder setters",
                OfflineHotspotPlan.supports5GhzRequest(36, 3600000, true));
        assertFalse(OfflineHotspotPlan.supports5GhzRequest(36, 3600001, false));
        assertFalse(OfflineHotspotPlan.supports5GhzRequest(37, 3700000, false));
        assertTrue(OfflineHotspotPlan.supports5GhzRequest(36, 3600001, true));
        assertTrue(OfflineHotspotPlan.supports5GhzRequest(37, 3700000, true));
        assertFalse("zero full SDK is rejected",
                OfflineHotspotPlan.supports5GhzRequest(36, 0, true));
        assertEquals(36, OfflineHotspotPlan.API_5GHZ_CHOICE);
        assertEquals(3600001, OfflineHotspotPlan.API_FULL_5GHZ_CHOICE);
    }

    @Test
    public void validatesSsidBoundsAndCharacters() {
        assertTrue(OfflineHotspotPlan.validSsid("FastShare-aB3dE9xK"));
        assertTrue(OfflineHotspotPlan.validSsid("a"));
        assertTrue(OfflineHotspotPlan.validSsid(" spaced name "));
        assertTrue(OfflineHotspotPlan.validSsid("12345678901234567890123456789012")); // 32 bytes
        assertFalse(OfflineHotspotPlan.validSsid("123456789012345678901234567890123")); // 33
        assertFalse(OfflineHotspotPlan.validSsid(""));
        assertFalse(OfflineHotspotPlan.validSsid(null));
        assertFalse(OfflineHotspotPlan.validSsid("   "));
        assertFalse(OfflineHotspotPlan.validSsid("bad\nname"));
        assertFalse(OfflineHotspotPlan.validSsid("bad" + (char) 0 + "name"));
        assertFalse(OfflineHotspotPlan.validSsid("bad" + (char) 7 + "name"));
        // Multi-byte UTF-8 counts by bytes, not chars: 11 × 3 bytes = 33 bytes > 32.
        assertFalse(OfflineHotspotPlan.validSsid("\u4e00\u4e00\u4e00\u4e00\u4e00\u4e00\u4e00\u4e00\u4e00\u4e00\u4e00"));
    }

    @Test
    public void validatesWpaPassphraseBounds() {
        assertTrue(OfflineHotspotPlan.validPassphrase("aB3dE9xK"));         // 8
        assertTrue(OfflineHotspotPlan.validPassphrase("aB3dE9xKqW1z"));     // 12
        StringBuilder max = new StringBuilder();
        for (int i = 0; i < 63; i++) {
            max.append('x');
        }
        assertTrue(OfflineHotspotPlan.validPassphrase(max.toString()));
        assertFalse(OfflineHotspotPlan.validPassphrase(max.toString() + "y")); // 64
        assertFalse(OfflineHotspotPlan.validPassphrase("short7!"));
        assertFalse(OfflineHotspotPlan.validPassphrase(""));
        assertFalse(OfflineHotspotPlan.validPassphrase(null));
        assertFalse(OfflineHotspotPlan.validPassphrase("bad\npassphrase"));
        assertFalse(OfflineHotspotPlan.validPassphrase("bad" + (char) 0 + "passphrase"));
        assertFalse(OfflineHotspotPlan.validPassphrase("p\u00e9ssphrase-long-enough")); // non-ASCII
    }
}
