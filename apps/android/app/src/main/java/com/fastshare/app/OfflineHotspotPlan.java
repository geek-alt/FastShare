package com.fastshare.app;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * Creation and validation helpers for the opt-in Offline Wi-Fi hotspot.
 *
 * <p>The local-only hotspot's network name is an ephemeral
 * {@code FastShare-<random>} value and its WPA2 passphrase is 24 random
 * alphanumeric characters from {@link SecureRandom}. Both are only held in
 * memory for the active session and shown in the FLAG_SECURE setup dialog;
 * they are never logged, copied or persisted. The 5 GHz choice is a request
 * only. Building a custom SoftApConfiguration (setChannels/setWifiSsid/
 * setPassphrase) is public from API level 36.1 (Android 16 QPR2, SDK_INT_FULL
 * 3600001) onward and needs a phone reporting 5 GHz hotspot support; Android
 * 17 (API 37) qualifies. Android chooses the final band and channel; nothing
 * here claims a negotiated band.
 */
final class OfflineHotspotPlan {
    static final String SSID_PREFIX = "FastShare-";
    static final int SSID_RANDOM_CHARS = 8;
    static final int SSID_MAX_BYTES = 32;
    static final int PASSPHRASE_CHARS = 24;
    static final int MIN_PASSPHRASE_CHARS = 16;
    static final int MAX_PASSPHRASE_CHARS = 63;
    static final int API_5GHZ_CHOICE = 36;
    static final int API_FULL_5GHZ_CHOICE = 3600001; // Build.VERSION_CODES_FULL.BAKLAVA_1 (36.1)
    private static final String ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    private OfflineHotspotPlan() {
    }

    /** Ephemeral SSID such as {@code FastShare-aB3dE9xK}. */
    static String newSsid(SecureRandom random) {
        return SSID_PREFIX + randomAlphaNumeric(random, SSID_RANDOM_CHARS);
    }

    /** Strong 24-character alphanumeric passphrase (>= 16 required). */
    static String newPassphrase(SecureRandom random) {
        return randomAlphaNumeric(random, PASSPHRASE_CHARS);
    }

    private static String randomAlphaNumeric(SecureRandom random, int length) {
        if (random == null) {
            throw new IllegalArgumentException("SecureRandom is required");
        }
        StringBuilder out = new StringBuilder(length);
        for (int index = 0; index < length; index++) {
            out.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
        }
        return out.toString();
    }

    /**
     * 5 GHz hosting is a request-only option on Android 16.1+ (API level 36.1,
     * where SoftApConfiguration.Builder#setChannels/setWifiSsid/setPassphrase are
     * public) and only when the phone reports 5 GHz hotspot support.
     */
    static boolean supports5GhzRequest(int sdkInt, int sdkIntFull, boolean is5GHzBandSupported) {
        return sdkInt >= API_5GHZ_CHOICE && sdkIntFull >= API_FULL_5GHZ_CHOICE
                && is5GHzBandSupported;
    }

    /** SSID: 1..32 UTF-8 bytes, no control characters, not blank. */
    static boolean validSsid(String ssid) {
        if (ssid == null || ssid.isEmpty()) {
            return false;
        }
        byte[] bytes = ssid.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > SSID_MAX_BYTES) {
            return false;
        }
        boolean visible = false;
        for (int index = 0; index < ssid.length(); index++) {
            char character = ssid.charAt(index);
            if (Character.isISOControl(character)) {
                return false;
            }
            if (!Character.isWhitespace(character)) {
                visible = true;
            }
        }
        return visible;
    }

    /** WPA passphrase returned by Android: 8..63 printable non-control characters. */
    static boolean validPassphrase(String passphrase) {
        if (passphrase == null) {
            return false;
        }
        int length = passphrase.length();
        if (length < 8 || length > MAX_PASSPHRASE_CHARS) {
            return false;
        }
        for (int index = 0; index < length; index++) {
            char character = passphrase.charAt(index);
            if (character < 0x20 || character > 0x7E) {
                return false;
            }
        }
        return true;
    }
}
