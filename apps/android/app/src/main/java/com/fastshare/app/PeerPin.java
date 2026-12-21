package com.fastshare.app;

import java.util.Locale;

/**
 * Pure-Java peer fingerprint handling shared by the manual field and the
 * explicit Paste action. No Android or clipboard API is used here so the
 * normalization rules can be tested offline on a plain JVM.
 */
final class PeerPin {
    static final int LENGTH = 64;

    private PeerPin() {
    }

    /** Strict 64-character ASCII hexadecimal check. */
    static boolean isHex64(String value) {
        if (value == null || value.length() != LENGTH) {
            return false;
        }
        for (int index = 0; index < value.length(); index++) {
            if (!isAsciiHex(value.charAt(index))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Clipboard normalization: removes only safe spaces and line breaks
     * (space, tab, LF, CR), then requires exactly 64 ASCII hex characters.
     * Returns the unspaced key (preserving hex letter case) or {@code null}
     * when the clipboard text is not a fingerprint. Never pads, truncates,
     * strips punctuation, or guesses at another format.
     */
    static String normalizeClipboard(CharSequence raw) {
        if (raw == null) {
            return null;
        }
        StringBuilder cleaned = new StringBuilder(raw.length());
        for (int index = 0; index < raw.length(); index++) {
            char character = raw.charAt(index);
            if (character == ' ' || character == '\t' || character == '\n' || character == '\r') {
                continue;
            }
            cleaned.append(character);
        }
        if (cleaned.length() != LENGTH) {
            return null;
        }
        String value = cleaned.toString();
        return isHex64(value) ? value : null;
    }

    /**
     * Strict TXT {@code fp} value from a DNS-SD advertisement: exactly 64
     * ASCII hex bytes, returned lowercase. Missing, malformed, overlong or
     * non-ASCII values return {@code null} and are never treated as a pin.
     */
    static String normalizeTxtFingerprint(byte[] raw) {
        if (raw == null || raw.length != LENGTH) {
            return null;
        }
        StringBuilder value = new StringBuilder(LENGTH);
        for (int index = 0; index < raw.length; index++) {
            int character = raw[index] & 0xFF;
            boolean hex = (character >= '0' && character <= '9')
                    || (character >= 'a' && character <= 'f')
                    || (character >= 'A' && character <= 'F');
            if (!hex) {
                return null;
            }
            value.append((char) character);
        }
        String text = value.toString();
        return isHex64(text) ? text.toLowerCase(Locale.ROOT) : null;
    }

    private static boolean isAsciiHex(char character) {
        return (character >= '0' && character <= '9')
                || (character >= 'a' && character <= 'f')
                || (character >= 'A' && character <= 'F');
    }
}
