package com.fastshare.app;

import java.util.Locale;

/**
 * Sanitized, bounded presentation model for one incoming offer callback
 * {@code (firstName, count, totalBytes)} and the locally resolved sender name.
 *
 * <p>Peer-provided values are untrusted display data: control characters,
 * bidirectional overrides and invisible formatting characters are removed,
 * whitespace is collapsed and every displayed field is bounded before it
 * reaches the Accept/Decline dialog. The sender name never comes from the
 * network; callers pass the locally saved friendly name for the pinned
 * fingerprint (or {@code null} when the pin was entered manually).
 */
final class IncomingOffer {
    static final int MAX_NAME_CODE_POINTS = 80;
    static final int MAX_SENDER_CODE_POINTS = 40;
    static final long MAX_DISPLAY_COUNT = 100_000L;
    static final String FALLBACK_NAME = "Unnamed file";
    static final String FALLBACK_SENDER = "Paired sender";

    final String fileName;
    final long count;
    final long totalBytes;

    IncomingOffer(String fileName, long count, long totalBytes) {
        this.fileName = fileName;
        this.count = count;
        this.totalBytes = totalBytes;
    }

    static IncomingOffer sanitize(String firstName, long count, long totalBytes) {
        return new IncomingOffer(sanitizeFileName(firstName),
                Math.max(0L, count), Math.max(0L, totalBytes));
    }

    /** Locally saved sender name, cleaned and bounded, or a neutral fallback. */
    static String senderLabel(String savedName) {
        String cleaned = clean(savedName, MAX_SENDER_CODE_POINTS);
        return cleaned == null ? FALLBACK_SENDER : cleaned;
    }

    /** Bounded, sanitized display name for the first offered file. */
    static String sanitizeFileName(String raw) {
        String cleaned = clean(raw, MAX_NAME_CODE_POINTS);
        if (cleaned == null || ".".equals(cleaned) || "..".equals(cleaned)) {
            return FALLBACK_NAME;
        }
        return cleaned;
    }

    /**
     * Strips control/formatting characters, collapses whitespace runs to one
     * space and trims; returns {@code null} when nothing remains. More than
     * {@code maxCodePoints} code points are cut to {@code maxCodePoints - 1}
     * plus an ellipsis.
     */
    private static String clean(String raw, int maxCodePoints) {
        if (raw == null) {
            return null;
        }
        StringBuilder cleaned = new StringBuilder();
        boolean pendingSpace = false;
        int produced = 0;
        for (int index = 0; index < raw.length(); ) {
            int codePoint = raw.codePointAt(index);
            index += Character.charCount(codePoint);
            if (isUnsafeForDisplay(codePoint)) {
                if (cleaned.length() > 0) {
                    pendingSpace = true;
                }
                continue;
            }
            if (produced >= maxCodePoints + 1) {
                break; // bounded work; already known to be too long
            }
            if (pendingSpace) {
                cleaned.append(' ');
                produced++;
                pendingSpace = false;
            }
            cleaned.appendCodePoint(codePoint);
            produced++;
        }
        String value = cleaned.toString().trim();
        if (value.isEmpty()) {
            return null;
        }
        int codePoints = value.codePointCount(0, value.length());
        if (codePoints <= maxCodePoints) {
            return value;
        }
        int end = value.offsetByCodePoints(0, maxCodePoints - 1);
        return value.substring(0, end) + "\u2026";
    }

    private static boolean isUnsafeForDisplay(int codePoint) {
        if (Character.isISOControl(codePoint) || Character.isWhitespace(codePoint)) {
            return true;
        }
        if (codePoint == 0x2028 || codePoint == 0x2029) {
            return true;
        }
        // Bidirectional overrides/isolates, directional marks, zero-width
        // formatting characters and the BOM can visually reorder file names.
        return (codePoint >= 0x202A && codePoint <= 0x202E)
                || (codePoint >= 0x2066 && codePoint <= 0x2069)
                || codePoint == 0x200B || codePoint == 0x200C || codePoint == 0x200D
                || codePoint == 0x200E || codePoint == 0x200F || codePoint == 0x061C
                || codePoint == 0xFEFF;
    }

    String countText() {
        if (count <= 0L) {
            return "1 file";
        }
        if (count > MAX_DISPLAY_COUNT) {
            return MAX_DISPLAY_COUNT + "+ files";
        }
        return count == 1L ? "1 file" : count + " files";
    }

    static String formatBytes(long bytes) {
        long safe = Math.max(0L, bytes);
        if (safe < 1024L) {
            return safe + " B";
        }
        double value = safe;
        String[] units = {"KiB", "MiB", "GiB", "TiB"};
        int unit = -1;
        do {
            value /= 1024.0;
            unit++;
        } while (value >= 1024.0 && unit < units.length - 1);
        return String.format(Locale.US, "%.1f %s", value, units[unit]);
    }

    static String title(String savedSenderName) {
        return "Accept file from " + senderLabel(savedSenderName) + "?";
    }

    String body(String savedSenderName) {
        return "From: " + senderLabel(savedSenderName) + "\n"
                + "File: " + fileName + "\n"
                + "Size: " + formatBytes(totalBytes) + "\n"
                + "Count: " + countText() + "\n\n"
                + "Nothing has been saved yet. Accept only if you were expecting this file.";
    }
}
