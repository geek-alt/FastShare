package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline tests for sanitized, bounded incoming offer presentation. */
public class IncomingOfferTest {
    @Test
    public void sanitizesHostileFileNamesAndKeepsUsefulNamesIntact() {
        assertEquals("holiday.mov", IncomingOffer.sanitizeFileName("holiday.mov"));
        assertEquals("My report (final).pdf", IncomingOffer.sanitizeFileName("  My   report \t (final).pdf "));
        assertEquals("Unnamed file", IncomingOffer.sanitizeFileName(null));
        assertEquals("Unnamed file", IncomingOffer.sanitizeFileName(""));
        assertEquals("Unnamed file", IncomingOffer.sanitizeFileName(" \t\n "));
        assertEquals("Unnamed file", IncomingOffer.sanitizeFileName("."));
        assertEquals("Unnamed file", IncomingOffer.sanitizeFileName(".."));
        assertEquals("Unnamed file", IncomingOffer.sanitizeFileName("\u0000\u0007\u001b"));
    }

    @Test
    public void stripsControlBidiAndZeroWidthCharacters() {
        String rlo = "\u202E"; // right-to-left override
        String pdf = "invoice" + rlo + "fdp.exe";
        String cleaned = IncomingOffer.sanitizeFileName(pdf);
        assertFalse(cleaned.contains(rlo));
        assertTrue(cleaned.startsWith("invoice"));
        assertTrue(cleaned.endsWith(".exe"));
        assertFalse(IncomingOffer.sanitizeFileName("a\u0000b\u001fc").contains("\u0000"));
        assertFalse(IncomingOffer.sanitizeFileName("a\u2066b\u2069c").contains("\u2066"));
        assertFalse(IncomingOffer.sanitizeFileName("a\u200Bb\uFEFFc").contains("\u200B"));
        assertEquals("a b", IncomingOffer.sanitizeFileName("a\u2028b\u2029c").substring(0, 3));
        // Leading/trailing formatting characters never create padding.
        assertEquals("file.txt", IncomingOffer.sanitizeFileName("\u202Efile.txt\u202C"));
    }

    @Test
    public void boundsVeryLongNamesWithoutSplittingSurrogatePairs() {
        StringBuilder huge = new StringBuilder();
        for (int i = 0; i < 500; i++) {
            huge.append("a");
        }
        String bounded = IncomingOffer.sanitizeFileName(huge.toString());
        assertEquals(IncomingOffer.MAX_NAME_CODE_POINTS, bounded.codePointCount(0, bounded.length()));
        assertTrue(bounded.endsWith("\u2026"));
        assertEquals(79, bounded.substring(0, bounded.length() - 1).length());

        StringBuilder emoji = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            emoji.append(new String(Character.toChars(0x1F600)));
        }
        String boundedEmoji = IncomingOffer.sanitizeFileName(emoji.toString());
        assertEquals(IncomingOffer.MAX_NAME_CODE_POINTS,
                boundedEmoji.codePointCount(0, boundedEmoji.length()));
        assertTrue(boundedEmoji.endsWith("\u2026"));
        // No broken surrogate remains.
        for (int i = 0; i < boundedEmoji.length(); i++) {
            if (Character.isHighSurrogate(boundedEmoji.charAt(i))) {
                assertTrue(i + 1 < boundedEmoji.length());
                assertTrue(Character.isLowSurrogate(boundedEmoji.charAt(i + 1)));
                i++;
            } else {
                assertFalse(Character.isLowSurrogate(boundedEmoji.charAt(i)));
            }
        }

        // Exactly the limit is not truncated.
        StringBuilder exact = new StringBuilder();
        for (int i = 0; i < IncomingOffer.MAX_NAME_CODE_POINTS; i++) {
            exact.append("b");
        }
        assertEquals(exact.toString(), IncomingOffer.sanitizeFileName(exact.toString()));
    }

    @Test
    public void formatsCountAndSizeWithBounds() {
        assertEquals("1 file", IncomingOffer.sanitize("a.bin", 1, 10).countText());
        assertEquals("3 files", IncomingOffer.sanitize("a.bin", 3, 10).countText());
        assertEquals("1 file", IncomingOffer.sanitize("a.bin", 0, 10).countText());
        assertEquals("1 file", IncomingOffer.sanitize("a.bin", -5, 10).countText());
        assertEquals("100000+ files",
                IncomingOffer.sanitize("a.bin", 100_001L, 10).countText());
        assertEquals("100000 files",
                IncomingOffer.sanitize("a.bin", 100_000L, 10).countText());

        assertEquals("0 B", IncomingOffer.formatBytes(0));
        assertEquals("0 B", IncomingOffer.formatBytes(-9));
        assertEquals("1023 B", IncomingOffer.formatBytes(1023));
        assertEquals("1.0 KiB", IncomingOffer.formatBytes(1024));
        assertEquals("1.5 MiB", IncomingOffer.formatBytes(1024 * 1024 + 512 * 1024));
        assertEquals("5.0 GiB", IncomingOffer.formatBytes(5L * 1024 * 1024 * 1024));
    }

    @Test
    public void senderLabelUsesLocalSavedNameOrNeutralFallback() {
        assertEquals("Work PC", IncomingOffer.senderLabel("Work PC"));
        assertEquals("Work PC", IncomingOffer.senderLabel("  Work\tPC "));
        assertEquals(IncomingOffer.FALLBACK_SENDER, IncomingOffer.senderLabel(null));
        assertEquals(IncomingOffer.FALLBACK_SENDER, IncomingOffer.senderLabel("   "));
        String evil = "Office\u202E\u0007"; // formatting + control stripped, name kept
        assertEquals("Office", IncomingOffer.senderLabel(evil));
    }

    @Test
    public void titleAndBodyPresentAllSanitizedFields() {
        IncomingOffer single = IncomingOffer.sanitize("holiday.mov", 1, 5L * 1024 * 1024 * 1024);
        assertEquals("Accept file from Work PC?", IncomingOffer.title("Work PC"));
        assertEquals("Accept file from Paired sender?", IncomingOffer.title(null));
        String body = single.body("Work PC");
        assertTrue(body.contains("From: Work PC\n"));
        assertTrue(body.contains("File: holiday.mov\n"));
        assertTrue(body.contains("Size: 5.0 GiB\n"));
        assertTrue(body.contains("Count: 1 file\n"));
        assertTrue(body.contains("Nothing has been saved yet"));

        IncomingOffer many = IncomingOffer.sanitize("\u202Ea\u0000b.mov", 3, 2048);
        String manyBody = many.body(null);
        assertTrue(manyBody.contains("From: Paired sender\n"));
        assertTrue(manyBody.contains("File: a b.mov\n"));
        assertTrue(manyBody.contains("Size: 2.0 KiB\n"));
        assertTrue(manyBody.contains("Count: 3 files\n"));
        assertFalse(manyBody.contains("\u202E"));
    }
}
