package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline tests for the simplified saved-PC send review and verification details. */
public class SendReviewTest {
    private static final String PIN =
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    private static final String SHA =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    public void titleUsesFriendlySavedPcName() {
        assertEquals("Send to Work PC?", SendReview.title("Work PC"));
        assertEquals("Send to Work PC?", SendReview.title("  Work   PC "));
        assertEquals("Send to Saved PC?", SendReview.title(null));
        assertEquals("Send to Saved PC?", SendReview.title("   "));
        assertFalse(SendReview.title("Work PC").contains(PIN));
    }

    @Test
    public void summaryShowsOnlyNameSanitizedFileSizeAndTransport() {
        String summary = SendReview.summary("Work PC", "holiday.mov", 5L * 1024 * 1024 * 1024, false);
        assertEquals("PC: Work PC\n"
                + "File: holiday.mov\n"
                + "Size: 5.0 GiB (5368709120 bytes)\n"
                + "Transport: Wi-Fi", summary);
        assertFalse(summary.contains("192.168."));
        assertFalse(summary.contains("Pinned key"));
        assertFalse(summary.contains("SHA-256"));
        assertFalse(summary.contains(PIN));

        String usb = SendReview.summary("Office PC", "notes.txt", 2048, true);
        assertTrue(usb.contains("PC: Office PC\n"));
        assertTrue(usb.contains("File: notes.txt\n"));
        assertTrue(usb.contains("Size: 2.0 KiB (2048 bytes)\n"));
        assertTrue(usb.contains("Transport: USB cable"));
    }

    @Test
    public void summarySanitizesAndBoundsHostileOrLongFileNames() {
        String hostile = SendReview.summary("Work PC", "\u202Eevil\u0000\u0007name.txt", -5, false);
        assertFalse(hostile.contains("\u202E"));
        assertFalse(hostile.contains("\u0000"));
        assertTrue(hostile.contains("File: evil name.txt\n"));
        assertTrue(hostile.contains("Size: 0 B (0 bytes)\n"));

        StringBuilder huge = new StringBuilder();
        for (int i = 0; i < 300; i++) {
            huge.append("z");
        }
        String bounded = SendReview.summary("Work PC", huge.toString(), 1024, false);
        String fileLine = bounded.substring(bounded.indexOf("File: ") + 6, bounded.indexOf("\nSize:"));
        assertEquals(IncomingOffer.MAX_NAME_CODE_POINTS, fileLine.codePointCount(0, fileLine.length()));
        assertTrue(fileLine.endsWith("\u2026"));
        assertTrue(SendReview.summary("Work PC", null, 10, false).contains("File: Unnamed file\n"));
    }

    @Test
    public void verificationDetailsCarryGroupedKeyHashAndAddress() {
        String details = SendReview.verification(PIN.toUpperCase(java.util.Locale.US), SHA,
                "192.168.1.20", 9450, false);
        assertTrue(details.startsWith("Pinned key:\n"));
        assertTrue(details.contains(SendReview.groupHex(PIN)));
        assertTrue(details.contains("Local SHA-256:\n" + SendReview.groupHex(SHA)));
        assertTrue(details.contains("Address: 192.168.1.20:9450"));
        assertFalse(details.contains(PIN.toUpperCase(java.util.Locale.US)));
        assertEquals("Address: 127.0.0.1:9440 via USB bridge",
                SendReview.verification(PIN, SHA, "192.168.1.20", 9450, true)
                        .substring(SendReview.verification(PIN, SHA, "192.168.1.20", 9450, true)
                                .indexOf("Address: ")));
        assertEquals("Address: [2001:db8::1]:9440",
                SendReview.verification(PIN, SHA, "2001:db8::1", 9440, false)
                        .substring(SendReview.verification(PIN, SHA, "2001:db8::1", 9440, false)
                                .indexOf("Address: ")));
    }

    @Test
    public void groupsHexLikeTheKeyPanelAndPassesThroughOtherText() {
        String grouped = SendReview.groupHex(PIN);
        String[] rows = grouped.split("\n");
        assertEquals(4, rows.length);
        for (String row : rows) {
            assertEquals(19, row.length());
            assertEquals(4, row.split(" ").length);
        }
        assertEquals(64, grouped.replace(" ", "").replace("\n", "").length());
        assertEquals("short-value", SendReview.groupHex("short-value"));
        assertEquals("", SendReview.groupHex(null));
    }

    @Test
    public void offlineTransportIsLabelledAndNeverUsesUsbOrLanWording() {
        assertEquals("Offline Wi-Fi", SendReview.transportLabel(false, true));
        assertEquals("USB cable", SendReview.transportLabel(true, true)); // USB never offline
        String summary = SendReview.summary("Work PC", "movie.mkv", 5L * 1024 * 1024 * 1024, false, true);
        assertTrue(summary.contains("Transport: Offline Wi-Fi"));
        assertFalse(summary.contains("Transport: Wi-Fi\n"));
        assertFalse(summary.contains("Transport: USB"));
        assertFalse(summary.contains("192.168."));
        // Verification details still carry the offline subnet host only when expanded.
        assertTrue(SendReview.verification(PIN, SHA, "192.168.43.20", 9440, false)
                .contains("Address: 192.168.43.20:9440"));
    }

    @Test
    public void transportLabelsAndReceiverAddress() {
        assertEquals("Wi-Fi", SendReview.transportLabel(false));
        assertEquals("Wi-Fi", SendReview.transportLabel(false, false));
        assertEquals("USB cable", SendReview.transportLabel(true));
        assertEquals("USB cable", SendReview.transportLabel(true, false));
        assertEquals("192.168.1.20:9440", SendReview.receiverAddress("192.168.1.20", 9440, false));
        assertEquals("127.0.0.1:9440 via USB bridge",
                SendReview.receiverAddress("192.168.1.20", 9440, true));
    }
}
