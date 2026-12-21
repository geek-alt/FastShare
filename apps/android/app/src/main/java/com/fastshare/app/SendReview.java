package com.fastshare.app;

/**
 * Presentation text for the simplified saved-PC send review and its
 * expandable verification details. The main summary carries only the friendly
 * saved PC name, a sanitized/bounded file name, the size and the transport;
 * keys, the local SHA-256 and the receiver address live only in the
 * verification section (collapsed by default in the saved-PC path). The manual
 * flow keeps its full inline verification dialog unchanged.
 */
final class SendReview {
    static final String LABEL_WIFI = "Wi-Fi";
    static final String LABEL_USB = "USB cable";
    static final String LABEL_OFFLINE = "Offline Wi-Fi";

    private SendReview() {
    }

    static String transportLabel(boolean usb) {
        return transportLabel(usb, false);
    }

    static String transportLabel(boolean usb, boolean offline) {
        if (usb) {
            return LABEL_USB;
        }
        return offline ? LABEL_OFFLINE : LABEL_WIFI;
    }

    static String title(String savedPeerName) {
        return "Send to " + TrustedPeers.friendlyName(savedPeerName, "Saved PC") + "?";
    }

    /** Main, always-visible summary: friendly PC name, sanitized file, size, transport. */
    static String summary(String savedPeerName, String rawFileName, long sizeBytes, boolean usb) {
        return summary(savedPeerName, rawFileName, sizeBytes, usb, false);
    }

    static String summary(String savedPeerName, String rawFileName, long sizeBytes, boolean usb,
                          boolean offline) {
        String pc = TrustedPeers.friendlyName(savedPeerName, "Saved PC");
        String file = IncomingOffer.sanitizeFileName(rawFileName);
        long safeSize = Math.max(0L, sizeBytes);
        return "PC: " + pc + "\n"
                + "File: " + file + "\n"
                + "Size: " + IncomingOffer.formatBytes(safeSize) + " (" + safeSize + " bytes)\n"
                + "Transport: " + transportLabel(usb, offline);
    }

    /** Receiver address line (USB mode names the fixed loopback bridge). */
    static String receiverAddress(String host, int port, boolean usb) {
        if (usb) {
            return ConnectionMode.usbAddress() + " via USB bridge";
        }
        return PeerAddress.format(host, port);
    }

    /** Expandable verification details: pinned key, local SHA-256 and address. */
    static String verification(String pin, String localSha256, String host, int port, boolean usb) {
        String safePin = pin == null ? "" : pin.trim().toLowerCase(java.util.Locale.US);
        String safeHash = localSha256 == null ? "" : localSha256.trim().toLowerCase(java.util.Locale.US);
        return "Pinned key:\n" + groupHex(safePin) + "\n"
                + "Local SHA-256:\n" + groupHex(safeHash) + "\n"
                + "Address: " + receiverAddress(host, port, usb);
    }

    /** Four readable rows of four 4-character groups (same layout as My key). */
    static String groupHex(String value) {
        if (value == null) {
            return "";
        }
        if (value.length() != 64) {
            return value;
        }
        StringBuilder grouped = new StringBuilder(4 * 20);
        for (int row = 0; row < 4; row++) {
            if (row > 0) {
                grouped.append('\n');
            }
            for (int group = 0; group < 4; group++) {
                if (group > 0) {
                    grouped.append(' ');
                }
                int start = row * 16 + group * 4;
                grouped.append(value, start, start + 4);
            }
        }
        return grouped.toString();
    }
}
