package com.fastshare.app;

/**
 * Strict parser for the native {@code joinInvitation} result:
 * {@code "OK\n" + 64-hex SPKI + "\n" + numeric host} or
 * {@code "ERR\n" + fixed error text}.
 *
 * <p>Trust is saved only after a fully valid {@code OK} result with a 64-hex
 * fingerprint and a numeric host. Anything else is treated as a failure.
 */
final class PairingResult {
    static final int MAX_ERROR_CHARS = 200;
    final boolean ok;
    final String pin;
    final String host;
    final String error;

    private PairingResult(boolean ok, String pin, String host, String error) {
        this.ok = ok;
        this.pin = pin;
        this.host = host;
        this.error = error;
    }

    static PairingResult success(String pin, String host) {
        return new PairingResult(true, pin, host, null);
    }

    static PairingResult failure(String error) {
        return new PairingResult(false, null, null,
                error == null || error.isEmpty() ? "pairing failed" : error);
    }

    static PairingResult parse(String output) {
        if (output == null) {
            return failure("the native engine returned no result");
        }
        String[] rawLines = output.split("\n", -1);
        int end = rawLines.length;
        while (end > 0 && rawLines[end - 1].trim().isEmpty()) {
            end--;
        }
        if (end == 0) {
            return failure("the native engine returned no result");
        }
        String first = cleanLine(rawLines[0]);
        if ("OK".equals(first)) {
            if (end != 3) {
                return failure("unexpected pairing response");
            }
            String pin = cleanLine(rawLines[1]);
            String host = cleanLine(rawLines[2]);
            if (!PeerPin.isHex64(pin) || !PeerAddress.isNumericHost(host)) {
                return failure("unexpected pairing response");
            }
            return success(pin.toLowerCase(java.util.Locale.US), host);
        }
        if ("ERR".equals(first)) {
            StringBuilder detail = new StringBuilder();
            for (int index = 1; index < end; index++) {
                String line = cleanLine(rawLines[index]);
                if (line.isEmpty()) {
                    continue;
                }
                if (detail.length() > 0) {
                    detail.append(" | ");
                }
                detail.append(line);
            }
            String text = detail.length() == 0 ? "pairing failed" : detail.toString();
            if (text.length() > MAX_ERROR_CHARS) {
                text = text.substring(0, MAX_ERROR_CHARS);
            }
            return failure(text);
        }
        return failure("unexpected pairing response");
    }

    /**
     * Turns a fixed native pairing failure into actionable guidance so an
     * expiry, timeout, unreachable PC or blocked local network is never silent.
     * All inputs are the native bridge's own fixed strings (never peer text).
     */
    static String guidanceForError(String error) {
        return guidanceForError(error, true);
    }

    /** Device-generic guidance for normal Wi-Fi; PC wording is kept for Offline/USB flows. */
    static String guidanceForError(String error, boolean pcWording) {
        String normalized = error == null ? "" : error.trim().toLowerCase(java.util.Locale.US);
        String other = pcWording ? "your PC" : "the other device";
        if (normalized.contains("local network route unavailable")) {
            return HostNetworkSelector.ROUTE_GUIDANCE;
        }
        if (normalized.contains("invitation expired") || normalized.contains("expired")) {
            return "This invitation has expired — nothing was paired. "
                    + "Create a fresh QR code on " + other + " and scan it again.";
        }
        if (normalized.contains("timed out") || normalized.contains("timeout")) {
            return "Pairing timed out — nothing was paired. "
                    + "Check that both devices are on the same Wi-Fi and try a fresh QR code from " + other + ".";
        }
        if (normalized.contains("connection failed") || normalized.contains("connect")) {
            return "Couldn't reach " + other + " — nothing was paired. "
                    + "Check that both devices are on the same Wi-Fi, allow local-network access for FastShare, "
                    + "and turn off any VPN or Wi-Fi isolation that blocks local devices.";
        }
        if (normalized.contains("pairing declined") || normalized.contains("sas")) {
            return "The codes didn't match, or confirmation wasn't completed on both devices — nothing was saved.";
        }
        if (normalized.contains("pairing rejected")) {
            return pcWording
                    ? "Your PC declined the pairing request — nothing was saved."
                    : "The other device declined the pairing request — nothing was saved.";
        }
        if (normalized.contains("invalid device name")) {
            return "The phone's device name isn't valid — shorten it under Details and try again.";
        }
        if (normalized.contains("invalid invitation")) {
            return "That invitation isn't valid — nothing was sent. Create a fresh QR code on " + other + " and try again.";
        }
        String detail = error == null || error.trim().isEmpty() ? "pairing failed" : error.trim();
        return "Pairing failed — " + detail + ".";
    }

    private static String cleanLine(String line) {
        if (line == null) {
            return "";
        }
        StringBuilder cleaned = new StringBuilder(line.length());
        for (int index = 0; index < line.length(); index++) {
            char character = line.charAt(index);
            if (character != '\r' && !Character.isISOControl(character)) {
                cleaned.append(character);
            }
        }
        return cleaned.toString().trim();
    }
}
