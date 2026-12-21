package com.fastshare.app;

import java.util.Locale;

/**
 * Pure validation and UX helpers for Android-to-Android pairing on existing
 * Wi-Fi. Native hostInvitation output is accepted only after mutual confirm:
 * {@code OK\n<64hex pin>\n<numeric remote IP>\n<single-line display name>}.
 * No URI is parsed, logged or stored here.
 */
final class HostInvitationSupport {
    static final int TIMEOUT_SECONDS = 90;
    static final int DEFAULT_PORT = 9440;
    static final int MAX_ERROR_CHARS = 200;

    static final class Result {
        final boolean ok;
        final String pin;
        final String host;
        final String displayName;
        final String error;

        private Result(boolean ok, String pin, String host, String displayName, String error) {
            this.ok = ok;
            this.pin = pin;
            this.host = host;
            this.displayName = displayName;
            this.error = error;
        }

        static Result success(String pin, String host, String displayName) {
            return new Result(true, pin, host, displayName, null);
        }

        static Result failure(String error) {
            return new Result(false, null, null, null,
                    error == null || error.isEmpty() ? "pairing failed" : error);
        }
    }

    private HostInvitationSupport() {
    }

    static Result parse(String output) {
        if (output == null) {
            return Result.failure("the native engine returned no result");
        }
        String[] lines = output.split("\n", -1);
        int end = lines.length;
        while (end > 0 && cleanLine(lines[end - 1]).isEmpty()) {
            end--;
        }
        if (end == 0) {
            return Result.failure("the native engine returned no result");
        }
        String first = cleanLine(lines[0]);
        if ("OK".equals(first)) {
            if (end != 4) {
                return Result.failure("unexpected pairing response");
            }
            String pin = cleanLine(lines[1]);
            String host = cleanLine(lines[2]);
            String displayName = TrustedPeers.friendlyName(cleanLine(lines[3]), null);
            if (!PeerPin.isHex64(pin) || !PeerAddress.isNumericHost(host)
                    || displayName == null || displayName.isEmpty()) {
                return Result.failure("unexpected pairing response");
            }
            return Result.success(pin.toLowerCase(Locale.US), host, displayName);
        }
        if ("ERR".equals(first)) {
            StringBuilder detail = new StringBuilder();
            for (int index = 1; index < end; index++) {
                String line = cleanLine(lines[index]);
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
            return Result.failure(text);
        }
        return Result.failure("unexpected pairing response");
    }

    /** Saved address for a hosted Android peer (fixed standard LAN receive port). */
    static String savedAddress(String numericHost) {
        return PeerAddress.format(numericHost, DEFAULT_PORT);
    }

    static boolean expired(long remainingMs) {
        return remainingMs <= 0L;
    }

    static long remainingSeconds(long remainingMs) {
        if (remainingMs <= 0L) {
            return 0L;
        }
        return (remainingMs + 999L) / 1000L;
    }

    static String countdownLabel(long remainingMs) {
        long seconds = remainingSeconds(remainingMs);
        long minutes = seconds / 60L;
        long rest = seconds % 60L;
        return "Expires in " + minutes + ":" + (rest < 10L ? "0" : "") + rest;
    }

    /** Generic device-worded guidance for host/Android-to-Android pairing failures. */
    static String guidanceForError(String error) {
        String normalized = error == null ? "" : error.trim().toLowerCase(Locale.US);
        if (normalized.contains("local network route unavailable")) {
            return HostNetworkSelector.ROUTE_GUIDANCE;
        }
        if (normalized.contains("invitation expired") || normalized.contains("expired")) {
            return "The pairing QR code expired — nothing was paired. Show a fresh QR code and try again.";
        }
        if (normalized.contains("timed out") || normalized.contains("timeout")) {
            return "Pairing timed out — nothing was paired. Check that both devices are on the same Wi-Fi and try again.";
        }
        if (normalized.contains("connection failed") || normalized.contains("connect")) {
            return "Couldn't reach the other device — nothing was paired. Check that both devices are on the same Wi-Fi, allow local-network access for FastShare, and turn off any VPN that blocks local devices.";
        }
        if (normalized.contains("pairing declined") || normalized.contains("sas")) {
            return "The codes didn't match, or confirmation wasn't completed on both devices — nothing was saved.";
        }
        if (normalized.contains("pairing rejected")) {
            return "The other device declined the pairing request — nothing was saved.";
        }
        if (normalized.contains("invalid device name")) {
            return "This phone's device name isn't valid — shorten it under Details and try again.";
        }
        if (normalized.contains("invalid invitation")) {
            return "That invitation isn't valid — create a fresh QR code on the other device and try again.";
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
