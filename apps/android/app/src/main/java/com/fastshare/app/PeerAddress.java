package com.fastshare.app;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Host:port parsing, numeric-host validation and canonical formatting shared
 * by manual entry, remembered devices and pairing results. Uses only
 * {@code java.*} so the rules can be tested offline on a plain JVM.
 */
final class PeerAddress {
    static final int MAX_HOST_CHARS = 255;
    private static final int MAX_PORT_DIGITS = 5;

    private PeerAddress() {
    }

    static final class Parsed {
        final String host;
        final int port;

        Parsed(String host, int port) {
            this.host = host;
            this.port = port;
        }
    }

    /**
     * Parses {@code host:port} or {@code [IPv6]:port}. Unbracketed IPv6 is
     * rejected because a trailing {@code :port} would be ambiguous. Returns
     * {@code null} when malformed.
     */
    static Parsed parse(String raw) {
        if (raw == null) {
            return null;
        }
        String value = raw.trim();
        if (value.isEmpty() || value.length() > MAX_HOST_CHARS + 8) {
            return null;
        }
        String host;
        String portText;
        if (value.charAt(0) == '[') {
            int close = value.indexOf(']');
            if (close <= 1 || close + 1 >= value.length() || value.charAt(close + 1) != ':') {
                return null;
            }
            host = value.substring(1, close);
            portText = value.substring(close + 2);
            if (host.indexOf('[') >= 0 || host.indexOf(']') >= 0 || host.indexOf(':') < 0) {
                return null;
            }
        } else {
            int colon = value.lastIndexOf(':');
            if (colon <= 0 || colon == value.length() - 1) {
                return null;
            }
            host = value.substring(0, colon);
            portText = value.substring(colon + 1);
            if (host.indexOf(':') >= 0) {
                return null;
            }
        }
        if (!isPlausibleHost(host)) {
            return null;
        }
        int port = parsePort(portText);
        if (port < 0) {
            return null;
        }
        return new Parsed(host, port);
    }

    /** Canonical text form; IPv6 literals are bracketed. */
    static String format(String host, int port) {
        String safeHost = host == null ? "" : host;
        if (safeHost.indexOf(':') >= 0 && !(safeHost.startsWith("[") && safeHost.endsWith("]"))) {
            safeHost = "[" + safeHost + "]";
        }
        return safeHost + ":" + port;
    }

    static boolean isPlausibleHost(String host) {
        if (host == null || host.isEmpty() || host.length() > MAX_HOST_CHARS) {
            return false;
        }
        for (int index = 0; index < host.length(); index++) {
            char character = host.charAt(index);
            if (character <= 0x20 || character == 0x7F || Character.isWhitespace(character)
                    || Character.isISOControl(character)) {
                return false;
            }
            if (character == '/' || character == '\\' || character == '?' || character == '#'
                    || character == '@' || character == '[' || character == ']'
                    || character == '%') {
                return false;
            }
        }
        return true;
    }

    /** Parses an ASCII decimal port in 1..65535, or returns -1. */
    static int parsePort(String text) {
        if (text == null || text.isEmpty() || text.length() > MAX_PORT_DIGITS
                || (text.length() > 1 && text.charAt(0) == '0')) {
            return -1;
        }
        int value = 0;
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            if (character < '0' || character > '9') {
                return -1;
            }
            value = value * 10 + (character - '0');
        }
        return value >= 1 && value <= 65535 ? value : -1;
    }

    /**
     * Strict numeric host: dotted-quad IPv4 with each octet 0..255 (no leading
     * zeros) or an IPv6 literal. Names are never resolved here.
     */
    static boolean isNumericHost(String host) {
        if (host == null || host.isEmpty() || host.length() > MAX_HOST_CHARS) {
            return false;
        }
        if (host.indexOf(':') >= 0) {
            for (int index = 0; index < host.length(); index++) {
                char character = host.charAt(index);
                boolean allowed = (character >= '0' && character <= '9')
                        || (character >= 'a' && character <= 'f')
                        || (character >= 'A' && character <= 'F')
                        || character == ':' || character == '.';
                if (!allowed) {
                    return false;
                }
            }
            try {
                // Only literal characters reach here, so no DNS lookup occurs.
                return InetAddress.getByName(host) instanceof Inet6Address;
            } catch (UnknownHostException | SecurityException error) {
                return false;
            }
        }
        return isIpv4Literal(host);
    }

    static boolean isIpv4Literal(String host) {
        int octets = 0;
        int index = 0;
        while (index < host.length()) {
            int start = index;
            int value = 0;
            while (index < host.length() && host.charAt(index) != '.') {
                char character = host.charAt(index);
                if (character < '0' || character > '9') {
                    return false;
                }
                value = value * 10 + (character - '0');
                index++;
                if (index - start > 3) {
                    return false;
                }
            }
            int length = index - start;
            if (length == 0 || (length > 1 && host.charAt(start) == '0') || value > 255) {
                return false;
            }
            octets++;
            if (index < host.length()) {
                if (host.charAt(index) != '.') {
                    return false;
                }
                index++;
                if (index == host.length()) {
                    return false;
                }
            }
        }
        return octets == 4;
    }

    /** True when the host is loopback or an RFC 1918 private IPv4 literal. */
    static boolean isPrivateOrLoopbackIpv4(String host) {
        if (!isIpv4Literal(host)) {
            return false;
        }
        String[] parts = host.split("\\.");
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        return first == 10
                || (first == 172 && second >= 16 && second <= 31)
                || (first == 192 && second == 168)
                || first == 127;
    }
}
