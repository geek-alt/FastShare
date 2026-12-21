package com.fastshare.app;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * Strict, side-effect-free parser for the Windows {@code ftx://pair?...}
 * invitation URI produced by {@code ftx_pairing::Invitation::to_uri}.
 *
 * <pre>
 * ftx://pair?v=1&amp;h=&lt;host&gt;&amp;p=&lt;port&gt;&amp;s=&lt;16-byte secret&gt;
 *   &amp;n=&lt;16-byte nonce&gt;&amp;f=&lt;32-byte SPKI fingerprint&gt;&amp;e=&lt;unix seconds&gt;&amp;name=&lt;display name&gt;
 * </pre>
 *
 * <p>Values are standard percent-encoded UTF-8 (no {@code +} for space) and
 * byte fields are canonical unpadded base64url. Unknown, duplicate or missing
 * parameters are rejected. The secret is validated but never exposed or
 * included in error messages. Used before any network call and testable
 * offline on a plain JVM.
 */
final class PairInvitation {
    static final String PREFIX = "ftx://pair?";
    static final int MAX_URI_CHARS = 4096;
    private static final int MAX_NAME_BYTES = 128;
    private static final String[] REQUIRED_KEYS = {"v", "h", "p", "s", "n", "f", "e", "name"};

    private final String raw;
    private final String host;
    private final int port;
    private final String fingerprintHex;
    private final String name;
    private final long expiresAt;

    private PairInvitation(String raw, String host, int port, String fingerprintHex,
                           String name, long expiresAt) {
        this.raw = raw;
        this.host = host;
        this.port = port;
        this.fingerprintHex = fingerprintHex;
        this.name = name;
        this.expiresAt = expiresAt;
    }

    static final class InvalidInvitationException extends Exception {
        InvalidInvitationException(String message) {
            super(message);
        }
    }

    static PairInvitation parse(String uri) throws InvalidInvitationException {
        if (uri == null) {
            throw new InvalidInvitationException("invitation is empty");
        }
        String trimmed = uri.trim();
        if (trimmed.isEmpty()) {
            throw new InvalidInvitationException("invitation is empty");
        }
        if (trimmed.length() > MAX_URI_CHARS) {
            throw new InvalidInvitationException("invitation is too long");
        }
        if (!trimmed.startsWith(PREFIX)) {
            throw new InvalidInvitationException("not a FastShare pairing invitation");
        }
        String query = trimmed.substring(PREFIX.length());
        if (query.isEmpty()) {
            throw new InvalidInvitationException("invitation has no parameters");
        }
        Map<String, String> values = new HashMap<>();
        for (String pair : query.split("&", -1)) {
            if (pair.isEmpty()) {
                throw new InvalidInvitationException("malformed invitation parameter");
            }
            int equals = pair.indexOf('=');
            if (equals <= 0) {
                throw new InvalidInvitationException("malformed invitation parameter");
            }
            String key = pair.substring(0, equals);
            String value = percentDecode(pair.substring(equals + 1));
            if (values.containsKey(key)) {
                throw new InvalidInvitationException("duplicate invitation parameter");
            }
            values.put(key, value);
        }
        for (String key : values.keySet()) {
            boolean known = false;
            for (String required : REQUIRED_KEYS) {
                if (required.equals(key)) {
                    known = true;
                    break;
                }
            }
            if (!known) {
                throw new InvalidInvitationException("unknown invitation parameter");
            }
        }
        for (String required : REQUIRED_KEYS) {
            if (!values.containsKey(required)) {
                throw new InvalidInvitationException("missing invitation parameter");
            }
        }
        if (!"1".equals(values.get("v"))) {
            throw new InvalidInvitationException("unsupported invitation version");
        }
        String host = values.get("h");
        if (!PeerAddress.isPlausibleHost(host)) {
            throw new InvalidInvitationException("invalid invitation host");
        }
        int port = PeerAddress.parsePort(values.get("p"));
        if (port < 0) {
            throw new InvalidInvitationException("invalid invitation port");
        }
        if (decodeBase64Url(values.get("s"), 16) == null) {
            throw new InvalidInvitationException("invalid invitation secret");
        }
        if (decodeBase64Url(values.get("n"), 16) == null) {
            throw new InvalidInvitationException("invalid invitation nonce");
        }
        byte[] fingerprint = decodeBase64Url(values.get("f"), 32);
        if (fingerprint == null) {
            throw new InvalidInvitationException("invalid invitation fingerprint");
        }
        long expiresAt = parseExpiry(values.get("e"));
        if (expiresAt < 0) {
            throw new InvalidInvitationException("invalid invitation expiry");
        }
        String name = values.get("name").trim();
        if (name.isEmpty()
                || name.getBytes(StandardCharsets.UTF_8).length > MAX_NAME_BYTES
                || hasControl(name)) {
            throw new InvalidInvitationException("invalid invitation name");
        }
        return new PairInvitation(trimmed, host, port, toHex(fingerprint), name, expiresAt);
    }

    /** Sanitized URI text to hand to JNI; never log or persist it. */
    String rawUri() {
        return raw;
    }

    String host() {
        return host;
    }

    int port() {
        return port;
    }

    /** 64 lowercase hex characters of the inviter's pinned SPKI. */
    String fingerprintHex() {
        return fingerprintHex;
    }

    String name() {
        return name;
    }

    long expiresAtSeconds() {
        return expiresAt;
    }

    /** Mirrors the Rust rule ({@code now > expires_at}). */
    boolean isExpired(long nowSeconds) {
        return nowSeconds > expiresAt;
    }

    String displayAddress() {
        return PeerAddress.format(host, port);
    }

    private static String percentDecode(String value) throws InvalidInvitationException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(value.length());
        int index = 0;
        while (index < value.length()) {
            char character = value.charAt(index);
            if (character == '%') {
                if (index + 2 >= value.length()) {
                    throw new InvalidInvitationException("invalid percent encoding");
                }
                int high = hexDigit(value.charAt(index + 1));
                int low = hexDigit(value.charAt(index + 2));
                if (high < 0 || low < 0) {
                    throw new InvalidInvitationException("invalid percent encoding");
                }
                bytes.write((high << 4) | low);
                index += 3;
            } else {
                int codePoint = value.codePointAt(index);
                index += Character.charCount(codePoint);
                byte[] encoded = new String(Character.toChars(codePoint))
                        .getBytes(StandardCharsets.UTF_8);
                bytes.write(encoded, 0, encoded.length);
            }
        }
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(bytes.toByteArray())).toString();
        } catch (CharacterCodingException error) {
            throw new InvalidInvitationException("invalid invitation encoding");
        }
    }

    private static int hexDigit(char character) {
        if (character >= '0' && character <= '9') {
            return character - '0';
        }
        if (character >= 'a' && character <= 'f') {
            return character - 'a' + 10;
        }
        if (character >= 'A' && character <= 'F') {
            return character - 'A' + 10;
        }
        return -1;
    }

    /** Canonical, unpadded base64url of exactly {@code expectedLength} bytes. */
    private static byte[] decodeBase64Url(String value, int expectedLength) {
        if (value == null || value.isEmpty() || value.indexOf('=') >= 0) {
            return null;
        }
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            boolean allowed = (character >= 'A' && character <= 'Z')
                    || (character >= 'a' && character <= 'z')
                    || (character >= '0' && character <= '9')
                    || character == '-' || character == '_';
            if (!allowed) {
                return null;
            }
        }
        byte[] decoded;
        try {
            decoded = Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException error) {
            return null;
        }
        if (decoded.length != expectedLength) {
            return null;
        }
        // Reject non-canonical trailing bits so one invitation has one encoding.
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(value)) {
            return null;
        }
        return decoded;
    }

    private static long parseExpiry(String value) {
        if (value == null || value.isEmpty() || value.length() > 20) {
            return -1L;
        }
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (character < '0' || character > '9') {
                return -1L;
            }
        }
        try {
            long parsed = Long.parseLong(value);
            return parsed < 0 ? -1L : parsed;
        } catch (NumberFormatException error) {
            return -1L;
        }
    }

    private static boolean hasControl(String value) {
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (Character.isISOControl(character) || character == 0x2028 || character == 0x2029) {
                return true;
            }
        }
        return false;
    }

    private static String toHex(byte[] bytes) {
        char[] digits = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int index = 0; index < bytes.length; index++) {
            int value = bytes[index] & 0xFF;
            out[index * 2] = digits[value >>> 4];
            out[index * 2 + 1] = digits[value & 0x0F];
        }
        return new String(out);
    }
}
