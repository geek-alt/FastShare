package com.fastshare.app;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure-Java request, response and native-reply protocol for the debug-only
 * local direct-file diagnostic. It deliberately knows nothing about Android,
 * paths or transfers: the bridge validates every field before any native call.
 *
 * <p>Request JSON has exactly fourteen keys:
 * session, seq, op, send, local_ip, peer_ip, port, peer_pin, bytes, android_seq,
 * windows_seq, issued_ms, age_ms, flags. Reply JSON has exactly three keys:
 * session, seq, result. No request credential is ever echoed in a reply.
 */
final class DirectFileProtocol {
    static final int MAX_REQUEST_CHARS = 4096;
    // Leaves room for the JSON wrapper inside the USB mailbox's 65536-byte cap.
    static final int MAX_RESPONSE_CHARS = 65000;
    static final int MAX_BYTES = 10_000_000;
    static final long MAX_FILE_BYTES = 100_000_000_000L;

    private static Long parsePayload(String text) {
        return parseUnsigned(text, 1L, MAX_FILE_BYTES);
    }
    static final int MAX_MONITOR_AGE_MS = 500;
    static final String REQUIRED_FLAGS = "11111";

    static final String OP_OPEN = "open";
    static final String OP_START = "start";
    static final String OP_RENEW = "renew";
    static final String OP_CANCEL = "cancel";
    static final String OP_CLOSE = "close";
    static final Set<String> OPS = new HashSet<>(Arrays.asList(
            OP_OPEN, OP_START, OP_RENEW, OP_CANCEL, OP_CLOSE));

    static final String RESULT_PENDING = "pending";
    static final String RESULT_OK = "ok";

    static final String KIND_IDLE = "idle";
    static final String KIND_STARTING = "starting";
    static final String KIND_LISTENING = "listening";
    static final String KIND_OFFER = "offer";
    static final String KIND_PROGRESS = "progress";
    static final String KIND_DONE = "done";
    static final String KIND_ERROR = "error";

    static final String KEY_NAME_HEX = "name_hex";
    static final String KEY_SHA256 = "sha256";
    static final int MAX_NAME_CHARS = 120;

    private static final Pattern SESSION = Pattern.compile("^[0-9a-f]{32}$");
    private static final Pattern LOWER_HEX_64 = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern LOWER_HEX = Pattern.compile("^[0-9a-f]+$");
    private static final Pattern ERROR_CODE = Pattern.compile("^[A-Za-z0-9_.-]{1,64}$");
    // Selected-mode basenames are portable ASCII only; one leading alphanumeric,
    // up to 120 characters total. No separators, controls or non-ASCII letters.
    private static final Pattern SELECTED_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._ -]{0,119}");
    private static final Set<String> RESERVED_WINDOWS_STEMS = new HashSet<>(Arrays.asList(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"));
    private static final String FIXTURE_NAME = "direct-test.bin";
    private static final String[] KEYS = {
            "session", "seq", "op", "send", "local_ip", "peer_ip", "port",
            "peer_pin", "bytes", "android_seq", "windows_seq", "issued_ms",
            "age_ms", "flags"
    };

    private DirectFileProtocol() {
    }

    static final class Request {
        final String session;
        final int seq;
        final String op;
        final boolean send;
        final String localIp;
        final String peerIp;
        final int port;
        final String peerPin;
        final long bytes;
        final long androidSeq;
        final long windowsSeq;
        final long issuedMs;
        final long ageMs;
        final String flags;
        /** Selected mode only: lowercase hex of the validated original basename. */
        final String nameHex;
        /** Selected mode only: 64 lowercase hex characters. */
        final String sha256;

        Request(String session, int seq, String op, boolean send, String localIp,
                String peerIp, int port, String peerPin, long bytes, long androidSeq,
                long windowsSeq, long issuedMs, long ageMs, String flags,
                String nameHex, String sha256) {
            this.session = session;
            this.seq = seq;
            this.op = op;
            this.send = send;
            this.localIp = localIp;
            this.peerIp = peerIp;
            this.port = port;
            this.peerPin = peerPin;
            this.bytes = bytes;
            this.androidSeq = androidSeq;
            this.windowsSeq = windowsSeq;
            this.issuedMs = issuedMs;
            this.ageMs = ageMs;
            this.flags = flags;
            this.nameHex = nameHex;
            this.sha256 = sha256;
        }

        boolean selected() {
            return nameHex != null && sha256 != null;
        }

        /** Decoded original basename for a validated selected request, else null. */
        String selectedName() {
            return nameHex == null ? null : decodeSelectedNameHex(nameHex);
        }
    }

    /** A strictly validated native status line. */
    static final class Status {
        final String raw;
        final String kind;
        final String offerHexName;
        final String offerName;
        final String errorCode;
        final long done;
        final long total;
        final long bytes;
        final long elapsedNs;
        final String sha256;
        final String receiptHex;
        final String receipt;

        private Status(String raw, String kind, String offerHexName, String offerName,
                String errorCode, long done, long total, long bytes, long elapsedNs,
                String sha256, String receiptHex, String receipt) {
            this.raw = raw;
            this.kind = kind;
            this.offerHexName = offerHexName;
            this.offerName = offerName;
            this.errorCode = errorCode;
            this.done = done;
            this.total = total;
            this.bytes = bytes;
            this.elapsedNs = elapsedNs;
            this.sha256 = sha256;
            this.receiptHex = receiptHex;
            this.receipt = receipt;
        }
    }

    static boolean isSession(String value) {
        return value != null && SESSION.matcher(value).matches();
    }

    static boolean isLowerHex64(String value) {
        return value != null && LOWER_HEX_64.matcher(value).matches();
    }

    static boolean isLowerHex(String value) {
        return value != null && (value.isEmpty() || (value.length() % 2 == 0
                && LOWER_HEX.matcher(value).matches()));
    }

    /**
     * Portable selected-mode basename: ASCII full match of
     * [A-Za-z0-9][A-Za-z0-9._ -]{0,119}, no trailing space or dot, not a
     * Windows reserved device stem and never the generated fixture name.
     */
    static boolean isSelectedName(String value) {
        if (value == null || !SELECTED_NAME.matcher(value).matches()) {
            return false;
        }
        char last = value.charAt(value.length() - 1);
        if (last == '.' || last == ' ') {
            return false;
        }
        int dot = value.indexOf('.');
        String stem = dot < 0 ? value : value.substring(0, dot);
        int end = stem.length();
        while (end > 0) {
            char c = stem.charAt(end - 1);
            if (c != ' ' && c != '.') {
                break;
            }
            end--;
        }
        if (RESERVED_WINDOWS_STEMS.contains(stem.substring(0, end).toUpperCase(Locale.ROOT))) {
            return false;
        }
        return !FIXTURE_NAME.equalsIgnoreCase(value);
    }

    /** Strictly decodes name_hex to a validated selected basename, else null. */
    static String decodeSelectedNameHex(String hex) {
        if (hex == null || hex.isEmpty() || hex.length() > MAX_NAME_CHARS * 2
                || (hex.length() % 2) != 0 || !LOWER_HEX.matcher(hex).matches()) {
            return null;
        }
        String name = decodeUtf8Hex(hex);
        return name != null && isSelectedName(name) ? name : null;
    }

    /** Strict canonical dotted-quad IPv4: four decimal octets, no leading zeros. */
    static boolean isCanonicalIpv4(String value) {
        if (value == null || value.isEmpty() || value.length() > 15) {
            return false;
        }
        int parts = 0;
        int index = 0;
        while (index <= value.length()) {
            int end = value.indexOf('.', index);
            if (end < 0) {
                end = value.length();
            }
            int length = end - index;
            if (length < 1 || length > 3) {
                return false;
            }
            if (length > 1 && value.charAt(index) == '0') {
                return false;
            }
            int octet = 0;
            for (int i = index; i < end; i++) {
                char c = value.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
                octet = octet * 10 + (c - '0');
            }
            if (octet > 255) {
                return false;
            }
            parts++;
            if (end == value.length()) {
                break;
            }
            index = end + 1;
            if (parts > 4) {
                return false;
            }
        }
        return parts == 4;
    }

    static boolean isPositiveInt(long value) {
        return value >= 1L && value <= Integer.MAX_VALUE;
    }

    /**
     * Strict flat request parser. It accepts only the exact fourteen keys,
     * lower-case hex strings where required and the five fixed operations.
     * Any extra, missing, duplicate, mistyped, out-of-range or non-canonical
     * value yields null (fail closed).
     */
    static Request parseRequest(String text) {
        if (text == null || text.length() > MAX_REQUEST_CHARS) {
            return null;
        }
        Map<String, Object> map = parseFlatObject(text);
        if (map == null) {
            return null;
        }
        boolean hasNameHex = map.containsKey(KEY_NAME_HEX);
        boolean hasSha256 = map.containsKey(KEY_SHA256);
        if (hasNameHex != hasSha256) {
            return null; // selected mode carries both keys or neither
        }
        if (map.size() != KEYS.length + (hasNameHex ? 2 : 0)) {
            return null;
        }
        for (String key : KEYS) {
            if (!map.containsKey(key)) {
                return null;
            }
        }
        String nameHex = null;
        String sha256 = null;
        if (hasNameHex) {
            nameHex = asString(map.get(KEY_NAME_HEX));
            sha256 = asString(map.get(KEY_SHA256));
            if (nameHex == null || sha256 == null
                    || decodeSelectedNameHex(nameHex) == null || !isLowerHex64(sha256)) {
                return null;
            }
        }
        String session = asString(map.get("session"));
        String op = asString(map.get("op"));
        Boolean send = asBoolean(map.get("send"));
        String localIp = asString(map.get("local_ip"));
        String peerIp = asString(map.get("peer_ip"));
        String peerPin = asString(map.get("peer_pin"));
        String flags = asString(map.get("flags"));
        Long seq = asLong(map.get("seq"));
        Long port = asLong(map.get("port"));
        Long bytes = asLong(map.get("bytes"));
        Long androidSeq = asLong(map.get("android_seq"));
        Long windowsSeq = asLong(map.get("windows_seq"));
        Long issuedMs = asLong(map.get("issued_ms"));
        Long ageMs = asLong(map.get("age_ms"));
        if (session == null || !isSession(session) || op == null || !OPS.contains(op)
                || send == null || localIp == null || peerIp == null || peerPin == null
                || flags == null || seq == null || port == null || bytes == null
                || androidSeq == null || windowsSeq == null || issuedMs == null
                || ageMs == null) {
            return null;
        }
        if (!isCanonicalIpv4(localIp) || !isCanonicalIpv4(peerIp)
                || localIp.equals(peerIp)) {
            return null;
        }
        if (!isPositiveInt(seq) || port < 1L || port > 65535L
                || bytes < 1L || bytes > (hasNameHex ? MAX_FILE_BYTES : MAX_BYTES)
                || !isPositiveInt(androidSeq) || !isPositiveInt(windowsSeq)
                || issuedMs < 0L || ageMs < 0L) {
            return null;
        }
        if (OP_OPEN.equals(op)) {
            if (!peerPin.isEmpty()) {
                return null;
            }
        } else if (OP_CLOSE.equals(op) || OP_CANCEL.equals(op)) {
            // Cancellation during open can precede the other endpoint's pin.
            if (!peerPin.isEmpty() && !isLowerHex64(peerPin)) return null;
        } else if (!isLowerHex64(peerPin)) {
            return null;
        }
        if (!REQUIRED_FLAGS.equals(flags)) {
            return null;
        }
        return new Request(session, seq.intValue(), op, send.booleanValue(), localIp, peerIp,
                port.intValue(), peerPin, bytes.longValue(), androidSeq.longValue(),
                windowsSeq.longValue(), issuedMs.longValue(), ageMs.longValue(), flags,
                nameHex, sha256);
    }

    /** Exact reply object; only session, seq and the fixed status string. */
    static String responseJson(String session, int seq, String result) {
        DiagJson j = new DiagJson();
        j.put("session", session);
        j.put("seq", seq);
        j.put("result", result);
        return j.done();
    }

    static String errorResult(String code) {
        if (code == null || !ERROR_CODE.matcher(code).matches()) {
            code = "error";
        }
        return "error " + code;
    }

    static boolean isOk(String raw) {
        return RESULT_OK.equals(raw);
    }

    static boolean isPinResponse(String raw) {
        return raw != null && raw.length() == 68 && raw.startsWith("pin ")
                && isLowerHex64(raw.substring(4));
    }

    static boolean isError(String raw) {
        if (raw == null || raw.length() > 80 || !raw.startsWith("error ")) {
            return false;
        }
        return ERROR_CODE.matcher(raw.substring(6)).matches();
    }

    static boolean isRawResult(String raw) {
        return isOk(raw) || isPinResponse(raw) || isError(raw) || parseStatus(raw) != null;
    }

    /**
     * Optional receiver timing reply: "timing PAYLOAD_NS VERIFIED_NS". Both
     * monotonic elapsed intervals are positive, payload &lt;= verification and
     * neither exceeds the native done ELAPSED_NS overall. Any absent, error,
     * malformed or out-of-range reply returns null so verified completion stays
     * unchanged and no timing is shown.
     */
    static Timing parseTiming(String raw, long overallNs) {
        if (raw == null || raw.length() > 96 || overallNs <= 0L) {
            return null;
        }
        String[] parts = raw.split(" ", -1);
        if (parts.length != 3 || !"timing".equals(parts[0])) {
            return null;
        }
        Long payload = parseUnsigned(parts[1], 1L, overallNs);
        Long verified = parseUnsigned(parts[2], 1L, overallNs);
        if (payload == null || verified == null
                || payload.longValue() > verified.longValue()) {
            return null;
        }
        return new Timing(payload.longValue(), verified.longValue());
    }

    static final class Timing {
        final long payloadNs;
        final long verifiedNs;

        Timing(long payloadNs, long verifiedNs) {
            this.payloadNs = payloadNs;
            this.verifiedNs = verifiedNs;
        }
    }

    /** Parses only the documented status-command replies; pin/ok return null. */
    static Status parseStatus(String raw) {
        if (raw == null || raw.length() > MAX_RESPONSE_CHARS
                || raw.indexOf('\n') >= 0 || raw.indexOf('\r') >= 0
                || raw.indexOf('\t') >= 0) {
            return null;
        }
        if (KIND_IDLE.equals(raw) || KIND_STARTING.equals(raw)
                || KIND_LISTENING.equals(raw)) {
            return new Status(raw, raw, null, null, null, 0L, 0L, 0L, 0L, null, null, null);
        }
        String[] parts = raw.split(" ", -1);
        if (parts.length == 0) {
            return null;
        }
        if (KIND_OFFER.equals(parts[0]) && parts.length == 3) {
            String hexName = parts[1];
            if (hexName.isEmpty() || hexName.length() > 512 || hexName.length() % 2 != 0
                    || !LOWER_HEX.matcher(hexName).matches()) {
                return null;
            }
            Long offered = parsePayload(parts[2]);
            if (offered == null) {
                return null;
            }
            String name = decodeUtf8Hex(hexName);
            if (name == null || name.isEmpty()) {
                return null;
            }
            return new Status(raw, KIND_OFFER, hexName, name, null, 0L, offered.longValue(),
                    0L, 0L, null, null, null);
        }
        if (KIND_PROGRESS.equals(parts[0]) && parts.length == 3) {
            Long done = parseUnsigned(parts[1], 0L, MAX_FILE_BYTES);
            Long total = parsePayload(parts[2]);
            if (done == null || total == null || done.longValue() > total.longValue()) {
                return null;
            }
            return new Status(raw, KIND_PROGRESS, null, null, null, done.longValue(),
                    total.longValue(), 0L, 0L, null, null, null);
        }
        if (KIND_DONE.equals(parts[0]) && parts.length == 5) {
            Long doneBytes = parsePayload(parts[1]);
            Long elapsedNs = parseUnsigned(parts[2], 0L, Long.MAX_VALUE);
            String sha = parts[3];
            String receiptHex = parts[4];
            if (doneBytes == null || elapsedNs == null || !isLowerHex64(sha)
                    || receiptHex.length() > 32768 || !isLowerHex(receiptHex)
                    || receiptHex.isEmpty()) {
                return null;
            }
            String receipt = decodeUtf8Hex(receiptHex);
            if (receipt == null || receipt.isEmpty()) {
                return null;
            }
            return new Status(raw, KIND_DONE, null, null, null, 0L, 0L,
                    doneBytes.longValue(), elapsedNs.longValue(), sha, receiptHex, receipt);
        }
        if (KIND_ERROR.equals(parts[0]) && parts.length == 2) {
            if (!ERROR_CODE.matcher(parts[1]).matches()) {
                return null;
            }
            return new Status(raw, KIND_ERROR, null, null, parts[1], 0L, 0L, 0L, 0L,
                    null, null, null);
        }
        return null;
    }

    private static Long parseUnsigned(String text, long min, long max) {
        if (text == null || text.isEmpty() || text.length() > 19) {
            return null;
        }
        if (text.length() > 1 && text.charAt(0) == '0') {
            return null;
        }
        long value = 0L;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < '0' || c > '9') {
                return null;
            }
            int digit = c - '0';
            if (value > (Long.MAX_VALUE - digit) / 10L) {
                return null;
            }
            value = value * 10L + digit;
        }
        return value >= min && value <= max ? Long.valueOf(value) : null;
    }

    static String utf8Hex(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            out.append(Character.forDigit((b >>> 4) & 0xf, 16));
            out.append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }

    static byte[] decodeLowerHex(String hex) {
        if (hex == null || hex.length() % 2 != 0 || !LOWER_HEX.matcher(hex).matches()) {
            return null;
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) ((hexDigit(hex.charAt(i * 2)) << 4) | hexDigit(hex.charAt(i * 2 + 1)));
        }
        return out;
    }

    static String decodeUtf8Hex(String hex) {
        byte[] bytes = decodeLowerHex(hex);
        if (bytes == null || bytes.length == 0) {
            return null;
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException error) {
            return null;
        }
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        return c - 'a' + 10;
    }

    static String asString(Object value) {
        return value instanceof String ? (String) value : null;
    }

    private static Boolean asBoolean(Object value) {
        return value instanceof Boolean ? (Boolean) value : null;
    }

    static Long asLong(Object value) {
        return value instanceof Long ? (Long) value : null;
    }

    /** Strict flat JSON object parser: strings, true/false and integers only. */
    static Map<String, Object> parseFlatObject(String text) {
        int[] pos = {0};
        skipWhitespace(text, pos);
        if (!consume(text, pos, '{')) {
            return null;
        }
        Map<String, Object> map = new HashMap<>();
        skipWhitespace(text, pos);
        if (peek(text, pos) == '}') {
            return null;
        }
        while (true) {
            skipWhitespace(text, pos);
            String key = parseString(text, pos, 64);
            if (key == null || map.containsKey(key)) {
                return null;
            }
            skipWhitespace(text, pos);
            if (!consume(text, pos, ':')) {
                return null;
            }
            skipWhitespace(text, pos);
            Object value;
            char c = peek(text, pos);
            if (c == '"') {
                value = parseString(text, pos, 512);
                if (value == null) {
                    return null;
                }
            } else if (c == 't') {
                if (!consumeLiteral(text, pos, "true")) {
                    return null;
                }
                value = Boolean.TRUE;
            } else if (c == 'f') {
                if (!consumeLiteral(text, pos, "false")) {
                    return null;
                }
                value = Boolean.FALSE;
            } else {
                value = parseInteger(text, pos);
                if (value == null) {
                    return null;
                }
            }
            map.put(key, value);
            skipWhitespace(text, pos);
            char next = peek(text, pos);
            if (next == ',') {
                pos[0]++;
                continue;
            }
            if (next == '}') {
                pos[0]++;
                break;
            }
            return null;
        }
        skipWhitespace(text, pos);
        return pos[0] == text.length() ? map : null;
    }

    private static String parseString(String text, int[] pos, int maxLength) {
        if (!consume(text, pos, '"')) {
            return null;
        }
        StringBuilder out = new StringBuilder();
        while (pos[0] < text.length()) {
            char c = text.charAt(pos[0]++);
            if (c == '"') {
                return out.toString();
            }
            if (c == '\\' || c < 0x20 || c > 0x7e || out.length() >= maxLength) {
                return null;
            }
            out.append(c);
        }
        return null;
    }

    private static boolean consumeLiteral(String text, int[] pos, String literal) {
        if (pos[0] + literal.length() > text.length()) {
            return false;
        }
        if (!text.regionMatches(pos[0], literal, 0, literal.length())) {
            return false;
        }
        pos[0] += literal.length();
        return true;
    }

    private static Long parseInteger(String text, int[] pos) {
        int start = pos[0];
        if (pos[0] < text.length() && text.charAt(pos[0]) == '-') {
            pos[0]++;
        }
        int digits = pos[0];
        while (pos[0] < text.length()) {
            char c = text.charAt(pos[0]);
            if (c < '0' || c > '9') {
                break;
            }
            pos[0]++;
        }
        if (pos[0] == digits || pos[0] - start > 19) {
            return null;
        }
        try {
            return Long.parseLong(text.substring(start, pos[0]));
        } catch (NumberFormatException error) {
            return null;
        }
    }

    private static void skipWhitespace(String text, int[] pos) {
        while (pos[0] < text.length()) {
            char c = text.charAt(pos[0]);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                pos[0]++;
            } else {
                break;
            }
        }
    }

    private static char peek(String text, int[] pos) {
        return pos[0] < text.length() ? text.charAt(pos[0]) : '\0';
    }

    private static boolean consume(String text, int[] pos, char expected) {
        if (pos[0] < text.length() && text.charAt(pos[0]) == expected) {
            pos[0]++;
            return true;
        }
        return false;
    }
}
