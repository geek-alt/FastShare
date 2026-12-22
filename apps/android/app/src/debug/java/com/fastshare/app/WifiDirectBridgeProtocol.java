package com.fastshare.app;

import com.fastshare.app.WifiDirectContract.Config;
import com.fastshare.app.WifiDirectContract.Outcome;

import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Shared v0.6B bridge request parser and fixed protocol codes. Pure Java so
 * JVM tests cover strict schema, replay/freshness inputs and status JSON.
 *
 * <p>Request JSON (exact keys, no extras):
 * {"session":"32 lowercase hex","config":"B1-A|B1-B|B1-C|B1-D",
 *  "seq":positive int,"op":"prepare|start|renew|status|stop",
 *  "ttl_ms":1000..8000,"peer":"MAC on join else empty","issued_ms":elapsed ms}
 */
final class WifiDirectBridgeProtocol {
    static final int MAX_REQUEST_CHARS = 4096;
    static final int MIN_TTL_MS = 1000;
    static final int MAX_TTL_MS = 8000;
    /** Allow up to 100 ms rounding when the host issued_ms is slightly ahead. */
    static final long CLOCK_SKEW_TOLERANCE_MS = 100L;

    static final String OP_PREPARE = "prepare";
    static final String OP_START = "start";
    static final String OP_RENEW = "renew";
    static final String OP_STATUS = "status";
    static final String OP_STOP = "stop";

    static final String STATE_PENDING = "pending";
    static final String STATE_READY = "ready";
    static final String STATE_STARTING = "starting";
    static final String STATE_CONNECTED = "connected";
    static final String STATE_STOPPING = "stopping";
    static final String STATE_STOPPED = "stopped";
    static final String STATE_ERROR = "error";

    static final String REASON_AWAITING_APPROVAL = "awaiting_approval";
    static final String REASON_APPROVED = "approved";
    static final String REASON_APPROVAL_DENIED = "approval_denied";
    static final String REASON_NOT_APPROVED = "not_approved";
    static final String REASON_STARTING = "starting";
    static final String REASON_CONNECTED = "connected";
    static final String REASON_ALREADY_STARTED = "already_started";
    static final String REASON_RENEWED = "renewed";
    static final String REASON_STOPPING = "stopping";
    static final String REASON_STOPPED = "stopped";
    static final String REASON_EXPIRED = "expired";
    static final String REASON_PAUSED = "paused";
    static final String REASON_ADAPTER_REFUSED = "adapter_refused";
    static final String REASON_ADAPTER_ERROR = "adapter_error";
    static final String REASON_ADAPTER_TIMEOUT = "adapter_timeout";
    static final String REASON_EVIDENCE_LOST = "evidence_lost";
    static final String REASON_EVIDENCE_EXPIRED = "evidence_expired";
    static final String REASON_EVIDENCE_TIMEOUT = "evidence_timeout";
    static final String REASON_HOST_HEARTBEAT_LOST = "host_heartbeat_lost";
    static final String REASON_PRESERVATION_UNSAFE = "preservation_unsafe";
    static final String REASON_CLEANUP_UNVERIFIED = "cleanup_unverified";

    /**
     * True only when no radio session is active or tearing down: the debug
     * adapter has no running session and the bridge is either unused or in a
     * terminal state whose cleanup was verified. Local file pickers launched
     * from the visible Activity remain gated on this idle state so staging or
     * export never overlaps an active radio session; Activity pause itself no
     * longer aborts service-owned radio work.
     */
    static boolean radioIdleForLocalPicker(String state, boolean cleanupVerified,
            boolean adapterRunning) {
        if (adapterRunning) {
            return false;
        }
        if (state == null) {
            return true;
        }
        return cleanupVerified
                && (STATE_STOPPED.equals(state) || STATE_ERROR.equals(state));
    }

    private static final Pattern SESSION = Pattern.compile("^[0-9a-f]{32}$");
    private static final Pattern MAC = Pattern.compile("^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$");

    private static final String[] KEYS = {
            "session", "config", "seq", "op", "ttl_ms", "peer", "issued_ms"
    };

    private WifiDirectBridgeProtocol() {
    }

    static final class Request {
        final String session;
        final Config config;
        final int seq;
        final String op;
        final int ttlMs;
        final String peer;
        final long issuedMs;

        Request(String session, Config config, int seq, String op, int ttlMs, String peer,
                long issuedMs) {
            this.session = session;
            this.config = config;
            this.seq = seq;
            this.op = op;
            this.ttlMs = ttlMs;
            this.peer = peer;
            this.issuedMs = issuedMs;
        }
    }

    /** Returns null for any malformed, unknown-key or out-of-range request. */
    static Request parseRequest(String text) {
        if (text == null || text.length() > MAX_REQUEST_CHARS) {
            return null;
        }
        Map<String, Object> map = parseFlatObject(text);
        if (map == null || map.size() != KEYS.length) {
            return null;
        }
        for (String key : KEYS) {
            if (!map.containsKey(key)) {
                return null;
            }
        }
        String session = asString(map.get("session"));
        String configCode = asString(map.get("config"));
        String op = asString(map.get("op"));
        String peer = asString(map.get("peer"));
        Long seqValue = asLong(map.get("seq"));
        Long ttlValue = asLong(map.get("ttl_ms"));
        Long issuedValue = asLong(map.get("issued_ms"));
        if (session == null || !SESSION.matcher(session).matches()
                || configCode == null || op == null || peer == null
                || seqValue == null || ttlValue == null || issuedValue == null) {
            return null;
        }
        Config config = Config.fromCode(configCode);
        if (config == null) {
            return null;
        }
        if (!(OP_PREPARE.equals(op) || OP_START.equals(op) || OP_RENEW.equals(op)
                || OP_STATUS.equals(op) || OP_STOP.equals(op))) {
            return null;
        }
        if (seqValue < 1L || seqValue > Integer.MAX_VALUE) {
            return null;
        }
        if (ttlValue < MIN_TTL_MS || ttlValue > MAX_TTL_MS) {
            return null;
        }
        if (issuedValue < 0L) {
            return null;
        }
        if (config.isJoin()) {
            if (!MAC.matcher(peer).matches()) {
                return null;
            }
        } else if (!peer.isEmpty()) {
            return null;
        }
        return new Request(session, config, seqValue.intValue(), op, ttlValue.intValue(), peer,
                issuedValue);
    }

    /** True when issued_ms is not more than 100 ms ahead and not older than ttl_ms. */
    static boolean isFresh(Request request, long nowElapsedMs) {
        long delta = nowElapsedMs - request.issuedMs;
        return delta >= -CLOCK_SKEW_TOLERANCE_MS && delta <= request.ttlMs;
    }

    /** Adapter cleanup outcomes that prove no owned radio resource remains. */
    static boolean cleanupVerified(Outcome outcome) {
        if (outcome == null || outcome.cleanup == null) {
            return false;
        }
        switch (outcome.cleanup) {
            case "not_needed_no_radio_operation":
            case "not_applicable_no_radio_operation":
            case "verified_no_owned_group":
            case "owned_group_absent_confirmed":
                return true;
            default:
                return false;
        }
    }

    private static String asString(Object value) {
        return value instanceof String ? (String) value : null;
    }

    private static Long asLong(Object value) {
        return value instanceof Long ? (Long) value : null;
    }

    /** Strict flat JSON object parser: string values and integer values only. */
    private static Map<String, Object> parseFlatObject(String text) {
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
            String key = parseString(text, pos);
            if (key == null || map.containsKey(key)) {
                return null;
            }
            skipWhitespace(text, pos);
            if (!consume(text, pos, ':')) {
                return null;
            }
            skipWhitespace(text, pos);
            Object value;
            if (peek(text, pos) == '"') {
                value = parseString(text, pos);
                if (value == null) {
                    return null;
                }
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

    private static String parseString(String text, int[] pos) {
        if (!consume(text, pos, '"')) {
            return null;
        }
        StringBuilder out = new StringBuilder();
        while (pos[0] < text.length()) {
            char c = text.charAt(pos[0]++);
            if (c == '"') {
                return out.toString();
            }
            if (c == '\\' || c < 0x20 || c > 0x7e || out.length() >= 128) {
                return null;
            }
            out.append(c);
        }
        return null;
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
        if (pos[0] == digits) {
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
