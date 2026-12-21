package com.fastshare.app;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Ephemeral, memory-only record of explicit "Find nearby" results.
 *
 * <p>An advertisement is only a hint. Its TXT {@code fp} value matches a saved
 * device only when it is a full 64-hex fingerprint identical to that saved
 * pin; then just the in-memory LAN address/port hint is refreshed. Nothing here
 * touches trust, saved addresses or preferences. Endpoints are strictly
 * numeric private LAN IPv4 addresses (never IPv6, loopback, link-local, public
 * or malformed) and, when the phone's current Wi-Fi subnet is known, must fall
 * inside that subnet; invalid or out-of-subnet advertisements are ignored.
 * Advertisements without a valid matching fingerprint are recorded as unknown
 * so the UI can invite pairing; they never authenticate or select a device.
 */
final class NearbyPeers {
    static final long HINT_TTL_MS = 120_000L;
    static final int MAX_UNKNOWN = 6;
    static final String FALLBACK_NAME = "Nearby device";
    /** Factual card label for an unpaired nearby PC; it only invites pairing. */
    static final String UNKNOWN_CARD_LABEL = "Seen nearby · Not paired";

    /** Factual saved-PC card label: "Saved" or "Seen nearby" (plus selection state). */
    static String savedCardLabel(boolean seenNearby, boolean selected) {
        String base = seenNearby ? "Seen nearby" : "Saved";
        return selected ? base + " · Selected" : base;
    }

    static final class Hint {
        final String host;
        final int port;
        final long seenAtMs;

        Hint(String host, int port, long seenAtMs) {
            this.host = host;
            this.port = port;
            this.seenAtMs = seenAtMs;
        }
    }

    static final class Unknown {
        /** Lowercase saved-pin candidate, or "" when the ad carried no valid fp. */
        final String pin;
        final String name;
        final String host;
        final int port;
        final long seenAtMs;

        Unknown(String pin, String name, String host, int port, long seenAtMs) {
            this.pin = pin;
            this.name = name;
            this.host = host;
            this.port = port;
            this.seenAtMs = seenAtMs;
        }

        String key() {
            return pin.isEmpty()
                    ? "ad:" + name + "|" + host + "|" + port
                    : "fp:" + pin;
        }
    }

    private final Map<String, Hint> hints = new LinkedHashMap<>();
    private final List<Unknown> unknowns = new ArrayList<>();

    static String normalizePin(String fingerprint) {
        if (fingerprint == null) {
            return "";
        }
        String trimmed = fingerprint.trim();
        return PeerPin.isHex64(trimmed) ? trimmed.toLowerCase(Locale.US) : "";
    }

    /**
     * Records one resolved advertisement and returns the matching saved pin
     * when {@code fingerprint} is a valid full 64-hex value equal to one of
     * {@code knownPins}; otherwise records/updates an unknown entry and
     * returns {@code null}.
     */
    static boolean isUsableEndpoint(String host, int port, LanSubnet localSubnet) {
        String safeHost = host == null ? "" : host.trim();
        return LanSubnet.isPrivateLanIpv4(safeHost) && port >= 1 && port <= 65535
                && (localSubnet == null || localSubnet.contains(safeHost));
    }

    String observe(String advertisedName, String host, int port, String fingerprint,
                   Set<String> knownPins, LanSubnet localSubnet, long nowMs) {
        String pin = normalizePin(fingerprint);
        String safeHost = host == null ? "" : host.trim();
        boolean usableEndpoint = isUsableEndpoint(safeHost, port, localSubnet);
        boolean known = !pin.isEmpty() && knownPins != null && knownPins.contains(pin);
        if (known) {
            if (usableEndpoint) {
                hints.put(pin, new Hint(safeHost, port, nowMs));
            }
            removeUnknownByPin(pin);
            return pin;
        }
        if (!usableEndpoint) {
            // Invalid, non-private, IPv6 or out-of-subnet advertisements are
            // ignored completely and never create a card or hint.
            return null;
        }
        String safeName = TrustedPeers.friendlyName(advertisedName, FALLBACK_NAME);
        if (safeName == null || safeName.isEmpty()) {
            safeName = FALLBACK_NAME;
        }
        String key = pin.isEmpty()
                ? "ad:" + safeName + "|" + safeHost + "|" + port
                : "fp:" + pin;
        for (int index = 0; index < unknowns.size(); index++) {
            if (unknowns.get(index).key().equals(key)) {
                unknowns.set(index, new Unknown(pin, safeName, safeHost, port, nowMs));
                return null;
            }
        }
        if (unknowns.size() >= MAX_UNKNOWN) {
            int oldest = 0;
            for (int index = 1; index < unknowns.size(); index++) {
                if (unknowns.get(index).seenAtMs < unknowns.get(oldest).seenAtMs) {
                    oldest = index;
                }
            }
            unknowns.remove(oldest);
        }
        unknowns.add(new Unknown(pin, safeName, safeHost, port, nowMs));
        return null;
    }

    /** Fresh ephemeral address/port hint for a saved pin, or {@code null}. */
    Hint hintFor(String pin, long nowMs) {
        String key = normalizePin(pin);
        if (key.isEmpty()) {
            return null;
        }
        Hint hint = hints.get(key);
        if (hint == null) {
            return null;
        }
        if (nowMs - hint.seenAtMs > HINT_TTL_MS) {
            hints.remove(key);
            return null;
        }
        return hint;
    }

    boolean hasFreshHint(String pin, long nowMs) {
        return hintFor(pin, nowMs) != null;
    }

    /** Fresh unknown entries; expired entries and pins that are now saved are dropped. */
    List<Unknown> unknowns(long nowMs, Set<String> knownPins) {
        List<Unknown> fresh = new ArrayList<>();
        Iterator<Unknown> iterator = unknowns.iterator();
        while (iterator.hasNext()) {
            Unknown entry = iterator.next();
            boolean expired = nowMs - entry.seenAtMs > HINT_TTL_MS;
            boolean nowSaved = !entry.pin.isEmpty() && knownPins != null
                    && knownPins.contains(entry.pin);
            if (expired || nowSaved) {
                iterator.remove();
                continue;
            }
            fresh.add(entry);
        }
        return fresh;
    }

    /** Drops expired hints and unknown entries (called before card/signature refresh). */
    void pruneExpired(long nowMs) {
        hints.values().removeIf(hint -> nowMs - hint.seenAtMs > HINT_TTL_MS);
        unknowns.removeIf(entry -> nowMs - entry.seenAtMs > HINT_TTL_MS);
    }

    /**
     * Milliseconds until the earliest live hint/unknown expires (one-shot badge
     * refresh), or -1 when nothing is cached. Expiry itself is "now - seenAt >
     * HINT_TTL_MS", so the returned delay is the first millisecond at which the
     * entry is stale.
     */
    long nextExpiryDelayMs(long nowMs) {
        long soonest = Long.MAX_VALUE;
        for (Hint hint : hints.values()) {
            long remaining = hint.seenAtMs + HINT_TTL_MS + 1L - nowMs;
            if (remaining < soonest) {
                soonest = remaining;
            }
        }
        for (Unknown entry : unknowns) {
            long remaining = entry.seenAtMs + HINT_TTL_MS + 1L - nowMs;
            if (remaining < soonest) {
                soonest = remaining;
            }
        }
        return soonest == Long.MAX_VALUE ? -1L : Math.max(0L, soonest);
    }

    void clear() {
        hints.clear();
        unknowns.clear();
    }

    private void removeUnknownByPin(String pin) {
        Iterator<Unknown> iterator = unknowns.iterator();
        while (iterator.hasNext()) {
            if (pin.equals(iterator.next().pin)) {
                iterator.remove();
            }
        }
    }
}
