package com.fastshare.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Explicit, local trust store for remembered devices. Entries are created
 * only by a successful QR invitation pairing (after the user confirmed the
 * SAS on both ends) or by the user choosing "Remember" after a successful
 * manually pinned transfer. Advertisements and scanned data never add entries.
 *
 * <p>Persistence is a versioned, escaped text record stored in a key/value
 * {@link Store}; on Android that is an app-private SharedPreferences file.
 * Pure {@code java.*} so the rules and serialization can be tested offline.
 */
final class TrustedPeers {
    interface Store {
        String get(String key);

        void put(String key, String value);
    }

    static final String KEY = "peers.v1";
    static final int MAX_NAME_CHARS = 40;
    static final int MAX_ADDRESS_CHARS = 255;
    static final int MAX_PEERS = 64;
    private static final String FORMAT_HEADER = "v1";
    private static final String DEFAULT_INVITATION_NAME = "Paired PC";

    static final class Peer {
        final String pin;
        final String name;
        final String address;
        final long addedAtMs;
        final long lastUsedMs;

        Peer(String pin, String name, String address, long addedAtMs, long lastUsedMs) {
            this.pin = pin;
            this.name = name;
            this.address = address;
            this.addedAtMs = addedAtMs;
            this.lastUsedMs = lastUsedMs;
        }

        /** Short display form: first 8 and last 8 hex characters. */
        String shortPin() {
            return pin.substring(0, 8) + "\u2026" + pin.substring(pin.length() - 8);
        }
    }

    private final Store store;
    private final List<Peer> peers = new ArrayList<>();

    TrustedPeers(Store store) {
        this.store = store;
        load();
    }

    /** Peers ordered by most recently used, then by name. */
    synchronized List<Peer> all() {
        List<Peer> copy = new ArrayList<>(peers);
        Collections.sort(copy, new Comparator<Peer>() {
            @Override
            public int compare(Peer left, Peer right) {
                if (left.lastUsedMs != right.lastUsedMs) {
                    return left.lastUsedMs > right.lastUsedMs ? -1 : 1;
                }
                int byName = left.name.compareToIgnoreCase(right.name);
                if (byName != 0) {
                    return byName;
                }
                return left.pin.compareTo(right.pin);
            }
        });
        return copy;
    }

    synchronized int size() {
        return peers.size();
    }

    synchronized Peer find(String pin) {
        int index = indexOfPin(pin);
        return index < 0 ? null : peers.get(index);
    }

    /**
     * Add or update a remembered peer. Returns the stored peer, or {@code null}
     * when the pin, name or address is invalid. An empty address keeps an
     * existing saved address; a new peer may have no address yet.
     */
    synchronized Peer remember(String pin, String name, String address, long nowMs) {
        String normalizedPin = normalizePin(pin);
        if (normalizedPin == null) {
            return null;
        }
        String normalizedName = friendlyName(name, null);
        if (normalizedName == null) {
            return null;
        }
        String normalizedAddress = normalizeAddress(address);
        if (normalizedAddress == null) {
            return null;
        }
        long now = Math.max(0L, nowMs);
        int index = indexOfPin(normalizedPin);
        Peer updated;
        if (index >= 0) {
            Peer old = peers.get(index);
            String nextAddress = normalizedAddress.isEmpty() ? old.address : normalizedAddress;
            updated = new Peer(normalizedPin, normalizedName, nextAddress,
                    old.addedAtMs, Math.max(now, old.lastUsedMs));
            peers.set(index, updated);
        } else {
            if (peers.size() >= MAX_PEERS) {
                int oldest = 0;
                for (int probe = 1; probe < peers.size(); probe++) {
                    if (peers.get(probe).lastUsedMs < peers.get(oldest).lastUsedMs) {
                        oldest = probe;
                    }
                }
                peers.remove(oldest);
            }
            updated = new Peer(normalizedPin, normalizedName, normalizedAddress, now, now);
            peers.add(updated);
        }
        save();
        return updated;
    }

    /**
     * Record a successful use of a saved peer. A non-empty valid address
     * replaces the saved address; {@code null}/empty keeps the old one.
     */
    synchronized Peer touch(String pin, String address, long nowMs) {
        int index = indexOfPin(pin);
        if (index < 0) {
            return null;
        }
        Peer old = peers.get(index);
        String nextAddress = old.address;
        if (address != null && !address.trim().isEmpty()) {
            String normalized = normalizeAddress(address);
            if (normalized != null && !normalized.isEmpty()) {
                nextAddress = normalized;
            }
        }
        long now = Math.max(0L, nowMs);
        Peer updated = new Peer(old.pin, old.name, nextAddress, old.addedAtMs,
                Math.max(now, old.lastUsedMs));
        peers.set(index, updated);
        save();
        return updated;
    }

    /** Rename a saved peer. Returns the updated peer, or {@code null}. */
    synchronized Peer rename(String pin, String newName) {
        int index = indexOfPin(pin);
        if (index < 0) {
            return null;
        }
        String normalizedName = friendlyName(newName, null);
        if (normalizedName == null) {
            return null;
        }
        Peer old = peers.get(index);
        Peer updated = new Peer(old.pin, normalizedName, old.address,
                old.addedAtMs, old.lastUsedMs);
        peers.set(index, updated);
        save();
        return updated;
    }

    synchronized boolean forget(String pin) {
        int index = indexOfPin(pin);
        if (index < 0) {
            return false;
        }
        peers.remove(index);
        save();
        return true;
    }

    // ------------------------------------------------------------------
    // Normalization helpers
    // ------------------------------------------------------------------

    static String normalizePin(String pin) {
        if (pin == null) {
            return null;
        }
        String trimmed = pin.trim();
        return PeerPin.isHex64(trimmed) ? trimmed.toLowerCase(Locale.US) : null;
    }

    /**
     * Friendly display name: trims, collapses whitespace to single spaces and
     * limits to {@link #MAX_NAME_CHARS} code points. Returns {@code fallback}
     * when nothing usable remains ({@code null} when no fallback is given).
     */
    static String friendlyName(String raw, String fallback) {
        if (raw == null) {
            return fallback;
        }
        StringBuilder cleaned = new StringBuilder();
        boolean pendingSpace = false;
        int count = 0;
        for (int index = 0; index < raw.length(); ) {
            int codePoint = raw.codePointAt(index);
            index += Character.charCount(codePoint);
            if (Character.isISOControl(codePoint) || Character.isWhitespace(codePoint)
                    || codePoint == 0x2028 || codePoint == 0x2029) {
                if (cleaned.length() > 0) {
                    pendingSpace = true;
                }
                continue;
            }
            if (count >= MAX_NAME_CHARS) {
                break;
            }
            if (pendingSpace) {
                cleaned.append(' ');
                count++;
                pendingSpace = false;
                if (count >= MAX_NAME_CHARS) {
                    break;
                }
            }
            cleaned.appendCodePoint(codePoint);
            count++;
        }
        String value = cleaned.toString();
        return value.isEmpty() ? fallback : value;
    }

    /** Name for a paired PC invitation: first the invitation name, then the fallback. */
    static String invitationName(String invitationName, String host, String fallback) {
        String fromInvitation = friendlyName(invitationName, null);
        if (fromInvitation != null) {
            return fromInvitation;
        }
        String fromHost = friendlyName(host, null);
        if (fromHost != null) {
            return fromHost;
        }
        return fallback == null ? DEFAULT_INVITATION_NAME : fallback;
    }

    /**
     * Canonical address text, or {@code ""} for empty input. Returns
     * {@code null} when a non-empty address is malformed.
     */
    static String normalizeAddress(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        if (trimmed.length() > MAX_ADDRESS_CHARS) {
            return null;
        }
        PeerAddress.Parsed parsed = PeerAddress.parse(trimmed);
        if (parsed == null) {
            return null;
        }
        String formatted = PeerAddress.format(parsed.host, parsed.port);
        return formatted.length() > MAX_ADDRESS_CHARS ? null : formatted;
    }

    // ------------------------------------------------------------------
    // Persistence
    // ------------------------------------------------------------------

    private int indexOfPin(String pin) {
        String normalized = normalizePin(pin);
        if (normalized == null) {
            return -1;
        }
        for (int index = 0; index < peers.size(); index++) {
            if (peers.get(index).pin.equals(normalized)) {
                return index;
            }
        }
        return -1;
    }

    private void load() {
        peers.clear();
        String data;
        try {
            data = store.get(KEY);
        } catch (RuntimeException error) {
            return;
        }
        if (data == null || data.isEmpty()) {
            return;
        }
        try {
            String[] lines = data.split("\n", -1);
            if (lines.length == 0 || !FORMAT_HEADER.equals(lines[0])) {
                return;
            }
            for (int index = 1; index < lines.length && peers.size() < MAX_PEERS; index++) {
                String line = lines[index];
                if (line.isEmpty()) {
                    continue;
                }
                Peer peer = decodePeer(line);
                if (peer == null) {
                    continue;
                }
                int existing = indexOfPin(peer.pin);
                if (existing >= 0) {
                    peers.remove(existing);
                }
                peers.add(peer);
            }
        } catch (RuntimeException error) {
            peers.clear();
        }
    }

    private void save() {
        try {
            store.put(KEY, encode());
        } catch (RuntimeException ignored) {
            // Keep the in-memory list usable even if persistence is unavailable.
        }
    }

    private String encode() {
        StringBuilder out = new StringBuilder();
        out.append(FORMAT_HEADER);
        for (Peer peer : peers) {
            out.append('\n').append(peer.pin)
                    .append('\t').append(escape(peer.name))
                    .append('\t').append(escape(peer.address))
                    .append('\t').append(peer.addedAtMs)
                    .append('\t').append(peer.lastUsedMs);
        }
        return out.toString();
    }

    private static Peer decodePeer(String line) {
        String[] fields = line.split("\t", -1);
        if (fields.length != 5) {
            return null;
        }
        String pin = normalizePin(fields[0]);
        String name = unescape(fields[1]);
        String address = unescape(fields[2]);
        if (pin == null || name == null || address == null) {
            return null;
        }
        String normalizedName = friendlyName(name, null);
        if (normalizedName == null) {
            return null;
        }
        String normalizedAddress = normalizeAddress(address);
        if (normalizedAddress == null) {
            return null;
        }
        long addedAt;
        long lastUsed;
        try {
            addedAt = Long.parseLong(fields[3]);
            lastUsed = Long.parseLong(fields[4]);
        } catch (NumberFormatException error) {
            return null;
        }
        if (addedAt < 0 || lastUsed < 0) {
            return null;
        }
        return new Peer(pin, normalizedName, normalizedAddress, addedAt, lastUsed);
    }

    private static String escape(String value) {
        StringBuilder out = new StringBuilder(value.length());
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (character == '\\') {
                out.append("\\\\");
            } else if (character == '\t') {
                out.append("\\t");
            } else if (character == '\n') {
                out.append("\\n");
            } else if (character == '\r') {
                out.append("\\r");
            } else {
                out.append(character);
            }
        }
        return out.toString();
    }

    private static String unescape(String value) {
        StringBuilder out = new StringBuilder(value.length());
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (character != '\\') {
                out.append(character);
                continue;
            }
            if (index + 1 >= value.length()) {
                return null;
            }
            char next = value.charAt(++index);
            if (next == '\\') {
                out.append('\\');
            } else if (next == 't') {
                out.append('\t');
            } else if (next == 'n') {
                out.append('\n');
            } else if (next == 'r') {
                out.append('\r');
            } else {
                return null;
            }
        }
        return out.toString();
    }
}
