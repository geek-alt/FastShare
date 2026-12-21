package com.fastshare.app;

import java.util.List;

/**
 * Pure last-selected-PC memory. With exactly one saved trusted PC that PC is
 * restored automatically; with multiple saved PCs only an explicit, valid last
 * selection by pin is restored. Nothing here connects, pairs or modifies trust.
 */
final class PeerSelectionMemory {
    static final String KEY_LAST_SELECTED_PIN = "last_selected_peer_pin";

    interface Store {
        String get(String key);

        void put(String key, String value);
    }

    private PeerSelectionMemory() {
    }

    static String chooseInitialPin(List<TrustedPeers.Peer> saved, String storedPin) {
        if (saved == null || saved.isEmpty()) {
            return null;
        }
        String normalizedStored = TrustedPeers.normalizePin(storedPin);
        if (saved.size() == 1) {
            TrustedPeers.Peer only = saved.get(0);
            return only == null ? null : TrustedPeers.normalizePin(only.pin);
        }
        if (normalizedStored == null) {
            return null;
        }
        for (TrustedPeers.Peer peer : saved) {
            if (peer != null && normalizedStored.equals(TrustedPeers.normalizePin(peer.pin))) {
                return normalizedStored;
            }
        }
        return null;
    }

    static String read(Store store) {
        if (store == null) {
            return null;
        }
        try {
            return TrustedPeers.normalizePin(store.get(KEY_LAST_SELECTED_PIN));
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    static void write(Store store, String pin) {
        if (store == null) {
            return;
        }
        String normalized = TrustedPeers.normalizePin(pin);
        try {
            store.put(KEY_LAST_SELECTED_PIN, normalized);
        } catch (RuntimeException ignored) {
            // Keep UI state usable even if the preference backing store fails.
        }
    }
}
