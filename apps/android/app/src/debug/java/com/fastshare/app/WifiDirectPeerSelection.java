package com.fastshare.app;

import com.fastshare.app.WifiDirectContract.Config;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Pure-Java manual Wi-Fi Direct peer discovery/selection state for the debug
 * bridge UI.
 *
 * <p>The Android layer only feeds this state from real framework callbacks
 * ({@code WifiP2pManager.requestPeers} / {@code requestDeviceInfo}) and from
 * an explicit visible-UI tap on one of the listed discovered peers. Nothing
 * here auto-selects a peer, invents discovery results or changes settings.
 * The selected address is held in memory only for the current service
 * runtime/session and is never written to status, monitor, platform or
 * evidence JSON.
 *
 * <p>For join configurations (B1-B/B1-D) local approval is allowed only when
 * the selected discovered peer equals the peer MAC supplied in the bridge
 * request and the selection was bound to that same session. Android GO
 * configurations (B1-A/B1-C) require no selected peer.
 */
final class WifiDirectPeerSelection {
    static final int MAX_PEERS = 64;
    private static final Pattern MAC = Pattern.compile("^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$");

    /** One framework-reported P2P device; address is null when unusable. */
    static final class DiscoveredPeer {
        final String address;
        final String name;
        final String status;

        DiscoveredPeer(String address, String name, String status) {
            this.address = normalizeAddress(address);
            this.name = cleanText(name, 64);
            this.status = cleanText(status, 24);
        }

        boolean selectable() {
            return address != null;
        }

        String displayName() {
            return name.isEmpty() ? "Unnamed peer" : name;
        }

        boolean sameAs(DiscoveredPeer other) {
            if (other == null) {
                return false;
            }
            return equal(address, other.address) && name.equals(other.name)
                    && status.equals(other.status);
        }

        private static boolean equal(String a, String b) {
            return a == null ? b == null : a.equals(b);
        }
    }

    private long discoveryId;
    private boolean discoveryActive;
    private List<DiscoveredPeer> peers = Collections.emptyList();
    private String localAddress;
    private String selectedAddress;
    private String selectedName;
    private String selectionSessionId;
    private String discoveryMessage = "";
    private String approvalMessage = "";
    private String lastSyncedSessionId;

    /** Starts a fresh discovery run; invalidates any earlier peers/selection. */
    synchronized void beginDiscovery(long id) {
        if (id <= 0L) {
            return;
        }
        discoveryId = id;
        discoveryActive = true;
        peers = Collections.emptyList();
        localAddress = null;
        clearSelectionInternal();
        discoveryMessage = "Discovery running\u2026";
        approvalMessage = "";
    }

    /** Accepts only a real peer snapshot from the current discovery run. */
    synchronized void updatePeers(long id, List<DiscoveredPeer> discovered) {
        if (id <= 0L || id != discoveryId || !discoveryActive) {
            return;
        }
        List<DiscoveredPeer> copy = new ArrayList<>();
        if (discovered != null) {
            for (DiscoveredPeer peer : discovered) {
                if (peer != null) {
                    copy.add(peer);
                }
                if (copy.size() >= MAX_PEERS) {
                    break;
                }
            }
        }
        Collections.sort(copy, new Comparator<DiscoveredPeer>() {
            @Override
            public int compare(DiscoveredPeer a, DiscoveredPeer b) {
                int addr = compareNullable(a.address, b.address);
                if (addr != 0) {
                    return addr;
                }
                int byName = a.name.compareToIgnoreCase(b.name);
                return byName != 0 ? byName : a.status.compareTo(b.status);
            }

            private int compareNullable(String a, String b) {
                if (a == null) {
                    return b == null ? 0 : 1;
                }
                if (b == null) {
                    return -1;
                }
                return a.compareTo(b);
            }
        });
        peers = Collections.unmodifiableList(copy);
        if (selectedAddress != null && findPeer(selectedAddress) == null) {
            // The selected peer is no longer in the current discovered list.
            clearSelectionInternal();
        }
    }

    /** Records this phone's P2P address for diagnostics. */
    synchronized void updateLocalAddress(long id, String address) {
        if (id <= 0L || id != discoveryId || !discoveryActive) {
            return;
        }
        localAddress = normalizeAddress(address);
    }

    /** Discovery stopped/timed out; keep the last snapshot for manual review. */
    synchronized void endDiscovery(long id, String message, boolean stopped) {
        if (!discoveryActive || id <= 0L || id != discoveryId) {
            return;
        }
        discoveryActive = false;
        if (!stopped) {
            peers = Collections.emptyList();
            clearSelectionInternal();
        }
        String safe = cleanText(message, 240);
        discoveryMessage = safe.isEmpty() ? "Discovery stopped." : safe;
    }

    /**
     * Explicit visible-UI tap on one currently discovered peer. Requires an
     * active pending join session; binds the selection to that session id.
     */
    synchronized boolean select(long id, String address, boolean uiVisible,
            String sessionId, boolean pendingJoin) {
        if (!uiVisible || !pendingJoin || sessionId == null || sessionId.isEmpty()) {
            return false;
        }
        if (id <= 0L || id != discoveryId) {
            return false;
        }
        String normalized = normalizeAddress(address);
        if (normalized == null) {
            return false;
        }
        DiscoveredPeer peer = findPeer(normalized);
        if (peer == null) {
            return false;
        }
        selectedAddress = normalized;
        selectedName = peer.name;
        selectionSessionId = sessionId;
        approvalMessage = "";
        return true;
    }

    /** Explicit visible-UI clear of the manual selection. */
    synchronized boolean clearSelection(boolean uiVisible) {
        if (!uiVisible) {
            return false;
        }
        clearSelectionInternal();
        return true;
    }

    /**
     * Drops a selection bound to an older/other session so a stale selection
     * can never satisfy a newly prepared session.
     */
    synchronized void syncSession(String currentSessionId) {
        boolean changed = lastSyncedSessionId == null
                ? currentSessionId != null
                : !lastSyncedSessionId.equals(currentSessionId);
        if (changed) {
            // A new/terminal session never carries an earlier session's
            // approval lock explanation or manual selection.
            approvalMessage = "";
            lastSyncedSessionId = currentSessionId;
        }
        if (selectedAddress != null && (currentSessionId == null
                || !currentSessionId.equals(selectionSessionId))) {
            clearSelectionInternal();
        }
    }

    /** True only when the selected discovered peer matches this join request. */
    synchronized boolean matchesCore(String sessionId, String requestedPeer) {
        if (selectedAddress == null || selectionSessionId == null || sessionId == null) {
            return false;
        }
        if (!selectionSessionId.equals(sessionId)) {
            return false;
        }
        String requested = normalizeAddress(requestedPeer);
        return requested != null && selectedAddress.equals(requested);
    }

    /**
     * Local approval policy: Android GO configs need no selected peer; join
     * configs require a verified matching selection for the same session.
     */
    static boolean approvalAllowed(Config config, String sessionId, String requestedPeer,
            WifiDirectPeerSelection selection) {
        if (config == null) {
            return false;
        }
        if (!config.isJoin()) {
            return true;
        }
        return selection != null && selection.matchesCore(sessionId, requestedPeer);
    }

    synchronized void abortDiscovery(String message) {
        if (!discoveryActive) {
            return;
        }
        discoveryActive = false;
        String safe = cleanText(message, 240);
        discoveryMessage = safe.isEmpty() ? "Discovery stopped." : safe;
    }

    synchronized void setApprovalMessage(String message) {
        approvalMessage = cleanText(message, 240);
    }

    synchronized void reset() {
        discoveryId = 0L;
        discoveryActive = false;
        peers = Collections.emptyList();
        localAddress = null;
        clearSelectionInternal();
        discoveryMessage = "";
        approvalMessage = "";
        lastSyncedSessionId = null;
    }

    synchronized long discoveryId() {
        return discoveryId;
    }

    synchronized boolean isDiscoveryActive() {
        return discoveryActive;
    }

    synchronized List<DiscoveredPeer> peers() {
        return peers;
    }

    synchronized String localAddress() {
        return localAddress;
    }

    synchronized String selectedAddress() {
        return selectedAddress;
    }

    synchronized String selectedName() {
        return selectedName;
    }

    synchronized boolean hasSelection() {
        return selectedAddress != null;
    }

    synchronized String discoveryMessage() {
        return discoveryMessage;
    }

    synchronized String approvalMessage() {
        return approvalMessage;
    }

    private DiscoveredPeer findPeer(String normalizedAddress) {
        for (DiscoveredPeer peer : peers) {
            if (peer != null && normalizedAddress.equals(peer.address)) {
                return peer;
            }
        }
        return null;
    }

    private void clearSelectionInternal() {
        selectedAddress = null;
        selectedName = null;
        selectionSessionId = null;
    }

    /**
     * Returns a lowercase usable unicast Wi-Fi Direct MAC, or null for
     * missing/placeholder/broadcast/multicast/malformed addresses.
     */
    static String normalizeAddress(String address) {
        if (address == null) {
            return null;
        }
        String trimmed = address.trim();
        if (!MAC.matcher(trimmed).matches()) {
            return null;
        }
        String lower = trimmed.toLowerCase(Locale.US);
        if ("00:00:00:00:00:00".equals(lower) || "ff:ff:ff:ff:ff:ff".equals(lower)
                || "02:00:00:00:00:00".equals(lower)) {
            return null;
        }
        try {
            int first = Integer.parseInt(lower.substring(0, 2), 16);
            if ((first & 1) != 0) {
                return null; // multicast/broadcast not usable as a peer address
            }
        } catch (NumberFormatException error) {
            return null;
        }
        return lower;
    }

    static boolean isUsableP2pAddress(String address) {
        return normalizeAddress(address) != null;
    }

    private static String cleanText(String value, int maxChars) {
        if (value == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(Math.min(value.length(), maxChars));
        for (int i = 0; i < value.length() && out.length() < maxChars; i++) {
            char c = value.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t') {
                out.append(' ');
            } else if (c >= 0x20 && c != 0x7f) {
                out.append(c);
            }
        }
        return out.toString().trim();
    }
}
