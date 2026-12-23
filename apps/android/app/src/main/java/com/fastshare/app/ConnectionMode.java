package com.fastshare.app;

/**
 * Explicit transport selection for the app: the normal Wi-Fi/LAN route, the
 * USB cable bridge exposed by the Windows app over ADB, or native Wi-Fi Direct
 * (the phone hosts the P2P group in both directions).
 *
 * <p>USB mode is deliberately narrow: it never discovers or advertises over
 * the LAN, never asks for the local-network permission, never holds a Wi-Fi
 * lock and always targets the fixed loopback bridge ({@code 127.0.0.1:9440})
 * with no fallback to a LAN address.
 *
 * <p>Direct mode is equally narrow: it never discovers or advertises over the
 * LAN, never uses the Wi-Fi/LAN transfer APIs, never accepts a manually
 * entered address or port, and has no fallback to LAN or USB. Both directions
 * use the pinned offline/Direct receiver or sender on the P2P interface only.
 */
final class ConnectionMode {
    static final int LAN = 0;
    static final int USB = 1;
    static final int DIRECT = 2;
    static final String USB_HOST = "127.0.0.1";
    static final int USB_PORT = 9440;

    private ConnectionMode() {
    }

    static boolean isValid(int mode) {
        return mode == LAN || mode == USB || mode == DIRECT;
    }

    static boolean isUsb(int mode) {
        return mode == USB;
    }

    static boolean isDirect(int mode) {
        return mode == DIRECT;
    }

    static boolean isLan(int mode) {
        return mode == LAN;
    }

    /** Wi-Fi/LAN discovery (NSD browsing) is only ever allowed in LAN mode. */
    static boolean allowsLanDiscovery(int mode) {
        return mode == LAN;
    }

    /** Receivers only advertise over NSD in LAN mode. */
    static boolean allowsLanAdvertising(int mode) {
        return mode == LAN;
    }

    /** The Wi-Fi lock is only relevant (and only ever acquired) in LAN and Direct mode. */
    static boolean usesWifiLock(int mode) {
        return mode == LAN || mode == DIRECT;
    }

    /** ACCESS_LOCAL_NETWORK is never required or requested in USB mode. */
    static boolean requiresLocalNetworkPermission(int mode) {
        return mode == LAN || mode == DIRECT;
    }

    /**
     * Whether a receive should register {@code _fastshare._tcp}. USB and Direct
     * never advertise. The regular GUI LAN receiver advertises only when the
     * user explicitly turned on "Visible nearby" (session-only, default off);
     * the legacy ADB harness entry keeps its original advertise behaviour.
     */
    static boolean shouldAdvertise(int mode, boolean guiApprovalFlow, boolean visibleNearby) {
        if (!allowsLanAdvertising(mode)) {
            return false;
        }
        return !guiApprovalFlow || visibleNearby;
    }

    /** QR invitation pairing joins the PC over the LAN, so it is LAN-only. */
    static boolean allowsPairing(int mode) {
        return mode == LAN;
    }

    /** Simple Direct mode hosts the P2P group on the phone and never asks for an IP or port. */
    static boolean allowsManualEndpoint(int mode) {
        return mode == LAN;
    }

    static String usbAddress() {
        return USB_HOST + ":" + USB_PORT;
    }

    static String label(int mode) {
        if (mode == USB) {
            return "USB";
        }
        return mode == DIRECT ? "Wi-Fi Direct" : "Wi-Fi";
    }
}
