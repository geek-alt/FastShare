package com.fastshare.app;

/**
 * Explicit transport selection for the app: the normal Wi-Fi/LAN route or the
 * USB cable bridge exposed by the Windows app over ADB.
 *
 * <p>USB mode is deliberately narrow: it never discovers or advertises over
 * the LAN, never asks for the local-network permission, never holds a Wi-Fi
 * lock and always targets the fixed loopback bridge ({@code 127.0.0.1:9440})
 * with no fallback to a LAN address.
 */
final class ConnectionMode {
    static final int LAN = 0;
    static final int USB = 1;
    static final String USB_HOST = "127.0.0.1";
    static final int USB_PORT = 9440;

    private ConnectionMode() {
    }

    static boolean isValid(int mode) {
        return mode == LAN || mode == USB;
    }

    static boolean isUsb(int mode) {
        return mode == USB;
    }

    /** Wi-Fi/LAN discovery (NSD browsing) is only ever allowed in LAN mode. */
    static boolean allowsLanDiscovery(int mode) {
        return mode == LAN;
    }

    /** Receivers only advertise over NSD in LAN mode. */
    static boolean allowsLanAdvertising(int mode) {
        return mode == LAN;
    }

    /** The Wi-Fi lock is only relevant (and only ever acquired) in LAN mode. */
    static boolean usesWifiLock(int mode) {
        return mode == LAN;
    }

    /** ACCESS_LOCAL_NETWORK is never required or requested in USB mode. */
    static boolean requiresLocalNetworkPermission(int mode) {
        return mode == LAN;
    }

    /**
     * Whether a receive should register {@code _fastshare._tcp}. USB never
     * advertises. The regular GUI LAN receiver advertises only when the user
     * explicitly turned on "Visible nearby" (session-only, default off); the
     * legacy ADB harness entry keeps its original advertise behaviour.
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

    static String usbAddress() {
        return USB_HOST + ":" + USB_PORT;
    }

    static String label(int mode) {
        return mode == USB ? "USB" : "Wi-Fi";
    }
}
