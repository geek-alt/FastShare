package com.fastshare.app;

import java.util.List;

/**
 * Pure, conservative policy for the opt-in "Offline Wi-Fi" (router-free)
 * mode. An Android local-only hotspot may start only when the phone is truly
 * offline from other networks: Android 13+, Wi-Fi already on (the app never
 * toggles it), not associated to any Wi-Fi network, no active/default network
 * and no cellular, VPN, internet-capable or other network listed by the public
 * ConnectivityManager. Anything unknown fails closed.
 */
final class OfflineWifiPolicy {
    enum Verdict {
        ALLOW,
        UNSUPPORTED,
        WIFI_OFF,
        CONNECTED_TO_WIFI,
        OTHER_NETWORK_PRESENT
    }

    static final int MIN_SUPPORTED_SDK = 33;

    /** Public ConnectivityManager facts for one network; no identifiers are carried. */
    static final class NetworkFacts {
        final boolean wifi;
        final boolean cellular;
        final boolean vpn;
        final boolean internet;
        final boolean other;

        NetworkFacts(boolean wifi, boolean cellular, boolean vpn, boolean internet, boolean other) {
            this.wifi = wifi;
            this.cellular = cellular;
            this.vpn = vpn;
            this.internet = internet;
            this.other = other;
        }
    }

    private OfflineWifiPolicy() {
    }

    /**
     * @param supported            Android 13+ and the needed system services exist
     * @param wifiEnabled          WifiManager.isWifiEnabled() (read only)
     * @param activeNetworkPresent ConnectivityManager.getActiveNetwork() != null
     * @param networks             facts for every network from getAllNetworks();
     *                             null list or a null entry means ambiguous -> fail closed
     */
    static Verdict evaluate(boolean supported, boolean wifiEnabled, boolean activeNetworkPresent,
                            List<NetworkFacts> networks) {
        if (!supported) {
            return Verdict.UNSUPPORTED;
        }
        if (!wifiEnabled) {
            return Verdict.WIFI_OFF;
        }
        if (networks == null) {
            return Verdict.OTHER_NETWORK_PRESENT;
        }
        boolean anyWifi = false;
        boolean anyNetwork = false;
        for (NetworkFacts facts : networks) {
            if (facts == null) {
                anyNetwork = true;
                continue;
            }
            anyNetwork = true;
            if (facts.wifi) {
                anyWifi = true;
            }
        }
        if (anyWifi) {
            return Verdict.CONNECTED_TO_WIFI;
        }
        if (activeNetworkPresent || anyNetwork) {
            // Conservative: Wi-Fi on but disconnected can still have a default
            // network; any listed cellular/VPN/internet/other network refuses.
            return Verdict.OTHER_NETWORK_PRESENT;
        }
        return Verdict.ALLOW;
    }

    /** Explain why Offline Wi-Fi cannot start (or was closed); never empty. */
    static String verdictGuidance(Verdict verdict) {
        switch (verdict) {
            case ALLOW:
                return "Offline Wi-Fi can start.";
            case UNSUPPORTED:
                return "Offline Wi-Fi needs Android 13 or newer and a phone that supports local-only hotspots. Use regular Wi-Fi or USB instead.";
            case WIFI_OFF:
                return "Turn on Wi-Fi first — FastShare won't switch Wi-Fi on for you. Then tap No router? again.";
            case CONNECTED_TO_WIFI:
                return "You're connected to Wi-Fi — use regular Wi-Fi mode. Offline Wi-Fi is only for when no router or network is available.";
            case OTHER_NETWORK_PRESENT:
            default:
                return "Turn off mobile data, VPN and any other connection (or use airplane mode with Wi-Fi on) so existing networks aren't disturbed. Then tap No router? again.";
        }
    }

    /**
     * True only when {@code host} is a strict numeric private LAN IPv4 usable
     * host address inside the offline hotspot's private IPv4 subnet with a
     * prefix length of 8..30, and is not the phone's own hotspot address.
     */
    static boolean isHostOnOfflineSubnet(String host, LanSubnet subnet, String localIp) {
        if (subnet == null || localIp == null) {
            return false;
        }
        int prefix = subnet.prefixLength;
        if (prefix < OfflineSubnetDetector.MIN_PREFIX || prefix > OfflineSubnetDetector.MAX_PREFIX) {
            return false;
        }
        if (!LanSubnet.isPrivateLanIpv4(host) || !LanSubnet.isPrivateLanIpv4(localIp)) {
            return false;
        }
        if (host.equals(localIp)) {
            return false;
        }
        return subnet.isUsableHost(host);
    }
}
