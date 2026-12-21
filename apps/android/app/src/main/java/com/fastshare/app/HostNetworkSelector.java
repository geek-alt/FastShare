package com.fastshare.app;

import java.util.List;

/**
 * Pure fail-closed selection of the concrete standard-Wi-Fi IPv4 address/
 * prefix that a temporary host invitation may pass to native. Exactly one
 * non-VPN Wi-Fi network (NetworkCapabilities.NET_CAPABILITY_NOT_VPN) and one
 * usable private IPv4 address/prefix are required. A separate active VPN is
 * allowed: this selector never binds the process/routes or changes VPN policy;
 * the native engine performs its own unbound default-route-to-peer check and
 * returns a fixed error if network policy blocks the local connection.
 */
final class HostNetworkSelector {
    static final String ROUTE_GUIDANCE =
            "Network policy blocks this local connection. Pair on a Wi-Fi network that allows local devices.";

    static final class Address {
        final String localIp;
        final int prefixLength;

        Address(String localIp, int prefixLength) {
            this.localIp = localIp;
            this.prefixLength = prefixLength;
        }
    }

    static final class Selection {
        final Address address;
        final String guidance;

        private Selection(Address address, String guidance) {
            this.address = address;
            this.guidance = guidance;
        }

        boolean ok() {
            return address != null;
        }
    }

    private HostNetworkSelector() {
    }

    static Selection select(List<Address> candidates, int nonVpnWifiNetworks) {
        if (nonVpnWifiNetworks <= 0) {
            return fail("Connect to one regular Wi-Fi network first — nothing was started.");
        }
        if (nonVpnWifiNetworks > 1) {
            return fail("More than one Wi-Fi network is present, so FastShare won't guess which one to use — nothing was started.");
        }
        if (candidates == null || candidates.isEmpty()) {
            return fail("This Wi-Fi network has no private IPv4 address to pair on — nothing was started.");
        }
        if (candidates.size() > 1) {
            return fail("This Wi-Fi network has multiple IPv4 addresses, so FastShare won't guess which one to use — nothing was started.");
        }
        Address candidate = candidates.get(0);
        if (candidate == null
                || !LanSubnet.isPrivateLanIpv4(candidate.localIp)
                || candidate.prefixLength < 8
                || candidate.prefixLength > 30) {
            return fail("Pairing needs a concrete private IPv4 Wi-Fi address — nothing was started.");
        }
        LanSubnet subnet = LanSubnet.from(candidate.localIp, candidate.prefixLength);
        if (subnet == null || !subnet.isUsableHost(candidate.localIp)) {
            return fail("Pairing needs a concrete private IPv4 Wi-Fi address — nothing was started.");
        }
        return new Selection(new Address(candidate.localIp, candidate.prefixLength), null);
    }

    private static Selection fail(String guidance) {
        return new Selection(null, guidance);
    }
}
