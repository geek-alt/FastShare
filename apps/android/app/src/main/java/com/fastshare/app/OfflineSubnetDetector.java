package com.fastshare.app;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Detects the unique NEW private IPv4 subnet that Android created for the
 * local-only hotspot by diffing the phone's public {@code NetworkInterface}
 * IPv4 snapshot taken before the hotspot started with one taken afterwards.
 *
 * <p>Only strict private numeric IPv4 addresses (10/8, 172.16/12,
 * 192.168/16) with a prefix length of 8..30 that are usable host addresses
 * count. Addresses already present before start, subnets equal to a
 * pre-existing subnet, non-private/link-local/loopback/public addresses and
 * IPv6 are ignored. Missing baselines, unusable prefixes, multiple new
 * subnets or no new subnet all fail closed.
 */
final class OfflineSubnetDetector {
    static final int MIN_PREFIX = 8;
    static final int MAX_PREFIX = 30;

    /** One IPv4 interface address from {@code NetworkInterface.getInterfaceAddresses()}. */
    static final class InterfaceV4 {
        final String iface;
        final String address;
        final int prefixLength;

        InterfaceV4(String iface, String address, int prefixLength) {
            this.iface = iface;
            this.address = address;
            this.prefixLength = prefixLength;
        }
    }

    static final class Detection {
        enum Status {
            UNIQUE,
            NONE,
            AMBIGUOUS
        }

        final Status status;
        final String localIp;
        final int prefixLength;
        final LanSubnet subnet;
        final String reason;

        private Detection(Status status, String localIp, int prefixLength, LanSubnet subnet,
                          String reason) {
            this.status = status;
            this.localIp = localIp;
            this.prefixLength = prefixLength;
            this.subnet = subnet;
            this.reason = reason;
        }

        static Detection unique(String localIp, int prefixLength, LanSubnet subnet) {
            return new Detection(Status.UNIQUE, localIp, prefixLength, subnet,
                    "new private IPv4 subnet");
        }

        static Detection none(String reason) {
            return new Detection(Status.NONE, null, -1, null, reason);
        }

        static Detection ambiguous(String reason) {
            return new Detection(Status.AMBIGUOUS, null, -1, null, reason);
        }
    }

    private OfflineSubnetDetector() {
    }

    static Detection detect(List<InterfaceV4> preExisting, List<InterfaceV4> after) {
        if (preExisting == null) {
            return Detection.ambiguous("baseline interface snapshot unavailable");
        }
        if (after == null) {
            return Detection.none("network interfaces unavailable");
        }
        Set<String> previousAddresses = new HashSet<>();
        Set<LanSubnet> previousSubnets = new HashSet<>();
        for (InterfaceV4 entry : preExisting) {
            if (entry == null || entry.address == null) {
                continue;
            }
            previousAddresses.add(entry.address);
            LanSubnet existingSubnet = subnetOf(entry);
            if (existingSubnet != null) {
                previousSubnets.add(existingSubnet);
            }
        }
        Map<LanSubnet, InterfaceV4> newSubnets = new LinkedHashMap<>();
        boolean unusableCandidate = false;
        for (InterfaceV4 entry : after) {
            if (entry == null || entry.address == null || entry.address.isEmpty()) {
                continue;
            }
            if (previousAddresses.contains(entry.address)) {
                continue; // pre-existing address, not new
            }
            if (!LanSubnet.isPrivateLanIpv4(entry.address)) {
                continue; // non-private, link-local, loopback, public or malformed
            }
            LanSubnet subnet = subnetOf(entry);
            if (subnet == null) {
                unusableCandidate = true;
                continue;
            }
            if (previousSubnets.contains(subnet)) {
                continue; // not a new subnet
            }
            if (!newSubnets.containsKey(subnet)) {
                newSubnets.put(subnet, entry);
            }
        }
        if (unusableCandidate) {
            return Detection.ambiguous("unusable prefix or host address on a new private IPv4 address");
        }
        if (newSubnets.size() == 1) {
            Map.Entry<LanSubnet, InterfaceV4> only = newSubnets.entrySet().iterator().next();
            return Detection.unique(only.getValue().address, only.getValue().prefixLength,
                    only.getKey());
        }
        if (newSubnets.size() > 1) {
            return Detection.ambiguous("multiple new private IPv4 subnets");
        }
        return Detection.none("no new private IPv4 subnet found");
    }

    private static LanSubnet subnetOf(InterfaceV4 entry) {
        int prefix = entry.prefixLength;
        if (prefix < MIN_PREFIX || prefix > MAX_PREFIX) {
            return null;
        }
        if (!LanSubnet.isPrivateLanIpv4(entry.address)) {
            return null;
        }
        LanSubnet subnet = LanSubnet.from(entry.address, prefix);
        if (subnet == null || !subnet.isUsableHost(entry.address)) {
            return null;
        }
        return subnet;
    }
}
