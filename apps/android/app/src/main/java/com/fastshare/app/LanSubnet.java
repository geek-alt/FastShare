package com.fastshare.app;

import java.util.List;

/**
 * Strict private-LAN IPv4 rules for discovery-only hints.
 *
 * <p>Only numeric dotted-quad addresses in 10.0.0.0/8, 172.16.0.0/12 or
 * 192.168.0.0/16 are accepted; loopback, link-local, CGNAT, multicast,
 * broadcast, public addresses, IPv6 and malformed strings are rejected. When
 * the phone's current Wi-Fi IPv4 address and prefix length are known (from
 * {@code LinkProperties}, already covered by the existing network-state
 * permission), a hint must also fall inside that local subnet. Pure
 * {@code java.*} so every rule can be tested offline.
 */
final class LanSubnet {
    private static final long MAX_IPV4 = 0xFFFFFFFFL;

    final int network;
    final int prefixLength;

    private LanSubnet(int network, int prefixLength) {
        this.network = network;
        this.prefixLength = prefixLength;
    }

    /** Strict private LAN IPv4 check (loopback and link-local are not LAN hints). */
    static boolean isPrivateLanIpv4(String host) {
        long ip = parseIpv4(host);
        if (ip < 0L) {
            return false;
        }
        int first = (int) ((ip >>> 24) & 0xFFL);
        int second = (int) ((ip >>> 16) & 0xFFL);
        return first == 10
                || (first == 172 && second >= 16 && second <= 31)
                || (first == 192 && second == 168);
    }

    /**
     * Builds the local Wi-Fi subnet from the phone's IPv4 address and prefix
     * length; returns {@code null} for anything that is not a usable private
     * LAN subnet (/1../30).
     */
    static LanSubnet from(String localIpv4, int prefixLength) {
        long ip = parseIpv4(localIpv4);
        if (ip < 0L || prefixLength < 1 || prefixLength > 30) {
            return null;
        }
        int masked = (int) (ip & maskFor(prefixLength));
        return new LanSubnet(masked, prefixLength);
    }

    boolean contains(String host) {
        long ip = parseIpv4(host);
        if (ip < 0L) {
            return false;
        }
        return (ip & maskFor(prefixLength)) == (network & MAX_IPV4);
    }

    /** Strict IPv4 address of the subnet itself (e.g. 192.168.43.0 for a /24). */
    int networkAddress() {
        return network;
    }

    /** Directed broadcast address for this prefix length. */
    int broadcastAddress() {
        long mask = maskFor(prefixLength);
        long net = network & MAX_IPV4;
        return (int) (net | (MAX_IPV4 ^ mask));
    }

    /**
     * True when {@code host} is a strict private IPv4 inside this subnet and is
     * neither the network nor the broadcast address (usable unicast host).
     */
    boolean isUsableHost(String host) {
        long ip = parseIpv4(host);
        if (ip < 0L || !isPrivateLanIpv4(host)) {
            return false;
        }
        long mask = maskFor(prefixLength);
        long net = network & MAX_IPV4;
        if ((ip & mask) != net) {
            return false;
        }
        long broadcast = net | (MAX_IPV4 ^ mask);
        return ip != net && ip != broadcast;
    }

    /**
     * Returns the first strictly private LAN IPv4 among the candidates, in
     * order. Used to prefer IPv4 when an NSD resolve also lists IPv6 addresses;
     * returns {@code null} when none qualifies.
     */
    static String pickPrivateLanIpv4(List<String> candidates) {
        if (candidates == null) {
            return null;
        }
        for (String candidate : candidates) {
            if (isPrivateLanIpv4(candidate)) {
                return candidate;
            }
        }
        return null;
    }

    /** Parses a strict dotted-quad IPv4 (no spaces, signs, or leading zeros), else -1. */
    static long parseIpv4(String host) {
        if (host == null || host.isEmpty() || host.length() > 15) {
            return -1L;
        }
        long result = 0L;
        int octets = 0;
        int index = 0;
        while (index < host.length()) {
            int start = index;
            int part = 0;
            while (index < host.length() && host.charAt(index) != '.') {
                char character = host.charAt(index);
                if (character < '0' || character > '9') {
                    return -1L;
                }
                part = part * 10 + (character - '0');
                index++;
                if (index - start > 3) {
                    return -1L;
                }
            }
            int length = index - start;
            if (length == 0 || (length > 1 && host.charAt(start) == '0') || part > 255) {
                return -1L;
            }
            result = (result << 8) | part;
            octets++;
            if (index < host.length()) {
                index++;
                if (index == host.length()) {
                    return -1L;
                }
            }
        }
        return octets == 4 ? result : -1L;
    }

    private static long maskFor(int prefixLength) {
        return (MAX_IPV4 << (32 - prefixLength)) & MAX_IPV4;
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof LanSubnet)) {
            return false;
        }
        LanSubnet that = (LanSubnet) other;
        return network == that.network && prefixLength == that.prefixLength;
    }

    @Override
    public int hashCode() {
        return network * 31 + prefixLength;
    }
}
