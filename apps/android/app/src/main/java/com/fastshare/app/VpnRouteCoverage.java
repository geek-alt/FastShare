package com.fastshare.app;

import java.util.Map;
import java.util.TreeMap;

/** Checks IPv4 unicast coverage of a VPN that excludes local networks. */
final class VpnRouteCoverage {
    private final TreeMap<Long, Long> ranges = new TreeMap<>();

    VpnRouteCoverage() {
        // Private, link-local, multicast, and limited broadcast are not
        // required internet routes. No OS route is changed here.
        add(0x0a000000L, 8);
        add(0xac100000L, 12);
        add(0xc0a80000L, 16);
        add(0xa9fe0000L, 16);
        add(0xe0000000L, 4);
        add(0xffffffffL, 32);
    }

    void add(long base, int prefix) {
        if (prefix < 0 || prefix > 32 || base < 0 || base > 0xffffffffL)
            throw new IllegalArgumentException("Invalid IPv4 prefix");
        long length = 1L << (32 - prefix);
        if (base % length != 0) throw new IllegalArgumentException("Misaligned IPv4 prefix");
        ranges.merge(base, base + length, Math::max);
    }

    boolean complete() {
        long end = 0;
        for (Map.Entry<Long, Long> range : ranges.entrySet()) {
            if (range.getKey() > end) return false;
            end = Math.max(end, range.getValue());
        }
        return end == (1L << 32);
    }
}