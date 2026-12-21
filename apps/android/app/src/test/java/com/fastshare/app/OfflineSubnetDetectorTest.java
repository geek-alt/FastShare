package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Offline tests for detecting the unique NEW private IPv4 hotspot subnet. */
public class OfflineSubnetDetectorTest {
    private static OfflineSubnetDetector.InterfaceV4 v4(String iface, String address, int prefix) {
        return new OfflineSubnetDetector.InterfaceV4(iface, address, prefix);
    }

    @Test
    public void detectsSingleNewPrivateIpv4SubnetIgnoringPreexistingLan() {
        List<OfflineSubnetDetector.InterfaceV4> before = Arrays.asList(
                v4("wlan0", "192.168.1.50", 24),
                v4("lo", "127.0.0.1", 8),
                v4("rmnet0", "10.20.30.40", 30));
        List<OfflineSubnetDetector.InterfaceV4> after = Arrays.asList(
                v4("wlan0", "192.168.1.50", 24),
                v4("lo", "127.0.0.1", 8),
                v4("rmnet0", "10.20.30.40", 30),
                v4("wlan1", "192.168.43.1", 24));
        OfflineSubnetDetector.Detection result = OfflineSubnetDetector.detect(before, after);
        assertEquals(OfflineSubnetDetector.Detection.Status.UNIQUE, result.status);
        assertEquals("192.168.43.1", result.localIp);
        assertEquals(24, result.prefixLength);
        assertNotNull(result.subnet);
        assertTrue(result.subnet.contains("192.168.43.20"));
        assertTrue(!result.subnet.contains("192.168.1.20"));
    }

    @Test
    public void worksWithCommonHotspotPrefixesAndOtherPrivateRanges() {
        for (int prefix : new int[]{8, 12, 16, 20, 24, 29, 30}) {
            OfflineSubnetDetector.Detection result = OfflineSubnetDetector.detect(
                    Collections.emptyList(),
                    Collections.singletonList(v4("ap0", "10.42.0.1", prefix)));
            assertEquals("prefix /" + prefix, OfflineSubnetDetector.Detection.Status.UNIQUE, result.status);
            assertEquals("10.42.0.1", result.localIp);
            assertEquals(prefix, result.prefixLength);
        }
    }

    @Test
    public void noNewInterfaceFailsWithNone() {
        List<OfflineSubnetDetector.InterfaceV4> before = Collections.singletonList(v4("wlan0", "192.168.1.50", 24));
        OfflineSubnetDetector.Detection same = OfflineSubnetDetector.detect(before, before);
        assertEquals(OfflineSubnetDetector.Detection.Status.NONE, same.status);
        assertNull(same.localIp);
        OfflineSubnetDetector.Detection empty = OfflineSubnetDetector.detect(before, Collections.emptyList());
        assertEquals(OfflineSubnetDetector.Detection.Status.NONE, empty.status);
        assertEquals(OfflineSubnetDetector.Detection.Status.NONE,
                OfflineSubnetDetector.detect(Collections.emptyList(), Collections.emptyList()).status);
    }

    @Test
    public void nonPrivateLinkLocalLoopbackPublicAndHostnamesAreIgnored() {
        List<OfflineSubnetDetector.InterfaceV4> after = Arrays.asList(
                v4("ap0", "169.254.10.20", 16),   // link-local
                v4("ap1", "8.8.8.8", 24),         // public
                v4("ap2", "100.64.5.6", 10),      // CGNAT / not RFC1918 private LAN for hints
                v4("ap3", "127.0.0.1", 8),        // loopback
                v4("ap4", "0.0.0.0", 0),
                v4("ap5", "not-an-ip", 24),
                v4("ap6", "224.0.0.1", 4),
                v4("ap7", null, 24));
        OfflineSubnetDetector.Detection result = OfflineSubnetDetector.detect(Collections.emptyList(), after);
        assertEquals(OfflineSubnetDetector.Detection.Status.NONE, result.status);
    }

    @Test
    public void multipleNewPrivateSubnetsAreAmbiguousAndFailClosed() {
        List<OfflineSubnetDetector.InterfaceV4> after = Arrays.asList(
                v4("ap0", "192.168.43.1", 24),
                v4("ap1", "10.42.0.1", 24));
        OfflineSubnetDetector.Detection result = OfflineSubnetDetector.detect(Collections.emptyList(), after);
        assertEquals(OfflineSubnetDetector.Detection.Status.AMBIGUOUS, result.status);
        assertNull(result.subnet);
    }

    @Test
    public void sameNewSubnetOnSeveralInterfacesIsStillUnique() {
        List<OfflineSubnetDetector.InterfaceV4> after = Arrays.asList(
                v4("ap0", "192.168.43.1", 24),
                v4("swlan0", "192.168.43.99", 24));
        OfflineSubnetDetector.Detection result = OfflineSubnetDetector.detect(Collections.emptyList(), after);
        assertEquals(OfflineSubnetDetector.Detection.Status.UNIQUE, result.status);
        assertEquals("192.168.43.1", result.localIp);
    }

    @Test
    public void rediscoveredPreExistingSubnetOrAddressIsNotNew() {
        // New address but same subnet as pre-existing interface: not a NEW subnet.
        List<OfflineSubnetDetector.InterfaceV4> before = Collections.singletonList(v4("wlan0", "192.168.1.50", 24));
        OfflineSubnetDetector.Detection sameSubnet = OfflineSubnetDetector.detect(before,
                Arrays.asList(v4("wlan0", "192.168.1.50", 24), v4("ap0", "192.168.1.1", 24)));
        assertEquals(OfflineSubnetDetector.Detection.Status.NONE, sameSubnet.status);

        // Same address on a new interface name was already present: not new.
        OfflineSubnetDetector.Detection sameAddress = OfflineSubnetDetector.detect(before,
                Arrays.asList(v4("ap0", "192.168.1.50", 24)));
        assertEquals(OfflineSubnetDetector.Detection.Status.NONE, sameAddress.status);

        // Different prefix but different subnet from pre-existing /24 baseline still counts as new.
        List<OfflineSubnetDetector.InterfaceV4> before8 = Collections.singletonList(v4("wlan0", "10.0.0.5", 8));
        OfflineSubnetDetector.Detection different = OfflineSubnetDetector.detect(before8,
                Arrays.asList(v4("wlan0", "10.0.0.5", 8), v4("ap0", "10.42.0.1", 16)));
        assertEquals(OfflineSubnetDetector.Detection.Status.UNIQUE, different.status);
        assertEquals("10.42.0.1", different.localIp);
    }

    @Test
    public void invalidPrefixOrNetworkBroadcastHotspotAddressIsAmbiguous() {
        for (int prefix : new int[]{0, 1, 7, 31, 32, 33, -1}) {
            OfflineSubnetDetector.Detection bad = OfflineSubnetDetector.detect(
                    Collections.emptyList(), Collections.singletonList(v4("ap0", "192.168.43.1", prefix)));
            assertEquals("prefix " + prefix, OfflineSubnetDetector.Detection.Status.AMBIGUOUS, bad.status);
        }
        // .0 on a /24 is the network address, not a usable local host address.
        OfflineSubnetDetector.Detection network = OfflineSubnetDetector.detect(
                Collections.emptyList(), Collections.singletonList(v4("ap0", "192.168.43.0", 24)));
        assertEquals(OfflineSubnetDetector.Detection.Status.AMBIGUOUS, network.status);
        // .255 on a /24 is broadcast.
        OfflineSubnetDetector.Detection broadcast = OfflineSubnetDetector.detect(
                Collections.emptyList(), Collections.singletonList(v4("ap0", "192.168.43.255", 24)));
        assertEquals(OfflineSubnetDetector.Detection.Status.AMBIGUOUS, broadcast.status);
        // A valid new subnet alongside an unusable new private candidate still fails closed.
        OfflineSubnetDetector.Detection mixed = OfflineSubnetDetector.detect(Collections.emptyList(),
                Arrays.asList(v4("ap0", "192.168.43.1", 24), v4("ap1", "10.42.0.1", 31)));
        assertEquals(OfflineSubnetDetector.Detection.Status.AMBIGUOUS, mixed.status);
    }

    @Test
    public void missingSnapshotsFailClosed() {
        List<OfflineSubnetDetector.InterfaceV4> usable = Collections.singletonList(v4("ap0", "192.168.43.1", 24));
        OfflineSubnetDetector.Detection noBaseline = OfflineSubnetDetector.detect(null, usable);
        assertEquals(OfflineSubnetDetector.Detection.Status.AMBIGUOUS, noBaseline.status);
        OfflineSubnetDetector.Detection noAfter = OfflineSubnetDetector.detect(Collections.emptyList(), null);
        assertEquals(OfflineSubnetDetector.Detection.Status.NONE, noAfter.status);
        // Null entries and empty interface names are tolerated without crashing.
        List<OfflineSubnetDetector.InterfaceV4> withNulls = new ArrayList<>();
        withNulls.add(null);
        withNulls.add(v4(null, "192.168.43.1", 24));
        OfflineSubnetDetector.Detection result = OfflineSubnetDetector.detect(
                Collections.singletonList(null), withNulls);
        assertEquals(OfflineSubnetDetector.Detection.Status.UNIQUE, result.status);
    }
}
