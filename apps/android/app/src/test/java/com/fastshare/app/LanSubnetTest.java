package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

/** Offline tests for strict private-LAN IPv4 discovery hints and local subnet matching. */
public class LanSubnetTest {
    @Test
    public void acceptsOnlyStrictPrivateLanIpv4() {
        String[] good = {
                "10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.254",
                "192.168.0.1", "192.168.1.20", "192.168.255.254"
        };
        for (String host : good) {
            assertTrue("should accept " + host, LanSubnet.isPrivateLanIpv4(host));
        }
        String[] bad = {
                null, "", " ", "localhost", "192.168.1", "192.168.1.2.3", "192.168.1.256",
                "192.168.1.-1", "192.168.01.2", "192.168.1.20 ", " 192.168.1.20",
                "192.168.1.20/24", "172.15.0.1", "172.32.0.1", "192.169.0.1",
                "127.0.0.1", "169.254.1.1", "100.64.0.1", "8.8.8.8", "1.1.1.1",
                "0.0.0.0", "255.255.255.255", "224.0.0.1", "240.0.0.1",
                "::1", "fe80::1", "::ffff:192.168.1.20", "2001:db8::1",
                "192.168.1.20\n", "work-pc.local"
        };
        for (String host : bad) {
            assertFalse("should reject " + host, LanSubnet.isPrivateLanIpv4(host));
        }
    }

    @Test
    public void localSubnetParsesAndMatchesOnlyItsOwnRange() {
        LanSubnet home = LanSubnet.from("192.168.1.50", 24);
        assertNotNull(home);
        assertTrue(home.contains("192.168.1.1"));
        assertTrue(home.contains("192.168.1.20"));
        assertTrue(home.contains("192.168.1.254"));
        assertFalse(home.contains("192.168.2.1"));
        assertFalse(home.contains("192.168.0.254"));
        assertFalse(home.contains("10.0.0.5"));
        assertFalse(home.contains("::1"));
        assertFalse(home.contains("not-an-ip"));
        assertEquals(LanSubnet.from("192.168.1.1", 24), home);

        LanSubnet office = LanSubnet.from("10.1.2.3", 16);
        assertNotNull(office);
        assertTrue(office.contains("10.1.0.1"));
        assertTrue(office.contains("10.1.255.254"));
        assertFalse(office.contains("10.2.0.1"));

        LanSubnet corp = LanSubnet.from("172.16.5.4", 12);
        assertNotNull(corp);
        assertTrue(corp.contains("172.16.0.1"));
        assertTrue(corp.contains("172.31.255.254"));
        assertFalse(corp.contains("172.32.0.1"));
        assertFalse(corp.contains("172.15.255.254"));

        // /30 boundaries: 192.168.1.4/30 covers .4-.7 only.
        LanSubnet small = LanSubnet.from("192.168.1.5", 30);
        assertNotNull(small);
        assertTrue(small.contains("192.168.1.4"));
        assertTrue(small.contains("192.168.1.7"));
        assertFalse(small.contains("192.168.1.3"));
        assertFalse(small.contains("192.168.1.8"));
    }

    @Test
    public void invalidLocalAddressOrPrefixYieldsNoSubnet() {
        assertNull(LanSubnet.from(null, 24));
        assertNull(LanSubnet.from("", 24));
        assertNull(LanSubnet.from("not-an-ip", 24));
        assertNull(LanSubnet.from("fe80::1", 64));
        assertNull(LanSubnet.from("192.168.1.5", 0));
        assertNull(LanSubnet.from("192.168.1.5", -1));
        assertNull(LanSubnet.from("192.168.1.5", 31));
        assertNull(LanSubnet.from("192.168.1.5", 32));
        assertNull(LanSubnet.from("192.168.1.5", 33));
    }

    @Test
    public void identifiesNetworkBroadcastAndUsableHosts() {
        LanSubnet home = LanSubnet.from("192.168.43.1", 24);
        assertNotNull(home);
        assertEquals(0xC0A82B00, home.networkAddress()); // 192.168.43.0
        assertEquals(0xC0A82BFF, home.broadcastAddress()); // 192.168.43.255
        assertTrue(home.isUsableHost("192.168.43.1"));
        assertTrue(home.isUsableHost("192.168.43.20"));
        assertTrue(home.isUsableHost("192.168.43.254"));
        assertFalse(home.isUsableHost("192.168.43.0"));
        assertFalse(home.isUsableHost("192.168.43.255"));
        assertFalse(home.isUsableHost("192.168.44.20"));
        assertFalse(home.isUsableHost("8.8.8.8"));
        assertFalse(home.isUsableHost("127.0.0.1"));
        assertFalse(home.isUsableHost("not-an-ip"));

        LanSubnet small = LanSubnet.from("192.168.43.5", 30); // .4 network, .7 broadcast
        assertNotNull(small);
        assertTrue(small.isUsableHost("192.168.43.5"));
        assertTrue(small.isUsableHost("192.168.43.6"));
        assertFalse(small.isUsableHost("192.168.43.4"));
        assertFalse(small.isUsableHost("192.168.43.7"));
    }

    @Test
    public void prefersIpv4PrivateLanWhenIpsv6IsAlsoReturned() {
        assertEquals("192.168.1.20", LanSubnet.pickPrivateLanIpv4(
                Arrays.asList("fe80::1", "2001:db8::5", "192.168.1.20", "10.0.0.9")));
        assertEquals("10.0.0.9", LanSubnet.pickPrivateLanIpv4(
                Arrays.asList("8.8.8.8", "127.0.0.1", "10.0.0.9")));
        assertNull(LanSubnet.pickPrivateLanIpv4(
                Arrays.asList("fe80::1", "2001:db8::5", "8.8.8.8", "127.0.0.1")));
        assertNull(LanSubnet.pickPrivateLanIpv4(Collections.singletonList("::ffff:192.168.1.20")));
        assertNull(LanSubnet.pickPrivateLanIpv4(Collections.emptyList()));
        assertNull(LanSubnet.pickPrivateLanIpv4(null));
    }
}
