package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline tests for host:port parsing, numeric hosts and saved addresses. */
public class PeerAddressTest {
    @Test
    public void parsesIpv4HostnamesAndBracketedIpv6() {
        PeerAddress.Parsed ipv4 = PeerAddress.parse(" 192.168.1.20:9440 ");
        assertEquals("192.168.1.20", ipv4.host);
        assertEquals(9440, ipv4.port);

        PeerAddress.Parsed name = PeerAddress.parse("work-pc.local:9450");
        assertEquals("work-pc.local", name.host);
        assertEquals(9450, name.port);

        PeerAddress.Parsed ipv6 = PeerAddress.parse("[2001:db8::1]:9440");
        assertEquals("2001:db8::1", ipv6.host);
        assertEquals(9440, ipv6.port);
        assertEquals("[2001:db8::1]:9440", PeerAddress.format(ipv6.host, ipv6.port));
        assertEquals("192.168.1.20:9440", PeerAddress.format("192.168.1.20", 9440));
    }

    @Test
    public void rejectsMalformedAddresses() {
        String[] bad = {
                null, "", "   ", "192.168.1.20", ":9440", "192.168.1.20:", "192.168.1.20:0",
                "192.168.1.20:65536", "192.168.1.20:abc", "192.168.1.20:+9440", "host name:9440",
                "host/evil:9440", "a@b:9440", "[::1]", "[::1]9440", "[::1]:0", "[]:9440",
                "[not-v6]:9440", "2001:db8::1:9440", "host:123456", "host" + (char) 0 + ":9440"
        };
        for (String value : bad) {
            assertNull("should reject: " + value, PeerAddress.parse(value));
        }
    }

    @Test
    public void validatesNumericHostsStrictly() {
        assertTrue(PeerAddress.isNumericHost("192.168.1.20"));
        assertTrue(PeerAddress.isNumericHost("10.0.0.1"));
        assertTrue(PeerAddress.isNumericHost("0.0.0.0"));
        assertTrue(PeerAddress.isNumericHost("255.255.255.255"));
        assertTrue(PeerAddress.isNumericHost("127.0.0.1"));
        assertTrue(PeerAddress.isNumericHost("2001:db8::1"));
        assertTrue(PeerAddress.isNumericHost("::1"));
        assertTrue(PeerAddress.isNumericHost("fe80::1"));

        String[] bad = {
                null, "", "work-pc", "192.168.1", "192.168.1.20.1", "192.168.1.256",
                "192.168.1.-1", "192.168.01.2", "192.168.1.20 ", " 192.168.1.20",
                "192.168.1.20/24", "192.168.1.1\n", "::ffff:192.168.1.20%wlan0",
                "2001:db8::zz", "300.1.1.1", "192.168.1.20:9440"
        };
        for (String value : bad) {
            assertFalse("should reject: " + value, PeerAddress.isNumericHost(value));
        }
    }

    @Test
    public void classifiesPrivateAndLoopbackIpv4() {
        assertTrue(PeerAddress.isPrivateOrLoopbackIpv4("10.1.2.3"));
        assertTrue(PeerAddress.isPrivateOrLoopbackIpv4("172.16.0.1"));
        assertTrue(PeerAddress.isPrivateOrLoopbackIpv4("172.31.255.255"));
        assertTrue(PeerAddress.isPrivateOrLoopbackIpv4("192.168.0.10"));
        assertTrue(PeerAddress.isPrivateOrLoopbackIpv4("127.0.0.1"));
        assertFalse(PeerAddress.isPrivateOrLoopbackIpv4("172.15.0.1"));
        assertFalse(PeerAddress.isPrivateOrLoopbackIpv4("172.32.0.1"));
        assertFalse(PeerAddress.isPrivateOrLoopbackIpv4("8.8.8.8"));
        assertFalse(PeerAddress.isPrivateOrLoopbackIpv4("192.169.0.1"));
        assertFalse(PeerAddress.isPrivateOrLoopbackIpv4("example.com"));
    }
}
