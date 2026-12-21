package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Offline tests for the conservative opt-in Offline Wi-Fi preflight policy. */
public class OfflineWifiPolicyTest {
    private static OfflineWifiPolicy.NetworkFacts facts(boolean wifi, boolean cellular,
                                                       boolean vpn, boolean internet, boolean other) {
        return new OfflineWifiPolicy.NetworkFacts(wifi, cellular, vpn, internet, other);
    }

    @Test
    public void allowsOnlyWhenWifiOnAndNoNetworksExist() {
        assertEquals(OfflineWifiPolicy.Verdict.ALLOW,
                OfflineWifiPolicy.evaluate(true, true, false, Collections.emptyList()));
        assertEquals(OfflineWifiPolicy.Verdict.ALLOW,
                OfflineWifiPolicy.evaluate(true, true, false, nullAllowedEmpty()));
    }

    private static List<OfflineWifiPolicy.NetworkFacts> nullAllowedEmpty() {
        return Collections.emptyList();
    }

    @Test
    public void refusesUnsupportedAndroidOrWifiOff() {
        assertEquals(OfflineWifiPolicy.Verdict.UNSUPPORTED,
                OfflineWifiPolicy.evaluate(false, true, false, Collections.emptyList()));
        assertEquals(OfflineWifiPolicy.Verdict.UNSUPPORTED,
                OfflineWifiPolicy.evaluate(false, false, true, Arrays.asList(facts(true, false, false, true, false))));
        assertEquals(OfflineWifiPolicy.Verdict.WIFI_OFF,
                OfflineWifiPolicy.evaluate(true, false, false, Collections.emptyList()));
        assertEquals("WIFI_OFF takes priority over other networks",
                OfflineWifiPolicy.Verdict.WIFI_OFF,
                OfflineWifiPolicy.evaluate(true, false, true, Arrays.asList(facts(false, true, false, true, false))));
    }

    @Test
    public void connectedWifiAlwaysRefusesAndPointsToRegularMode() {
        assertEquals(OfflineWifiPolicy.Verdict.CONNECTED_TO_WIFI,
                OfflineWifiPolicy.evaluate(true, true, true,
                        Arrays.asList(facts(true, false, false, true, false))));
        assertEquals(OfflineWifiPolicy.Verdict.CONNECTED_TO_WIFI,
                OfflineWifiPolicy.evaluate(true, true, false,
                        Arrays.asList(facts(true, false, false, false, false))));
        String guidance = OfflineWifiPolicy.verdictGuidance(OfflineWifiPolicy.Verdict.CONNECTED_TO_WIFI);
        assertTrue(guidance.contains("regular Wi-Fi mode"));
        assertTrue(guidance.contains("connected to Wi-Fi"));
    }

    @Test
    public void anyOtherNetworkOrAmbiguousEvidenceFailsClosed() {
        // Cellular default network.
        assertEquals(OfflineWifiPolicy.Verdict.OTHER_NETWORK_PRESENT,
                OfflineWifiPolicy.evaluate(true, true, true,
                        Arrays.asList(facts(false, true, false, true, false))));
        // VPN.
        assertEquals(OfflineWifiPolicy.Verdict.OTHER_NETWORK_PRESENT,
                OfflineWifiPolicy.evaluate(true, true, true,
                        Arrays.asList(facts(false, false, true, true, false))));
        // Active default network even when the list is empty (ambiguous).
        assertEquals(OfflineWifiPolicy.Verdict.OTHER_NETWORK_PRESENT,
                OfflineWifiPolicy.evaluate(true, true, true, Collections.emptyList()));
        // Any listed network without a Wi-Fi transport, even non-internet (conservative).
        assertEquals(OfflineWifiPolicy.Verdict.OTHER_NETWORK_PRESENT,
                OfflineWifiPolicy.evaluate(true, true, false,
                        Arrays.asList(facts(false, false, false, false, true))));
        // Null list or null facts entry = ambiguous -> refuse.
        assertEquals(OfflineWifiPolicy.Verdict.OTHER_NETWORK_PRESENT,
                OfflineWifiPolicy.evaluate(true, true, false, null));
        assertEquals(OfflineWifiPolicy.Verdict.OTHER_NETWORK_PRESENT,
                OfflineWifiPolicy.evaluate(true, true, false, Arrays.asList((OfflineWifiPolicy.NetworkFacts) null)));
        String guidance = OfflineWifiPolicy.verdictGuidance(OfflineWifiPolicy.Verdict.OTHER_NETWORK_PRESENT);
        assertTrue(guidance.contains("mobile data"));
        assertTrue(guidance.contains("VPN"));
    }

    @Test
    public void guidanceIsNeverEmptyForEveryVerdict() {
        for (OfflineWifiPolicy.Verdict verdict : OfflineWifiPolicy.Verdict.values()) {
            String guidance = OfflineWifiPolicy.verdictGuidance(verdict);
            assertTrue(verdict.name(), guidance != null && !guidance.isEmpty());
        }
        assertTrue(OfflineWifiPolicy.verdictGuidance(OfflineWifiPolicy.Verdict.WIFI_OFF)
                .contains("won't switch Wi-Fi on"));
        assertTrue(OfflineWifiPolicy.verdictGuidance(OfflineWifiPolicy.Verdict.UNSUPPORTED)
                .contains("Android 13"));
    }

    @Test
    public void offlineHostMustBeUsablePrivateIpv4OnSameSubnetWithPrefix8To30() {
        LanSubnet hotspot = LanSubnet.from("192.168.43.1", 24);
        assertTrue(OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.43.20", hotspot, "192.168.43.1"));
        assertTrue(OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.43.254", hotspot, "192.168.43.1"));
        assertFalse("network address is not a usable host",
                OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.43.0", hotspot, "192.168.43.1"));
        assertFalse("broadcast address is not a usable host",
                OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.43.255", hotspot, "192.168.43.1"));
        assertFalse("phone's own hotspot address is never a PC target",
                OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.43.1", hotspot, "192.168.43.1"));
        assertFalse("old LAN address is outside the hotspot subnet",
                OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.1.20", hotspot, "192.168.43.1"));
        assertFalse("hostname is never accepted",
                OfflineWifiPolicy.isHostOnOfflineSubnet("work-pc.local", hotspot, "192.168.43.1"));
        assertFalse("IPv6 is never accepted",
                OfflineWifiPolicy.isHostOnOfflineSubnet("fe80::1", hotspot, "192.168.43.1"));
        assertFalse("loopback is never accepted",
                OfflineWifiPolicy.isHostOnOfflineSubnet("127.0.0.1", hotspot, "192.168.43.1"));
        assertFalse("public address is never accepted",
                OfflineWifiPolicy.isHostOnOfflineSubnet("8.8.8.8", hotspot, "192.168.43.1"));
        assertFalse(OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.43.20", null, "192.168.43.1"));
        assertFalse(OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.43.20", hotspot, null));
        assertFalse("self check applies to another phone address",
                OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.43.1", hotspot, "192.168.43.1"));
    }

    @Test
    public void offlinePrefixRangeIsStrictly8To30() {
        // /7 is a valid LanSubnet for generic use but not a usable offline hotspot prefix.
        LanSubnet tooWide = LanSubnet.from("10.0.0.1", 7);
        assertEquals(7, tooWide.prefixLength);
        assertFalse(OfflineWifiPolicy.isHostOnOfflineSubnet("10.1.2.3", tooWide, "10.0.0.1"));

        LanSubnet minimum = LanSubnet.from("10.0.0.1", 8);
        assertTrue(OfflineWifiPolicy.isHostOnOfflineSubnet("10.1.2.3", minimum, "10.0.0.1"));

        LanSubnet small = LanSubnet.from("192.168.43.1", 30);
        assertTrue(OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.43.2", small, "192.168.43.1"));
        assertFalse(OfflineWifiPolicy.isHostOnOfflineSubnet("192.168.43.5", small, "192.168.43.1"));

        // /31 and /32 are not constructible offline subnets.
        assertEquals(null, LanSubnet.from("192.168.43.1", 31));
        assertEquals(null, LanSubnet.from("192.168.43.1", 32));
    }
}
