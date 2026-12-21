package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Pure tests for bounded Receive nearby and Find nearby behavior/text. */
public class NearbyPolicyTest {
    @Test
    public void budgetsAndControlLabelsAreBoundedAndClear() {
        assertEquals(8000L, NearbyPolicy.SCAN_BUDGET_MS);
        assertTrue(NearbyPolicy.SCAN_BUDGET_MS > 2000L);
        assertEquals(10L * 60L * 1000L, NearbyPolicy.RECEIVE_NEARBY_BUDGET_MS);
        assertEquals("Receive nearby", NearbyPolicy.RECEIVE_NEARBY_LABEL);
        assertEquals("Stop nearby", NearbyPolicy.STOP_NEARBY_LABEL);
        assertEquals("Receive privately", NearbyPolicy.RECEIVE_PRIVATELY_LABEL);
        assertEquals("Start receiving without nearby visibility",
                NearbyPolicy.RECEIVE_PRIVATELY_DESCRIPTION);
        assertEquals("Enter invitation", NearbyPolicy.MANUAL_INVITATION_LABEL);
    }

    @Test
    public void nearbyHelperExplainsTimeAudienceSelectedPcAndOffers() {
        String helper = NearbyPolicy.receiveNearbyHelper("Studio PC");
        assertTrue(helper.contains("up to 10 minutes"));
        assertTrue(helper.contains("anyone on this Wi-Fi can see this phone's name"));
        assertTrue(helper.contains("Studio PC"));
        assertTrue(helper.contains("every offer still asks"));
        String noSelection = NearbyPolicy.receiveNearbyHelper(null);
        assertTrue(noSelection.contains("Pair or choose a saved device first"));
        assertTrue(noSelection.contains("every offer still asks"));
        assertTrue(NearbyPolicy.receiveNearbyHelper("  ").contains("Pair or choose"));
    }

    @Test
    public void scanTimeoutGuidanceIsHonestForEmptyReadyAndMultipleResults() {
        String emptyUnsaved = NearbyPolicy.scanTimeoutMessage(0, false, "", false);
        assertTrue(emptyUnsaved.contains("no FastShare devices found nearby"));
        assertTrue(emptyUnsaved.contains("Pair device"));
        assertTrue(emptyUnsaved.contains("PC or another Android"));
        assertTrue(emptyUnsaved.contains("same Wi-Fi"));

        String emptySaved = NearbyPolicy.scanTimeoutMessage(0, false, "", true);
        assertTrue(emptySaved.contains("no FastShare devices found nearby"));
        assertTrue(emptySaved.contains(
                "On the other device, choose Receive → Receive nearby. Check both devices are on the same Wi-Fi."));
        assertFalse(emptySaved.contains("PC"));
        assertFalse(emptySaved.contains("Pair PC"));

        String ready = NearbyPolicy.scanTimeoutMessage(1, true, "Studio PC", true);
        assertTrue(ready.contains("fresh address for Studio PC"));
        assertTrue(ready.contains("Ready to send"));

        String one = NearbyPolicy.scanTimeoutMessage(1, false, "", true);
        assertTrue(one.contains("1 nearby FastShare device"));
        assertFalse(one.contains("devices"));
        String many = NearbyPolicy.scanTimeoutMessage(3, false, "", true);
        assertTrue(many.contains("3 nearby FastShare devices"));
        assertTrue(many.contains("Choose a saved device"));
    }

    @Test
    public void explicitFindRefreshWaitsForFreshHintInsteadOfStaleAddress() {
        NearbyPeers.Hint oldHint = new NearbyPeers.Hint("192.168.1.20", 9440, 1000L);
        NearbyPeers.Hint freshHint = new NearbyPeers.Hint("192.168.1.22", 9440, 5000L);
        assertFalse("not scanning never waits",
                NearbyPolicy.shouldWaitForFreshHint(false, 4000L, null));
        assertFalse("fresh hint from this scan is usable",
                NearbyPolicy.shouldWaitForFreshHint(true, 4000L, freshHint));
        assertTrue("hint from before scan start is stale",
                NearbyPolicy.shouldWaitForFreshHint(true, 4000L, oldHint));
        assertTrue("no hint during scan waits",
                NearbyPolicy.shouldWaitForFreshHint(true, 4000L, null));
        assertTrue("unknown scan start waits",
                NearbyPolicy.shouldWaitForFreshHint(true, -1L, freshHint));
    }

    @Test
    public void privateSameSubnetEndpointsOnly() {
        LanSubnet subnet = LanSubnet.from("192.168.1.10", 24);
        assertTrue(NearbyPeers.isUsableEndpoint("192.168.1.20", 9440, subnet));
        assertTrue(NearbyPeers.isUsableEndpoint("192.168.1.254", 1, subnet));
        assertFalse(NearbyPeers.isUsableEndpoint("192.168.2.20", 9440, subnet));
        assertFalse(NearbyPeers.isUsableEndpoint("8.8.8.8", 9440, subnet));
        assertFalse(NearbyPeers.isUsableEndpoint("127.0.0.1", 9440, subnet));
        assertFalse(NearbyPeers.isUsableEndpoint("fe80::1", 9440, subnet));
        assertFalse(NearbyPeers.isUsableEndpoint("192.168.1.20", 0, subnet));
        assertFalse(NearbyPeers.isUsableEndpoint("192.168.1.20", 70000, subnet));
        assertFalse(NearbyPeers.isUsableEndpoint(null, 9440, subnet));
        assertTrue(NearbyPeers.isUsableEndpoint("10.0.0.5", 9440, null));
        assertFalse(NearbyPeers.isUsableEndpoint("example.local", 9440, null));
    }

    @Test
    public void multipleNearbyAdvertisementsProduceMultipleDistinctCardsAndMatchedHint() {
        NearbyPeers peers = new NearbyPeers();
        String pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        java.util.Set<String> known = java.util.Collections.singleton(pin);
        LanSubnet subnet = LanSubnet.from("192.168.1.10", 24);
        assertNull(peers.observe("Phone A", "192.168.1.31", 9440, null, known, subnet, 1000L));
        assertNull(peers.observe("Phone B", "192.168.1.32", 9440, null, known, subnet, 1100L));
        assertNull(peers.observe("Phone C", "192.168.1.33", 9440, null, known, subnet, 1200L));
        assertEquals(3, peers.unknowns(1300L, known).size());
        assertEquals(pin, peers.observe("Studio PC", "192.168.1.20", 9440, pin, known, subnet, 1400L));
        NearbyPeers.Hint hint = peers.hintFor(pin, 1500L);
        assertTrue(hint != null && "192.168.1.20".equals(hint.host) && hint.port == 9440);
        assertEquals(3, peers.unknowns(1500L, known).size());
    }
}
