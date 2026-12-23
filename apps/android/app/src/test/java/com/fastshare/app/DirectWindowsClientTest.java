package com.fastshare.app;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.Test;
import static org.junit.Assert.*;

public class DirectWindowsClientTest {
    private static final String OWNER = "aa:bb:cc:dd:ee:01";

    @Test public void p2pAddressMustBeCanonicalUnicastAndNormalizesCase() {
        assertEquals(OWNER, DirectReceive.normalizeP2pAddress("AA:BB:CC:DD:EE:01"));
        assertEquals("02:11:22:33:44:55", DirectReceive.normalizeP2pAddress("02:11:22:33:44:55"));
        assertNull(DirectReceive.normalizeP2pAddress(null));
        assertNull(DirectReceive.normalizeP2pAddress(""));
        assertNull(DirectReceive.normalizeP2pAddress("aa:bb:cc:dd:ee"));
        assertNull(DirectReceive.normalizeP2pAddress("aa:bb:cc:dd:ee:01:02"));
        assertNull(DirectReceive.normalizeP2pAddress("a:b:c:d:e:f"));
        assertNull(DirectReceive.normalizeP2pAddress("aa:bb:cc:dd:ee:0g"));
        assertNull(DirectReceive.normalizeP2pAddress("aa:bb:cc:dd:ee:01 "));
        assertNull(DirectReceive.normalizeP2pAddress("01:00:5e:00:00:01")); // multicast
        assertNull(DirectReceive.normalizeP2pAddress("00:00:00:00:00:00")); // unspecified
    }

    @Test public void clientGroupOwnershipRequiresSelectedOwnerAndClientRole() {
        assertTrue(DirectReceive.clientGroupMatches(true, false, "AA:BB:CC:DD:EE:01", OWNER));
        assertFalse(DirectReceive.clientGroupMatches(true, true, OWNER, OWNER));
        assertFalse(DirectReceive.clientGroupMatches(false, false, OWNER, OWNER));
        assertFalse(DirectReceive.clientGroupMatches(true, false, "aa:bb:cc:dd:ee:02", OWNER));
        assertFalse(DirectReceive.clientGroupMatches(true, false, OWNER, null));
        assertFalse(DirectReceive.clientGroupMatches(true, false, OWNER, "not-a-mac"));
    }

    @Test public void clientAddressPairFollowsPrivateSubnetRules() {
        assertTrue(DirectReceive.clientPairValid("192.168.137.42", "192.168.137.1", 24));
        assertTrue(DirectReceive.clientPairValid("172.16.1.2", "172.16.200.1", 16));
        assertFalse(DirectReceive.clientPairValid("172.16.1.2", "172.31.1.1", 16));
        assertTrue(DirectReceive.clientPairValid("10.1.2.3", "10.200.200.200", 8));
        assertFalse(DirectReceive.clientPairValid("192.168.137.42", "192.168.137.1", 7));
        assertFalse(DirectReceive.clientPairValid("192.168.137.42", "192.168.137.1", 31));
        assertFalse(DirectReceive.clientPairValid("192.168.137.137", "192.168.137.137", 24));
        assertFalse(DirectReceive.clientPairValid("192.168.137.42", "8.8.8.8", 24));
        assertFalse(DirectReceive.clientPairValid("192.168.137.42", "192.168.138.1", 24));
        assertFalse(DirectReceive.clientPairValid("192.168.137.0", "192.168.137.1", 24));
        assertFalse(DirectReceive.clientPairValid("192.168.137.255", "192.168.137.1", 24));
        assertFalse(DirectReceive.clientPairValid("192.168.137.42", "192.168.137.0", 24));
        assertFalse(DirectReceive.clientPairValid("192.168.137.42", "192.168.137.255", 24));
        assertFalse(DirectReceive.clientPairValid("192.168.137.042", "192.168.137.1", 24));
        assertFalse(DirectReceive.clientPairValid("172.15.1.2", "172.15.1.1", 16));
        assertFalse(DirectReceive.clientPairValid("172.32.1.2", "172.32.1.1", 16));
        assertFalse(DirectReceive.clientPairValid(null, "192.168.137.1", 24));
    }

    @Test public void routeAndAuthenticatedPeerRequireExactMatch() {
        assertTrue(DirectReceive.routeSourceMatches("192.168.137.42", "192.168.137.42"));
        assertFalse(DirectReceive.routeSourceMatches("192.168.137.42", "10.8.0.2")); // VPN source
        assertFalse(DirectReceive.routeSourceMatches("192.168.137.42", null));
        assertTrue(DirectReceive.authenticatedPeerMatches("192.168.137.1", "192.168.137.1"));
        assertFalse(DirectReceive.authenticatedPeerMatches("192.168.137.1", "192.168.137.2"));
        assertFalse(DirectReceive.authenticatedPeerMatches("192.168.137.1", null));
        assertFalse(DirectReceive.authenticatedPeerMatches(null, "192.168.137.1"));
    }

    @Test public void clientCleanupScopeNeverRemovesUnownedGroups() {
        String key = "p2p-p2p0-1:DIRECT-Ab";
        assertEquals(DirectReceive.CLIENT_GROUP_NONE,
                DirectReceive.clientCleanupAction(false, false, OWNER, OWNER, key, key));
        assertEquals(DirectReceive.CLIENT_GROUP_LEAVE,
                DirectReceive.clientCleanupAction(true, false, "AA:BB:CC:DD:EE:01", OWNER, key, key));
        assertEquals(DirectReceive.CLIENT_GROUP_LEAVE,
                DirectReceive.clientCleanupAction(true, false, OWNER, OWNER, key, null));
        assertEquals(DirectReceive.CLIENT_GROUP_REFUSE,
                DirectReceive.clientCleanupAction(true, true, OWNER, OWNER, key, key));
        assertEquals(DirectReceive.CLIENT_GROUP_REFUSE,
                DirectReceive.clientCleanupAction(true, false, "aa:bb:cc:dd:ee:02", OWNER, key, key));
        assertEquals(DirectReceive.CLIENT_GROUP_REFUSE,
                DirectReceive.clientCleanupAction(true, false, OWNER, OWNER, "p2p-p2p0-1:DIRECT-Other", key));
        assertEquals(DirectReceive.CLIENT_GROUP_REFUSE,
                DirectReceive.clientCleanupAction(true, false, OWNER, null, key, key));
    }

    @Test public void ownerFlagIsStoredSeparatelyFromChooserLabel() {
        DirectReceive.DirectPeer owner = new DirectReceive.DirectPeer("Windows PC", OWNER, "available", true);
        DirectReceive.DirectPeer client = new DirectReceive.DirectPeer("Windows PC", OWNER, "available", false);
        assertTrue(owner.groupOwner);
        assertFalse(client.groupOwner);
        String expected = "Windows PC  \u00b7  " + OWNER + "  \u2014  available";
        assertEquals(expected, owner.label);
        assertEquals(expected, client.label);
        assertFalse(owner.label.contains("owner"));
        assertFalse(owner.label.contains("true"));
    }

    @Test public void selectedOwnerRequiresExactAddressAndGroupOwnerFlag() {
        DirectReceive.DirectPeer owner = new DirectReceive.DirectPeer("PC", OWNER, "available", true);
        DirectReceive.DirectPeer notOwner = new DirectReceive.DirectPeer("PC", OWNER, "available", false);
        DirectReceive.DirectPeer otherOwner = new DirectReceive.DirectPeer("PC", "aa:bb:cc:dd:ee:02", "available", true);
        List<DirectReceive.DirectPeer> advertised = Arrays.asList(otherOwner, owner);
        assertEquals(Boolean.TRUE, DirectReceive.selectedPeerOwnerFlag(advertised, OWNER));
        assertTrue(DirectReceive.selectedPeerAdvertisesOwner(advertised, OWNER));
        assertEquals(Boolean.FALSE, DirectReceive.selectedPeerOwnerFlag(Collections.singletonList(notOwner), OWNER));
        assertFalse(DirectReceive.selectedPeerAdvertisesOwner(Collections.singletonList(notOwner), OWNER));
        // Same name but a different address never satisfies the selection.
        assertNull(DirectReceive.selectedPeerOwnerFlag(Collections.singletonList(otherOwner), OWNER));
        assertFalse(DirectReceive.selectedPeerAdvertisesOwner(Collections.singletonList(otherOwner), OWNER));
        // Empty list/current record absent is unknown, never guessed as owner.
        assertNull(DirectReceive.selectedPeerOwnerFlag(null, OWNER));
        assertNull(DirectReceive.selectedPeerOwnerFlag(advertised, null));
        assertFalse(DirectReceive.selectedPeerAdvertisesOwner(Collections.<DirectReceive.DirectPeer>emptyList(), OWNER));
    }

    @Test public void ownerAdvertisementWaitIsBoundedAndActionable() {
        assertEquals(20000L, DirectReceive.OWNER_ADVERTISE_TIMEOUT_MS);
        String message = DirectReceive.ownerAdvertisementTimeoutMessage();
        assertTrue(message.contains("20 seconds"));
        assertTrue(message.contains("Wi-Fi Direct group owner"));
        assertTrue(message.contains("native Wi-Fi Direct group-owner advertising"));
        assertTrue(message.contains("not a hotspot"));
        assertTrue(message.endsWith("No file received."));
    }

    @Test public void roleLoggingOnlyReportsBooleanTransitions() {
        assertNull(DirectReceive.changedRole(Boolean.FALSE, false));
        assertNull(DirectReceive.changedRole(Boolean.TRUE, true));
        assertEquals(Boolean.TRUE, DirectReceive.changedRole(Boolean.FALSE, true));
        assertEquals(Boolean.FALSE, DirectReceive.changedRole(Boolean.TRUE, false));
        assertEquals(Boolean.FALSE, DirectReceive.changedRole(null, false));
        assertEquals(Boolean.TRUE, DirectReceive.changedRole(null, true));
    }

    @Test public void roleReversalSurvivesUnverifiedCleanup() {
        String combined = DirectReceive.appendFailure(
                DirectReceive.ROLE_REVERSAL_REASON, DirectReceive.CLEANUP_UNVERIFIED_REASON);
        assertTrue(combined.contains(DirectReceive.ROLE_REVERSAL_REASON));
        assertTrue(combined.contains(DirectReceive.CLEANUP_UNVERIFIED_REASON));
        assertFalse(combined.contains(".."));
        assertEquals(DirectReceive.ROLE_REVERSAL_REASON,
                DirectReceive.appendFailure(DirectReceive.ROLE_REVERSAL_REASON, null));
        assertEquals(DirectReceive.CLEANUP_UNVERIFIED_REASON,
                DirectReceive.appendFailure(null, DirectReceive.CLEANUP_UNVERIFIED_REASON));
        assertEquals("Wi-Fi or VPN route changed. " + DirectReceive.CLEANUP_UNVERIFIED_REASON,
                DirectReceive.appendFailure("Wi-Fi or VPN route changed", DirectReceive.CLEANUP_UNVERIFIED_REASON));
    }
}
