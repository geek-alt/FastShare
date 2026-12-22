package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.fastshare.app.WifiDirectContract.Authorization;
import com.fastshare.app.WifiDirectContract.Config;
import com.fastshare.app.WifiDirectContract.MonitoringLease;
import com.fastshare.app.WifiDirectContract.Outcome;
import com.fastshare.app.WifiDirectContract.StartResult;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Pure-JVM tests for manual discovered-peer selection and join approval
 * enforcement. No framework, radio, network or device is touched.
 */
public final class WifiDirectPeerSelectionTest {
    private static final String SESSION_A = "0123456789abcdef0123456789abcdef";
    private static final String SESSION_B = "fedcba9876543210fedcba9876543210";
    private static final String PEER = "02:11:22:33:44:55";
    private static final String OTHER_PEER = "02:11:22:33:44:66";

    private static WifiDirectPeerSelection.DiscoveredPeer peer(String address, String name,
            String status) {
        return new WifiDirectPeerSelection.DiscoveredPeer(address, name, status);
    }

    private static String request(String session, String config, int seq, String op, String peer) {
        return String.format(Locale.US,
                "{\"session\":\"%s\",\"config\":\"%s\",\"seq\":%d,\"op\":\"%s\","
                        + "\"ttl_ms\":8000,\"peer\":\"%s\",\"issued_ms\":500000}",
                session, config, seq, op, peer);
    }

    @Test public void failedDiscoveryStopInvalidatesManualSelection() {
        WifiDirectPeerSelection selection = new WifiDirectPeerSelection();
        selection.beginDiscovery(1L);
        selection.updatePeers(1L, Collections.singletonList(peer(PEER, "PC", "available")));
        assertTrue(selection.select(1L, PEER, true, SESSION_A, true));
        selection.endDiscovery(1L, "Unverified", false);
        assertFalse(selection.matchesCore(SESSION_A, PEER));
        assertTrue(selection.peers().isEmpty());
    }

    @Test
    public void normalizeRejectsPlaceholdersBroadcastMulticastAndMalformed() {
        assertEquals("02:11:22:33:44:55", WifiDirectPeerSelection.normalizeAddress(" 02:11:22:33:44:55 "));
        assertEquals("aa:bb:cc:dd:ee:ff", WifiDirectPeerSelection.normalizeAddress("AA:BB:CC:DD:EE:FF"));
        assertTrue(WifiDirectPeerSelection.isUsableP2pAddress("02:11:22:33:44:55"));
        for (String bad : new String[]{null, "", "not-a-mac", "02:11:22:33:44",
                "02:11:22:33:44:55:66", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff",
                "02:00:00:00:00:00", "01:11:22:33:44:55", "ff:11:22:33:44:55"}) {
            assertNull("must reject " + bad, WifiDirectPeerSelection.normalizeAddress(bad));
            assertFalse(WifiDirectPeerSelection.isUsableP2pAddress(bad));
        }
    }

    @Test
    public void discoveryUpdatesOnlyFromCurrentActiveRunAndEndKeepsSnapshot() {
        WifiDirectPeerSelection selection = new WifiDirectPeerSelection();
        selection.beginDiscovery(7L);
        assertTrue(selection.isDiscoveryActive());
        selection.updatePeers(6L, Collections.singletonList(peer(PEER, "stale", "available")));
        assertTrue(selection.peers().isEmpty());
        selection.updateLocalAddress(6L, PEER);
        assertNull(selection.localAddress());

        selection.updatePeers(7L, Arrays.asList(peer(OTHER_PEER, "Windows PC", "available"),
                peer(PEER, "Windows GO", "available"), peer("02:00:00:00:00:00", "redacted", "available")));
        assertEquals(3, selection.peers().size());
        assertNull(selection.peers().get(2).address); // unusable address kept unselectable
        assertFalse(selection.peers().get(2).selectable());

        selection.updateLocalAddress(7L, " AA:BB:CC:DD:EE:FF ");
        assertEquals("aa:bb:cc:dd:ee:ff", selection.localAddress());
        selection.updateLocalAddress(7L, "02:00:00:00:00:00");
        assertNull(selection.localAddress());

        selection.endDiscovery(7L, "Discovery stopped.", true);
        assertFalse(selection.isDiscoveryActive());
        assertEquals("Discovery stopped.", selection.discoveryMessage());
        assertEquals(3, selection.peers().size());
        // Late peer/local callbacks after end are ignored.
        selection.updatePeers(7L, Collections.singletonList(peer(OTHER_PEER, "late", "available")));
        assertEquals(3, selection.peers().size());
        selection.updateLocalAddress(7L, OTHER_PEER);
        assertNull(selection.localAddress());
    }

    @Test
    public void selectionRequiresVisibleUiPendingJoinAndActuallyDiscoveredPeer() {
        WifiDirectPeerSelection selection = new WifiDirectPeerSelection();
        selection.beginDiscovery(1L);
        selection.updatePeers(1L, Arrays.asList(peer(PEER, "Windows PC", "available"),
                peer("02:00:00:00:00:00", "redacted", "available")));

        // No auto selection.
        assertFalse(selection.hasSelection());
        // Hidden UI cannot select.
        assertFalse(selection.select(1L, PEER, false, SESSION_A, true));
        // Android GO / non-pending join cannot select.
        assertFalse(selection.select(1L, PEER, true, SESSION_A, false));
        assertFalse(selection.select(1L, PEER, true, null, true));
        // Wrong run, unknown peer, unusable address rejected.
        assertFalse(selection.select(2L, PEER, true, SESSION_A, true));
        assertFalse(selection.select(1L, OTHER_PEER, true, SESSION_A, true));
        assertFalse(selection.select(1L, "02:00:00:00:00:00", true, SESSION_A, true));
        assertFalse(selection.hasSelection());

        assertTrue(selection.select(1L, PEER.toUpperCase(Locale.US), true, SESSION_A, true));
        assertEquals(PEER, selection.selectedAddress());
        assertEquals("Windows PC", selection.selectedName());
        assertTrue(selection.matchesCore(SESSION_A, PEER));
        assertTrue(selection.matchesCore(SESSION_A, PEER.toUpperCase(Locale.US)));
        assertFalse(selection.matchesCore(SESSION_A, OTHER_PEER));
        assertFalse(selection.matchesCore(SESSION_B, PEER));
    }

    @Test
    public void newDiscoveryOrDisappearingPeerClearsSelectionAndClearNeedsVisibleUi() {
        WifiDirectPeerSelection selection = new WifiDirectPeerSelection();
        selection.beginDiscovery(1L);
        selection.updatePeers(1L, Collections.singletonList(peer(PEER, "Windows PC", "available")));
        assertTrue(selection.select(1L, PEER, true, SESSION_A, true));
        assertFalse(selection.clearSelection(false));
        assertTrue(selection.hasSelection());
        assertTrue(selection.clearSelection(true));
        assertFalse(selection.hasSelection());

        assertTrue(selection.select(1L, PEER, true, SESSION_A, true));
        selection.updatePeers(1L, Collections.singletonList(peer(OTHER_PEER, "Other", "available")));
        assertFalse("peer no longer discovered must not stay selected", selection.hasSelection());

        assertTrue(selection.select(1L, OTHER_PEER, true, SESSION_A, true));
        selection.beginDiscovery(2L);
        assertFalse("fresh discovery run invalidates old selection", selection.hasSelection());
        assertTrue(selection.peers().isEmpty());
        assertNull(selection.localAddress());
    }

    @Test
    public void selectionIsBoundToSessionAndStaleSelectionNeverMatchesNewSession() {
        WifiDirectPeerSelection selection = new WifiDirectPeerSelection();
        selection.beginDiscovery(1L);
        selection.updatePeers(1L, Collections.singletonList(peer(PEER, "Windows PC", "available")));
        assertTrue(selection.select(1L, PEER, true, SESSION_A, true));
        selection.syncSession(SESSION_A);
        assertTrue(selection.matchesCore(SESSION_A, PEER));
        selection.syncSession(SESSION_B);
        assertFalse("selection from an older session must be dropped", selection.hasSelection());
        assertFalse(selection.matchesCore(SESSION_B, PEER));
    }

    @Test
    public void approvalAllowedRequiresMatchingSelectionOnlyForJoinConfigs() {
        WifiDirectPeerSelection selection = new WifiDirectPeerSelection();
        // Android GO configs need no selected peer.
        assertTrue(WifiDirectPeerSelection.approvalAllowed(
                Config.B1_C_ANDROID_GO_AUTO, SESSION_A, "", selection));
        assertTrue(WifiDirectPeerSelection.approvalAllowed(
                Config.B1_A_ANDROID_GO_5GHZ, SESSION_A, "", null));
        // Join configs are locked without a matching selection.
        assertFalse(WifiDirectPeerSelection.approvalAllowed(
                Config.B1_D_JOIN_AUTO, SESSION_A, PEER, selection));
        assertFalse(WifiDirectPeerSelection.approvalAllowed(
                Config.B1_D_JOIN_AUTO, SESSION_A, PEER, null));
        assertFalse(WifiDirectPeerSelection.approvalAllowed(
                Config.B1_B_JOIN_5GHZ_IF_SUPPORTED, SESSION_A, PEER, selection));
        assertFalse(WifiDirectPeerSelection.approvalAllowed(null, SESSION_A, PEER, selection));

        selection.beginDiscovery(1L);
        selection.updatePeers(1L, Arrays.asList(peer(PEER, "Windows PC", "available"),
                peer(OTHER_PEER, "Other", "available")));
        assertTrue(selection.select(1L, PEER, true, SESSION_A, true));
        assertTrue(WifiDirectPeerSelection.approvalAllowed(
                Config.B1_D_JOIN_AUTO, SESSION_A, PEER, selection));
        assertTrue(WifiDirectPeerSelection.approvalAllowed(
                Config.B1_B_JOIN_5GHZ_IF_SUPPORTED, SESSION_A, PEER, selection));
        assertFalse("requested MAC mismatch stays locked",
                WifiDirectPeerSelection.approvalAllowed(
                        Config.B1_D_JOIN_AUTO, SESSION_A, OTHER_PEER, selection));
        assertFalse("other session stays locked",
                WifiDirectPeerSelection.approvalAllowed(
                        Config.B1_D_JOIN_AUTO, SESSION_B, PEER, selection));
    }

    @Test
    public void resetClearsEverythingForFreshServiceRuntime() {
        WifiDirectPeerSelection selection = new WifiDirectPeerSelection();
        selection.beginDiscovery(3L);
        selection.updatePeers(3L, Collections.singletonList(peer(PEER, "Windows PC", "available")));
        selection.updateLocalAddress(3L, PEER);
        assertTrue(selection.select(3L, PEER, true, SESSION_A, true));
        selection.setApprovalMessage("locked");
        selection.abortDiscovery("Background lab stopping.");
        assertFalse(selection.isDiscoveryActive());
        selection.reset();
        assertEquals(0L, selection.discoveryId());
        assertFalse(selection.isDiscoveryActive());
        assertTrue(selection.peers().isEmpty());
        assertNull(selection.localAddress());
        assertFalse(selection.hasSelection());
        assertEquals("", selection.discoveryMessage());
        assertEquals("", selection.approvalMessage());
    }

    // ------------------------------------------------------------------ core join gate

    private static final class FakeClock implements WifiDirectBridgeCore.Clock {
        long now = 500_000L;

        @Override
        public long elapsedRealtimeMs() {
            return now;
        }
    }

    private static final class FakeRadio implements WifiDirectBridgeCore.Radio {
        int starts;

        @Override
        public StartResult start(Config config, Authorization authorization, MonitoringLease lease,
                String peer, WifiDirectBridgeCore.OutcomeCallback callback) {
            starts++;
            return StartResult.accepted();
        }

        @Override
        public void refreshLease(MonitoringLease lease, long nowElapsedMs, long ttlMs) {
        }

        @Override
        public void cancel(String reason) {
        }

        @Override
        public boolean isActive() {
            return false;
        }

        @Override
        public Outcome currentOutcome() {
            return null;
        }

        @Override
        public void requestEvidence(String session, long generation, long requestedAtMs,
                WifiDirectBridgeCore.EvidenceCallback callback) {
        }
    }

    @Test
    public void coreJoinGateBlocksApprovalUntilMatchingDiscoveredPeerSelected() {
        FakeClock clock = new FakeClock();
        FakeRadio radio = new FakeRadio();
        WifiDirectPeerSelection selection = new WifiDirectPeerSelection();
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock, null, null,
                selection::matchesCore);

        // B1-D prepare with supervisor-supplied peer MAC.
        assertTrue(core.handleRequestJson(request(SESSION_A, "B1-D", 1, "prepare", PEER)));
        assertFalse("no selection -> no approval", core.canApprove(true));
        assertFalse(core.approve(true));
        assertEquals("pending", core.state());

        // Select a different discovered peer: mismatch still locks approval.
        selection.beginDiscovery(1L);
        selection.updatePeers(1L, Arrays.asList(peer(PEER, "Windows GO", "available"),
                peer(OTHER_PEER, "Other", "available")));
        assertTrue(selection.select(1L, OTHER_PEER, true, SESSION_A, true));
        assertFalse(core.canApprove(true));
        assertFalse(core.approve(true));
        assertEquals("pending", core.state());

        // Matching discovered peer unlocks genuine visible approval only.
        assertTrue(selection.select(1L, PEER, true, SESSION_A, true));
        assertFalse(core.approve(false));
        assertTrue(core.canApprove(true));
        assertTrue(core.approve(true));
        assertEquals("ready", core.state());
        assertEquals(0, radio.starts);

        // Android GO (B1-C) still approves without any peer selection.
        FakeClock goClock = new FakeClock();
        FakeRadio goRadio = new FakeRadio();
        WifiDirectPeerSelection emptySelection = new WifiDirectPeerSelection();
        WifiDirectBridgeCore goCore = new WifiDirectBridgeCore(goRadio, goClock, null, null,
                emptySelection::matchesCore);
        assertTrue(goCore.handleRequestJson(request(SESSION_B, "B1-C", 1, "prepare", "")));
        assertTrue(goCore.canApprove(true));
        assertTrue(goCore.approve(true));
        assertEquals("ready", goCore.state());
    }
}
