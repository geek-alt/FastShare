package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.fastshare.app.WifiDirectContract.Authorization;
import com.fastshare.app.WifiDirectContract.Config;
import com.fastshare.app.WifiDirectContract.Environment;
import com.fastshare.app.WifiDirectContract.GroupFacts;
import com.fastshare.app.WifiDirectContract.MonitoringLease;
import com.fastshare.app.WifiDirectContract.Outcome;
import com.fastshare.app.WifiDirectContract.Role;
import com.fastshare.app.WifiDirectContract.StartResult;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import org.junit.Test;

import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Pure JVM tests for the debug-only Wi-Fi Direct lifecycle core: explicit
 * per-role authorization, fresh monitoring lease, environment/permission
 * gates, no pre-existing group/session, normal-consent wait, scoped
 * ownership teardown, bounded cleanup and late-callback rejection.
 */
public class WifiDirectSessionCoreTest {
    private static final String PEER = "02:00:00:00:00:01";
    private static final Role B1 = Role.B1_CREATE_TEMPORARY_GO_5GHZ;
    private static final Role B2 = Role.B2_JOIN_SELECTED_WINDOWS_GO;

    private static final class FakeClock implements WifiDirectSessionCore.Clock {
        long now;

        FakeClock(long start) {
            now = start;
        }

        @Override
        public long elapsedRealtimeMs() {
            return now;
        }

        void advance(long ms) {
            now += ms;
        }
    }

    private static final class FakeBackend implements WifiDirectSessionCore.Backend {
        final List<String> calls = new ArrayList<>();
        String lastSelectedPeer;

        @Override
        public void requestGroupFacts() {
            calls.add("requestGroupFacts");
        }

        @Override
        public void requestConnectionState() {
            calls.add("requestConnectionState");
        }

        @Override
        public void requestSelectedPeerPresence(String selectedPeerAddress) {
            calls.add("requestSelectedPeerPresence");
            lastSelectedPeer = selectedPeerAddress;
        }

        @Override
        public void createTemporaryGo5Ghz() {
            calls.add("createTemporaryGo5Ghz");
        }

        @Override
        public void connectSelectedPeer(String selectedPeerAddress) {
            calls.add("connectSelectedPeer");
            lastSelectedPeer = selectedPeerAddress;
        }

        @Override
        public void cancelConnect() {
            calls.add("cancelConnect");
        }

        @Override
        public void removeGroup() {
            calls.add("removeGroup");
        }

        int count(String call) {
            int total = 0;
            for (String item : calls) {
                if (item.equals(call)) {
                    total++;
                }
            }
            return total;
        }
    }

    private static final class Harness {
        final FakeClock clock = new FakeClock(100_000L);
        final FakeBackend backend = new FakeBackend();
        final List<Outcome> outcomes = new ArrayList<>();
        final WifiDirectSessionCore core;
        MonitoringLease lease;

        Harness() {
            core = new WifiDirectSessionCore(backend, clock, outcomes::add);
        }

        StartResult start(Role role, String peer, Environment env) {
            lease = new MonitoringLease(clock.now, WifiDirectContract.MAX_LEASE_TTL_MS);
            return core.start(role, Authorization.issue(role, clock.now, 30_000L), lease, peer, env);
        }

        StartResult startB1() {
            return start(B1, null, goodEnv());
        }

        StartResult startB2() {
            return start(B2, PEER, goodEnv());
        }

        Outcome onlyOutcome() {
            assertEquals("expected exactly one terminal outcome", 1, outcomes.size());
            assertNotNull(outcomes.get(0));
            assertEquals(WifiDirectSessionCore.State.DONE, core.state());
            return outcomes.get(0);
        }

        void refreshLeaseAndAdvance(long ms) {
            clock.advance(ms);
            assertTrue(lease.refresh(clock.now, WifiDirectContract.MAX_LEASE_TTL_MS));
        }
    }

    private static Environment goodEnv() {
        return new Environment(37, true, true, true, true, true);
    }

    private static GroupFacts ownedB1() {
        return GroupFacts.present(true, true, false, false);
    }

    private static GroupFacts ownedB2Client() {
        return GroupFacts.present(false, false, true, false);
    }

    private static void driveB1Active(Harness h) {
        assertTrue(h.startB1().accepted);
        h.core.onGroupFacts(GroupFacts.absent());
        h.core.onConnectionState(false);
        h.core.onCreateGroupResult(true, 0);
        h.core.onGroupFacts(ownedB1());
        assertTrue("B1 should be ACTIVE after scoped group verification", h.core.isActive());
        assertEquals(WifiDirectSessionCore.State.ACTIVE, h.core.state());
    }

    private static void driveB2ToConnecting(Harness h) {
        assertTrue(h.startB2().accepted);
        h.core.onGroupFacts(GroupFacts.absent());
        h.core.onConnectionState(false);
        h.core.onSelectedPeerPresence(true);
        assertEquals(WifiDirectSessionCore.State.CONNECTING, h.core.state());
        assertEquals(PEER, h.backend.lastSelectedPeer);
    }

    private static void driveB2Active(Harness h) {
        driveB2ToConnecting(h);
        h.core.onConnectResult(true, 0);
        assertEquals(WifiDirectSessionCore.State.VERIFYING_GROUP, h.core.state());
        assertFalse("connect ActionListener success alone must not activate", h.core.isActive());
        h.core.onGroupFacts(ownedB2Client());
        assertTrue("B2 should be ACTIVE after group/owner scope verification", h.core.isActive());
        assertEquals(WifiDirectSessionCore.State.ACTIVE, h.core.state());
    }

    // ------------------------------------------------------------------ start gates

    @Test
    public void startFailsClosedForAuthorizationLeaseRoleAndEnvironment() {
        Harness h = new Harness();
        long t = h.clock.now;

        // Missing/invalid authorization or lease never reaches the backend.
        assertEquals("role_required", h.core.start((Role) null, Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000), null, goodEnv()).reason);
        assertEquals("authorization_required", h.core.start(B1, null, new MonitoringLease(t, 1000), null, goodEnv()).reason);
        assertEquals("authorization_role_mismatch", h.core.start(B1, Authorization.issue(B2, t, 1000), new MonitoringLease(t, 1000), null, goodEnv()).reason);
        Authorization expired = Authorization.issue(B1, t - 2000, 1000);
        assertEquals("authorization_expired", h.core.start(B1, expired, new MonitoringLease(t, 1000), null, goodEnv()).reason);
        assertEquals("monitoring_lease_required", h.core.start(B1, Authorization.issue(B1, t, 1000), null, null, goodEnv()).reason);
        MonitoringLease stale = new MonitoringLease(t - 2000, 1000);
        assertEquals("monitoring_lease_stale", h.core.start(B1, Authorization.issue(B1, t, 1000), stale, null, goodEnv()).reason);
        MonitoringLease revoked = new MonitoringLease(t, 5000);
        revoked.revoke();
        assertEquals("monitoring_lease_stale", h.core.start(B1, Authorization.issue(B1, t, 1000), revoked, null, goodEnv()).reason);
        assertEquals("environment_required", h.core.start(B1, Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000), null, null).reason);

        // Per-role peer argument rules.
        assertEquals("selected_peer_not_allowed_for_b1", h.core.start(B1, Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000), PEER, goodEnv()).reason);
        assertEquals("selected_peer_address_required", h.core.start(B2, Authorization.issue(B2, t, 1000), new MonitoringLease(t, 1000), null, goodEnv()).reason);
        assertEquals("selected_peer_address_required", h.core.start(B2, Authorization.issue(B2, t, 1000), new MonitoringLease(t, 1000), "windows-peer", goodEnv()).reason);

        // Environment/permission failures.
        assertEquals("unsupported_api_below_29", h.core.start(B1, Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000), null, new Environment(28, true, true, true, true, true)).reason);
        assertEquals("wifi_direct_feature_unavailable", h.core.start(B1, Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000), null, new Environment(37, false, true, true, true, true)).reason);
        assertEquals("permission_missing:CHANGE_WIFI_STATE", h.core.start(B1, Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000), null, new Environment(37, true, true, true, false, true)).reason);
        assertEquals("permission_missing:ACCESS_WIFI_STATE", h.core.start(B1, Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000), null, new Environment(37, true, true, true, true, false)).reason);
        assertEquals("permission_missing:NEARBY_WIFI_DEVICES", h.core.start(B2, Authorization.issue(B2, t, 1000), new MonitoringLease(t, 1000), PEER, new Environment(37, true, false, true, true, true)).reason);
        assertEquals("permission_missing:ACCESS_FINE_LOCATION", h.core.start(B2, Authorization.issue(B2, t, 1000), new MonitoringLease(t, 1000), PEER, new Environment(32, true, true, false, true, true)).reason);

        assertTrue("no backend call on any refusal", h.backend.calls.isEmpty());
        assertTrue(h.outcomes.isEmpty());
        assertEquals(WifiDirectSessionCore.State.IDLE, h.core.state());

        // A valid authorization is single-use even if a later precondition fails.
        Authorization singleUse = Authorization.issue(B1, t, 60_000);
        assertEquals("unsupported_api_below_29", h.core.start(B1, singleUse, new MonitoringLease(t, 1000), null, new Environment(28, true, true, true, true, true)).reason);
        assertTrue(singleUse.isConsumed());
        assertEquals("authorization_consumed", h.core.start(B1, singleUse, new MonitoringLease(t, 1000), null, goodEnv()).reason);
        assertTrue(h.backend.calls.isEmpty());

        // Unsupported TTL values are refused at construction.
        try {
            Authorization.issue(B1, t, WifiDirectContract.MAX_AUTHORIZATION_TTL_MS + 1);
            fail("authorization ttl over max must fail");
        } catch (IllegalArgumentException expected) {
            assertEquals("invalid_authorization_ttl", expected.getMessage());
        }
        try {
            new MonitoringLease(t, WifiDirectContract.MAX_LEASE_TTL_MS + 1);
            fail("lease ttl over max must fail");
        } catch (IllegalArgumentException expected) {
            assertEquals("invalid_lease_ttl", expected.getMessage());
        }
    }

    @Test
    public void authorizationCannotBeReusedOnAnotherCoreOrAfterSuccess() {
        Harness h = new Harness();
        Authorization auth = Authorization.issue(B1, h.clock.now, 30_000);
        MonitoringLease lease = new MonitoringLease(h.clock.now, 10_000);
        StartResult first = h.core.start(B1, auth, lease, null, goodEnv());
        assertTrue(first.accepted);
        assertTrue(auth.isConsumed());

        Harness other = new Harness();
        StartResult replay = other.core.start(B1, auth, new MonitoringLease(other.clock.now, 10_000), null, goodEnv());
        assertFalse(replay.accepted);
        assertEquals("authorization_consumed", replay.reason);
        assertTrue(other.backend.calls.isEmpty());
    }

    @Test
    public void preexistingGroupOrConnectionIsRefusedWithoutTeardown() {
        Harness group = new Harness();
        assertTrue(group.startB1().accepted);
        assertEquals(Collections.singletonList("requestGroupFacts"), group.backend.calls);
        group.core.onGroupFacts(GroupFacts.present(true, false, false, false));
        Outcome refused = group.onlyOutcome();
        assertEquals("refused", refused.status);
        assertEquals("preexisting_group", refused.reason);
        assertEquals("not_applicable_no_radio_operation", refused.cleanup);
        assertFalse(refused.removeGroupCalled);
        assertFalse(refused.reachedActive);
        assertEquals(Collections.singletonList("requestGroupFacts"), group.backend.calls);

        // Late callback after refusal cannot start anything.
        group.core.onConnectionState(false);
        assertEquals(1, group.core.lateCallbacksIgnored());
        assertEquals(Collections.singletonList("requestGroupFacts"), group.backend.calls);

        Harness connection = new Harness();
        assertTrue(connection.startB2().accepted);
        connection.core.onGroupFacts(GroupFacts.absent());
        connection.core.onConnectionState(true);
        Outcome refusedConn = connection.onlyOutcome();
        assertEquals("refused", refusedConn.status);
        assertEquals("preexisting_connection", refusedConn.reason);
        assertEquals("not_applicable_no_radio_operation", refusedConn.cleanup);
        assertFalse(refusedConn.removeGroupCalled);
        assertEquals(Arrays.asList("requestGroupFacts", "requestConnectionState"),
                connection.backend.calls);
    }

    // ------------------------------------------------------------------ B1

    @Test
    public void b1CreatesTemporaryGoThenActiveAndRemovesOnlyVerifiedGroup() {
        Harness h = new Harness();
        driveB1Active(h);
        assertEquals(Arrays.asList("requestGroupFacts", "requestConnectionState",
                "createTemporaryGo5Ghz", "requestGroupFacts"), h.backend.calls);
        assertTrue(h.outcomes.isEmpty());

        assertTrue(h.core.cancel("user_cancel"));
        assertEquals(WifiDirectSessionCore.State.CLEANING, h.core.state());
        // Cleanup asks for fresh group facts before any removeGroup.
        assertEquals(Arrays.asList("requestGroupFacts", "requestConnectionState",
                "createTemporaryGo5Ghz", "requestGroupFacts", "requestGroupFacts"),
                h.backend.calls);
        assertEquals(0, h.backend.count("removeGroup"));

        h.core.onGroupFacts(ownedB1());
        assertEquals(1, h.backend.count("removeGroup"));
        assertEquals(Arrays.asList("requestGroupFacts", "requestConnectionState",
                "createTemporaryGo5Ghz", "requestGroupFacts", "requestGroupFacts", "removeGroup"),
                h.backend.calls);

        h.core.onRemoveGroupResult(true, 0);
        // Final verification asks for group facts again.
        assertEquals(4, h.backend.count("requestGroupFacts"));
        h.core.onGroupFacts(GroupFacts.absent());

        Outcome outcome = h.onlyOutcome();
        assertEquals("cancelled", outcome.status);
        assertEquals("user_cancel", outcome.reason);
        assertEquals("owned_group_absent_confirmed", outcome.cleanup);
        assertTrue(outcome.scopeVerifiedBeforeTeardown);
        assertTrue(outcome.removeGroupCalled);
        assertTrue(outcome.removeGroupSucceeded);
        assertFalse(outcome.cancelConnectCalled);
        assertTrue(outcome.reachedActive);
        assertEquals("not_applicable_b1_android_go", outcome.consentEvidence);
        assertEquals(0, h.backend.count("cancelConnect"));

        // Late callbacks after DONE are ignored and cause no further calls.
        int callsAtDone = h.backend.calls.size();
        h.core.onGroupFacts(ownedB1());
        h.core.onCreateGroupResult(true, 0);
        h.core.onRemoveGroupResult(true, 0);
        h.core.onTick();
        assertEquals(callsAtDone, h.backend.calls.size());
        assertEquals(3, h.core.lateCallbacksIgnored());
        assertEquals(1, h.outcomes.size());
    }

    @Test
    public void b1ScopeMismatchNeverRemovesUnrelatedGroup() {
        // Mismatch while verifying the newly created group.
        Harness setup = new Harness();
        assertTrue(setup.startB1().accepted);
        setup.core.onGroupFacts(GroupFacts.absent());
        setup.core.onConnectionState(false);
        setup.core.onCreateGroupResult(true, 0);
        setup.core.onGroupFacts(GroupFacts.present(true, false, false, false));
        Outcome mismatch = setup.onlyOutcome();
        assertEquals("error", mismatch.status);
        assertEquals("group_scope_mismatch", mismatch.reason);
        assertEquals("scope_mismatch_not_removed", mismatch.cleanup);
        assertFalse(mismatch.removeGroupCalled);
        assertTrue(mismatch.removeGroupCalled == false && setup.backend.count("removeGroup") == 0);
        assertFalse(setup.core.isActive());

        // Mismatch during teardown: another group now occupies the framework.
        Harness cleanup = new Harness();
        driveB1Active(cleanup);
        assertTrue(cleanup.core.cancel("user_cancel"));
        cleanup.core.onGroupFacts(GroupFacts.present(false, false, false, false));
        Outcome teardown = cleanup.onlyOutcome();
        assertEquals("cancelled", teardown.status);
        assertEquals("scope_mismatch_not_removed", teardown.cleanup);
        assertFalse(teardown.scopeVerifiedBeforeTeardown);
        assertFalse(teardown.removeGroupCalled);
        assertEquals(0, cleanup.backend.count("removeGroup"));

        // Local GO without matching ephemeral credentials is also not ours.
        Harness otherGo = new Harness();
        driveB1Active(otherGo);
        otherGo.core.cancel("user_cancel");
        otherGo.core.onGroupFacts(GroupFacts.present(true, false, true, true));
        assertEquals("scope_mismatch_not_removed", otherGo.onlyOutcome().cleanup);
        assertEquals(0, otherGo.backend.count("removeGroup"));
    }

    // ------------------------------------------------------------------ B2

    @Test
    public void b2WaitsForNormalConsentAndTimesOutWithoutActivation() {
        Harness h = new Harness();
        driveB2ToConnecting(h);
        assertEquals(Arrays.asList("requestGroupFacts", "requestConnectionState",
                "requestSelectedPeerPresence", "connectSelectedPeer"), h.backend.calls);
        assertEquals(PEER, h.backend.lastSelectedPeer);

        // ActionListener success is only a request; no activation yet.
        h.core.onConnectResult(true, 0);
        assertEquals(WifiDirectSessionCore.State.VERIFYING_GROUP, h.core.state());
        assertFalse(h.core.isActive());
        h.core.onGroupFacts(GroupFacts.absent());
        assertFalse(h.core.isActive());
        assertTrue(h.outcomes.isEmpty());

        // Keep the monitoring lease fresh while waiting 30 s for normal consent.
        for (int i = 0; i < 4; i++) {
            h.refreshLeaseAndAdvance(8_000L);
            h.core.onTick();
        }
        // 32 s elapsed > 30 s consent/connection timeout -> cleanup starts.
        assertEquals(WifiDirectSessionCore.State.CLEANING, h.core.state());
        assertEquals(1, h.backend.count("cancelConnect"));
        assertFalse(h.core.isActive());

        // Backend reports cancel failure; cleanup still verifies scope and ends.
        h.core.onCancelConnectResult(false, -3);
        // 1 precheck + 1 post-connect + 3 tick polls + 1 cleanup scope verify.
        assertEquals(6, h.backend.count("requestGroupFacts"));
        h.core.onGroupFacts(GroupFacts.absent());
        Outcome outcome = h.onlyOutcome();
        assertEquals("timeout", outcome.status);
        assertEquals("consent_or_connection_timeout", outcome.reason);
        assertEquals("verified_no_owned_group", outcome.cleanup);
        assertTrue(outcome.cancelConnectCalled);
        assertFalse(outcome.cancelConnectSucceeded);
        assertFalse(outcome.removeGroupCalled);
        assertFalse(outcome.reachedActive);
        assertEquals("not_observed", outcome.consentEvidence);
        assertEquals(0, h.backend.count("removeGroup"));
    }

    @Test
    public void b2RefusesAbsentPeerAndConnectFailureWithoutLegacyFallback() {
        Harness absent = new Harness();
        assertTrue(absent.startB2().accepted);
        absent.core.onGroupFacts(GroupFacts.absent());
        absent.core.onConnectionState(false);
        absent.core.onSelectedPeerPresence(false);
        Outcome refused = absent.onlyOutcome();
        assertEquals("refused", refused.status);
        assertEquals("selected_peer_not_in_current_peer_list", refused.reason);
        assertEquals(0, absent.backend.count("connectSelectedPeer"));
        assertEquals(0, absent.backend.count("removeGroup"));
        assertFalse(refused.cancelConnectCalled);

        Harness failure = new Harness();
        driveB2ToConnecting(failure);
        failure.core.onConnectResult(false, 7);
        // Request failed: no cancelConnect, but scope still verified fail-closed.
        assertEquals(0, failure.backend.count("cancelConnect"));
        assertEquals(2, failure.backend.count("requestGroupFacts"));
        failure.core.onGroupFacts(GroupFacts.absent());
        Outcome failed = failure.onlyOutcome();
        assertEquals("error", failed.status);
        assertEquals("connect_request_failed:error=7", failed.reason);
        assertEquals("verified_no_owned_group", failed.cleanup);
        assertFalse(failed.removeGroupCalled);
        assertFalse(failed.reachedActive);
        assertEquals("not_observed", failed.consentEvidence);
    }

    @Test
    public void b2ActiveUsesSelectedPeerOwnershipAndScopedTeardown() {
        // Expected Windows GO case: local client, group owner is selected peer.
        Harness client = new Harness();
        driveB2Active(client);
        assertTrue(client.core.isActive());
        assertTrue(client.core.cancel("host_cancel"));
        // Active B2 does not call cancelConnect; it verifies scope then removes.
        assertEquals(0, client.backend.count("cancelConnect"));
        client.core.onGroupFacts(ownedB2Client());
        assertEquals(1, client.backend.count("removeGroup"));
        client.core.onRemoveGroupResult(true, 0);
        client.core.onGroupFacts(GroupFacts.absent());
        Outcome outcome = client.onlyOutcome();
        assertEquals("cancelled", outcome.status);
        assertEquals("host_cancel", outcome.reason);
        assertEquals("owned_group_absent_confirmed", outcome.cleanup);
        assertTrue(outcome.scopeVerifiedBeforeTeardown);
        assertTrue(outcome.removeGroupCalled);
        assertTrue(outcome.removeGroupSucceeded);
        assertTrue(outcome.reachedActive);
        assertEquals("observed_group_connection", outcome.consentEvidence);

        // Negotiation made the phone GO holding the selected peer as a client:
        // still attributable to this session and safe to remove.
        Harness localGo = new Harness();
        driveB2ToConnecting(localGo);
        localGo.core.onConnectResult(true, 0);
        localGo.core.onGroupFacts(GroupFacts.present(true, false, false, true));
        assertTrue(localGo.core.isActive());

        // Same role but owner is a different peer: scope mismatch, no removal.
        Harness wrongOwner = new Harness();
        driveB2ToConnecting(wrongOwner);
        wrongOwner.core.onConnectResult(true, 0);
        wrongOwner.core.onGroupFacts(GroupFacts.present(false, false, false, false));
        Outcome mismatch = wrongOwner.onlyOutcome();
        assertEquals("group_scope_mismatch", mismatch.reason);
        assertEquals("scope_mismatch_not_removed", mismatch.cleanup);
        assertEquals(0, wrongOwner.backend.count("removeGroup"));
    }

    // ------------------------------------------------------------------ lease / cancel / timeout

    @Test
    public void leaseExpiryDuringActiveOrAwaitingCreateTriggersScopedCleanup() {
        // Active session, lease not refreshed.
        Harness active = new Harness();
        driveB1Active(active);
        active.clock.advance(WifiDirectContract.MAX_LEASE_TTL_MS + 1);
        active.core.onTick();
        assertEquals(WifiDirectSessionCore.State.CLEANING, active.core.state());
        active.core.onGroupFacts(ownedB1());
        assertEquals(1, active.backend.count("removeGroup"));
        active.core.onRemoveGroupResult(true, 0);
        active.core.onGroupFacts(GroupFacts.absent());
        Outcome expired = active.onlyOutcome();
        assertEquals("lease_expired", expired.status);
        assertEquals("lease_expired", expired.reason);
        assertEquals("owned_group_absent_confirmed", expired.cleanup);
        assertTrue(expired.removeGroupCalled);
        assertTrue(expired.reachedActive);

        // Refreshing the lease keeps the active session intact.
        Harness refreshed = new Harness();
        driveB1Active(refreshed);
        refreshed.refreshLeaseAndAdvance(9_000L);
        refreshed.core.onTick();
        assertTrue(refreshed.core.isActive());
        assertTrue(refreshed.outcomes.isEmpty());
        assertEquals(0, refreshed.backend.count("removeGroup"));
        // Revoking the lease triggers the same bounded cleanup.
        refreshed.lease.revoke();
        refreshed.core.onTick();
        assertEquals(WifiDirectSessionCore.State.CLEANING, refreshed.core.state());

        // Lease expires while createGroup is still pending: cleanup waits for
        // the late create result/scope and removes only the owned group.
        Harness creating = new Harness();
        assertTrue(creating.startB1().accepted);
        creating.core.onGroupFacts(GroupFacts.absent());
        creating.core.onConnectionState(false);
        assertEquals(WifiDirectSessionCore.State.CREATING_GROUP, creating.core.state());
        creating.clock.advance(9_000L);
        creating.lease.refresh(creating.clock.now, WifiDirectContract.MAX_LEASE_TTL_MS);
        creating.core.onTick(); // still CREATING_GROUP, fresh lease
        assertEquals(1, creating.backend.count("createTemporaryGo5Ghz"));
        creating.lease.revoke();
        creating.core.onTick();
        assertEquals(WifiDirectSessionCore.State.CLEANING, creating.core.state());
        assertEquals(2, creating.backend.count("requestGroupFacts"));
        // Group not visible yet; cleanup must wait (create result pending).
        creating.core.onGroupFacts(GroupFacts.absent());
        assertEquals(WifiDirectSessionCore.State.CLEANING, creating.core.state());
        assertTrue(creating.outcomes.isEmpty());
        assertEquals(0, creating.backend.count("removeGroup"));
        // Late create success arrives while cleaning -> scope check -> remove.
        creating.core.onCreateGroupResult(true, 0);
        assertEquals(3, creating.backend.count("requestGroupFacts"));
        creating.core.onGroupFacts(ownedB1());
        assertEquals(1, creating.backend.count("removeGroup"));
        creating.core.onRemoveGroupResult(true, 0);
        creating.core.onGroupFacts(GroupFacts.absent());
        Outcome late = creating.onlyOutcome();
        assertEquals("lease_expired", late.status);
        assertEquals("owned_group_absent_confirmed", late.cleanup);
        assertTrue(late.removeGroupCalled);
        assertFalse("never verified as usable ACTIVE", late.reachedActive);
        assertFalse(creating.core.isActive());
    }

    @Test
    public void cancelWhileConnectingHandlesLateCallbacksAndBoundedCancelTimeout() {
        Harness h = new Harness();
        driveB2ToConnecting(h);
        assertTrue(h.core.cancel("user_cancel"));
        assertEquals(WifiDirectSessionCore.State.CLEANING, h.core.state());
        assertEquals(1, h.backend.count("cancelConnect"));

        // Late connect success during cleanup must not activate the session.
        h.core.onConnectResult(true, 0);
        assertFalse(h.core.isActive());
        assertTrue(h.outcomes.isEmpty());

        assertEquals(0, h.backend.count("removeGroup"));
        h.core.onCancelConnectResult(true, 0);
        assertEquals(2, h.backend.count("requestGroupFacts"));
        // The late-connect group is now present and attributable to PEER.
        h.core.onGroupFacts(ownedB2Client());
        assertEquals(1, h.backend.count("removeGroup"));
        h.core.onRemoveGroupResult(true, 0);
        h.core.onGroupFacts(GroupFacts.absent());
        Outcome outcome = h.onlyOutcome();
        assertEquals("cancelled", outcome.status);
        assertEquals("user_cancel", outcome.reason);
        assertEquals("owned_group_absent_confirmed", outcome.cleanup);
        assertTrue(outcome.cancelConnectCalled);
        assertTrue(outcome.cancelConnectSucceeded);
        assertTrue(outcome.removeGroupCalled);
        assertTrue(outcome.scopeVerifiedBeforeTeardown);
        assertFalse(outcome.reachedActive);
        assertEquals("not_observed", outcome.consentEvidence);

        // Late callbacks after DONE are ignored.
        int callsAtDone = h.backend.calls.size();
        h.core.onConnectResult(true, 0);
        h.core.onGroupFacts(ownedB2Client());
        h.core.onCancelConnectResult(true, 0);
        assertEquals(callsAtDone, h.backend.calls.size());
        assertEquals(3, h.core.lateCallbacksIgnored());

        // cancelConnect never answers -> bounded timeout still verifies scope.
        Harness timeout = new Harness();
        driveB2ToConnecting(timeout);
        assertTrue(timeout.core.cancel("user_cancel"));
        assertEquals(1, timeout.backend.count("cancelConnect"));
        timeout.clock.advance(WifiDirectSessionCore.CLEANUP_STEP_TIMEOUT_MS + 1);
        timeout.core.onTick();
        assertEquals(2, timeout.backend.count("requestGroupFacts"));
        timeout.core.onGroupFacts(GroupFacts.absent());
        Outcome cancelled = timeout.onlyOutcome();
        assertEquals("cancelled", cancelled.status);
        assertEquals("verified_no_owned_group", cancelled.cleanup);
        assertTrue(cancelled.cancelConnectCalled);
        assertFalse(cancelled.cancelConnectSucceeded);
    }

    @Test
    public void cleanupTimeoutsAndRemoveFailuresAreBoundedAndFailClosed() {
        // removeGroup never answers -> final verify runs and detects still-owned group.
        Harness noAnswer = new Harness();
        driveB1Active(noAnswer);
        noAnswer.core.cancel("user_cancel");
        noAnswer.core.onGroupFacts(ownedB1());
        assertEquals(1, noAnswer.backend.count("removeGroup"));
        noAnswer.clock.advance(WifiDirectSessionCore.CLEANUP_STEP_TIMEOUT_MS + 1);
        noAnswer.core.onTick();
        assertEquals(4, noAnswer.backend.count("requestGroupFacts"));
        noAnswer.core.onGroupFacts(ownedB1());
        Outcome notConfirmed = noAnswer.onlyOutcome();
        assertEquals("remove_not_confirmed", notConfirmed.cleanup);
        assertTrue(notConfirmed.removeGroupCalled);
        assertFalse(notConfirmed.removeGroupSucceeded);
        assertEquals(1, noAnswer.backend.count("removeGroup"));

        // removeGroup reports failure but final verify shows the group is gone.
        Harness failed = new Harness();
        driveB1Active(failed);
        failed.core.cancel("user_cancel");
        failed.core.onGroupFacts(ownedB1());
        failed.core.onRemoveGroupResult(false, 5);
        failed.core.onGroupFacts(GroupFacts.absent());
        Outcome gone = failed.onlyOutcome();
        assertEquals("owned_group_absent_confirmed", gone.cleanup);
        assertTrue(gone.removeGroupCalled);
        assertFalse(gone.removeGroupSucceeded);

        // Final verify never answers -> bounded timeout ends the session.
        Harness finalTimeout = new Harness();
        driveB1Active(finalTimeout);
        finalTimeout.core.cancel("user_cancel");
        finalTimeout.core.onGroupFacts(ownedB1());
        finalTimeout.core.onRemoveGroupResult(true, 0);
        int calls = finalTimeout.backend.calls.size();
        finalTimeout.clock.advance(WifiDirectSessionCore.CLEANUP_STEP_TIMEOUT_MS + 1);
        finalTimeout.core.onTick();
        Outcome timeout = finalTimeout.onlyOutcome();
        assertEquals("final_verify_timeout", timeout.cleanup);
        assertEquals(calls, finalTimeout.backend.calls.size());

        // Scope verification itself never answers -> no removeGroup is issued.
        Harness scopeTimeout = new Harness();
        driveB1Active(scopeTimeout);
        scopeTimeout.core.cancel("user_cancel");
        int before = scopeTimeout.backend.count("requestGroupFacts");
        scopeTimeout.clock.advance(WifiDirectSessionCore.CLEANUP_STEP_TIMEOUT_MS + 1);
        scopeTimeout.core.onTick();
        Outcome unverified = scopeTimeout.onlyOutcome();
        assertEquals("scope_verification_timeout", unverified.cleanup);
        assertFalse(unverified.scopeVerifiedBeforeTeardown);
        assertFalse(unverified.removeGroupCalled);
        assertEquals(before, scopeTimeout.backend.count("requestGroupFacts"));
        assertEquals(0, scopeTimeout.backend.count("removeGroup"));

        // Pending create result never arrives -> bounded wait, never removes.
        Harness pendingCreate = new Harness();
        assertTrue(pendingCreate.startB1().accepted);
        pendingCreate.core.onGroupFacts(GroupFacts.absent());
        pendingCreate.core.onConnectionState(false);
        pendingCreate.core.cancel("user_cancel");
        assertEquals(WifiDirectSessionCore.State.CLEANING, pendingCreate.core.state());
        pendingCreate.core.onGroupFacts(GroupFacts.absent());
        assertEquals(WifiDirectSessionCore.State.CLEANING, pendingCreate.core.state());
        pendingCreate.clock.advance(WifiDirectSessionCore.CLEANUP_STEP_TIMEOUT_MS + 1);
        pendingCreate.core.onTick();
        Outcome pending = pendingCreate.onlyOutcome();
        assertEquals("scope_verification_timeout_create_pending", pending.cleanup);
        assertFalse(pending.removeGroupCalled);
    }

    @Test
    public void lateCreatedGroupAfterSuccessIsNotDeclaredVerifiedAbsent() {
        // createGroup success can arrive before the new group is visible in
        // requestGroupInfo. Cleanup must not finish with a false
        // "verified_no_owned_group" while the test-owned group may still appear.
        Harness cancelAfterCreate = new Harness();
        assertTrue(cancelAfterCreate.startB1().accepted);
        cancelAfterCreate.core.onGroupFacts(GroupFacts.absent());
        cancelAfterCreate.core.onConnectionState(false);
        cancelAfterCreate.core.onCreateGroupResult(true, 0);
        assertEquals(WifiDirectSessionCore.State.VERIFYING_GROUP, cancelAfterCreate.core.state());
        assertTrue(cancelAfterCreate.core.cancel("user_cancel"));
        assertEquals(WifiDirectSessionCore.State.CLEANING, cancelAfterCreate.core.state());
        int factsAtCleanup = cancelAfterCreate.backend.count("requestGroupFacts");
        cancelAfterCreate.core.onGroupFacts(GroupFacts.absent());
        assertEquals("cleanup must wait for a late-visible created group",
                WifiDirectSessionCore.State.CLEANING, cancelAfterCreate.core.state());
        assertTrue(cancelAfterCreate.outcomes.isEmpty());
        assertEquals(0, cancelAfterCreate.backend.count("removeGroup"));

        // Bounded polling continues while waiting for the group to appear.
        cancelAfterCreate.clock.advance(WifiDirectSessionCore.GROUP_POLL_INTERVAL_MS);
        cancelAfterCreate.core.onTick();
        assertEquals(factsAtCleanup + 1, cancelAfterCreate.backend.count("requestGroupFacts"));
        cancelAfterCreate.core.onGroupFacts(GroupFacts.absent());
        assertEquals(WifiDirectSessionCore.State.CLEANING, cancelAfterCreate.core.state());
        assertTrue(cancelAfterCreate.outcomes.isEmpty());

        // Late group appears: verify scope, then remove only after fresh facts.
        cancelAfterCreate.core.onGroupFacts(ownedB1());
        assertEquals(1, cancelAfterCreate.backend.count("removeGroup"));
        cancelAfterCreate.core.onRemoveGroupResult(true, 0);
        cancelAfterCreate.core.onGroupFacts(GroupFacts.absent());
        Outcome lateRemoved = cancelAfterCreate.onlyOutcome();
        assertEquals("cancelled", lateRemoved.status);
        assertEquals("user_cancel", lateRemoved.reason);
        assertEquals("owned_group_absent_confirmed", lateRemoved.cleanup);
        assertTrue(lateRemoved.scopeVerifiedBeforeTeardown);
        assertTrue(lateRemoved.removeGroupCalled);
        assertTrue(lateRemoved.removeGroupSucceeded);
        assertFalse(lateRemoved.reachedActive);

        // Lease expiry while verifying a just-created group takes the same path.
        Harness leaseAfterCreate = new Harness();
        assertTrue(leaseAfterCreate.startB1().accepted);
        leaseAfterCreate.core.onGroupFacts(GroupFacts.absent());
        leaseAfterCreate.core.onConnectionState(false);
        leaseAfterCreate.core.onCreateGroupResult(true, 0);
        leaseAfterCreate.lease.revoke();
        leaseAfterCreate.core.onTick();
        assertEquals(WifiDirectSessionCore.State.CLEANING, leaseAfterCreate.core.state());
        leaseAfterCreate.core.onGroupFacts(GroupFacts.absent());
        assertEquals(WifiDirectSessionCore.State.CLEANING, leaseAfterCreate.core.state());
        assertTrue(leaseAfterCreate.outcomes.isEmpty());
        leaseAfterCreate.clock.advance(WifiDirectSessionCore.GROUP_POLL_INTERVAL_MS);
        leaseAfterCreate.core.onTick();
        leaseAfterCreate.core.onGroupFacts(ownedB1());
        assertEquals(1, leaseAfterCreate.backend.count("removeGroup"));
        leaseAfterCreate.core.onRemoveGroupResult(true, 0);
        leaseAfterCreate.core.onGroupFacts(GroupFacts.absent());
        Outcome expired = leaseAfterCreate.onlyOutcome();
        assertEquals("lease_expired", expired.status);
        assertEquals("lease_expired", expired.reason);
        assertEquals("owned_group_absent_confirmed", expired.cleanup);
        assertTrue(expired.removeGroupCalled);
        assertFalse(expired.reachedActive);

        // If the created group never becomes visible, cleanup ends with a
        // bounded timeout and never claims verified absence or removes a group.
        Harness neverVisible = new Harness();
        assertTrue(neverVisible.startB1().accepted);
        neverVisible.core.onGroupFacts(GroupFacts.absent());
        neverVisible.core.onConnectionState(false);
        neverVisible.core.onCreateGroupResult(true, 0);
        assertTrue(neverVisible.core.cancel("user_cancel"));
        neverVisible.core.onGroupFacts(GroupFacts.absent());
        assertEquals(WifiDirectSessionCore.State.CLEANING, neverVisible.core.state());
        assertTrue(neverVisible.outcomes.isEmpty());
        neverVisible.clock.advance(WifiDirectSessionCore.CLEANUP_STEP_TIMEOUT_MS + 1);
        neverVisible.core.onTick();
        Outcome timedOut = neverVisible.onlyOutcome();
        assertEquals("cancelled", timedOut.status);
        assertEquals("scope_verification_timeout", timedOut.cleanup);
        assertFalse(timedOut.scopeVerifiedBeforeTeardown);
        assertFalse(timedOut.removeGroupCalled);
        assertEquals(0, neverVisible.backend.count("removeGroup"));
    }

    @Test
    public void lateCreateResultDuringCleanupWaitsForVisibilityAndHandlesFailure() {
        // Cancel while createGroup is still pending; the late success result
        // re-enters scope verification, and absent facts still must not be
        // reported as verified absence until the group appears or times out.
        Harness lateSuccess = new Harness();
        assertTrue(lateSuccess.startB1().accepted);
        lateSuccess.core.onGroupFacts(GroupFacts.absent());
        lateSuccess.core.onConnectionState(false);
        assertTrue(lateSuccess.core.cancel("user_cancel"));
        lateSuccess.core.onGroupFacts(GroupFacts.absent());
        assertEquals(WifiDirectSessionCore.State.CLEANING, lateSuccess.core.state());
        assertTrue(lateSuccess.outcomes.isEmpty());
        lateSuccess.core.onCreateGroupResult(true, 0);
        int factsAfterCreate = lateSuccess.backend.count("requestGroupFacts");
        lateSuccess.core.onGroupFacts(GroupFacts.absent());
        assertEquals("late create success followed by absent facts must keep waiting",
                WifiDirectSessionCore.State.CLEANING, lateSuccess.core.state());
        assertTrue(lateSuccess.outcomes.isEmpty());
        assertEquals(0, lateSuccess.backend.count("removeGroup"));
        lateSuccess.clock.advance(WifiDirectSessionCore.GROUP_POLL_INTERVAL_MS);
        lateSuccess.core.onTick();
        assertEquals(factsAfterCreate + 1, lateSuccess.backend.count("requestGroupFacts"));
        lateSuccess.core.onGroupFacts(ownedB1());
        assertEquals(1, lateSuccess.backend.count("removeGroup"));
        lateSuccess.core.onRemoveGroupResult(true, 0);
        lateSuccess.core.onGroupFacts(GroupFacts.absent());
        Outcome removed = lateSuccess.onlyOutcome();
        assertEquals("cancelled", removed.status);
        assertEquals("owned_group_absent_confirmed", removed.cleanup);
        assertTrue(removed.scopeVerifiedBeforeTeardown);
        assertTrue(removed.removeGroupCalled);
        assertFalse(removed.reachedActive);

        // A late create failure ends cleanup immediately with verified absence.
        Harness lateFailure = new Harness();
        assertTrue(lateFailure.startB1().accepted);
        lateFailure.core.onGroupFacts(GroupFacts.absent());
        lateFailure.core.onConnectionState(false);
        assertTrue(lateFailure.core.cancel("user_cancel"));
        lateFailure.core.onCreateGroupResult(false, 7);
        lateFailure.core.onGroupFacts(GroupFacts.absent());
        Outcome failed = lateFailure.onlyOutcome();
        assertEquals("cancelled", failed.status);
        assertEquals("verified_no_owned_group", failed.cleanup);
        assertFalse(failed.removeGroupCalled);
        assertEquals(0, lateFailure.backend.count("removeGroup"));
    }

    @Test
    public void checkTimeoutChannelLossAndAdapterCloseReasonsAreTerminal() {
        // Precheck timeout before any state-changing radio operation.
        Harness check = new Harness();
        assertTrue(check.startB1().accepted);
        check.clock.advance(WifiDirectSessionCore.CHECK_TIMEOUT_MS + 1);
        check.core.onTick();
        Outcome timedOut = check.onlyOutcome();
        assertEquals("timeout", timedOut.status);
        assertEquals("check_timeout", timedOut.reason);
        assertEquals("not_needed_no_radio_operation", timedOut.cleanup);
        assertEquals(Collections.singletonList("requestGroupFacts"), check.backend.calls);

        // Cancel during prechecks also ends without teardown calls.
        Harness preCancel = new Harness();
        assertTrue(preCancel.startB2().accepted);
        assertTrue(preCancel.core.cancel("bad reason with spaces"));
        Outcome cancelled = preCancel.onlyOutcome();
        assertEquals("cancelled", cancelled.status);
        assertEquals("user_cancel", cancelled.reason);
        assertEquals("not_needed_no_radio_operation", cancelled.cleanup);
        assertFalse(cancelled.removeGroupCalled);

        // Backend/channel loss fails closed and reports cleanup unconfirmed.
        Harness lost = new Harness();
        driveB1Active(lost);
        lost.core.onBackendUnavailable("channel_disconnected");
        Outcome channel = lost.onlyOutcome();
        assertEquals("error", channel.status);
        assertEquals("channel_disconnected", channel.reason);
        assertEquals("backend_unavailable_unconfirmed", channel.cleanup);
        assertEquals(0, lost.backend.count("removeGroup"));
        lost.core.onBackendUnavailable("late");
        assertEquals(1, lost.outcomes.size());

        // Adapter close during a running session cancels and stays bounded.
        Harness closed = new Harness();
        driveB1Active(closed);
        assertTrue(closed.core.cancel("adapter_close"));
        closed.core.onGroupFacts(ownedB1());
        closed.core.onRemoveGroupResult(true, 0);
        closed.core.onGroupFacts(GroupFacts.absent());
        Outcome closeOutcome = closed.onlyOutcome();
        assertEquals("cancelled", closeOutcome.status);
        assertEquals("adapter_close", closeOutcome.reason);
        assertEquals("owned_group_absent_confirmed", closeOutcome.cleanup);
    }

    // ------------------------------------------------------------------ credentials / privacy

    @Test
    public void ephemeralCredentialsAreValidUniqueAndNeverInOutcome() throws Exception {
        WifiDirectCredentials.Credentials first =
                WifiDirectCredentials.generate(new SecureRandom());
        WifiDirectCredentials.Credentials second =
                WifiDirectCredentials.generate(new SecureRandom());
        assertNotNull(first.networkName);
        assertTrue(first.networkName.matches("^DIRECT-[A-Za-z0-9]{2}[A-Za-z0-9]+$"));
        assertTrue(first.networkName.getBytes(StandardCharsets.UTF_8).length <= 32);
        assertTrue(first.passphrase.matches("^[A-Za-z0-9]+$"));
        assertTrue(first.passphrase.length() >= 8 && first.passphrase.length() <= 63);
        assertFalse(first.networkName.equals(second.networkName));
        assertFalse(first.passphrase.equals(second.passphrase));

        Harness h = new Harness();
        driveB2Active(h);
        h.core.cancel("user_cancel");
        h.core.onGroupFacts(ownedB2Client());
        h.core.onRemoveGroupResult(true, 0);
        h.core.onGroupFacts(GroupFacts.absent());
        String json = h.onlyOutcome().toJson();

        JsonReader reader = new JsonReader(new StringReader(json));
        reader.setStrictness(Strictness.STRICT);
        JsonElement element = JsonParser.parseReader(reader);
        assertEquals(JsonToken.END_DOCUMENT, reader.peek());
        JsonObject parsed = element.getAsJsonObject();
        assertEquals("fastshare.wifi_direct_session.v1", parsed.get("schema").getAsString());
        assertEquals("B2", parsed.get("role").getAsString());
        assertEquals("cancelled", parsed.get("status").getAsString());
        assertEquals("owned_group_absent_confirmed", parsed.get("cleanup").getAsString());
        assertEquals("observed_group_connection", parsed.get("consent_evidence").getAsString());

        String lower = json.toLowerCase();
        assertFalse("selected peer address must never be reported", lower.contains(PEER.toLowerCase()));
        assertFalse(lower.contains("direct-"));
        assertFalse(lower.contains("passphrase"));
        assertFalse(lower.contains("ssid"));
        assertFalse(lower.contains("device_address"));
        assertFalse(json.matches("(?s).*([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}.*"));
    }

    @Test
    public void configVariantsGate5GhzSupportAndKeepJoinPeerRules() {
        Environment no5 = new Environment(37, true, true, true, true, true, false);
        Environment yes5 = new Environment(37, true, true, true, true, true, true);

        Harness h = new Harness();
        long t = h.clock.now;
        // 5 GHz configs refuse when the device reports no 5 GHz support.
        assertEquals("unsupported_5ghz", h.core.start(Config.B1_A_ANDROID_GO_5GHZ,
                Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000), null, no5).reason);
        assertEquals("unsupported_5ghz", h.core.start(Config.B1_B_JOIN_5GHZ_IF_SUPPORTED,
                Authorization.issue(B2, t, 1000), new MonitoringLease(t, 1000), PEER, no5).reason);
        assertTrue(h.backend.calls.isEmpty());

        // Auto configs work without 5 GHz support; B1-C is GO, B1-D is join.
        assertTrue(h.core.start(Config.B1_C_ANDROID_GO_AUTO,
                Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000), null, no5).accepted);
        assertEquals(Collections.singletonList("requestGroupFacts"), h.backend.calls);
        assertEquals(Config.B1_C_ANDROID_GO_AUTO, h.core.config());

        Harness join = new Harness();
        long jt = join.clock.now;
        assertFalse("join config still requires a peer", join.core.start(Config.B1_D_JOIN_AUTO,
                Authorization.issue(B2, jt, 1000), new MonitoringLease(jt, 1000), null, no5).accepted);
        assertTrue(join.core.start(Config.B1_D_JOIN_AUTO,
                Authorization.issue(B2, jt, 1000), new MonitoringLease(jt, 1000), PEER, no5).accepted);
        assertEquals(Collections.singletonList("requestGroupFacts"), join.backend.calls);
        assertEquals(Config.B1_D_JOIN_AUTO, join.core.config());

        // Per-role authorization still binds to the config role.
        Harness auth = new Harness();
        long at = auth.clock.now;
        assertEquals("authorization_role_mismatch", auth.core.start(Config.B1_A_ANDROID_GO_5GHZ,
                Authorization.issue(B2, at, 1000), new MonitoringLease(at, 1000), null, yes5).reason);
        assertTrue(auth.core.start(Config.B1_A_ANDROID_GO_5GHZ,
                Authorization.issue(B1, at, 1000), new MonitoringLease(at, 1000), null, yes5).accepted);
        assertEquals(Config.B1_A_ANDROID_GO_5GHZ, auth.core.config());
    }

    @Test
    public void joinConfigsRequireLocationModeAndLiveRecheckBeforeRequestPeers() {
        Environment noLocation = new Environment(37, true, true, true, true, true, true, false);
        Harness h = new Harness();
        long t = h.clock.now;
        assertEquals("location_mode_unavailable", h.core.start(
                Config.B1_B_JOIN_5GHZ_IF_SUPPORTED, Authorization.issue(B2, t, 1000),
                new MonitoringLease(t, 1000), PEER, noLocation).reason);
        assertEquals("location_mode_unavailable", h.core.start(
                Config.B1_D_JOIN_AUTO, Authorization.issue(B2, t, 1000),
                new MonitoringLease(t, 1000), PEER, noLocation).reason);
        assertTrue(h.backend.calls.isEmpty());

        // GO creation does not call requestPeers and is not gated on Location Mode.
        Harness go = new Harness();
        assertTrue(go.core.start(Config.B1_C_ANDROID_GO_AUTO,
                Authorization.issue(B1, go.clock.now, 1000),
                new MonitoringLease(go.clock.now, 1000), null, noLocation).accepted);

        // Live re-check turns a join already in CHECKING_PEER into a refusal
        // before requestPeers; no peer/connect/teardown call is made.
        Harness live = new Harness();
        assertTrue(live.startB2().accepted);
        live.core.onGroupFacts(GroupFacts.absent());
        live.core.onConnectionState(false);
        assertEquals(WifiDirectSessionCore.State.CHECKING_PEER, live.core.state());
        // Core delegates the live Location Mode gate to the adapter backend
        // before it may call WifiP2pManager.requestPeers.
        assertEquals(1, live.backend.count("requestSelectedPeerPresence"));
        live.core.onLocationModeUnavailable();
        Outcome out = live.onlyOutcome();
        assertEquals("refused", out.status);
        assertEquals("location_mode_unavailable", out.reason);
        assertEquals("not_applicable_no_radio_operation", out.cleanup);
        assertFalse(out.removeGroupCalled);
        assertEquals(1, live.backend.count("requestSelectedPeerPresence"));
        live.core.onSelectedPeerPresence(true);
        assertEquals(0, live.backend.count("connectSelectedPeer"));
    }

    @Test
    public void emptyWirePeerNormalizesToNullOnlyForGroupOwner() {
        assertNull(WifiDirectSessionCore.normalizeWirePeer(null));
        assertNull(WifiDirectSessionCore.normalizeWirePeer(""));
        assertEquals(PEER, WifiDirectSessionCore.normalizeWirePeer(PEER));

        // The Go bridge wire sends peer="" for Android group-owner configs;
        // normalizing it lets the pure core accept null (no selected client)
        // instead of refusing the session as a B1 selected peer.
        Harness go = new Harness();
        long t = go.clock.now;
        assertEquals("selected_peer_not_allowed_for_b1", go.core.start(Config.B1_C_ANDROID_GO_AUTO,
                Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000), "", goodEnv()).reason);
        assertTrue(go.backend.calls.isEmpty());
        assertTrue(go.core.start(Config.B1_C_ANDROID_GO_AUTO,
                Authorization.issue(B1, t, 1000), new MonitoringLease(t, 1000),
                WifiDirectSessionCore.normalizeWirePeer(""), goodEnv()).accepted);
        assertEquals(Collections.singletonList("requestGroupFacts"), go.backend.calls);

        // Join configs still require a MAC and never turn an empty peer into null acceptance.
        Harness join = new Harness();
        long jt = join.clock.now;
        assertEquals("selected_peer_address_required", join.core.start(Config.B1_D_JOIN_AUTO,
                Authorization.issue(B2, jt, 1000), new MonitoringLease(jt, 1000),
                WifiDirectSessionCore.normalizeWirePeer(""), goodEnv()).reason);
        assertTrue(join.backend.calls.isEmpty());
        assertTrue(join.core.start(Config.B1_D_JOIN_AUTO,
                Authorization.issue(B2, jt, 1000), new MonitoringLease(jt, 1000),
                WifiDirectSessionCore.normalizeWirePeer(PEER), goodEnv()).accepted);
        assertEquals(Collections.singletonList("requestGroupFacts"), join.backend.calls);
    }
}
