package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.fastshare.app.WifiDirectBridgeProtocol.Request;
import com.fastshare.app.WifiDirectContract.Authorization;
import com.fastshare.app.WifiDirectContract.Config;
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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure JVM tests for the v0.6B bridge protocol/core: strict JSON schema,
 * freshness (stale/future/100 ms rounding), replay, explicit local approval,
 * monotonic expiry without host renew, stop/idempotent cleanup, pause abort,
 * late callbacks, evidence JSON and cleanup verification.
 */
public class WifiDirectBridgeCoreTest {
    private static final String SESSION_A = "0123456789abcdef0123456789abcdef";
    private static final String SESSION_B = "fedcba9876543210fedcba9876543210";
    private static final String PEER = "02:00:00:00:00:01";
    private static final String OTHER_PEER = "02:00:00:00:00:02";
    private static final long NOW0 = 500_000L;

    private static final class FakeClock implements WifiDirectBridgeCore.Clock {
        long now = NOW0;

        @Override
        public long elapsedRealtimeMs() {
            return now;
        }

        void advance(long ms) {
            now += ms;
        }
    }

    private static final class FakeRadio implements WifiDirectBridgeCore.Radio {
        final List<String> calls = new ArrayList<>();
        final List<WifiDirectBridgeCore.OutcomeCallback> startCallbacks = new ArrayList<>();
        final List<WifiDirectBridgeCore.EvidenceCallback> evidenceCallbacks = new ArrayList<>();
        final List<String> evidenceSessions = new ArrayList<>();
        final List<Long> evidenceGenerations = new ArrayList<>();
        final List<Long> evidenceRequestedAts = new ArrayList<>();
        StartResult nextStart = StartResult.accepted();
        Config lastConfig;
        Authorization lastAuth;
        MonitoringLease lastLease;
        String lastPeer;
        String lastCancelReason;
        int refreshCalls;
        long lastRefreshTtl;
        boolean active;
        Outcome currentOutcome;

        @Override
        public StartResult start(Config config, Authorization authorization, MonitoringLease lease,
                String peer, WifiDirectBridgeCore.OutcomeCallback callback) {
            calls.add("start");
            lastConfig = config;
            lastAuth = authorization;
            lastLease = lease;
            lastPeer = peer;
            if (nextStart != null && nextStart.accepted) {
                startCallbacks.add(callback);
            }
            return nextStart;
        }

        @Override
        public void refreshLease(MonitoringLease lease, long nowElapsedMs, long ttlMs) {
            calls.add("refreshLease");
            refreshCalls++;
            lastRefreshTtl = ttlMs;
            try {
                lease.refresh(nowElapsedMs, ttlMs);
            } catch (RuntimeException ignored) {
                // Core deadline stays authoritative in tests.
            }
        }

        @Override
        public void cancel(String reason) {
            calls.add("cancel");
            lastCancelReason = reason;
        }

        @Override
        public boolean isActive() {
            return active;
        }

        @Override
        public Outcome currentOutcome() {
            return currentOutcome;
        }

        @Override
        public void requestEvidence(String session, long generation, long requestedAtMs,
                WifiDirectBridgeCore.EvidenceCallback callback) {
            calls.add("requestEvidence");
            evidenceSessions.add(session);
            evidenceGenerations.add(generation);
            evidenceRequestedAts.add(requestedAtMs);
            evidenceCallbacks.add(callback);
        }

        int lastEvidenceIndex() {
            return evidenceCallbacks.size() - 1;
        }

        void deliverLatest(String session, WifiDirectEvidence evidence) {
            int i = lastEvidenceIndex();
            evidenceCallbacks.get(i).onEvidence(session, evidenceGenerations.get(i),
                    evidenceRequestedAts.get(i), evidence);
        }

        void deliverAt(int index, String session, WifiDirectEvidence evidence) {
            evidenceCallbacks.get(index).onEvidence(session, evidenceGenerations.get(index),
                    evidenceRequestedAts.get(index), evidence);
        }

        void finishWithCallback(Outcome outcome) {
            currentOutcome = outcome;
            if (!startCallbacks.isEmpty()) {
                startCallbacks.get(startCallbacks.size() - 1).onFinished(outcome);
            }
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
        final FakeClock clock = new FakeClock();
        final FakeRadio radio = new FakeRadio();
        final WifiDirectBridgeCore core = new WifiDirectBridgeCore(radio, clock);

        boolean send(String json) {
            return core.handleRequestJson(json);
        }

        JsonObject status() throws IOException {
            String json = core.statusJson();
            assertNotNull("status expected", json);
            return parseStrict(json);
        }

        String prepare(String session, String config, int seq, int ttl, String peer)
                throws IOException {
            String request = request(session, config, seq, "prepare", ttl, peer, clock.now);
            assertTrue("prepare should be accepted", send(request));
            return request;
        }

        void prepareApprove(String session, String config, String peer) throws IOException {
            assertTrue(core.hasSession() == false || core.cleanupVerified());
            assertTrue(send(request(session, config, 1, "prepare", 8000, peer, clock.now)));
            assertTrue(core.approve());
        }

        void startConnected(String session, String config, String peer, int ttl) throws IOException {
            prepareApprove(session, config, peer);
            assertTrue(send(request(session, config, 2, "start", ttl, peer, clock.now)));
            assertEquals("starting", core.state());
            radio.active = true;
            core.onTick();
            // Adapter ACTIVE alone is not connected proof; validated evidence is required.
            assertEquals("starting", core.state());
            assertFalse(radio.evidenceCallbacks.isEmpty());
            radio.deliverLatest(session, sampleEvidence());
            assertEquals("connected", core.state());
        }

        /** Delivers a validated sample for any currently pending evidence request. */
        void deliverPendingValidated(String session) {
            assertFalse("expected a pending evidence request",
                    radio.evidenceCallbacks.isEmpty());
            int i = radio.lastEvidenceIndex();
            radio.deliverAt(i, session, sampleEvidence());
        }
    }

    private static String request(String session, String config, int seq, String op, int ttl,
            String peer, long issuedMs) {
        return String.format(Locale.US,
                "{\"session\":\"%s\",\"config\":\"%s\",\"seq\":%d,\"op\":\"%s\","
                        + "\"ttl_ms\":%d,\"peer\":\"%s\",\"issued_ms\":%d}",
                session, config, seq, op, ttl, peer, issuedMs);
    }

    private static JsonObject parseStrict(String json) throws IOException {
        JsonReader reader = new JsonReader(new StringReader(json));
        reader.setStrictness(Strictness.STRICT);
        JsonElement element = JsonParser.parseReader(reader);
        assertEquals("trailing tokens", JsonToken.END_DOCUMENT, reader.peek());
        return element.getAsJsonObject();
    }

    private static Outcome verifiedOutcome(Role role, String status, String reason) {
        return new Outcome(role, status, reason, "owned_group_absent_confirmed", true, true, true,
                false, false, role == Role.B1_CREATE_TEMPORARY_GO_5GHZ
                        ? "not_applicable_b1_android_go" : "observed_group_connection", true, 0);
    }

    private static Outcome unverifiedOutcome(Role role, String status, String reason) {
        return new Outcome(role, status, reason, "scope_mismatch_not_removed", false, false, false,
                false, false, "not_observed", false, 0);
    }

    private static WifiDirectEvidence sampleEvidence() {
        return new WifiDirectEvidence("192.168.49.1", "192.168.49.2", 7, 1000L, 2000L,
                5745, 160, null, null, Boolean.TRUE);
    }

    private static WifiDirectEvidence invalidatedEvidence() {
        return WifiDirectEvidence.unknown();
    }

    // ------------------------------------------------------------------ schema / freshness

    @Test
    public void protocolParsesExactValidRequestAndRejectsMalformedOrOutOfRange() {
        Request req = WifiDirectBridgeProtocol.parseRequest(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0));
        assertNotNull(req);
        assertEquals(SESSION_A, req.session);
        assertEquals(Config.B1_A_ANDROID_GO_5GHZ, req.config);
        assertEquals(1, req.seq);
        assertEquals("prepare", req.op);
        assertEquals(8000, req.ttlMs);
        assertEquals("", req.peer);
        assertEquals(NOW0, req.issuedMs);

        Request join = WifiDirectBridgeProtocol.parseRequest(
                " { \"issued_ms\" : " + NOW0 + ", \"peer\":\"" + PEER
                        + "\", \"ttl_ms\":1000, \"op\":\"start\", \"seq\":7, "
                        + "\"config\":\"B1-B\", \"session\":\"" + SESSION_B + "\" } ");
        assertNotNull(join);
        assertEquals(Config.B1_B_JOIN_5GHZ_IF_SUPPORTED, join.config);
        assertEquals(PEER, join.peer);

        String[] bad = {
                null, "", "{}", "not json", "[]", "null",
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0) + " trailing",
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0).replace("}", ",}"),
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0)
                        .replace("\"session\":\"" + SESSION_A + "\",",
                                "\"session\":\"" + SESSION_A + "\",\"session\":\"" + SESSION_A + "\","),
                request(SESSION_A, "B2", 1, "prepare", 8000, "", NOW0),
                request(SESSION_A, "B1-E", 1, "prepare", 8000, "", NOW0),
                request(SESSION_A, "b1-a", 1, "prepare", 8000, "", NOW0),
                request("0123456789ABCDEF0123456789ABCDEF", "B1-A", 1, "prepare", 8000, "", NOW0),
                request("0123456789abcdef0123456789abcde", "B1-A", 1, "prepare", 8000, "", NOW0),
                request("0123456789abcdef0123456789abcdeg", "B1-A", 1, "prepare", 8000, "", NOW0),
                request(SESSION_A, "B1-A", 0, "prepare", 8000, "", NOW0),
                request(SESSION_A, "B1-A", -1, "prepare", 8000, "", NOW0),
                request(SESSION_A, "B1-A", 1, "prepare", 999, "", NOW0),
                request(SESSION_A, "B1-A", 1, "prepare", 8001, "", NOW0),
                request(SESSION_A, "B1-A", 1, "prepare", 8000, PEER, NOW0),
                request(SESSION_A, "B1-B", 1, "prepare", 8000, "", NOW0),
                request(SESSION_A, "B1-B", 1, "prepare", 8000, "not-a-mac", NOW0),
                request(SESSION_A, "B1-D", 1, "prepare", 8000, "02:00:00:00:00", NOW0),
                request(SESSION_A, "B1-A", 1, "activate", 8000, "", NOW0),
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", -1),
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0).replace("\"seq\":1", "\"seq\":\"1\""),
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0).replace("\"seq\":1", "\"seq\":1.5"),
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0).replace("\"peer\":\"\"", "\"peer\":\"\u0041\""),
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0).replace("\"config\":\"B1-A\",", ""),
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0).replace("}", ",\"extra\":1}"),
        };
        for (String candidate : bad) {
            assertNull("should reject: " + candidate,
                    WifiDirectBridgeProtocol.parseRequest(candidate));
        }
        StringBuilder huge = new StringBuilder(request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0));
        while (huge.length() <= WifiDirectBridgeProtocol.MAX_REQUEST_CHARS) {
            huge.append(' ');
        }
        assertNull(WifiDirectBridgeProtocol.parseRequest(huge.toString()));
        // Long max int values are rejected cleanly.
        assertNull(WifiDirectBridgeProtocol.parseRequest(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", NOW0)
                        .replace("\"seq\":1", "\"seq\":2147483648")));
    }

    @Test
    public void freshnessAllows100msFutureRoundingAndRejectsStaleOrFuture() {
        Request r = WifiDirectBridgeProtocol.parseRequest(
                request(SESSION_A, "B1-A", 1, "prepare", 2000, "", NOW0));
        assertNotNull(r);
        assertTrue(WifiDirectBridgeProtocol.isFresh(r, NOW0));
        assertTrue(WifiDirectBridgeProtocol.isFresh(r, NOW0 - 100));   // 100 ms future allowed
        assertFalse(WifiDirectBridgeProtocol.isFresh(r, NOW0 - 101));  // >100 ms future rejected
        assertTrue(WifiDirectBridgeProtocol.isFresh(r, NOW0 + 2000));  // exactly ttl old allowed
        assertFalse(WifiDirectBridgeProtocol.isFresh(r, NOW0 + 2001)); // stale rejected

        // Stale and future commands are dropped without creating/advancing status.
        Harness h = new Harness();
        assertFalse(h.send(request(SESSION_A, "B1-A", 1, "prepare", 1000, "", h.clock.now - 1001)));
        assertFalse(h.core.hasSession());
        assertFalse(h.core.isDirty());
        assertFalse(h.send(request(SESSION_A, "B1-A", 1, "prepare", 1000, "", h.clock.now + 101)));
        assertFalse(h.core.hasSession());
        assertTrue(h.radio.calls.isEmpty());

        // 100 ms future rounding boundary is accepted.
        assertTrue(h.send(request(SESSION_A, "B1-A", 1, "prepare", 1000, "", h.clock.now + 100)));
        assertEquals("pending", h.core.state());
    }

    // ------------------------------------------------------------------ approval / start

    @Test
    public void prepareStagesApprovalOnlyAndStartNeedsApprovalAndFreshCommand() throws Exception {
        Harness h = new Harness();
        assertTrue(h.send(request(SESSION_A, "B1-A", 1, "prepare", 6000, "", h.clock.now)));
        JsonObject pending = h.status();
        assertEquals(SESSION_A, pending.get("session").getAsString());
        assertEquals("B1-A", pending.get("config").getAsString());
        assertEquals(1, pending.get("seq").getAsInt());
        assertEquals("pending", pending.get("state").getAsString());
        assertEquals("awaiting_approval", pending.get("reason").getAsString());
        assertTrue(pending.get("cleanup_verified").getAsBoolean());
        assertTrue(h.radio.calls.isEmpty());

        // status never activates or approves.
        assertTrue(h.send(request(SESSION_A, "B1-A", 2, "status", 6000, "", h.clock.now)));
        assertEquals("pending", h.core.state());
        assertEquals("awaiting_approval", h.core.reason());
        assertEquals(2, h.status().get("seq").getAsInt());
        assertFalse(h.core.isApproved());
        assertTrue(h.radio.calls.isEmpty());

        // Fresh start before UI approval is reported, never starts.
        assertTrue(h.send(request(SESSION_A, "B1-A", 3, "start", 6000, "", h.clock.now)));
        assertEquals("pending", h.core.state());
        assertEquals("not_approved", h.core.reason());
        assertEquals(3, h.status().get("seq").getAsInt());
        assertTrue(h.radio.calls.isEmpty());

        // Explicit UI approval moves to ready without starting anything.
        assertTrue(h.core.canApprove());
        assertTrue(h.core.approve());
        assertEquals("ready", h.core.state());
        assertEquals("approved", h.core.reason());
        assertTrue(h.core.isApproved());
        assertTrue(h.radio.calls.isEmpty());
        assertEquals(3, h.status().get("seq").getAsInt());

        // Stale or future start is rejected; ready/seq/radio untouched.
        assertFalse(h.send(request(SESSION_A, "B1-A", 4, "start", 5000, "", h.clock.now - 5001)));
        assertFalse(h.send(request(SESSION_A, "B1-A", 4, "start", 5000, "", h.clock.now + 101)));
        assertEquals("ready", h.core.state());
        assertEquals(3, h.status().get("seq").getAsInt());
        assertTrue(h.radio.calls.isEmpty());

        // Fresh start after approval starts the real adapter facade.
        assertTrue(h.send(request(SESSION_A, "B1-A", 4, "start", 5000, "", h.clock.now)));
        assertEquals("starting", h.core.state());
        assertEquals("starting", h.core.reason());
        assertEquals(4, h.status().get("seq").getAsInt());
        assertFalse(h.status().get("cleanup_verified").getAsBoolean());
        assertEquals(1, h.radio.count("start"));
        assertEquals(Config.B1_A_ANDROID_GO_5GHZ, h.radio.lastConfig);
        assertEquals(Role.B1_CREATE_TEMPORARY_GO_5GHZ, h.radio.lastAuth.role);
        assertEquals("", h.radio.lastPeer);
        assertNotNull(h.radio.lastLease);
        // Active host heartbeat deadline is issued_ms + 500 ms, not ttl_ms.
        assertEquals(h.clock.now + 500, h.radio.lastLease.expiresAtElapsedMs());

        // Adapter ACTIVE alone is insufficient: unvalidated/unknown evidence stays starting.
        h.radio.active = true;
        h.clock.advance(100);
        h.core.onTick();
        assertEquals("starting", h.core.state());
        assertTrue(h.radio.count("requestEvidence") >= 1);
        assertEquals(SESSION_A, h.radio.evidenceSessions.get(0));
        h.radio.deliverAt(0, SESSION_A, invalidatedEvidence());
        assertEquals("starting", h.core.state());

        // Validated group evidence from a new sample request is the connected proof.
        h.clock.advance(300);
        h.core.onTick();
        h.radio.deliverLatest(SESSION_A, sampleEvidence());
        assertEquals("connected", h.core.state());
        assertEquals("connected", h.core.reason());
        assertFalse(h.core.cleanupVerified());
        JsonObject connected = h.status();
        assertEquals("connected", connected.get("state").getAsString());
        JsonObject ev = connected.getAsJsonObject("evidence");
        assertEquals("192.168.49.1", ev.get("local_ip").getAsString());
        assertEquals("192.168.49.2", ev.get("peer_ip").getAsString());
        assertEquals(7, ev.get("interface_index").getAsInt());
        assertEquals(1000L, ev.get("tx_bytes").getAsLong());
        assertEquals(2000L, ev.get("rx_bytes").getAsLong());
        assertEquals(5745, ev.get("frequency_mhz").getAsInt());
        assertEquals(160, ev.get("width_mhz").getAsInt());
        assertTrue(ev.get("tx_mbps").isJsonNull());
        assertTrue(ev.get("rx_mbps").isJsonNull());
        assertTrue(ev.get("group_member").getAsBoolean());
    }

    @Test
    public void denyIsTerminalAndB0OrStatusCannotActivate() throws Exception {
        Harness h = new Harness();
        // B0 (or any unknown config) is invalid and never activates.
        assertFalse(h.send(request(SESSION_A, "B0", 1, "prepare", 3000, "", h.clock.now)));
        assertFalse(h.send(request(SESSION_A, "B1-Z", 1, "status", 3000, "", h.clock.now)));
        assertFalse(h.core.hasSession());
        assertTrue(h.radio.calls.isEmpty());

        // B1-C auto GO prepares; status/start without approval never activates.
        assertTrue(h.send(request(SESSION_A, "B1-C", 1, "prepare", 5000, "", h.clock.now)));
        assertEquals(Config.B1_C_ANDROID_GO_AUTO, h.core.config());
        assertTrue(h.send(request(SESSION_A, "B1-C", 2, "start", 5000, "", h.clock.now)));
        assertEquals("not_approved", h.core.reason());
        assertTrue(h.radio.calls.isEmpty());

        // Deny -> terminal error, no radio calls; same session cannot be reused.
        assertTrue(h.core.canDeny());
        assertTrue(h.core.deny());
        JsonObject denied = h.status();
        assertEquals("error", denied.get("state").getAsString());
        assertEquals("approval_denied", denied.get("reason").getAsString());
        assertTrue(denied.get("cleanup_verified").getAsBoolean());
        assertTrue(h.radio.calls.isEmpty());
        assertFalse(h.send(request(SESSION_A, "B1-C", 3, "start", 5000, "", h.clock.now)));
        assertFalse(h.core.approve());

        // A new session is allowed only after verified terminal cleanup.
        assertTrue(h.send(request(SESSION_B, "B1-C", 1, "prepare", 5000, "", h.clock.now)));
        assertEquals(SESSION_B, h.core.sessionId());
        assertEquals("pending", h.core.state());
        // Same session id can never be replayed after retirement.
        assertTrue(h.core.approve());
        assertTrue(h.send(request(SESSION_B, "B1-C", 2, "start", 5000, "", h.clock.now)));
        assertEquals(Config.B1_C_ANDROID_GO_AUTO, h.radio.lastConfig);
        assertEquals(Role.B1_CREATE_TEMPORARY_GO_5GHZ, h.radio.lastAuth.role);
    }

    // ------------------------------------------------------------------ renew / expiry / stop

    @Test
    public void renewRefreshesOnlyBeforeExpiryAndDeadlineIsMonotonic() throws Exception {
        Harness h = new Harness();
        h.startConnected(SESSION_A, "B1-B", PEER, 8000);
        assertEquals(Config.B1_B_JOIN_5GHZ_IF_SUPPORTED, h.radio.lastConfig);
        assertEquals(Role.B2_JOIN_SELECTED_WINDOWS_GO, h.radio.lastAuth.role);
        assertEquals(PEER, h.radio.lastPeer);

        // Every renew extends only to issued_ms+500 and refreshes the adapter
        // lease with the remaining 500 ms heartbeat; evidence is refreshed
        // before its own 500 ms sample-request expiry.
        int seq = 3;
        for (int i = 0; i < 3; i++) {
            h.clock.advance(300);
            h.core.onTick();
            h.deliverPendingValidated(SESSION_A);
            assertTrue(h.send(request(SESSION_A, "B1-B", seq, "renew", 8000, PEER,
                    h.clock.now)));
            assertEquals("connected", h.core.state());
            assertEquals("renewed", h.core.reason());
            assertEquals(seq, h.status().get("seq").getAsInt());
            assertEquals(i + 1, h.radio.refreshCalls);
            assertEquals(500L, h.radio.lastRefreshTtl);
            assertEquals(h.clock.now + 500, h.radio.lastLease.expiresAtElapsedMs());
            seq++;
        }
        assertEquals(0, h.radio.count("cancel"));
        int lastSeq = seq - 1;

        // Stale/future renew commands are rejected and do not refresh.
        assertFalse(h.send(request(SESSION_A, "B1-B", seq, "renew", 5000, PEER,
                h.clock.now - 5001)));
        assertFalse(h.send(request(SESSION_A, "B1-B", seq, "renew", 5000, PEER,
                h.clock.now + 101)));
        assertEquals(lastSeq, h.status().get("seq").getAsInt());
        assertEquals(3, h.radio.refreshCalls);

        // Active heartbeat expiry at issued+500 cancels adapter even with long ttl.
        Harness lease = new Harness();
        lease.startConnected(SESSION_A, "B1-B", PEER, 8000);
        lease.clock.advance(500);
        lease.core.onTick();
        assertEquals("stopping", lease.core.state());
        assertEquals("host_heartbeat_lost", lease.core.reason());
        assertFalse(lease.core.cleanupVerified());
        assertEquals("host_heartbeat_lost", lease.radio.lastCancelReason);
        assertEquals(1, lease.radio.count("cancel"));
        // Renew arriving after expiry is rejected and cannot resurrect.
        assertFalse(lease.send(request(SESSION_A, "B1-B", 4, "renew", 8000, PEER,
                lease.clock.now)));
        assertEquals("stopping", lease.core.state());
        assertEquals(2, lease.status().get("seq").getAsInt());
        assertEquals(0, lease.radio.refreshCalls);
        lease.radio.finishWithCallback(verifiedOutcome(Role.B2_JOIN_SELECTED_WINDOWS_GO,
                "cancelled", "host_heartbeat_lost"));
        JsonObject stopped = lease.status();
        assertEquals("stopped", stopped.get("state").getAsString());
        assertEquals("host_heartbeat_lost", stopped.get("reason").getAsString());
        assertTrue(stopped.get("cleanup_verified").getAsBoolean());
        assertFalse(lease.send(request(SESSION_A, "B1-B", 5, "renew", 8000, PEER,
                lease.clock.now)));
    }

    @Test
    public void pendingAndReadyExpireMonotonicallyWithoutHostAndRenewExtends() throws Exception {
        Harness h = new Harness();
        assertTrue(h.send(request(SESSION_A, "B1-A", 1, "prepare", 1000, "", h.clock.now)));
        h.clock.advance(900);
        // renew while pending extends the local deadline.
        assertTrue(h.send(request(SESSION_A, "B1-A", 2, "renew", 2000, "", h.clock.now)));
        assertEquals("pending", h.core.state());
        assertEquals("renewed", h.core.reason());
        h.clock.advance(1999);
        h.core.onTick();
        assertEquals("pending", h.core.state());
        h.clock.advance(1);
        h.core.onTick();
        JsonObject expired = h.status();
        assertEquals("stopped", expired.get("state").getAsString());
        assertEquals("expired", expired.get("reason").getAsString());
        assertTrue(expired.get("cleanup_verified").getAsBoolean());
        assertTrue(expired.get("evidence").getAsJsonObject().get("local_ip").isJsonNull());
        assertTrue(expired.get("evidence").getAsJsonObject().get("frequency_mhz").isJsonNull());
        assertFalse(h.core.canApprove());
        assertFalse(h.core.approve());
        assertFalse(h.send(request(SESSION_A, "B1-A", 3, "start", 2000, "", h.clock.now)));
        assertTrue(h.radio.calls.isEmpty());
        // status still answerable after expiry with a fresh command.
        assertTrue(h.send(request(SESSION_A, "B1-A", 4, "status", 2000, "", h.clock.now)));
        assertEquals("stopped", h.core.state());
        assertEquals(4, h.status().get("seq").getAsInt());

        // Ready state also expires monotonically and cannot start afterward.
        Harness ready = new Harness();
        assertTrue(ready.send(request(SESSION_B, "B1-A", 1, "prepare", 1000, "", ready.clock.now)));
        assertTrue(ready.core.approve());
        assertEquals("ready", ready.core.state());
        ready.clock.advance(1000);
        ready.core.onTick();
        assertEquals("stopped", ready.core.state());
        assertEquals("expired", ready.core.reason());
        assertFalse(ready.send(request(SESSION_B, "B1-A", 2, "start", 1000, "", ready.clock.now)));
        assertTrue(ready.radio.calls.isEmpty());

        // Active expiry with unverified cleanup reports error/cleanup false.
        Harness unverified = new Harness();
        unverified.startConnected(SESSION_A, "B1-A", "", 1000);
        unverified.clock.advance(1000);
        unverified.core.onTick();
        assertEquals("stopping", unverified.core.state());
        unverified.radio.finishWithCallback(unverifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "lease_expired"));
        JsonObject bad = unverified.status();
        assertEquals("error", bad.get("state").getAsString());
        assertEquals("cleanup_unverified", bad.get("reason").getAsString());
        assertFalse(bad.get("cleanup_verified").getAsBoolean());
    }

    @Test
    public void stopAlwaysCleansMatchingSessionEvenStaleOrReplayedAndIsIdempotent() throws Exception {
        Harness h = new Harness();
        h.startConnected(SESSION_A, "B1-A", "", 8000);
        int cancelsBefore = h.radio.count("cancel");

        // Stale stop with higher seq is still accepted for matching session.
        assertTrue(h.send(request(SESSION_A, "B1-A", 5, "stop", 8000, "", h.clock.now - 100000)));
        assertEquals("stopping", h.core.state());
        assertEquals("stopping", h.core.reason());
        assertEquals(5, h.status().get("seq").getAsInt());
        assertEquals(cancelsBefore + 1, h.radio.count("cancel"));
        assertEquals("host_stop", h.radio.lastCancelReason);

        // Future stop while already stopping is accepted, idempotent, no extra cancel.
        assertTrue(h.send(request(SESSION_A, "B1-A", 6, "stop", 8000, "", h.clock.now + 100000)));
        assertEquals("stopping", h.core.state());
        assertEquals(6, h.status().get("seq").getAsInt());
        assertEquals(cancelsBefore + 1, h.radio.count("cancel"));

        // Verified adapter outcome completes cleanup once.
        h.radio.finishWithCallback(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "host_stop"));
        JsonObject stopped = h.status();
        assertEquals("stopped", stopped.get("state").getAsString());
        assertEquals("stopped", stopped.get("reason").getAsString());
        assertTrue(stopped.get("cleanup_verified").getAsBoolean());
        assertEquals(6, stopped.get("seq").getAsInt());
        // Late duplicate outcome is ignored.
        h.radio.finishWithCallback(unverifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "late"));
        assertEquals("stopped", h.core.state());
        assertTrue(h.core.cleanupVerified());

        // Replayed lower-seq stop is accepted, never regresses seq or re-cancels.
        assertTrue(h.send(request(SESSION_A, "B1-A", 4, "stop", 8000, "", h.clock.now - 99999)));
        assertEquals(6, h.status().get("seq").getAsInt());
        assertEquals("stopped", h.core.state());
        assertEquals(cancelsBefore + 1, h.radio.count("cancel"));

        // New higher-seq stop is idempotent.
        assertTrue(h.send(request(SESSION_A, "B1-A", 7, "stop", 8000, "", h.clock.now)));
        assertEquals(7, h.status().get("seq").getAsInt());
        assertEquals("stopped", h.core.state());
        assertTrue(h.core.cleanupVerified());
        assertEquals(cancelsBefore + 1, h.radio.count("cancel"));

        // Non-matching session/config stop never touches the session.
        Harness active = new Harness();
        active.startConnected(SESSION_A, "B1-A", "", 8000);
        int cancels = active.radio.count("cancel");
        assertFalse(active.send(request(SESSION_B, "B1-A", 3, "stop", 8000, "", active.clock.now)));
        assertFalse(active.send(request(SESSION_A, "B1-C", 3, "stop", 8000, "", active.clock.now)));
        assertEquals("connected", active.core.state());
        assertEquals(cancels, active.radio.count("cancel"));

        // Pending/ready stop cleans without radio cancellation.
        Harness pending = new Harness();
        assertTrue(pending.send(request(SESSION_A, "B1-A", 1, "prepare", 8000, "", pending.clock.now)));
        assertTrue(pending.send(request(SESSION_A, "B1-A", 2, "stop", 8000, "", pending.clock.now - 50000)));
        assertTrue(pending.status().get("cleanup_verified").getAsBoolean());
        assertEquals("stopped", pending.core.state());
        assertTrue(pending.radio.calls.isEmpty());
    }

    // ------------------------------------------------------------------ service-active / visible UI / late callbacks / cleanup

    @Test
    public void explicitLocalApprovalRequiresGenuineVisibleUiAndServiceActiveEvidence()
            throws Exception {
        Harness h = new Harness();
        assertTrue(h.send(request(SESSION_A, "B1-A", 1, "prepare", 8000, "", h.clock.now)));
        assertEquals("pending", h.core.state());
        assertFalse("hidden UI cannot approve", h.core.canApprove(false));
        assertFalse("hidden UI cannot approve", h.core.approve(false));
        assertEquals("pending", h.core.state());
        assertTrue(h.core.canApprove(true));
        assertTrue(h.core.approve(true));
        assertEquals("ready", h.core.state());

        // Denial is also restricted to genuine visible UI actions.
        Harness deny = new Harness();
        assertTrue(deny.send(request(SESSION_A, "B1-A", 1, "prepare", 8000, "", deny.clock.now)));
        assertFalse(deny.core.canDeny(false));
        assertFalse(deny.core.deny(false));
        assertEquals("pending", deny.core.state());
        assertTrue(deny.core.deny(true));
        assertEquals("error", deny.core.state());
        assertEquals("approval_denied", deny.core.reason());

        // Service-inactive evidence (not Activity pause) gates remote commands
        // and runtime guard evidence; visible UI alone cannot override it.
        Harness inactive = new Harness();
        assertTrue(inactive.send(request(SESSION_A, "B1-A", 1, "prepare", 8000, "", inactive.clock.now)));
        inactive.core.onServiceInactive();
        assertFalse(inactive.core.isActive());
        assertEquals("stopped", inactive.core.state());
        assertEquals("paused", inactive.core.reason());
        assertFalse(inactive.core.canApprove(false));
        assertFalse(inactive.core.canApprove(true));
        assertFalse(inactive.send(request(SESSION_A, "B1-A", 2, "start", 8000, "", inactive.clock.now)));
        inactive.core.onServiceActive();
        assertTrue(inactive.core.isActive());
        assertEquals("stopped", inactive.core.state());
        assertFalse(inactive.send(request(SESSION_A, "B1-A", 3, "start", 8000, "", inactive.clock.now)));
        assertTrue(inactive.radio.calls.isEmpty());
    }

    @Test
    public void serviceJoinRequiresMatchingPeerGateEvenWhenWorkerIsFresh() throws Exception {
        FakeClock clock = new FakeClock();
        WifiDirectBridgeCore core = new WifiDirectBridgeCore(new FakeRadio(), clock, null,
                now -> true);
        assertTrue(core.handleRequestJson(
                request(SESSION_A, "B1-D", 1, "prepare", 8000, PEER, clock.now)));
        assertFalse(core.canApprove(true));
        assertFalse(core.approve(true));
        assertTrue(core.canDeny(true));
    }

    @Test
    public void freshServiceHeartbeatProviderGatesApprovalCommandsAndFileBridge()
            throws Exception {
        FakeClock clock = new FakeClock();
        FakeRadio radio = new FakeRadio();
        boolean[] fresh = {true};
        WifiDirectBridgeCore gated = new WifiDirectBridgeCore(radio, clock, null,
                now -> fresh[0]);
        assertTrue(gated.handleRequestJson(
                request(SESSION_A, "B1-A", 1, "prepare", 8000, "", clock.now)));
        fresh[0] = false;
        assertFalse("stale heartbeat cannot approve", gated.canApprove(true));
        assertFalse("stale heartbeat cannot approve", gated.approve(true));
        assertEquals("pending", gated.state());
        fresh[0] = true;
        assertTrue(gated.approve(true));
        fresh[0] = false;
        assertFalse("stale heartbeat cannot start", gated.handleRequestJson(
                request(SESSION_A, "B1-A", 2, "start", 8000, "", clock.now)));
        assertEquals("ready", gated.state());
        fresh[0] = true;
        assertTrue(gated.handleRequestJson(
                request(SESSION_A, "B1-A", 3, "start", 8000, "", clock.now)));
        radio.active = true;
        gated.onTick();
        radio.deliverLatest(SESSION_A, sampleEvidence());
        assertEquals("connected", gated.state());
        assertTrue(gated.directFileBridgeAlive(clock.now));
        fresh[0] = false;
        assertFalse("stale service evidence blocks file guards",
                gated.directFileBridgeAlive(clock.now));
        assertFalse(gated.handleRequestJson(
                request(SESSION_A, "B1-A", 4, "renew", 8000, "", clock.now)));
        // Existing session stays scoped and cancellation still works when stale.
        assertTrue(gated.handleRequestJson(
                request(SESSION_A, "B1-A", 4, "stop", 8000, "", clock.now)));
        assertEquals("stopping", gated.state());
    }

    @Test
    public void serviceInactiveAbortsConnectedSessionAndBlocksDirectFileAlive() throws Exception {
        Harness h = new Harness();
        h.startConnected(SESSION_A, "B1-A", "", 8000);
        assertTrue(h.core.directFileBridgeAlive(h.clock.now));
        h.core.onServiceInactive();
        assertFalse(h.core.isActive());
        assertFalse(h.core.directFileBridgeAlive(h.clock.now));
        assertEquals("stopping", h.core.state());
        assertEquals("paused", h.core.reason());
        assertEquals("paused", h.radio.lastCancelReason);
        h.radio.finishWithCallback(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "paused"));
        assertEquals("stopped", h.core.state());
        assertTrue(h.core.cleanupVerified());
        assertFalse(h.core.directFileBridgeAlive(h.clock.now));
    }

    @Test
    public void pauseAbortsStagedAndActiveSessionsAndNeverReactivates() throws Exception {
        // Pending session aborted on pause; approval cleared; start rejected after resume.
        Harness h = new Harness();
        assertTrue(h.send(request(SESSION_A, "B1-A", 1, "prepare", 8000, "", h.clock.now)));
        h.core.onPause();
        JsonObject paused = h.status();
        assertEquals("stopped", paused.get("state").getAsString());
        assertEquals("paused", paused.get("reason").getAsString());
        assertTrue(paused.get("cleanup_verified").getAsBoolean());
        assertFalse(h.core.canApprove());
        assertFalse(h.core.approve());
        assertFalse(h.send(request(SESSION_A, "B1-A", 2, "start", 8000, "", h.clock.now)));
        h.core.onResume();
        assertEquals("stopped", h.core.state());
        assertFalse(h.send(request(SESSION_A, "B1-A", 3, "start", 8000, "", h.clock.now)));
        assertTrue(h.radio.calls.isEmpty());
        // New session after verified pause cleanup must be prepared and approved again.
        assertTrue(h.send(request(SESSION_B, "B1-A", 1, "prepare", 8000, "", h.clock.now)));
        assertEquals("pending", h.core.state());

        // Active session canceled on pause; cleanup completes asynchronously.
        Harness active = new Harness();
        active.startConnected(SESSION_A, "B1-A", "", 8000);
        active.core.onPause();
        assertEquals("stopping", active.core.state());
        assertEquals("paused", active.core.reason());
        assertEquals("paused", active.radio.lastCancelReason);
        assertFalse(active.core.cleanupVerified());
        // Late evidence while stopping is ignored.
        WifiDirectEvidence stale = sampleEvidence();
        active.radio.deliverAt(0, SESSION_A, stale);
        assertNull(active.core.evidence().localIp);
        active.radio.finishWithCallback(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "paused"));
        assertEquals("stopped", active.core.state());
        assertEquals("paused", active.core.reason());
        assertTrue(active.core.cleanupVerified());
        active.core.onResume();
        assertEquals("stopped", active.core.state());
        assertFalse(active.send(request(SESSION_A, "B1-A", 4, "start", 8000, "", active.clock.now)));
    }

    @Test
    public void cleanupVerificationLateCallbacksAndAdapterFailuresAreScoped() throws Exception {
        // Unverified cleanup keeps error and blocks a new session.
        Harness bad = new Harness();
        bad.startConnected(SESSION_A, "B1-A", "", 8000);
        assertTrue(bad.send(request(SESSION_A, "B1-A", 3, "stop", 8000, "", bad.clock.now)));
        bad.radio.currentOutcome = unverifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "host_stop");
        bad.core.onTick(); // polled outcome (no callback) still applied
        JsonObject err = bad.status();
        assertEquals("error", err.get("state").getAsString());
        assertEquals("cleanup_unverified", err.get("reason").getAsString());
        assertFalse(err.get("cleanup_verified").getAsBoolean());
        assertFalse(bad.core.cleanupVerified());
        assertFalse(bad.send(request(SESSION_B, "B1-A", 1, "prepare", 8000, "", bad.clock.now)));
        // Idempotent stop never claims cleanup success for unverified cleanup.
        assertTrue(bad.send(request(SESSION_A, "B1-A", 4, "stop", 8000, "", bad.clock.now)));
        assertEquals("error", bad.core.state());
        assertFalse(bad.core.cleanupVerified());

        // Verified cleanup allows a new session; late old-session callbacks are ignored.
        Harness h = new Harness();
        h.startConnected(SESSION_A, "B1-A", "", 8000);
        assertTrue(h.send(request(SESSION_A, "B1-A", 3, "stop", 8000, "", h.clock.now)));
        h.radio.finishWithCallback(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "host_stop"));
        assertTrue(h.core.cleanupVerified());
        // Late evidence for old session cannot change a new pending session.
        assertTrue(h.send(request(SESSION_B, "B1-C", 1, "prepare", 8000, "", h.clock.now)));
        assertEquals("pending", h.core.state());
        assertEquals("awaiting_approval", h.core.reason());
        WifiDirectBridgeCore.OutcomeCallback oldCallback = h.radio.startCallbacks.get(0);
        oldCallback.onFinished(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "late"));
        assertEquals("pending", h.core.state());
        assertEquals("awaiting_approval", h.core.reason());
        h.radio.deliverAt(0, SESSION_A, sampleEvidence());
        assertNull(h.core.evidence().localIp);

        // Synchronous adapter refusal at start -> error adapter_refused, cleanup verified, retryable.
        Harness refused = new Harness();
        refused.prepareApprove(SESSION_A, "B1-A", "");
        refused.radio.nextStart = StartResult.refused("permission_missing:NEARBY_WIFI_DEVICES");
        assertTrue(refused.send(request(SESSION_A, "B1-A", 2, "start", 4000, "", refused.clock.now)));
        JsonObject r = refused.status();
        assertEquals("error", r.get("state").getAsString());
        assertEquals("adapter_refused", r.get("reason").getAsString());
        assertTrue(r.get("cleanup_verified").getAsBoolean());
        assertEquals(0, refused.radio.count("cancel"));

        // Asynchronous adapter outcome timeout with verified cleanup -> adapter_timeout.
        Harness timeout = new Harness();
        timeout.prepareApprove(SESSION_A, "B1-B", PEER);
        assertTrue(timeout.send(request(SESSION_A, "B1-B", 2, "start", 4000, PEER, timeout.clock.now)));
        assertEquals("starting", timeout.core.state());
        timeout.radio.finishWithCallback(new Outcome(Role.B2_JOIN_SELECTED_WINDOWS_GO,
                "timeout", "consent_or_connection_timeout", "verified_no_owned_group", false,
                false, false, true, true, "not_observed", false, 0));
        JsonObject t = timeout.status();
        assertEquals("error", t.get("state").getAsString());
        assertEquals("adapter_timeout", t.get("reason").getAsString());
        assertTrue(t.get("cleanup_verified").getAsBoolean());

        // Bridge-side stopping bound reports cleanup_unverified if adapter never answers.
        Harness stuck = new Harness();
        stuck.startConnected(SESSION_A, "B1-A", "", 8000);
        assertTrue(stuck.send(request(SESSION_A, "B1-A", 3, "stop", 8000, "", stuck.clock.now)));
        stuck.clock.advance(WifiDirectBridgeCore.STARTING_OR_CLEANUP_STOP_TIMEOUT_MS);
        stuck.core.onTick();
        assertEquals("error", stuck.core.state());
        assertEquals("cleanup_unverified", stuck.core.reason());
        assertFalse(stuck.core.cleanupVerified());
    }

    // ------------------------------------------------------------------ replay / mismatch / configs

    @Test
    public void replayMismatchAndBusyRequestsAreRejectedWithoutStatusAdvance() throws Exception {
        Harness h = new Harness();
        assertTrue(h.send(request(SESSION_A, "B1-B", 5, "prepare", 8000, PEER, h.clock.now)));
        JsonObject before = h.status();
        assertEquals(5, before.get("seq").getAsInt());

        // Replays/out-of-order seq on the same session are rejected.
        assertFalse(h.send(request(SESSION_A, "B1-B", 5, "status", 8000, PEER, h.clock.now)));
        assertFalse(h.send(request(SESSION_A, "B1-B", 4, "status", 8000, PEER, h.clock.now)));
        // Session/config/peer mismatches are rejected.
        assertFalse(h.send(request(SESSION_B, "B1-B", 6, "status", 8000, PEER, h.clock.now)));
        assertFalse(h.send(request(SESSION_A, "B1-D", 6, "status", 8000, PEER, h.clock.now)));
        assertFalse(h.send(request(SESSION_A, "B1-B", 6, "status", 8000, OTHER_PEER, h.clock.now)));
        assertFalse(h.send(request(SESSION_A, "B1-B", 6, "prepare", 8000, OTHER_PEER, h.clock.now)));
        // A different session cannot prepare while this one is active/nonterminal.
        assertFalse(h.send(request(SESSION_B, "B1-A", 1, "prepare", 8000, "", h.clock.now)));
        assertEquals(5, h.status().get("seq").getAsInt());
        assertEquals("pending", h.core.state());
        assertTrue(h.radio.calls.isEmpty());

        // Idempotent same-session prepare keeps pending state and advances seq.
        assertTrue(h.send(request(SESSION_A, "B1-B", 6, "prepare", 8000, PEER.toLowerCase(java.util.Locale.US), h.clock.now)));
        assertEquals(6, h.status().get("seq").getAsInt());
        assertEquals("pending", h.core.state());
        // Peer MAC comparison is case-insensitive for join; stored peer remains from prepare.
        assertTrue(h.send(request(SESSION_A, "B1-B", 7, "status", 8000, PEER.toUpperCase(java.util.Locale.US), h.clock.now)));
        assertEquals(7, h.status().get("seq").getAsInt());
        assertTrue(h.core.approve());
        // Start peer mismatch is rejected; matching start passes stored peer.
        assertFalse(h.send(request(SESSION_A, "B1-B", 8, "start", 8000, OTHER_PEER, h.clock.now)));
        assertTrue(h.send(request(SESSION_A, "B1-B", 8, "start", 8000, PEER, h.clock.now)));
        assertEquals(PEER, h.radio.lastPeer);
        assertEquals(Config.B1_B_JOIN_5GHZ_IF_SUPPORTED, h.radio.lastConfig);

        // Status command for connected session does not change state or activate.
        h.radio.active = true;
        h.core.onTick();
        assertEquals("starting", h.core.state());
        h.radio.deliverLatest(SESSION_A, sampleEvidence());
        assertEquals("connected", h.core.state());
        assertTrue(h.send(request(SESSION_A, "B1-B", 9, "status", 8000, PEER, h.clock.now)));
        assertEquals("connected", h.core.state());
        assertEquals(9, h.status().get("seq").getAsInt());
        assertEquals(1, h.radio.count("start"));
    }

    @Test
    public void allFourConfigsMapToExpectedRoleAndEvidenceShape() throws Exception {
        String[][] cases = {
                {"B1-A", "", "B1_CREATE_TEMPORARY_GO_5GHZ", "B1_A_ANDROID_GO_5GHZ"},
                {"B1-C", "", "B1_CREATE_TEMPORARY_GO_5GHZ", "B1_C_ANDROID_GO_AUTO"},
                {"B1-B", PEER, "B2_JOIN_SELECTED_WINDOWS_GO", "B1_B_JOIN_5GHZ_IF_SUPPORTED"},
                {"B1-D", PEER, "B2_JOIN_SELECTED_WINDOWS_GO", "B1_D_JOIN_AUTO"},
        };
        for (String[] item : cases) {
            Harness h = new Harness();
            assertTrue(h.send(request(SESSION_A, item[0], 1, "prepare", 6000, item[1], h.clock.now)));
            assertEquals(Config.valueOf(item[3]), h.core.config());
            assertTrue(h.core.approve());
            assertTrue(h.send(request(SESSION_A, item[0], 2, "start", 6000, item[1], h.clock.now)));
            assertEquals(Config.valueOf(item[3]), h.radio.lastConfig);
            assertEquals(Role.valueOf(item[2]), h.radio.lastAuth.role);
            assertEquals(item[1], h.radio.lastPeer);
            JsonObject st = h.status();
            assertEquals(item[0], st.get("config").getAsString());
            assertEquals("starting", st.get("state").getAsString());
            Set<String> statusKeys = new HashSet<>();
            for (String key : st.keySet()) {
                statusKeys.add(key);
            }
            assertEquals(new HashSet<>(Arrays.asList("session", "config", "seq", "state",
                    "reason", "cleanup_verified", "evidence")), statusKeys);
            Set<String> evidenceKeys = new HashSet<>();
            for (String key : st.getAsJsonObject("evidence").keySet()) {
                evidenceKeys.add(key);
            }
            assertEquals(new HashSet<>(Arrays.asList("local_ip", "peer_ip", "interface_index",
                    "tx_bytes", "rx_bytes", "frequency_mhz", "width_mhz", "tx_mbps", "rx_mbps",
                    "group_member")), evidenceKeys);
        }
    }

    @Test
    public void ambiguousGroupIsNotConnectedProofAndGroupLossStartsCancellation() throws Exception {
        Harness h = new Harness();
        h.prepareApprove(SESSION_A, "B1-A", "");
        assertTrue(h.send(request(SESSION_A, "B1-A", 2, "start", 8000, "", h.clock.now)));
        h.radio.active = true;
        h.core.onTick();
        assertEquals("starting", h.core.state());
        WifiDirectEvidence ambiguous = new WifiDirectEvidence(
                "192.168.49.1", "192.168.49.2", 7, 1000L, 2000L, 5745, 160, null, null, null);
        h.radio.deliverAt(0, SESSION_A, ambiguous);
        assertEquals("starting", h.core.state());
        assertNull(h.core.evidence().localIp);
        assertNull(h.core.evidence().peerIp);
        assertNull(h.core.evidence().groupMember);
        assertEquals(0, h.radio.count("cancel"));

        // A fresh generation with validated evidence establishes connected.
        h.clock.advance(300);
        h.core.onTick();
        h.radio.deliverLatest(SESSION_A, sampleEvidence());
        assertEquals("connected", h.core.state());
        assertEquals(Boolean.TRUE, h.core.evidence().groupMember);
        assertEquals("192.168.49.2", h.core.evidence().peerIp);
        int connectedGenerationIndex = h.radio.lastEvidenceIndex();

        // Keep the independent host heartbeat alive before sampling group loss.
        assertTrue(h.send(request(SESSION_A, "B1-A", 3, "renew", 8000, "", h.clock.now)));
        assertEquals("connected", h.core.state());

        // Next sample is ambiguous/lost: previously-connected session must start
        // scoped cancellation immediately, never revert to starting.
        h.clock.advance(300);
        h.core.onTick();
        int lostGenerationIndex = h.radio.lastEvidenceIndex();
        assertTrue(lostGenerationIndex > connectedGenerationIndex);
        h.radio.deliverAt(lostGenerationIndex, SESSION_A, ambiguous);
        assertEquals("stopping", h.core.state());
        assertEquals("evidence_lost", h.core.reason());
        assertFalse(h.core.cleanupVerified());
        assertEquals(1, h.radio.count("cancel"));
        assertEquals("evidence_lost", h.radio.lastCancelReason);
        assertNull(h.core.evidence().localIp);
        assertNull(h.core.evidence().groupMember);
        JsonObject stopping = h.status();
        assertEquals("stopping", stopping.get("state").getAsString());
        assertEquals("evidence_lost", stopping.get("reason").getAsString());
        for (String key : stopping.getAsJsonObject("evidence").keySet()) {
            assertTrue("evidence must be cleared: " + key,
                    stopping.getAsJsonObject("evidence").get(key).isJsonNull());
        }

        // Late positive callbacks (older or same generation) cannot restore proof.
        h.radio.deliverAt(connectedGenerationIndex, SESSION_A, sampleEvidence());
        h.radio.deliverAt(lostGenerationIndex, SESSION_A, sampleEvidence());
        h.clock.advance(100);
        h.core.onTick();
        assertEquals("stopping", h.core.state());
        assertEquals(1, h.radio.count("cancel"));
        assertNull(h.core.evidence().groupMember);

        // Renewals cannot revive the stopping session.
        assertFalse(h.send(request(SESSION_A, "B1-A", 4, "renew", 8000, "", h.clock.now)));
        assertEquals("stopping", h.core.state());

        h.radio.finishWithCallback(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "evidence_lost"));
        JsonObject terminal = h.status();
        assertEquals("error", terminal.get("state").getAsString());
        assertEquals("evidence_lost", terminal.get("reason").getAsString());
        assertTrue(terminal.get("cleanup_verified").getAsBoolean());
        assertNull(h.core.evidence().groupMember);
    }

    @Test
    public void staleOutOfOrderAndDuplicateEvidenceCallbacksAreRejected() throws Exception {
        Harness h = new Harness();
        h.prepareApprove(SESSION_A, "B1-A", "");
        long t0 = h.clock.now;
        assertTrue(h.send(request(SESSION_A, "B1-A", 2, "start", 8000, "", t0)));
        h.radio.active = true;
        h.core.onTick();
        assertEquals("starting", h.core.state());
        assertEquals(1, h.radio.evidenceCallbacks.size());

        // Renew host heartbeat before its 500 ms deadline; pending generation
        // still blocks any overlapping query.
        h.clock.advance(200);
        assertTrue(h.send(request(SESSION_A, "B1-A", 3, "renew", 8000, "", t0 + 200)));
        h.clock.advance(100);
        h.core.onTick();
        assertEquals(1, h.radio.evidenceCallbacks.size());
        assertEquals("starting", h.core.state());

        // Pending sample times out at 500 ms; before first connected this is
        // tolerated and the next query gets a strictly newer generation.
        h.clock.advance(200); // t0 + 500
        h.core.onTick();
        assertEquals(1, h.radio.evidenceCallbacks.size());
        assertEquals("starting", h.core.state());
        h.clock.advance(100); // t0 + 600
        assertTrue(h.send(request(SESSION_A, "B1-A", 4, "renew", 8000, "", t0 + 600)));
        h.clock.advance(200); // t0 + 800
        h.core.onTick();
        assertEquals(2, h.radio.evidenceCallbacks.size());
        long gen2 = h.radio.evidenceGenerations.get(1);
        assertTrue(gen2 > h.radio.evidenceGenerations.get(0));

        // Old generation callback arrives late: rejected, not connected.
        h.radio.deliverAt(0, SESSION_A, sampleEvidence());
        assertEquals("starting", h.core.state());
        assertNull(h.core.evidence().groupMember);

        // Generation whose response arrives >=500 ms after request is stale.
        h.clock.advance(200); // t0 + 1000
        assertTrue(h.send(request(SESSION_A, "B1-A", 5, "renew", 8000, "", t0 + 1000)));
        h.clock.advance(300); // t0 + 1300, gen2 age 500 ms
        h.core.onTick();
        h.radio.deliverAt(1, SESSION_A, sampleEvidence());
        assertEquals("starting", h.core.state());
        assertNull(h.core.evidence().groupMember);

        // Fresh request/callback is accepted; duplicate is ignored.
        h.clock.advance(100); // t0 + 1400
        assertTrue(h.send(request(SESSION_A, "B1-A", 6, "renew", 8000, "", t0 + 1400)));
        h.clock.advance(200); // t0 + 1600, >=300 ms after last completion
        h.core.onTick();
        int gen3Index = h.radio.lastEvidenceIndex();
        assertTrue(gen3Index >= 2);
        h.radio.deliverAt(gen3Index, SESSION_A, sampleEvidence());
        assertEquals("connected", h.core.state());
        long gen3 = h.radio.evidenceGenerations.get(gen3Index);
        assertTrue(gen3 > gen2);
        int callbacksAfterConnect = h.radio.evidenceCallbacks.size();
        h.radio.deliverAt(gen3Index, SESSION_A, sampleEvidence()); // duplicate
        assertEquals("connected", h.core.state());
        assertEquals(callbacksAfterConnect, h.radio.evidenceCallbacks.size());

        // A newer sample arrives, then an older duplicate cannot overwrite it.
        h.clock.advance(200); // t0 + 1800
        assertTrue(h.send(request(SESSION_A, "B1-A", 7, "renew", 8000, "", t0 + 1800)));
        h.core.onTick();
        int gen4Index = h.radio.lastEvidenceIndex();
        assertTrue(gen4Index > gen3Index);
        WifiDirectEvidence newer = new WifiDirectEvidence(
                "192.168.49.10", "192.168.49.20", 8, 5000L, 6000L, 5745, 80, null, null,
                Boolean.TRUE);
        h.radio.deliverAt(gen4Index, SESSION_A, newer);
        assertEquals("connected", h.core.state());
        assertEquals("192.168.49.10", h.core.evidence().localIp);
        h.radio.deliverAt(gen3Index, SESSION_A, sampleEvidence()); // out-of-order old gen
        assertEquals("192.168.49.10", h.core.evidence().localIp);
        assertEquals("192.168.49.20", h.core.evidence().peerIp);
    }

    @Test
    public void expiredOrStalledEvidenceCancelsConnectedEvenUnderRenewOrStatus()
            throws Exception {
        Harness h = new Harness();
        h.startConnected(SESSION_A, "B1-A", "", 8000);
        // Fresh validated evidence at t0 is valid only until t0 + 500 ms.
        h.clock.advance(300);
        assertTrue(h.send(request(SESSION_A, "B1-A", 3, "renew", 8000, "", h.clock.now)));
        assertEquals("connected", h.core.state());
        assertEquals(1, h.radio.refreshCalls);
        h.core.onTick(); // issues next sample, no response yet
        int pendingIndex = h.radio.lastEvidenceIndex();
        assertTrue(pendingIndex >= 1);

        // At t0 + 500 the sample is expired; a fresh renew must not extend it.
        h.clock.advance(200);
        assertFalse(h.send(request(SESSION_A, "B1-A", 4, "renew", 8000, "", h.clock.now)));
        assertEquals("stopping", h.core.state());
        assertEquals("evidence_expired", h.core.reason());
        assertFalse(h.core.cleanupVerified());
        assertEquals(1, h.radio.count("cancel"));
        assertEquals("evidence_expired", h.radio.lastCancelReason);
        assertEquals(3, h.status().get("seq").getAsInt());
        assertEquals(1, h.radio.refreshCalls);
        assertNull(h.core.evidence().groupMember);

        // Status still answers while stopping but cannot revive or hide cleanup.
        assertTrue(h.send(request(SESSION_A, "B1-A", 4, "status", 8000, "", h.clock.now)));
        JsonObject st = h.status();
        assertEquals("stopping", st.get("state").getAsString());
        assertEquals("evidence_expired", st.get("reason").getAsString());
        assertFalse(st.get("cleanup_verified").getAsBoolean());
        assertEquals(4, st.get("seq").getAsInt());

        // Late callback for the pending generation is rejected.
        h.radio.deliverAt(pendingIndex, SESSION_A, sampleEvidence());
        assertEquals("stopping", h.core.state());
        assertNull(h.core.evidence().groupMember);
        h.radio.finishWithCallback(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "evidence_expired"));
        JsonObject done = h.status();
        assertEquals("error", done.get("state").getAsString());
        assertEquals("evidence_expired", done.get("reason").getAsString());
        assertTrue(done.get("cleanup_verified").getAsBoolean());

        // Stalled query with no response is bounded on tick alone (no command).
        Harness stall = new Harness();
        stall.startConnected(SESSION_A, "B1-A", "", 8000);
        stall.clock.advance(300);
        assertTrue(stall.send(request(SESSION_A, "B1-A", 3, "renew", 8000, "",
                stall.clock.now)));
        stall.core.onTick(); // issues second request at t0 + 300
        assertEquals(2, stall.radio.evidenceCallbacks.size());
        stall.clock.advance(200); // t0 + 500: previous sample aged out, no response
        stall.core.onTick();
        assertEquals("stopping", stall.core.state());
        assertEquals("evidence_expired", stall.core.reason());
        assertEquals("evidence_expired", stall.radio.lastCancelReason);
        assertEquals(1, stall.radio.count("cancel"));
    }

    @Test
    public void establishmentDeadlineBeforeFirstConnectedIsNotExtendedByRenew() throws Exception {
        Harness h = new Harness();
        h.prepareApprove(SESSION_A, "B1-A", "");
        assertTrue(h.send(request(SESSION_A, "B1-A", 2, "start", 8000, "", h.clock.now)));
        h.radio.active = true;
        h.core.onTick();
        assertEquals("starting", h.core.state());
        long baseline = h.clock.now;

        // Keep the independent 500 ms host heartbeat alive with renews every
        // 400 ms; no evidence arrives, and P2P membership is not required
        // during formation. Renewals must not extend the 30 s deadline.
        int seq = 3;
        for (int i = 0; i < 74; i++) {
            h.clock.advance(400);
            assertTrue("renew at " + (h.clock.now - baseline) + " ms",
                    h.send(request(SESSION_A, "B1-A", seq++, "renew", 8000, "", h.clock.now)));
            assertEquals("starting", h.core.state());
        }
        assertEquals(29600, h.clock.now - baseline);
        assertEquals(0, h.radio.count("cancel"));
        assertEquals(74, h.radio.refreshCalls);

        // At the bounded 30 s establishment deadline a fresh renew cannot extend it.
        h.clock.advance(400);
        assertFalse(h.send(request(SESSION_A, "B1-A", seq, "renew", 8000, "", h.clock.now)));
        assertEquals("stopping", h.core.state());
        assertEquals("evidence_timeout", h.core.reason());
        assertEquals("evidence_timeout", h.radio.lastCancelReason);
        assertEquals(1, h.radio.count("cancel"));
        assertEquals(seq - 1, h.status().get("seq").getAsInt());
        assertFalse(h.core.cleanupVerified());

        // Adapter outcome reports the session terminal, never connected.
        h.radio.finishWithCallback(verifiedOutcome(Role.B1_CREATE_TEMPORARY_GO_5GHZ,
                "cancelled", "evidence_timeout"));
        JsonObject done = h.status();
        assertEquals("error", done.get("state").getAsString());
        assertEquals("evidence_timeout", done.get("reason").getAsString());
        assertTrue(done.get("cleanup_verified").getAsBoolean());
    }

    @Test
    public void delayedStartAndRenewLeasesAreBoundedByIssuedPlusTtl() throws Exception {
        // Delayed start: heartbeat lease ends at issued_ms + 500, not receipt
        // now + 500 or ttl_ms.
        Harness h = new Harness();
        h.prepareApprove(SESSION_A, "B1-A", "");
        long t0 = h.clock.now;
        h.clock.advance(400);
        long startReceivedAt = h.clock.now;
        assertTrue(h.send(request(SESSION_A, "B1-A", 2, "start", 5000, "", t0)));
        assertEquals("starting", h.core.state());
        assertEquals(1, h.radio.count("start"));
        assertEquals(t0 + 500, h.radio.lastLease.expiresAtElapsedMs());
        assertEquals(100, h.radio.lastLease.expiresAtElapsedMs() - startReceivedAt);

        // Start command 500 ms old from issuance is rejected before activation,
        // even though ttl_ms=5000 is still fresh.
        Harness boundary = new Harness();
        boundary.prepareApprove(SESSION_A, "B1-A", "");
        long bt0 = boundary.clock.now;
        boundary.clock.advance(500);
        assertFalse(boundary.send(request(SESSION_A, "B1-A", 2, "start", 5000, "", bt0)));
        assertEquals("ready", boundary.core.state());
        assertEquals(1, boundary.status().get("seq").getAsInt());
        assertEquals(0, boundary.radio.count("start"));

        // Delayed renew extends only to issued_ms + 500, never now + 500/ttl.
        Harness renew = new Harness();
        renew.prepareApprove(SESSION_A, "B1-A", "");
        long rt0 = renew.clock.now;
        assertTrue(renew.send(request(SESSION_A, "B1-A", 2, "start", 8000, "", rt0)));
        renew.radio.active = true;
        renew.core.onTick();
        renew.radio.deliverAt(0, SESSION_A, sampleEvidence());
        assertEquals("connected", renew.core.state());
        assertEquals(rt0 + 500, renew.radio.lastLease.expiresAtElapsedMs());
        renew.clock.advance(300);
        long renewReceivedAt = renew.clock.now;
        // issued_ms is 200 ms old: command heartbeat = rt0+600, not now+500 or ttl.
        assertTrue(renew.send(request(SESSION_A, "B1-A", 3, "renew", 8000, "", rt0 + 100)));
        assertEquals("connected", renew.core.state());
        assertEquals(1, renew.radio.refreshCalls);
        assertEquals(300L, renew.radio.lastRefreshTtl);
        assertEquals(rt0 + 600, renew.radio.lastLease.expiresAtElapsedMs());
        assertEquals(300, renew.radio.lastLease.expiresAtElapsedMs() - renewReceivedAt);

        // Delayed renew whose issued+500 has already elapsed is refused.
        Harness renewBoundary = new Harness();
        renewBoundary.startConnected(SESSION_A, "B1-A", "", 8000);
        renewBoundary.clock.advance(300);
        assertFalse(renewBoundary.send(request(SESSION_A, "B1-A", 3, "renew", 8000, "",
                renewBoundary.clock.now - 500)));
        assertEquals("connected", renewBoundary.core.state());
        assertEquals(2, renewBoundary.status().get("seq").getAsInt());
        assertEquals(0, renewBoundary.radio.refreshCalls);
    }

    @Test
    public void directFileBridgeAliveRequiresApprovedConnectedFreshLeaseAndHeartbeat()
            throws Exception {
        Harness h = new Harness();
        h.startConnected(SESSION_A, "B1-A", "", 8000);
        assertTrue(h.core.directFileBridgeAlive(h.clock.now));
        assertTrue(h.send(request(SESSION_A, "B1-A", 3, "renew", 8000, "", h.clock.now)));
        assertTrue(h.core.directFileBridgeAlive(h.clock.now + 499L));
        assertFalse(h.core.directFileBridgeAlive(h.clock.now + 500L));
        h.core.onPause();
        assertFalse(h.core.directFileBridgeAlive(h.clock.now));
        assertFalse(h.core.directFileBridgeAlive(h.clock.now + 100L));

        Harness unapproved = new Harness();
        assertFalse(unapproved.core.directFileBridgeAlive(unapproved.clock.now));
        unapproved.prepareApprove(SESSION_A, "B1-A", "");
        assertFalse("approved but not connected", unapproved.core.directFileBridgeAlive(
                unapproved.clock.now));
    }
}
