using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using FastShare.WiFiDirect.Windows.Host;

namespace FastShare.WiFiDirect.Windows.Host.Tests
{
    public static class HostLifecycleTests
    {
        private static HostReply PollStatus(HostContext c, Func<HostReply, bool> predicate, int milliseconds = 5000)
        {
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(milliseconds);
            HostReply last = null;
            List<string> seen = new List<string>();
            while (DateTime.UtcNow < deadline)
            {
                last = H.Send(c, "status");
                string tag = last.State + "/" + last.Reason + "/" + last.CleanupVerified;
                if (seen.Count == 0 || seen[seen.Count - 1] != tag) seen.Add(tag);
                if (predicate(last)) return last;
                Thread.Sleep(10);
            }
            throw new TimeoutException("poll_status_timeout last=" + (last == null ? "null" : last.State + "/" + last.Reason) + " seen=" + string.Join(",", seen));
        }

        private static void AssertAllRequiredEvidenceNull(HostReply reply)
        {
            string[] fields = { "local_ip", "peer_ip", "interface_index", "tx_bytes", "rx_bytes", "frequency_mhz", "width_mhz", "tx_mbps", "rx_mbps", "group_member" };
            foreach (string field in fields) H.Equal(null, reply.Evidence[field], "ephemeral evidence null: " + field);
        }

        private static void AssertConnectedEvidence(HostReply reply, long interfaceIndex = 7, long tx = 1111, long rx = 2222, string route = "matched")
        {
            H.Equal(H.LocalIp, reply.Evidence["local_ip"], "local_ip evidence");
            H.Equal(H.PeerIp, reply.Evidence["peer_ip"], "peer_ip evidence");
            H.Equal(interfaceIndex, reply.Evidence["interface_index"], "interface_index evidence");
            H.Equal(tx, reply.Evidence["tx_bytes"], "tx_bytes evidence");
            H.Equal(rx, reply.Evidence["rx_bytes"], "rx_bytes evidence");
            H.Equal(null, reply.Evidence["frequency_mhz"], "frequency unknown null");
            H.Equal(null, reply.Evidence["width_mhz"], "width unknown null");
            H.Equal(null, reply.Evidence["tx_mbps"], "tx rate unknown null");
            H.Equal(null, reply.Evidence["rx_mbps"], "rx rate unknown null");
            H.Equal(true, reply.Evidence["group_member"], "group membership independently observed true");
            H.Equal(route, reply.Evidence["route_check"], "route check");
        }

        [HostTest]
        public static void StartIsNonblockingRenewWorksWhileStartingAndEvidenceUsesActualEndpoints()
        {
            HostContext c = H.NewContext("B1-A");
            TaskCompletionSource<IWiFiDirectConnection> connectTcs = new TaskCompletionSource<IWiFiDirectConnection>(TaskCreationOptions.RunContinuationsAsynchronously);
            c.Backend.ConnectHandler = (id, intent, ct) => connectTcs.Task;

            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            HostReply start = H.Send(c, "start", 2, ttlMs: 3000);
            H.Equal("starting", start.State, "start returns immediately");
            H.Equal("ok", start.Reason, "started reason");
            H.Equal(false, start.CleanupVerified, "starting not cleaned");
            H.Equal(1, c.Backend.ConnectCalls, "connect in flight");
            H.Equal(0, c.Topology.Calls, "no topology before connected");

            c.Clock.Advance(400);
            HostReply renew = H.Send(c, "renew", 3, ttlMs: 3000, includeApproval: false);
            H.Equal("starting", renew.State, "renew accepted while starting");
            H.Equal("ok", renew.Reason, "renewed reason");
            H.Equal(false, renew.CleanupVerified, "starting not cleaned after renew");
            AssertAllRequiredEvidenceNull(renew);
            H.Equal("not_checked", renew.Evidence["route_check"], "route not checked while starting");

            MockHostConnection connection = new MockHostConnection(H.PeerSecret);
            connectTcs.TrySetResult(connection);
            HostReply connected = PollStatus(c, r => r.State == "connected");
            H.Equal("ok", connected.Reason, "status reason");
            H.Equal(false, connected.CleanupVerified, "connected not cleaned");
            AssertConnectedEvidence(connected);
            H.Equal(1, c.Topology.Calls, "topology probe called once");
            H.Equal(H.LocalIp, c.Topology.LastLocalIp, "probe local endpoint");
            H.Equal(H.PeerIp, c.Topology.LastPeerIp, "probe peer endpoint");

            HostReply futureRenew = H.Send(c, "renew", H.NextSeq(c), ttlMs: 3000, issuedMs: c.Clock.TickNowMs + 1);
            H.Equal("error", futureRenew.State, "future renewal error");
            H.Equal("protocol_error", futureRenew.Reason, "future renewal reason");
            H.Equal(false, futureRenew.CleanupVerified, "active session unaffected by future renewal");
            AssertAllRequiredEvidenceNull(futureRenew);
            H.Equal(0, connection.DisposeCalls, "future renewal did not tear down active session");
            HostReply stillConnected = H.Send(c, "status");
            H.Equal("connected", stillConnected.State, "still connected after rejected future renewal");

            HostReply stop = H.Send(c, "stop");
            H.Equal("stopped", stop.State, "stop state");
            H.Equal("ok", stop.Reason, "stop reason");
            H.Equal(true, stop.CleanupVerified, "stop verified");
            AssertAllRequiredEvidenceNull(stop);
            H.Equal("not_checked", stop.Evidence["route_check"], "route not checked after stop");
            H.Equal(1, connection.DisposeCalls, "owned connection disposed");
            HostReply afterStop = H.Send(c, "status");
            H.Equal("stopped", afterStop.State, "status stopped");
            H.Equal("ok", afterStop.Reason, "status stopped reason");
            H.Equal(true, afterStop.CleanupVerified, "status stopped verified");
            AssertAllRequiredEvidenceNull(afterStop);
        }

        [HostTest]
        public static void StaleRenewTearsDownAndIsReported()
        {
            HostContext c = H.NewContext("B1-A");
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            long issued = c.Clock.TickNowMs;
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 2000, issuedMs: issued).State, "starting");
            HostReply connected = PollStatus(c, r => r.State == "connected");
            H.Equal(false, connected.CleanupVerified, "connected");
            MockHostConnection conn = c.Backend.Connections[0];
            c.Clock.Advance(1000);

            HostReply stale = H.Send(c, "renew", ttlMs: 2000, issuedMs: issued, includeApproval: false);
            H.Equal("error", stale.State, "stale renew error");
            H.Equal("timeout", stale.Reason, "stale lease reason");
            H.Equal(true, stale.CleanupVerified, "stale renew auto cleanup verified");
            AssertAllRequiredEvidenceNull(stale);
            H.Equal(1, conn.DisposeCalls, "stale renew disposed connection");
            HostReply status = H.Send(c, "status");
            H.Equal("error", status.State, "status after stale lease error");
            H.Equal("timeout", status.Reason, "status retains stale lease reason");
            H.Equal(true, status.CleanupVerified, "cleanup verified");
            HostReply stop = H.Send(c, "stop");
            H.Equal("stopped", stop.State, "stop after stale lease");
            H.Equal(true, stop.CleanupVerified, "stop verified");
            H.Equal("ok", stop.Reason, "stop reason");
        }

        [HostTest]
        public static void LeaseExpiryAndFreshRenewalAreAutomaticAndBounded()
        {
            HostContext expireCase = H.NewContext("B1-A");
            H.Equal("ready", H.Send(expireCase, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(expireCase, "start", 2, ttlMs: 2000).State, "starting");
            PollStatus(expireCase, r => r.State == "connected");
            MockHostConnection expiredConn = expireCase.Backend.Connections[0];
            expireCase.Clock.Advance(2000);
            HostReply expired = PollStatus(expireCase, r => r.State == "error" && r.CleanupVerified);
            H.Equal("timeout", expired.Reason, "automatic lease expiry reason");
            H.Equal(1, expiredConn.DisposeCalls, "lease expiry disposed connection");

            HostContext renewCase = H.NewContext("B1-A");
            H.Equal("ready", H.Send(renewCase, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(renewCase, "start", 2, ttlMs: 2000).State, "starting");
            PollStatus(renewCase, r => r.State == "connected");
            MockHostConnection renewedConn = renewCase.Backend.Connections[0];
            // Renew inside the 500 ms active heartbeat window and across the
            // original lease deadline; each accepted renew extends the lease.
            for (int i = 0; i < 5; i++)
            {
                renewCase.Clock.Advance(400);
                HostReply renew = H.Send(renewCase, "renew", ttlMs: 3000, includeApproval: false);
                H.Equal("connected", renew.State, "renew while connected");
                H.Equal("ok", renew.Reason, "renewed reason");
                H.Equal(false, renew.CleanupVerified, "renewed connected not cleaned");
                AssertConnectedEvidence(renew);
            }
            H.Equal(0, renewedConn.DisposeCalls, "old expiry ignored after valid renewals");
            HostReply still = H.Send(renewCase, "status");
            H.Equal("connected", still.State, "still connected after renewals past old deadline");
            H.Equal("ok", still.Reason, "status still ok");

            renewCase.Clock.Advance(600); // beyond 500 ms from last accepted renew
            HostReply final = PollStatus(renewCase, r => r.State == "error" && r.CleanupVerified);
            H.Equal("timeout", final.Reason, "active heartbeat expiry reason");
            H.Equal(1, renewedConn.DisposeCalls, "heartbeat expiry disposed connection");
        }

        [HostTest]
        public static async Task StopWhileStartingIsIdempotentBoundedAndDisposesLateResult()
        {
            HostContext c = H.NewContext("B1-A");
            TaskCompletionSource<IWiFiDirectConnection> connectTcs = new TaskCompletionSource<IWiFiDirectConnection>(TaskCreationOptions.RunContinuationsAsynchronously);
            c.Backend.ConnectHandler = (id, intent, ct) => connectTcs.Task;
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2).State, "starting");
            HostReply stop1 = H.Send(c, "stop", 3);
            H.Equal("stopped", stop1.State, "stop while starting");
            H.Equal("ok", stop1.Reason, "stop reason");
            H.Equal(true, stop1.CleanupVerified, "stop verified");
            AssertAllRequiredEvidenceNull(stop1);
            HostReply stop2 = H.Send(c, "stop", 4);
            H.Equal("stopped", stop2.State, "second stop idempotent");
            H.Equal("ok", stop2.Reason, "second stop reason");
            H.Equal(true, stop2.CleanupVerified, "second stop verified");
            HostReply stoppedStatus = H.Send(c, "status", 5);
            H.Equal("stopped", stoppedStatus.State, "status after stop");
            H.Equal(true, stoppedStatus.CleanupVerified, "status cleanup verified");

            MockHostConnection late = new MockHostConnection(H.PeerSecret);
            connectTcs.TrySetResult(late);
            await H.AwaitUntil(() => late.DisposeCalls == 1, "late connection result disposed after stop").ConfigureAwait(false);
            HostReply afterLate = H.Send(c, "status", 6);
            H.Equal("stopped", afterLate.State, "late connection cannot reactivate stopped session");
            H.Equal("ok", afterLate.Reason, "late callback ignored reason");
        }

        [HostTest]
        public static void BoundedStopTimeoutReturnsStoppingThenRetryReachesStopped()
        {
            HostContext c = H.NewContext("B1-A", new HostOptions { StopTimeoutMs = 100 });
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 5000).State, "starting");
            PollStatus(c, r => r.State == "connected");
            MockHostConnection conn = c.Backend.Connections[0];
            conn.HoldDispose = new ManualResetEventSlim(false);

            HostReply stop = H.Send(c, "stop");
            try
            {
                H.Equal("stopping", stop.State, "bounded stop timeout state");
                H.Equal("cleanup_unverified", stop.Reason, "bounded stop timeout reason");
                H.Equal(false, stop.CleanupVerified, "timed out stop not verified");
                H.True(conn.DisposeStarted, "teardown attempted bounded stop");
                AssertAllRequiredEvidenceNull(stop);
            }
            finally
            {
                conn.HoldDispose.Set();
            }
            HostReply final = PollStatus(c, r => r.State == "stopped" && r.CleanupVerified);
            H.Equal("ok", final.Reason, "status after delayed cleanup");
            H.Equal(1, conn.DisposeCalls, "delayed cleanup completed once");
            HostReply repeated = H.Send(c, "stop");
            H.Equal("stopped", repeated.State, "repeated stop after completed cleanup");
            H.Equal(true, repeated.CleanupVerified, "repeated stop verified");
        }

        [HostTest]
        public static void CleanupFailureIsReportedAndBlocksNewSession()
        {
            HostContext c = H.NewContext("B1-A");
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 5000).State, "starting");
            PollStatus(c, r => r.State == "connected");
            MockHostConnection conn = c.Backend.Connections[0];
            conn.DisposeThrows = true;

            HostReply stop = H.Send(c, "stop");
            H.Equal("error", stop.State, "cleanup failure error state");
            H.Equal("cleanup_failed", stop.Reason, "cleanup failure reason");
            H.Equal(false, stop.CleanupVerified, "cleanup failure not verified");
            H.Equal(1, conn.DisposeCalls, "dispose attempted once");
            H.Equal("error", H.Send(c, "status").State, "status cleanup failure");
            H.Equal("cleanup_failed", H.Send(c, "stop").Reason, "repeated stop reports cleanup failure");
            HostReply newSession = H.Send(c, "status", 1, session: H.SessionB);
            H.Equal("error", newSession.State, "new session blocked while cleanup unverified");
            H.Equal("session_mismatch", newSession.Reason, "blocked new session reason");
            H.Equal(false, newSession.CleanupVerified, "cleanup still unverified");
        }

        [HostTest]
        public static void B2RefusesBadIncomingPeersAndTearsDownOnExtraRequestOrAbort()
        {
            List<KeyValuePair<string, IncomingPeerRequest>> bad = new List<KeyValuePair<string, IncomingPeerRequest>>
            {
                new KeyValuePair<string, IncomingPeerRequest>("peer_invalid", new IncomingPeerRequest(H.OtherPeerSecret, true, true)),
                new KeyValuePair<string, IncomingPeerRequest>("peer_invalid", new IncomingPeerRequest(H.PeerSecret, true, false)),
                new KeyValuePair<string, IncomingPeerRequest>("peer_invalid", new IncomingPeerRequest(H.PeerSecret, false, true))
            };
            foreach (KeyValuePair<string, IncomingPeerRequest> item in bad)
            {
                HostContext c = H.NewContext("B1-D");
                H.Equal("ready", H.Send(c, "prepare", 1).State, "B1-D prepared");
                HostReply start = H.Send(c, "start", 2, ttlMs: 4000);
                H.Equal("starting", start.State, "B1-D starting");
                H.Equal(1, c.Backend.StartGroupCalls, "group owner started once");
                H.Equal(0, c.Backend.ConnectCalls, "no client connect in B1-D");
                MockHostGroupOwner group = c.Backend.Groups[0];
                group.Deliver(item.Value);
                HostReply failed = PollStatus(c, r => r.State == "error" && r.CleanupVerified);
                H.Equal(item.Key, failed.Reason, "B2 peer refusal reason " + item.Key);
                H.Equal(1, group.RejectCalls, "bad request rejected " + item.Key);
                H.Equal(0, group.AcceptCalls, "bad request never accepted " + item.Key);
                H.Equal(1, group.DisposeCalls, "group disposed " + item.Key);
                AssertAllRequiredEvidenceNull(failed);
            }

            HostContext extra = H.NewContext("B1-D");
            H.Equal("ready", H.Send(extra, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(extra, "start", 2, ttlMs: 4000).State, "starting");
            MockHostGroupOwner extraGroup = extra.Backend.Groups[0];
            extraGroup.Deliver(new IncomingPeerRequest(H.PeerSecret, true, true));
            HostReply connected = PollStatus(extra, r => r.State == "connected");
            H.Equal(1, extraGroup.AcceptCalls, "approved request accepted");
            H.Equal(15, extraGroup.LastAcceptedIntent, "B1-D GO intent 15");
            H.Equal(false, connected.CleanupVerified, "connected not cleaned");
            AssertConnectedEvidence(connected);
            H.Equal(1, extra.Topology.Calls, "topology probed for B2 evidence");
            H.Equal(1, extra.Backend.InspectCalls, "B1-D prepare inspected prepaired peer once; start uses autonomous GO path");

            MockHostConnection acceptedConn = (MockHostConnection)extraGroup.AcceptConnection;
            extraGroup.Deliver(new IncomingPeerRequest(H.PeerSecret, true, true));
            HostReply ambiguous = PollStatus(extra, r => r.State == "error" && r.CleanupVerified);
            H.Equal("peer_invalid", ambiguous.Reason, "extra incoming request fails closed");
            H.Equal(1, extraGroup.DisposeCalls, "group disposed after extra request");
            H.Equal(1, acceptedConn.DisposeCalls, "connection disposed after extra request");

            HostContext abort = H.NewContext("B1-D");
            H.Equal("ready", H.Send(abort, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(abort, "start", 2, ttlMs: 4000).State, "starting");
            MockHostGroupOwner abortGroup = abort.Backend.Groups[0];
            abortGroup.Status = GroupOwnerAdvertisingStatus.Aborted;
            abortGroup.RaiseNotice(GroupOwnerNotice.AdvertisingAborted);
            HostReply aborted = PollStatus(abort, r => r.State == "error" && r.CleanupVerified);
            H.Equal("not_ready", aborted.Reason, "advertising abort fails closed");
            H.Equal(1, abortGroup.DisposeCalls, "advertising aborted group disposed");
            H.Equal(0, abortGroup.AcceptCalls, "nothing accepted after abort");
        }

        [HostTest]
        public static void TopologyFailuresFailClosedBeforeAnyConnectedReply()
        {
            HostContext interfaceCase = H.NewContext("B1-A");
            H.Equal("ready", H.Send(interfaceCase, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(interfaceCase, "start", 2, ttlMs: 4000).State, "starting");
            PollStatus(interfaceCase, r => r.State == "connected");
            MockHostConnection interfaceConn = interfaceCase.Backend.Connections[0];
            interfaceCase.Topology.Result = new TopologyProbeResult { Success = false, Code = "interface_not_found", RouteCheck = "not_checked" };
            HostReply interfaceReply = H.Send(interfaceCase, "status");
            H.Equal("error", interfaceReply.State, "interface failure error");
            H.Equal("not_ready", interfaceReply.Reason, "interface failure reason");
            H.Equal(true, interfaceReply.CleanupVerified, "interface failure cleaned");
            H.Equal(1, interfaceConn.DisposeCalls, "interface failure disposed owned connection");
            AssertAllRequiredEvidenceNull(interfaceReply);
            H.Equal("stopped", H.Send(interfaceCase, "stop").State, "stop after interface failure");

            HostContext routeCase = H.NewContext("B1-A");
            H.Equal("ready", H.Send(routeCase, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(routeCase, "start", 2, ttlMs: 4000).State, "starting");
            PollStatus(routeCase, r => r.State == "connected");
            MockHostConnection routeConn = routeCase.Backend.Connections[0];
            routeCase.Topology.Result = new TopologyProbeResult { Success = false, Code = "route_mismatch", InterfaceIndex = 7, TxBytes = 1, RxBytes = 2, RouteCheck = "mismatch" };
            HostReply routeReply = H.Send(routeCase, "status");
            H.Equal("error", routeReply.State, "route mismatch error");
            H.Equal("not_ready", routeReply.Reason, "route mismatch reason");
            H.Equal(true, routeReply.CleanupVerified, "route mismatch cleaned");
            H.Equal(1, routeConn.DisposeCalls, "route mismatch disposed connection");
            AssertAllRequiredEvidenceNull(routeReply);

            // Route lookup unavailable before the first connected reply: never emit connected.
            HostContext routeUnavailable = H.NewContext("B1-A");
            H.Equal("ready", H.Send(routeUnavailable, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(routeUnavailable, "start", 2, ttlMs: 4000).State, "starting");
            routeUnavailable.Topology.Result = new TopologyProbeResult { Success = true, Code = "matched", InterfaceIndex = 9, TxBytes = 10, RxBytes = 20, RouteCheck = "unavailable" };
            HostReply unavailableReply = H.Send(routeUnavailable, "status");
            H.Equal("error", unavailableReply.State, "unavailable route cannot become connected");
            H.Equal("not_ready", unavailableReply.Reason, "unavailable route fixed reason");
            H.Equal(true, unavailableReply.CleanupVerified, "unavailable route scoped teardown verified");
            H.Equal(1, routeUnavailable.Backend.Connections[0].DisposeCalls, "unavailable route disposed owned connection");
            AssertAllRequiredEvidenceNull(unavailableReply);
            HostReply afterUnavailable = H.Send(routeUnavailable, "status");
            H.Equal("error", afterUnavailable.State, "unavailable route remains failed");
            H.Equal("not_ready", afterUnavailable.Reason, "unavailable route failure stays visible");
            H.Equal(true, afterUnavailable.CleanupVerified, "unavailable route cleanup still verified");
            H.Equal(1, routeUnavailable.Backend.Connections[0].DisposeCalls, "scoped teardown not repeated");
            H.Equal("stopped", H.Send(routeUnavailable, "stop").State, "stop after route unavailable");

            // Missing counters before any connected reply: never emit connected.
            HostContext countersMissing = H.NewContext("B1-A");
            H.Equal("ready", H.Send(countersMissing, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(countersMissing, "start", 2, ttlMs: 4000).State, "starting");
            countersMissing.Topology.Result = new TopologyProbeResult { Success = true, Code = "matched", InterfaceIndex = 9, TxBytes = null, RxBytes = 20, RouteCheck = "matched" };
            HostReply missingReply = H.Send(countersMissing, "status");
            H.Equal("error", missingReply.State, "missing counters cannot become connected");
            H.Equal("not_ready", missingReply.Reason, "missing counters fixed reason");
            H.Equal(true, missingReply.CleanupVerified, "missing counters scoped teardown verified");
            H.Equal(1, countersMissing.Backend.Connections[0].DisposeCalls, "missing counters disposed owned connection");
            AssertAllRequiredEvidenceNull(missingReply);
        }

        [HostTest]
        public static void LostRouteAfterPriorConnectedFailsClosedWithScopedTeardown()
        {
            HostContext c = H.NewContext("B1-A");
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 4000).State, "starting");
            HostReply firstConnected = PollStatus(c, r => r.State == "connected");
            AssertConnectedEvidence(firstConnected);
            H.Equal(true, firstConnected.Evidence["group_member"], "group_member true only after independent membership observation");
            H.Equal(1, c.MembershipProbe.Calls, "membership probe called once for first connected reply");
            H.Equal(H.PeerSecret, c.MembershipProbe.LastQuery.SelectedPeer, "membership probe bound to exact selected peer");
            MockHostConnection conn = c.Backend.Connections[0];
            int probeCallsBeforeLoss = c.Topology.Calls;

            // Previously connected and matched; now GetBestRoute2 is no longer available.
            c.Topology.Result = new TopologyProbeResult { Success = true, Code = "matched", InterfaceIndex = 7, TxBytes = 1111, RxBytes = 2222, RouteCheck = "unavailable" };
            HostReply lost = H.Send(c, "status");
            H.Equal("error", lost.State, "lost route after prior connected fails closed");
            H.Equal("not_ready", lost.Reason, "lost route fixed reason");
            H.Equal(true, lost.CleanupVerified, "lost route scoped teardown verified");
            AssertAllRequiredEvidenceNull(lost);
            H.Equal(1, conn.DisposeCalls, "lost route disposed owned connection once");
            H.True(c.Topology.Calls > probeCallsBeforeLoss, "lost route was probed again after prior connected");

            HostReply after = H.Send(c, "status");
            H.Equal("error", after.State, "session stays failed after lost route");
            H.Equal("not_ready", after.Reason, "lost route failure retained");
            H.Equal(true, after.CleanupVerified, "lost route cleanup verified");
            AssertAllRequiredEvidenceNull(after);
            H.Equal(1, conn.DisposeCalls, "lost route teardown scoped and not repeated");
            HostReply stop = H.Send(c, "stop");
            H.Equal("stopped", stop.State, "explicit stop acknowledges verified lost-route cleanup");
            H.Equal("ok", stop.Reason, "lost-route stop reason");
            H.Equal(true, stop.CleanupVerified, "lost-route stop verified");
            H.Equal(1, conn.DisposeCalls, "lost-route stop issued no duplicate disposal");
        }

        [HostTest]
        public static void ThrownTopologyProbeAfterConnectedFailsClosedOnRenew()
        {
            HostContext c = H.NewContext("B1-A");
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 3000).State, "starting");
            HostReply connected = PollStatus(c, r => r.State == "connected");
            AssertConnectedEvidence(connected);
            MockHostConnection conn = c.Backend.Connections[0];
            c.Topology.ThrowOnObserve = new InvalidOperationException("mock topology probe failure");

            c.Clock.Advance(400);
            HostReply renew = H.Send(c, "renew", ttlMs: 3000, includeApproval: false);
            H.Equal("error", renew.State, "thrown probe during renew fails closed");
            H.Equal("not_ready", renew.Reason, "thrown probe fixed reason");
            H.Equal(true, renew.CleanupVerified, "thrown probe scoped teardown verified");
            AssertAllRequiredEvidenceNull(renew);
            H.Equal(1, conn.DisposeCalls, "thrown probe disposed owned connection once");
            HostReply after = H.Send(c, "status");
            H.Equal("error", after.State, "thrown probe session stays failed");
            H.Equal("not_ready", after.Reason, "thrown probe failure retained");
            H.Equal(true, after.CleanupVerified, "thrown probe cleanup verified");
            H.Equal(1, conn.DisposeCalls, "thrown probe teardown not repeated");
        }

        [HostTest]
        public static void MissingCountersAfterConnectedFailClosedForEitherDirectionAndZeroIsKnown()
        {
            ulong?[] txCases = { null, 1111UL, null };
            ulong?[] rxCases = { 2222UL, null, null };
            for (int i = 0; i < txCases.Length; i++)
            {
                HostContext c = H.NewContext("B1-A");
                H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
                H.Equal("starting", H.Send(c, "start", 2, ttlMs: 4000).State, "starting");
                AssertConnectedEvidence(PollStatus(c, r => r.State == "connected"));
                MockHostConnection conn = c.Backend.Connections[0];
                c.Topology.Result = new TopologyProbeResult
                {
                    Success = true,
                    Code = "matched",
                    InterfaceIndex = 7,
                    TxBytes = txCases[i],
                    RxBytes = rxCases[i],
                    RouteCheck = "matched"
                };
                HostReply failed = H.Send(c, "status");
                H.Equal("error", failed.State, "missing counters case " + i + " fails closed");
                H.Equal("not_ready", failed.Reason, "missing counters case " + i + " fixed reason");
                H.Equal(true, failed.CleanupVerified, "missing counters case " + i + " scoped teardown verified");
                AssertAllRequiredEvidenceNull(failed);
                H.Equal(1, conn.DisposeCalls, "missing counters case " + i + " disposed owned connection once");
                HostReply after = H.Send(c, "status");
                H.Equal("error", after.State, "missing counters case " + i + " stays failed");
                H.Equal(true, after.CleanupVerified, "missing counters case " + i + " cleanup verified");
                AssertAllRequiredEvidenceNull(after);
            }

            // Zero is a known counter value and is accepted with a matched route, unique
            // active interface, known counters and independent current membership evidence.
            HostContext zero = H.NewContext("B1-A");
            zero.Topology.Result = new TopologyProbeResult { Success = true, Code = "matched", InterfaceIndex = 11, TxBytes = 0, RxBytes = 500, RouteCheck = "matched" };
            H.Equal("ready", H.Send(zero, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(zero, "start", 2, ttlMs: 4000).State, "starting");
            HostReply connected = H.Send(zero, "status");
            H.Equal("connected", connected.State, "known zero tx counter accepted");
            H.Equal("ok", connected.Reason, "zero-counter status reason");
            H.Equal(0L, connected.Evidence["tx_bytes"], "zero tx counter reported as known zero");
            H.Equal(500L, connected.Evidence["rx_bytes"], "known rx counter reported");
            H.Equal(11L, connected.Evidence["interface_index"], "matched interface index");
            H.Equal("matched", connected.Evidence["route_check"], "matched route reported");
            H.Equal(true, connected.Evidence["group_member"], "group_member true from independent membership probe, never inferred from endpoints/interface/route");
            H.Equal("stopped", H.Send(zero, "stop").State, "zero-counter case stopped");
        }

        [HostTest]
        public static void StopAfterAutomaticExpiryStillReportsVerifiedStopWhenCleanupSucceeded()
        {
            HostContext c = H.NewContext("B1-A");
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 2000).State, "starting");
            PollStatus(c, r => r.State == "connected");
            MockHostConnection conn = c.Backend.Connections[0];
            c.Clock.Advance(2000); // library lease timer starts automatic teardown
            HostReply stop = H.Send(c, "stop");
            H.Equal("stopped", stop.State, "explicit stop acknowledges verified automatic cleanup");
            H.Equal("ok", stop.Reason, "verified stop reason");
            H.Equal(true, stop.CleanupVerified, "verified stop cleanup_verified");
            H.Equal(1, conn.DisposeCalls, "owned connection disposed once");
            HostReply status = H.Send(c, "status");
            H.Equal("stopped", status.State, "status after acknowledged stop");
            H.Equal("ok", status.Reason, "status ok after acknowledged stop");
            H.Equal(true, status.CleanupVerified, "status cleanup verified");
        }

        [HostTest]
        public static async Task HostLoopReadsOnlyStdinRepliesOncePerLineAndCleansOnEof()
        {
            HostContext idle = H.NewContext("B1-A");
            using (StringReader emptyIn = new StringReader(""))
            using (StringWriter emptyOut = new StringWriter())
            {
                DirectBridgeHostLoop.Run(emptyIn, emptyOut, idle.Engine);
                H.Equal("", emptyOut.ToString(), "no stdout without requests");
                H.Equal(0, idle.Backend.InspectCalls + idle.Backend.ConnectCalls + idle.Backend.StartGroupCalls, "no automatic startup action");
            }

            HostContext prepared = H.NewContext("B1-A");
            string prepareLine = H.Request(prepared.Clock, prepared.Session, prepared.Config, 1, "prepare", prepared.Peer);
            using (StringReader input = new StringReader(prepareLine + "\n"))
            using (StringWriter output = new StringWriter())
            {
                DirectBridgeHostLoop.Run(input, output, prepared.Engine);
                string raw = output.ToString();
                H.Equal(1, CountLines(raw), "exactly one reply line for one request");
                HostReply reply = H.ParseReply(raw.TrimEnd('\n'));
                H.Equal("ready", reply.State, "prepare reply through host loop");
                H.Equal(1, prepared.Backend.InspectCalls, "prepare inspected once");
                H.Equal(0, prepared.Backend.ConnectCalls + prepared.Backend.StartGroupCalls, "EOF cleanup did not activate anything");
            }

            HostContext active = H.NewContext("B1-A");
            TaskCompletionSource<IWiFiDirectConnection> connectTcs = new TaskCompletionSource<IWiFiDirectConnection>(TaskCreationOptions.RunContinuationsAsynchronously);
            active.Backend.ConnectHandler = (id, intent, ct) => connectTcs.Task;
            string lines = H.Request(active.Clock, active.Session, active.Config, 1, "prepare", active.Peer) + "\n"
                + H.Request(active.Clock, active.Session, active.Config, 2, "start", active.Peer) + "\n";
            using (StringReader input = new StringReader(lines))
            using (StringWriter output = new StringWriter())
            {
                DirectBridgeHostLoop.Run(input, output, active.Engine);
                string raw = output.ToString();
                H.Equal(2, CountLines(raw), "no stdout cleanup line on EOF");
                string[] replyLines = raw.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
                H.Equal("ready", H.ParseReply(replyLines[0]).State, "first reply ready");
                H.Equal("starting", H.ParseReply(replyLines[1]).State, "second reply starting");
                H.Equal(2, active.Backend.InspectCalls, "prepare + start inspected");
                H.Equal(1, active.Backend.ConnectCalls, "start connected once");
            }
            MockHostConnection late = new MockHostConnection(H.PeerSecret);
            connectTcs.TrySetResult(late);
            await H.AwaitUntil(() => late.DisposeCalls == 1, "EOF cleanup leaves cancellation and disposes late result").ConfigureAwait(false);
        }

        private static int CountLines(string text)
        {
            int count = 0;
            using (StringReader reader = new StringReader(text))
            {
                while (reader.ReadLine() != null) count++;
            }
            return count;
        }

        [HostTest]
        public static void StartRechecksPairingAndReportsAsynchronousCoreFailure()
        {
            HostContext c = H.NewContext("B1-A");
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepare saw paired peer");
            c.Backend.Inspection = new PeerInspection(H.PeerSecret, true, false);
            long startSeq = H.NextSeq(c);
            HostReply start = H.Send(c, "start", startSeq, ttlMs: 4000);
            H.Equal("starting", start.State, "start reply is nonblocking starting");
            HostReply failed = PollStatus(c, r => r.State == "error" && r.CleanupVerified);
            H.Equal("peer_invalid", failed.Reason, "core start refusal mapped to fixed reason");
            H.Equal(0, c.Backend.ConnectCalls, "start refused before connect");
            H.Equal("stopped", H.Send(c, "stop").State, "stop after async failure");
            H.Equal(true, H.Send(c, "status").CleanupVerified, "status after stop verified");
        }
    }
}
