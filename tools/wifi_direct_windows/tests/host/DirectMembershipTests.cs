using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using FastShare.WiFiDirect.Windows;
using FastShare.WiFiDirect.Windows.Host;

namespace FastShare.WiFiDirect.Windows.Host.Tests
{
    public static class DirectMembershipTests
    {
        private static HostReply PollStatus(HostContext c, Func<HostReply, bool> predicate, int milliseconds = 5000)
        {
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(milliseconds);
            HostReply last = null;
            while (DateTime.UtcNow < deadline)
            {
                last = H.Send(c, "status");
                if (predicate(last)) return last;
                Thread.Sleep(10);
            }
            throw new TimeoutException("poll_status_timeout last=" + (last == null ? "null" : last.State + "/" + last.Reason));
        }

        private static void AssertConnectedMembership(HostReply reply)
        {
            H.Equal(true, reply.Evidence["group_member"], "connected group_member true");
            H.Equal("matched", reply.Evidence["route_check"], "connected route matched");
            H.Equal(H.LocalIp, reply.Evidence["local_ip"], "connected local ip");
            H.Equal(H.PeerIp, reply.Evidence["peer_ip"], "connected peer ip");
            H.Equal(7L, reply.Evidence["interface_index"], "connected interface index");
        }

        private static void AssertEvidenceNull(HostReply reply)
        {
            string[] fields = { "local_ip", "peer_ip", "interface_index", "tx_bytes", "rx_bytes", "frequency_mhz", "width_mhz", "tx_mbps", "rx_mbps", "group_member" };
            foreach (string field in fields) H.Equal(null, reply.Evidence[field], "ephemeral evidence null: " + field);
            H.Equal("not_checked", reply.Evidence["route_check"], "route not checked");
        }

        private static DirectPeerWatcherSnapshot GoodWatcher()
        {
            return new DirectPeerWatcherSnapshot
            {
                Started = true,
                Ready = true,
                Revoked = false,
                ExactPeerPresent = true,
                ExactPeerPaired = true,
                ExactPeerConnected = true,
                PostStartTransition = true
            };
        }

        private static DirectMembershipQuery Query(DiagnosticRole role, DirectPeerWatcherSnapshot watcher, bool? live)
        {
            return new DirectMembershipQuery
            {
                SelectedPeer = H.PeerSecret,
                LocalIp = H.LocalIp,
                PeerIp = H.PeerIp,
                InterfaceIndex = 7,
                Role = role,
                PeerWatcher = watcher,
                LiveDeviceConnected = live
            };
        }

        [HostTest]
        public static void MissingOrUnavailableMembershipProbeFailsClosedBeforeConnected()
        {
            HostContext missing = H.NewContext("B1-A", omitMembershipProbe: true);
            H.Equal("ready", H.Send(missing, "prepare", 1).State, "prepared without membership probe");
            H.Equal("starting", H.Send(missing, "start", 2, ttlMs: 4000).State, "starting");
            HostReply failed = PollStatus(missing, r => r.State == "error" && r.CleanupVerified);
            H.Equal("not_ready", failed.Reason, "missing membership probe maps to not_ready");
            AssertEvidenceNull(failed);
            H.Equal(1, missing.Backend.Connections[0].DisposeCalls, "missing membership probe tears down owned connection");

            HostContext unavailable = H.NewContext("B1-A", membership: new MockDirectMembershipProbe { Member = false, Code = "membership_unavailable" });
            H.Equal("ready", H.Send(unavailable, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(unavailable, "start", 2, ttlMs: 4000).State, "starting");
            HostReply unavailableReply = PollStatus(unavailable, r => r.State == "error" && r.CleanupVerified);
            H.Equal("not_ready", unavailableReply.Reason, "unavailable membership fails closed");
            AssertEvidenceNull(unavailableReply);
            H.Equal(1, unavailable.Backend.Connections[0].DisposeCalls, "unavailable membership disposed connection");
            H.Equal(1, unavailable.MembershipProbe.Calls, "unavailable membership was probed");
            H.Equal("stopped", H.Send(unavailable, "stop").State, "stop after membership failure");

            HostContext thrown = H.NewContext("B1-A", membership: new MockDirectMembershipProbe { Throw = true });
            H.Equal("ready", H.Send(thrown, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(thrown, "start", 2, ttlMs: 4000).State, "starting");
            HostReply thrownReply = PollStatus(thrown, r => r.State == "error" && r.CleanupVerified);
            H.Equal("not_ready", thrownReply.Reason, "thrown membership fails closed");
            AssertEvidenceNull(thrownReply);
            H.Equal(1, thrown.Backend.Connections[0].DisposeCalls, "thrown membership disposed connection");

            HostContext nullReply = H.NewContext("B1-A", membership: new MockDirectMembershipProbe { ReturnNull = true });
            H.Equal("ready", H.Send(nullReply, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(nullReply, "start", 2, ttlMs: 4000).State, "starting");
            HostReply nullResponse = PollStatus(nullReply, r => r.State == "error" && r.CleanupVerified);
            H.Equal("not_ready", nullResponse.Reason, "null membership fails closed");
            AssertEvidenceNull(nullResponse);

            HostContext notMember = H.NewContext("B1-A", membership: new MockDirectMembershipProbe { Member = false, Code = "membership_not_member" });
            H.Equal("ready", H.Send(notMember, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(notMember, "start", 2, ttlMs: 4000).State, "starting");
            HostReply notMemberReply = PollStatus(notMember, r => r.State == "error" && r.CleanupVerified);
            H.Equal("not_ready", notMemberReply.Reason, "not_member fails closed");
            AssertEvidenceNull(notMemberReply);
            H.Equal(1, notMember.Backend.Connections[0].DisposeCalls, "not_member disposed connection");

            string[] wrongModes = { "membership_wrong_mode", "membership_mode_ambiguous", "membership_not_direct", "membership_no_post_start_transition", "membership_watcher_lost" };
            foreach (string code in wrongModes)
            {
                HostContext wrongMode = H.NewContext("B1-A", membership: new MockDirectMembershipProbe { Member = false, Code = code });
                H.Equal("ready", H.Send(wrongMode, "prepare", 1).State, "prepared " + code);
                H.Equal("starting", H.Send(wrongMode, "start", 2, ttlMs: 4000).State, "starting " + code);
                HostReply wrongReply = PollStatus(wrongMode, r => r.State == "error" && r.CleanupVerified);
                H.Equal("not_ready", wrongReply.Reason, "failure code maps closed: " + code);
                AssertEvidenceNull(wrongReply);
                H.Equal(1, wrongMode.Backend.Connections[0].DisposeCalls, "failure disposed connection: " + code);
            }
        }

        [HostTest]
        public static void MembershipMustEchoExactSelectedPeerEndpointsInterfaceAndRole()
        {
            Func<DirectMembershipQuery, DirectMembershipObservation>[] mismatches =
            {
                q => new DirectMembershipObservation { Member = true, Code = "member", SelectedPeer = H.OtherPeerSecret, LocalIp = q.LocalIp, PeerIp = q.PeerIp, InterfaceIndex = q.InterfaceIndex },
                q => new DirectMembershipObservation { Member = true, Code = "member", SelectedPeer = q.SelectedPeer, LocalIp = "10.254.77.99", PeerIp = q.PeerIp, InterfaceIndex = q.InterfaceIndex },
                q => new DirectMembershipObservation { Member = true, Code = "member", SelectedPeer = q.SelectedPeer, LocalIp = q.LocalIp, PeerIp = "10.254.77.100", InterfaceIndex = q.InterfaceIndex },
                q => new DirectMembershipObservation { Member = true, Code = "member", SelectedPeer = q.SelectedPeer, LocalIp = q.LocalIp, PeerIp = q.PeerIp, InterfaceIndex = 8 },
                q => new DirectMembershipObservation { Member = true, Code = "member", SelectedPeer = q.SelectedPeer, LocalIp = q.LocalIp, PeerIp = q.PeerIp, InterfaceIndex = null },
                q => new DirectMembershipObservation { Member = true, Code = "other", SelectedPeer = q.SelectedPeer, LocalIp = q.LocalIp, PeerIp = q.PeerIp, InterfaceIndex = q.InterfaceIndex },
                q => null
            };
            for (int i = 0; i < mismatches.Length; i++)
            {
                MockDirectMembershipProbe probe = new MockDirectMembershipProbe();
                probe.Handler = mismatches[i];
                HostContext c = H.NewContext("B1-A", membership: probe);
                H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared case " + i);
                H.Equal("starting", H.Send(c, "start", 2, ttlMs: 4000).State, "starting case " + i);
                HostReply failed = PollStatus(c, r => r.State == "error" && r.CleanupVerified);
                H.Equal("not_ready", failed.Reason, "membership binding mismatch fails closed case " + i);
                AssertEvidenceNull(failed);
                H.Equal(1, c.Backend.Connections[0].DisposeCalls, "membership mismatch disposed connection case " + i);
                H.Equal(1, probe.Calls, "membership probe called once case " + i);
                H.Equal(H.PeerSecret, probe.LastQuery.SelectedPeer, "exact selected peer supplied case " + i);
                H.Equal(H.LocalIp, probe.LastQuery.LocalIp, "local endpoint supplied case " + i);
                H.Equal(H.PeerIp, probe.LastQuery.PeerIp, "peer endpoint supplied case " + i);
                H.Equal(7, probe.LastQuery.InterfaceIndex, "matched interface supplied case " + i);
                H.Equal(DiagnosticRole.AndroidGoWindowsClient, probe.LastQuery.Role, "B1-A client role supplied case " + i);
                H.True(probe.LastQuery.PeerWatcher != null && probe.LastQuery.PeerWatcher.PostStartTransition, "fresh watcher state supplied case " + i);
                H.Equal(true, probe.LastQuery.LiveDeviceConnected, "fresh live WinRT status supplied case " + i);
                H.Equal("stopped", H.Send(c, "stop").State, "stop case " + i);
            }
        }

        [HostTest]
        public static void MembershipIsCurrentOnEveryConnectedObservationAndLossTearsDown()
        {
            MockDirectMembershipProbe probe = new MockDirectMembershipProbe();
            HostContext c = H.NewContext("B1-A", membership: probe);
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 4000).State, "starting");
            HostReply connected = PollStatus(c, r => r.State == "connected");
            AssertConnectedMembership(connected);
            H.Equal(1, probe.Calls, "first connected observation probed membership");

            HostReply status = H.Send(c, "status");
            H.Equal("connected", status.State, "still connected");
            AssertConnectedMembership(status);
            H.Equal(2, probe.Calls, "status re-probed membership");
            H.Equal(H.PeerSecret, probe.LastQuery.SelectedPeer, "status exact selected peer");

            c.Clock.Advance(400);
            HostReply renew = H.Send(c, "renew", ttlMs: 5000, includeApproval: false);
            H.Equal("connected", renew.State, "renew connected");
            AssertConnectedMembership(renew);
            H.Equal(3, probe.Calls, "renew re-probed membership");

            MockHostConnection conn = c.Backend.Connections[0];
            probe.Member = false;
            probe.Code = "membership_wrong_mode";
            HostReply lost = H.Send(c, "status");
            H.Equal("error", lost.State, "lost membership fails closed");
            H.Equal("not_ready", lost.Reason, "lost membership fixed reason");
            H.Equal(true, lost.CleanupVerified, "lost membership scoped teardown verified");
            AssertEvidenceNull(lost);
            H.Equal(1, conn.DisposeCalls, "lost membership disposed owned connection once");
            H.Equal(4, probe.Calls, "lost membership observation was current");

            probe.Member = true;
            probe.Code = "member";
            HostReply after = H.Send(c, "status");
            H.Equal("error", after.State, "cannot recover after membership loss");
            H.Equal("not_ready", after.Reason, "membership loss retained");
            H.Equal(true, after.CleanupVerified, "membership loss cleanup verified");
            AssertEvidenceNull(after);
            H.Equal(1, conn.DisposeCalls, "membership loss teardown not repeated");
            H.Equal("stopped", H.Send(c, "stop").State, "explicit stop after membership loss");
        }

        [HostTest]
        public static void B2ConnectedEvidenceRequiresGoRoleAndExactSelectedPeer()
        {
            MockDirectMembershipProbe probe = new MockDirectMembershipProbe();
            HostContext c = H.NewContext("B1-D", membership: probe);
            H.Equal("ready", H.Send(c, "prepare", 1).State, "B1-D prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 4000).State, "B1-D starting");
            MockHostGroupOwner group = c.Backend.Groups[0];
            group.Deliver(new IncomingPeerRequest(H.PeerSecret, true, true));
            HostReply connected = PollStatus(c, r => r.State == "connected");
            AssertConnectedMembership(connected);
            H.Equal(1, probe.Calls, "B2 membership probed");
            H.Equal(H.PeerSecret, probe.LastQuery.SelectedPeer, "B2 exact selected peer");
            H.Equal(DiagnosticRole.WindowsGoAndroidClient, probe.LastQuery.Role, "B2 GO role supplied");
            H.Equal(1, group.AcceptCalls, "B2 accepted selected peer");
            H.Equal("stopped", H.Send(c, "stop").State, "B2 stopped");
        }

        [HostTest]
        public static void WatcherStartsOnlyAfterExplicitPrepareAuthorizationAndDisposesOnEveryExit()
        {
            HostContext idle = H.NewContext("B1-A");
            H.Equal(0, idle.PeerWatcher.StartCalls, "no watcher start at ambient construction/idle");
            H.Equal(0, idle.PeerWatcher.DisposeCalls, "idle watcher not disposed spuriously");

            HostContext failedPrepare = H.NewContext("B1-A");
            failedPrepare.Backend.Inspection = new PeerInspection(H.PeerSecret, true, false);
            HostReply refused = H.Send(failedPrepare, "prepare", 1);
            H.Equal("peer_invalid", refused.Reason, "unpaired prepare refused");
            H.Equal(0, failedPrepare.PeerWatcher.StartCalls, "refused prepare never starts watcher");

            HostContext prepared = H.NewContext("B1-A");
            H.Equal("ready", H.Send(prepared, "prepare", 1).State, "prepared");
            H.Equal(1, prepared.PeerWatcher.StartCalls, "watcher started after explicit prepare authorization");
            H.Equal(H.PeerSecret, prepared.PeerWatcher.SelectedPeer, "watcher scoped to exact selected peer");
            H.Equal("stopped", H.Send(prepared, "stop", 2).State, "stopped");
            H.Equal(1, prepared.PeerWatcher.DisposeCalls, "watcher disposed on stop");
            H.True(prepared.PeerWatcher.Disposed, "watcher marked disposed");

            HostContext eof = H.NewContext("B1-A");
            H.Equal("ready", H.Send(eof, "prepare", 1).State, "prepared for EOF");
            eof.Engine.Shutdown();
            H.Equal(1, eof.PeerWatcher.DisposeCalls, "watcher disposed on EOF cleanup");

            HostContext missing = H.NewContext("B1-A", omitPeerWatcher: true);
            HostReply noWatcher = H.Send(missing, "prepare", 1);
            H.Equal("error", noWatcher.State, "missing watcher fails prepare");
            H.Equal("not_ready", noWatcher.Reason, "missing watcher prepare not_ready");
            H.Equal(0, missing.Backend.ConnectCalls + missing.Backend.StartGroupCalls, "missing watcher no activation");

            HostContext startFail = H.NewContext("B1-A", peerWatcher: new MockDirectPeerWatcher { StartResult = false });
            HostReply startFailed = H.Send(startFail, "prepare", 1);
            H.Equal("error", startFailed.State, "watcher start failure fails prepare");
            H.Equal("not_ready", startFailed.Reason, "watcher start failure not_ready");
            H.Equal(1, startFail.PeerWatcher.DisposeCalls, "failed watcher start disposed");

            HostContext preRevoked = H.NewContext("B1-A");
            preRevoked.PeerWatcher.RevokeNow("membership_watcher_stopped");
            HostReply revoked = H.Send(preRevoked, "prepare", 1);
            H.Equal("error", revoked.State, "pre-revoked watcher fails prepare");
            H.Equal("not_ready", revoked.Reason, "pre-revoked watcher not_ready");
            H.Equal(1, preRevoked.PeerWatcher.DisposeCalls, "pre-revoked watcher disposed");

            HostContext notReady = H.NewContext("B1-A", new HostOptions { PrepareTimeoutMs = 25 }, peerWatcher: new MockDirectPeerWatcher { Ready = false });
            HostReply notReadyReply = H.Send(notReady, "prepare", 1);
            H.Equal("error", notReadyReply.State, "watcher not ready fails prepare");
            H.Equal("not_ready", notReadyReply.Reason, "watcher not ready fixed reason");
            H.Equal(1, notReady.PeerWatcher.DisposeCalls, "not-ready watcher disposed");
            H.Equal(0, notReady.Backend.ConnectCalls + notReady.Backend.StartGroupCalls, "not-ready watcher no activation");
        }

        [HostTest]
        public static void OldPositiveIsNotFreshAndNewPostStartTransitionIsRequired()
        {
            HostContext oldOnly = H.NewContext("B1-A", peerWatcher: new MockDirectPeerWatcher { AutoTransitionOnArm = false });
            H.Equal("ready", H.Send(oldOnly, "prepare", 1).State, "prepared");
            oldOnly.PeerWatcher.EmitOldPositiveBeforeStart();
            HostReply failed = H.Send(oldOnly, "start", 2, ttlMs: 4000);
            H.Equal("error", failed.State, "pre-existing connection blocks activation");
            H.Equal("not_ready", failed.Reason, "pre-existing connection is not test-owned");
            AssertEvidenceNull(failed);
            H.Equal(0, oldOnly.Backend.ConnectCalls + oldOnly.Backend.StartGroupCalls, "no radio activation");
            H.Equal(1, oldOnly.PeerWatcher.DisposeCalls, "old positive failure disposed watcher");

            HostContext fresh = H.NewContext("B1-A", peerWatcher: new MockDirectPeerWatcher { AutoTransitionOnArm = false });
            H.Equal("ready", H.Send(fresh, "prepare", 1).State, "prepared fresh");
            H.Equal("starting", H.Send(fresh, "start", 2, ttlMs: 4000).State, "starting fresh");
            H.Equal(1, fresh.PeerWatcher.ArmCalls, "watcher armed on accepted start");
            fresh.PeerWatcher.EmitConnected();
            HostReply connected = PollStatus(fresh, r => r.State == "connected");
            AssertConnectedMembership(connected);
            H.Equal(1, fresh.MembershipProbe.Calls, "membership probe saw new post-start transition");
            H.Equal("stopped", H.Send(fresh, "stop").State, "fresh stopped");
        }

        [HostTest]
        public static void WatcherLossRemovalStoppedAmbiguityAndUnpairedRevokeAndTearDown()
        {
            string[] names = { "lost", "removed", "stopped", "ambiguous", "not_paired" };
            Action<MockDirectPeerWatcher>[] actions =
            {
                w => w.EmitDisconnected(),
                w => w.EmitRemoved(),
                w => w.EmitStopped(),
                w => w.EmitAmbiguous(),
                w => w.EmitNotPaired()
            };
            for (int i = 0; i < actions.Length; i++)
            {
                HostContext c = H.NewContext("B1-A");
                H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared " + names[i]);
                H.Equal("starting", H.Send(c, "start", 2, ttlMs: 4000).State, "starting " + names[i]);
                HostReply connected = PollStatus(c, r => r.State == "connected");
                AssertConnectedMembership(connected);
                MockHostConnection conn = c.Backend.Connections[0];
                actions[i](c.PeerWatcher);
                HostReply revoked = PollStatus(c, r => r.State == "error" && r.CleanupVerified);
                H.Equal("not_ready", revoked.Reason, "watcher revoke maps not_ready: " + names[i]);
                AssertEvidenceNull(revoked);
                H.Equal(1, conn.DisposeCalls, "watcher revoke disposed connection once: " + names[i]);
                H.Equal(1, c.PeerWatcher.DisposeCalls, "watcher revoke disposed watcher once: " + names[i]);
                H.Equal("stopped", H.Send(c, "stop").State, "stop after watcher revoke: " + names[i]);
            }
        }

        [HostTest]
        public static void LiveWinRtDeviceStatusIsCheckedFreshOnEveryObservation()
        {
            HostContext c = H.NewContext("B1-A");
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            H.Equal("starting", H.Send(c, "start", 2, ttlMs: 4000).State, "starting");
            HostReply connected = PollStatus(c, r => r.State == "connected");
            AssertConnectedMembership(connected);
            MockHostConnection conn = c.Backend.Connections[0];
            conn.Connected = false; // live WinRT handle reports disconnected without status event
            HostReply lost = H.Send(c, "status");
            H.Equal("error", lost.State, "live WinRT disconnect fails closed");
            H.Equal("not_ready", lost.Reason, "live WinRT disconnect fixed reason");
            H.Equal(true, lost.CleanupVerified, "live WinRT disconnect cleanup verified");
            AssertEvidenceNull(lost);
            H.Equal(1, conn.DisposeCalls, "live WinRT disconnect disposed connection");
            H.Equal("stopped", H.Send(c, "stop").State, "stop after live disconnect");
        }

        [HostTest]
        public static void WindowsDirectMembershipProbeRequiresExactPeerDirectBindingAndWfdRole()
        {
            DirectMembershipQuery clientQuery = Query(DiagnosticRole.AndroidGoWindowsClient, GoodWatcher(), true);
            ScriptedMembershipSnapshots source = new ScriptedMembershipSnapshots();
            using (WindowsDirectMembershipProbe probe = new WindowsDirectMembershipProbe(source))
            {
                source.Snapshots.Enqueue(GoodSnapshot(0x40));
                DirectMembershipObservation ok = probe.Observe(clientQuery);
                H.Equal(true, ok.Member, "good client snapshot member");
                H.Equal("member", ok.Code, "good snapshot code");
                H.Equal(H.PeerSecret, ok.SelectedPeer, "observation echoes selected peer");
                H.Equal(H.LocalIp, ok.LocalIp, "observation echoes local ip");
                H.Equal(H.PeerIp, ok.PeerIp, "observation echoes peer ip");
                H.Equal(7, ok.InterfaceIndex, "observation echoes interface index");
                H.Equal(1, source.Captures, "snapshot captured once");
                H.Equal(H.PeerSecret, source.LastQuery.SelectedPeer, "source got exact selected peer");
                H.Equal(DiagnosticRole.AndroidGoWindowsClient, source.LastQuery.Role, "source got expected role");
                H.True(source.LastTimeoutMs > 0 && source.LastTimeoutMs <= 100, "source timeout bounded to 100 ms");

                source.Snapshots.Enqueue(GoodSnapshot(0x20));
                DirectMembershipObservation goOk = probe.Observe(Query(DiagnosticRole.WindowsGoAndroidClient, GoodWatcher(), true));
                H.Equal(true, goOk.Member, "good GO snapshot member");
                H.Equal("member", goOk.Code, "good GO code");

                List<KeyValuePair<string, DirectMembershipQuery>> queryFailures = new List<KeyValuePair<string, DirectMembershipQuery>>
                {
                    new KeyValuePair<string, DirectMembershipQuery>("membership_watcher_unavailable", Query(DiagnosticRole.AndroidGoWindowsClient, null, true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_watcher_unavailable", Query(DiagnosticRole.AndroidGoWindowsClient, new DirectPeerWatcherSnapshot { Started = false }, true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_watcher_not_ready", Query(DiagnosticRole.AndroidGoWindowsClient, With(GoodWatcher(), w => w.Ready = false), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_not_member", Query(DiagnosticRole.AndroidGoWindowsClient, With(GoodWatcher(), w => w.ExactPeerPresent = false), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_not_member", Query(DiagnosticRole.AndroidGoWindowsClient, With(GoodWatcher(), w => w.ExactPeerPaired = false), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_no_post_start_transition", Query(DiagnosticRole.AndroidGoWindowsClient, With(GoodWatcher(), w => w.PostStartTransition = false), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_not_member", Query(DiagnosticRole.AndroidGoWindowsClient, With(GoodWatcher(), w => w.ExactPeerConnected = false), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_watcher_lost", Query(DiagnosticRole.AndroidGoWindowsClient, RevokedWatcher("membership_watcher_lost"), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_watcher_removed", Query(DiagnosticRole.AndroidGoWindowsClient, RevokedWatcher("membership_watcher_removed"), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_watcher_stopped", Query(DiagnosticRole.AndroidGoWindowsClient, RevokedWatcher("membership_watcher_stopped"), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_watcher_ambiguous", Query(DiagnosticRole.AndroidGoWindowsClient, RevokedWatcher("membership_watcher_ambiguous"), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_watcher_not_paired", Query(DiagnosticRole.AndroidGoWindowsClient, RevokedWatcher("membership_watcher_not_paired"), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_watcher_revoked", Query(DiagnosticRole.AndroidGoWindowsClient, RevokedWatcher("unexpected"), true)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_unavailable", Query(DiagnosticRole.AndroidGoWindowsClient, GoodWatcher(), null)),
                    new KeyValuePair<string, DirectMembershipQuery>("membership_not_member", Query(DiagnosticRole.AndroidGoWindowsClient, GoodWatcher(), false))
                };
                foreach (KeyValuePair<string, DirectMembershipQuery> item in queryFailures)
                {
                    source.Snapshots.Enqueue(GoodSnapshot(0x40));
                    DirectMembershipObservation failed = probe.Observe(item.Value);
                    H.Equal(false, failed.Member, "query failure not member: " + item.Key);
                    H.Equal(item.Key, failed.Code, "query failure code");
                    H.Equal(null, failed.SelectedPeer, "failure observation does not echo peer");
                }

                List<KeyValuePair<string, Action<DirectMembershipSnapshot>>> failures = new List<KeyValuePair<string, Action<DirectMembershipSnapshot>>>
                {
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_unavailable", s => s.AdapterQueryStatus = DirectMembershipSnapshotStatus.Failed),
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_interface_mismatch", s => s.AdapterMatches = 0),
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_interface_ambiguous", s => s.AdapterMatches = 2),
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_unavailable", s => s.ModeQueryStatus = DirectMembershipSnapshotStatus.Failed),
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_wrong_mode", s => s.OperationMode = 0x20),
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_wrong_mode", s => s.OperationMode = 0x00),
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_wrong_mode", s => s.OperationMode = 0x01),
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_wrong_mode", s => s.OperationMode = 0x02),
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_wrong_mode", s => s.OperationMode = 0x10),
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_mode_ambiguous", s => s.OperationMode = 0x60),
                    new KeyValuePair<string, Action<DirectMembershipSnapshot>>("membership_mode_ambiguous", s => s.OperationMode = 0x41)
                };
                foreach (KeyValuePair<string, Action<DirectMembershipSnapshot>> item in failures)
                {
                    DirectMembershipSnapshot bad = GoodSnapshot(0x40);
                    item.Value(bad);
                    source.Snapshots.Enqueue(bad);
                    DirectMembershipObservation failed = probe.Observe(clientQuery);
                    H.Equal(false, failed.Member, "bad snapshot not member: " + item.Key);
                    H.Equal(item.Key, failed.Code, "bad snapshot failure code");
                    H.Equal(null, failed.SelectedPeer, "failure observation does not echo peer");
                }

                source.Snapshots.Enqueue(GoodSnapshot(0x40));
                DirectMembershipObservation goWithClientMode = probe.Observe(Query(DiagnosticRole.WindowsGoAndroidClient, GoodWatcher(), true));
                H.Equal(false, goWithClientMode.Member, "GO config rejects WFD client mode");
                H.Equal("membership_wrong_mode", goWithClientMode.Code, "GO config wrong mode code");

                source.Snapshots.Enqueue(GoodSnapshot(0x20));
                DirectMembershipObservation clientWithGoMode = probe.Observe(clientQuery);
                H.Equal(false, clientWithGoMode.Member, "client config rejects WFD GO mode");
                H.Equal("membership_wrong_mode", clientWithGoMode.Code, "client config wrong mode code");

                source.Snapshots.Enqueue(null);
                DirectMembershipObservation nullSnapshot = probe.Observe(clientQuery);
                H.Equal(false, nullSnapshot.Member, "null snapshot not member");
                H.Equal("membership_unavailable", nullSnapshot.Code, "null snapshot unavailable");

                H.Equal("membership_query_invalid", probe.Observe(null).Code, "null query invalid");
                H.Equal("membership_query_invalid", probe.Observe(new DirectMembershipQuery { SelectedPeer = H.PeerSecret, LocalIp = H.LocalIp, PeerIp = H.PeerIp, InterfaceIndex = 0, Role = DiagnosticRole.AndroidGoWindowsClient, PeerWatcher = GoodWatcher(), LiveDeviceConnected = true }).Code, "zero interface invalid");
                H.Equal("membership_query_invalid", probe.Observe(new DirectMembershipQuery { SelectedPeer = H.PeerSecret, LocalIp = "127.0.0.1", PeerIp = "127.0.0.2", InterfaceIndex = 7, Role = DiagnosticRole.AndroidGoWindowsClient, PeerWatcher = GoodWatcher(), LiveDeviceConnected = true }).Code, "loopback invalid");
                H.Equal("membership_query_invalid", probe.Observe(new DirectMembershipQuery { SelectedPeer = H.PeerSecret, LocalIp = H.LocalIp, PeerIp = "fe80::1", InterfaceIndex = 7, Role = DiagnosticRole.AndroidGoWindowsClient, PeerWatcher = GoodWatcher(), LiveDeviceConnected = true }).Code, "family mismatch invalid");
                H.Equal("membership_query_invalid", probe.Observe(new DirectMembershipQuery { SelectedPeer = H.PeerSecret, LocalIp = H.LocalIp, PeerIp = H.PeerIp, InterfaceIndex = 7, PeerWatcher = GoodWatcher(), LiveDeviceConnected = true }).Code, "undefined role invalid");
            }
            H.Equal(1, source.DisposeCalls, "probe disposes snapshot source");
        }

        private static DirectPeerWatcherSnapshot With(DirectPeerWatcherSnapshot source, Action<DirectPeerWatcherSnapshot> change)
        {
            change(source);
            return source;
        }

        private static DirectPeerWatcherSnapshot RevokedWatcher(string code)
        {
            DirectPeerWatcherSnapshot watcher = GoodWatcher();
            watcher.Revoked = true;
            watcher.RevokeCode = code;
            watcher.PostStartTransition = false;
            watcher.ExactPeerConnected = false;
            return watcher;
        }

        [HostTest]
        public static void SlowMembershipObservationReturnsWithinBoundAndLatchesNoRetry()
        {
            DirectMembershipQuery query = Query(DiagnosticRole.AndroidGoWindowsClient, GoodWatcher(), true);
            using (ManualResetEventSlim release = new ManualResetEventSlim(false))
            {
                ScriptedMembershipSnapshots source = new ScriptedMembershipSnapshots();
                source.Block = release;
                source.Snapshots.Enqueue(GoodSnapshot(0x40));
                WindowsDirectMembershipProbe probe = new WindowsDirectMembershipProbe(source);
                Stopwatch sw = Stopwatch.StartNew();
                DirectMembershipObservation slow = probe.Observe(query);
                sw.Stop();
                H.Equal(false, slow.Member, "slow observation fails closed");
                H.Equal("membership_unavailable", slow.Code, "slow observation unavailable code");
                H.True(sw.ElapsedMilliseconds < 500, "slow observation bounded near 100 ms, not 1500 ms; elapsed=" + sw.ElapsedMilliseconds);
                H.Equal(1, source.Captures, "slow observation started once");
                DirectMembershipObservation second = probe.Observe(query);
                H.Equal(false, second.Member, "latched slow observation stays failed");
                H.Equal("membership_unavailable", second.Code, "latched slow code");
                H.Equal(1, source.Captures, "slow observation is never retried");
                release.Set();
                probe.Dispose();
                DateTime deadline = DateTime.UtcNow.AddSeconds(2);
                while (source.DisposeCalls == 0 && DateTime.UtcNow < deadline) Thread.Sleep(5);
                H.Equal(1, source.DisposeCalls, "abandoned slow source disposed after it finishes");
            }
        }

        [HostTest]
        public static void WindowsDirectMembershipProbeAbiAndReadOnlySurface()
        {
            H.Equal(null, WindowsDirectMembershipProbe.ValidateAbiLayout(), "membership native ABI constants");
            H.Equal(0x20u, WindowsDirectMembershipProbe.ExpectedOperationMode(DiagnosticRole.WindowsGoAndroidClient), "GO expected mode 0x20");
            H.Equal(0x40u, WindowsDirectMembershipProbe.ExpectedOperationMode(DiagnosticRole.AndroidGoWindowsClient), "client expected mode 0x40");
            string root = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."));
            string hostSource = File.ReadAllText(Path.Combine(root, "src", "host", "DirectMembershipProbe.cs"));
            string librarySource = File.ReadAllText(Path.Combine(root, "src", "DirectMembership.cs"));
            string source = hostSource + "\n" + librarySource;
            string[] forbidden =
            {
                "WlanScan", "WlanSetInterface", "WlanSetProfile", "WlanConnect", "WlanDisconnect",
                "WlanRegisterNotification", "SetIpInterfaceEntry", "CreateRoute", "DeleteRoute",
                "new Socket", "TcpClient", "UdpClient", "PairAsync", "UnpairAsync", "FromIdAsync(",
                "FindAllAsync", "CreateFromIdAsync", "strProfileName", "dot11Ssid", "ucSSID",
                "WlanEnumInterfaces", "WlanGetAvailableNetworkList", "WlanGetNetworkBssList",
                "CurrentConnectionOpcode", "BssTypeOffset", "BssidOffset", "BssidValid",
                "dot11_BSS_type_independent", "1500"
            };
            foreach (string token in forbidden)
                H.False(source.Contains(token), "membership probe has no forbidden API/field/constant: " + token);
            H.True(hostSource.Contains("WlanQueryInterface"), "membership probe uses read-only WLAN query");
            H.True(hostSource.Contains("CurrentOperationModeOpcode = 12"), "membership probe uses current-operation-mode opcode 12 only");
            H.True(hostSource.Contains("Dot11OperationModeWfdGroupOwner = 0x20"), "membership probe requires WFD GO 0x20");
            H.True(hostSource.Contains("Dot11OperationModeWfdClient = 0x40"), "membership probe requires WFD client 0x40");
            H.True(hostSource.Contains("MaxObservationMs = 100"), "membership observation bounded to 100 ms");
            H.True(hostSource.Contains("Stopwatch"), "membership observation uses Stopwatch for total capture bound");
            H.True(hostSource.Contains("stopwatch.ElapsedMilliseconds > MaxObservationMs"), "Stopwatch total capture bound enforced");
            H.True(hostSource.Contains("_latchedSlow"), "slow observation latched without retry");
            H.True(hostSource.Contains("GetAdaptersAddresses"), "membership probe binds Direct adapter/address");
            H.True(hostSource.Contains("wi-fi direct virtual adapter"), "membership probe requires Direct virtual adapter description");
            H.True(librarySource.Contains("DeviceInformation.CreateWatcher"), "exact-peer watcher is event-driven DeviceWatcher");
            H.True(librarySource.Contains("watcher.Added += OnAdded"), "watcher handles Added events");
            H.True(librarySource.Contains("watcher.Updated += OnUpdated"), "watcher handles Updated events");
            H.True(librarySource.Contains("watcher.Removed += OnRemoved"), "watcher handles Removed events");
            H.True(librarySource.Contains("watcher.EnumerationCompleted += OnEnumerationCompleted"), "watcher handles EnumerationCompleted");
            H.True(librarySource.Contains("watcher.Stopped += OnStopped"), "watcher handles Stopped");
            H.True(librarySource.Contains("System.Devices.Aep.IsConnected"), "watcher reads exact peer current AEP connection state");
            H.True(librarySource.Contains("System.Devices.Aep.IsPaired"), "watcher requires paired exact AEP");
            H.True(librarySource.Contains("_postStartTransition"), "watcher requires new post-start connected transition");
            H.True(librarySource.Contains("ArmPostStart"), "watcher is armed on accepted start before radio activation");
            H.True(librarySource.Contains("_revoked"), "watcher revokes permanently on loss/removal/stopped/ambiguity");
            H.True(librarySource.Contains("membership_watcher_ambiguous"), "watcher revokes on ambiguity");
            H.True(librarySource.Contains("membership_watcher_removed"), "watcher revokes on removal");
            H.True(librarySource.Contains("membership_watcher_stopped"), "watcher revokes on stopped/aborted");
            string program = File.ReadAllText(Path.Combine(root, "src", "host", "Program.cs"));
            H.True(program.Contains("new WindowsDirectMembershipProbe()"), "production host wires independent Windows membership probe");
            H.True(program.Contains("DirectMembershipProbe = membershipProbe"), "host options receive membership probe");
            H.True(program.Contains("membershipProbe.Dispose()"), "host disposes membership probe");
            H.True(program.Contains("DirectPeerWatcherFactory = () => new WindowsDirectPeerWatcher()"), "production host lazily factories the exact-peer watcher");
            H.False(program.Contains("WindowsDirectPeerWatcher.Start"), "Program never starts watcher at startup");
            H.True(program.Contains("WarmupPersistentControls(8, null)"), "host uses fail-closed persistent control warmup");
            H.False(program.Contains("source.SelectPersistentControls"), "host does not ignore warmup result");
        }

        private static DirectMembershipSnapshot GoodSnapshot(uint operationMode)
        {
            return new DirectMembershipSnapshot
            {
                AdapterQueryStatus = DirectMembershipSnapshotStatus.Complete,
                AdapterMatches = 1,
                ModeQueryStatus = DirectMembershipSnapshotStatus.Complete,
                OperationMode = operationMode
            };
        }

        private sealed class ScriptedMembershipSnapshots : IWindowsDirectMembershipSnapshotSource
        {
            public readonly Queue<DirectMembershipSnapshot> Snapshots = new Queue<DirectMembershipSnapshot>();
            public ManualResetEventSlim Block;
            public int Captures;
            public int DisposeCalls;
            public DirectMembershipQuery LastQuery;
            public int LastTimeoutMs;

            public DirectMembershipSnapshot Capture(DirectMembershipQuery query, int timeoutMs)
            {
                Interlocked.Increment(ref Captures);
                LastQuery = query;
                LastTimeoutMs = timeoutMs;
                ManualResetEventSlim block = Block;
                if (block != null) block.Wait();
                lock (Snapshots) return Snapshots.Count > 0 ? Snapshots.Dequeue() : null;
            }

            public void Dispose()
            {
                Interlocked.Increment(ref DisposeCalls);
            }
        }
    }
}
