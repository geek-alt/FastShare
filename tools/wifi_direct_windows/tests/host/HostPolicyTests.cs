using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FastShare.WiFiDirect.Windows.Host;

namespace FastShare.WiFiDirect.Windows.Host.Tests
{
    public static class HostPolicyTests
    {
        private static void AssertEvidenceNull(HostReply reply)
        {
            string[] fields = { "local_ip", "peer_ip", "interface_index", "tx_bytes", "rx_bytes", "frequency_mhz", "width_mhz", "tx_mbps", "rx_mbps", "group_member" };
            foreach (string field in fields) H.Equal(null, reply.Evidence[field], "ephemeral evidence field null: " + field);
            H.Equal("not_checked", reply.Evidence["route_check"], "route not checked");
        }

        private static void AssertCapabilities(HostReply reply)
        {
            Dictionary<string, object> caps = (Dictionary<string, object>)reply.Evidence["capabilities"];
            Dictionary<string, object> configs = (Dictionary<string, object>)caps["configs"];
            H.Equal("supported", configs["B1-A"], "B1-A capability");
            H.Equal("supported", configs["B1-B"], "B1-B capability");
            H.Equal("supported", configs["B1-C"], "B1-C capability");
            H.Equal("supported", configs["B1-D"], "B1-D capability");
            H.Equal(false, caps["windows_client_5ghz_selector"], "no Windows client 5GHz selector");
            H.Equal(false, caps["windows_go_band_selector"], "no Windows GO band selector");
            H.Equal("unsupported", caps["fixed_windows_go_5ghz"], "fixed Windows GO 5GHz unsupported");
            H.Equal("not_selectable", caps["five_ghz_windows_side"], "5GHz not selectable on Windows side");
            H.Equal(true, caps["five_ghz_client_restriction_only"], "client restriction only note");
            H.Equal(false, caps["five_ghz_claimed"], "no 5GHz claim");
            H.Equal("android_client_join_restriction_only", caps["b1_b_band_control"], "B1-B band control is Android client restriction only");
        }

        [HostTest]
        public static void PrepareValidatesApprovalAndPrepairedPeerWithoutActivation()
        {
            HostContext c = H.NewContext("B1-A");
            long seq = H.NextSeq(c);
            HostReply ready = H.Send(c, "prepare", seq);
            H.AssertCommon(ready, c.Session, "B1-A", seq);
            H.Equal("ready", ready.State, "prepare state");
            H.Equal("ok", ready.Reason, "prepare reason");
            H.Equal(true, ready.CleanupVerified, "prepare cleanup verified (no activation)");
            H.Equal(1, c.Backend.InspectCalls, "prepare inspected selected peer only");
            H.Equal(0, c.Backend.ConnectCalls, "prepare did not connect");
            H.Equal(0, c.Backend.StartGroupCalls, "prepare did not advertise");
            H.Equal(0, c.Topology.Calls, "prepare did not probe topology");
            AssertEvidenceNull(ready);
            AssertCapabilities(ready);

            Dictionary<string, object> pairing = (Dictionary<string, object>)ready.Evidence["pairing_api"];
            H.Equal(true, pairing["available"], "pairing API available");
            H.Equal(true, pairing["metadata_only"], "pairing metadata only");
            H.Equal(false, pairing["enumeration_performed"], "no enumeration");
            H.Equal(false, pairing["pairing_performed"], "no pairing");
            H.Equal(null, pairing["methods_supported_by_adapter"], "adapter runtime methods unknown");
            List<object> methods = (List<object>)pairing["methods_supported_by_api"];
            H.Equal("push_button,display_pin,provide_pin", string.Join(",", methods.Cast<string>()), "metadata methods");

            HostContext missing = H.NewContext("B1-A");
            HostReply noApproval = H.Send(missing, "prepare", includeApproval: false);
            H.Equal("error", noApproval.State, "missing approval error state");
            H.Equal("pending_consent", noApproval.Reason, "missing approval code");
            H.Equal(true, noApproval.CleanupVerified, "missing approval cleanup verified");
            H.Equal(0, missing.Backend.InspectCalls, "missing approval did not inspect");
            AssertEvidenceNull(noApproval);

            HostContext unpaired = H.NewContext("B1-A");
            unpaired.Backend.Inspection = new PeerInspection(H.PeerSecret, true, false);
            HostReply notPaired = H.Send(unpaired, "prepare");
            H.Equal("error", notPaired.State, "unpaired error");
            H.Equal("peer_invalid", notPaired.Reason, "unpaired refused without pairing");
            H.Equal(true, notPaired.CleanupVerified, "unpaired cleanup verified");
            H.Equal(1, unpaired.Backend.InspectCalls, "unpaired inspected");
            H.Equal(0, unpaired.Backend.ConnectCalls, "unpaired never connected");
            H.Equal(0, unpaired.Backend.StartGroupCalls, "unpaired never advertised");

            HostContext unknown = H.NewContext("B1-A");
            unknown.Backend.Inspection = new PeerInspection(H.PeerSecret, false, true);
            HostReply unknownReply = H.Send(unknown, "prepare");
            H.Equal("peer_invalid", unknownReply.Reason, "unknown pairing refused");
            H.Equal(0, unknown.Backend.ConnectCalls, "unknown pairing never connected");

            HostContext mismatch = H.NewContext("B1-A");
            mismatch.Backend.Inspection = new PeerInspection(H.OtherPeerSecret, true, true);
            HostReply mismatchReply = H.Send(mismatch, "prepare");
            H.Equal("peer_invalid", mismatchReply.Reason, "unapproved inspection id");

            HostContext noApi = H.NewContext("B1-A", pairing: new PairingApiMetadata { Available = false, MethodsSupportedByApi = new string[0], MetadataOnly = true, OperatorFlow = WinRtPairingApiMetadata.OperatorFlow });
            HostReply apiReply = H.Send(noApi, "prepare");
            H.Equal("unsupported", apiReply.Reason, "pairing API metadata unavailable fails closed");
            H.Equal(0, noApi.Backend.InspectCalls, "pairing API unavailable did not inspect");
        }

        [HostTest]
        public static void B1BAndB1DAreWindowsAutonomousGoWithNoFixedBandSelectorClaim()
        {
            // B1-B: Android restricts its join search to 5 GHz; Windows is autonomous
            // GO but chooses its own band. No Windows GO band selector exists, so a
            // fixed Windows GO 5 GHz band request is reported unsupported in
            // capabilities while B1-B itself runs as autonomous GO without a 5 GHz claim.
            HostContext cB = H.NewContext("B1-B");
            HostReply prep = H.Send(cB, "prepare", 1);
            H.AssertCommon(prep, cB.Session, "B1-B", 1);
            H.Equal("ready", prep.State, "B1-B prepared");
            H.Equal("ok", prep.Reason, "B1-B prepare fixed reason");
            H.Equal(true, prep.CleanupVerified, "B1-B prepare cleanup verified");
            AssertEvidenceNull(prep);
            AssertCapabilities(prep);
            H.Equal(1, cB.Backend.InspectCalls, "B1-B prepare inspected prepaired peer once");
            H.Equal(0, cB.Backend.ConnectCalls + cB.Backend.StartGroupCalls, "B1-B prepare no activation");

            HostReply start = H.Send(cB, "start", 2);
            H.Equal("starting", start.State, "B1-B starts asynchronously");
            H.Equal("ok", start.Reason, "B1-B start reason");
            H.Equal(false, start.CleanupVerified, "B1-B starting cleanup unverified");
            H.Equal(1, cB.Backend.StartGroupCalls, "B1-B autonomous GO started");
            H.Equal(H.PeerSecret, cB.Backend.LastApprovedPeerId, "B1-B GO listener restricted to exact approved peer");
            H.Equal(0, cB.Backend.ConnectCalls, "B1-B no Windows client connect path");
            HostReply status = H.Send(cB, "status", 3);
            H.Equal("starting", status.State, "B1-B advertising waiting for Android client");
            H.Equal("ok", status.Reason, "B1-B status reason");
            H.Equal(null, status.Evidence["frequency_mhz"], "B1-B never claims 5GHz frequency");
            AssertCapabilities(status);
            HostReply stop = H.Send(cB, "stop", 4);
            H.Equal("stopped", stop.State, "B1-B stop");
            H.Equal("ok", stop.Reason, "B1-B stop reason");
            H.Equal(true, stop.CleanupVerified, "B1-B stop verified");
            H.Equal(1, cB.Backend.Groups[0].DisposeCalls, "B1-B owned group disposed");

            // B1-C: Windows client (Android auto-band GO); 5GHz not selectable on Windows.
            HostContext cC = H.NewContext("B1-C");
            H.Equal("ready", H.Send(cC, "prepare").State, "B1-C prepared");
            H.Equal("starting", H.Send(cC, "start").State, "B1-C starts as Windows client");
            HostReply cConnected = PollStatus(cC, r => r.State == "connected");
            H.Equal(0, cC.Backend.LastGroupOwnerIntent, "B1-C client intent 0");
            H.Equal(null, cConnected.Evidence["frequency_mhz"], "B1-C 5GHz not claimed");
            AssertCapabilities(cConnected);
            H.Equal("stopped", H.Send(cC, "stop").State, "B1-C stopped");

            // B1-D: Windows autonomous GO, Android auto join; no fixed Windows band.
            HostContext cD = H.NewContext("B1-D");
            H.Equal("ready", H.Send(cD, "prepare").State, "B1-D prepared");
            H.Equal("starting", H.Send(cD, "start").State, "B1-D starts autonomous GO");
            H.Equal(1, cD.Backend.StartGroupCalls, "B1-D autonomous GO started");
            H.Equal(H.PeerSecret, cD.Backend.LastApprovedPeerId, "B1-D GO listener restricted to exact approved peer");
            H.Equal(0, cD.Backend.ConnectCalls, "B1-D no Windows client connect path");
            H.Equal("stopped", H.Send(cD, "stop").State, "B1-D stopped while advertising");
            H.Equal(1, cD.Backend.Groups[0].DisposeCalls, "B1-D owned group disposed");
        }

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

        [HostTest]
        public static void WinRtReadinessAndApprovedPeerFailuresMapToFixedReasons()
        {
            string[] notReady =
            {
                "winrt_connect_failed", "winrt_connect_returned_null", "winrt_connection_not_ready",
                "winrt_endpoint_pairs_not_ready", "winrt_advertise_failed", "winrt_advertise_not_started",
                "winrt_accept_failed", "winrt_connection_handle_failed", "winrt_peer_inspection_failed"
            };
            foreach (string code in notReady) H.Equal("not_ready", ProtocolReason.Map(code), "not_ready mapping: " + code);
            H.Equal("peer_invalid", ProtocolReason.Map("approved_peer_required"), "approved peer required mapping");
            H.Equal("peer_invalid", ProtocolReason.Map("approved_peer_invalid"), "approved peer invalid mapping");
        }

        [HostTest]
        public static void Tier1InvalidRequestsAreRejectedWithoutBackendAction()
        {
            HostContext c = H.NewContext("B1-A", new HostOptions { StopTimeoutMs = 200 });

            HostReply badJson = H.ParseReply(c.Engine.HandleLine("{"));
            H.Equal("error", badJson.State, "malformed JSON error");
            H.Equal("protocol_error", badJson.Reason, "malformed JSON code");
            H.Equal(H.InvalidSession, badJson.Session, "fallback session");
            H.Equal("B1-A", badJson.Config, "fallback config");
            H.Equal(0L, badJson.Seq, "fallback seq");
            H.Equal(true, badJson.CleanupVerified, "malformed JSON cleanup verified");

            HostReply array = H.ParseReply(c.Engine.HandleLine("[]"));
            H.Equal("protocol_error", array.Reason, "non-object request");

            HostReply longLine = H.ParseReply(c.Engine.HandleLine(new string('x', 70000)));
            H.Equal("protocol_error", longLine.Reason, "oversized line");
            H.Equal(true, longLine.CleanupVerified, "oversized line cleanup");

            string good = H.Request(c.Clock, c.Session, "B1-A", 1, "prepare", c.Peer, 3000, null, H.ApprovalSecret, true);
            string[] badLines =
            {
                good.Replace(c.Session, c.Session.ToUpperInvariant()),
                good.Replace("B1-A", "B1-Z"),
                good.Replace("\"seq\":1", "\"seq\":0"),
                good.Replace("\"seq\":1", "\"seq\":1.5"),
                good.Replace("\"op\":\"prepare\"", "\"op\":\"go\""),
                good.Replace("\"ttl_ms\":3000", "\"ttl_ms\":999"),
                good.Replace("\"ttl_ms\":3000", "\"ttl_ms\":8001"),
                good.Replace(c.Peer, ""),
                good.Replace("\"issued_ms\":500000", "\"issued_ms\":-1"),
                good.Replace("\"approval_reference\":\"" + H.ApprovalSecret + "\"", "\"approval_reference\":123"),
                H.Request(c.Clock, c.Session, "B1-A", 1, "prepare", c.Peer, 3000, null, H.ApprovalSecret, false),
                good.Replace("}", ",\"extra\":1}")
            };
            string[] expected =
            {
                "protocol_error", "protocol_error", "protocol_error", "protocol_error", "protocol_error",
                "protocol_error", "protocol_error", "peer_invalid", "protocol_error", "protocol_error", "pending_consent", "protocol_error"
            };
            for (int i = 0; i < badLines.Length; i++)
            {
                HostReply r = H.ParseReply(c.Engine.HandleLine(badLines[i]));
                H.Equal("error", r.State, "invalid request " + i + " state");
                H.Equal(expected[i], r.Reason, "invalid request " + i + " reason");
                H.Equal(true, r.CleanupVerified, "invalid request " + i + " no activation");
                AssertEvidenceNull(r);
            }
            H.Equal(0, c.Backend.InspectCalls + c.Backend.ConnectCalls + c.Backend.StartGroupCalls, "no backend call for invalid requests");
        }

        [HostTest]
        public static void PrepareRejectsStaleFutureAndOutOfRangeAuthorization()
        {
            HostContext c = H.NewContext("B1-A");
            long now = c.Clock.TickNowMs;
            HostReply stale = H.Send(c, "prepare", 1, issuedMs: now - 3000, ttlMs: 3000);
            H.Equal("timeout", stale.Reason, "exact deadline is stale");
            H.Equal(true, stale.CleanupVerified, "stale prepare inert");
            H.Equal(0, c.Backend.InspectCalls, "stale prepare no backend");

            HostReply future = H.Send(c, "prepare", 2, issuedMs: now + 1, ttlMs: 3000);
            H.Equal("protocol_error", future.Reason, "future issued rejected");
            H.Equal(0, c.Backend.InspectCalls, "future prepare no backend");

            HostReply minTtl = H.Send(c, "prepare", 3, ttlMs: 999);
            H.Equal("protocol_error", minTtl.Reason, "ttl below 1000");
            HostReply maxTtl = H.Send(c, "prepare", 4, ttlMs: 8001);
            H.Equal("protocol_error", maxTtl.Reason, "ttl above 8000");
            H.Equal(0, c.Backend.InspectCalls, "bad ttl no backend");

            HostReply ok = H.Send(c, "prepare", 5, issuedMs: now, ttlMs: 1000);
            H.Equal("ready", ok.State, "fresh prepare accepted after rejected attempts");
            H.Equal("ok", ok.Reason, "fresh prepare reason");
            H.Equal(1, c.Backend.InspectCalls, "only fresh prepare inspected");
        }

        [HostTest]
        public static void StrictSessionConfigPeerAndSequenceRules()
        {
            HostContext c = H.NewContext("B1-A");
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepare ready");

            HostReply wrongSession = H.Send(c, "status", 2, session: H.SessionB);
            H.Equal("error", wrongSession.State, "wrong session error");
            H.Equal("session_mismatch", wrongSession.Reason, "wrong session rejected while open");
            H.Equal(true, wrongSession.CleanupVerified, "ready session has no owned radio resources");
            HostReply afterWrong = H.Send(c, "status", 2); // sequence 2 was not consumed by mismatched session
            H.Equal("ready", afterWrong.State, "correct session still ready");

            HostReply wrongConfig = H.Send(c, "status", 3, config: "B1-C");
            H.Equal("protocol_error", wrongConfig.Reason, "config cannot change within session");
            HostReply wrongPeer = H.Send(c, "status", 4, peer: H.OtherPeerSecret);
            H.Equal("peer_invalid", wrongPeer.Reason, "peer cannot change within session");
            HostReply duplicateSeq = H.Send(c, "status", 2);
            H.Equal("seq_mismatch", duplicateSeq.Reason, "duplicate sequence rejected");
            HostReply lowerSeq = H.Send(c, "status", 1);
            H.Equal("seq_mismatch", lowerSeq.Reason, "lower sequence rejected");
            HostReply good = H.Send(c, "status", 5);
            H.Equal("ready", good.State, "status after rejections");
            H.Equal("ok", good.Reason, "status reason");

            HostContext early = H.NewContext("B1-A");
            HostReply startEarly = H.Send(early, "start", 1);
            H.Equal("not_ready", startEarly.Reason, "start before prepare");
            H.Equal(true, startEarly.CleanupVerified, "start before prepare no activation");
            H.Equal(0, early.Backend.ConnectCalls, "no backend activation before prepare");
            HostReply pending = H.Send(early, "status", 2);
            H.Equal("pending", pending.State, "pending before prepare");
            H.Equal("pending_consent", pending.Reason, "pending status reason");
            H.Equal(true, pending.CleanupVerified, "pending cleanup verified");
            H.Equal("ready", H.Send(early, "prepare", 3).State, "prepare from pending works");

            HostReply wrongNewSession = H.Send(c, "status", 6, session: H.SessionB);
            H.Equal("session_mismatch", wrongNewSession.Reason, "new session refused while prepared session open");
            HostReply stop = H.Send(c, "stop", 7);
            H.Equal("stopped", stop.State, "old session stopped");
            HostReply newSession = H.Send(c, "status", 1, session: H.SessionB, config: "B1-D", peer: H.OtherPeerSecret);
            H.Equal("pending", newSession.State, "new session allowed after clean terminal state");
            H.Equal(H.SessionB, newSession.Session, "new session echo");
        }

        [HostTest]
        public static void StartRequiresPreparedPeerMatchingApprovalAndFreshAuthorization()
        {
            HostContext c = H.NewContext("B1-A");
            H.Equal("ready", H.Send(c, "prepare", 1).State, "prepared");
            HostReply mismatch = H.Send(c, "start", 2, approval: "APPROVAL-SECRET-OTHER");
            H.Equal("user_denied", mismatch.Reason, "different approval reference refused");
            H.Equal(true, mismatch.CleanupVerified, "mismatch no activation");
            long now = c.Clock.TickNowMs;
            HostReply stale = H.Send(c, "start", 3, issuedMs: now - 3000, ttlMs: 3000);
            H.Equal("timeout", stale.Reason, "stale start authorization refused");
            H.Equal(true, stale.CleanupVerified, "stale start no activation");
            HostReply future = H.Send(c, "start", 4, issuedMs: now + 5, ttlMs: 3000);
            H.Equal("protocol_error", future.Reason, "future start refused");
            H.Equal(0, c.Backend.ConnectCalls, "no activation for invalid start authorization");
            H.Equal(1, c.Backend.InspectCalls, "only prepare inspected");

            HostReply start = H.Send(c, "start", 5);
            H.Equal("starting", start.State, "nonblocking start reply");
            H.Equal("ok", start.Reason, "start accepted reason");
            H.Equal(false, start.CleanupVerified, "starting owns resources");
            AssertEvidenceNull(start);
            H.Equal(1, c.Backend.ConnectCalls, "start connects after gates");
            HostReply connected = PollStatus(c, r => r.State == "connected");
            H.Equal("ok", connected.Reason, "status connected reason");
            H.Equal(false, connected.CleanupVerified, "connected resources not cleaned");
            HostReply duplicateStart = H.Send(c, "start", H.NextSeq(c));
            H.Equal("not_ready", duplicateStart.Reason, "second start invalid state");
            H.Equal(1, c.Backend.ConnectCalls, "second start did not activate again");
            HostReply stop = H.Send(c, "stop");
            H.Equal("stopped", stop.State, "stop");
            H.Equal(1, c.Backend.Connections[0].DisposeCalls, "owned connection disposed");
        }

        [HostTest]
        public static void PrepareInspectionTimeoutAndFailureFailClosedWithoutActivation()
        {
            HostOptions options = new HostOptions { PrepareTimeoutMs = 25 };
            HostContext c = H.NewContext("B1-A", options);
            c.Backend.InspectHandler = (id, ct) => Task.Delay(120).ContinueWith(t => new PeerInspection(H.PeerSecret, true, true));
            HostReply timeout = H.Send(c, "prepare");
            H.Equal("error", timeout.State, "timeout state");
            H.Equal("timeout", timeout.Reason, "timeout reason");
            H.Equal(true, timeout.CleanupVerified, "timeout no activation");
            H.Equal(0, c.Backend.ConnectCalls + c.Backend.StartGroupCalls, "timeout never activated");
            Thread.Sleep(130); // let abandoned inspection finish; it returns no radio handle

            HostContext fail = H.NewContext("B1-A");
            fail.Backend.InspectHandler = (id, ct) => { throw new WiFiDirectBackendException("winrt_peer_inspection_failed"); };
            HostReply failed = H.Send(fail, "prepare");
            H.Equal("not_ready", failed.Reason, "inspection failure mapped to fixed code");
            H.Equal(true, failed.CleanupVerified, "inspection failure no activation");
        }

        [HostTest]
        public static void TopologyProbeAbiLayoutMatchesWindowsHeadersWithoutCallingNativeApis()
        {
            string layoutError = WindowsTopologyProbe.ValidateAbiLayout();
            H.Equal(null, layoutError, "Windows IP Helper struct layout");
        }

        [HostTest]
        public static void PairingMetadataProbeIsMetadataOnlyAndReportsMethods()
        {
            PairingApiMetadata metadata = WinRtPairingApiMetadata.ProbeMetadataOnly();
            H.Equal(true, metadata.Available, "pairing API available from metadata");
            H.Equal(true, metadata.MetadataOnly, "metadata only");
            H.Equal(false, metadata.EnumerationPerformed, "no enumeration performed");
            H.Equal(false, metadata.PairingPerformed, "no pairing performed");
            H.Equal("operator_pairs_out_of_band_host_never_pairs", metadata.OperatorFlow, "operator flow");
            H.Equal("push_button,display_pin,provide_pin", string.Join(",", metadata.MethodsSupportedByApi), "supported methods metadata");

            string root = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."));
            string hostDir = Path.Combine(root, "src", "host");
            string pairingSource = File.ReadAllText(Path.Combine(hostDir, "PairingMetadata.cs"));
            H.False(pairingSource.Contains(".Invoke("), "pairing metadata probe never invokes pairing methods");
            H.False(pairingSource.Contains("FindAllAsync"), "pairing metadata probe never enumerates");
            H.False(pairingSource.Contains("FromIdAsync("), "pairing metadata probe never opens devices");
            H.False(pairingSource.Contains("new DeviceInformation"), "pairing metadata probe never constructs device info");
            string program = File.ReadAllText(Path.Combine(hostDir, "Program.cs"));
            H.False(program.Contains("HandleLine("), "Program does not synthesize commands");
            H.False(program.Contains("StartAsync("), "Program does not start automatically");
            H.False(program.Contains("\"prepare\""), "Program does not prepare automatically");
            string loop = File.ReadAllText(Path.Combine(hostDir, "HostLoop.cs"));
            H.True(loop.Contains("engine.Shutdown()"), "EOF cleanup wired");
            H.False(loop.Contains("Console."), "host loop emits only replies, no console logging");
        }
    }
}
