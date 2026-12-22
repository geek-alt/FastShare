using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace FastShare.WiFiDirect.Windows.Tests
{
    public static class B1LifecycleTests
    {
        [Test]
        public static async Task B1HappyPathUsesClientRoleAndSanitizedReport()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            await s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None).ConfigureAwait(false);

            T.Equal(SessionState.Connected, s.Session.State, "connected");
            T.Equal(1, s.Backend.InspectCalls, "inspect calls");
            T.Equal(1, s.Backend.ConnectCalls, "connect calls");
            T.Equal(0, s.Backend.StartGroupCalls, "B1 never starts group owner");
            T.Equal(0, s.Backend.LastGroupOwnerIntent, "B1 client group owner intent");
            T.Equal(1, s.Backend.Connections.Count, "one owned connection");
            MockConnection connection = s.Backend.Connections[0];
            T.Equal(0, connection.DisposeCalls, "connection not disposed while active");

            IReadOnlyList<RawEndpointPair> raw = s.Session.GetEndpointPairs();
            T.Equal(1, raw.Count, "raw endpoint retained in memory while active");
            T.Equal(T.LocalEndpointSecret, raw[0].LocalAddress, "raw local address");
            T.Equal(T.RemoteEndpointSecret, raw[0].RemoteAddress, "raw remote address");

            DiagnosticReport report = s.Session.GetReport();
            T.Equal("ftx-wifidirect-windows-diagnostic-report/v1", report.Schema, "schema");
            T.Equal(true, report.DiagnosticOnly, "diagnostic only");
            T.Equal("mock", report.Backend.Kind, "backend kind");
            T.Equal(true, report.Backend.Synthetic, "synthetic mock");
            T.Equal("B1", report.Role.Code, "role code");
            T.Equal("android_go_windows_client", report.Role.Name, "role name");
            T.Equal("connected", report.Lifecycle.State, "lifecycle state");
            T.Equal("running", report.Lifecycle.Outcome, "outcome while connected");
            T.Null(report.Lifecycle.StopReason, "no stop reason while running");
            T.Null(report.Lifecycle.FailureReason, "no failure while running");
            T.Equal(true, report.Gate.StartLeaseAccepted, "start lease accepted");
            T.Equal(1, report.Gate.LeaseAcceptedCount, "lease accepted count");
            T.Equal(0, report.Requested.GroupOwnerIntent, "requested intent");
            T.Equal("client_only_no_advertising", report.Requested.AdvertisingMode, "requested mode");
            T.Equal(true, report.Observed.PeerAlreadyPaired, "peer already paired");
            T.Equal(true, report.Observed.ConnectedDeviceMatchesApprovedPeer, "connected id matched");
            T.Null(report.Observed.AutonomousGroupOwnerEnabled, "no group owner observation in B1");
            T.Null(report.Observed.LegacyModeEnabled, "no legacy observation in B1");
            T.NotNull(report.Observed.Endpoints, "endpoint summary");
            T.Equal(1, report.Observed.Endpoints.PairCount, "pair count");
            T.Equal("ipv4", report.Observed.Endpoints.AddressFamily, "family");
            T.Equal(true, report.Observed.Endpoints.Numeric, "numeric");
            T.Equal(false, report.Teardown.Started, "teardown not started");
            T.Equal(false, report.Teardown.Completed, "teardown not completed");
            T.Equal(false, report.Teardown.GroupOwnerReleaseAttempted, "no owned group owner");
            T.Null(report.Teardown.GroupOwnerReleased, "group owner released null");
            T.Equal(false, report.Teardown.ConnectionReleaseAttempted, "connection release not attempted yet");
            T.Equal(0, report.Teardown.CleanupFailures.Count, "no cleanup failures");

            string json = report.ToJson();
            T.AssertRedacted(json, s.Session.SessionNonce);
            Dictionary<string, object> parsed = T.ParseJson(json);
            T.Equal("B1", T.Field(T.Field(parsed, "role"), "code"), "parsed role code");
            T.Equal("ftx-wifidirect-windows-diagnostic-report/v1", T.Field(parsed, "schema"), "parsed schema");
            T.Equal("B1", T.Field(T.Field(parsed, "role"), "code"), "parsed role");
            Dictionary<string, object> constraints = (Dictionary<string, object>)T.Field(parsed, "adapterConstraints");
            T.Equal(0, (int)constraints["pairingApiCalls"], "pairing calls zero");
            T.Equal(0, (int)constraints["legacyModeEnableRequests"], "legacy enable requests zero");
            T.Equal(0, (int)constraints["hotspotApiCalls"], "hotspot calls zero");
            T.Equal(0, (int)constraints["routeChangeRequests"], "route changes zero");
            T.Equal(0, (int)constraints["networkSocketCalls"], "socket calls zero");

            await s.Session.StopAsync("operator_stop").ConfigureAwait(false);
            T.Equal(SessionState.Stopped, s.Session.State, "stopped");
            T.Equal(1, connection.DisposeCalls, "owned connection disposed once");
            T.Equal(0, s.Session.GetEndpointPairs().Count, "raw endpoints dropped after teardown");
            await s.Session.StopAsync("operator_stop").ConfigureAwait(false);
            T.Equal(1, connection.DisposeCalls, "repeated stop is idempotent");

            DiagnosticReport final = s.Session.GetReport();
            T.Equal("stopped", final.Lifecycle.State, "final state");
            T.Equal("clean_stop", final.Lifecycle.Outcome, "final outcome");
            T.Equal("operator_stop", final.Lifecycle.StopReason, "final stop reason");
            T.Null(final.Lifecycle.FailureReason, "no failure");
            T.Equal(true, final.Teardown.Completed, "teardown completed");
            T.Equal(false, final.Teardown.GroupOwnerReleaseAttempted, "group owner never owned");
            T.Equal(true, final.Teardown.ConnectionReleaseAttempted, "connection release attempted");
            T.Equal(true, final.Teardown.ConnectionReleased, "connection released");
            T.Equal(0, final.Teardown.CleanupFailures.Count, "no cleanup failures on stop");
            T.Equal(0, s.Backend.StartGroupCalls, "B1 never created advertising/listener");
            string finalJson = final.ToJson();
            T.AssertRedacted(finalJson, s.Session.SessionNonce);
        }

        [Test]
        public static async Task B1RefusesUnpairedPeerWithoutCreatingPairingOrConnecting()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            s.Backend.Inspection = new PeerInspection(s.PeerId, true, false);
            await T.ExpectDiagAsync(() => s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None), "peer_not_prepaired").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);

            T.Equal(1, s.Backend.InspectCalls, "pre-pairing inspected once");
            T.Equal(0, s.Backend.ConnectCalls, "no connection attempt");
            T.Equal(0, s.Backend.StartGroupCalls, "no advertising");
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("stopped", report.Lifecycle.State, "stopped");
            T.Equal("failed", report.Lifecycle.Outcome, "failed");
            T.Equal("peer_not_prepaired", report.Lifecycle.FailureReason, "failure code");
            T.Equal(false, report.Observed.PeerAlreadyPaired, "observed unpaired");
            T.Equal(false, report.Teardown.ConnectionReleaseAttempted, "no connection owned");
            T.Null(report.Teardown.ConnectionReleased, "no connection release result");
            T.Equal(false, report.Teardown.GroupOwnerReleaseAttempted, "no group owner owned");
            T.AssertRedacted(report.ToJson(), s.Session.SessionNonce);
        }

        [Test]
        public static async Task B1RefusesUnknownPairingAndMismatchedPeers()
        {
            TestSetup unknown = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            unknown.Backend.Inspection = new PeerInspection(unknown.PeerId, false, true);
            await T.ExpectDiagAsync(() => unknown.Session.StartAsync(T.Lease(unknown.Session, unknown.Clock, 1), CancellationToken.None), "peer_pairing_state_unknown").ConfigureAwait(false);
            T.Equal(0, unknown.Backend.ConnectCalls, "unknown pairing did not connect");
            T.Null(unknown.Session.GetReport().Observed.PeerAlreadyPaired, "unknown pairing not reported as paired");

            TestSetup mismatch = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            mismatch.Backend.Inspection = new PeerInspection(T.OtherPeerSecret, true, true);
            await T.ExpectDiagAsync(() => mismatch.Session.StartAsync(T.Lease(mismatch.Session, mismatch.Clock, 1), CancellationToken.None), "peer_unapproved").ConfigureAwait(false);
            T.Equal(0, mismatch.Backend.ConnectCalls, "mismatched peer did not connect");
            T.Null(mismatch.Session.GetReport().Observed.PeerAlreadyPaired, "unapproved peer pairing not adopted");
        }

        [Test]
        public static async Task B1RefusesWrongConnectedDeviceAndDisposesOwnedHandle()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            MockConnection wrong = new MockConnection(T.OtherPeerSecret);
            s.Backend.ConnectHandler = (id, intent, ct) => Task.FromResult<IWiFiDirectConnection>(wrong);

            await T.ExpectDiagAsync(() => s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None), "peer_unapproved").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);

            T.Equal(1, wrong.DisposeCalls, "owned wrong connection disposed");
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("peer_unapproved", report.Lifecycle.FailureReason, "failure code");
            T.Null(report.Observed.ConnectedDeviceMatchesApprovedPeer, "mismatch not marked as match");
            T.Null(report.Observed.Endpoints, "no endpoint summary for rejected connection");
            T.Equal(true, report.Teardown.ConnectionReleaseAttempted, "connection release attempted");
            T.Equal(true, report.Teardown.ConnectionReleased, "connection released");
        }

        [Test]
        public static async Task B1RejectsAmbiguousAndUnsafeEndpointPairs()
        {
            List<KeyValuePair<string, List<RawEndpointPair>>> cases = new List<KeyValuePair<string, List<RawEndpointPair>>>
            {
                new KeyValuePair<string, List<RawEndpointPair>>("endpoint_pairs_missing", new List<RawEndpointPair>()),
                new KeyValuePair<string, List<RawEndpointPair>>("endpoint_pairs_ambiguous", new List<RawEndpointPair>
                {
                    new RawEndpointPair(T.LocalEndpointSecret, T.RemoteEndpointSecret, "", ""),
                    new RawEndpointPair("192.168.137.1", "192.168.137.2", "", "")
                }),
                new KeyValuePair<string, List<RawEndpointPair>>("endpoint_pair_not_numeric", new List<RawEndpointPair>
                {
                    new RawEndpointPair("peer.example.invalid", T.RemoteEndpointSecret, "", "")
                }),
                new KeyValuePair<string, List<RawEndpointPair>>("endpoint_range_rejected", new List<RawEndpointPair>
                {
                    new RawEndpointPair("127.0.0.1", T.RemoteEndpointSecret, "", "")
                }),
                new KeyValuePair<string, List<RawEndpointPair>>("endpoint_local_equals_remote", new List<RawEndpointPair>
                {
                    new RawEndpointPair(T.LocalEndpointSecret, T.LocalEndpointSecret, "", "")
                }),
                new KeyValuePair<string, List<RawEndpointPair>>("endpoint_family_ambiguous", new List<RawEndpointPair>
                {
                    new RawEndpointPair("192.168.137.1", "fe80::1", "", "")
                }),
                new KeyValuePair<string, List<RawEndpointPair>>("endpoint_pair_invalid", new List<RawEndpointPair>
                {
                    new RawEndpointPair("", T.RemoteEndpointSecret, "", "")
                })
            };

            foreach (KeyValuePair<string, List<RawEndpointPair>> item in cases)
            {
                TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
                MockConnection connection = new MockConnection(s.PeerId);
                connection.EndpointPairs = item.Value;
                s.Backend.ConnectHandler = (id, intent, ct) => Task.FromResult<IWiFiDirectConnection>(connection);

                await T.ExpectDiagAsync(() => s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None), item.Key).ConfigureAwait(false);
                await T.WaitCompletion(s.Session).ConfigureAwait(false);

                T.Equal(1, connection.DisposeCalls, "connection disposed for " + item.Key);
                T.Equal(0, s.Session.GetEndpointPairs().Count, "no raw endpoint exposed for " + item.Key);
                DiagnosticReport report = s.Session.GetReport();
                T.Equal("failed", report.Lifecycle.Outcome, "failed " + item.Key);
                T.Equal(item.Key, report.Lifecycle.FailureReason, "failure code " + item.Key);
                T.Null(report.Observed.Endpoints, "no summary for invalid endpoint " + item.Key);
                T.AssertRedacted(report.ToJson(), s.Session.SessionNonce);
            }
        }

        [Test]
        public static async Task B1DisconnectOrUnknownStatusNoticeTearsDownAutomatically()
        {
            TestSetup disconnected = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            await disconnected.Session.StartAsync(T.Lease(disconnected.Session, disconnected.Clock, 1), CancellationToken.None).ConfigureAwait(false);
            disconnected.Backend.Connections[0].RaiseStatus(DeviceConnectionStatus.Disconnected);
            await T.WaitCompletion(disconnected.Session).ConfigureAwait(false);
            DiagnosticReport report = disconnected.Session.GetReport();
            T.Equal("failed", report.Lifecycle.Outcome, "outcome");
            T.Equal("wifi_direct_disconnected", report.Lifecycle.FailureReason, "failure code");
            T.Equal("disconnected", report.Observed.ConnectionStatus, "observed status");
            T.Equal(1, disconnected.Backend.Connections[0].DisposeCalls, "connection disposed");

            TestSetup unknown = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            await unknown.Session.StartAsync(T.Lease(unknown.Session, unknown.Clock, 1), CancellationToken.None).ConfigureAwait(false);
            unknown.Backend.Connections[0].RaiseStatus(DeviceConnectionStatus.Unknown);
            await T.WaitCompletion(unknown.Session).ConfigureAwait(false);
            T.Equal("wifi_direct_status_unknown", unknown.Session.GetReport().Lifecycle.FailureReason, "unknown status fails closed");
            T.Equal(1, unknown.Backend.Connections[0].DisposeCalls, "connection disposed on unknown status");
        }

        [Test]
        public static async Task B1CancellationTokenAndCancelAsyncTearDown()
        {
            TestSetup tokenCase = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            CancellationTokenSource cts = new CancellationTokenSource();
            await tokenCase.Session.StartAsync(T.Lease(tokenCase.Session, tokenCase.Clock, 1), cts.Token).ConfigureAwait(false);
            cts.Cancel();
            await T.WaitCompletion(tokenCase.Session).ConfigureAwait(false);
            DiagnosticReport tokenReport = tokenCase.Session.GetReport();
            T.Equal("cancelled", tokenReport.Lifecycle.Outcome, "token outcome");
            T.Equal("cancelled", tokenReport.Lifecycle.StopReason, "token stop reason");
            T.Null(tokenReport.Lifecycle.FailureReason, "token cancel is not a failure");
            T.Equal(true, tokenReport.Teardown.Completed, "teardown completed after cancel");
            T.Equal(1, tokenCase.Backend.Connections[0].DisposeCalls, "connection disposed after token cancel");

            TestSetup methodCase = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            await methodCase.Session.StartAsync(T.Lease(methodCase.Session, methodCase.Clock, 1), CancellationToken.None).ConfigureAwait(false);
            await methodCase.Session.CancelAsync().ConfigureAwait(false);
            DiagnosticReport methodReport = methodCase.Session.GetReport();
            T.Equal("cancelled", methodReport.Lifecycle.Outcome, "cancel async outcome");
            T.Equal(1, methodCase.Backend.Connections[0].DisposeCalls, "connection disposed after CancelAsync");
        }

        [Test]
        public static async Task B1LeaseConsentAndSessionDeadlinesEachTearDown()
        {
            TestSetup leaseCase = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            await leaseCase.Session.StartAsync(T.Lease(leaseCase.Session, leaseCase.Clock, 1), CancellationToken.None).ConfigureAwait(false);
            leaseCase.Clock.Advance(TimeSpan.FromSeconds(10));
            await T.WaitCompletion(leaseCase.Session).ConfigureAwait(false);
            T.Equal("preservation_lease_expired", leaseCase.Session.GetReport().Lifecycle.FailureReason, "lease deadline");
            T.Equal(1, leaseCase.Backend.Connections[0].DisposeCalls, "lease deadline disposed connection");

            ManualDiagnosticClock consentClock = new ManualDiagnosticClock(T.T0);
            MockWiFiDirectBackend consentBackend = new MockWiFiDirectBackend();
            consentBackend.Inspection = new PeerInspection(T.PeerSecret, true, true);
            WiFiDirectDiagnosticAdapter consentAdapter = new WiFiDirectDiagnosticAdapter(consentBackend, consentClock);
            ExplicitDiagnosticConsent shortConsent = new ExplicitDiagnosticConsent(T.TrialSecret, DiagnosticRole.AndroidGoWindowsClient, T.PeerSecret, T.T0, T.T0.AddSeconds(5), true);
            DiagnosticSession consentSession = consentAdapter.CreateSession(shortConsent);
            await consentSession.StartAsync(T.Lease(consentSession, consentClock, 1), CancellationToken.None).ConfigureAwait(false);
            consentClock.Advance(TimeSpan.FromSeconds(5));
            await T.WaitCompletion(consentSession).ConfigureAwait(false);
            T.Equal("consent_expired", consentSession.GetReport().Lifecycle.FailureReason, "consent deadline");
            T.Equal(1, consentBackend.Connections[0].DisposeCalls, "consent deadline disposed connection");

            TestSetup durationCase = T.Create(DiagnosticRole.AndroidGoWindowsClient, new WiFiDirectDiagnosticOptions { MaxSessionDuration = TimeSpan.FromSeconds(4) });
            await durationCase.Session.StartAsync(T.Lease(durationCase.Session, durationCase.Clock, 1), CancellationToken.None).ConfigureAwait(false);
            durationCase.Clock.Advance(TimeSpan.FromSeconds(4));
            await T.WaitCompletion(durationCase.Session).ConfigureAwait(false);
            T.Equal("session_max_duration_exceeded", durationCase.Session.GetReport().Lifecycle.FailureReason, "session deadline");
            T.Equal(1, durationCase.Backend.Connections[0].DisposeCalls, "session deadline disposed connection");
        }

        [Test]
        public static async Task B1ConnectIgnoringCancellationIsAbandonedAndLateHandleDisposed()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            TaskCompletionSource<IWiFiDirectConnection> lateTcs = new TaskCompletionSource<IWiFiDirectConnection>(TaskCreationOptions.RunContinuationsAsynchronously);
            s.Backend.ConnectHandler = (id, intent, ct) => lateTcs.Task;

            PreservationLease lease = T.Lease(s.Session, s.Clock, 1, expiresAtUtc: T.T0.AddMilliseconds(500));
            Task startTask = s.Session.StartAsync(lease, CancellationToken.None);
            await T.AwaitUntil(() => s.Backend.ConnectCalls == 1, "connect started").ConfigureAwait(false);

            s.Clock.Advance(TimeSpan.FromMilliseconds(500));
            await T.ExpectDiagAsync(() => startTask, "preservation_lease_expired").ConfigureAwait(false);
            T.Equal(SessionState.Stopped, s.Session.State, "stopped after lease expiry while connect pending");
            T.Equal(0, s.Backend.Connections.Count, "no connection returned yet");

            MockConnection late = new MockConnection(T.PeerSecret);
            lateTcs.TrySetResult(late);
            await T.AwaitUntil(() => late.DisposeCalls == 1, "late connection disposed by abandoned-result continuation").ConfigureAwait(false);
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("preservation_lease_expired", report.Lifecycle.FailureReason, "failure code preserved");
            T.Equal(0, report.Teardown.CleanupFailures.Count, "late dispose succeeded");
            T.False(report.Teardown.ConnectionReleaseAttempted, "late handle was never adopted by the stopped session");
        }

        [Test]
        public static async Task B1StopBeforeStartClosesInertSessionAndSecondStartIsRejected()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            DiagnosticReport before = s.Session.GetReport();
            T.Equal("created", before.Lifecycle.State, "created state");
            T.Equal("not_started", before.Lifecycle.Outcome, "not started outcome");
            T.False(before.Teardown.Started, "teardown not started");
            T.False(before.Teardown.Completed, "teardown not completed");

            await s.Session.StopAsync("operator_stop").ConfigureAwait(false);
            DiagnosticReport closed = s.Session.GetReport();
            T.Equal("stopped", closed.Lifecycle.State, "stopped");
            T.Equal("not_started", closed.Lifecycle.Outcome, "never started");
            T.Equal(true, closed.Teardown.Completed, "teardown completed");
            T.False(closed.Teardown.ConnectionReleaseAttempted, "no connection released");
            await T.ExpectDiagAsync(() => s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None), "session_closed").ConfigureAwait(false);
            T.Equal(0, s.Backend.InspectCalls + s.Backend.ConnectCalls, "no backend call");

            TestSetup twice = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            await twice.Session.StartAsync(T.Lease(twice.Session, twice.Clock, 1), CancellationToken.None).ConfigureAwait(false);
            await T.ExpectDiagAsync(() => twice.Session.StartAsync(T.Lease(twice.Session, twice.Clock, 2), CancellationToken.None), "already_started").ConfigureAwait(false);
            T.Equal(1, twice.Backend.InspectCalls, "no second inspect");
            T.Equal(1, twice.Backend.ConnectCalls, "no second connect");
            T.Equal(SessionState.Connected, twice.Session.State, "first connection remains active");
            await twice.Session.StopAsync().ConfigureAwait(false);
        }

        [Test]
        public static async Task B1StopAfterFailureDoesNotOverwriteFailureOrRetryDisposal()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            s.Backend.Inspection = new PeerInspection(s.PeerId, true, false);
            await T.ExpectDiagAsync(() => s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None), "peer_not_prepaired").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            await s.Session.StopAsync("operator_stop").ConfigureAwait(false);
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("failed", report.Lifecycle.Outcome, "failure outcome retained");
            T.Equal("peer_not_prepaired", report.Lifecycle.FailureReason, "failure reason retained");
            T.Equal("peer_not_prepaired", report.Lifecycle.StopReason, "original stop reason retained");
        }
    }
}
