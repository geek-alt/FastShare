using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace FastShare.WiFiDirect.Windows.Tests
{
    public static class B2LifecycleTests
    {
        [Test]
        public static async Task B2HappyPathStartsAutonomousGoNoLegacyAcceptsApprovedPeerAndTearsDown()
        {
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            PreservationLease lease = T.Lease(s.Session, s.Clock, 1);
            Task startTask = s.Session.StartAsync(lease, CancellationToken.None);

            T.Equal(SessionState.Advertising, s.Session.State, "advertising before peer connects");
            T.Equal(1, s.Backend.StartGroupCalls, "group owner started once");
            T.Equal(0, s.Backend.InspectCalls, "B2 does not use B1 inspect path");
            T.Equal(0, s.Backend.ConnectCalls, "B2 does not use B1 client connect");
            T.Equal(1, s.Backend.Groups.Count, "one owned group owner");
            T.Equal(s.PeerId, s.Backend.LastApprovedPeerId, "B2 passes the exact approved peer id to the backend listener filter");
            MockGroupOwner group = s.Backend.Groups[0];
            T.Equal(true, group.AutonomousGroupOwnerEnabled, "autonomous GO enabled");
            T.Equal(false, group.LegacyModeEnabled, "legacy mode disabled");
            T.Equal(0, group.AcceptCalls, "not accepted yet");

            group.Deliver(new IncomingPeerRequest(s.PeerId, true, true));
            await T.WithTimeout(startTask).ConfigureAwait(false);
            T.Equal(SessionState.Connected, s.Session.State, "connected after approved incoming peer");
            T.Equal(1, group.AcceptCalls, "accept called once");
            T.Equal(15, group.LastAcceptedIntent, "B2 forces group owner intent 15");
            T.Equal(0, group.RejectCalls, "no rejection");
            T.NotNull(group.AcceptConnection, "mock returned a connection");
            MockConnection connection = (MockConnection)group.AcceptConnection;
            T.Equal(0, connection.DisposeCalls, "connection still active");
            T.Equal(1, s.Session.GetEndpointPairs().Count, "raw endpoint available in memory");

            DiagnosticReport report = s.Session.GetReport();
            T.Equal("B2", report.Role.Code, "role code");
            T.Equal("windows_autonomous_go_android_client", report.Role.Name, "role name");
            T.Equal("running", report.Lifecycle.Outcome, "running");
            T.Equal(15, report.Requested.GroupOwnerIntent, "requested intent");
            T.Equal("autonomous_go_no_legacy", report.Requested.AdvertisingMode, "requested mode");
            T.Equal(true, report.Observed.PeerAlreadyPaired, "peer already paired");
            T.Equal(true, report.Observed.ConnectedDeviceMatchesApprovedPeer, "connected id matched");
            T.Equal(true, report.Observed.AutonomousGroupOwnerEnabled, "observed autonomous GO");
            T.Equal(false, report.Observed.LegacyModeEnabled, "observed legacy disabled");
            T.Equal("started", report.Observed.AdvertisingStatus, "advertising status");
            T.Equal("connected", report.Observed.ConnectionStatus, "connection status");
            T.NotNull(report.Observed.Endpoints, "endpoint summary");
            T.Equal(1, report.Observed.Endpoints.PairCount, "pair count");
            T.Equal("ipv4", report.Observed.Endpoints.AddressFamily, "family");
            string activeJson = report.ToJson();
            T.AssertRedacted(activeJson, s.Session.SessionNonce);

            List<string> releaseLog = new List<string>();
            group.ReleaseAction = () => releaseLog.Add("group");
            connection.ReleaseAction = () => releaseLog.Add("connection");

            await s.Session.StopAsync("operator_stop").ConfigureAwait(false);
            T.Equal(1, group.DisposeCalls, "group owner released once");
            T.Equal(1, connection.DisposeCalls, "connection released once");
            T.Equal(2, releaseLog.Count, "both owned resources released");
            T.Equal("group", releaseLog[0], "advertising/listener released first");
            T.Equal("connection", releaseLog[1], "connection released second");
            T.Equal(0, s.Session.GetEndpointPairs().Count, "raw endpoints cleared");
            T.Equal(0, group.RejectCalls, "no rejection");
            T.Equal(0, s.Backend.ConnectCalls, "no B1 connect");
            T.Equal(0, s.Backend.InspectCalls, "no B1 inspect");

            DiagnosticReport final = s.Session.GetReport();
            T.Equal("stopped", final.Lifecycle.State, "final state");
            T.Equal("clean_stop", final.Lifecycle.Outcome, "final outcome");
            T.Null(final.Lifecycle.FailureReason, "no failure");
            T.Equal(true, final.Teardown.Completed, "teardown completed");
            T.Equal(true, final.Teardown.GroupOwnerReleaseAttempted, "group release attempted");
            T.Equal(true, final.Teardown.GroupOwnerReleased, "group released");
            T.Equal(true, final.Teardown.ConnectionReleaseAttempted, "connection release attempted");
            T.Equal(true, final.Teardown.ConnectionReleased, "connection released");
            T.Equal(0, final.Teardown.CleanupFailures.Count, "no cleanup failures");
            T.AssertRedacted(final.ToJson(), s.Session.SessionNonce);
        }

        [Test]
        public static async Task B2RefusesActualLegacyModeDisabledAutonomousOrNotStartedAdvertising()
        {
            List<KeyValuePair<string, Action<MockGroupOwner>>> cases = new List<KeyValuePair<string, Action<MockGroupOwner>>>
            {
                new KeyValuePair<string, Action<MockGroupOwner>>("legacy_mode_not_disabled", g => { g.LegacyModeEnabled = true; }),
                new KeyValuePair<string, Action<MockGroupOwner>>("autonomous_go_not_enabled", g => { g.AutonomousGroupOwnerEnabled = false; }),
                new KeyValuePair<string, Action<MockGroupOwner>>("advertising_aborted", g => { g.Status = GroupOwnerAdvertisingStatus.Aborted; }),
                new KeyValuePair<string, Action<MockGroupOwner>>("advertising_stopped", g => { g.Status = GroupOwnerAdvertisingStatus.Stopped; }),
                new KeyValuePair<string, Action<MockGroupOwner>>("advertising_not_started", g => { g.Status = GroupOwnerAdvertisingStatus.Created; })
            };

            foreach (KeyValuePair<string, Action<MockGroupOwner>> item in cases)
            {
                TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
                MockGroupOwner group = new MockGroupOwner();
                item.Value(group);
                s.Backend.StartGroupHandler = ct =>
                {
                    s.Backend.Groups.Add(group);
                    return Task.FromResult<IWiFiDirectGroupOwner>(group);
                };

                await T.ExpectDiagAsync(() => s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None), item.Key).ConfigureAwait(false);
                await T.WaitCompletion(s.Session).ConfigureAwait(false);
                T.Equal(1, group.DisposeCalls, "owned group disposed for " + item.Key);
                T.Equal(0, group.AcceptCalls, "no accept for " + item.Key);
                T.Equal("failed", s.Session.GetReport().Lifecycle.Outcome, "failed " + item.Key);
                T.Equal(item.Key, s.Session.GetReport().Lifecycle.FailureReason, "failure reason " + item.Key);
            }
        }

        [Test]
        public static async Task B2RefusesUnapprovedUnpairedOrUnknownIncomingPeer()
        {
            List<KeyValuePair<string, IncomingPeerRequest>> cases = new List<KeyValuePair<string, IncomingPeerRequest>>
            {
                new KeyValuePair<string, IncomingPeerRequest>("peer_unapproved", new IncomingPeerRequest(T.OtherPeerSecret, true, true)),
                new KeyValuePair<string, IncomingPeerRequest>("peer_not_prepaired", new IncomingPeerRequest(T.PeerSecret, true, false)),
                new KeyValuePair<string, IncomingPeerRequest>("peer_pairing_state_unknown", new IncomingPeerRequest(T.PeerSecret, false, true))
            };

            foreach (KeyValuePair<string, IncomingPeerRequest> item in cases)
            {
                TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
                Task startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None);
                T.Equal(SessionState.Advertising, s.Session.State, "advertising");
                MockGroupOwner group = s.Backend.Groups[0];
                group.Deliver(item.Value);

                await T.ExpectDiagAsync(() => startTask, item.Key).ConfigureAwait(false);
                await T.WaitCompletion(s.Session).ConfigureAwait(false);
                T.Equal(1, group.RejectCalls, "request rejected for " + item.Key);
                T.Equal(0, group.AcceptCalls, "never accepted for " + item.Key);
                T.Equal(1, group.DisposeCalls, "group disposed for " + item.Key);
                DiagnosticReport report = s.Session.GetReport();
                T.Equal(item.Key, report.Lifecycle.FailureReason, "failure reason " + item.Key);
                T.Null(report.Observed.ConnectedDeviceMatchesApprovedPeer, "no connection matched " + item.Key);
                T.Null(report.Observed.Endpoints, "no endpoints " + item.Key);
                if (item.Key == "peer_not_prepaired") T.Equal(false, report.Observed.PeerAlreadyPaired, "unpaired observed");
                else T.Null(report.Observed.PeerAlreadyPaired, "pairing observation not adopted for " + item.Key);
                T.Equal(false, report.Teardown.ConnectionReleaseAttempted, "no connection owned " + item.Key);
                T.AssertRedacted(report.ToJson(), s.Session.SessionNonce);
            }
        }

        [Test]
        public static async Task B2RejectionFaultIsRecordedAsCleanupFailureWithoutAccepting()
        {
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None);
            MockGroupOwner group = s.Backend.Groups[0];
            group.RejectThrows = true;
            group.Deliver(new IncomingPeerRequest(T.OtherPeerSecret, true, true));

            await T.ExpectDiagAsync(() => startTask, "peer_unapproved").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            T.Equal(0, group.AcceptCalls, "not accepted");
            T.Equal(1, group.DisposeCalls, "group still disposed");
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("peer_unapproved", report.Lifecycle.FailureReason, "original failure retained");
            T.Equal(1, report.Teardown.CleanupFailures.Count, "cleanup failure recorded");
            T.Equal("mock_reject_failed", report.Teardown.CleanupFailures[0], "safe rejection cleanup code");
            T.Equal(true, report.Teardown.GroupOwnerReleased, "group owner still released");
        }

        [Test]
        public static async Task B2ExtraRequestWhileAcceptingIsAmbiguousAndLateConnectionIsDisposed()
        {
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None);
            MockGroupOwner group = s.Backend.Groups[0];
            TaskCompletionSource<IWiFiDirectConnection> acceptTcs = new TaskCompletionSource<IWiFiDirectConnection>(TaskCreationOptions.RunContinuationsAsynchronously);
            group.AcceptHandler = (request, intent, ct) => acceptTcs.Task;

            group.Deliver(new IncomingPeerRequest(s.PeerId, true, true));
            await T.AwaitUntil(() => group.AcceptCalls == 1, "accept entered").ConfigureAwait(false);
            T.Equal(15, group.LastAcceptedIntent, "accept intent");

            group.Deliver(new IncomingPeerRequest(s.PeerId, true, true));
            await T.ExpectDiagAsync(() => startTask, "peer_ambiguous").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            T.Equal(1, group.AcceptCalls, "only first request accepted");
            T.Equal(0, group.RejectCalls, "second request is owned/disposed by backend, not accepted");
            T.Equal(1, group.DisposeCalls, "group disposed");
            T.Equal(true, group.AmbiguousIncomingRequestObserved, "ambiguous flag observed");

            MockConnection late = new MockConnection(s.PeerId);
            acceptTcs.TrySetResult(late);
            await T.AwaitUntil(() => late.DisposeCalls == 1, "late accepted connection disposed").ConfigureAwait(false);
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("peer_ambiguous", report.Lifecycle.FailureReason, "failure reason");
            T.Equal(false, report.Teardown.ConnectionReleaseAttempted, "late connection was not adopted");
            T.Equal(0, report.Teardown.CleanupFailures.Count, "late dispose succeeded");
        }

        [Test]
        public static async Task B2LateAcceptedResultDisposedWhenTeardownDisposesRunTokenBeforeAwait()
        {
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None);
            MockGroupOwner group = s.Backend.Groups[0];
            TaskCompletionSource<IWiFiDirectConnection> acceptTcs =
                new TaskCompletionSource<IWiFiDirectConnection>(TaskCreationOptions.RunContinuationsAsynchronously);
            ManualResetEventSlim hookEntered = new ManualResetEventSlim(false);
            ManualResetEventSlim releaseHook = new ManualResetEventSlim(false);
            group.AcceptHandler = (request, intent, ct) => acceptTcs.Task;
            group.AcceptReturnHook = delegate
            {
                hookEntered.Set();
                releaseHook.Wait(5000);
            };

            group.Deliver(new IncomingPeerRequest(s.PeerId, true, true));
            await T.AwaitUntil(() => group.AcceptCalls == 1, "accept entered").ConfigureAwait(false);
            T.Equal(true, hookEntered.Wait(2000), "accept continuation paused before await registration");
            try
            {
                // Teardown runs and disposes the run CTS while the StartB2
                // continuation is paused between AcceptConnectionAsync and the
                // next AwaitBackendAsync token registration.
                group.Deliver(new IncomingPeerRequest(s.PeerId, true, true));
                await T.WaitCompletion(s.Session).ConfigureAwait(false);
            }
            finally
            {
                releaseHook.Set();
            }
            await T.ExpectDiagAsync(() => startTask, "peer_ambiguous").ConfigureAwait(false);

            MockConnection late = new MockConnection(s.PeerId);
            acceptTcs.TrySetResult(late);
            await T.AwaitUntil(() => late.DisposeCalls == 1,
                "late accepted connection disposed after disposed-token teardown race").ConfigureAwait(false);
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("peer_ambiguous", report.Lifecycle.FailureReason, "first failure preserved");
            T.Equal(false, report.Teardown.ConnectionReleaseAttempted, "late connection was not adopted");
            T.Equal(0, report.Teardown.CleanupFailures.Count, "late dispose succeeded");
            T.Equal(1, group.DisposeCalls, "group disposed once");
        }

        [Test]
        public static async Task B2UnexpectedExtraRequestAfterConnectedTearsDownBothOwnedResources()
        {
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None);
            MockGroupOwner group = s.Backend.Groups[0];
            group.Deliver(new IncomingPeerRequest(s.PeerId, true, true));
            await T.WithTimeout(startTask).ConfigureAwait(false);
            MockConnection connection = (MockConnection)group.AcceptConnection;
            T.Equal(SessionState.Connected, s.Session.State, "connected first");

            group.Deliver(new IncomingPeerRequest(s.PeerId, true, true));
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("failed", report.Lifecycle.Outcome, "failed closed");
            T.Equal("peer_ambiguous", report.Lifecycle.FailureReason, "extra request fails closed");
            T.Equal(1, group.DisposeCalls, "group disposed");
            T.Equal(1, connection.DisposeCalls, "connection disposed");
            T.Equal(true, report.Teardown.GroupOwnerReleased, "group released");
            T.Equal(true, report.Teardown.ConnectionReleased, "connection released");
        }

        [Test]
        public static async Task B2AdvertisingTimeoutTearsDownWithoutAccepting()
        {
            WiFiDirectDiagnosticOptions options = new WiFiDirectDiagnosticOptions { AdvertisingTimeout = TimeSpan.FromSeconds(3) };
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient, options);
            Task startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None);
            T.Equal(SessionState.Advertising, s.Session.State, "advertising");
            MockGroupOwner group = s.Backend.Groups[0];

            s.Clock.Advance(TimeSpan.FromSeconds(3));
            await T.ExpectDiagAsync(() => startTask, "advertising_timeout").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("advertising_timeout", report.Lifecycle.FailureReason, "failure reason");
            T.Equal(1, group.DisposeCalls, "group disposed");
            T.Equal(0, group.AcceptCalls, "never accepted");
            T.Equal(0, group.RejectCalls, "no request to reject");
            T.Equal(false, report.Teardown.ConnectionReleaseAttempted, "no connection owned");
        }

        [Test]
        public static async Task B2CancellationAndLeaseExpiryWhileAdvertisingTearDown()
        {
            TestSetup cancelCase = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            CancellationTokenSource cts = new CancellationTokenSource();
            Task cancelTask = cancelCase.Session.StartAsync(T.Lease(cancelCase.Session, cancelCase.Clock, 1), cts.Token);
            T.Equal(SessionState.Advertising, cancelCase.Session.State, "advertising before cancel");
            cts.Cancel();
            await T.ExpectDiagAsync(() => cancelTask, "cancelled").ConfigureAwait(false);
            await T.WaitCompletion(cancelCase.Session).ConfigureAwait(false);
            DiagnosticReport cancelReport = cancelCase.Session.GetReport();
            T.Equal("cancelled", cancelReport.Lifecycle.Outcome, "cancel outcome");
            T.Equal("cancelled", cancelReport.Lifecycle.StopReason, "cancel stop reason");
            T.Null(cancelReport.Lifecycle.FailureReason, "cancel is not a failure");
            T.Equal(1, cancelCase.Backend.Groups[0].DisposeCalls, "group disposed on cancel");
            T.Equal(0, cancelCase.Backend.Groups[0].AcceptCalls, "nothing accepted on cancel");

            TestSetup expiryCase = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task expiryTask = expiryCase.Session.StartAsync(
                T.Lease(expiryCase.Session, expiryCase.Clock, 1, expiresAtUtc: T.T0.AddSeconds(2)), CancellationToken.None);
            T.Equal(SessionState.Advertising, expiryCase.Session.State, "advertising before expiry");
            expiryCase.Clock.Advance(TimeSpan.FromSeconds(2));
            await T.ExpectDiagAsync(() => expiryTask, "preservation_lease_expired").ConfigureAwait(false);
            await T.WaitCompletion(expiryCase.Session).ConfigureAwait(false);
            T.Equal("preservation_lease_expired", expiryCase.Session.GetReport().Lifecycle.FailureReason, "expiry failure");
            T.Equal(1, expiryCase.Backend.Groups[0].DisposeCalls, "group disposed on expiry");
        }

        [Test]
        public static async Task B2CancellationCallbackOrderingRaceDeterministicallyCancelled()
        {
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            CancellationTokenSource cts = new CancellationTokenSource();
            Task startTask = null;
            startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), cts.Token);
            T.Equal(SessionState.Advertising, s.Session.State, "advertising before forced cancel");
            MockGroupOwner group = s.Backend.Groups[0];
            int hookCalls = 0;
            // Later-registered cancellation callbacks wake the backend wait before
            // OnRunCancellation (registered first) executes. Block inside that
            // callback until StartAsync's OCE continuation has run teardown, which
            // deterministically reproduces the callback-ordering race.
            group.WaitCancellationHook = delegate
            {
                Interlocked.Increment(ref hookCalls);
                try { startTask.Wait(10000); }
                catch (AggregateException) { }
            };

            cts.Cancel();
            await T.ExpectDiagAsync(() => startTask, "cancelled").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            T.Equal(1, hookCalls, "cancellation callback hook ran");
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("cancelled", report.Lifecycle.Outcome, "cancel outcome");
            T.Equal("cancelled", report.Lifecycle.StopReason, "cancel stop reason");
            T.Null(report.Lifecycle.FailureReason, "cancel is not a failure");
            T.Equal(1, group.DisposeCalls, "group disposed once");
            T.Equal(0, group.AcceptCalls, "nothing accepted on cancel");
        }

        [Test]
        public static async Task B2CancellationDoesNotHideEarlierRealFailure()
        {
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            CancellationTokenSource cts = new CancellationTokenSource();
            Task startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), cts.Token);
            T.Equal(SessionState.Advertising, s.Session.State, "advertising before real failure");
            MockGroupOwner group = s.Backend.Groups[0];

            // Real failure starts teardown first. A subsequent cancellation must
            // preserve the first failure reason and outcome rather than relabel it.
            group.RaiseNotice(GroupOwnerNotice.AdvertisingAborted);
            cts.Cancel();
            await T.ExpectDiagAsync(() => startTask, "advertising_aborted").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("failed", report.Lifecycle.Outcome, "first real failure outcome preserved");
            T.Equal("advertising_aborted", report.Lifecycle.FailureReason, "first real failure reason preserved");
            T.Equal(1, group.DisposeCalls, "group disposed once");
        }

        [Test]
        public static async Task B2NoticesAbortedStoppedAndUnexpectedWhileConnectedTearDown()
        {
            TestSetup aborted = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task abortedTask = aborted.Session.StartAsync(T.Lease(aborted.Session, aborted.Clock, 1), CancellationToken.None);
            MockGroupOwner abortedGroup = aborted.Backend.Groups[0];
            abortedGroup.Status = GroupOwnerAdvertisingStatus.Aborted;
            abortedGroup.RaiseNotice(GroupOwnerNotice.AdvertisingAborted);
            await T.ExpectDiagAsync(() => abortedTask, "advertising_aborted").ConfigureAwait(false);
            await T.WaitCompletion(aborted.Session).ConfigureAwait(false);
            T.Equal("aborted", aborted.Session.GetReport().Observed.AdvertisingStatus, "aborted status recorded");
            T.Equal(1, abortedGroup.DisposeCalls, "aborted group disposed");
            T.Equal(0, abortedGroup.AcceptCalls, "aborted group never accepted");

            TestSetup stopped = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task stoppedTask = stopped.Session.StartAsync(T.Lease(stopped.Session, stopped.Clock, 1), CancellationToken.None);
            MockGroupOwner stoppedGroup = stopped.Backend.Groups[0];
            stoppedGroup.Status = GroupOwnerAdvertisingStatus.Stopped;
            stoppedGroup.RaiseNotice(GroupOwnerNotice.AdvertisingStopped);
            await T.ExpectDiagAsync(() => stoppedTask, "advertising_stopped").ConfigureAwait(false);
            await T.WaitCompletion(stopped.Session).ConfigureAwait(false);
            T.Equal("stopped", stopped.Session.GetReport().Observed.AdvertisingStatus, "stopped status recorded");
            T.Equal(1, stoppedGroup.DisposeCalls, "stopped group disposed");

            TestSetup connected = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task connectedTask = connected.Session.StartAsync(T.Lease(connected.Session, connected.Clock, 1), CancellationToken.None);
            MockGroupOwner connectedGroup = connected.Backend.Groups[0];
            connectedGroup.Deliver(new IncomingPeerRequest(connected.PeerId, true, true));
            await T.WithTimeout(connectedTask).ConfigureAwait(false);
            MockConnection conn = (MockConnection)connectedGroup.AcceptConnection;
            connectedGroup.RaiseNotice(GroupOwnerNotice.UnexpectedConnectionRequest);
            await T.WaitCompletion(connected.Session).ConfigureAwait(false);
            T.Equal("peer_unapproved", connected.Session.GetReport().Lifecycle.FailureReason, "late unapproved request notice fails closed");
            T.Equal(1, connectedGroup.DisposeCalls, "connected group disposed on notice");
            T.Equal(1, conn.DisposeCalls, "connected connection disposed on notice");
        }

        [Test]
        public static async Task B2FreshRenewalDuringAdvertisingExtendsOnlyLeaseDeadline()
        {
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None);
            MockGroupOwner group = s.Backend.Groups[0];
            T.Equal(SessionState.Advertising, s.Session.State, "advertising");

            s.Clock.Advance(TimeSpan.FromSeconds(8));
            await s.Session.RenewLeaseAsync(T.Lease(s.Session, s.Clock, 2, leaseId: "LEASE-SECRET-RENEWED", expiresAtUtc: s.Clock.UtcNow.AddSeconds(10))).ConfigureAwait(false);
            T.Equal(1, s.Session.GetReport().Gate.LeaseRenewalCount, "renewal recorded");
            T.Equal(SessionState.Advertising, s.Session.State, "still advertising");

            s.Clock.Advance(TimeSpan.FromSeconds(3)); // past first lease expiry
            T.Equal(SessionState.Advertising, s.Session.State, "old expiry ignored after renewal");
            T.Equal(0, group.DisposeCalls, "group not disposed at old expiry");

            s.Clock.Advance(TimeSpan.FromSeconds(7)); // new expiry
            await T.ExpectDiagAsync(() => startTask, "preservation_lease_expired").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            T.Equal(1, group.DisposeCalls, "group disposed at renewed expiry");
            T.Equal(0, group.AcceptCalls, "no request accepted during advertising");
        }

        [Test]
        public static async Task B2StopWhileAdvertisingRejectsStartAndIgnoresLateRequest()
        {
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None);
            MockGroupOwner group = s.Backend.Groups[0];
            T.Equal(SessionState.Advertising, s.Session.State, "advertising");

            Task stopTask = s.Session.StopAsync("operator_stop");
            await T.WithTimeout(stopTask).ConfigureAwait(false);
            await T.ExpectDiagAsync(() => startTask, "operator_stop").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);

            DiagnosticsAssertCleanStop(s.Session, group);
            group.Deliver(new IncomingPeerRequest(s.PeerId, true, true)); // late native callback after teardown
            T.Equal(0, group.AcceptCalls, "late request ignored");
            T.Equal(1, group.DisposeCalls, "group still disposed once");
            T.Equal("clean_stop", s.Session.GetReport().Lifecycle.Outcome, "late callback cannot change outcome");
            T.Equal("operator_stop", s.Session.GetReport().Lifecycle.StopReason, "stop reason preserved");
        }

        private static void DiagnosticsAssertCleanStop(DiagnosticSession session, MockGroupOwner group)
        {
            DiagnosticReport report = session.GetReport();
            T.Equal("stopped", report.Lifecycle.State, "stopped");
            T.Equal("clean_stop", report.Lifecycle.Outcome, "clean stop");
            T.Equal("operator_stop", report.Lifecycle.StopReason, "stop reason");
            T.Null(report.Lifecycle.FailureReason, "no failure");
            T.Equal(true, report.Teardown.Completed, "teardown completed");
            T.Equal(true, report.Teardown.GroupOwnerReleaseAttempted, "group release attempted");
            T.Equal(true, report.Teardown.GroupOwnerReleased, "group released");
            T.Equal(false, report.Teardown.ConnectionReleaseAttempted, "no connection owned");
            T.Null(report.Teardown.ConnectionReleased, "no connection release result");
            T.Equal(0, report.Teardown.CleanupFailures.Count, "no cleanup failures");
            T.Equal(1, group.DisposeCalls, "group disposed once");
            T.Equal(0, group.RejectCalls, "nothing rejected");
        }

        [Test]
        public static async Task B2CleanupFailuresAreReportedAndOtherOwnedResourceStillReleased()
        {
            TestSetup s = T.Create(DiagnosticRole.WindowsGoAndroidClient);
            Task startTask = s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None);
            MockGroupOwner group = s.Backend.Groups[0];
            group.Deliver(new IncomingPeerRequest(s.PeerId, true, true));
            await T.WithTimeout(startTask).ConfigureAwait(false);
            MockConnection connection = (MockConnection)group.AcceptConnection;
            group.DisposeThrows = true;
            connection.DisposeThrows = true;

            await s.Session.StopAsync("operator_stop").ConfigureAwait(false);
            T.Equal(1, group.DisposeCalls, "group release attempted once");
            T.Equal(1, connection.DisposeCalls, "connection release still attempted once");
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("stopped", report.Lifecycle.State, "stopped despite cleanup faults");
            T.Equal("clean_stop", report.Lifecycle.Outcome, "clean stop remains the operator outcome");
            T.Equal(true, report.Teardown.Completed, "teardown completed");
            T.Equal(false, report.Teardown.GroupOwnerReleased, "group release failure reported");
            T.Equal(false, report.Teardown.ConnectionReleased, "connection release failure reported");
            T.Equal(2, report.Teardown.CleanupFailures.Count, "both cleanup failures reported");
            T.Equal("mock_connection_release_failed", report.Teardown.CleanupFailures[0], "connection cleanup code");
            T.Equal("mock_group_release_failed", report.Teardown.CleanupFailures[1], "group cleanup code");
            string json = report.ToJson();
            T.Contains("mock_group_release_failed", json, "cleanup failure visible in JSON");
            T.AssertRedacted(json, s.Session.SessionNonce);
        }
    }
}
