using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace FastShare.WiFiDirect.Windows.Tests
{
    public static class GateTests
    {
        [Test]
        public static void ConsentRequiresExplicitApprovalAndSingleRole()
        {
            T.Throws<ArgumentException>(() => new ExplicitDiagnosticConsent(T.TrialSecret, DiagnosticRole.AndroidGoWindowsClient, T.PeerSecret, T.T0, T.T0.AddMinutes(1), false), "consent_not_approved");
            T.Throws<ArgumentException>(() => new ExplicitDiagnosticConsent(T.TrialSecret, (DiagnosticRole)99, T.PeerSecret, T.T0, T.T0.AddMinutes(1), true), "consent_role_invalid");
            T.Throws<ArgumentException>(() => new ExplicitDiagnosticConsent(T.TrialSecret, DiagnosticRole.AndroidGoWindowsClient, "", T.T0, T.T0.AddMinutes(1), true), "consent_peer_id_invalid");

            ExplicitDiagnosticConsent consent = T.Consent(DiagnosticRole.AndroidGoWindowsClient);
            T.Equal(DiagnosticRole.AndroidGoWindowsClient, consent.Role, "role");
            T.Equal(T.PeerSecret, consent.ApprovedPeerDeviceId, "peer property retained for exact matching");
            T.NotContains(T.TrialSecret, consent.ToString(), "consent ToString trial");
            T.NotContains(T.PeerSecret, consent.ToString(), "consent ToString peer");
            T.NotContains(T.PeerSecret, T.Lease(T.Create(TestRole()).Session, new ManualDiagnosticClock(T.T0)).ToString(), "lease ToString");
        }

        private static DiagnosticRole TestRole()
        {
            return DiagnosticRole.AndroidGoWindowsClient;
        }

        [Test]
        public static void ExpiredOrOverlongOrFutureConsentIsRejectedAtCreation()
        {
            ManualDiagnosticClock clock = new ManualDiagnosticClock(T.T0);
            MockWiFiDirectBackend backend = new MockWiFiDirectBackend();
            WiFiDirectDiagnosticAdapter adapter = new WiFiDirectDiagnosticAdapter(backend, clock);

            ExplicitDiagnosticConsent expired = new ExplicitDiagnosticConsent(T.TrialSecret, DiagnosticRole.AndroidGoWindowsClient, T.PeerSecret, T.T0.AddSeconds(-10), T.T0, true);
            T.ExpectDiagSync(() => adapter.CreateSession(expired), "consent_expired");

            ExplicitDiagnosticConsent tooLong = new ExplicitDiagnosticConsent(T.TrialSecret, DiagnosticRole.AndroidGoWindowsClient, T.PeerSecret, T.T0, T.T0.AddMinutes(6), true);
            T.ExpectDiagSync(() => adapter.CreateSession(tooLong), "consent_lifetime_too_long");

            ExplicitDiagnosticConsent future = new ExplicitDiagnosticConsent(T.TrialSecret, DiagnosticRole.AndroidGoWindowsClient, T.PeerSecret, T.T0.AddSeconds(5), T.T0.AddSeconds(30), true);
            T.ExpectDiagSync(() => adapter.CreateSession(future), "consent_not_yet_valid");

            T.Equal(0, backend.InspectCalls + backend.ConnectCalls + backend.StartGroupCalls, "no backend call from consent rejection");
        }

        [Test]
        public static async Task StartRejectsEveryInvalidLeaseBeforeAnyBackendCall()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            DateTimeOffset now = s.Clock.UtcNow;

            List<KeyValuePair<PreservationLease, string>> cases = new List<KeyValuePair<PreservationLease, string>>();
            cases.Add(new KeyValuePair<PreservationLease, string>(null, "lease_missing"));
            cases.Add(new KeyValuePair<PreservationLease, string>(
                new PreservationLease("bad-role", s.Session.SessionNonce, DiagnosticRole.WindowsGoAndroidClient, 1, now, now, now.AddSeconds(10), true), "lease_role_mismatch"));
            cases.Add(new KeyValuePair<PreservationLease, string>(
                new PreservationLease("bad-nonce", "not-the-session-nonce", DiagnosticRole.AndroidGoWindowsClient, 1, now, now, now.AddSeconds(10), true), "lease_session_mismatch"));
            cases.Add(new KeyValuePair<PreservationLease, string>(T.Lease(s.Session, s.Clock, 1, positive: false), "lease_not_positive"));
            cases.Add(new KeyValuePair<PreservationLease, string>(
                new PreservationLease("stale-evidence", s.Session.SessionNonce, DiagnosticRole.AndroidGoWindowsClient, 2, now.AddSeconds(-3), now.AddSeconds(-1), now.AddSeconds(5), true), "lease_evidence_stale"));
            cases.Add(new KeyValuePair<PreservationLease, string>(
                new PreservationLease("future-evidence", s.Session.SessionNonce, DiagnosticRole.AndroidGoWindowsClient, 3, now.AddSeconds(2), now.AddSeconds(2), now.AddSeconds(10), true), "lease_evidence_in_future"));
            cases.Add(new KeyValuePair<PreservationLease, string>(
                new PreservationLease("future-issued", s.Session.SessionNonce, DiagnosticRole.AndroidGoWindowsClient, 4, now, now.AddSeconds(2), now.AddSeconds(10), true), "lease_issued_in_future"));
            cases.Add(new KeyValuePair<PreservationLease, string>(
                new PreservationLease("too-long", s.Session.SessionNonce, DiagnosticRole.AndroidGoWindowsClient, 5, now, now, now.AddSeconds(20), true), "lease_lifetime_too_long"));
            cases.Add(new KeyValuePair<PreservationLease, string>(
                new PreservationLease("expired", s.Session.SessionNonce, DiagnosticRole.AndroidGoWindowsClient, 6, now.AddSeconds(-1), now.AddSeconds(-1), now, true), "lease_expired"));
            cases.Add(new KeyValuePair<PreservationLease, string>(
                new PreservationLease("too-soon", s.Session.SessionNonce, DiagnosticRole.AndroidGoWindowsClient, 7, now, now, now.AddMilliseconds(50), true), "lease_expiring_too_soon"));

            foreach (KeyValuePair<PreservationLease, string> item in cases)
            {
                await T.ExpectDiagAsync(() => s.Session.StartAsync(item.Key, CancellationToken.None), item.Value).ConfigureAwait(false);
                T.Equal(SessionState.Created, s.Session.State, "remains inert after gate rejection " + item.Value);
                T.Equal(item.Value, s.Session.GetReport().Gate.LastGateRejection, "recorded gate rejection " + item.Value);
            }

            T.Equal(0, s.Backend.InspectCalls + s.Backend.ConnectCalls + s.Backend.StartGroupCalls, "no backend call after rejected leases");
            DiagnosticReport report = s.Session.GetReport();
            T.False(report.Gate.StartLeaseAccepted, "start lease not accepted");
            T.Equal(cases.Count, report.Gate.GateRejectionCount, "gate rejection count");
            T.Equal("not_started", report.Lifecycle.Outcome, "outcome");
            T.False(report.Teardown.Started, "no teardown started");
        }

        [Test]
        public static async Task StartRejectsCancelledTokenBeforeBackend()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            CancellationTokenSource cts = new CancellationTokenSource();
            cts.Cancel();
            await T.ExpectDiagAsync(() => s.Session.StartAsync(T.Lease(s.Session, s.Clock), cts.Token), "cancelled_before_start").ConfigureAwait(false);
            T.Equal(0, s.Backend.InspectCalls + s.Backend.ConnectCalls, "no backend call");
            T.Equal(SessionState.Created, s.Session.State, "state");
            T.False(s.Session.GetReport().Gate.StartLeaseAccepted, "no lease accepted");
        }

        [Test]
        public static async Task ConsentExpiryBeforeStartRejectsWithoutBackend()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            s.Clock.Advance(TimeSpan.FromSeconds(120));
            await T.ExpectDiagAsync(() => s.Session.StartAsync(T.Lease(s.Session, s.Clock), CancellationToken.None), "consent_expired").ConfigureAwait(false);
            T.Equal(0, s.Backend.InspectCalls + s.Backend.ConnectCalls, "no backend call");
            T.Equal(SessionState.Created, s.Session.State, "state");
        }

        [Test]
        public static async Task AdapterAllowsOnlyOneOpenSessionAndUsesFreshNonce()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            T.ExpectDiagSync(() => s.Adapter.CreateSession(T.Consent(DiagnosticRole.AndroidGoWindowsClient)), "session_already_open");
            T.Equal(0, s.Backend.InspectCalls + s.Backend.ConnectCalls, "no backend call on create");

            await s.Session.StopAsync("operator_stop").ConfigureAwait(false);
            DiagnosticSession second = s.Adapter.CreateSession(T.Consent(DiagnosticRole.AndroidGoWindowsClient));
            T.True(!string.IsNullOrEmpty(second.SessionNonce), "nonce exists");
            T.True(!string.Equals(s.Session.SessionNonce, second.SessionNonce, StringComparison.Ordinal), "fresh nonce for new session");
            T.Equal("not_started", second.GetReport().Lifecycle.Outcome, "inert new session");
            await second.StopAsync().ConfigureAwait(false);
            T.Equal(0, s.Backend.InspectCalls + s.Backend.ConnectCalls, "still no backend call");
        }

        [Test]
        public static async Task LeaseIsSingleUseWithinSessionAndAcrossSequentialSessions()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            PreservationLease lease = T.Lease(s.Session, s.Clock, 1);
            await s.Session.StartAsync(lease, CancellationToken.None).ConfigureAwait(false);

            await T.ExpectDiagAsync(() => s.Session.RenewLeaseAsync(lease), "lease_reused").ConfigureAwait(false);
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            T.Equal("lease_reused", s.Session.GetReport().Lifecycle.FailureReason, "failure reason");
            T.Equal(1, s.Backend.Connections[0].DisposeCalls, "owned connection disposed");
            T.Equal(SessionState.Stopped, s.Session.State, "stopped");

            DiagnosticSession second = s.Adapter.CreateSession(T.Consent(DiagnosticRole.AndroidGoWindowsClient));
            PreservationLease reusedId = T.Lease(second, s.Clock, 1, leaseId: lease.LeaseId);
            await T.ExpectDiagAsync(() => second.StartAsync(reusedId, CancellationToken.None), "lease_reused").ConfigureAwait(false);
            T.Equal(SessionState.Created, second.State, "second session stays inert");
            T.Equal(1, s.Backend.InspectCalls, "inspect not repeated");
            T.Equal(1, s.Backend.ConnectCalls, "connect not repeated");
        }

        [Test]
        public static async Task RenewalRequiresNewerEvidenceHigherSequencePositiveAndSameRole()
        {
            List<KeyValuePair<string, Func<ManualDiagnosticClock, DiagnosticSession, PreservationLease>>> cases =
                new List<KeyValuePair<string, Func<ManualDiagnosticClock, DiagnosticSession, PreservationLease>>>
                {
                    new KeyValuePair<string, Func<ManualDiagnosticClock, DiagnosticSession, PreservationLease>>("lease_sequence_not_increasing",
                        (clock, session) => T.Lease(session, clock, 1, leaseId: "LEASE-SECRET-SEQ")),
                    new KeyValuePair<string, Func<ManualDiagnosticClock, DiagnosticSession, PreservationLease>>("lease_cached_baseline",
                        (clock, session) => new PreservationLease("LEASE-SECRET-CACHED", session.SessionNonce, session.Role, 2, T.T0, clock.UtcNow, clock.UtcNow.AddSeconds(9), true)),
                    new KeyValuePair<string, Func<ManualDiagnosticClock, DiagnosticSession, PreservationLease>>("lease_not_positive",
                        (clock, session) => T.Lease(session, clock, 2, leaseId: "LEASE-SECRET-NEG", positive: false)),
                    new KeyValuePair<string, Func<ManualDiagnosticClock, DiagnosticSession, PreservationLease>>("lease_role_mismatch",
                        (clock, session) => T.Lease(session, clock, 2, leaseId: "LEASE-SECRET-ROLE", role: DiagnosticRole.WindowsGoAndroidClient)),
                    new KeyValuePair<string, Func<ManualDiagnosticClock, DiagnosticSession, PreservationLease>>("lease_session_mismatch",
                        (clock, session) => T.Lease(session, clock, 2, leaseId: "LEASE-SECRET-NONCE", nonce: "other-nonce"))
                };

            foreach (KeyValuePair<string, Func<ManualDiagnosticClock, DiagnosticSession, PreservationLease>> item in cases)
            {
                TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
                await s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None).ConfigureAwait(false);
                s.Clock.Advance(TimeSpan.FromSeconds(1));
                PreservationLease candidate = item.Value(s.Clock, s.Session);
                await T.ExpectDiagAsync(() => s.Session.RenewLeaseAsync(candidate), item.Key).ConfigureAwait(false);
                await T.WaitCompletion(s.Session).ConfigureAwait(false);
                T.Equal(item.Key, s.Session.GetReport().Lifecycle.FailureReason, "failure code " + item.Key);
                T.Equal(1, s.Backend.Connections[0].DisposeCalls, "connection disposed " + item.Key);
                T.Equal(SessionState.Stopped, s.Session.State, "stopped " + item.Key);
            }
        }

        [Test]
        public static async Task FreshRenewalExtendsOnlyTheLeaseDeadline()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            PreservationLease first = T.Lease(s.Session, s.Clock, 1);
            await s.Session.StartAsync(first, CancellationToken.None).ConfigureAwait(false);

            s.Clock.Advance(TimeSpan.FromSeconds(8));
            PreservationLease second = T.Lease(s.Session, s.Clock, 2, leaseId: "LEASE-SECRET-RENEWED", expiresAtUtc: s.Clock.UtcNow.AddSeconds(10));
            await s.Session.RenewLeaseAsync(second).ConfigureAwait(false);
            T.Equal(SessionState.Connected, s.Session.State, "still connected after renewal");
            T.Equal(1, s.Session.GetReport().Gate.LeaseRenewalCount, "renewal count");
            T.Equal(0, s.Backend.Connections[0].DisposeCalls, "not disposed by renewal");

            s.Clock.Advance(TimeSpan.FromSeconds(3)); // past the first lease expiry
            T.Equal(SessionState.Connected, s.Session.State, "old expiry no longer applies");
            T.Equal(0, s.Backend.Connections[0].DisposeCalls, "not disposed at old expiry");
            T.Equal("running", s.Session.GetReport().Lifecycle.Outcome, "still running");

            s.Clock.Advance(TimeSpan.FromSeconds(7)); // new lease expiry
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            T.Equal(SessionState.Stopped, s.Session.State, "stopped at renewed expiry");
            T.Equal("preservation_lease_expired", s.Session.GetReport().Lifecycle.FailureReason, "failure code");
            T.Equal("failed", s.Session.GetReport().Lifecycle.Outcome, "outcome");
            T.Equal(1, s.Backend.Connections[0].DisposeCalls, "connection disposed on expiry");
        }

        [Test]
        public static async Task PositivePreservationStatusNeverRenewsAndReplayTearsDown()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            await s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None).ConfigureAwait(false);
            s.Clock.Advance(TimeSpan.FromSeconds(1));

            s.Session.ReportPreservationStatus(new PreservationStatusSignal(s.Session.SessionNonce, s.Session.Role, 1, s.Clock.UtcNow, true, null));
            s.Session.ReportPreservationStatus(new PreservationStatusSignal(s.Session.SessionNonce, s.Session.Role, 2, s.Clock.UtcNow, true, null));
            DiagnosticReport report = s.Session.GetReport();
            T.Equal(2, report.Gate.PreservationStatusSignalsAccepted, "positive status count");
            T.Equal(0, report.Gate.LeaseRenewalCount, "positive status did not renew lease");
            T.Equal(SessionState.Connected, s.Session.State, "still connected");

            s.Session.ReportPreservationStatus(new PreservationStatusSignal(s.Session.SessionNonce, s.Session.Role, 2, s.Clock.UtcNow, true, null));
            await T.WaitCompletion(s.Session).ConfigureAwait(false);
            T.Equal("preservation_status_invalid", s.Session.GetReport().Lifecycle.FailureReason, "replayed signal rejected");
            T.Equal(1, s.Backend.Connections[0].DisposeCalls, "connection disposed");
        }

        [Test]
        public static async Task NegativeStaleOrMismatchedStatusTearsDown()
        {
            List<KeyValuePair<string, Func<TestSetup, PreservationStatusSignal>>> cases =
                new List<KeyValuePair<string, Func<TestSetup, PreservationStatusSignal>>>
                {
                    new KeyValuePair<string, Func<TestSetup, PreservationStatusSignal>>("internet_control_lost",
                        s => new PreservationStatusSignal(s.Session.SessionNonce, s.Session.Role, 1, s.Clock.UtcNow, false, "internet_control_lost")),
                    new KeyValuePair<string, Func<TestSetup, PreservationStatusSignal>>("preservation_status_lost",
                        s => new PreservationStatusSignal(s.Session.SessionNonce, s.Session.Role, 1, s.Clock.UtcNow, false, null)),
                    new KeyValuePair<string, Func<TestSetup, PreservationStatusSignal>>("preservation_status_stale",
                        s => new PreservationStatusSignal(s.Session.SessionNonce, s.Session.Role, 1, s.Clock.UtcNow.AddSeconds(-5), true, null)),
                    new KeyValuePair<string, Func<TestSetup, PreservationStatusSignal>>("preservation_status_invalid",
                        s => new PreservationStatusSignal(s.Session.SessionNonce, s.Session.Role, 1, s.Clock.UtcNow.AddSeconds(5), true, null)),
                    new KeyValuePair<string, Func<TestSetup, PreservationStatusSignal>>("preservation_status_invalid",
                        s => new PreservationStatusSignal("wrong-nonce", s.Session.Role, 1, s.Clock.UtcNow, true, null)),
                    new KeyValuePair<string, Func<TestSetup, PreservationStatusSignal>>("preservation_status_invalid",
                        s => new PreservationStatusSignal(s.Session.SessionNonce, DiagnosticRole.WindowsGoAndroidClient, 1, s.Clock.UtcNow, true, null))
                };

            foreach (KeyValuePair<string, Func<TestSetup, PreservationStatusSignal>> item in cases)
            {
                TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
                await s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None).ConfigureAwait(false);
                s.Session.ReportPreservationStatus(item.Value(s));
                await T.WaitCompletion(s.Session).ConfigureAwait(false);
                T.Equal(item.Key, s.Session.GetReport().Lifecycle.FailureReason, "failure code " + item.Key);
                T.Equal(1, s.Backend.Connections[0].DisposeCalls, "connection disposed " + item.Key);
            }
        }

        [Test]
        public static async Task StatusReportBeforeStartIsRejectedAndAfterStopIsIgnored()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            PreservationStatusSignal signal = new PreservationStatusSignal(s.Session.SessionNonce, s.Session.Role, 1, s.Clock.UtcNow, true, null);
            T.ExpectDiagSync(() => s.Session.ReportPreservationStatus(signal), "session_not_active");
            await s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None).ConfigureAwait(false);
            await s.Session.StopAsync("operator_stop").ConfigureAwait(false);
            s.Session.ReportPreservationStatus(signal); // late callback ignored, clean stop preserved
            T.Equal("clean_stop", s.Session.GetReport().Lifecycle.Outcome, "clean stop remains");
            T.Null(s.Session.GetReport().Lifecycle.FailureReason, "late signal did not fail the stopped session");
        }
    }
}
