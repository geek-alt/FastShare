using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Windows.Devices.Enumeration;
using Windows.Devices.WiFiDirect;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.Windows.Tests
{
    internal static class FeatureTests
    {
        private const string Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        private const string Pin2 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        private const string Mb = "1048576";

        public static void Register(TestSuite suite)
        {
            suite.Add("Regular Direct send: one file up to 100 GB and distinct private on-link peers", delegate {
                Check.True(DirectSend.ValidSize(100000000000L), "100 GB");
                Check.False(DirectSend.ValidSize(100000000001L), "over limit");
                Check.False(DirectSend.ValidSize(0), "empty");
                Check.True(DirectSend.ValidPair("192.168.49.2", "192.168.49.1", 24), "on link");
                Check.False(DirectSend.ValidPair("192.168.49.2", "192.168.49.2", 24), "self");
                Check.False(DirectSend.ValidPair("192.168.49.2", "192.168.50.1", 24), "off link");
                Check.False(DirectSend.ValidPair("127.0.0.2", "127.0.0.1", 24), "loopback");
            });
            suite.Add("Windows group-owner diagnostic is paired-only, autonomous/non-legacy and exact-peer", delegate {
                Check.True(DirectSend.GroupOwnerSetupError(true, true) == null, "paired phone accepted");
                Check.True(DirectSend.GroupOwnerSetupError(false, true) != null, "not marked paired");
                Check.True(DirectSend.GroupOwnerSetupError(true, false) != null, "pairing gone");
                Check.True(DirectGroupOwner.AdvertisementReadbackValid(true, false), "autonomous without legacy");
                Check.False(DirectGroupOwner.AdvertisementReadbackValid(false, false), "autonomous required");
                Check.False(DirectGroupOwner.AdvertisementReadbackValid(true, true), "legacy must stay off");
                const string approved = "WiFiDirect#AA:BB:CC:DD:EE:FF";
                Check.Equal(DirectPeerRequestDecision.Accept,
                    DirectGroupOwner.DecidePeerRequest(approved, approved, false, false, false), "exact match");
                Check.Equal(DirectPeerRequestDecision.Reject,
                    DirectGroupOwner.DecidePeerRequest("WiFiDirect#AA:BB:CC:DD:EE:00", approved, false, false, false), "different peer");
                Check.Equal(DirectPeerRequestDecision.Reject,
                    DirectGroupOwner.DecidePeerRequest("wifidirect#AA:BB:CC:DD:EE:FF", approved, false, false, false), "case-sensitive id");
                Check.Equal(DirectPeerRequestDecision.Reject,
                    DirectGroupOwner.DecidePeerRequest(approved + "-suffix", approved, false, false, false), "suffix rejected");
                Check.Equal(DirectPeerRequestDecision.Ambiguous,
                    DirectGroupOwner.DecidePeerRequest(approved, approved, true, false, false), "second request ambiguous");
                Check.Equal(DirectPeerRequestDecision.Ambiguous,
                    DirectGroupOwner.DecidePeerRequest(approved, approved, false, true, false), "already ambiguous");
                Check.Equal(DirectPeerRequestDecision.Reject,
                    DirectGroupOwner.DecidePeerRequest(approved, approved, false, false, true), "released owner rejects");
                Check.True(DirectGroupOwner.RequestApproved(approved, approved, true, true), "paired exact request approved");
                Check.False(DirectGroupOwner.RequestApproved(approved, approved, false, true), "unknown pairing rejected");
                Check.False(DirectGroupOwner.RequestApproved(approved, approved, true, false), "unpaired rejected");
                Check.False(DirectGroupOwner.RequestApproved("WiFiDirect#other", approved, true, true), "other peer rejected");
                // WinRT presents an in-flight request with a _PendingRequest suffix on the
                // same peer AEP id; the saved pairing is keyed by the base id.
                Check.True(DirectGroupOwner.MatchesApprovedPeer(approved + "_PendingRequest", approved), "pending request maps to saved pair");
                Check.Equal(DirectPeerRequestDecision.Accept,
                    DirectGroupOwner.DecidePeerRequest(approved + "_PendingRequest", approved, false, false, false), "pending exact request accepted");
                Check.True(DirectGroupOwner.RequestApproved(approved + "_PendingRequest", approved, true, true), "paired pending request approved");
                Check.False(DirectGroupOwner.MatchesApprovedPeer("WiFiDirect#AA:BB:CC:DD:EE:00_PendingRequest", approved), "pending other peer rejected");
                Check.False(DirectGroupOwner.MatchesApprovedPeer(approved + "_PendingRequest_PendingRequest", approved), "double suffix rejected");
                Check.False(DirectGroupOwner.MatchesApprovedPeer("_PendingRequest", approved), "empty base rejected");
                Check.False(DirectGroupOwner.MatchesApprovedPeer(approved + "_pendingrequest", approved), "suffix is case-sensitive");
            });
            suite.Add("Windows group-owner diagnostic keeps listen-state discoverability disabled for autonomous GO beacons", delegate {
                Check.Equal(WiFiDirectAdvertisementListenStateDiscoverability.None,
                    DirectGroupOwner.DiagnosticListenStateDiscoverability,
                    "autonomous GO advertises via native GO beacons without separate listen-state discovery");
            });
            suite.Add("Windows group-owner diagnostic re-pair consent is explicit, exact, session-local and fail-closed", delegate {
                const string approved = "WiFiDirect#AA:BB:CC:DD:EE:FF";
                const string pending = approved + "_PendingRequest";
                const string otherPending = "WiFiDirect#AA:BB:CC:DD:EE:00_PendingRequest";
                Check.Equal("Allow re-pairing this phone for this session only", DirectSend.GroupOwnerRepairConsentLabel,
                    "short consent label");
                Check.Contains("re-pair", DirectSend.GroupOwnerRepairConsentLabel, "consent label mentions re-pairing");
                Check.Contains("session only", DirectSend.GroupOwnerRepairConsentLabel, "consent label is session-limited");
                Check.Contains("re-pair", DirectSend.GroupOwnerRepairConsentAccessibleLabel, "accessible label contains re-pair");
                Check.Contains("diagnostic session", DirectSend.GroupOwnerRepairConsentAccessibleLabel, "accessible label scopes consent");
                Check.Equal(45, DirectSend.ConnectionWaitSeconds(false, true), "regular paired timeout restored to 45s");
                Check.Equal(45, DirectSend.ConnectionWaitSeconds(false, false), "regular fresh pairing timeout restored to 45s");
                Check.Equal(120, DirectSend.ConnectionWaitSeconds(true, false), "diagnostic group-owner timeout");
                Check.Equal(120, DirectSend.ConnectionWaitSeconds(true, true), "diagnostic group-owner timeout paired");

                // Consent is required, the peer must have been verified paired before the session,
                // the live request must map to that exact peer, and the pairing state must be known-unpaired.
                Check.True(DirectGroupOwner.RepairEligible(true, true, pending, approved, true, false), "consented exact pending repair");
                Check.False(DirectGroupOwner.RepairEligible(true, false, pending, approved, true, false), "default-off consent refuses repair");
                Check.False(DirectGroupOwner.RepairEligible(false, true, pending, approved, true, false), "not previously paired refuses repair");
                Check.False(DirectGroupOwner.RepairEligible(true, true, otherPending, approved, true, false), "other peer refuses repair");
                Check.False(DirectGroupOwner.RepairEligible(true, true, pending, approved, false, false), "unknown pairing state refuses repair");
                Check.False(DirectGroupOwner.RepairEligible(true, true, pending, approved, true, true), "already paired skips repair");
                Check.False(DirectGroupOwner.RepairEligible(true, true, "WiFiDirect#AA:BB:CC:DD:EE:FF_PendingRequest_PendingRequest", approved, true, false), "malformed pending id refuses repair");

                // Event handling accepts only ConfirmOnly from the live custom pairing for the exact
                // pending device while the request is still live and not canceled.
                Check.True(DirectGroupOwner.ShouldAcceptCustomPairingEvent(true, true,
                    DevicePairingKinds.ConfirmOnly, pending, pending, approved, true, false), "live ConfirmOnly accepted");
                Check.False(DirectGroupOwner.ShouldAcceptCustomPairingEvent(true, true,
                    DevicePairingKinds.ProvidePin, pending, pending, approved, true, false), "non-ConfirmOnly rejected");
                Check.False(DirectGroupOwner.ShouldAcceptCustomPairingEvent(true, true,
                    DevicePairingKinds.ConfirmOnly | DevicePairingKinds.ProvidePin, pending, pending, approved, true, false), "mixed kind rejected");
                Check.False(DirectGroupOwner.ShouldAcceptCustomPairingEvent(false, true,
                    DevicePairingKinds.ConfirmOnly, pending, pending, approved, true, false), "unsubscribed/inactive rejected");
                Check.False(DirectGroupOwner.ShouldAcceptCustomPairingEvent(true, false,
                    DevicePairingKinds.ConfirmOnly, pending, pending, approved, true, false), "other custom pairing rejected");
                Check.False(DirectGroupOwner.ShouldAcceptCustomPairingEvent(true, true,
                    DevicePairingKinds.ConfirmOnly, pending, pending, approved, false, false), "ambiguous request rejected");
                Check.False(DirectGroupOwner.ShouldAcceptCustomPairingEvent(true, true,
                    DevicePairingKinds.ConfirmOnly, pending, pending, approved, true, true), "cancelled rejected");
                Check.False(DirectGroupOwner.ShouldAcceptCustomPairingEvent(true, true,
                    DevicePairingKinds.ConfirmOnly, otherPending, pending, approved, true, false), "other event device rejected");
                Check.False(DirectGroupOwner.ShouldAcceptCustomPairingEvent(true, true,
                    DevicePairingKinds.ConfirmOnly, approved, pending, approved, true, false), "base id not live pending id rejected");
                Check.False(DirectGroupOwner.ShouldAcceptCustomPairingEvent(true, true,
                    DevicePairingKinds.ConfirmOnly, null, pending, approved, true, false), "unknown event identity rejected");

                // Only Paired/AlreadyPaired success plus exact verified pairing for a live
                // request makes the repair acceptable.
                Check.True(DirectGroupOwner.RepairPairingResultAccepted(DevicePairingResultStatus.Paired), "Paired accepted");
                Check.True(DirectGroupOwner.RepairPairingResultAccepted(DevicePairingResultStatus.AlreadyPaired), "AlreadyPaired accepted");
                Check.False(DirectGroupOwner.RepairPairingResultAccepted(DevicePairingResultStatus.Failed), "Failed rejected");
                Check.False(DirectGroupOwner.RepairPairingResultAccepted(DevicePairingResultStatus.ConnectionRejected), "Rejected rejected");
                Check.False(DirectGroupOwner.RepairPairingResultAccepted(DevicePairingResultStatus.PairingCanceled), "Canceled rejected");
                Check.True(DirectGroupOwner.RepairVerificationComplete(DevicePairingResultStatus.Paired, true, true, false), "verified live repair");
                Check.False(DirectGroupOwner.RepairVerificationComplete(DevicePairingResultStatus.Paired, false, true, false), "unverified repair rejected");
                Check.False(DirectGroupOwner.RepairVerificationComplete(DevicePairingResultStatus.AlreadyPaired, true, false, false), "non-live after repair rejected");
                Check.False(DirectGroupOwner.RepairVerificationComplete(DevicePairingResultStatus.Paired, true, true, true), "canceled after repair rejected");
                Check.True(DirectGroupOwner.PairedRecordMatches(approved, approved, true), "exact paired AEP record");
                Check.False(DirectGroupOwner.PairedRecordMatches(approved, approved, false), "unpaired record rejected");
                Check.False(DirectGroupOwner.PairedRecordMatches(otherPending, approved, true), "different AEP record rejected");
                Check.False(DirectGroupOwner.PairedRecordMatches("wifidirect#AA:BB:CC:DD:EE:FF", approved, true), "case-sensitive AEP record");

                // Raw request ids (including MAC addresses) never appear in owner log summaries.
                string summary = DirectGroupOwner.RequestLogSummary(pending, approved);
                Check.Contains("redacted", summary, "log marks redacted id");
                Check.NotContains("AA:BB:CC:DD:EE:FF", summary, "log hides raw request id");
                Check.NotContains("_PendingRequest", summary, "log hides raw suffix composition");
                Check.NotContains("AA:BB:CC", DirectGroupOwner.RequestLogSummary("WiFiDirect#AA:BB:CC:DD:EE:00", approved), "log hides raw other id");
                Check.Contains("redacted", DirectGroupOwner.RequestLogSummary(null, approved), "null id redacted");
            });
            suite.Add("Diagnostic Windows group-owner role guard rejects client evidence only on diagnostic GO", delegate {
                var gateway = new List<string> { "192.168.49.1" };
                var dhcp = new List<string> { "192.168.49.1" };
                var noneGateway = new List<string>();
                var noneDhcp = new List<string>();
                const string peer = "192.168.49.2";

                // Guard is disabled for regular Windows client sends: DHCP and peer-as-gateway are allowed there.
                Check.True(DirectSend.DiagnosticGroupOwnerRoleError(false, true, true, true, PrefixOrigin.Dhcp,
                    gateway, dhcp, "192.168.49.1") == null, "regular client path not gated");
                Check.True(DirectSend.DiagnosticGroupOwnerRoleError(false, false, false, false, PrefixOrigin.Other,
                    null, null, null) == null, "regular path ignores unreadable evidence");

                // Diagnostic GO accepts a non-DHCP local IPv4 with unrelated gateway/DHCP metadata.
                Check.True(DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true, PrefixOrigin.Manual,
                    noneGateway, noneDhcp, peer) == null, "manual origin allowed");
                Check.True(DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true, PrefixOrigin.Other,
                    gateway, dhcp, peer) == null, "other non-DHCP origin allowed");
                Check.True(DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true, PrefixOrigin.WellKnown,
                    noneGateway, noneDhcp, peer) == null, "well-known origin allowed");
                Check.True(DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true, PrefixOrigin.RouterAdvertisement,
                    noneGateway, noneDhcp, peer) == null, "router advertisement origin allowed");

                // Clear Windows-client evidence rejects diagnostic GO.
                Check.Equal("diagnostic_role_local_ipv4_dhcp", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    PrefixOrigin.Dhcp, noneGateway, noneDhcp, peer), "local DHCP origin rejected");
                Check.Equal("diagnostic_role_peer_gateway", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    PrefixOrigin.Manual, new List<string> { peer }, noneDhcp, peer), "peer gateway rejected");
                Check.Equal("diagnostic_role_peer_dhcp_server", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    PrefixOrigin.Manual, noneGateway, new List<string> { peer }, peer), "peer DHCP server rejected");
                Check.Equal("diagnostic_role_peer_gateway", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    PrefixOrigin.Manual, new List<string> { "10.0.0.1", peer }, noneDhcp, peer), "gateway match among entries");
                Check.Equal("diagnostic_role_peer_dhcp_server", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    PrefixOrigin.Manual, noneGateway, new List<string> { "10.0.0.1", peer }, peer), "DHCP match among entries");

                // Unreadable evidence fails closed on diagnostic GO.
                Check.Equal("diagnostic_role_evidence_unreadable", DirectSend.DiagnosticGroupOwnerRoleError(true, false, true, true,
                    PrefixOrigin.Manual, noneGateway, noneDhcp, peer), "unreadable adapter evidence");
                Check.Equal("diagnostic_role_evidence_unreadable", DirectSend.DiagnosticGroupOwnerRoleError(true, true, false, true,
                    PrefixOrigin.Manual, noneGateway, noneDhcp, peer), "missing local IPv4 address");
                Check.Equal("diagnostic_role_evidence_unreadable", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, false,
                    PrefixOrigin.Manual, noneGateway, noneDhcp, peer), "unreadable prefix origin");
                Check.Equal("diagnostic_role_evidence_unreadable", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    (PrefixOrigin)99, noneGateway, noneDhcp, peer), "unknown prefix origin");
                Check.Equal("diagnostic_role_evidence_unreadable", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    PrefixOrigin.Manual, null, noneDhcp, peer), "missing gateway metadata");
                Check.Equal("diagnostic_role_evidence_unreadable", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    PrefixOrigin.Manual, noneGateway, null, peer), "missing DHCP metadata");
                Check.Equal("diagnostic_role_evidence_unreadable", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    PrefixOrigin.Manual, new List<string> { null }, noneDhcp, peer), "unreadable gateway entry");
                Check.Equal("diagnostic_role_evidence_unreadable", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    PrefixOrigin.Manual, noneGateway, new List<string> { "" }, peer), "unreadable DHCP entry");
                Check.Equal("diagnostic_role_evidence_unreadable", DirectSend.DiagnosticGroupOwnerRoleError(true, true, true, true,
                    PrefixOrigin.Manual, noneGateway, noneDhcp, null), "missing peer");
                Check.Contains("DHCP", DirectSend.DiagnosticGroupOwnerRoleMessage("diagnostic_role_local_ipv4_dhcp"), "DHCP message");
                Check.Contains("gateway", DirectSend.DiagnosticGroupOwnerRoleMessage("diagnostic_role_peer_gateway"), "gateway message");
                Check.Contains("DHCP server", DirectSend.DiagnosticGroupOwnerRoleMessage("diagnostic_role_peer_dhcp_server"), "DHCP server message");
                Check.Contains("could not read", DirectSend.DiagnosticGroupOwnerRoleMessage("diagnostic_role_evidence_unreadable"), "unreadable message");

                // Neutral link progress only for diagnostic Windows GO; regular send copy is unchanged.
                string diagnosticProgress = DirectSend.LinkStatusProgress(true);
                string regularProgress = DirectSend.LinkStatusProgress(false);
                Check.Contains("Direct link opened", diagnosticProgress, "neutral diagnostic link status");
                Check.False(diagnosticProgress.Contains("Phone joined as client"), "diagnostic status does not claim client join");
                Check.Contains("Phone joined as client", regularProgress, "regular client status unchanged");
            });
            suite.Add("Windows group-owner monitor pins the originally bound infrastructure interface", delegate {
                Guid original = Guid.Parse("0ef0e6f6-040f-44d7-835c-6ddf8644a758");
                WindowsAssociationSnapshot bound = AssociationSnapshot(WindowsAssociationQueryStatus.Complete, 1, true, "token-a", original);
                WindowsAssociationSnapshot ambiguous = AssociationSnapshot(WindowsAssociationQueryStatus.Ambiguous, 2, false, null, Guid.Empty);

                // Baseline binds to the unique infrastructure station and pins that GUID.
                var first = new PinnedAssociationProbe { StationNext = bound, PinnedNext = bound };
                using (var provider = new NativeWindowsAssociationProvider(first)) {
                    Check.True(provider.ObservePinned() == true, "baseline bind");
                    Check.Equal(1, first.StationCalls, "baseline used the station capture");
                    Check.Equal(0, first.CaptureCalls, "general ambiguous capture not used");
                    Check.Equal(0, first.PinnedCalls, "binding needs no pinned capture yet");
                    Check.True(provider.ObservePinned() == true, "pinned verification");
                    Check.Equal(original, first.LastPinned, "pinned to the bound interface");
                    Check.Equal(1, first.PinnedCalls, "pinned capture after bind");
                }

                // A hosted/WFD second interface or leftover interface state makes
                // the general single-station capture ambiguous; the owner
                // diagnostic still binds and keeps the session while the pinned
                // original interface is unchanged.
                var secondInterface = new PinnedAssociationProbe { StationNext = bound, PinnedNext = bound, Next = ambiguous };
                using (var provider = new NativeWindowsAssociationProvider(secondInterface)) {
                    Check.True(provider.ObservePinned() == true, "baseline ignores general ambiguity");
                    secondInterface.StationNext = AssociationSnapshot(WindowsAssociationQueryStatus.Complete, 0, false, null, Guid.Empty);
                    secondInterface.PinnedNext = bound;
                    Check.True(provider.ObservePinned() == true, "second interface ignored");
                }
                var strict = new PinnedAssociationProbe { Next = bound, StationNext = ambiguous };
                using (var provider = new NativeWindowsAssociationProvider(strict)) {
                    Check.True(provider.Observe() == true, "general baseline");
                    strict.Next = ambiguous;
                    Check.True(provider.Observe() == null, "general path still fails closed on ambiguity");
                }
                var unbound = new PinnedAssociationProbe { StationNext = AssociationSnapshot(WindowsAssociationQueryStatus.Ambiguous, 2, false, null, Guid.Empty) };
                using (var provider = new NativeWindowsAssociationProvider(unbound)) {
                    Check.True(provider.ObservePinned() == null, "ambiguous station bind is unknown");
                    unbound.StationNext = bound;
                    Check.True(provider.ObservePinned() == true, "baseline ambiguity was not latched");
                }

                // Losing, roaming or no longer querying the original association
                // still fails permanently.
                var lost = new PinnedAssociationProbe { StationNext = bound, PinnedNext = bound };
                using (var provider = new NativeWindowsAssociationProvider(lost)) {
                    Check.True(provider.ObservePinned() == true, "baseline");
                    lost.PinnedNext = AssociationSnapshot(WindowsAssociationQueryStatus.Complete, 0, false, null, original);
                    Check.True(provider.ObservePinned() == false, "original interface disconnected");
                    lost.PinnedNext = bound;
                    Check.True(provider.ObservePinned() == false, "loss stays latched");
                }
                var roam = new PinnedAssociationProbe { StationNext = bound, PinnedNext = bound };
                using (var provider = new NativeWindowsAssociationProvider(roam)) {
                    Check.True(provider.ObservePinned() == true, "baseline");
                    roam.PinnedNext = AssociationSnapshot(WindowsAssociationQueryStatus.Complete, 1, true, "token-b", original);
                    Check.True(provider.ObservePinned() == false, "roamed to another BSSID");
                }
                var denied = new PinnedAssociationProbe { StationNext = bound, PinnedNext = bound };
                using (var provider = new NativeWindowsAssociationProvider(denied)) {
                    Check.True(provider.ObservePinned() == true, "baseline");
                    denied.PinnedNext = AssociationSnapshot(WindowsAssociationQueryStatus.AccessDenied, 1, false, null, original);
                    Check.True(provider.ObservePinned() == null, "denied query is unknown");
                    denied.PinnedNext = bound;
                    Check.True(provider.ObservePinned() == null, "unknown stays latched");
                }
            });
            suite.Add("Windows group-owner request race and guard-reason log helpers", delegate {
                // A legitimate first request may arrive before WaitForApprovedRequestAsync starts.
                Check.True(DirectGroupOwner.CanWaitForSingleRequest(false, true, false), "single request while advertising");
                Check.True(DirectGroupOwner.CanUsePendingRequest(false, true, false, true), "early first pending is consumed");
                Check.False(DirectGroupOwner.CanUsePendingRequest(false, true, false, false), "different or cleared pending rejected");
                // A second matching request sets ambiguity even after the completion source fired.
                Check.False(DirectGroupOwner.CanUsePendingRequest(false, true, true, true), "duplicate revokes pending");
                Check.False(DirectGroupOwner.CanUsePendingRequest(false, false, false, true), "advertising stop revokes pending");
                Check.False(DirectGroupOwner.CanUsePendingRequest(true, true, false, true), "released owner revokes pending");
                Check.False(DirectGroupOwner.CanWaitForSingleRequest(false, true, true), "ambiguous wait refused");
                Check.False(DirectGroupOwner.CanWaitForSingleRequest(false, false, false), "stopped wait refused");
                Check.True(DirectGroupOwner.SessionRemainsValid(false, true, false), "accepted single session");
                Check.False(DirectGroupOwner.SessionRemainsValid(false, true, true), "late duplicate invalidates session");
                Check.False(DirectGroupOwner.SessionRemainsValid(false, false, false), "stopped advertising invalidates session");
                Check.False(DirectGroupOwner.SessionRemainsValid(true, true, false), "released session invalid");
                Check.Equal("none", DirectSend.SafeLogReason(null), "missing reason");
                Check.Equal("none", DirectSend.SafeLogReason("  \r\n "), "blank reason");
                Check.Equal("Wi-Fi Direct stopped.", DirectSend.SafeLogReason("  Wi-Fi Direct \r\n stopped.  "), "single-line log reason");
                Check.Equal("say 'no' now", DirectSend.SafeLogReason("say \"no\" now"), "quotes sanitized");
                string longReason = DirectSend.SafeLogReason(new string('x', 400));
                Check.True(longReason.Length == 243 && longReason.EndsWith("...", StringComparison.Ordinal), "bounded reason");
            });
            suite.Add("Direct timing excludes resumed bytes and final verification", delegate {
                var t = new DirectSend.Timing();
                foreach (long i in new long[] { 1, 2, 3 })
                    t.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = i * 1000000000L,
                        TotalBytes = 3000000000L }, i == 3 ? 90 : i * 10);
                Check.True(t.Rate == 100.0, "progress window");
            });
            suite.Add("Regular Direct: TCP churn requires intact internet and interface evidence", delegate {
                Guid network = Guid.NewGuid();
                Check.True(DirectSend.NetworkIntact(false, true, network, network), "ordinary close");
                Check.False(DirectSend.NetworkIntact(false, false, network, network), "internet lost");
                Check.False(DirectSend.NetworkIntact(true, true, network, Guid.NewGuid()), "network changed");
                Check.False(DirectSend.NetworkIntact(null, true, network, network), "unknown TCP state");
                var prior = new HashSet<int> { 5, 26 };
                Check.True(DirectSend.IsNewWirelessPath(true, 13, prior, 0), "new wireless");
                Check.False(DirectSend.IsNewWirelessPath(true, 5, prior, 0), "LAN");
                Check.False(DirectSend.IsNewWirelessPath(false, 13, prior, 0), "not wireless");
                Check.False(DirectSend.IsNewWirelessPath(true, 14, prior, 13), "changed index");
                var adapters = new List<DirectAdapterRecord> {
                    new DirectAdapterRecord { Up = true, IfIndex = 13, Unicast = new List<string>{"192.168.49.6"} }
                };
                Check.True(DirectRouteEvaluator.MatchesConnectedIndex(adapters, "192.168.49.6", 13, 13), "endpoint index");
                Check.False(DirectRouteEvaluator.MatchesConnectedIndex(adapters, "192.168.49.6", 26, 13), "VPN route");
                adapters.Add(adapters[0]);
                Check.False(DirectRouteEvaluator.MatchesConnectedIndex(adapters, "192.168.49.6", 13, 13), "ambiguous");
            });
            suite.Add("Regular Direct monitor deducts sample duration from cadence", delegate {
                Check.Equal(120, DirectSend.RemainingDelay(0), "idle");
                Check.Equal(10, DirectSend.RemainingDelay(110), "busy");
                Check.Equal(0, DirectSend.RemainingDelay(420), "no added delay");
            });
            suite.Add("Direct sample budget follows setup cost and stays bounded", delegate {
                Check.Equal(360L, DirectSend.SampleBudget(0), "three cadences");
                Check.Equal(660L, DirectSend.SampleBudget(100), "measured cost");
                Check.Equal(2000L, DirectSend.SampleBudget(700), "slow association");
                Check.Equal(2000L, DirectSend.SampleBudget(long.MaxValue), "bounded");
            });
            suite.Add("Guarded Wi-Fi sender stage log is opt-in and leaves LAN alone", delegate {
                string previous = Environment.GetEnvironmentVariable("FASTSHARE_MEASURE_SEND");
                try {
                    using (var temp = new TempDir("stage-log")) {
                        var paths = new EnginePaths(Path.Combine(temp.Path, "profile"));
                        string file = Path.Combine(temp.Path, "sample.bin");
                        File.WriteAllText(file, "sample");
                        var req = new TransferRequest { Kind = OperationKind.Send, Transport = TransportKind.Wifi,
                            LocalIp = "192.168.49.6", PeerIp = "192.168.49.1", Port = 45000, PeerPin = Pin,
                            Offline = true, OfflinePrefix = 24, FilePath = file };
                        var engine = RequireEngine();
                        Environment.SetEnvironmentVariable("FASTSHARE_MEASURE_SEND", null);
                        var ordinary = FtxCommandBuilder.BuildSend(req, paths, engine).Arguments;
                        Check.False(ordinary.Contains("--measure"), "default");
                        Check.False(ordinary.Contains("--direct-stream"), "ordinary offline send");
                        req.DirectStream = true;
                        var direct = FtxCommandBuilder.BuildSend(req.Clone(), paths, engine).Arguments;
                        Check.True(direct.Contains("--direct-stream") && direct.Contains("--tls") &&
                            direct.Contains("--offline-prefix") && !direct.Contains("--measure"), "Direct defaults");
                        Environment.SetEnvironmentVariable("FASTSHARE_MEASURE_SEND", "1");
                        var args = FtxCommandBuilder.BuildSend(req, paths, engine).Arguments.ToList();
                        Check.True(args.Contains("--measure") && args.Contains("--require-local-ip") &&
                            args.Contains("--tls") && args.Contains("--offline-prefix"), "guarded profiling");
                        Check.Equal(Path.GetDirectoryName(paths.SendJournal),
                            Path.GetDirectoryName(args[args.IndexOf("--measure") + 1]), "local log");
                        req.Offline = false;
                        req.OfflinePrefix = 0;
                        var lan = FtxCommandBuilder.BuildSend(req, paths, engine).Arguments;
                        Check.False(lan.Contains("--measure") || lan.Contains("--direct-stream"), "LAN");
                    }
                } finally { Environment.SetEnvironmentVariable("FASTSHARE_MEASURE_SEND", previous); }
            });
            suite.Add("Fastest route charges setup and respects eligibility, ties and duration", delegate {
                var lan = new RouteEstimate(1, 50, 0);
                var direct = new RouteEstimate(17, 58, 0);
                Check.True(RouteEstimate.ChooseDirect(1000000000, lan, direct) == false, "small file");
                Check.True(RouteEstimate.ChooseDirect(10000000000, lan, direct) == true, "large file");
                Check.True(RouteEstimate.ChooseDirect(1000000000, lan, lan) == false, "tie");
                Check.True(RouteEstimate.ChooseDirect(20, null, direct) == true, "only Direct");
                Check.True(RouteEstimate.ChooseDirect(20, lan, null) == false, "only LAN");
                Check.True(RouteEstimate.ChooseDirect(0, null, direct) == null, "empty");
                Check.True(RouteEstimate.ChooseDirect(100000000001L, null, direct) == null, "size cap");
                Check.True(RouteEstimate.ChooseDirect(100000000000L, null, new RouteEstimate(10, 9, 1)) == null, "session cap");
                Check.True(RouteEstimate.ChooseDirect(100, null, new RouteEstimate(1, double.NaN, 1)) == null, "invalid");
            });
            suite.Add("Only complete verified sends train route estimates; approval delay excluded", delegate {
                var parser = new EngineOutputParser();
                var observation = new SendObservation();
                var lines = new[] { "FTX_AUTHENTICATED", "FTX_WAITING", "FTX_PROGRESS 0 100000000",
                    "FTX_PROGRESS 100000000 100000000", "transfer 1234567890abcdef complete" };
                var times = new double[] { 1, 2, 32, 34, 34.5 };
                for (int i = 0; i < lines.Length; i++) observation.Observe(parser.ParseLine(lines[i]), times[i]);
                Check.True(observation.Finish(35, 10, true) == null, "missing saved file");
                observation.Observe(new EngineEvent { Kind = EngineEventKind.FileSaved, Bytes = 100000000 }, 35);
                Check.True(observation.Finish(35, 10, false) == null, "missing receipt");
                var estimate = observation.Finish(35, 10, true);
                Check.Equal(11.0, estimate.Setup, "discovery, connection and TLS");
                Check.Equal(25.0, estimate.Rate, "one second prep and three for transfer and verification");
                observation.Observe(new EngineEvent { Kind = EngineEventKind.FileSkipped }, 36);
                Check.True(observation.Finish(36, 10, true) == null, "skip");
            });
            suite.Add("Route history isolates peers and paths, limits samples and tolerates damage", delegate {
                using (var temp = new TempDir("route-history")) {
                    var history = new RouteHistory(temp.Path, Pin, true);
                    var initial = new RouteEstimate(17, 58, 0);
                    for (int i = 1; i <= 9; i++) history.Record(new RouteEstimate(i, 10 * i, 1));
                    var estimate = new RouteHistory(temp.Path, Pin.ToUpperInvariant(), true).Estimate(initial);
                    Check.Equal(7, estimate.Count, "bounded");
                    Check.Equal(60.0, estimate.Rate, "median");
                    Check.Equal(6.0, estimate.Setup, "setup median");
                    Check.Equal(0, new RouteHistory(temp.Path, Pin, false).Estimate(initial).Count, "separate LAN");
                    Check.Equal(0, new RouteHistory(temp.Path, Pin2, true).Estimate(initial).Count, "separate pin");
                    string log = Directory.GetFiles(temp.Path, "route-*.csv").Single();
                    File.WriteAllText(log, "bad\n" + DateTime.UtcNow.Ticks + ",1,NaN\n" +
                        DateTime.UtcNow.AddDays(-31).Ticks + ",1,99\n");
                    Check.Equal(0, history.Estimate(initial).Count, "bad or expired");
                    history.Forget();
                    Check.False(File.Exists(log), "forgotten");
                }
            });
            suite.Add("Route timing separates setup, scaled preparation, payload and verification and excludes approval", delegate {
                var parser = new EngineOutputParser();
                var observation = new SendObservation();
                Check.False(observation.Authenticated, "not authenticated before marker");
                observation.Observe(parser.ParseLine("FTX_AUTHENTICATED"), 1);
                Check.True(observation.Authenticated, "authenticated after marker");
                observation.Observe(parser.ParseLine("FTX_WAITING"), 2);
                observation.Observe(parser.ParseLine("FTX_PROGRESS 0 100000000"), 10);
                observation.Observe(parser.ParseLine("FTX_PROGRESS 36000000 100000000"), 10.4);
                observation.Observe(parser.ParseLine("FTX_PROGRESS 81000000 100000000"), 10.9);
                observation.Observe(parser.ParseLine("FTX_PROGRESS 100000000 100000000"), 11.5);
                observation.Observe(new EngineEvent { Kind = EngineEventKind.TransferComplete }, 11.8);
                observation.Observe(new EngineEvent { Kind = EngineEventKind.FileSaved, Bytes = 100000000 }, 12.0);
                var estimate = observation.Finish(12, 10, true);
                Check.True(estimate != null, "verified estimate");
                Check.Equal(11.0, estimate.Setup, "setup");
                Check.True(Math.Abs(estimate.Preparation - 0.01) < 1e-9, "one second prep per 100 MB scales with bytes");
                Check.True(Math.Abs(estimate.Rate - 90.0) < 1e-6, "last pre-commit progress rate");
                double residual = 2.0 - 100.0 / 90.0;
                Check.True(Math.Abs(estimate.Verification - residual) < 1e-9, "verification is only the residual after extrapolated payload");
                Check.Equal(1, estimate.Count, "verified count");
                Check.False(estimate.CombinedRate, "not combined fallback");
                Check.Equal(0, estimate.Attempts, "attempts not attached to observation");
                Check.False(estimate.ReliableSample, "sparse");
                double at100 = estimate.Seconds(100000000);
                double at200 = estimate.Seconds(200000000);
                double observed = 10.0 + 2.0 + 12.0 - 10.0;
                Check.True(Math.Abs(at100 - observed) < 1e-6, "same bytes equals observed time minus approval");
                Check.True(Math.Abs(at200 - (11.0 + 2.0 + 200.0 / 90.0 + residual)) < 1e-6, "prep scales and verification stays fixed");
                Check.True(Math.Abs((at200 - at100) - (1.0 + 100.0 / 90.0)) < 1e-6, "incremental size cost");
                string described = estimate.Describe(100000000);
                Check.Contains(string.Format(CultureInfo.CurrentCulture, "{0:N2} s prep", 1.0), described, "prep is total seconds for this file");
                Check.NotContains("s/MB", described, "prep is not a per-MB display");
                Check.Contains(string.Format(CultureInfo.CurrentCulture, "{0:N2} s prep", 2.0), estimate.Describe(200000000), "prep total scales with file size");
                Check.Contains("1 verified send", described, "observation estimate reports its verified send");
                Check.NotContains("initial estimate", described, "observation estimate is not the initial estimate");
                Check.Contains("initial estimate", new RouteEstimate(1, 50, 0).Describe(100000000), "untrained estimate is initial");
            });
            suite.Add("Coarse route progress falls back to a labeled combined rate and keeps old timing", delegate {
                var observation = new SendObservation();
                observation.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, 1);
                observation.Observe(new EngineEvent { Kind = EngineEventKind.WaitingForReceiver }, 2);
                observation.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 100000000 }, 32);
                observation.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 100000000, TotalBytes = 100000000 }, 34);
                observation.Observe(new EngineEvent { Kind = EngineEventKind.TransferComplete }, 34.5);
                observation.Observe(new EngineEvent { Kind = EngineEventKind.FileSaved, Bytes = 100000000 }, 35);
                var estimate = observation.Finish(35, 10, true);
                Check.True(estimate != null, "coarse estimate");
                Check.Equal(11.0, estimate.Setup, "coarse setup");
                Check.Equal(25.0, estimate.Rate, "coarse combined rate");
                Check.Equal(0.0, estimate.Preparation, "coarse has no separate prep");
                Check.Equal(0.0, estimate.Verification, "coarse has no separate verification");
                Check.True(estimate.CombinedRate, "combined marker");
                Check.Equal(15.0, estimate.Seconds(100000000), "coarse total at observed size");
                Check.Equal(19.0, estimate.Seconds(200000000), "coarse size scaling");
                Check.Contains("combined rate fallback", estimate.Describe(100000000), "clearly labeled fallback");
                using (var temp = new TempDir("route-coarse")) {
                    var history = new RouteHistory(temp.Path, Pin, ShareRoute.WindowsDirect);
                    history.Record(estimate);
                    var learned = history.Estimate(new RouteEstimate(17, 58, 0));
                    Check.Equal(11.0, learned.Setup, "recorded coarse setup");
                    Check.Equal(25.0, learned.Rate, "recorded coarse rate");
                    Check.True(learned.CombinedRate, "learned combined marker");
                    Check.Equal(1, learned.Count, "one verified send");
                    Check.Equal(1, learned.Attempts, "verified send also counts as setup success");
                    Check.Contains("combined rate fallback", learned.Describe(100000000), "learned fallback label");
                    Check.Contains("1 verified send", learned.Describe(100000000), "verified count in description");
                    Check.Contains("1 attempt, 0 failed", learned.Describe(100000000), "attempt count in description");
                }
            });
            suite.Add("Finish counts extrapolated payload bytes once and falls back on negative or incoherent tails", delegate {
                var sparse = new SendObservation();
                sparse.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, 1);
                sparse.Observe(new EngineEvent { Kind = EngineEventKind.WaitingForReceiver }, 2);
                sparse.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 100000000 }, 10);
                sparse.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 10000000, TotalBytes = 100000000 }, 10.1);
                sparse.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 100000000, TotalBytes = 100000000 }, 11);
                sparse.Observe(new EngineEvent { Kind = EngineEventKind.TransferComplete }, 11.1);
                sparse.Observe(new EngineEvent { Kind = EngineEventKind.FileSaved, Bytes = 100000000 }, 11.2);
                var sparseEstimate = sparse.Finish(11.2, 10, true);
                Check.True(sparseEstimate != null, "sparse intermediate estimate");
                Check.Equal(11.0, sparseEstimate.Setup, "sparse setup");
                Check.True(Math.Abs(sparseEstimate.Rate - 100.0) < 1e-6, "sparse payload rate from one intermediate sample");
                Check.True(Math.Abs(sparseEstimate.Preparation - 0.01) < 1e-9, "sparse preparation");
                Check.True(Math.Abs(sparseEstimate.Verification - 0.2) < 1e-9, "residual excludes extrapolated payload bytes");
                Check.False(sparseEstimate.CombinedRate, "positive residual stays separated");
                double sparseObserved = 10.0 + 2.0 + 11.2 - 10.0;
                Check.True(Math.Abs(sparseEstimate.Seconds(100000000) - sparseObserved) < 1e-9,
                    "same bytes equals observed minus approval with sparse progress");

                var negative = new SendObservation();
                negative.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, 1);
                negative.Observe(new EngineEvent { Kind = EngineEventKind.WaitingForReceiver }, 2);
                negative.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 100000000 }, 10);
                negative.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 10000000, TotalBytes = 100000000 }, 10.1);
                negative.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 100000000, TotalBytes = 100000000 }, 10.15);
                negative.Observe(new EngineEvent { Kind = EngineEventKind.TransferComplete }, 10.18);
                negative.Observe(new EngineEvent { Kind = EngineEventKind.FileSaved, Bytes = 100000000 }, 10.2);
                var negativeEstimate = negative.Finish(10.2, 10, true);
                Check.True(negativeEstimate != null, "negative residual falls back instead of failing");
                Check.True(negativeEstimate.CombinedRate, "negative residual uses combined fallback");
                Check.True(Math.Abs(negativeEstimate.Rate - 100.0 / 1.2) < 1e-6, "combined fallback rate");
                double negativeObserved = 10.0 + 2.0 + 10.2 - 10.0;
                Check.True(Math.Abs(negativeEstimate.Seconds(100000000) - negativeObserved) < 1e-9,
                    "combined fallback still equals observed minus approval");

                var incoherent = new SendObservation();
                incoherent.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, 1);
                incoherent.Observe(new EngineEvent { Kind = EngineEventKind.WaitingForReceiver }, 2);
                incoherent.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 100000000 }, 10);
                incoherent.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 10000000, TotalBytes = 100000000 }, 10.1);
                incoherent.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 100000000, TotalBytes = 100000000 }, 10.5);
                incoherent.Observe(new EngineEvent { Kind = EngineEventKind.TransferComplete }, 10.55);
                incoherent.Observe(new EngineEvent { Kind = EngineEventKind.FileSaved, Bytes = 100000000 }, 10.6);
                var incoherentEstimate = incoherent.Finish(10.4, 10, true);
                Check.True(incoherentEstimate != null, "incoherent final progress timestamp falls back");
                Check.True(incoherentEstimate.CombinedRate, "incoherent final timestamp uses combined fallback");
                double incoherentObserved = 10.0 + 2.0 + 10.4 - 10.0;
                Check.True(Math.Abs(incoherentEstimate.Seconds(100000000) - incoherentObserved) < 1e-9,
                    "incoherent-tail fallback equals observed minus approval");
            });
            suite.Add("Route estimates use one majority cohort and count only rows actually used", delegate {
                using (var temp = new TempDir("route-cohort-separated")) {
                    var history = new RouteHistory(temp.Path, Pin, ShareRoute.Lan);
                    history.Record(new RouteEstimate(10, 0.01, 100, 1, 1));
                    history.Record(new RouteEstimate(20, 0.03, 300, 3, 1));
                    history.Record(new RouteEstimate(35, 400, 1));
                    var estimate = history.Estimate(new RouteEstimate(1, 50, 0));
                    Check.Equal(2, estimate.Count, "two separated rows used");
                    Check.False(estimate.CombinedRate, "separated majority selected");
                    Check.Equal(15.0, estimate.Setup, "separated setup median");
                    Check.True(Math.Abs(estimate.Preparation - 0.02) < 1e-9, "separated prep median");
                    Check.Equal(200.0, estimate.Rate, "separated rate median");
                    Check.Equal(2.0, estimate.Verification, "separated verification median");
                    Check.Equal(3, estimate.Attempts, "all outcomes still count");
                }
                using (var temp = new TempDir("route-cohort-combined")) {
                    var history = new RouteHistory(temp.Path, Pin, ShareRoute.Lan);
                    history.Record(new RouteEstimate(10, 0.01, 100, 1, 1));
                    history.Record(new RouteEstimate(30, 200, 1));
                    history.Record(new RouteEstimate(40, 400, 1));
                    var estimate = history.Estimate(new RouteEstimate(1, 50, 0));
                    Check.Equal(2, estimate.Count, "two combined rows used");
                    Check.True(estimate.CombinedRate, "combined majority selected");
                    Check.Equal(35.0, estimate.Setup, "combined setup median");
                    Check.Equal(300.0, estimate.Rate, "combined rate median");
                    Check.Equal(0.0, estimate.Preparation, "separated prep not mixed into combined");
                    Check.Equal(0.0, estimate.Verification, "separated verification not mixed into combined");
                    Check.Equal(3, estimate.Attempts, "all outcomes still count in combined cohort");
                }
                using (var temp = new TempDir("route-cohort-tie")) {
                    var history = new RouteHistory(temp.Path, Pin, ShareRoute.Lan);
                    history.Record(new RouteEstimate(10, 0.01, 100, 1, 1));
                    history.Record(new RouteEstimate(30, 200, 1));
                    var estimate = history.Estimate(new RouteEstimate(1, 50, 0));
                    Check.Equal(1, estimate.Count, "tie uses one separated row");
                    Check.False(estimate.CombinedRate, "tie prefers separated");
                    Check.Equal(10.0, estimate.Setup, "separated setup on tie");
                    Check.True(Math.Abs(estimate.Preparation - 0.01) < 1e-9, "separated prep on tie");
                    Check.Equal(100.0, estimate.Rate, "separated rate on tie");
                    Check.Equal(1.0, estimate.Verification, "separated verification on tie");
                    Check.Equal(2, estimate.Attempts, "all outcomes still count on tie");
                }
            });
            suite.Add("ShareRoute histories isolate each route and never ingest the legacy pooled Direct history", delegate {
                using (var temp = new TempDir("route-isolation")) {
                    var initial = new RouteEstimate(17, 58, 0);
                    var lan = new RouteHistory(temp.Path, Pin, ShareRoute.Lan);
                    var android = new RouteHistory(temp.Path, Pin, ShareRoute.AndroidDirect);
                    var windows = new RouteHistory(temp.Path, Pin, ShareRoute.WindowsDirect);
                    var legacy = new RouteHistory(temp.Path, Pin, true);
                    legacy.Record(new RouteEstimate(4, 20, 1));
                    var legacyEstimate = legacy.Estimate(initial);
                    Check.Equal(1, legacyEstimate.Count, "legacy pooled direct keeps working");
                    Check.Equal(20.0, legacyEstimate.Rate, "legacy direct rate");
                    Check.Equal(1, legacyEstimate.Attempts, "legacy direct attempt");
                    var ignoredAndroid = android.Estimate(initial);
                    var ignoredWindows = windows.Estimate(initial);
                    Check.Equal(0, ignoredAndroid.Count, "AndroidDirect ignores pooled direct verified rows");
                    Check.Equal(0, ignoredAndroid.Attempts, "AndroidDirect ignores pooled direct outcomes");
                    Check.Equal(0, ignoredWindows.Count, "WindowsDirect ignores pooled direct verified rows");
                    Check.Equal(0, ignoredWindows.Attempts, "WindowsDirect ignores pooled direct outcomes");
                    Check.Equal(0, new RouteHistory(temp.Path, Pin, false).Estimate(initial).Count, "legacy LAN initially separate");
                    lan.Record(new RouteEstimate(1, 50, 1));
                    android.Record(new RouteEstimate(2, 40, 1));
                    windows.Record(new RouteEstimate(3, 30, 1));
                    var lanEstimate = lan.Estimate(initial);
                    var androidEstimate = android.Estimate(initial);
                    var windowsEstimate = windows.Estimate(initial);
                    var legacyAgain = new RouteHistory(temp.Path, Pin, true).Estimate(initial);
                    var legacyLan = new RouteHistory(temp.Path, Pin, false).Estimate(initial);
                    Check.True(lanEstimate.Setup == 1.0 && lanEstimate.Rate == 50.0 && lanEstimate.Count == 1 && lanEstimate.Attempts == 1, "LAN isolated");
                    Check.True(androidEstimate.Setup == 2.0 && androidEstimate.Rate == 40.0 && androidEstimate.Count == 1 && androidEstimate.Attempts == 1, "AndroidDirect isolated");
                    Check.True(windowsEstimate.Setup == 3.0 && windowsEstimate.Rate == 30.0 && windowsEstimate.Count == 1 && windowsEstimate.Attempts == 1, "WindowsDirect isolated");
                    Check.True(legacyAgain.Setup == 4.0 && legacyAgain.Rate == 20.0 && legacyAgain.Count == 1 && legacyAgain.Attempts == 1, "legacy pooled direct isolated");
                    Check.True(legacyLan.Setup == 1.0 && legacyLan.Rate == 50.0 && legacyLan.Count == 1 && legacyLan.Attempts == 1, "bool false shares LAN");
                    string[] files = Directory.GetFiles(temp.Path, "route-*.csv");
                    Check.Equal(4, files.Length, "four independent history files");
                    Check.True(files.Any(f => f.EndsWith("-lan.csv", StringComparison.Ordinal)), "LAN path label");
                    Check.True(files.Any(f => f.EndsWith("-android-direct.csv", StringComparison.Ordinal)), "AndroidDirect path label");
                    Check.True(files.Any(f => f.EndsWith("-windows-direct.csv", StringComparison.Ordinal)), "WindowsDirect path label");
                    Check.True(files.Any(f => f.EndsWith("-direct.csv", StringComparison.Ordinal) &&
                        !f.EndsWith("-android-direct.csv", StringComparison.Ordinal) &&
                        !f.EndsWith("-windows-direct.csv", StringComparison.Ordinal)), "legacy direct path label");
                    Check.False(files.Any(f => Path.GetFileName(f).IndexOf(Pin, StringComparison.OrdinalIgnoreCase) >= 0), "file names use hashed pin");
                    windows.Forget();
                    Check.False(File.Exists(files.Single(f => f.EndsWith("-windows-direct.csv", StringComparison.Ordinal))), "forgot WindowsDirect file");
                    Check.Equal(0, windows.Estimate(initial).Count, "forgot WindowsDirect estimate");
                    Check.Equal(1, android.Estimate(initial).Count, "AndroidDirect survives other forget");
                    Check.Equal(1, legacy.Estimate(initial).Count, "legacy survives other forget");
                    Check.Equal(3, Directory.GetFiles(temp.Path, "route-*.csv").Length, "only targeted route removed");
                }
            });
            suite.Add("Route estimates take independent medians of recent verified components", delegate {
                using (var temp = new TempDir("route-median")) {
                    var history = new RouteHistory(temp.Path, Pin, ShareRoute.Lan);
                    for (int i = 1; i <= 9; i++) history.Record(new RouteEstimate(i, i * 0.1, i * 10, i * 0.5, 1));
                    var initial = new RouteEstimate(1, 50, 0);
                    var estimate = new RouteHistory(temp.Path, Pin, ShareRoute.Lan).Estimate(initial);
                    Check.Equal(7, estimate.Count, "latest seven verified");
                    Check.Equal(6.0, estimate.Setup, "setup median");
                    Check.True(Math.Abs(estimate.Preparation - 0.6) < 1e-9, "preparation median");
                    Check.Equal(60.0, estimate.Rate, "payload rate median");
                    Check.Equal(3.0, estimate.Verification, "verification median");
                    Check.False(estimate.CombinedRate, "decomposed components preserved");
                    Check.Equal(9, estimate.Attempts, "all nine verified sends are establishment attempts in the 100-outcome window");
                    Check.Equal(0, estimate.Failures, "no failures");
                    Check.False(estimate.ReliableSample, "nine attempts are below the 30-attempt gate");
                    double expected = 6.0 + 0.6 * 10.0 + 10.0 / 60.0 + 3.0;
                    Check.True(Math.Abs(estimate.Seconds(10000000) - expected) < 1e-6, "median success time");
                    Check.Equal(estimate.Seconds(10000000), estimate.ExpectedSeconds(10000000, 99), "sparse returns success-only");
                    string described = estimate.Describe(10000000);
                    Check.Contains("7 verified sends", described, "verified count");
                    Check.Contains("7 verified sends, 9 attempts, 0 failed", described, "seven-row median window and nine-attempt outcome window");
                    Check.NotContains("%", described, "probability hidden below attempt gate");
                    Check.NotContains("established", described, "reliability hidden below attempt gate");
                }
            });
            suite.Add("Route reliability uses empirical probability, mean failure time, 30-attempt gate and one fallback", delegate {
                var calibrated = new RouteEstimate(10, 0, 50, 0, 5, 40, 4, 3.0, true, false);
                Check.Equal(30.0, calibrated.Seconds(1000000000), "success time");
                Check.True(Math.Abs(calibrated.ExpectedSeconds(1000000000, 42) - 31.5) < 1e-9, "0.9 success plus 0.1 failure and fallback");
                var reliableAll = new RouteEstimate(10, 0, 50, 0, 5, 40, 0, 0, true, false);
                Check.Equal(30.0, reliableAll.ExpectedSeconds(1000000000, 42), "no failures means success-only");
                var sparse = new RouteEstimate(10, 0, 50, 0, 5, 29, 4, 3.0, false, false);
                Check.Equal(30.0, sparse.ExpectedSeconds(1000000000, 42), "sparse ignores failures and fallback");
                var invalidReliable = new RouteEstimate(10, 0, 50, 0, 5, 29, 4, 3.0, true, false);
                Check.Equal(double.PositiveInfinity, invalidReliable.ExpectedSeconds(1000000000, 42), "reliable requires 30 attempts");
                Check.Equal(double.PositiveInfinity, calibrated.ExpectedSeconds(-1, 42), "negative bytes fail closed");
                Check.Equal(double.PositiveInfinity, calibrated.ExpectedSeconds(1000000000, double.NaN), "NaN fallback fails closed");
                Check.Equal(double.PositiveInfinity, calibrated.ExpectedSeconds(1000000000, double.PositiveInfinity), "infinite fallback fails closed");
                Check.Equal(double.PositiveInfinity, calibrated.ExpectedSeconds(1000000000, -1), "negative fallback fails closed");
                string sparseText = sparse.Describe(1000000000);
                Check.NotContains("%", sparseText, "sparse probability hidden");
                Check.NotContains("established", sparseText, "sparse reliability hidden");
                Check.Contains("40 attempts, 4 failed", calibrated.Describe(1000000000), "reliable counts shown");
                Check.Contains("established", calibrated.Describe(1000000000), "reliable probability shown");
                using (var temp = new TempDir("route-reliability")) {
                    var history = new RouteHistory(temp.Path, Pin, ShareRoute.Lan);
                    var initial = new RouteEstimate(17, 58, 0);
                    history.Record(new RouteEstimate(10, 0.01, 50, 1, 1));
                    for (int i = 0; i < 29; i++) history.RecordFailure(2.0);
                    var estimate = history.Estimate(initial);
                    Check.Equal(1, estimate.Count, "verified count");
                    Check.Equal(30, estimate.Attempts, "one verified success plus 29 failures");
                    Check.Equal(29, estimate.Failures, "failures counted");
                    Check.True(estimate.ReliableSample, "30 valid attempts with verified history");
                    double expected = (1.0 / 30.0) * 41.0 + (29.0 / 30.0) * (2.0 + 40.0);
                    Check.True(Math.Abs(estimate.ExpectedSeconds(1000000000, 40) - expected) < 1e-9, "empirical expected time");
                    Check.Contains("1 verified send", estimate.Describe(1000000000), "single verified count");
                    Check.Contains("30 attempts, 29 failed", estimate.Describe(1000000000), "history counts");
                    Check.Contains("established", estimate.Describe(1000000000), "reliable probability");
                    history.RecordEstablished();
                    var afterEstablished = history.Estimate(initial);
                    Check.Equal(1, afterEstablished.Count, "established success adds no verified throughput");
                    Check.Equal(31, afterEstablished.Attempts, "established success counts as attempt");
                    Check.Equal(29, afterEstablished.Failures, "failures unchanged");
                    double expectedAfter = (2.0 / 31.0) * 41.0 + (29.0 / 31.0) * (2.0 + 40.0);
                    Check.True(Math.Abs(afterEstablished.ExpectedSeconds(1000000000, 40) - expectedAfter) < 1e-9, "empirical p updated");
                    var establishedOnly = new RouteHistory(temp.Path, Pin, ShareRoute.AndroidDirect);
                    for (int i = 0; i < 30; i++) establishedOnly.RecordEstablished();
                    var noVerifiedInitial = new RouteEstimate(17, 0.02, 58, 0.5, 0);
                    var pending = establishedOnly.Estimate(noVerifiedInitial);
                    Check.Equal(0, pending.Count, "no verified history yet");
                    Check.Equal(30, pending.Attempts, "30 setup successes");
                    Check.Equal(0, pending.Failures, "no failures");
                    Check.False(pending.ReliableSample, "attempts alone are not a reliable sample");
                    Check.Equal(pending.Seconds(1000000000), pending.ExpectedSeconds(1000000000, 100), "pending stays success-only");
                    Check.Contains("initial estimate", pending.Describe(1000000000), "initial label retained");
                    Check.Contains("30 attempts, 0 failed", pending.Describe(1000000000), "attempts shown on initial");
                    Check.NotContains("established", pending.Describe(1000000000), "reliability hidden without verified history");
                    establishedOnly.Record(new RouteEstimate(10, 0, 50, 0, 1));
                    var ready = establishedOnly.Estimate(initial);
                    Check.Equal(1, ready.Count, "verified history arrives");
                    Check.Equal(31, ready.Attempts, "established outcomes plus verified send");
                    Check.Equal(0, ready.Failures, "no failures");
                    Check.True(ready.ReliableSample, "30+ attempts and verified history");
                    Check.Equal(30.0, ready.ExpectedSeconds(1000000000, 40), "reliable all-success stays success-only");
                }
            });
            suite.Add("Route history ignores invalid inputs, bounds outcomes to 100 and expires old rows", delegate {
                using (var temp = new TempDir("route-bounds")) {
                    var initial = new RouteEstimate(17, 58, 0);
                    var history = new RouteHistory(temp.Path, Pin, ShareRoute.WindowsDirect);
                    Check.True(history.Estimate(null) == null, "null initial fails closed");
                    Check.Equal(double.PositiveInfinity, new RouteEstimate(1, double.NaN, 0).Seconds(10), "invalid setup fails closed");
                    Check.Equal(double.PositiveInfinity, new RouteEstimate(1, 50, 0).Seconds(-1), "negative bytes fail closed");
                    Check.Equal(double.PositiveInfinity, new RouteEstimate(1, -0.1, 50, 0, 0).Seconds(10), "negative prep fails closed");
                    Check.Equal(double.PositiveInfinity, new RouteEstimate(1, 0.1, 50, -1, 0).Seconds(10), "negative verification fails closed");
                    Check.Equal(double.PositiveInfinity, new RouteEstimate(1, 50, 0).ExpectedSeconds(10, double.NaN), "sparse invalid fallback still fails closed");
                    history.Record(null);
                    history.Record(new RouteEstimate(1, double.NaN, 1));
                    history.Record(new RouteEstimate(-1, 50, 1));
                    history.Record(new RouteEstimate(1, 0.1, 50, -1, 1));
                    history.RecordFailure(double.NaN);
                    history.RecordFailure(double.PositiveInfinity);
                    history.RecordFailure(-0.1);
                    history.RecordFailure(86401);
                    var empty = history.Estimate(initial);
                    Check.Equal(0, empty.Count, "invalid records add no verified rows");
                    Check.Equal(0, empty.Attempts, "invalid records add no outcomes");
                    history.Record(new RouteEstimate(10, 0, 50, 0, 1));
                    for (int i = 0; i < 100; i++) history.RecordFailure(2.0);
                    var bounded = history.Estimate(initial);
                    Check.Equal(1, bounded.Count, "verified history is independent of outcome cap");
                    Check.Equal(100, bounded.Attempts, "establishment outcomes capped at 100");
                    Check.Equal(100, bounded.Failures, "oldest success outcome aged out of bounded outcomes");
                    Check.True(bounded.ReliableSample, "bounded valid outcomes plus verified history");
                    Check.True(Math.Abs(bounded.ExpectedSeconds(1000000000, 40) - 42.0) < 1e-9, "all-failure bounded expectation");
                    string file = Directory.GetFiles(temp.Path, "route-*-windows-direct.csv").Single();
                    string expired = DateTime.UtcNow.AddDays(-31).Ticks.ToString(CultureInfo.InvariantCulture);
                    string fresh = DateTime.UtcNow.Ticks.ToString(CultureInfo.InvariantCulture);
                    File.AppendAllText(file, "E," + expired + ",1,0\nE," + expired + ",0,1\nE," + fresh + ",2,0\nE," + fresh + ",0,NaN\n");
                    var afterBadRows = history.Estimate(initial);
                    Check.Equal(1, afterBadRows.Count, "bad rows do not change verified history");
                    Check.Equal(100, afterBadRows.Attempts, "expired and malformed outcomes ignored");
                    Check.Equal(100, afterBadRows.Failures, "expired and malformed failures ignored");
                }
            });
            suite.Add("Timing observation rejects invalid or inconsistent events and Authenticated fails closed", delegate {
                var duplicate = new SendObservation();
                duplicate.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, 1);
                duplicate.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, 2);
                Check.True(duplicate.Authenticated, "first successful authentication survives invalid duplicate marker");
                var nonFinite = new SendObservation();
                nonFinite.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, double.NaN);
                Check.False(nonFinite.Authenticated, "non-finite authentication invalid");
                var skipped = new SendObservation();
                skipped.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, 1);
                skipped.Observe(new EngineEvent { Kind = EngineEventKind.FileSkipped }, 2);
                Check.True(skipped.Authenticated, "post-auth skipped file keeps successful authentication");
                var badThroughput = new SendObservation();
                badThroughput.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, 1);
                badThroughput.Observe(new EngineEvent { Kind = EngineEventKind.WaitingForReceiver }, 2);
                badThroughput.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 100000000 }, 3);
                badThroughput.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 60000000, TotalBytes = 100000000 }, 4);
                badThroughput.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 50000000, TotalBytes = 100000000 }, 5);
                Check.True(badThroughput.Authenticated, "invalid throughput keeps successful authentication");
                var zeroPayload = new SendObservation();
                zeroPayload.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, 1);
                zeroPayload.Observe(new EngineEvent { Kind = EngineEventKind.WaitingForReceiver }, 2);
                zeroPayload.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 100000000 }, 3);
                zeroPayload.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 50000000, TotalBytes = 100000000 }, 3);
                zeroPayload.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 100000000, TotalBytes = 100000000 }, 4);
                zeroPayload.Observe(new EngineEvent { Kind = EngineEventKind.TransferComplete }, 4.5);
                zeroPayload.Observe(new EngineEvent { Kind = EngineEventKind.FileSaved, Bytes = 100000000 }, 5);
                Check.True(zeroPayload.Finish(5, 0, true) == null, "zero-duration payload sample rejected");
                var backwards = new SendObservation();
                backwards.Observe(new EngineEvent { Kind = EngineEventKind.Authenticated }, 1);
                backwards.Observe(new EngineEvent { Kind = EngineEventKind.WaitingForReceiver }, 2);
                backwards.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 100000000 }, 3);
                backwards.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 40000000, TotalBytes = 100000000 }, 4);
                backwards.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 80000000, TotalBytes = 100000000 }, 3.5);
                backwards.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 100000000, TotalBytes = 100000000 }, 5);
                backwards.Observe(new EngineEvent { Kind = EngineEventKind.TransferComplete }, 5.5);
                backwards.Observe(new EngineEvent { Kind = EngineEventKind.FileSaved, Bytes = 100000000 }, 6);
                Check.True(backwards.Finish(6, 0, true) == null, "backwards progress time rejected");
            });
            RegisterProgress(suite);
            RegisterPairing(suite);
            RegisterDevices(suite);
            RegisterWifi(suite);
            suite.Add("Direct monitor rejects stale, ambiguous or incomplete preservation evidence", delegate
            {
                var sample = new FastShare.WiFiDirect.Windows.Passive.PassiveRawObservation {
                    Wifi = true, Vpn = true, Routes = true, Tcp = true, Foreground = true
                };
                Check.True(FastShare.WiFiDirect.Windows.Passive.PassiveSampleEvaluator.Evaluate(1, 100, 100, sample, true).Healthy, "complete evidence");
                Check.False(FastShare.WiFiDirect.Windows.Passive.PassiveSampleEvaluator.Evaluate(2, 200, 101, sample, true).Healthy, "slow sample");
                Check.False(FastShare.WiFiDirect.Windows.Passive.PassiveSampleEvaluator.Evaluate(3, 300, 10, sample, null).Healthy, "unknown access point");
                sample.Foreground = false;
                Check.False(FastShare.WiFiDirect.Windows.Passive.PassiveSampleEvaluator.Evaluate(4, 400, 10, sample, true).Healthy, "lost foreground");
            });
            RegisterUsb(suite);
            RegisterNearbyAndOffer(suite);
            RegisterDropFiles(suite);
            suite.Add("Native selection keeps folder intent explicit and validates every file", delegate {
                using (var temp = new TempDir("selection"))
                {
                    var paths = new EnginePaths(Path.Combine(temp.Path, "profile"));
                    string engine = RequireEngine();
                    var request = new TransferRequest { Kind = OperationKind.Send, LocalIp = "192.168.1.10",
                        PeerIp = "192.168.1.50", Port = 9440, PeerPin = Pin, FilePath = temp.Path };
                    Check.Throws<ArgumentException>(() => FtxCommandBuilder.BuildSend(request, paths, engine), "no accidental recursion");
                    request.SendFolder = true;
                    var folder = FtxCommandBuilder.BuildSend(request.Clone(), paths, engine);
                    Check.True(folder.Arguments.Contains("--folder"), "explicit folder");
                    request.SendFolder = false;
                    request.FilePath = Path.Combine(temp.Path, "one.txt");
                    var second = Path.Combine(temp.Path, "two.txt");
                    File.WriteAllText(request.FilePath, "one");
                    File.WriteAllText(second, "two");
                    request.ExtraFiles = new[] { second };
                    var multi = FtxCommandBuilder.BuildSend(request.Clone(), paths, engine);
                    Check.Equal(second, multi.Arguments.Last(), "second file");
                    Check.False(multi.Arguments.Contains("--folder"), "files only");
                    request.ExtraFiles[0] = request.FilePath;
                    Check.Throws<ArgumentException>(() => FtxCommandBuilder.BuildSend(request, paths, engine), "duplicate leaf");
                }
            });
            suite.Add("Receipt requires key exchange and saved outcome", delegate {
                var parser = new EngineOutputParser();
                parser.ParseLine("key-exchange X25519MLKEM768");
                parser.ParseLine("transfer 0123456789abcdef0123456789abcdef complete");
                parser.ParseLine("file-sha256 " + new string('a', 64));
                Check.True(parser.Receipt == null, "no premature receipt");
                parser.ParseLine("Note.txt -> Note.txt (15 bytes, saved)");
                Check.True(parser.Receipt.Contains("X25519MLKEM768"), "hybrid label");
                Check.True(parser.Receipt.Contains(new string('a', 64)), "digest");
            });
            RegisterQrBitmap(suite);
            RegisterOfflineWifi(suite);
            RegisterDirectReuse(suite);
        }

        private static void RegisterDirectReuse(TestSuite suite)
        {
            const string R1 = "1111111111111111111111111111111111111111111111111111111111111111.fsreceipt";
            const string R2 = "2222222222222222222222222222222222222222222222222222222222222222.fsreceipt";

            suite.Add("Direct reuse arguments: second file plus --direct-reuse alongside --direct-stream before --", delegate {
                using (var temp = new TempDir("direct-reuse-args")) {
                    var paths = new EnginePaths(Path.Combine(temp.Path, "profile"));
                    string engine = RequireEngine();
                    string first = Path.Combine(temp.Path, "one.bin");
                    string second = Path.Combine(temp.Path, "two.bin");
                    File.WriteAllText(first, "one");
                    File.WriteAllText(second, "two");
                    var pair = new TransferRequest { Kind = OperationKind.Send, Transport = TransportKind.Wifi,
                        LocalIp = "192.168.49.6", PeerIp = "192.168.49.1", Port = 45000, PeerPin = Pin,
                        Offline = true, OfflinePrefix = 24, DirectStream = true, DirectReuse = true, FilePath = first, ExtraFiles = new string[] { second } };
                    string[] args = FtxCommandBuilder.BuildSend(pair.Clone(), paths, engine).Arguments;
                    int stream = Array.IndexOf(args, "--direct-stream");
                    int reuse = Array.IndexOf(args, "--direct-reuse");
                    int dash = Array.IndexOf(args, "--");
                    Check.True(stream >= 0 && reuse == stream + 1, "reuse flag sits alongside direct-stream");
                    Check.True(reuse < dash, "direct reuse flag is before the positional separator");
                    Check.Equal(first, args[dash + 1], "first positional file");
                    Check.Equal(second, args[dash + 2], "second positional file");
                    Check.Equal(dash + 3, args.Length, "exactly two positional files");
                    Check.False(args.Contains("--folder") || args.Contains("--measure"), "no folder or profiling flags");

                    pair.ExtraFiles = null;
                    pair.DirectReuse = false;
                    string[] single = FtxCommandBuilder.BuildSend(pair.Clone(), paths, engine).Arguments;
                    Check.True(single.Contains("--direct-stream") && !single.Contains("--direct-reuse"), "single Direct unchanged");
                    Check.Equal(first, single[single.Length - 1], "single positional file unchanged");

                    var normal = pair.Clone();
                    normal.Offline = false; normal.OfflinePrefix = 0; normal.DirectStream = false; normal.DirectReuse = false; normal.ExtraFiles = new string[] { second };
                    string[] lan = FtxCommandBuilder.BuildSend(normal, paths, engine).Arguments;
                    Check.False(lan.Contains("--direct-stream") || lan.Contains("--direct-reuse"), "normal multi-file send unchanged");
                    Check.Equal(second, lan[lan.Length - 1], "normal multi-file second positional");

                    pair.DirectStream = true; pair.DirectReuse = true; pair.ExtraFiles = new string[] { second, Path.Combine(temp.Path, "three.bin") };
                    File.WriteAllText(pair.ExtraFiles[1], "three");
                    Check.Throws<ArgumentException>(() => FtxCommandBuilder.BuildSend(pair, paths, engine), "Direct rejects a third file");
                }
            });

            suite.Add("Direct two-file selection validates both local files, 1..100GB each and revalidates after review", delegate {
                using (var temp = new TempDir("direct-reuse-validate")) {
                    string one = Path.Combine(temp.Path, "one.bin");
                    string two = Path.Combine(temp.Path, "two.bin");
                    File.WriteAllBytes(one, new byte[1024]);
                    File.WriteAllBytes(two, new byte[2048]);
                    string[] files; long[] lengths; string error;
                    Check.True(DirectSend.TryValidateDirectFiles(one, new string[] { two }, out files, out lengths, out error), "pair valid: " + error);
                    Check.True(files.Length == 2 && files[0] == one && files[1] == two, "both normalized paths returned");
                    Check.True(lengths[0] == 1024 && lengths[1] == 2048, "both exact sizes returned");
                    Check.True(DirectSend.TryValidateDirectFiles(one, null, out files, out lengths, out error) && files.Length == 1, "single valid");
                    Check.False(DirectSend.TryValidateDirectFiles(one, new string[] { two, one }, out files, out lengths, out error), "more than one extra refused");
                    string folder = Path.Combine(temp.Path, "folder");
                    Directory.CreateDirectory(folder);
                    Check.False(DirectSend.TryValidateDirectFiles(folder, new string[] { two }, out files, out lengths, out error), "folder as first refused");
                    Check.False(DirectSend.TryValidateDirectFiles(one, new string[] { folder }, out files, out lengths, out error), "folder as second refused");
                    string zero = Path.Combine(temp.Path, "empty.bin");
                    File.WriteAllBytes(zero, new byte[0]);
                    Check.False(DirectSend.TryValidateDirectFiles(one, new string[] { zero }, out files, out lengths, out error), "zero-byte second refused");
                    Check.Contains("1 byte and 100 GB", error, "size error explains both limits");
                    string large = Path.Combine(temp.Path, "large.bin");
                    using (FileStream sparse = File.Create(large)) sparse.SetLength(100000000001L);
                    Check.False(DirectSend.TryValidateDirectFiles(one, new string[] { large }, out files, out lengths, out error), "over 100 GB refused");
                    string sub = Path.Combine(temp.Path, "sub");
                    Directory.CreateDirectory(sub);
                    string duplicate = Path.Combine(sub, "two.bin");
                    File.WriteAllBytes(duplicate, new byte[8]);
                    Check.False(DirectSend.TryValidateDirectFiles(two, new string[] { duplicate }, out files, out lengths, out error), "duplicate leaf names refused");
                    Check.False(DirectSend.TryValidateDirectFiles(one, new string[] { one }, out files, out lengths, out error), "same file twice refused");
                    Check.True(DirectSend.TryRevalidateDirectFiles(one, new string[] { two }, new long[] { 1024, 2048 }, out files, out lengths, out error), "unchanged revalidation");
                    File.AppendAllText(two, "changed");
                    Check.False(DirectSend.TryRevalidateDirectFiles(one, new string[] { two }, new long[] { 1024, 2048 }, out files, out lengths, out error), "changed size refused");
                    Check.Contains("changed after review", error, "revalidation error");
                    File.Delete(one);
                    Check.False(DirectSend.TryValidateDirectFiles(one, new string[] { two }, out files, out lengths, out error), "deleted file refused");
                }
            });

            suite.Add("FTX_REUSED parser: strict lowercase marker, reset second-stage state and distinct receipts", delegate {
                var parser = new EngineOutputParser();
                parser.ParseLine("FTX_RECEIPT " + R1);
                parser.ParseLine("FTX_PROGRESS 500 1000");
                parser.ParseLine("transfer " + new string('a', 32) + " complete");
                parser.ParseLine("C:\\in\\one.bin -> C:\\out\\one.bin (1000 bytes, saved)");
                Check.True(parser.TransferCompleteSeen && parser.Files.Count == 1 && parser.SignedReceipt == R1, "first transfer seen");
                foreach (string bad in new string[] {
                    "FTX_REUSED " + R1.ToUpperInvariant(), "FTX_REUSED " + new string('1', 63) + ".fsreceipt",
                    "FTX_REUSED " + R1 + " extra", "FTX_REUSED " + R1.Replace(".fsreceipt", ".FSRECEIPT"),
                    "FTX_REUSED  " + R1, "ftx_reused " + R1, "FTX_REUSED " + R1.Replace("1111", "zzzz") })
                {
                    Check.True(parser.ParseLine(bad) == null, "malformed marker ignored: " + bad);
                }
                Check.False(parser.ReusedSeen, "malformed markers do not set reuse");
                EngineEvent marker = parser.ParseLine("FTX_REUSED " + R1);
                Check.True(marker != null && marker.Kind == EngineEventKind.Reused && marker.Text == R1, "strict marker event");
                Check.True(parser.ReusedSeen && parser.ReusedReceipt == R1 && parser.PairFirstVerified, "first verified by matching marker");
                Check.True(parser.LastProgressDone == 0 && parser.LastPreparingDone == 0 && !parser.TransferCompleteSeen && parser.Files.Count == 0 && parser.SignedReceipt == null,
                    "second transfer starts with clean parser state");
                parser.ParseLine("FTX_PREPARING 0 2000");
                parser.ParseLine("FTX_PROGRESS 0 2000");
                parser.ParseLine("FTX_RECEIPT " + R2);
                Check.False(parser.PairSecondVerified, "receipt alone is not verified second transfer");
                parser.ParseLine("transfer " + new string('b', 32) + " complete");
                parser.ParseLine("key-exchange X25519MLKEM768");
                parser.ParseLine("file-sha256 " + new string('c', 64));
                parser.ParseLine("C:\\in\\two.bin -> C:\\out\\two.bin (2000 bytes, saved)");
                Check.True(parser.PairSecondVerified, "complete pair verified");
                Check.True(parser.FirstSignedReceipt == R1 && parser.SignedReceipt == R2 && parser.Files.Count == 1 && parser.Receipt != null,
                    "distinct receipts and only second file result retained");
            });

            suite.Add("FTX_REUSED parser rejects missing, mismatched, duplicate and same receipts", delegate {
                var missing = new EngineOutputParser();
                missing.ParseLine("FTX_RECEIPT " + R1);
                missing.ParseLine("FTX_RECEIPT " + R2);
                missing.ParseLine("transfer " + new string('a', 32) + " complete");
                Check.False(missing.ReusedSeen || missing.PairSecondVerified, "missing marker never verifies pair");

                var same = new EngineOutputParser();
                same.ParseLine("FTX_RECEIPT " + R1);
                Check.True(same.ParseLine("FTX_REUSED " + R1) != null, "first marker accepted");
                same.ParseLine("FTX_RECEIPT " + R1);
                same.ParseLine("transfer " + new string('a', 32) + " complete");
                Check.False(same.PairSecondVerified, "identical receipts rejected");
                Check.Contains("same signed receipt", same.PairProtocolError, "same receipt reason");

                var mismatch = new EngineOutputParser();
                mismatch.ParseLine("FTX_RECEIPT " + R1);
                Check.True(mismatch.ParseLine("FTX_REUSED " + R2) != null, "mismatch marker still resets UI");
                Check.False(mismatch.PairFirstVerified || mismatch.PairSecondVerified, "marker must match first receipt");
                Check.Contains("does not match", mismatch.PairProtocolError, "mismatch reason");

                var early = new EngineOutputParser();
                early.ParseLine("FTX_REUSED " + R1);
                Check.False(early.PairFirstVerified, "marker before first receipt cannot verify");
                Check.Contains("before the first", early.PairProtocolError, "early marker reason");

                var duplicate = new EngineOutputParser();
                duplicate.ParseLine("FTX_RECEIPT " + R1);
                duplicate.ParseLine("FTX_REUSED " + R1);
                Check.True(duplicate.ParseLine("FTX_REUSED " + R1) == null, "duplicate marker is not emitted");
                Check.Contains("more than one reuse marker", duplicate.PairProtocolError, "duplicate marker reason");
            });

            suite.Add("Direct pair outcome requires marker and distinct receipts and keeps first verified on second failure", delegate {
                var good = new EngineOutputParser();
                good.ParseLine("FTX_RECEIPT " + R1);
                good.ParseLine("FTX_REUSED " + R1);
                good.ParseLine("FTX_RECEIPT " + R2);
                good.ParseLine("transfer " + new string('b', 32) + " complete");
                var ok = EngineActions.InterpretDirectPairOutcome(new ProcessOutcome { Started = true, ExitCode = 0 }, good,
                    "C:\\in\\one.bin", "C:\\in\\two.bin", 1000000, 2000000);
                Check.Equal(StatusKind.Success, ok.Kind, "verified pair success");
                Check.Contains("Verified", ok.Title, "verified title");
                Check.Contains("one.bin", ok.Detail, "first name in success");
                Check.Contains("two.bin", ok.Detail, "second name in success");
                Check.Contains(R1, ok.Detail, "first receipt displayed");
                Check.Contains(R2, ok.Detail, "second receipt displayed");

                var firstOnly = new EngineOutputParser();
                firstOnly.ParseLine("FTX_RECEIPT " + R1);
                firstOnly.ParseLine("FTX_REUSED " + R1);
                var failed = EngineActions.InterpretDirectPairOutcome(new ProcessOutcome { Started = true, ExitCode = 3, DiagnosticSummary = "connection reset" }, firstOnly,
                    "C:\\in\\one.bin", "C:\\in\\two.bin", 1000000, 2000000);
                Check.Equal(StatusKind.Error, failed.Kind, "second failure is an error");
                Check.Contains("First file verified", failed.Detail, "first verified stays displayed on second failure");
                Check.Contains("one.bin", failed.Detail, "verified first name");
                Check.Contains(R1, failed.Detail, "verified first receipt");
                Check.Contains("First file verified", failed.Title, "title names verified first");

                var noComplete = new EngineOutputParser();
                noComplete.ParseLine("FTX_RECEIPT " + R1);
                noComplete.ParseLine("FTX_REUSED " + R1);
                noComplete.ParseLine("FTX_RECEIPT " + R2);
                var unconfirmed = EngineActions.InterpretDirectPairOutcome(new ProcessOutcome { Started = true, ExitCode = 0 }, noComplete,
                    "C:\\in\\one.bin", "C:\\in\\two.bin", 1000000, 2000000);
                Check.Equal(StatusKind.Error, unconfirmed.Kind, "missing completion not successful");
                Check.Contains("First file verified", unconfirmed.Detail, "first verified with missing second completion");

                var same = new EngineOutputParser();
                same.ParseLine("FTX_RECEIPT " + R1);
                same.ParseLine("FTX_REUSED " + R1);
                same.ParseLine("FTX_RECEIPT " + R1);
                same.ParseLine("transfer " + new string('b', 32) + " complete");
                var sameResult = EngineActions.InterpretDirectPairOutcome(new ProcessOutcome { Started = true, ExitCode = 0 }, same,
                    "C:\\in\\one.bin", "C:\\in\\two.bin", 1000000, 2000000);
                Check.Equal(StatusKind.Error, sameResult.Kind, "same receipt not success");
                Check.Contains("same signed receipt", sameResult.Detail, "same receipt explained");
                Check.Contains("First file verified", sameResult.Detail, "first still verified for same receipt failure");

                var missing = new EngineOutputParser();
                missing.ParseLine("FTX_RECEIPT " + R1);
                missing.ParseLine("FTX_RECEIPT " + R2);
                missing.ParseLine("transfer " + new string('b', 32) + " complete");
                var missingResult = EngineActions.InterpretDirectPairOutcome(new ProcessOutcome { Started = true, ExitCode = 0 }, missing,
                    "C:\\in\\one.bin", "C:\\in\\two.bin", 1000000, 2000000);
                Check.Equal(StatusKind.Error, missingResult.Kind, "missing marker not success");
                Check.Contains("First file verified", missingResult.Detail, "first receipt still displayed without marker");
                Check.Contains("reuse marker", missingResult.Detail, "missing marker reason reported");

                var early = new EngineOutputParser();
                early.ParseLine("FTX_PROGRESS 0 1000");
                var firstFail = EngineActions.InterpretDirectPairOutcome(new ProcessOutcome { Started = true, ExitCode = 3, DiagnosticSummary = "connection reset" }, early,
                    "C:\\in\\one.bin", "C:\\in\\two.bin", 1000000, 2000000);
                Check.Equal(StatusKind.Error, firstFail.Kind, "first failure error");
                Check.NotContains("First file verified", firstFail.Detail, "failure before any receipt does not claim first verified");

                var cancelled = new EngineOutputParser();
                cancelled.ParseLine("FTX_RECEIPT " + R1);
                cancelled.ParseLine("FTX_REUSED " + R1);
                var stopped = EngineActions.InterpretDirectPairOutcome(new ProcessOutcome { Started = true, WasCancelled = true }, cancelled,
                    "C:\\in\\one.bin", "C:\\in\\two.bin", 1000000, 2000000);
                Check.Equal(StatusKind.Warning, stopped.Kind, "stop after first is warning");
                Check.Contains("First file verified", stopped.Detail, "cancelled second still shows verified first");
            });

            suite.Add("Direct timing marker resets second stage and CSV logs second file only", delegate {
                var timing = new DirectSend.Timing();
                timing.Observe(new EngineEvent { Kind = EngineEventKind.Preparing, Bytes = 0, TotalBytes = 1000000 }, 0.10);
                timing.Observe(new EngineEvent { Kind = EngineEventKind.Preparing, Bytes = 1000000, TotalBytes = 1000000 }, 0.12);
                timing.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 1000000 }, 0.20);
                timing.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 500000, TotalBytes = 1000000 }, 0.70);
                Check.True(timing.Rate > 0, "first stage had a rate");
                timing.MarkReused(2.0);
                Check.True(timing.Reused && Math.Abs(timing.MarkerSeconds - 2.0) < 1e-9 && timing.Rate == 0, "marker resets rate and records stopwatch seconds");
                timing.Observe(new EngineEvent { Kind = EngineEventKind.Preparing, Bytes = 0, TotalBytes = 2000000 }, 2.15);
                timing.Observe(new EngineEvent { Kind = EngineEventKind.Preparing, Bytes = 2000000, TotalBytes = 2000000 }, 2.16);
                timing.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 2000000 }, 2.20);
                timing.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 1000000, TotalBytes = 2000000 }, 2.70);
                timing.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 1500000, TotalBytes = 2000000 }, 3.20);
                Check.True(Math.Abs(timing.MarkerToPreparationSeconds - 0.15) < 1e-6, "time from marker to second preparation");
                Check.True(Math.Abs(timing.Rate - 1.5) < 1e-6, "second progress MB/s only");
                string fields = timing.Fields(1.5);
                string[] parts = fields.Split(',');
                Check.Equal(8, parts.Length, "six original fields plus marker and marker-to-preparation");
                Check.Equal("0.010000", parts[0], "second prep duration");
                Check.Equal("2.000000", parts[6], "marker stopwatch seconds in fields");
                Check.Equal("0.150000", parts[7], "marker-to-second-preparation seconds in fields");

                using (var temp = new TempDir("direct-reuse-csv")) {
                    DirectSend.Record(2000000, 1.5, timing, temp.Path);
                    string log = Path.Combine(temp.Path, "direct-send-times.csv");
                    Check.True(File.Exists(log), "CSV written in requested directory");
                    string[] lines = File.ReadAllLines(log);
                    Check.Equal(1, lines.Length, "one second-only row");
                    string[] columns = lines[0].Split(',');
                    Check.Equal(12, columns.Length, "CSV includes marker timing columns");
                    Check.Equal("2000000", columns[1], "second file bytes only");
                    Check.Equal("1.500000", columns[2], "second verified seconds");
                    Check.Equal("1.333", columns[3], "second verified MB/s");
                    Check.Equal("2.000000", columns[10], "marker stopwatch CSV column");
                    Check.Equal("0.150000", columns[11], "marker-to-prep CSV column");
                }

                var single = new DirectSend.Timing();
                single.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 1000000 }, 1.0);
                single.Observe(new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 500000, TotalBytes = 1000000 }, 1.5);
                Check.Equal(6, single.Fields(2.0).Split(',').Length, "single timing CSV field count unchanged");
                Check.True(Math.Abs(single.Rate - 1.0) < 1e-6, "single Timing rate unchanged");
            });
        }

        private static string SelfExe()
        {
            return Process.GetCurrentProcess().MainModule.FileName;
        }

        private static FtxCommand FakeCommand(string scenario, bool requestProgress)
        {
            return new FtxCommand(SelfExe(), new string[] { "--fake-ftx", scenario }, requestProgress);
        }

        // ---- Progress parser and environment -------------------------------------------

        private static void RegisterProgress(TestSuite suite)
        {
            suite.Add("progress parser: FTX_AUTHENTICATED, FTX_PREPARING and FTX_PROGRESS follow the CLI contract", delegate
            {
                EngineOutputParser parser = new EngineOutputParser();
                Check.True(parser.ParseLine("FTX_AUTHENTICATED") is EngineEvent && parser.ParseLine("FTX_AUTHENTICATED").Kind == EngineEventKind.Authenticated, "authenticated marker");
                Check.True(parser.AuthenticatedSeen, "authenticated recorded");
                Check.False(parser.ParseLine("FTX_AUTHENTICATED extra") != null, "marker must occupy the whole line");
                Check.False(parser.ParseLine("ftx_authenticated") != null, "marker is case-sensitive");

                EngineEvent prep = parser.ParseLine("FTX_PREPARING 5242880 10485760");
                Check.True(prep != null && prep.Kind == EngineEventKind.Preparing && prep.Bytes == 5242880 && prep.TotalBytes == 10485760, "preparing counters");
                Check.Equal(5242880L, parser.LastPreparingDone, "last preparing done");
                Check.Equal(10485760L, parser.LastPreparingTotal, "last preparing total");

                EngineEvent progress = parser.ParseLine("FTX_PROGRESS 1048576 4194304");
                Check.True(progress != null && progress.Kind == EngineEventKind.Progress && progress.Bytes == 1048576 && progress.TotalBytes == 4194304, "progress counters");
                Check.Equal(1048576L, parser.LastProgressDone, "last progress done");
                Check.Equal(4194304L, parser.LastProgressTotal, "last progress total");
                EngineEvent zero = parser.ParseLine("FTX_PROGRESS 0 0");
                Check.True(zero != null && zero.Kind == EngineEventKind.Progress && zero.Bytes == 0 && zero.TotalBytes == 0, "zero-byte file counters accepted");

                Check.True(parser.ParseLine("FTX_WAITING") is EngineEvent && parser.ParseLine("FTX_WAITING").Kind == EngineEventKind.WaitingForReceiver, "FTX_WAITING marker");
                Check.True(parser.WaitingForReceiverSeen, "waiting marker recorded");
                Check.False(parser.ParseLine("FTX_WAITING now") != null, "waiting marker must occupy the whole line");
                string offerHex = BitConverter.ToString(System.Text.Encoding.UTF8.GetBytes("folder/Report 2026.pdf")).Replace("-", string.Empty).ToLowerInvariant();
                EngineEvent offer = parser.ParseLine("FTX_OFFER 2 5368709120 " + offerHex);
                Check.True(offer != null && offer.Kind == EngineEventKind.Offer && offer.OfferCount == 2 && offer.OfferTotalBytes == 5368709120L && offer.OfferPath == "folder/Report 2026.pdf", "FTX_OFFER parsed with count, total, and decoded first relative path");
                Check.True(parser.OfferSeen, "offer recorded");
                string[] badOffers = new string[]
                {
                    "FTX_OFFER 0 10 " + offerHex, "FTX_OFFER 1 -1 " + offerHex, "FTX_OFFER 1 10 zz", "FTX_OFFER 1 10 abc",
                    "FTX_OFFER 1 10 fffe", "FTX_OFFER 1 10 ", "FTX_OFFER 1 10 " + offerHex + " extra", "FTX_OFFER 1000001 10 " + offerHex
                };
                foreach (string line in badOffers) Check.True(parser.ParseLine(line) == null, "malformed offer line ignored: " + line.Substring(0, Math.Min(30, line.Length)));

                string[] malformed = new string[]
                {
                    "FTX_PROGRESS 5 3", "FTX_PROGRESS 1", "FTX_PROGRESS 1 2 3", "FTX_PROGRESS 1 2 ",
                    "FTX_PROGRESS -1 5", "FTX_PROGRESS a b", "FTX_PROGRESS 1.0 2", "FTX_PREPARING 3 2",
                    "FTX_PREPARING", "FTX_PROGRESS  1 2", "ftx_progress 1 2"
                };
                foreach (string line in malformed)
                {
                    Check.True(parser.ParseLine(line) == null, "malformed counter line must be ignored: " + line);
                }
                Check.Equal(0L, parser.LastProgressDone, "malformed lines never change the last progress");

                // The parser is separate from the request builder: send/receive opt in, everything else does not.
                using (TempDir temp = new TempDir("progress-flags"))
                {
                    string engine = RequireEngine();
                    string file = Path.Combine(temp.Path, "a.bin");
                    File.WriteAllText(file, "x");
                    string folder = Path.Combine(temp.Path, "out");
                    Directory.CreateDirectory(folder);
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                    FtxCommand send = FtxCommandBuilder.BuildSend(new TransferRequest
                    {
                        Kind = OperationKind.Send, LocalIp = "192.168.1.10", PeerIp = "192.168.1.50", Port = 9440, PeerPin = Pin, FilePath = file
                    }, paths, engine);
                    FtxCommand receive = FtxCommandBuilder.BuildReceive(new TransferRequest
                    {
                        Kind = OperationKind.Receive, LocalIp = "192.168.1.10", Port = 9440, PeerPin = Pin, DestinationDirectory = folder
                    }, paths, engine);
                    Check.True(send.RequestProgress, "send child opts into progress");
                    Check.True(receive.RequestProgress, "receive child opts into progress");
                    Check.False(FtxCommandBuilder.BuildIdentity(paths, engine).RequestProgress, "identity child never opts into progress");
                    Check.False(FtxCommandBuilder.BuildPairInvite("192.168.1.10", paths, engine).RequestProgress, "pairing child never opts into progress");
                    Check.False(FtxCommandBuilder.BuildTrustRemove(Pin, paths, engine).RequestProgress, "trust child never opts into progress");
                }
            });

            suite.Add("progress: transfer children opt in with FASTSHARE_PROGRESS=1 and other children never inherit it", delegate
            {
                using (TempDir temp = new TempDir("progress-env"))
                {
                    string previous = Environment.GetEnvironmentVariable("FASTSHARE_PROGRESS");
                    try
                    {
                        using (FtxSession session = new FtxSession(FakeCommand("env-probe", true), temp.Path))
                        {
                            Check.True(session.Start(), "progress child starts");
                            ProcessOutcome outcome = session.ReadAsync(null, null).GetAwaiter().GetResult();
                            Check.Equal(0, outcome.ExitCode, "probe exit");
                            Check.Contains("FASTSHARE_PROGRESS=1", outcome.StandardOutput, "transfer child receives FASTSHARE_PROGRESS=1");
                        }
                        // Even if the parent happens to have the variable set, non-transfer children must not inherit it.
                        Environment.SetEnvironmentVariable("FASTSHARE_PROGRESS", "1");
                        using (FtxSession session = new FtxSession(FakeCommand("env-probe", false), temp.Path))
                        {
                            Check.True(session.Start(), "non-progress child starts");
                            ProcessOutcome outcome = session.ReadAsync(null, null).GetAwaiter().GetResult();
                            Check.Contains("FASTSHARE_PROGRESS=<unset>", outcome.StandardOutput, "identity/pairing/trust children never receive FASTSHARE_PROGRESS");
                        }
                    }
                    finally
                    {
                        Environment.SetEnvironmentVariable("FASTSHARE_PROGRESS", previous);
                    }
                }
            });

            suite.Add("progress tracker: real percent, MiB totals, decimal MB/s, ETA, stall and recovery", delegate
            {
                const long total = 50L * 1024 * 1024;
                PhaseProgressTracker tracker = new PhaseProgressTracker();
                tracker.Reset(ProgressPhase.Transfer);
                tracker.Observe(0, total, 0.0);
                Check.Equal(0, tracker.PercentWhole, "starts at 0%");
                Check.False(tracker.HasMeasuredRate, "no speed before a measured interval");
                Check.True(double.IsNaN(tracker.EtaSeconds), "no ETA before a measured speed");
                Check.Equal("0.0 / 50.0 MiB \u00b7 \u2014 MB/s \u00b7 ETA \u2014", tracker.TransferStatsLine(0.0), "not-yet-measured stats");

                tracker.Observe(20L * 1024 * 1024, total, 2.0);
                Check.Equal(40, tracker.PercentWhole, "40% from real bytes");
                Near(10.0 * 1024 * 1024, tracker.RateBytesPerSecond, 1.0, "measured 10 MiB/s from 20 MiB in 2 s");
                Near(3.0, tracker.EtaSeconds, 0.01, "ETA 3 s for the remaining 30 MiB at 10 MiB/s");
                Check.Equal("40%", tracker.PercentText, "percent text");
                Check.Equal("20.0 / 50.0 MiB \u00b7 10.5 MB/s \u00b7 ETA 0:03", tracker.TransferStatsLine(2.0), "measured stats line");

                tracker.Observe(30L * 1024 * 1024, total, 4.0);
                Near(5.0 * 1024 * 1024, tracker.RateBytesPerSecond, 1.0, "rate reflects the latest measured window (10 MiB in 2 s)");
                Check.Equal("ETA 0:04", tracker.EtaText, "ETA follows the measured rate");

                tracker.Observe(40L * 1024 * 1024, total, 4.5);
                Near(20.0 * 1024 * 1024, tracker.RateBytesPerSecond, 1.0, "fast window measured");
                Check.False(tracker.IsStalled(6.9), "not stalled before the threshold");
                Check.True(tracker.IsStalled(7.2), "stalled after 2.5 s without updates");
                string stalled = tracker.TransferStatsLine(7.2);
                Check.Contains("No updates for 2.7s", stalled, "stall is explicit and timed");
                Check.Contains("last 40.0 / 50.0 MiB", stalled, "last real bytes retained");
                Check.NotContains("MB/s", stalled, "no stale speed while stalled");
                Check.NotContains("ETA", stalled, "no stale ETA while stalled");
                Check.Equal(80, tracker.PercentWhole, "percentage stays at the last real byte count");

                // Recovery after a long gap must not reuse the pre-stall speed window.
                tracker.Observe(45L * 1024 * 1024, total, 8.0);
                Check.False(tracker.IsStalled(8.0), "no longer stalled after a new sample");
                Check.False(tracker.HasMeasuredRate, "stale rate discarded after the stall gap");
                string resumed = tracker.TransferStatsLine(8.0);
                Check.Contains("45.0 / 50.0 MiB", resumed, "fresh bytes shown");
                Check.Contains("\u2014 MB/s", resumed, "speed is unmeasured until a fresh window elapses");
                Check.Contains("ETA \u2014", resumed, "ETA is unknown until speed is measured");
                Check.NotContains("No updates", resumed, "stall text cleared after resuming");
                tracker.Observe(47L * 1024 * 1024, total, 8.4);
                Near(5.0 * 1024 * 1024, tracker.RateBytesPerSecond, 1.0, "fresh post-stall rate measured from new samples");
                Check.True(tracker.HasMeasuredRate, "rate measured again");
                tracker.Observe(total, total, 9.0);
                Check.True(tracker.IsBytesComplete, "bytes complete");
                Check.Equal(100, tracker.PercentWhole, "100% only when all bytes are done");
                Near(0.0, tracker.EtaSeconds, 0.0, "ETA zero at completion");
                Check.False(tracker.IsStalled(100.0), "complete transfers are never stalled");

                // A short interval below the minimum window does not produce a wild speed estimate.
                PhaseProgressTracker early = new PhaseProgressTracker();
                early.Reset(ProgressPhase.Transfer);
                early.Observe(0, total, 0.0);
                early.Observe(1024, total, 0.05);
                Check.False(early.HasMeasuredRate, "no speed from a 50 ms sample");
                Check.Equal(0, early.PercentWhole, "floor keeps 0% until a whole percent is real");
                Check.Equal("100%", new PhaseProgressTrackerProbe().CompleteText(total), "synthetic complete text sanity");
            });

            suite.Add("progress tracker: checking phase is separate, resets on sending, and handles zero-byte and tiny files", delegate
            {
                PhaseProgressTracker tracker = new PhaseProgressTracker();
                tracker.Reset(ProgressPhase.Checking);
                tracker.Observe(1024L * 1024 * 1024, 4L * 1024 * 1024 * 1024, 0.5);
                Check.Equal(25, tracker.PercentWhole, "checking percent");
                Check.Equal("Checked 1.0 GiB / 4.0 GiB", tracker.CheckingStatsLine(0.5), "checking shows real bytes only");
                Check.NotContains("MB/s", tracker.CheckingStatsLine(0.5), "checking has no transfer speed");
                Check.NotContains("ETA", tracker.CheckingStatsLine(0.5), "checking has no transfer ETA");
                Check.False(tracker.IsStalled(2.0), "checking not stalled yet");
                Check.True(tracker.IsStalled(3.5), "checking stall detected");
                string stalledCheck = tracker.CheckingStatsLine(3.5);
                Check.Contains("No updates for 3.0s", stalledCheck, "checking stall is explicit");
                Check.Contains("last checked 1.0 GiB / 4.0 GiB", stalledCheck, "checking stall keeps last real bytes");
                tracker.Observe(4L * 1024 * 1024 * 1024, 4L * 1024 * 1024 * 1024, 4.0);
                Check.Equal(100, tracker.PercentWhole, "checking complete");

                // Sending starts: Reset discards all checking numbers.
                tracker.Reset(ProgressPhase.Transfer);
                Check.Equal(0, tracker.PercentWhole, "percent reset");
                Check.Equal(0L, tracker.DoneBytes, "done reset");
                Check.Equal(0L, tracker.TotalBytes, "total reset");
                Check.False(tracker.HasSample, "no stale sample");
                tracker.Observe(1024 * 1024, 4 * 1024 * 1024, 5.0);
                Check.Equal(25, tracker.PercentWhole, "new transfer percent after reset");
                Check.Equal("1.0 / 4.0 MiB \u00b7 \u2014 MB/s \u00b7 ETA \u2014", tracker.TransferStatsLine(5.0), "sending numbers are independent from checking");

                // Zero-byte file: FTX_PROGRESS 0 0 is complete without dividing by zero.
                PhaseProgressTracker empty = new PhaseProgressTracker();
                empty.Reset(ProgressPhase.Transfer);
                empty.Observe(0, 0, 1.0);
                Check.Equal(100, empty.PercentWhole, "zero-byte file is 100%");
                Check.True(empty.IsBytesComplete, "zero-byte file complete");
                Check.Equal("0 / 0 B", empty.BytesText, "zero-byte display");

                // Formatting helpers stay stable for large values.
                Check.Equal("100", PhaseProgressTracker.FormatMegabytes(100L * 1024 * 1024), ">=100 MiB shown whole");
                Check.Equal("1.5", PhaseProgressTracker.FormatMegabytes(1536L * 1024), "fractional MiB");
                Check.Equal("ETA 1:01:01", PhaseProgressTracker.FormatEta(3661.0), "hour ETA format");
                Check.Equal("12.6 MB/s", PhaseProgressTracker.FormatRate(12.0 * 1024 * 1024), "decimal MB/s rate format");
            });

            suite.Add("progress format: decimal MB/s and binary MiB/GiB labels", delegate
            {
                Check.Equal("67.1 MB/s", PhaseProgressTracker.FormatRate(67108864.0), "67,108,864 bytes/sec is 67.1 decimal MB/s");
                Check.Equal("80.0 MB/s", PhaseProgressTracker.FormatRate(80000000.0), "80,000,000 bytes/sec is 80.0 decimal MB/s");
                Check.Equal("1.0 MB/s", PhaseProgressTracker.FormatRate(1000000.0), "one decimal megabyte parses as 1.0 MB/s");
                Check.Equal("0.5 MB/s", PhaseProgressTracker.FormatRate(500000.0), "sub-megabyte decimal rate keeps one decimal");
                Check.Equal("\u2014 MB/s", PhaseProgressTracker.FormatRate(double.NaN), "unknown rate placeholder");
                Check.Equal("1.0 MiB", PhaseProgressTracker.FormatByteCount(1024L * 1024), "binary mebibyte label");
                Check.Equal("4.0 GiB", PhaseProgressTracker.FormatByteCount(4L * 1024 * 1024 * 1024), "binary gibibyte label");
            });

            suite.Add("progress tracker: rolling 2 s window smooths short chunks and caps history", delegate
            {
                const long total = 200_000_000L;
                PhaseProgressTracker tracker = new PhaseProgressTracker();
                tracker.Reset(ProgressPhase.Transfer);
                tracker.Observe(0, total, 0.0);
                tracker.Observe(1_000_000, total, 0.25);
                tracker.Observe(2_000_000, total, 0.5);
                tracker.Observe(3_000_000, total, 0.75);
                tracker.Observe(4_000_000, total, 1.0);
                Near(4_000_000.0, tracker.RateBytesPerSecond, 1.0, "steady 1 MB per 250 ms measures 4 MB/s");

                // A single fast chunk must not immediately replace the rolling average.
                tracker.Observe(14_000_000, total, 1.25);
                Near(14_000_000.0 / 1.25, tracker.RateBytesPerSecond, 1.0, "rate is actual bytes over actual elapsed time");
                Check.Equal("11.2 MB/s", tracker.RateText, "single 40 MB/s chunk smooths to 11.2 MB/s");
                Check.True(tracker.RateBytesPerSecond < 20_000_000.0, "short chunk noise does not jump the displayed speed");

                tracker.Observe(24_000_000, total, 1.5);
                tracker.Observe(34_000_000, total, 1.75);
                tracker.Observe(44_000_000, total, 2.0);
                Near(22_000_000.0, tracker.RateBytesPerSecond, 1.0, "window keeps a sample exactly 2 s old");
                tracker.Observe(54_000_000, total, 2.25);
                Near(26_500_000.0, tracker.RateBytesPerSecond, 1.0, "oldest sample beyond 2 s drops out using real elapsed time");
                tracker.Observe(64_000_000, total, 2.5);
                tracker.Observe(74_000_000, total, 2.75);
                tracker.Observe(84_000_000, total, 3.0);
                tracker.Observe(94_000_000, total, 3.25);
                Near(40_000_000.0, tracker.RateBytesPerSecond, 1.0, "after slow samples age out the window reflects the 40 MB/s burst");
                Check.Equal("40.0 MB/s", tracker.RateText, "steady burst displays 40.0 MB/s");
            });

            suite.Add("progress tracker: pause, stall and resume never keep stale speed or ETA", delegate
            {
                const long total = 100_000_000L;
                PhaseProgressTracker tracker = new PhaseProgressTracker();
                tracker.Reset(ProgressPhase.Transfer);
                tracker.Observe(0, total, 0.0);
                tracker.Observe(10_000_000, total, 1.0);
                Near(10_000_000.0, tracker.RateBytesPerSecond, 1.0, "initial measured rate");
                Check.True(tracker.HasMeasuredRate, "rate measured");

                tracker.Observe(10_000_000, total, 1.5);
                Near(10_000_000.0 / 1.5, tracker.RateBytesPerSecond, 1.0, "paused sample uses actual elapsed rolling average");
                tracker.Observe(10_000_000, total, 3.0);
                Check.False(tracker.HasMeasuredRate, "no rate when nothing moved across the rolling window");
                Check.Equal("\u2014 MB/s", tracker.RateText, "rate placeholder while paused");
                Check.True(double.IsNaN(tracker.EtaSeconds), "no ETA while paused");

                tracker.Observe(10_000_000, total, 3.6);
                Check.True(tracker.IsStalled(3.6), "stall uses time since last byte advance");
                string stalled = tracker.TransferStatsLine(3.6);
                Check.Contains("No updates for 2.6s", stalled, "stall duration timed from last byte advance");
                Check.NotContains("MB/s", stalled, "no stale speed while stalled");
                Check.NotContains("ETA", stalled, "no stale ETA while stalled");

                tracker.Observe(12_000_000, total, 5.0);
                Check.False(tracker.IsStalled(5.0), "resumed sample is live again");
                Check.False(tracker.HasMeasuredRate, "resume starts a fresh baseline without stale rate");
                Check.Contains("\u2014 MB/s", tracker.TransferStatsLine(5.0), "resumed rate waits for a fresh window");
                tracker.Observe(14_000_000, total, 5.5);
                Near(4_000_000.0, tracker.RateBytesPerSecond, 1.0, "fresh post-stall window measures only new movement");
                Check.True(tracker.HasMeasuredRate, "rate measured again from fresh samples");

                tracker.Observe(20_000_000, total, 8.5);
                Check.False(tracker.HasMeasuredRate, "long gap discards stale rate");
                Check.Equal("\u2014 MB/s", tracker.RateText, "stale speed not shown after long gap");
                tracker.Observe(1_000_000, total, 9.0);
                Check.False(tracker.HasMeasuredRate, "backwards counter resets the window");
                tracker.Observe(3_000_000, total, 9.5);
                Near(4_000_000.0, tracker.RateBytesPerSecond, 1.0, "fresh rate after counter reset");
            });
        }

        private static WindowsAssociationSnapshot AssociationSnapshot(WindowsAssociationQueryStatus status,
            int connected, bool valid, string token, Guid interfaceGuid)
        {
            return new WindowsAssociationSnapshot { Status = status, ConnectedStationCount = connected,
                ValidInfrastructureState = valid, OpaqueAssociationToken = token, InterfaceGuid = interfaceGuid };
        }

        private sealed class PinnedAssociationProbe : IWindowsAssociationSnapshotSource, IWindowsAssociationPinnedSource
        {
            public WindowsAssociationSnapshot Next;
            public WindowsAssociationSnapshot StationNext;
            public WindowsAssociationSnapshot PinnedNext;
            public int CaptureCalls;
            public int StationCalls;
            public int PinnedCalls;
            public Guid LastPinned;
            public WindowsAssociationSnapshot Capture() { CaptureCalls++; return Next; }
            public WindowsAssociationSnapshot CaptureStation() { StationCalls++; return StationNext; }
            public WindowsAssociationSnapshot CapturePinned(Guid interfaceGuid)
            {
                PinnedCalls++;
                LastPinned = interfaceGuid;
                return PinnedNext;
            }
            public void Dispose() { }
        }

        private sealed class PhaseProgressTrackerProbe
        {
            public string CompleteText(long total)
            {
                PhaseProgressTracker t = new PhaseProgressTracker();
                t.Reset(ProgressPhase.Transfer);
                t.Observe(total, total, 1.0);
                return t.PercentText;
            }
        }

        // ---- Pairing -------------------------------------------------------------------

        private static void RegisterPairing(TestSuite suite)
        {
            suite.Add("pairing invitation: strict ftx://pair parsing never echoes the secret", delegate
            {
                string uri = "ftx://pair?v=1&h=192.168.1.10&p=45123&s=" + FakeFtx.InvitationSecretB64 + "&n=" + FakeFtx.InvitationNonceB64 + "&f=" + FakeFtx.InvitationFingerprintB64 + "&e=1893456000&name=Pixel%209%20%26%20Co";
                PairingInvitation invitation;
                string error;
                Check.True(PairingInvitation.TryParse(uri, out invitation, out error), "valid invitation parses: " + error);
                Check.Equal("192.168.1.10", invitation.Host, "host");
                Check.Equal(45123, invitation.Port, "port");
                Check.Equal("Pixel 9 & Co", invitation.Name, "percent-decoded name");
                Check.Equal(1893456000UL, invitation.ExpiresAtUnix, "expiry");
                Check.Equal(16, invitation.Secret.Length, "secret length");
                Check.Equal(0, (int)invitation.Secret[0], "secret byte 0");
                Check.Equal(15, (int)invitation.Secret[15], "secret byte 15");
                Check.Equal(16, invitation.Nonce.Length, "nonce length");
                Check.Equal(16, invitation.Nonce[0], "nonce byte 0");
                Check.Equal(31, invitation.Nonce[15], "nonce byte 15");
                Check.Equal(64, invitation.FingerprintHex.Length, "fingerprint hex length");
                Check.Equal("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", invitation.FingerprintHex, "fingerprint hex value");

                string secret = FakeFtx.InvitationSecretB64;
                string[] invalid = new string[]
                {
                    null, "", "https://pair?x=1", "ftx://pair", "ftx://pair?", "ftx://pair?v=2&h=1.2.3.4&p=1&s=" + secret + "&n=" + FakeFtx.InvitationNonceB64 + "&f=" + FakeFtx.InvitationFingerprintB64 + "&e=1&name=x",
                    "ftx://pair?v=1&p=1&s=" + secret + "&n=" + FakeFtx.InvitationNonceB64 + "&f=" + FakeFtx.InvitationFingerprintB64 + "&e=1&name=x",
                    "ftx://pair?v=1&h=1.2.3.4&p=0&s=" + secret + "&n=" + FakeFtx.InvitationNonceB64 + "&f=" + FakeFtx.InvitationFingerprintB64 + "&e=1&name=x",
                    "ftx://pair?v=1&h=1.2.3.4&p=70000&s=" + secret + "&n=" + FakeFtx.InvitationNonceB64 + "&f=" + FakeFtx.InvitationFingerprintB64 + "&e=1&name=x",
                    "ftx://pair?v=1&h=1.2.3.4&p=1&s=short&n=" + FakeFtx.InvitationNonceB64 + "&f=" + FakeFtx.InvitationFingerprintB64 + "&e=1&name=x",
                    "ftx://pair?v=1&h=1.2.3.4&p=1&s=" + secret + "&n=" + FakeFtx.InvitationNonceB64 + "&f=" + FakeFtx.InvitationFingerprintB64 + "&e=1&name=x&extra=1",
                    "ftx://pair?v=1&h=1.2.3.4&p=1&s=" + secret + "&n=" + FakeFtx.InvitationNonceB64 + "&f=" + FakeFtx.InvitationFingerprintB64 + "&e=abc&name=x",
                    "ftx://pair?v=1&h=1.2.3.4&p=1&s=" + secret + "%3D&n=" + FakeFtx.InvitationNonceB64 + "&f=" + FakeFtx.InvitationFingerprintB64 + "&e=1&name=x"
                };
                foreach (string value in invalid)
                {
                    PairingInvitation rejected;
                    string reason;
                    Check.False(PairingInvitation.TryParse(value, out rejected, out reason), "invalid invitation rejected: " + (value ?? "<null>"));
                    Check.True(!string.IsNullOrEmpty(reason), "rejection has a reason");
                    Check.NotContains(secret, reason, "error never echoes the secret");
                    Check.NotContains("ftx://", reason, "error never echoes the URI");
                }
                Check.NotContains(secret, invitation.ToString(), "ToString never reveals the secret");
            });

            suite.Add("pairing parser: captures CLI QR verbatim, SAS prompt, peer IP, and glued paired line without exposing the URI", delegate
            {
                PairingOutputParser parser = new PairingOutputParser();
                IList<PairingEvent> events = parser.ParseLine("invitation: " + FakeFtx.InvitationUri);
                Check.Equal(1, events.Count, "invitation event count");
                Check.Equal(PairingEventKind.Invitation, events[0].Kind, "invitation event");
                Check.True(events[0].Text == null, "invitation event never carries the raw URI");
                Check.True(parser.Invitation != null && parser.Invitation.Host == "192.168.1.10" && parser.Invitation.Port == 45123, "invitation parsed");

                string[] qr = new string[]
                {
                    new string(' ', 25),
                    ("  \u2588\u2580\u2580\u2580\u2580\u2580\u2588 \u2584\u2580\u2584 \u2588\u2580\u2580\u2580\u2580\u2580\u2588  ").PadRight(25),
                    ("  \u2588 \u2584\u2584\u2584 \u2588 \u2580 \u2580 \u2588 \u2584\u2584\u2584 \u2588  ").PadRight(25),
                    new string(' ', 25)
                };
                Check.Equal(25, qr[1].Length, "QR rows share one width");
                Check.Equal(25, qr[2].Length, "QR rows share one width");
                foreach (string row in qr)
                {
                    events = parser.ParseLine(row);
                    Check.True(events.Count == 1 && events[0].Kind == PairingEventKind.QrUpdated, "QR row accepted");
                }
                Check.SequenceEqual(qr, parser.QrLines, "QR rows kept verbatim including quiet-zone spaces");
                Check.Equal(0, parser.ParseLine("local fingerprint " + new string('a', 64)).Count, "local fingerprint closes the QR block");
                Check.Equal(4, parser.QrLines.Count, "lines after the QR block are not appended");
                Check.Equal(0, parser.ParseLine("  \u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2588  ").Count, "later block lines ignored");

                // Real CLI output is 61 characters wide with all-space quiet-zone rows at the top and bottom.
                PairingOutputParser wide = new PairingOutputParser();
                wide.ParseLine("invitation: " + FakeFtx.InvitationUri);
                string blank61 = new string(' ', 61);
                string block61 = "  " + new string('\u2588', 57) + "  ";
                Check.Equal(PairingEventKind.QrUpdated, wide.ParseLine(blank61)[0].Kind, "leading quiet-zone row accepted");
                Check.Equal(PairingEventKind.QrUpdated, wide.ParseLine(block61)[0].Kind, "61-wide block row accepted");
                Check.Equal(PairingEventKind.QrUpdated, wide.ParseLine(blank61)[0].Kind, "trailing quiet-zone row accepted");
                Check.Equal(0, wide.ParseLine(new string(' ', 59)).Count, "mismatched QR row width ignored");
                Check.SequenceEqual(new string[] { blank61, block61, blank61 }, wide.QrLines, "61-wide QR rows preserved verbatim");

                events = parser.ParseLine("waiting up to 120s for the other device...");
                Check.True(events.Count == 1 && events[0].Kind == PairingEventKind.Waiting && parser.WaitingSeconds == 120, "waiting seconds");
                events = parser.ParseLine("incoming pairing from 192.168.1.77:51888");
                Check.True(events.Count == 1 && events[0].Kind == PairingEventKind.IncomingPeer && events[0].Text == "192.168.1.77" && parser.PeerIp == "192.168.1.77", "peer IPv4 from incoming pairing line");
                events = parser.ParseLine("SAS: K7M2Q-9XW4P");
                Check.True(events.Count == 1 && events[0].Kind == PairingEventKind.Sas && events[0].Text == "K7M2Q-9XW4P" && parser.Sas == "K7M2Q-9XW4P", "SAS event");
                Check.True(PairingOutputParser.IsValidSas("K7M2Q-9XW4P"), "valid SAS format");
                Check.False(PairingOutputParser.IsValidSas("K7M2Q9XW4P"), "SAS needs the dash");
                Check.False(PairingOutputParser.IsValidSas("k7m2q-9xw4p"), "SAS is uppercase");
                Check.Equal(0, parser.ParseLine("SAS: not-a-code").Count, "malformed SAS ignored");
                Check.Equal(0, parser.ParseLine("SAS auto-confirmed (--yes)").Count, "auto-confirm line is never surfaced");

                // Partial prompt without newline is detected, once.
                string prompt = "Does the other device show the same SAS? [y/N] ";
                events = parser.ObservePartial(prompt);
                Check.True(events.Count == 1 && events[0].Kind == PairingEventKind.Prompt && parser.PromptSeen, "partial prompt detected");
                Check.Equal(0, parser.ObservePartial(prompt + " ").Count, "prompt reported once");

                // Glued line: the next engine line follows the prompt on the same physical line.
                PairingOutputParser glued = new PairingOutputParser();
                glued.ParseLine("invitation: " + FakeFtx.InvitationUri);
                glued.ParseLine("incoming pairing from 192.168.1.77:51888");
                glued.ParseLine("SAS: K7M2Q-9XW4P");
                events = glued.ObservePartial("Does the other device show the same SAS? [y/N] ");
                Check.True(events.Count == 1 && events[0].Kind == PairingEventKind.Prompt, "prompt seen");
                events = glued.ParseLine("Does the other device show the same SAS? [y/N] paired with Pixel 9 (" + FakeFtx.PairedPin + ")");
                Check.SequenceEqual(new PairingEventKind[] { PairingEventKind.Paired }, events.Select(item => item.Kind), "glued line yields the paired event once");
                Check.True(glued.PairedSeen && glued.PeerName == "Pixel 9" && glued.PeerPin == FakeFtx.PairedPin, "paired name and pin parsed from glued line");

                // Unseen prompt + glued paired line yields both events.
                PairingOutputParser direct = new PairingOutputParser();
                events = direct.ParseLine("Does the other device show the same SAS? [y/N] paired with Pixel 9 (" + FakeFtx.PairedPin + ")");
                Check.SequenceEqual(new PairingEventKind[] { PairingEventKind.Prompt, PairingEventKind.Paired }, events.Select(item => item.Kind), "prompt then paired");
                Check.False(events.Any(item => item.Text != null && item.Text.Contains("ftx://")), "no event exposes the invitation URI");
            });

            suite.Add("pairing commands and outcomes: explicit invite, no --yes, interactive SAS, curated failures", delegate
            {
                using (TempDir temp = new TempDir("pair-commands"))
                {
                    string engine = RequireEngine();
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    FtxCommand command = FtxCommandBuilder.BuildPairInvite(" 192.168.1.10 ", paths, engine);
                    Check.SequenceEqual(new string[]
                    {
                        "pair", "invite", "--bind", "192.168.1.10:0", "--host", "192.168.1.10",
                        "--identity", paths.IdentityDirectory, "--trust", paths.TrustStore
                    }, command.Arguments, "pair invite argument vector");
                    Check.False(command.Arguments.Contains("--yes"), "pairing never auto-confirms the SAS");
                    Check.False(command.Arguments.Contains("--timeout"), "timeout stays the engine default");
                    Check.False(command.RequestProgress, "pairing child gets no progress env");
                    Check.Equal("ftx.exe", Path.GetFileName(command.FileName), "engine path resolved");
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildPairInvite("0.0.0.0", paths, engine); }, "wildcard pairing bind rejected");
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildPairInvite("phone.local", paths, engine); }, "hostname pairing bind rejected");

                    FtxCommand remove = FtxCommandBuilder.BuildTrustRemove(Pin.ToUpperInvariant(), paths, engine);
                    Check.SequenceEqual(new string[] { "trust", "remove", Pin, "--trust", paths.TrustStore }, remove.Arguments, "trust remove argument vector");
                    Check.False(remove.RequestProgress, "trust child gets no progress env");
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildTrustRemove("short", paths, engine); }, "malformed pin rejected for trust remove");

                    // Trust store lives under the app's own per-user folder.
                    Check.Equal(Path.Combine(paths.AppDataRoot, "trust.sqlite3"), paths.TrustStore, "trust store path");
                    Check.Equal(Path.Combine(paths.AppDataRoot, "devices.json"), paths.DevicesFile, "device profile path");
                }

                PairingOutputParser parser = new PairingOutputParser();
                parser.ParseLine("incoming pairing from 192.168.1.77:51888");
                parser.ParseLine("SAS: K7M2Q-9XW4P");
                parser.ParseLine("paired with Pixel 9 (" + FakeFtx.PairedPin + ")");
                OperationResult ok = PairingOutcomeInterpreter.Interpret(Outcome(true, 0, false, ""), parser, false);
                Check.Equal(StatusKind.Success, ok.Kind, "successful pairing kind");
                Check.Equal("Paired with Pixel 9", ok.Title, "successful pairing title");
                Check.NotContains(FakeFtx.InvitationSecretB64, ok.Detail, "success detail never contains the secret");

                OperationResult declined = PairingOutcomeInterpreter.Interpret(Outcome(true, 2, false, "SAS mismatch; pairing aborted"), new PairingOutputParser(), true);
                Check.Equal(StatusKind.Warning, declined.Kind, "declined pairing is a warning");
                Check.Equal("Pairing declined", declined.Title, "declined title");
                OperationResult timeout = PairingOutcomeInterpreter.Interpret(Outcome(true, 1, false, "Error: pairing timed out"), new PairingOutputParser(), false);
                Check.Equal(StatusKind.Error, timeout.Kind, "timeout is an error");
                Check.Equal("Pairing code expired", timeout.Title, "timeout title");
                Check.Contains("expired", timeout.Detail, "timeout detail");
                OperationResult mismatch = PairingOutcomeInterpreter.Interpret(Outcome(true, 1, false, "SAS mismatch; pairing aborted RAW-SECRET-42"), new PairingOutputParser(), false);
                Check.Equal(StatusKind.Error, mismatch.Kind, "remote mismatch is an error");
                Check.Equal("Pairing was not confirmed", mismatch.Title, "mismatch title");
                Check.NotContains("RAW-SECRET-42", mismatch.Detail, "raw stderr never shown");
                OperationResult unconfirmed = PairingOutcomeInterpreter.Interpret(Outcome(true, 0, false, ""), new PairingOutputParser(), false);
                Check.Equal(StatusKind.Error, unconfirmed.Kind, "exit 0 without paired line is not success");
                Check.Equal("Pairing not confirmed", unconfirmed.Title, "unconfirmed title");
                OperationResult cancelled = PairingOutcomeInterpreter.Interpret(Outcome(true, 1, true, ""), new PairingOutputParser(), false);
                Check.Equal(StatusKind.Warning, cancelled.Kind, "cancelled pairing is a warning");
                Check.Equal("Pairing cancelled", cancelled.Title, "cancelled title");
                OperationResult missing = PairingOutcomeInterpreter.Interpret(new ProcessOutcome { Started = false, ExitCode = -1 }, new PairingOutputParser(), false);
                Check.Equal(StatusKind.Error, missing.Kind, "not started is an error");
                Check.Equal("Pairing could not start", missing.Title, "not started title");
            });
        }

        private static ProcessOutcome Outcome(bool started, int exitCode, bool cancelled, string diagnostic)
        {
            return new ProcessOutcome { Started = started, ExitCode = exitCode, WasCancelled = cancelled, DiagnosticSummary = diagnostic ?? string.Empty };
        }

        // ---- Devices -------------------------------------------------------------------

        private static void RegisterDevices(TestSuite suite)
        {
            suite.Add("devices: local profile persists name, pin, address, paired state and survives reload", delegate
            {
                using (TempDir temp = new TempDir("devices-roundtrip"))
                {
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData & Co"));
                    DeviceStore store = new DeviceStore(paths);
                    Check.Equal(0, store.Devices.Count, "new profile is empty");
                    Check.False(Directory.Exists(paths.AppDataRoot), "loading never creates the per-user folder");
                    DeviceProfile paired = store.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                    Check.True(paired.Paired, "paired flag");
                    Check.Equal("192.168.1.77", paired.Address, "address from incoming pairing");
                    Check.Equal(Pin, paired.Pin, "pin stored");
                    Check.True(store.Save(), "profile saves");
                    Check.True(File.Exists(paths.DevicesFile), "devices.json created under LocalAppData");
                    Check.Equal(paths.AppDataRoot, Path.GetDirectoryName(paths.DevicesFile), "devices.json directly in FastShare per-user folder");

                    DeviceStore reloaded = new DeviceStore(paths);
                    Check.Equal(1, reloaded.Devices.Count, "reload count");
                    DeviceProfile loaded = reloaded.Devices[0];
                    Check.Equal("Pixel 9", loaded.Name, "name survives reload");
                    Check.Equal(Pin, loaded.Pin, "pin survives reload");
                    Check.Equal("192.168.1.77", loaded.Address, "address survives reload");
                    Check.True(loaded.Paired, "paired state survives reload");
                    Check.Equal(paired.Id, loaded.Id, "id survives reload");

                    // Re-pairing the same fingerprint refreshes address/name without changing the pin or duplicating.
                    DeviceProfile updated = reloaded.SavePairedPeer("Pixel 9 Pro", Pin, "192.168.1.88");
                    Check.Equal(1, reloaded.Devices.Count, "same pin does not duplicate");
                    Check.Equal(Pin, updated.Pin, "pin unchanged by re-pairing");
                    Check.Equal("Pixel 9 Pro", updated.Name, "name refreshed by pairing");
                    Check.Equal("192.168.1.88", updated.Address, "address refreshed by pairing");

                    DeviceProfile second = reloaded.Add("Pixel 9 Pro", Pin2, "192.168.1.90", false);
                    Check.Equal("Pixel 9 Pro (2)", second.Name, "duplicate names get a suffix");
                    Check.True(reloaded.Remove(paired.Id), "remove existing");
                    Check.True(reloaded.Remove(paired.Id) == false, "remove missing returns false");
                    Check.Equal(1, reloaded.Devices.Count, "one left after remove");
                }
            });

            suite.Add("devices: address edits and remember never overwrite a pin or existing profile silently", delegate
            {
                using (TempDir temp = new TempDir("devices-pin-safety"))
                {
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                    DeviceStore store = new DeviceStore(paths);
                    DeviceProfile device = store.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                    Check.True(store.SetAddress(device.Id, " 192.168.1.99 "), "valid address edit accepted");
                    Check.Equal("192.168.1.99", store.Find(device.Id).Address, "address normalized and saved");
                    Check.Equal(Pin, store.Find(device.Id).Pin, "pin unchanged by address edit");
                    Check.Equal("Pixel 9", store.Find(device.Id).Name, "name unchanged by address edit");
                    Check.True(store.Find(device.Id).Paired, "paired state unchanged by address edit");
                    Check.False(store.SetAddress(device.Id, "not-an-ip"), "invalid address rejected");
                    Check.Equal("192.168.1.99", store.Find(device.Id).Address, "invalid edit leaves address untouched");
                    Check.False(store.SetAddress(device.Id, "0.0.0.0"), "wildcard rejected for device address");
                    Check.True(store.SetAddress(device.Id, ""), "address can be cleared");
                    Check.Equal("", store.Find(device.Id).Address, "cleared address");
                    Check.Equal(Pin, store.Find(device.Id).Pin, "pin still unchanged after clear");

                    // Remembering an already-saved fingerprint returns the existing profile untouched.
                    store.SetAddress(device.Id, "192.168.1.99");
                    DeviceProfile existing = store.RememberVerified("Different name", Pin, "10.0.0.5");
                    Check.Equal(device.Id, existing.Id, "existing profile returned");
                    Check.Equal("Pixel 9", existing.Name, "name not overwritten silently");
                    Check.Equal("192.168.1.99", existing.Address, "address not overwritten silently");
                    Check.Equal(Pin, existing.Pin, "pin unchanged");
                    Check.Equal(1, store.Devices.Count, "no duplicate created");

                    DeviceProfile remembered = store.RememberVerified("Kitchen phone", Pin2, "192.168.1.50");
                    Check.False(remembered.Paired, "remembered-after-transfer device is not marked paired");
                    Check.Equal(Pin2, remembered.Pin, "remembered pin");
                    Check.Equal("192.168.1.50", remembered.Address, "remembered address");
                    Check.Throws<ArgumentException>(delegate { store.Add("Bad", "short", "1.2.3.4", false); }, "store rejects malformed pins");
                    Check.Throws<ArgumentException>(delegate { store.Add("Bad", Pin.ToUpperInvariant(), "1.2.3.4", false); }, "store requires normalized pin");
                }
            });

            suite.Add("devices: tolerant load, background coalesced save, and unique names", delegate
            {
                using (TempDir temp = new TempDir("devices-tolerant"))
                {
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                    Directory.CreateDirectory(paths.AppDataRoot);
                    File.WriteAllText(paths.DevicesFile, "{ this is not json");
                    DeviceStore damaged = new DeviceStore(paths);
                    Check.Equal(0, damaged.Devices.Count, "damaged profile ignored without crashing");
                    Check.Equal("{ this is not json", File.ReadAllText(paths.DevicesFile), "damaged file is not rewritten on load");

                    File.WriteAllText(paths.DevicesFile,
                        "{\"version\":1,\"devices\":[" +
                        "{\"id\":\"a\",\"name\":\"Good\",\"pin\":\"" + Pin + "\",\"address\":\"192.168.1.50\",\"paired\":false,\"addedUtc\":\"\"}," +
                        "{\"id\":\"b\",\"name\":\"Bad\",\"pin\":\"short\",\"address\":\"192.168.1.51\",\"paired\":true,\"addedUtc\":\"\"}," +
                        "{\"id\":\"c\",\"name\":\"BadAddress\",\"pin\":\"" + Pin2 + "\",\"address\":\"not-ip\",\"paired\":false,\"addedUtc\":\"\"}" +
                        "]}");
                    DeviceStore tolerant = new DeviceStore(paths);
                    Check.Equal(2, tolerant.Devices.Count, "invalid pin entry skipped; valid entries loaded");
                    Check.Equal("Good", tolerant.Devices[0].Name, "first valid entry");
                    Check.Equal("", tolerant.Find("c").Address, "invalid stored address discarded");

                    // Background save is coalesced and completes via FlushAsync.
                    Check.True(tolerant.SetAddress("a", "192.168.1.60"), "address edit in memory");
                    tolerant.SaveInBackground();
                    Check.True(tolerant.SetAddress("a", "192.168.1.61"), "second edit while save is queued");
                    tolerant.SaveInBackground();
                    Check.True(tolerant.FlushAsync().Wait(5000), "background save completes promptly");
                    DeviceStore afterFlush = new DeviceStore(paths);
                    Check.Equal("192.168.1.61", afterFlush.Find("a").Address, "latest coalesced address persisted");
                    Check.Equal(Pin2, afterFlush.Find("c").Pin, "second device persisted");
                }
            });
        }

        // ---- Wi-Fi suggestion ----------------------------------------------------------

        private static InterfaceAddressSnapshot Wifi(string name, OperationalStatus status, params string[] addresses)
        {
            InterfaceAddressSnapshot snapshot = new InterfaceAddressSnapshot();
            snapshot.Name = name;
            snapshot.Type = NetworkInterfaceType.Wireless80211;
            snapshot.Status = status;
            snapshot.Ipv4Addresses = new List<string>(addresses);
            return snapshot;
        }

        private static void RegisterWifi(TestSuite suite)
        {
            suite.Add("Wi-Fi suggestion: only one unambiguous active Wi-Fi IPv4 is suggested; .NET metadata only", delegate
            {
                string address;
                string reason;
                Check.True(WifiAddressSuggester.SelectUnambiguous(new InterfaceAddressSnapshot[] { Wifi("Wi-Fi", OperationalStatus.Up, "192.168.10.228") }, out address, out reason), "single active Wi-Fi IPv4");
                Check.Equal("192.168.10.228", address, "suggested address");

                InterfaceAddressSnapshot ethernet = new InterfaceAddressSnapshot { Name = "Ethernet", Type = NetworkInterfaceType.Ethernet, Status = OperationalStatus.Up, Ipv4Addresses = new List<string> { "10.0.0.5" } };
                Check.False(WifiAddressSuggester.SelectUnambiguous(new InterfaceAddressSnapshot[] { ethernet }, out address, out reason), "ethernet is not Wi-Fi");
                Check.True(address == null && !string.IsNullOrEmpty(reason), "no suggestion with reason");

                Check.False(WifiAddressSuggester.SelectUnambiguous(new InterfaceAddressSnapshot[] { Wifi("Wi-Fi", OperationalStatus.Down, "192.168.10.228") }, out address, out reason), "down Wi-Fi ignored");
                Check.False(WifiAddressSuggester.SelectUnambiguous(new InterfaceAddressSnapshot[] { Wifi("Wi-Fi", OperationalStatus.Up, "169.254.10.20") }, out address, out reason), "APIPA ignored");
                Check.False(WifiAddressSuggester.SelectUnambiguous(new InterfaceAddressSnapshot[] { Wifi("Wi-Fi", OperationalStatus.Up, "127.0.0.1") }, out address, out reason), "loopback ignored");
                Check.False(WifiAddressSuggester.SelectUnambiguous(new InterfaceAddressSnapshot[] { Wifi("Wi-Fi 1", OperationalStatus.Up, "192.168.10.228"), Wifi("Wi-Fi 2", OperationalStatus.Up, "192.168.20.1") }, out address, out reason), "two Wi-Fi addresses are ambiguous");
                Check.Contains("More than one", reason, "ambiguity reason");
                Check.False(WifiAddressSuggester.SelectUnambiguous(new InterfaceAddressSnapshot[] { Wifi("Wi-Fi", OperationalStatus.Up, "192.168.10.228", "10.10.0.5") }, out address, out reason), "two IPv4 addresses on one Wi-Fi adapter are ambiguous");
                Check.False(WifiAddressSuggester.SelectUnambiguous(new InterfaceAddressSnapshot[0], out address, out reason), "no interfaces");
                Check.True(WifiAddressSuggester.SelectUnambiguous(new InterfaceAddressSnapshot[] { Wifi("Wi-Fi", OperationalStatus.Up, "169.254.1.1", "192.168.10.228"), ethernet }, out address, out reason), "APIPA and ethernet do not block a single real Wi-Fi candidate");
                Check.Equal("192.168.10.228", address, "real candidate chosen");
                Check.False(WifiAddressSuggester.SelectUnambiguous(null, out address, out reason), "null snapshot list handled");

                InterfaceAddressSnapshot tunnel = new InterfaceAddressSnapshot { Name = "Tunnel", Type = NetworkInterfaceType.Wireless80211, Status = OperationalStatus.Up, IsTunnel = true, Ipv4Addresses = new List<string> { "10.9.9.9" } };
                Check.False(WifiAddressSuggester.SelectUnambiguous(new InterfaceAddressSnapshot[] { tunnel }, out address, out reason), "tunnel snapshots ignored");

                // The production .NET reader must never throw; it performs no traffic.
                WifiAddressSuggester production = new WifiAddressSuggester();
                string realAddress;
                string realReason;
                production.TrySuggest(out realAddress, out realReason);
                Check.True(!string.IsNullOrEmpty(realReason), "production reader returns a reason without external traffic");
            });
        }

        // ---- USB -----------------------------------------------------------------------

        private sealed class MockAdb : IUsbAdb
        {
            public readonly List<string> Calls = new List<string>();
            public string DevicesOutput = "List of devices attached\r\nR58M123456A\tdevice\r\n\r\n";
            public int DevicesExit = 0;
            public string ForwardOutput = "41235\r\n";
            public int ForwardExit = 0;
            public int ReverseExit = 0;
            public int RemoveExit = 0;
            public bool Started = true;

            public Task<AdbOutcome> ListDevicesAsync(CancellationToken cancellationToken)
            {
                Calls.Add("devices");
                return Task.FromResult(new AdbOutcome { Started = Started, ExitCode = DevicesExit, StandardOutput = DevicesOutput });
            }

            public Task<AdbOutcome> ForwardAsync(int phonePort, CancellationToken cancellationToken)
            {
                Calls.Add("forward:" + phonePort.ToString(CultureInfo.InvariantCulture));
                return Task.FromResult(new AdbOutcome { Started = Started, ExitCode = ForwardExit, StandardOutput = ForwardOutput });
            }

            public Task<AdbOutcome> RemoveForwardAsync(int localPort)
            {
                Calls.Add("remove-forward:" + localPort.ToString(CultureInfo.InvariantCulture));
                return Task.FromResult(new AdbOutcome { Started = Started, ExitCode = RemoveExit, StandardOutput = "" });
            }

            public Task<AdbOutcome> ReverseAsync(int phonePort, int pcPort, CancellationToken cancellationToken)
            {
                Calls.Add("reverse:" + phonePort.ToString(CultureInfo.InvariantCulture) + "->" + pcPort.ToString(CultureInfo.InvariantCulture));
                return Task.FromResult(new AdbOutcome { Started = Started, ExitCode = ReverseExit, StandardOutput = "" });
            }

            public Task<AdbOutcome> RemoveReverseAsync(int phonePort)
            {
                Calls.Add("remove-reverse:" + phonePort.ToString(CultureInfo.InvariantCulture));
                return Task.FromResult(new AdbOutcome { Started = Started, ExitCode = RemoveExit, StandardOutput = "" });
            }
        }

        private static void RegisterUsb(TestSuite suite)
        {
            suite.Add("USB adb: exact argument vectors, device list and forward port parsing, fail closed", delegate
            {
                Check.SequenceEqual(new string[] { "devices" }, UsbAdb.BuildDevices(), "adb devices");
                Check.SequenceEqual(new string[] { "-d", "forward", "--no-rebind", "tcp:0", "tcp:9555" }, UsbAdb.BuildForward(9555), "adb forward exact vector");
                Check.SequenceEqual(new string[] { "-d", "forward", "--remove", "tcp:41235" }, UsbAdb.BuildRemoveForward(41235), "adb forward remove exact vector");
                Check.SequenceEqual(new string[] { "-d", "reverse", "--no-rebind", "tcp:9555", "tcp:9440" }, UsbAdb.BuildReverse(9555, 9440), "adb reverse exact vector");
                Check.SequenceEqual(new string[] { "-d", "reverse", "--remove", "tcp:9555" }, UsbAdb.BuildRemoveReverse(9555), "adb reverse remove exact vector");
                foreach (string[] vector in new string[][] { UsbAdb.BuildDevices(), UsbAdb.BuildForward(9555), UsbAdb.BuildRemoveForward(41235), UsbAdb.BuildReverse(9555, 9440), UsbAdb.BuildRemoveReverse(9555) })
                {
                    foreach (string forbidden in new string[] { "kill-server", "start-server", "root", "reboot", "usb", "tcpip", "shell", "install", "connect", "pair", "mdns", "rm", "uninstall" })
                    {
                        Check.False(vector.Contains(forbidden), "adb vector never emits " + forbidden);
                    }
                    Check.False(vector.Contains("tcp:0") && vector[1] == "reverse", "adb reverse never uses tcp:0 as the PC port");
                }
                Check.Throws<ArgumentOutOfRangeException>(delegate { UsbAdb.BuildForward(0); }, "phone port 0 rejected");
                Check.Throws<ArgumentOutOfRangeException>(delegate { UsbAdb.BuildReverse(70000, 9440); }, "phone port out of range rejected");
                Check.Throws<ArgumentOutOfRangeException>(delegate { UsbAdb.BuildReverse(9440, 0); }, "PC port 0 rejected for reverse");

                string serial;
                string error;
                Check.True(UsbAdb.TryParseSingleAuthorizedDevice("List of devices attached\r\nR58M123456A\tdevice\r\n\r\n", out serial, out error), "single authorized device");
                Check.Equal("R58M123456A", serial, "serial parsed");
                Check.True(UsbAdb.TryParseSingleAuthorizedDevice("* daemon not running; starting now at tcp:5037\r\n* daemon started successfully\r\nList of devices attached\r\nR58M\tdevice\r\nemulator-5554\tdevice\r\n", out serial, out error), "emulator entries are not USB devices");
                Check.Equal("R58M", serial, "physical device chosen over emulator");
                Check.False(UsbAdb.TryParseSingleAuthorizedDevice("List of devices attached\r\n\r\n", out serial, out error), "empty list fails closed");
                Check.Contains("No USB phone", error, "empty message");
                Check.False(UsbAdb.TryParseSingleAuthorizedDevice("List of devices attached\r\nemulator-5554\tdevice\r\n", out serial, out error), "emulator alone is not accepted");
                Check.False(UsbAdb.TryParseSingleAuthorizedDevice("List of devices attached\r\nR58M\tunauthorized\r\n", out serial, out error), "unauthorized device fails closed");
                Check.Contains("not authorized", error, "unauthorized message");
                Check.False(UsbAdb.TryParseSingleAuthorizedDevice("List of devices attached\r\nR58M\toffline\r\n", out serial, out error), "offline device fails closed");
                Check.False(UsbAdb.TryParseSingleAuthorizedDevice("List of devices attached\r\nA\tdevice\r\nB\tdevice\r\n", out serial, out error), "multiple devices fail closed");
                Check.Contains("exactly one", error, "multiple message");
                Check.False(UsbAdb.TryParseSingleAuthorizedDevice("List of devices attached\r\nA\tdevice\r\nB\tunauthorized\r\n", out serial, out error), "mixed list fails closed");
                Check.True(UsbAdb.TryParseSingleAuthorizedDevice(null, out serial, out error) == false, "null list fails closed");

                int port;
                Check.True(UsbAdb.TryParseForwardPort("41235\r\n", out port) && port == 41235, "forward port parsed");
                Check.True(UsbAdb.TryParseForwardPort(" 9000 ", out port) && port == 9000, "forward port trimmed");
                foreach (string bad in new string[] { null, "", "  ", "abc", "0", "65536", "70000", "-1", "12 34", "123456" })
                {
                    Check.False(UsbAdb.TryParseForwardPort(bad, out port), "bad forward port rejected: " + (bad ?? "<null>"));
                }
            });

            suite.Add("USB mapping: owned mapping cleanup runs once with the exact port and reports failure", delegate
            {
                MockAdb adb = new MockAdb();
                OwnedUsbMapping mapping = new OwnedUsbMapping(adb);
                Check.True(mapping.ReleaseAsync().GetAwaiter().GetResult(), "releasing nothing is a successful no-op");
                Check.Equal(0, adb.Calls.Count, "no adb call for an un-owned mapping");
                Check.True(mapping.Own(UsbMappingKind.Forward, 41235), "own forward mapping");
                Check.False(mapping.Own(UsbMappingKind.Forward, 1), "cannot own a second mapping");
                Check.True(mapping.ReleaseAsync().GetAwaiter().GetResult(), "forward removal succeeds");
                Check.True(mapping.ReleaseAsync().GetAwaiter().GetResult(), "second release is idempotent");
                Check.True(mapping.ReleaseSync(2000), "sync release after async release is a no-op true");
                Check.SequenceEqual(new string[] { "remove-forward:41235" }, adb.Calls, "only the exact owned mapping removed once");

                MockAdb reverseAdb = new MockAdb();
                OwnedUsbMapping reverse = new OwnedUsbMapping(reverseAdb);
                Check.True(reverse.Own(UsbMappingKind.Reverse, 9555), "own reverse mapping");
                Check.True(reverse.ReleaseSync(2000), "sync reverse release (window close path)");
                Check.SequenceEqual(new string[] { "remove-reverse:9555" }, reverseAdb.Calls, "reverse mapping removed by phone port once");

                MockAdb failing = new MockAdb();
                failing.RemoveExit = 1;
                OwnedUsbMapping failed = new OwnedUsbMapping(failing);
                failed.Own(UsbMappingKind.Forward, 40000);
                Check.False(failed.ReleaseAsync().GetAwaiter().GetResult(), "failed cleanup is reported");
                Check.Equal(1, failing.Calls.Count, "failed cleanup is not retried in a loop");
            });

            suite.Add("USB validation and confirmation: loopback-only TLS with known pin, phone port rules, no Wi-Fi fields", delegate
            {
                using (TempDir temp = new TempDir("usb-validation"))
                {
                    string engine = RequireEngine();
                    string file = Path.Combine(temp.Path, "payload.bin");
                    File.WriteAllText(file, "data");
                    string folder = Path.Combine(temp.Path, "Inbox");
                    Directory.CreateDirectory(folder);
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));

                    // Callers cannot inject a LAN address into USB mode: loopback is forced.
                    TransferRequest rawSend = new TransferRequest
                    {
                        Kind = OperationKind.Send, Transport = TransportKind.Usb, PeerIp = "192.168.1.50", LocalIp = "192.168.1.10",
                        Port = 0, PhonePort = 9555, PeerPin = Pin, FilePath = file
                    };
                    TransferRequest normalized;
                    string error;
                    Check.True(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "USB send normalizes: " + error);
                    Check.Equal("127.0.0.1", normalized.PeerIp, "USB peer forced to loopback");
                    Check.Equal("127.0.0.1", normalized.LocalIp, "USB bind forced to loopback");
                    Check.Equal(0, normalized.Port, "pending forward port kept at zero until adb allocates it");
                    Check.Equal(9555, normalized.PhonePort, "phone port kept");
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildSend(normalized, paths, engine); }, "USB send needs the concrete adb-allocated forward port");

                    TransferRequest runSend = normalized.Clone();
                    runSend.Port = 41235;
                    FtxCommand send = FtxCommandBuilder.BuildSend(runSend, paths, engine);
                    Check.SequenceEqual(new string[]
                    {
                        "send", "--connect", "127.0.0.1:41235", "--bind", "127.0.0.1", "--peer", Pin, "--tls",
                        "--identity", paths.IdentityDirectory, "--journal", paths.SendJournal, "--", file
                    }, send.Arguments, "USB send ftx argument vector (loopback, TLS, known pin)");
                    Check.True(send.RequestProgress, "USB send child opts into progress");
                    Check.False(send.Arguments.Contains("0.0.0.0"), "USB send never binds a wildcard");
                    Check.Equal("127.0.0.1", send.Arguments[send.Arguments.ToList().IndexOf("--bind") + 1], "USB send bind is concrete loopback");
                    AssertNoWifiFlags(send);

                    TransferRequest rawReceive = new TransferRequest
                    {
                        Kind = OperationKind.Receive, Transport = TransportKind.Usb, LocalIp = "0.0.0.0", PeerIp = "192.168.1.50",
                        Port = 9440, PhonePort = 9666, PeerPin = FastShareValidation.FormatPin(Pin).ToUpperInvariant(), DestinationDirectory = folder
                    };
                    TransferRequest normalizedReceive;
                    Check.True(FastShareValidation.TryNormalizeRequest(rawReceive, out normalizedReceive, out error), "USB receive normalizes: " + error);
                    Check.Equal("127.0.0.1", normalizedReceive.LocalIp, "USB receive listen forced to loopback");
                    Check.Equal(9440, normalizedReceive.Port, "USB receive PC port kept");
                    Check.Equal(9666, normalizedReceive.PhonePort, "USB receive phone port kept");
                    FtxCommand receive = FtxCommandBuilder.BuildReceive(normalizedReceive, paths, engine);
                    Check.SequenceEqual(new string[]
                    {
                        "receive", "--listen", "127.0.0.1:9440", "--out", folder, "--collision", "rename",
                        "--confirm-offer", "--peer", Pin, "--tls", "--identity", paths.IdentityDirectory, "--journal", paths.ReceiveJournal
                    }, receive.Arguments, "USB receive ftx argument vector (concrete loopback listener, confirmed offers, TLS, known pin)");
                    Check.True(receive.RequestProgress, "USB receive child opts into progress");
                    Check.False(receive.Arguments.Contains("--connect"), "USB receive does not connect");
                    Check.False(receive.Arguments.Contains("0.0.0.0"), "USB receive never listens on a wildcard");
                    Check.True(receive.Arguments.Contains("--confirm-offer"), "USB receive always asks for explicit offer consent");
                    Check.False(receive.Arguments.Contains("--advertise"), "USB receive never advertises");
                    AssertNoWifiFlags(receive);

                    // LAN advertise is opt-in and Wi-Fi only; even a forced flag is dropped for USB.
                    rawReceive.Transport = TransportKind.Usb;
                    rawReceive.Advertise = true;
                    rawReceive.PeerPin = Pin;
                    TransferRequest usbForced;
                    Check.True(FastShareValidation.TryNormalizeRequest(rawReceive, out usbForced, out error), "USB receive with forced advertise normalizes");
                    Check.False(usbForced.Advertise, "USB never advertises even if a caller sets Advertise");
                    Check.False(FtxCommandBuilder.BuildReceive(usbForced, paths, engine).Arguments.Contains("--advertise"), "USB receive command never emits --advertise");
                    rawReceive.Transport = TransportKind.Usb;

                    rawSend.PhonePort = 0;
                    Check.False(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "phone port 0 rejected");
                    Check.StartsWith("Phone port", error, "phone port error prefix");
                    rawSend.PhonePort = 9555;
                    rawSend.PeerPin = Pin.Substring(1);
                    Check.False(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "USB still requires a known pin");
                    Check.StartsWith("Peer fingerprint", error, "pin error prefix");
                    rawReceive.PhonePort = 70000;
                    Check.False(FastShareValidation.TryNormalizeRequest(rawReceive, out normalized, out error), "phone port out of range rejected");
                    rawReceive.PhonePort = 9666;
                    rawReceive.Port = 0;
                    Check.False(FastShareValidation.TryNormalizeRequest(rawReceive, out normalized, out error), "USB receive requires a concrete PC port");
                    Check.StartsWith("Port", error, "PC port error prefix");
                    rawReceive.Port = 9440;
                    rawReceive.PeerPin = Pin;
                    Directory.Delete(folder, true);
                    Check.False(FastShareValidation.TryNormalizeRequest(rawReceive, out normalized, out error), "missing folder still rejected for USB");
                    Directory.CreateDirectory(folder);
                    rawReceive.Transport = (TransportKind)7;
                    rawReceive.PeerPin = Pin;
                    rawReceive.DestinationDirectory = folder;
                    Check.False(FastShareValidation.TryNormalizeRequest(rawReceive, out normalized, out error), "unknown transport rejected");

                    // Wi-Fi requests clear any stray PhonePort value.
                    TransferRequest wifiSend = new TransferRequest
                    {
                        Kind = OperationKind.Send, Transport = TransportKind.Wifi, LocalIp = "192.168.1.10", PeerIp = "192.168.1.50",
                        Port = 9440, PhonePort = 1234, PeerPin = Pin, FilePath = file
                    };
                    TransferRequest normalizedWifi;
                    Check.True(FastShareValidation.TryNormalizeRequest(wifiSend, out normalizedWifi, out error), "Wi-Fi send normalizes");
                    Check.Equal(0, normalizedWifi.PhonePort, "PhonePort is dropped for Wi-Fi");

                    TransferRequest normalizedUsbSend;
                    rawSend.Transport = TransportKind.Usb;
                    rawSend.Port = 0;
                    rawSend.PhonePort = 9555;
                    rawSend.FilePath = file;
                    rawSend.PeerIp = "192.168.1.50";
                    rawSend.LocalIp = "192.168.1.10";
                    rawSend.PeerPin = Pin;
                    Check.True(FastShareValidation.TryNormalizeRequest(rawSend, out normalizedUsbSend, out error), "USB send re-normalizes for summary: " + error);
                    Check.Equal(9555, normalizedUsbSend.PhonePort, "phone port kept for summary");
                    ConfirmationSummary sendSummary = FastShareValidation.BuildConfirmation(normalizedUsbSend);
                    Check.Equal("Send this file over USB?", sendSummary.Headline, "USB send headline");
                    Check.Contains("adb -d forward --no-rebind tcp:0 tcp:9555", sendSummary.Address, "USB send confirmation names the exact forward mapping");
                    Check.Contains("127.0.0.1", sendSummary.Address, "USB send confirmation states loopback");
                    Check.Contains("No Wi-Fi fallback", sendSummary.Behavior, "USB send confirmation states no Wi-Fi fallback");
                    Check.Contains("firewall", sendSummary.Notice, "USB confirmation states no firewall changes");
                    Check.Equal(FastShareValidation.FormatPinRows(Pin), sendSummary.PinDisplay, "USB confirmation shows the full pin in two rows");
                    Check.Equal("Send file", sendSummary.ApproveLabel, "USB send approve label");
                    ConfirmationSummary receiveSummary = FastShareValidation.BuildConfirmation(normalizedReceive);
                    Check.Equal("Start listening over USB?", receiveSummary.Headline, "USB receive headline");
                    Check.Contains("adb -d reverse --no-rebind", receiveSummary.Address, "USB receive confirmation names the reverse mapping");
                    Check.Contains("127.0.0.1:9440", receiveSummary.Address, "USB receive confirmation names loopback listener");
                    Check.Contains("9666", receiveSummary.Address, "USB receive confirmation names phone port");
                    Check.Contains("renamed", receiveSummary.Behavior, "USB receive confirmation states collision behavior");
                    Check.Contains("No Wi-Fi fallback", receiveSummary.Behavior, "USB receive confirmation states no Wi-Fi fallback");
                    Check.Equal("Start listening", receiveSummary.ApproveLabel, "USB receive approve label");
                }
            });

            suite.Add("real engine: ftx.exe trust remove works on an injected per-user trust path (offline)", delegate
            {
                using (TempDir temp = new TempDir("real-trust-remove"))
                {
                    string engine = RequireEngine();
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    paths.EnsureDirectories();
                    FtxCommand command = FtxCommandBuilder.BuildTrustRemove(Pin, paths, engine);
                    ProcessOutcome outcome;
                    using (FtxSession session = new FtxSession(command, paths.AppDataRoot))
                    {
                        Check.True(session.Start(), "real ftx.exe trust remove starts");
                        outcome = session.ReadAsync(null, null).GetAwaiter().GetResult();
                    }
                    Check.Equal(0, outcome.ExitCode, "trust remove on an empty store exits 0: " + outcome.DiagnosticSummary);
                    Check.Contains("not found", outcome.StandardOutput, "empty store reports not found without changing trust");
                    Check.True(File.Exists(paths.TrustStore), "trust store is created only at the injected per-user path");
                    string[] files = Directory.GetFiles(paths.AppDataRoot, "*", SearchOption.AllDirectories)
                        .Select(path => Path.GetFileName(path)).OrderBy(name => name, StringComparer.Ordinal).ToArray();
                    Check.SequenceEqual(new string[] { "trust.sqlite3" }, files, "trust remove touches only the app's own trust store (no journals, logs, or identity)");
                    Check.False(Directory.Exists(Path.Combine(temp.Path, "bin")), "nothing written outside the injected per-user folder");
                }
            });

            suite.Add("engine: fake transfer child proves env, parser, ordering and verified outcome end to end (no network)", delegate
            {
                using (TempDir temp = new TempDir("fake-end-to-end"))
                {
                    string capture = Path.Combine(temp.Path, "capture.txt");
                    string previousCapture = Environment.GetEnvironmentVariable("FAKEFTX_CAPTURE");
                    Environment.SetEnvironmentVariable("FAKEFTX_CAPTURE", capture);
                    try
                    {
                        string file = Path.Combine(temp.Path, "payload.bin");
                        File.WriteAllBytes(file, new byte[4096]);
                        EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                        FtxCommand original = FtxCommandBuilder.BuildSend(new TransferRequest
                        {
                            Kind = OperationKind.Send, LocalIp = "192.168.1.10", PeerIp = "192.168.1.50", Port = 9440, PeerPin = Pin, FilePath = file
                        }, paths, RequireEngine());
                        string[] fakeArgs = new string[] { "--fake-ftx", "send-full-states" }.Concat(original.Arguments).ToArray();
                        FtxCommand fake = new FtxCommand(SelfExe(), fakeArgs, true);
                        EngineOutputParser parser = new EngineOutputParser();
                        List<EngineEventKind> kinds = new List<EngineEventKind>();
                        List<string> counterTexts = new List<string>();
                        ProcessOutcome outcome;
                        using (FtxSession session = new FtxSession(fake, temp.Path))
                        {
                            Check.True(session.Start(), "fake engine starts");
                            outcome = session.ReadAsync(parser, delegate(EngineEvent engineEvent)
                            {
                                lock (kinds)
                                {
                                    kinds.Add(engineEvent.Kind);
                                    if (engineEvent.Kind == EngineEventKind.Preparing || engineEvent.Kind == EngineEventKind.Progress)
                                    {
                                        counterTexts.Add(engineEvent.Kind + ":" + engineEvent.Bytes + "/" + engineEvent.TotalBytes);
                                    }
                                }
                            }).GetAwaiter().GetResult();
                        }
                        OperationResult result = EngineActions.InterpretTransferOutcome(OperationKind.Send, outcome, parser);
                        Check.Equal(StatusKind.Success, result.Kind, "exit 0 + complete line + saved line is verified success");
                        Check.Equal("File sent \u2014 Verified", result.Title, "verified title");
                        Check.Contains("verified", result.Detail.ToLowerInvariant(), "verified detail");
                        int auth = kinds.IndexOf(EngineEventKind.Authenticated);
                        int firstPrep = kinds.IndexOf(EngineEventKind.Preparing);
                        int firstProgress = kinds.IndexOf(EngineEventKind.Progress);
                        Check.True(auth >= 0 && firstPrep > auth && firstProgress > firstPrep, "order: authenticated, then preparing, then progress");
                        Check.True(kinds.Contains(EngineEventKind.TransferComplete) && kinds.Contains(EngineEventKind.FileSaved), "completion and saved events seen");
                        Check.SequenceEqual(new string[]
                        {
                            "Preparing:0/10485760", "Preparing:5242880/10485760", "Preparing:10485760/10485760",
                            "Progress:0/4194304", "Progress:1048576/4194304", "Progress:2097152/4194304", "Progress:4194304/4194304"
                        }, counterTexts, "all real counter lines parsed in order");
                        string captured = File.ReadAllText(capture);
                        Check.Contains("env=1", captured, "transfer child received FASTSHARE_PROGRESS=1");
                        Check.Contains("send\u001f--connect\u001f192.168.1.50:9440\u001f--bind\u001f192.168.1.10\u001f--peer\u001f" + Pin + "\u001f--tls", captured, "exact ftx arguments reached the child");
                    }
                    finally
                    {
                        Environment.SetEnvironmentVariable("FAKEFTX_CAPTURE", previousCapture);
                    }
                }
            });
        }

        private static readonly string[] ForbiddenTransferArguments = new string[]
        {
            "--to", "--advertise", "--vpn-only", "--quic", "--trust", "--clean-staging", "--name",
            "--require-local-ip", "--firewall", "discover", "pair", "firewall", "interfaces"
        };

        private static void AssertNoWifiFlags(FtxCommand command)
        {
            foreach (string argument in command.Arguments)
            {
                Check.False(ForbiddenTransferArguments.Contains(argument, StringComparer.OrdinalIgnoreCase), "forbidden argument emitted: " + argument);
            }
        }

        private static void RegisterNearbyAndOffer(TestSuite suite)
        {
            suite.Add("nearby + offer contract: exact discover args, FTX_NEARBY parsing, private same-subnet rules, advertise opt-in, offer consent args", delegate
            {
                using (TempDir temp = new TempDir("nearby-contract"))
                {
                    string engine = RequireEngine();
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    FtxCommand discover = FtxCommandBuilder.BuildDiscoverNearby(engine, "192.168.1.10");
                    Check.SequenceEqual(new string[] { "discover", "--nearby", "--bind", "192.168.1.10", "--timeout", "6" }, discover.Arguments, "exact explicit nearby discovery vector bound to one private Wi-Fi IPv4");
                    Check.False(discover.RequestProgress, "discovery never receives FASTSHARE_PROGRESS");
                    Check.False(discover.Arguments.Contains("--to") || discover.Arguments.Contains("--peer") || discover.Arguments.Contains("--advertise"), "discovery never connects, pins, or advertises");
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildDiscoverNearby(engine, ""); }, "discovery requires a concrete bind address");
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildDiscoverNearby(engine, "8.8.8.8"); }, "discovery rejects public bind address");
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildDiscoverNearby(engine, "127.0.0.1"); }, "discovery rejects loopback bind address");
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildDiscoverNearby(engine); }, "legacy unbound discovery overload fails clearly");

                    DiscoveryOutputParser parser = new DiscoveryOutputParser();
                    NearbyPeer peer = parser.ParseLine("FTX_NEARBY " + Pin.ToUpperInvariant() + " 192.168.1.44 9555");
                    Check.True(peer != null && peer.Pin == Pin && peer.Ip == "192.168.1.44" && peer.Port == 9555, "valid FTX_NEARBY parsed and pin normalized");
                    foreach (string line in new string[]
                    {
                        null, "", "FTX_NEARBY " + Pin + " 192.168.1.44", "FTX_NEARBY " + Pin + " 8.8.8.8 0", "FTX_NEARBY " + Pin + " 192.168.1.256 9440",
                        "FTX_NEARBY short 192.168.1.44 9555", "FTX_NEARBY " + Pin + " 192.168.1.44 70000", "FTX_NEARBY " + Pin + " 192.168.1.44 9440 extra",
                        "discovered phone at 192.168.1.44:9440", "identity fingerprint " + Pin
                    })
                    {
                        Check.True(parser.ParseLine(line) == null, "non contract line ignored: " + (line ?? "<null>"));
                    }

                    // Nearby hints: private RFC1918 and same subnet as this PC only; never this PC itself.
                    NearbyPeer good = new NearbyPeer { Pin = Pin, Ip = "192.168.1.44", Port = 9555 };
                    string reason;
                    Check.True(NearbyHintRules.TryValidate("192.168.1.10", "255.255.255.0", good, out reason), "private same /24 accepted: " + reason);
                    Check.True(NearbyHintRules.TryValidate("10.20.1.5", "255.255.0.0", new NearbyPeer { Pin = Pin, Ip = "10.20.9.9", Port = 9440 }, out reason), "private same /16 accepted");
                    Check.False(NearbyHintRules.TryValidate("192.168.1.10", "255.255.255.0", new NearbyPeer { Pin = Pin, Ip = "192.168.2.44", Port = 9555 }, out reason), "different subnet rejected");
                    Check.False(NearbyHintRules.TryValidate("192.168.1.10", "255.255.255.0", new NearbyPeer { Pin = Pin, Ip = "8.8.8.8", Port = 9555 }, out reason), "public address rejected");
                    Check.False(NearbyHintRules.TryValidate("192.168.1.10", "255.255.255.0", new NearbyPeer { Pin = Pin, Ip = "169.254.1.7", Port = 9555 }, out reason), "APIPA rejected");
                    Check.False(NearbyHintRules.TryValidate("192.168.1.10", "255.255.255.0", new NearbyPeer { Pin = Pin, Ip = "192.168.1.10", Port = 9555 }, out reason), "this PC itself rejected");
                    Check.False(NearbyHintRules.TryValidate("192.168.1.10", null, good, out reason), "missing subnet mask fails closed");
                    Check.False(NearbyHintRules.TryValidate("192.168.1.10", "255.0.255.0", good, out reason), "non-contiguous mask rejected");
                    Check.False(NearbyHintRules.TryValidate("8.8.4.4", "255.255.255.0", new NearbyPeer { Pin = Pin, Ip = "8.8.4.5", Port = 9440 }, out reason), "non-private local address fails closed");
                    Check.False(NearbyHintRules.TryValidate("not-an-ip", "255.255.255.0", good, out reason), "invalid local address fails closed");
                    Check.True(FastShareValidation.IsPrivateIPv4("10.0.0.1") && FastShareValidation.IsPrivateIPv4("172.16.0.1") && FastShareValidation.IsPrivateIPv4("172.31.255.254") && FastShareValidation.IsPrivateIPv4("192.168.0.1"), "RFC1918 ranges");
                    Check.False(FastShareValidation.IsPrivateIPv4("172.32.0.1") || FastShareValidation.IsPrivateIPv4("172.15.0.1") || FastShareValidation.IsPrivateIPv4("8.8.8.8") || FastShareValidation.IsPrivateIPv4("127.0.0.1"), "non-private ranges rejected");
                    string mask;
                    LocalSubnet.TryGetSubnetMask("192.0.2.123", out mask);

                    // Offer filename sanitization.
                    Check.Equal("Report.pdf", FastShareValidation.SanitizeOfferFileName("../../evil/Report.pdf"), "path segments stripped, basename kept");
                    Check.Equal("movie.bin", FastShareValidation.SanitizeOfferFileName("movies\\movie.bin"), "windows separator handled");
                    Check.Equal("file", FastShareValidation.SanitizeOfferFileName("..\\..\\"), "empty leaf falls back");
                    Check.Equal("badname", FastShareValidation.SanitizeOfferFileName("bad\u0000\u0001name:"), "control and invalid filename chars removed");
                    Check.Equal("file", FastShareValidation.SanitizeOfferFileName("\u0000\u0001:?:\\/.."), "nothing usable left falls back to file");
                    Check.Equal("ab", FastShareValidation.SanitizeOfferFileName("a\u200Bb"), "zero-width characters dropped");
                    string longName = FastShareValidation.SanitizeOfferFileName(new string('x', 200) + ".bin");
                    Check.True(longName.Length <= 80 && longName.EndsWith("\u2026", StringComparison.Ordinal), "long offer filenames bounded at 80 chars");

                    // Receive command: always --confirm-offer; --advertise only when opted in on Wi-Fi LAN receive.
                    string folder = Path.Combine(temp.Path, "Inbox");
                    Directory.CreateDirectory(folder);
                    TransferRequest receive = new TransferRequest { Kind = OperationKind.Receive, Transport = TransportKind.Wifi, LocalIp = "192.168.1.10", Port = 9440, PeerPin = Pin, DestinationDirectory = folder };
                    TransferRequest normalized;
                    string error;
                    Check.True(FastShareValidation.TryNormalizeRequest(receive, out normalized, out error), "default receive normalizes");
                    Check.False(normalized.Advertise, "visibility is off by default");
                    FtxCommand quiet = FtxCommandBuilder.BuildReceive(normalized, paths, engine);
                    Check.True(quiet.Arguments.Contains("--confirm-offer"), "GUI receive always requests offer consent");
                    Check.False(quiet.Arguments.Contains("--advertise"), "receive is not advertised unless chosen");
                    Check.Equal(quiet.Arguments.ToList().IndexOf("--confirm-offer"), quiet.Arguments.ToList().IndexOf("--peer") - 1, "--confirm-offer precedes --peer");

                    receive.Advertise = true;
                    Check.True(FastShareValidation.TryNormalizeRequest(receive, out normalized, out error), "visible receive normalizes");
                    Check.True(normalized.Advertise, "Wi-Fi receive keeps explicit visibility choice");
                    FtxCommand visible = FtxCommandBuilder.BuildReceive(normalized, paths, engine);
                    int advertiseAt = visible.Arguments.ToList().IndexOf("--advertise");
                    Check.True(advertiseAt >= 0, "opt-in Wi-Fi receive emits --advertise");
                    Check.Equal("--name", visible.Arguments[advertiseAt + 1], "advertise receive sets a friendly Windows name");
                    Check.Equal("FastShare-PC", visible.Arguments[advertiseAt + 2], "advertised Windows service name is FastShare-PC");
                    Check.Equal(advertiseAt + 3, visible.Arguments.ToList().IndexOf("--confirm-offer"), "--advertise + --name sit before --confirm-offer");
                    Check.False(visible.Arguments.Contains("--trust"), "advertised receive never adds trust");
                    ConfirmationSummary hiddenSummary = FastShareValidation.BuildConfirmation(normalized);
                    Check.Contains("visible to nearby phones", hiddenSummary.Address, "visible receive review says it is discoverable");
                    Check.Contains("Accept or Decline", hiddenSummary.Behavior, "receive review explains mandatory offer consent");
                    receive.Advertise = false;
                    Check.True(FastShareValidation.TryNormalizeRequest(receive, out normalized, out error), "quiet receive re-normalizes");
                    ConfirmationSummary quietSummary = FastShareValidation.BuildConfirmation(normalized);
                    Check.Contains("not advertised", quietSummary.Address, "quiet receive review says it is not advertised");
                    Check.Contains("Accept or Decline", quietSummary.Behavior, "quiet receive review still explains offer consent");

                    TransferRequest sendWithAdvertise = new TransferRequest { Kind = OperationKind.Send, Transport = TransportKind.Wifi, LocalIp = "192.168.1.10", PeerIp = "192.168.1.50", Port = 9440, PeerPin = Pin, FilePath = Path.Combine(temp.Path, "x.bin"), Advertise = true };
                    File.WriteAllText(sendWithAdvertise.FilePath, "x");
                    Check.True(FastShareValidation.TryNormalizeRequest(sendWithAdvertise, out normalized, out error), "send with stray advertise normalizes");
                    Check.False(normalized.Advertise, "send never advertises");
                    Check.False(FtxCommandBuilder.BuildSend(normalized, paths, engine).Arguments.Contains("--advertise"), "send command never emits --advertise");
                    Check.False(FtxCommandBuilder.BuildSend(normalized, paths, engine).Arguments.Contains("--confirm-offer"), "sender does not take receiver-only confirm-offer");
                }
            });

            suite.Add("nearby subnet mask regression: IPAddress masks normalize with mask-specific contiguous validation (no host validation weakening, no NearbyMaskOverride)", delegate
            {
                Func<IEnumerable<LocalSubnet.InterfaceMaskEntry>> previous = LocalSubnet.InterfaceMaskSourceOverrideForTests;
                try
                {
                    LocalSubnet.InterfaceMaskSourceOverrideForTests = delegate
                    {
                        return new LocalSubnet.InterfaceMaskEntry[]
                        {
                            new LocalSubnet.InterfaceMaskEntry("192.168.1.10", IPAddress.Parse("255.255.255.0"))
                        };
                    };
                    string mask;
                    Check.True(LocalSubnet.TryGetSubnetMask("192.168.1.10", out mask), "TryGetSubnetMask accepts an ordinary IPAddress /24 mask through the exact interface-mask path");
                    Check.Equal("255.255.255.0", mask, "canonical dotted /24 mask returned");
                    string reason;
                    Check.True(NearbyHintRules.TryValidate("192.168.1.10", mask, new NearbyPeer { Pin = Pin, Ip = "192.168.1.44", Port = 9555 }, out reason), "same /24 peer accepted after local mask conversion: " + reason);
                    Check.False(NearbyHintRules.TryValidate("192.168.1.10", mask, new NearbyPeer { Pin = Pin, Ip = "192.168.2.44", Port = 9555 }, out reason), "off-subnet peer rejected after local mask conversion");

                    string converted;
                    string convertError;
                    Check.True(LocalSubnet.TryNormalizeMask(IPAddress.Parse("255.255.255.0"), out converted, out convertError) && converted == "255.255.255.0", "IPAddress mask conversion accepts leading 255 octets: " + convertError);
                    foreach (string valid in new string[] { "255.0.0.0", "255.255.0.0", "255.255.255.0", "255.255.255.128", "255.255.255.192", "255.255.255.254", "255.255.255.255" })
                    {
                        string normalizedMask;
                        string maskError;
                        Check.True(NearbyHintRules.TryNormalizeSubnetMask(valid, out normalizedMask, out maskError), "contiguous mask accepted: " + valid + " (" + maskError + ")");
                        Check.Equal(valid, normalizedMask, "mask normalized canonically: " + valid);
                    }
                    foreach (string invalid in new string[] { null, "", " ", "255.255.255", "255.255.255.256", "255.255.255.0.0", "255.255.255.01", "255.255.-1.0", "not-a-mask", "0.0.0.0", "255.0.255.0", "255.255.255.1", "127.255.255.0" })
                    {
                        string normalizedMask;
                        string maskError;
                        Check.False(NearbyHintRules.TryNormalizeSubnetMask(invalid, out normalizedMask, out maskError), "mask rejected: " + (invalid ?? "<null>"));
                        Check.True(normalizedMask == null && !string.IsNullOrEmpty(maskError), "rejected mask has no normalized value and explains why: " + (invalid ?? "<null>"));
                    }
                    // Host validation must not be weakened to accommodate subnet masks.
                    string host;
                    string hostError;
                    Check.False(FastShareValidation.TryNormalizeIPv4("255.255.255.0", out host, out hostError), "mask value still rejected by host validation");
                    Check.False(FastShareValidation.TryNormalizeIPv4("255.255.255.255", out host, out hostError), "all-ones mask still rejected by host validation");
                    Check.False(FastShareValidation.TryNormalizeIPv4("255.255.0.0", out host, out hostError), "binary-subnet /16 mask still rejected by host validation");

                    LocalSubnet.InterfaceMaskSourceOverrideForTests = delegate
                    {
                        return new LocalSubnet.InterfaceMaskEntry[] { new LocalSubnet.InterfaceMaskEntry("192.168.1.10", IPAddress.Parse("0.0.0.0")) };
                    };
                    Check.False(LocalSubnet.TryGetSubnetMask("192.168.1.10", out mask), "zero IPAddress mask rejected");
                    Check.True(mask == null, "no mask returned for zero mask");
                    LocalSubnet.InterfaceMaskSourceOverrideForTests = delegate
                    {
                        return new LocalSubnet.InterfaceMaskEntry[] { new LocalSubnet.InterfaceMaskEntry("192.168.1.10", IPAddress.Parse("255.0.255.0")) };
                    };
                    Check.False(LocalSubnet.TryGetSubnetMask("192.168.1.10", out mask), "non-contiguous IPAddress mask rejected");
                    LocalSubnet.InterfaceMaskSourceOverrideForTests = delegate
                    {
                        return new LocalSubnet.InterfaceMaskEntry[] { new LocalSubnet.InterfaceMaskEntry("192.168.1.10", IPAddress.Parse("255.255.255.0")) };
                    };
                    Check.False(LocalSubnet.TryGetSubnetMask("10.0.0.5", out mask), "mask only returned for the matching local interface address");
                    Check.True(LocalSubnet.TryGetSubnetMask("192.168.1.10", out mask) && mask == "255.255.255.0", "exact TryGetSubnetMask -> IPAddress mask -> string path yields the canonical mask without NearbyMaskOverride");
                }
                finally
                {
                    LocalSubnet.InterfaceMaskSourceOverrideForTests = previous;
                }
            });

            suite.Add("offer decline: delivered decline waits for the child's own rejection instead of racing it with Cancel", delegate
            {
                using (TempDir temp = new TempDir("decline-grace"))
                using (FtxSession session = new FtxSession(FakeCommand("receive-full-states", true), temp.Path, true))
                {
                    Check.True(session.Start(), "receive child starts with stdin open");
                    Task<ProcessOutcome> read = session.ReadAsync(null, null);
                    System.Diagnostics.Stopwatch elapsed = System.Diagnostics.Stopwatch.StartNew();
                    session.DeclineAndStop();
                    Check.True(elapsed.ElapsedMilliseconds < 1000, "DeclineAndStop returns to the UI without waiting");
                    Check.True(Task.WhenAny(read, Task.Delay(5000)).GetAwaiter().GetResult() == read, "child finishes after receiving decline");
                    elapsed.Stop();
                    ProcessOutcome outcome = read.GetAwaiter().GetResult();
                    Check.Equal(5, outcome.ExitCode, "fake child's declined exit code is observed");
                    Check.False(outcome.WasCancelled, "delivered decline is not reported as a forced cancel");
                    Check.Contains("offer declined by receiver", outcome.DiagnosticSummary, "child had time to print its negative response");
                    Check.True(elapsed.ElapsedMilliseconds >= 200, "child was allowed to run until it read decline, not killed immediately");
                }
            });

            suite.Add("offer decline: ignored decline is cancelled by a bounded fallback without touching another session", delegate
            {
                using (TempDir temp = new TempDir("decline-fallback"))
                {
                    using (FtxSession ignored = new FtxSession(FakeCommand("receive-hang-listening", true), temp.Path, true))
                    using (FtxSession other = new FtxSession(FakeCommand("receive-hang-listening", true), temp.Path, true))
                    {
                        Check.True(ignored.Start(), "declining child starts");
                        Check.True(other.Start(), "independent receive child starts");
                        Task<ProcessOutcome> readIgnored = ignored.ReadAsync(null, null);
                        Task<ProcessOutcome> readOther = other.ReadAsync(null, null);
                        System.Diagnostics.Stopwatch call = System.Diagnostics.Stopwatch.StartNew();
                        ignored.DeclineAndStop();
                        call.Stop();
                        Check.True(call.ElapsedMilliseconds < 1000, "DeclineAndStop returns without blocking on the grace period");
                        System.Diagnostics.Stopwatch wait = System.Diagnostics.Stopwatch.StartNew();
                        Check.True(Task.WhenAny(readIgnored, Task.Delay(7000)).GetAwaiter().GetResult() == readIgnored, "bounded fallback stops a child that ignores decline");
                        wait.Stop();
                        ProcessOutcome stopped = readIgnored.GetAwaiter().GetResult();
                        Check.True(stopped.WasCancelled, "fallback cancellation marks the ignored decline as cancelled");
                        Check.True(stopped.ExitCode != 0, "fallback cancellation terminates the child");
                        Check.True(wait.ElapsedMilliseconds >= 1000 && wait.ElapsedMilliseconds < 6000, "fallback waits about the bounded grace period, actual=" + wait.ElapsedMilliseconds);
                        Check.False(other.WaitForExit(0), "fallback cancel is scoped to the declined session only");
                        other.Cancel();
                        ProcessOutcome otherOutcome = readOther.GetAwaiter().GetResult();
                        Check.True(otherOutcome.WasCancelled, "explicit cancel still stops the independent child");
                    }
                }
            });

            suite.Add("offer decline: delivery failure cancels immediately instead of waiting for the fallback", delegate
            {
                using (TempDir temp = new TempDir("decline-immediate"))
                using (FtxSession closedInput = new FtxSession(FakeCommand("receive-hang-listening", true), temp.Path))
                {
                    Check.True(closedInput.Start(), "child with closed stdin starts");
                    Task<ProcessOutcome> read = closedInput.ReadAsync(null, null);
                    System.Diagnostics.Stopwatch elapsed = System.Diagnostics.Stopwatch.StartNew();
                    closedInput.DeclineAndStop();
                    Check.True(Task.WhenAny(read, Task.Delay(3000)).GetAwaiter().GetResult() == read, "failed decline delivery cancels without the grace wait");
                    elapsed.Stop();
                    ProcessOutcome outcome = read.GetAwaiter().GetResult();
                    Check.True(outcome.WasCancelled, "failed decline delivery is cancelled");
                    Check.True(elapsed.ElapsedMilliseconds < 1000, "immediate cancel does not wait for the decline fallback, actual=" + elapsed.ElapsedMilliseconds);
                }
            });
        }

        private static void RegisterDropFiles(TestSuite suite)
        {
            suite.Add("ZIP and note staging preserve content and clean up", delegate {
                using (TempDir temp = new TempDir("bundle"))
                {
                    string path = Path.Combine(temp.Path, "hello.txt");
                    File.WriteAllText(path, "payload");
                    string output;
                    using (var bundle = new OutgoingBundle(new[] { path, path }, null, System.Threading.CancellationToken.None))
                    {
                        output = bundle.FilePath;
                        using (var zip = new System.IO.Compression.ZipArchive(File.OpenRead(output)))
                        {
                            Check.Equal(2, zip.Entries.Count, "both entries");
                            using (var reader = new StreamReader(zip.GetEntry("2-hello.txt").Open()))
                                Check.Equal("payload", reader.ReadToEnd(), "duplicate contents");
                        }
                    }
                    Check.False(File.Exists(output), "removed temporary ZIP");
                    using (var folder = new OutgoingBundle(new[] { temp.Path }, null, System.Threading.CancellationToken.None))
                    using (var zip = new System.IO.Compression.ZipArchive(File.OpenRead(folder.FilePath)))
                        Check.Equal(2, zip.Entries.Count, "folder and child");
                    using (var note = new OutgoingBundle(null, "hello 世界", System.Threading.CancellationToken.None))
                        Check.Equal("hello 世界", File.ReadAllText(note.FilePath), "UTF-8");
                }
            });
            suite.Add("drop/startup file validation: one regular local file only; URLs, UNC network shares, folders, relative and missing paths ignored", delegate
            {
                using (TempDir temp = new TempDir("drop-validate"))
                {
                    string file = Path.Combine(temp.Path, "Report 2026.pdf");
                    File.WriteAllText(file, "data");
                    string full;
                    string error;
                    Check.True(FastShareValidation.TryValidateDroppedLocalFile(file, out full, out error), "regular local file accepted: " + error);
                    Check.Equal(file, full, "path preserved");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile(temp.Path, out full, out error), "folder rejected");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile("Report 2026.pdf", out full, out error), "relative path rejected");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile(".\\Report 2026.pdf", out full, out error), "relative dot path rejected");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile("https://example.com/Report.pdf", out full, out error), "https URL rejected");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile("file:///C:/Report.pdf", out full, out error), "file URL rejected");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile("ftp://192.168.1.5/a.bin", out full, out error), "ftp URL rejected");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile("\\\\server\\share\\Report.pdf", out full, out error), "UNC network share rejected");
                    Check.Contains("Network", error, "UNC rejection explains network shares");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile("\\\\?\\C:\\Report.pdf", out full, out error), "device-prefixed UNC path rejected");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile("C:\\missing\\nope.bin", out full, out error), "missing local file rejected");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile(file + "\0.txt", out full, out error), "NUL path rejected");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile(null, out full, out error), "null rejected");
                    Check.False(FastShareValidation.TryValidateDroppedLocalFile("   ", out full, out error), "blank rejected");
                    Check.True(full == null, "rejected input produces no path");
                }
            });
        }

        private static void RegisterQrBitmap(TestSuite suite)
        {
            suite.Add("QR bitmap: Unicode half blocks decode to exact opaque black/white integral modules with quiet zone and no anti-aliasing", delegate
            {
                string[] lines = new string[] { "     ", " \u2588\u2580\u2584 ", " \u2584\u2588  ", "     " };
                QrModuleMatrix matrix = QrBlockBitmap.DecodeLines(lines);
                Check.True(matrix != null, "matrix decoded");
                Check.Equal(5, matrix.Width, "module width from widest line");
                Check.Equal(8, matrix.Height, "two module rows per Unicode line");
                // Quiet top line (rows 0-1) and bottom line (rows 6-7, including its natural extra white bottom row).
                for (int x = 0; x < 5; x++)
                {
                    Check.False(matrix.IsBlack(x, 0) || matrix.IsBlack(x, 1), "top quiet row white");
                    Check.False(matrix.IsBlack(x, 6) || matrix.IsBlack(x, 7), "bottom quiet row (and extra white bottom row) white");
                    Check.False(matrix.IsBlack(0, 2) || matrix.IsBlack(0, 3) || matrix.IsBlack(4, 2) || matrix.IsBlack(4, 3), "left/right quiet columns white");
                }
                // line 1: " █▀▄ " occupies module rows 2 (top) and 3 (bottom)
                Check.True(matrix.IsBlack(1, 2) && matrix.IsBlack(1, 3), "U+2588 full block is black/black");
                Check.True(matrix.IsBlack(2, 2) && !matrix.IsBlack(2, 3), "U+2580 upper half is black top / white bottom");
                Check.True(!matrix.IsBlack(3, 2) && matrix.IsBlack(3, 3), "U+2584 lower half is white top / black bottom");
                // line 2: " ▄█  " occupies rows 4 (top) and 5 (bottom)
                Check.True(!matrix.IsBlack(1, 4) && matrix.IsBlack(1, 5), "second line U+2584");
                Check.True(matrix.IsBlack(2, 4) && matrix.IsBlack(2, 5), "second line U+2588");
                Check.False(matrix.IsBlack(3, 4) || matrix.IsBlack(3, 5), "space stays white/white");
                Check.True(QrBlockBitmap.DecodeLines(null) == null && QrBlockBitmap.DecodeLines(new string[0]) == null, "empty input gives no matrix");

                Check.Equal(5, QrBlockBitmap.ModulePixelsForDpi(96.0), "96 DPI module size");
                Check.Equal(8, QrBlockBitmap.ModulePixelsForDpi(144.0), "144 DPI module size is integral device pixels");
                Check.Equal(6, QrBlockBitmap.ModulePixelsForDpi(120.0), "120 DPI module size");
                Check.Equal(10, QrBlockBitmap.ModulePixelsForDpi(192.0), "192 DPI module size");
                Check.Equal(5, QrBlockBitmap.ModulePixelsForDpi(double.NaN), "invalid DPI falls back safely");

                const int module = 4;
                System.Windows.Media.Imaging.BitmapSource bitmap = QrBlockBitmap.Render(matrix, module, 96.0);
                Check.Equal(5 * module, bitmap.PixelWidth, "bitmap pixel width = modules * module pixels");
                Check.Equal(8 * module, bitmap.PixelHeight, "bitmap pixel height = modules * module pixels");
                Check.Equal(System.Windows.Media.PixelFormats.Bgra32, bitmap.Format, "opaque Bgra32 format");
                Near(96.0, bitmap.DpiX, 0.001, "bitmap DPI");
                int stride = bitmap.PixelWidth * 4;
                byte[] pixels = new byte[stride * bitmap.PixelHeight];
                bitmap.CopyPixels(pixels, stride, 0);
                for (int my = 0; my < matrix.Height; my++)
                {
                    for (int mx = 0; mx < matrix.Width; mx++)
                    {
                        bool expectedBlack = matrix.IsBlack(mx, my);
                        for (int dy = 0; dy < module; dy++)
                        {
                            for (int dx = 0; dx < module; dx++)
                            {
                                int p = (my * module + dy) * stride + (mx * module + dx) * 4;
                                byte b = pixels[p], g = pixels[p + 1], r = pixels[p + 2], a = pixels[p + 3];
                                byte expected = expectedBlack ? (byte)0x00 : (byte)0xFF;
                                if (b != expected || g != expected || r != expected || a != 0xFF)
                                {
                                    throw new Exception("QR pixel is not exact opaque black/white at module (" + mx + "," + my + ")");
                                }
                            }
                        }
                    }
                }
                int blackPixels = 0;
                for (int i = 0; i < pixels.Length; i += 4)
                {
                    if (pixels[i] == 0) blackPixels++;
                }
                // Each Unicode row encodes two module rows: line1 has 4 black modules (full=2, upper=1, lower=1), line2 has 3 (lower=1, full=2).
                Check.Equal(7 * module * module, blackPixels, "black pixels equal 7 exact module blocks");
            });
        }

        private static InterfaceAddressSnapshot OfflineWifi(string name, OperationalStatus status, string ip, string mask, params string[] gateways)
        {
            InterfaceAddressSnapshot snapshot = new InterfaceAddressSnapshot();
            snapshot.Name = name;
            snapshot.Type = NetworkInterfaceType.Wireless80211;
            snapshot.Status = status;
            if (!string.IsNullOrEmpty(ip))
            {
                snapshot.Ipv4Addresses.Add(ip);
                snapshot.Ipv4Masks.Add(mask ?? string.Empty);
            }
            if (gateways != null)
            {
                foreach (string gateway in gateways) snapshot.Gateways.Add(gateway);
            }
            return snapshot;
        }

        private static void RegisterOfflineWifi(TestSuite suite)
        {
            suite.Add("Offline Wi-Fi: NIC metadata requires one active private Wi-Fi IPv4 with valid /8../30 subnet and at most one unambiguous on-link private gateway hint", delegate
            {
                OfflineWifiInfo info;
                string reason;
                Check.Equal("255.255.255.0", FastShareValidation.PrefixToMask(24), "prefix 24 mask");
                Check.Equal("255.0.0.0", FastShareValidation.PrefixToMask(8), "prefix 8 mask");
                Check.Equal("255.255.255.252", FastShareValidation.PrefixToMask(30), "prefix 30 mask");
                Check.Equal(24, FastShareValidation.MaskToPrefix("255.255.255.0"), "mask to prefix /24");
                Check.Equal(16, FastShareValidation.MaskToPrefix("255.255.0.0"), "mask to prefix /16");
                Check.Equal(-1, FastShareValidation.MaskToPrefix("255.0.255.0"), "non-contiguous mask invalid");
                Check.Equal(-1, FastShareValidation.MaskToPrefix("nonsense"), "garbage mask invalid");
                Check.True(FastShareValidation.IsInSubnet("192.168.43.25", "192.168.43.12", 24), "same /24");
                Check.False(FastShareValidation.IsInSubnet("192.168.44.25", "192.168.43.12", 24), "different /24");
                Check.False(FastShareValidation.IsInSubnet("192.168.43.25", "192.168.43.12", 7), "prefix outside 8..30 rejected");
                Check.False(FastShareValidation.IsInSubnet("192.168.43.25", "192.168.43.12", 31), "prefix 31 rejected");

                // Unique active private Wi-Fi + single on-link private gateway -> hint.
                Check.True(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "255.255.255.0", "192.168.43.1", "192.168.43.1") }, out info, out reason), "single Wi-Fi with one gateway hint: " + reason);
                Check.Equal("192.168.43.12", info.LocalIp, "local IP");
                Check.Equal(24, info.PrefixLength, "prefix");
                Check.Equal("255.255.255.0", info.SubnetMask, "mask");
                Check.Equal("192.168.43.1", info.GatewayHint, "duplicate gateway entries collapse to one hint");
                Check.Equal("192.168.43.12/24", info.Describe(), "description excludes SSID");

                Check.True(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "172.20.10.2", "255.255.0.0") }, out info, out reason), "/16 without gateway allowed: " + reason);
                Check.Equal(16, info.PrefixLength, "/16 prefix");
                Check.True(info.GatewayHint == null, "no gateway means no hint (QR/Find nearby path still available in normal flow)");

                // Gateways that are not on-link private are not hints.
                Check.True(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "255.255.255.0", "192.168.44.1") }, out info, out reason) && info.GatewayHint == null, "off-subnet gateway ignored");
                Check.True(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "255.255.255.0", "8.8.8.8") }, out info, out reason) && info.GatewayHint == null, "public gateway ignored");
                Check.True(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "255.255.255.0", "192.168.43.12") }, out info, out reason) && info.GatewayHint == null, "gateway equal to local address ignored");

                // Ambiguity and invalid networks fail closed.
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "255.255.255.0", "192.168.43.1", "192.168.43.254") }, out info, out reason), "two on-link gateways fail closed");
                Check.Contains("gateway", reason, "ambiguous gateway reason");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "255.255.255.0", "192.168.43.1"), OfflineWifi("Wi-Fi 2", OperationalStatus.Up, "192.168.44.12", "255.255.255.0") }, out info, out reason), "two active Wi-Fi addresses fail closed");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "255.255.255.0"), OfflineWifi("Wi-Fi 3", OperationalStatus.Up, "10.0.0.5", "255.255.255.0") }, out info, out reason), "two interfaces fail closed");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "8.8.4.4", "255.255.255.0", "8.8.4.1") }, out info, out reason), "non-private Wi-Fi address fails closed");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "169.254.3.4", "255.255.0.0") }, out info, out reason), "APIPA fails closed");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Down, "192.168.43.12", "255.255.255.0") }, out info, out reason), "down Wi-Fi ignored");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "", "255.255.255.0") }, out info, out reason), "Wi-Fi without address fails closed");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "255.255.255.254", "192.168.43.1") }, out info, out reason), "/31 prefix rejected");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "254.0.0.0", "192.168.43.1") }, out info, out reason), "/7 prefix rejected");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "", "192.168.43.1") }, out info, out reason), "missing mask fails closed");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "255.0.255.0", "192.168.43.1") }, out info, out reason), "non-contiguous mask fails closed");
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[0], out info, out reason), "no interfaces fails closed");
                InterfaceAddressSnapshot ethernet = new InterfaceAddressSnapshot { Name = "Ethernet", Type = NetworkInterfaceType.Ethernet, Status = OperationalStatus.Up, Ipv4Addresses = new List<string> { "192.168.1.10" }, Ipv4Masks = new List<string> { "255.255.255.0" } };
                Check.False(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { ethernet }, out info, out reason), "ethernet is not offline Wi-Fi");
                Check.True(OfflineWifiDetector.Select(new InterfaceAddressSnapshot[] { ethernet, OfflineWifi("Wi-Fi", OperationalStatus.Up, "192.168.43.12", "255.255.255.0", "192.168.43.1") }, out info, out reason), "ethernet does not block a single Wi-Fi offline candidate");

                // Production reader uses only .NET NIC metadata and never throws.
                OfflineWifiDetector production = new OfflineWifiDetector();
                OfflineWifiInfo realInfo;
                string realReason;
                production.TryDetect(out realInfo, out realReason);
            });

            suite.Add("Offline Wi-Fi contract: prefix 8..30, Wi-Fi only, strict engine guard flags on offline send/receive only, never --advertise offline", delegate
            {
                using (TempDir temp = new TempDir("offline-contract"))
                {
                    string engine = RequireEngine();
                    string file = Path.Combine(temp.Path, "payload.bin");
                    File.WriteAllText(file, "data");
                    string folder = Path.Combine(temp.Path, "Inbox");
                    Directory.CreateDirectory(folder);
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));

                    TransferRequest rawSend = new TransferRequest { Kind = OperationKind.Send, Transport = TransportKind.Wifi, Offline = true, OfflinePrefix = 24, PeerIp = "192.168.43.1", LocalIp = "192.168.43.12", Port = 9440, PhonePort = 0, PeerPin = Pin, FilePath = file };
                    TransferRequest normalized;
                    string error;
                    Check.True(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "offline send normalizes: " + error);
                    Check.True(normalized.Offline && normalized.OfflinePrefix == 24, "offline flag and prefix kept");
                    FtxCommand send = FtxCommandBuilder.BuildSend(normalized, paths, engine);
                    Check.SequenceEqual(new string[]
                    {
                        "send", "--connect", "192.168.43.1:9440", "--bind", "192.168.43.12",
                        "--require-local-ip", "192.168.43.12", "--offline-prefix", "24",
                        "--peer", Pin, "--tls", "--identity", paths.IdentityDirectory, "--journal", paths.SendJournal, "--", file
                    }, send.Arguments, "offline send carries mandatory --require-local-ip and --offline-prefix");
                    Check.True(send.RequestProgress, "offline send still opts into progress");
                    Check.False(send.Arguments.Contains("--advertise"), "offline send never advertises");

                    TransferRequest rawReceive = new TransferRequest { Kind = OperationKind.Receive, Transport = TransportKind.Wifi, Offline = true, OfflinePrefix = 24, LocalIp = "192.168.43.12", Port = 9440, PhonePort = 0, Advertise = true, PeerPin = Pin, DestinationDirectory = folder };
                    TransferRequest normalizedReceive;
                    Check.True(FastShareValidation.TryNormalizeRequest(rawReceive, out normalizedReceive, out error), "offline receive normalizes: " + error);
                    Check.False(normalizedReceive.Advertise, "offline receive forces Advertise off even if requested");
                    FtxCommand receive = FtxCommandBuilder.BuildReceive(normalizedReceive, paths, engine);
                    Check.SequenceEqual(new string[]
                    {
                        "receive", "--listen", "192.168.43.12:9440", "--out", folder, "--collision", "rename", "--confirm-offer",
                        "--require-local-ip", "192.168.43.12", "--offline-prefix", "24",
                        "--peer", Pin, "--tls", "--identity", paths.IdentityDirectory, "--journal", paths.ReceiveJournal
                    }, receive.Arguments, "offline receive: confirm-offer + strict guard, never --advertise");
                    Check.False(receive.Arguments.Contains("--advertise"), "offline receive never advertises");

                    // Prefix bounds 8..30.
                    foreach (int badPrefix in new int[] { 0, 1, 4, 7, 31, 32, -1 })
                    {
                        rawSend.OfflinePrefix = badPrefix;
                        Check.False(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "offline prefix rejected outside 8..30: " + badPrefix);
                        Check.StartsWith("Offline prefix", error, "prefix error prefix");
                    }
                    rawSend.OfflinePrefix = 8;
                    Check.True(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "prefix 8 accepted");
                    rawSend.OfflinePrefix = 30;
                    rawSend.PeerIp = "192.168.43.13";
                    Check.True(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "prefix 30 accepted (host inside /30? same network check uses only prefix bits)");
                    rawSend.OfflinePrefix = 24;
                    rawSend.PeerIp = "192.168.43.1";

                    // Strict scope: Wi-Fi only, private local, peer inside subnet.
                    rawSend.Transport = TransportKind.Usb;
                    Check.False(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "offline USB rejected");
                    Check.Contains("never USB", error, "offline USB error");
                    rawSend.Transport = TransportKind.Wifi;
                    rawSend.PeerIp = "192.168.1.77";
                    Check.False(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "peer outside offline subnet rejected");
                    Check.Contains("outside this PC", error, "subnet rejection explains scope");
                    rawSend.PeerIp = "192.168.43.1";
                    rawSend.LocalIp = "8.8.4.4";
                    Check.False(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "non-private offline local address rejected");
                    rawSend.LocalIp = "192.168.43.12";
                    rawSend.OfflinePrefix = 25;
                    rawSend.PeerIp = "192.168.43.200";
                    Check.False(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "peer outside the local /25 subnet rejected even though it shares the /24");
                    Check.Contains("outside this PC", error, "subnet rejection explains scope");
                    rawSend.OfflinePrefix = 24;

                    // Normal LAN behavior unchanged: no offline or require-local-ip flags.
                    TransferRequest normalSend = new TransferRequest { Kind = OperationKind.Send, Transport = TransportKind.Wifi, Offline = false, OfflinePrefix = 24, PeerIp = "192.168.1.77", LocalIp = "192.168.1.10", Port = 9440, PeerPin = Pin, FilePath = file };
                    TransferRequest normalizedNormal;
                    Check.True(FastShareValidation.TryNormalizeRequest(normalSend, out normalizedNormal, out error), "normal send normalizes");
                    Check.False(normalizedNormal.Offline, "normal send not offline");
                    Check.Equal(0, normalizedNormal.OfflinePrefix, "stray offline prefix dropped for normal send");
                    FtxCommand normalSendCommand = FtxCommandBuilder.BuildSend(normalizedNormal, paths, engine);
                    Check.False(normalSendCommand.Arguments.Contains("--require-local-ip") || normalSendCommand.Arguments.Contains("--offline-prefix"), "normal send never emits offline guard flags");
                    TransferRequest normalReceive = new TransferRequest { Kind = OperationKind.Receive, Transport = TransportKind.Wifi, LocalIp = "192.168.1.10", Port = 9440, PeerPin = Pin, DestinationDirectory = folder };
                    TransferRequest normalizedNormalReceive;
                    Check.True(FastShareValidation.TryNormalizeRequest(normalReceive, out normalizedNormalReceive, out error), "normal receive normalizes");
                    FtxCommand normalReceiveCommand = FtxCommandBuilder.BuildReceive(normalizedNormalReceive, paths, engine);
                    Check.False(normalReceiveCommand.Arguments.Contains("--require-local-ip") || normalReceiveCommand.Arguments.Contains("--offline-prefix"), "normal receive never emits offline guard flags");
                    normalReceive.Advertise = true;
                    TransferRequest visibleNormal;
                    Check.True(FastShareValidation.TryNormalizeRequest(normalReceive, out visibleNormal, out error) && FtxCommandBuilder.BuildReceive(visibleNormal, paths, engine).Arguments.Contains("--advertise"), "normal LAN visibility advertising unchanged");

                    // Review wording: offline + pinned TLS + offer + no settings changes.
                    rawSend.Transport = TransportKind.Wifi;
                    rawSend.Offline = true;
                    rawSend.OfflinePrefix = 24;
                    rawSend.PeerIp = "192.168.43.1";
                    rawSend.LocalIp = "192.168.43.12";
                    rawSend.PeerPin = Pin;
                    rawSend.FilePath = file;
                    Check.True(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "offline send re-normalizes for review: " + error);
                    ConfirmationSummary offlineSendSummary = FastShareValidation.BuildConfirmation(normalized);
                    Check.Equal("Send this file over Offline Wi-Fi?", offlineSendSummary.Headline, "offline send review headline");
                    Check.Contains("Offline Wi-Fi", offlineSendSummary.Address, "offline send address states Offline Wi-Fi");
                    Check.Contains("--require-local-ip 192.168.43.12 --offline-prefix 24", offlineSendSummary.Address, "offline send review names the strict guard");
                    Check.Contains("rejects any peer outside this /24 subnet", offlineSendSummary.Behavior, "offline send review states peer subnet enforcement");
                    Check.Contains("firewall", offlineSendSummary.Notice, "notice keeps firewall statement");
                    Check.Contains("changes no Wi-Fi profile, VPN, route, or firewall setting", offlineSendSummary.Notice, "offline notice states no network setting changes");
                    ConfirmationSummary offlineReceiveSummary = FastShareValidation.BuildConfirmation(normalizedReceive);
                    Check.Equal("Start listening over Offline Wi-Fi?", offlineReceiveSummary.Headline, "offline receive review headline");
                    Check.Contains("not advertised", offlineReceiveSummary.Address, "offline receive never advertises");
                    Check.Contains("--require-local-ip 192.168.43.12 --offline-prefix 24", offlineReceiveSummary.Address, "offline receive review names strict guard");
                    Check.Contains("Accept or Decline", offlineReceiveSummary.Behavior, "offline receive keeps mandatory offer consent");
                    Check.Contains("rejects any sender outside this /24 subnet", offlineReceiveSummary.Behavior, "offline receive peer subnet enforcement");
                }
            });
        }

        private static string RequireEngine()
        {
            string engine = EngineLocator.Resolve();
            Check.True(engine != null && File.Exists(engine), "bin-next\\ftx.exe should exist next to the test executable");
            Check.Equal("ftx.exe", Path.GetFileName(engine), "resolved engine file name");
            return engine;
        }

        private static void Near(double expected, double actual, double tolerance, string label)
        {
            Check.True(Math.Abs(expected - actual) <= tolerance, string.Format(CultureInfo.InvariantCulture, "{0}: expected {1} (+/-{2}) but was {3}", label, expected, tolerance, actual));
        }
    }
}
