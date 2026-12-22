using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace FastShare.WiFiDirect.Windows.Tests
{
    public static class ReportAndConstraintTests
    {
        [Test]
        public static async Task ReportJsonHasOnlyAllowlistedTopLevelFieldsAndNormalizesBackendKind()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            s.Backend.Kind = "Not A Safe Kind!";
            await s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None).ConfigureAwait(false);
            string json = s.Session.GetReportJson();
            T.AssertRedacted(json, s.Session.SessionNonce);
            Dictionary<string, object> parsed = T.ParseJson(json);

            List<string> keys = parsed.Keys.OrderBy(k => k, StringComparer.Ordinal).ToList();
            string[] expected =
            {
                "adapterConstraints", "backend", "diagnosticOnly", "gate", "lifecycle",
                "observed", "requested", "role", "schema", "scope", "teardown", "timestamps"
            };
            T.Equal(string.Join(",", expected), string.Join(",", keys), "allowlisted top-level report fields");
            T.Equal("unknown", T.Field(T.Field(parsed, "backend"), "kind"), "unsafe backend label normalized");
            T.Equal("connection_lifecycle_only", T.Field(parsed, "scope"), "scope");
            T.Equal(true, T.Field(parsed, "diagnosticOnly"), "diagnostic only");
            await s.Session.StopAsync("operator_stop").ConfigureAwait(false);
        }

        [Test]
        public static async Task B1AcceptsSingleValidIpv6EndpointPairAndReportsOnlyFamily()
        {
            TestSetup s = T.Create(DiagnosticRole.AndroidGoWindowsClient);
            MockConnection connection = new MockConnection(s.PeerId);
            connection.EndpointPairs = new List<RawEndpointPair>
            {
                new RawEndpointPair("fd00::10", "fd00::20", "12345", "54321")
            };
            s.Backend.ConnectHandler = (id, intent, ct) => Task.FromResult<IWiFiDirectConnection>(connection);

            await s.Session.StartAsync(T.Lease(s.Session, s.Clock, 1), CancellationToken.None).ConfigureAwait(false);
            T.Equal(SessionState.Connected, s.Session.State, "IPv6 pair accepted");
            T.Equal(1, s.Session.GetEndpointPairs().Count, "raw IPv6 pair present in memory");
            DiagnosticReport report = s.Session.GetReport();
            T.Equal("ipv6", report.Observed.Endpoints.AddressFamily, "IPv6 family summary");
            T.Equal(1, report.Observed.Endpoints.PairCount, "one endpoint pair");
            T.Equal(true, report.Observed.Endpoints.Numeric, "numeric addresses");
            string json = report.ToJson();
            T.NotContains("fd00::10", json, "IPv6 local address");
            T.NotContains("fd00::20", json, "IPv6 remote address");
            T.NotContains("12345", json, "IPv6 local service");
            T.NotContains("54321", json, "IPv6 remote service");
            T.AssertRedacted(json, s.Session.SessionNonce);

            await s.Session.StopAsync("operator_stop").ConfigureAwait(false);
            T.Equal(1, connection.DisposeCalls, "connection disposed");
        }

        [Test]
        public static void ApprovedPeerPolicyRequiresExactUsablePeerId()
        {
            T.True(ApprovedPeerPolicy.MatchesApprovedPeer("WiFiDirect#peer-1", "WiFiDirect#peer-1"), "exact approved peer matches");
            T.False(ApprovedPeerPolicy.MatchesApprovedPeer("wifidirect#peer-1", "WiFiDirect#peer-1"), "case-different id is not approved");
            T.False(ApprovedPeerPolicy.MatchesApprovedPeer("WiFiDirect#peer-10", "WiFiDirect#peer-1"), "longer prefix id is not approved");
            T.False(ApprovedPeerPolicy.MatchesApprovedPeer("WiFiDirect#peer-", "WiFiDirect#peer-1"), "shorter prefix id is not approved");
            T.False(ApprovedPeerPolicy.MatchesApprovedPeer("", "WiFiDirect#peer-1"), "empty requester is not approved");
            T.False(ApprovedPeerPolicy.MatchesApprovedPeer(null, "WiFiDirect#peer-1"), "null requester is not approved");
            T.False(ApprovedPeerPolicy.MatchesApprovedPeer("WiFiDirect#peer-1", ""), "empty approval matches nobody");
            T.False(ApprovedPeerPolicy.MatchesApprovedPeer("WiFiDirect#peer-1", "   "), "whitespace approval matches nobody");
            T.False(ApprovedPeerPolicy.MatchesApprovedPeer("WiFiDirect#peer\n1", "WiFiDirect#peer\n1"), "control character ids are rejected");
            T.False(ApprovedPeerPolicy.MatchesApprovedPeer(new string('a', 1025), new string('a', 1025)), "oversize ids are rejected");
            T.True(ApprovedPeerPolicy.MatchesApprovedPeer(new string('a', 1024), new string('a', 1024)), "1024-character id is usable");
        }

        [Test]
        public static async Task OptionsAreValidatedAndClonedAtAdapterConstruction()
        {
            T.Throws<ArgumentOutOfRangeException>(() => new WiFiDirectDiagnosticAdapter(new MockWiFiDirectBackend(), new ManualDiagnosticClock(T.T0), new WiFiDirectDiagnosticOptions { MaxLeaseAge = TimeSpan.Zero }), "options_lease_age_invalid");
            T.Throws<ArgumentOutOfRangeException>(() => new WiFiDirectDiagnosticAdapter(new MockWiFiDirectBackend(), new ManualDiagnosticClock(T.T0), new WiFiDirectDiagnosticOptions { ClockSkew = TimeSpan.FromSeconds(-1) }), "options_clock_skew_invalid");
            T.Throws<ArgumentOutOfRangeException>(() => new WiFiDirectDiagnosticAdapter(new MockWiFiDirectBackend(), new ManualDiagnosticClock(T.T0), new WiFiDirectDiagnosticOptions { MaxLeaseLifetime = TimeSpan.FromMilliseconds(50), MinimumLeaseRemaining = TimeSpan.FromMilliseconds(50) }), "options_lease_lifetime_invalid");

            WiFiDirectDiagnosticOptions options = new WiFiDirectDiagnosticOptions { MaxSessionDuration = TimeSpan.FromSeconds(10) };
            ManualDiagnosticClock clock = new ManualDiagnosticClock(T.T0);
            MockWiFiDirectBackend backend = new MockWiFiDirectBackend();
            WiFiDirectDiagnosticAdapter adapter = new WiFiDirectDiagnosticAdapter(backend, clock, options);
            options.MaxSessionDuration = TimeSpan.FromSeconds(1); // mutation after construction must not apply
            backend.Inspection = new PeerInspection(T.PeerSecret, true, true);
            DiagnosticSession session = adapter.CreateSession(T.Consent(DiagnosticRole.AndroidGoWindowsClient));
            await session.StartAsync(T.Lease(session, clock, 1), CancellationToken.None).ConfigureAwait(false);
            clock.Advance(TimeSpan.FromSeconds(9));
            T.Equal(SessionState.Connected, session.State, "cloned 10 s deadline is still active after 9 s, not the mutated 1 s value");
            await session.StopAsync("operator_stop").ConfigureAwait(false);
        }

        [Test]
        public static void LibrarySourceHasNoPairingLegacyHotspotRouteSocketOrAutoRunOperations()
        {
            string root = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".."));
            string sourceDir = Path.Combine(root, "src");
            string[] files = Directory.GetFiles(sourceDir, "*.cs");
            T.True(files.Length >= 8, "library source files present");
            string all = string.Join("\n", files.OrderBy(f => f, StringComparer.Ordinal).Select(File.ReadAllText));
            string winrt = File.ReadAllText(Path.Combine(sourceDir, "WinRTWiFiDirectBackend.cs"));
            string core = File.ReadAllText(Path.Combine(sourceDir, "WiFiDirectDiagnosticAdapter.cs"));

            string[] forbidden =
            {
                "PairAsync", "UnpairAsync", "LegacySettings.IsEnabled = true",
                "IsAutonomousGroupOwnerEnabled = false", "PasswordCredential", "Passphrase", ".Ssid",
                "NetworkInformation", "RouteTable", "GetAdaptersAddresses", "netsh", "Process.Start",
                "HttpClient", "WebClient", "StreamSocket", "DatagramSocket", "TcpClient", "UdpClient",
                "static void Main(", "static int Main(", "ModuleInitializer"
            };
            foreach (string token in forbidden)
            {
                T.NotContains(token, all, "forbidden library source token " + token);
            }

            string[] requiredWinRt =
            {
                "WiFiDirectDevice.FromIdAsync", "GetConnectionEndpointPairs", "WiFiDirectConnectionParameters",
                "GroupOwnerIntent", "WiFiDirectAdvertisementPublisher", "WiFiDirectConnectionListener",
                "IsAutonomousGroupOwnerEnabled = true", "legacy.IsEnabled = false", "ConnectionRequested",
                "DeviceInformation.CreateFromIdAsync", "WiFiDirectLegacySettings"
            };
            foreach (string token in requiredWinRt)
            {
                T.Contains(token, winrt, "required WinRT API token " + token);
            }

            T.Contains("LeasePolicy.Validate", core, "core gate uses lease policy");
            T.Contains("BeginTeardown(TeardownKind.Failed", core, "core fail-closed teardown exists");
            T.Contains("group.Dispose()", core, "core releases owned group owner handle");
            T.Contains("connection.Dispose()", core, "core releases owned connection handle");
        }
    }
}
