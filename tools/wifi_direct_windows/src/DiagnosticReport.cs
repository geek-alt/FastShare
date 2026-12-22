using System;
using System.Collections.Generic;
using System.Text;

namespace FastShare.WiFiDirect.Windows
{
    /// <summary>
    /// Identifier-free, JSON-serialisable lifecycle report. Only fixed labels,
    /// safe reason codes, booleans, counts and UTC timestamps can be emitted.
    /// </summary>
    public sealed class DiagnosticReport
    {
        internal DiagnosticReport()
        {
        }

        public string Schema { get; internal set; }
        public string Scope { get; internal set; }
        public bool DiagnosticOnly { get; internal set; }
        public BackendReport Backend { get; internal set; }
        public RoleReport Role { get; internal set; }
        public LifecycleReport Lifecycle { get; internal set; }
        public TimestampReport Timestamps { get; internal set; }
        public GateReport Gate { get; internal set; }
        public RequestedReport Requested { get; internal set; }
        public ObservedReport Observed { get; internal set; }
        public TeardownReport Teardown { get; internal set; }
        public ConstraintsReport AdapterConstraints { get; internal set; }

        public string ToJson()
        {
            StringBuilder sb = new StringBuilder(2048);
            sb.Append("{\n");
            Line(sb, 1, "\"schema\": " + Json.Quote(Schema) + ",");
            Line(sb, 1, "\"scope\": " + Json.Quote(Scope) + ",");
            Line(sb, 1, "\"diagnosticOnly\": " + Json.Bool(DiagnosticOnly) + ",");
            Line(sb, 1, "\"backend\": {");
            Line(sb, 2, "\"kind\": " + Json.Quote(Backend.Kind) + ",");
            Line(sb, 2, "\"synthetic\": " + Json.Bool(Backend.Synthetic));
            Line(sb, 1, "},");
            Line(sb, 1, "\"role\": {");
            Line(sb, 2, "\"code\": " + Json.Quote(Role.Code) + ",");
            Line(sb, 2, "\"name\": " + Json.Quote(Role.Name));
            Line(sb, 1, "},");
            Line(sb, 1, "\"lifecycle\": {");
            Line(sb, 2, "\"state\": " + Json.Quote(Lifecycle.State) + ",");
            Line(sb, 2, "\"outcome\": " + Json.Quote(Lifecycle.Outcome) + ",");
            Line(sb, 2, "\"stopReason\": " + Json.QuoteOrNull(Lifecycle.StopReason) + ",");
            Line(sb, 2, "\"failureReason\": " + Json.QuoteOrNull(Lifecycle.FailureReason));
            Line(sb, 1, "},");
            Line(sb, 1, "\"timestamps\": {");
            Line(sb, 2, "\"createdAtUtc\": " + Json.Quote(Timestamps.CreatedAtUtc) + ",");
            Line(sb, 2, "\"startedAtUtc\": " + Json.QuoteOrNull(Timestamps.StartedAtUtc) + ",");
            Line(sb, 2, "\"connectedAtUtc\": " + Json.QuoteOrNull(Timestamps.ConnectedAtUtc) + ",");
            Line(sb, 2, "\"endedAtUtc\": " + Json.QuoteOrNull(Timestamps.EndedAtUtc));
            Line(sb, 1, "},");
            Line(sb, 1, "\"gate\": {");
            Line(sb, 2, "\"startLeaseAccepted\": " + Json.Bool(Gate.StartLeaseAccepted) + ",");
            Line(sb, 2, "\"leaseAcceptedCount\": " + Gate.LeaseAcceptedCount + ",");
            Line(sb, 2, "\"leaseRenewalCount\": " + Gate.LeaseRenewalCount + ",");
            Line(sb, 2, "\"gateRejectionCount\": " + Gate.GateRejectionCount + ",");
            Line(sb, 2, "\"lastGateRejection\": " + Json.QuoteOrNull(Gate.LastGateRejection) + ",");
            Line(sb, 2, "\"preservationStatusSignalsAccepted\": " + Gate.PreservationStatusSignalsAccepted + ",");
            Line(sb, 2, "\"preservationStatusLosses\": " + Gate.PreservationStatusLosses);
            Line(sb, 1, "},");
            Line(sb, 1, "\"requested\": {");
            Line(sb, 2, "\"groupOwnerIntent\": " + Requested.GroupOwnerIntent + ",");
            Line(sb, 2, "\"advertisingMode\": " + Json.Quote(Requested.AdvertisingMode));
            Line(sb, 1, "},");
            Line(sb, 1, "\"observed\": {");
            Line(sb, 2, "\"peerAlreadyPaired\": " + Json.Bool(Observed.PeerAlreadyPaired) + ",");
            Line(sb, 2, "\"connectedDeviceMatchesApprovedPeer\": " + Json.Bool(Observed.ConnectedDeviceMatchesApprovedPeer) + ",");
            Line(sb, 2, "\"autonomousGroupOwnerEnabled\": " + Json.Bool(Observed.AutonomousGroupOwnerEnabled) + ",");
            Line(sb, 2, "\"legacyModeEnabled\": " + Json.Bool(Observed.LegacyModeEnabled) + ",");
            Line(sb, 2, "\"advertisingStatus\": " + Json.QuoteOrNull(Observed.AdvertisingStatus) + ",");
            Line(sb, 2, "\"connectionStatus\": " + Json.QuoteOrNull(Observed.ConnectionStatus) + ",");
            if (Observed.Endpoints == null)
            {
                Line(sb, 2, "\"endpoints\": null");
            }
            else
            {
                Line(sb, 2, "\"endpoints\": {");
                Line(sb, 3, "\"pairCount\": " + Observed.Endpoints.PairCount + ",");
                Line(sb, 3, "\"addressFamily\": " + Json.Quote(Observed.Endpoints.AddressFamily) + ",");
                Line(sb, 3, "\"numeric\": " + Json.Bool(Observed.Endpoints.Numeric));
                Line(sb, 2, "}");
            }
            Line(sb, 1, "},");
            Line(sb, 1, "\"teardown\": {");
            Line(sb, 2, "\"started\": " + Json.Bool(Teardown.Started) + ",");
            Line(sb, 2, "\"completed\": " + Json.Bool(Teardown.Completed) + ",");
            Line(sb, 2, "\"groupOwnerReleaseAttempted\": " + Json.Bool(Teardown.GroupOwnerReleaseAttempted) + ",");
            Line(sb, 2, "\"groupOwnerReleased\": " + Json.Bool(Teardown.GroupOwnerReleased) + ",");
            Line(sb, 2, "\"connectionReleaseAttempted\": " + Json.Bool(Teardown.ConnectionReleaseAttempted) + ",");
            Line(sb, 2, "\"connectionReleased\": " + Json.Bool(Teardown.ConnectionReleased) + ",");
            Line(sb, 2, "\"cleanupFailures\": " + Json.StringArray(Teardown.CleanupFailures));
            Line(sb, 1, "},");
            Line(sb, 1, "\"adapterConstraints\": {");
            Line(sb, 2, "\"pairingApiCalls\": " + AdapterConstraints.PairingApiCalls + ",");
            Line(sb, 2, "\"legacyModeEnableRequests\": " + AdapterConstraints.LegacyModeEnableRequests + ",");
            Line(sb, 2, "\"hotspotApiCalls\": " + AdapterConstraints.HotspotApiCalls + ",");
            Line(sb, 2, "\"routeChangeRequests\": " + AdapterConstraints.RouteChangeRequests + ",");
            Line(sb, 2, "\"networkSocketCalls\": " + AdapterConstraints.NetworkSocketCalls);
            Line(sb, 1, "}");
            sb.Append("}\n");
            return sb.ToString();
        }

        public override string ToString()
        {
            return ToJson();
        }

        private static void Line(StringBuilder sb, int indent, string text)
        {
            sb.Append(' ', indent * 2);
            sb.Append(text);
            sb.Append('\n');
        }

        private static class Json
        {
            public static string Bool(bool value)
            {
                return value ? "true" : "false";
            }

            public static string Bool(bool? value)
            {
                return value.HasValue ? Bool(value.Value) : "null";
            }

            public static string QuoteOrNull(string value)
            {
                return value == null ? "null" : Quote(value);
            }

            public static string Quote(string value)
            {
                StringBuilder sb = new StringBuilder((value ?? string.Empty).Length + 2);
                sb.Append('"');
                foreach (char c in value ?? string.Empty)
                {
                    switch (c)
                    {
                        case '"': sb.Append("\\\""); break;
                        case '\\': sb.Append("\\\\"); break;
                        case '\b': sb.Append("\\b"); break;
                        case '\f': sb.Append("\\f"); break;
                        case '\n': sb.Append("\\n"); break;
                        case '\r': sb.Append("\\r"); break;
                        case '\t': sb.Append("\\t"); break;
                        default:
                            if (c < 0x20 || c > 0x7e) sb.Append("\\u").Append(((int)c).ToString("x4"));
                            else sb.Append(c);
                            break;
                    }
                }
                sb.Append('"');
                return sb.ToString();
            }

            public static string StringArray(IReadOnlyList<string> values)
            {
                if (values == null || values.Count == 0) return "[]";
                StringBuilder sb = new StringBuilder();
                sb.Append('[');
                for (int i = 0; i < values.Count; i++)
                {
                    if (i > 0) sb.Append(", ");
                    sb.Append(Quote(values[i]));
                }
                sb.Append(']');
                return sb.ToString();
            }
        }
    }

    public sealed class BackendReport
    {
        public string Kind { get; internal set; }
        public bool Synthetic { get; internal set; }
    }

    public sealed class RoleReport
    {
        public string Code { get; internal set; }
        public string Name { get; internal set; }
    }

    public sealed class LifecycleReport
    {
        public string State { get; internal set; }
        public string Outcome { get; internal set; }
        public string StopReason { get; internal set; }
        public string FailureReason { get; internal set; }
    }

    public sealed class TimestampReport
    {
        public string CreatedAtUtc { get; internal set; }
        public string StartedAtUtc { get; internal set; }
        public string ConnectedAtUtc { get; internal set; }
        public string EndedAtUtc { get; internal set; }
    }

    public sealed class GateReport
    {
        public bool StartLeaseAccepted { get; internal set; }
        public int LeaseAcceptedCount { get; internal set; }
        public int LeaseRenewalCount { get; internal set; }
        public int GateRejectionCount { get; internal set; }
        public string LastGateRejection { get; internal set; }
        public int PreservationStatusSignalsAccepted { get; internal set; }
        public int PreservationStatusLosses { get; internal set; }
    }

    public sealed class RequestedReport
    {
        public int GroupOwnerIntent { get; internal set; }
        public string AdvertisingMode { get; internal set; }
    }

    public sealed class EndpointReport
    {
        public int PairCount { get; internal set; }
        public string AddressFamily { get; internal set; }
        public bool Numeric { get; internal set; }
    }

    public sealed class ObservedReport
    {
        public bool? PeerAlreadyPaired { get; internal set; }
        public bool? ConnectedDeviceMatchesApprovedPeer { get; internal set; }
        public bool? AutonomousGroupOwnerEnabled { get; internal set; }
        public bool? LegacyModeEnabled { get; internal set; }
        public string AdvertisingStatus { get; internal set; }
        public string ConnectionStatus { get; internal set; }
        public EndpointReport Endpoints { get; internal set; }
    }

    public sealed class TeardownReport
    {
        public bool Started { get; internal set; }
        public bool Completed { get; internal set; }
        public bool GroupOwnerReleaseAttempted { get; internal set; }
        public bool? GroupOwnerReleased { get; internal set; }
        public bool ConnectionReleaseAttempted { get; internal set; }
        public bool? ConnectionReleased { get; internal set; }
        public IReadOnlyList<string> CleanupFailures { get; internal set; }
    }

    public sealed class ConstraintsReport
    {
        public int PairingApiCalls { get; internal set; }
        public int LegacyModeEnableRequests { get; internal set; }
        public int HotspotApiCalls { get; internal set; }
        public int RouteChangeRequests { get; internal set; }
        public int NetworkSocketCalls { get; internal set; }
    }
}
