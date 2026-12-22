using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using FastShare.WiFiDirect.Windows.Host;

namespace FastShare.WiFiDirect.Windows.Host.Tests
{
    [AttributeUsage(AttributeTargets.Method)]
    internal sealed class HostTestAttribute : Attribute
    {
    }

    internal static class HostProgram
    {
        private static int Main()
        {
            MethodInfo[] tests = typeof(HostProgram).Assembly.GetTypes()
                .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static))
                .Where(m => m.GetCustomAttributes(typeof(HostTestAttribute), false).Length == 1)
                .OrderBy(m => m.DeclaringType.Name, StringComparer.Ordinal)
                .ThenBy(m => m.Name, StringComparer.Ordinal)
                .ToArray();
            int failed = 0;
            foreach (MethodInfo test in tests)
            {
                string name = test.DeclaringType.Name + "." + test.Name;
                try
                {
                    object result = test.Invoke(null, null);
                    Task task = result as Task;
                    if (task != null && !task.Wait(20000)) throw new TimeoutException("test_timeout");
                    Console.WriteLine("PASS HOST " + name);
                }
                catch (Exception ex)
                {
                    failed++;
                    Exception actual = ex;
                    TargetInvocationException tie = ex as TargetInvocationException;
                    if (tie != null && tie.InnerException != null) actual = tie.InnerException;
                    AggregateException agg = actual as AggregateException;
                    if (agg != null && agg.InnerExceptions.Count > 0) actual = agg.InnerExceptions[0];
                    Console.WriteLine("FAIL HOST " + name + ": " + actual.GetType().Name + ": " + actual.Message);
                }
            }
            Console.WriteLine("HOST_TOTAL=" + tests.Length + " HOST_PASSED=" + (tests.Length - failed) + " HOST_FAILED=" + failed);
            return failed == 0 ? 0 : 1;
        }
    }

    internal static class H
    {
        public static readonly string[] FixedReasons =
        {
            "ok", "pending_consent", "user_denied", "not_foreground", "permission_required", "peer_invalid",
            "not_ready", "busy", "timeout", "cancelled", "cleanup_failed", "cleanup_unverified",
            "transport_error", "protocol_error", "session_mismatch", "seq_mismatch", "unsupported", "internal_error"
        };

        public static readonly DateTimeOffset T0 = new DateTimeOffset(2026, 12, 20, 13, 0, 0, TimeSpan.Zero);
        public const long Tick0 = 500000;
        public const string SessionA = "0123456789abcdef0123456789abcdef";
        public const string SessionB = "fedcba9876543210fedcba9876543210";
        public const string PeerSecret = "PEER-ID-SECRET-9b2c";
        public const string OtherPeerSecret = "OTHER-PEER-SECRET-4d1e";
        public const string ApprovalSecret = "APPROVAL-SECRET-5e6f";
        public const string LocalIp = "10.254.77.88";
        public const string PeerIp = "10.254.77.89";
        public const string InvalidSession = "00000000000000000000000000000000";

        public static HostContext NewContext(
            string config = "B1-A",
            HostOptions options = null,
            MockHostBackend backend = null,
            ManualHostClock clock = null,
            MockTopologyProbe topology = null,
            PairingApiMetadata pairing = null,
            MockPassiveSignalSource passiveSource = null,
            MockAssociationProvider association = null,
            MockDirectMembershipProbe membership = null,
            bool omitMembershipProbe = false,
            MockDirectPeerWatcher peerWatcher = null,
            bool omitPeerWatcher = false)
        {
            HostContext c = new HostContext();
            c.Clock = clock ?? new ManualHostClock(T0, Tick0);
            c.Backend = backend ?? new MockHostBackend();
            c.Backend.Inspection = new PeerInspection(PeerSecret, true, true);
            c.Topology = topology ?? new MockTopologyProbe();
            c.Pairing = pairing ?? WinRtPairingApiMetadata.ProbeMetadataOnly();
            c.PassiveSource = passiveSource ?? new MockPassiveSignalSource();
            c.AssociationProvider = association ?? new MockAssociationProvider();
            c.MembershipProbe = membership ?? new MockDirectMembershipProbe();
            c.PeerWatcher = peerWatcher ?? new MockDirectPeerWatcher();
            c.Engine = new DirectBridgeEngine(c.Backend, c.Clock, c.Topology, c.Pairing, options ?? new HostOptions(), () => c.PassiveSource, c.AssociationProvider, omitMembershipProbe ? null : c.MembershipProbe, omitPeerWatcher ? null : (Func<IDirectPeerSessionWatcher>)(() => c.PeerWatcher));
            c.Config = config;
            c.Session = SessionA;
            c.Peer = PeerSecret;
            c.NextSeq = 1;
            return c;
        }

        public static string Request(
            ManualHostClock clock,
            string session,
            string config,
            long seq,
            string op,
            string peer,
            long ttlMs = 3000,
            long? issuedMs = null,
            string approval = ApprovalSecret,
            bool includeApproval = true)
        {
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            sb.Append("{\"session\":").Append(MiniJson.Quote(session));
            sb.Append(",\"config\":").Append(MiniJson.Quote(config));
            sb.Append(",\"seq\":").Append(seq.ToString(System.Globalization.CultureInfo.InvariantCulture));
            sb.Append(",\"op\":").Append(MiniJson.Quote(op));
            sb.Append(",\"ttl_ms\":").Append(ttlMs.ToString(System.Globalization.CultureInfo.InvariantCulture));
            sb.Append(",\"peer\":").Append(MiniJson.Quote(peer));
            sb.Append(",\"issued_ms\":").Append((issuedMs ?? clock.TickNowMs).ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (includeApproval) sb.Append(",\"approval_reference\":").Append(MiniJson.Quote(approval));
            sb.Append('}');
            return sb.ToString();
        }

        public static long NextSeq(HostContext c)
        {
            return c.NextSeq++;
        }

        public static HostReply Send(
            HostContext c,
            string op,
            long? seq = null,
            string config = null,
            string session = null,
            string peer = null,
            long ttlMs = 3000,
            long? issuedMs = null,
            string approval = ApprovalSecret,
            bool includeApproval = true)
        {
            long actualSeq = seq ?? NextSeq(c);
            string line = Request(c.Clock, session ?? c.Session, config ?? c.Config, actualSeq, op, peer ?? c.Peer, ttlMs, issuedMs, approval, includeApproval);
            if (actualSeq >= c.NextSeq) c.NextSeq = actualSeq + 1;
            return ParseReply(c.Engine.HandleLine(line), c);
        }

        public static HostReply ParseReply(string replyLine, HostContext c = null)
        {
            if (replyLine == null) throw new Exception("null reply");
            if (replyLine.Contains("\n") || replyLine.Contains("\r")) throw new Exception("reply is not one line");
            Dictionary<string, object> obj;
            string err;
            if (!MiniJson.TryParseObject(replyLine, out obj, out err)) throw new Exception("reply is not valid JSON: " + err);
            HostReply r = new HostReply();
            r.Raw = replyLine;
            r.Json = obj;
            r.Session = GetString(obj, "session");
            r.Config = GetString(obj, "config");
            r.Seq = GetLong(obj, "seq");
            r.State = GetString(obj, "state");
            r.Reason = GetString(obj, "reason");
            object cleanup;
            if (!obj.TryGetValue("cleanup_verified", out cleanup) || !(cleanup is bool)) throw new Exception("cleanup_verified is not bool");
            r.CleanupVerified = (bool)cleanup;
            Dictionary<string, object> evidence = null;
            object ev;
            if (obj.TryGetValue("evidence", out ev)) evidence = ev as Dictionary<string, object>;
            if (evidence == null) throw new Exception("evidence is not an object");
            r.Evidence = evidence;
            r.Root = obj;

            string[] expectedTop = { "session", "config", "seq", "state", "reason", "cleanup_verified", "evidence" };
            if (obj.Count != expectedTop.Length) throw new Exception("top-level reply key count is not 7");
            foreach (string key in expectedTop) if (!obj.ContainsKey(key)) throw new Exception("missing top-level reply key " + key);

            string[] requiredEvidence =
            {
                "local_ip", "peer_ip", "interface_index", "tx_bytes", "rx_bytes",
                "frequency_mhz", "width_mhz", "tx_mbps", "rx_mbps", "group_member"
            };
            foreach (string key in requiredEvidence) if (!evidence.ContainsKey(key)) throw new Exception("missing required evidence key " + key);
            if (!evidence.ContainsKey("route_check") || !evidence.ContainsKey("pairing_api") || !evidence.ContainsKey("capabilities")) throw new Exception("missing additive evidence metadata");
            if (Array.IndexOf(FixedReasons, r.Reason) < 0) throw new Exception("reason not in fixed REASON_CODES: " + r.Reason);
            if (r.Raw.Contains(PeerSecret) || r.Raw.Contains(OtherPeerSecret) || r.Raw.Contains(ApprovalSecret) || r.Raw.Contains("APPROVAL-SECRET")) throw new Exception("sensitive peer/approval leaked in reply");
            return r;
        }

        public static string GetString(Dictionary<string, object> obj, string key)
        {
            object raw;
            if (!obj.TryGetValue(key, out raw) || !(raw is string)) throw new Exception("missing string " + key);
            return (string)raw;
        }

        public static long GetLong(Dictionary<string, object> obj, string key)
        {
            object raw;
            if (!obj.TryGetValue(key, out raw) || !(raw is long)) throw new Exception("missing int " + key);
            return (long)raw;
        }

        public static bool GetBool(Dictionary<string, object> obj, string key)
        {
            object raw;
            if (!obj.TryGetValue(key, out raw) || !(raw is bool)) throw new Exception("missing bool " + key);
            return (bool)raw;
        }

        public static void True(bool condition, string message)
        {
            if (!condition) throw new Exception("expected true: " + message);
        }

        public static void False(bool condition, string message)
        {
            if (condition) throw new Exception("expected false: " + message);
        }

        public static void Equal<TValue>(TValue expected, TValue actual, string message)
        {
            if (!EqualityComparer<TValue>.Default.Equals(expected, actual))
                throw new Exception(message + " expected=[" + expected + "] actual=[" + actual + "]");
        }

        public static async Task AwaitUntil(Func<bool> condition, string description, int milliseconds = 5000)
        {
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(milliseconds);
            while (!condition())
            {
                if (DateTime.UtcNow >= deadline) throw new TimeoutException("condition_timeout: " + description);
                await Task.Delay(10).ConfigureAwait(false);
            }
        }

        public static void AssertCommon(HostReply reply, string session, string config, long seq)
        {
            Equal(session, reply.Session, "reply session echo");
            Equal(config, reply.Config, "reply config echo");
            Equal(seq, reply.Seq, "reply seq echo");
            True(reply.Reason.Length > 0 && reply.Reason.Length <= 64, "fixed reason code");
            True(reply.Reason.All(ch => (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_'), "reason code charset");
        }
    }

    internal sealed class HostContext
    {
        public ManualHostClock Clock;
        public MockHostBackend Backend;
        public MockTopologyProbe Topology;
        public PairingApiMetadata Pairing;
        public MockPassiveSignalSource PassiveSource;
        public MockAssociationProvider AssociationProvider;
        public MockDirectMembershipProbe MembershipProbe;
        public MockDirectPeerWatcher PeerWatcher;
        public DirectBridgeEngine Engine;
        public string Session;
        public string Config;
        public string Peer;
        public long NextSeq;
    }

    internal sealed class HostReply
    {
        public string Raw;
        public Dictionary<string, object> Json;
        public Dictionary<string, object> Root;
        public Dictionary<string, object> Evidence;
        public string Session;
        public string Config;
        public long Seq;
        public string State;
        public string Reason;
        public bool CleanupVerified;
    }
}
