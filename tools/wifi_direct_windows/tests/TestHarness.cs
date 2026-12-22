using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace FastShare.WiFiDirect.Windows.Tests
{
    [AttributeUsage(AttributeTargets.Method)]
    internal sealed class TestAttribute : Attribute
    {
    }

    internal static class Program
    {
        private static int Main()
        {
            MethodInfo[] tests = typeof(Program).Assembly.GetTypes()
                .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static))
                .Where(m => m.GetCustomAttributes(typeof(TestAttribute), false).Length == 1)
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
                    if (task != null)
                    {
                        if (!task.Wait(15000)) throw new TimeoutException("test_timeout");
                    }
                    Console.WriteLine("PASS " + name);
                }
                catch (Exception ex)
                {
                    failed++;
                    Exception actual = ex;
                    TargetInvocationException wrapped = ex as TargetInvocationException;
                    if (wrapped != null && wrapped.InnerException != null) actual = wrapped.InnerException;
                    AggregateException aggregate = actual as AggregateException;
                    if (aggregate != null && aggregate.InnerExceptions.Count > 0) actual = aggregate.InnerExceptions[0];
                    Console.WriteLine("FAIL " + name + ": " + actual.GetType().Name + ": " + actual.Message);
                }
            }
            Console.WriteLine("TOTAL=" + tests.Length + " PASSED=" + (tests.Length - failed) + " FAILED=" + failed);
            return failed == 0 ? 0 : 1;
        }
    }

    internal static class T
    {
        public static readonly DateTimeOffset T0 = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
        public const string TrialSecret = "TRIAL-SECRET-7f3a";
        public const string PeerSecret = "PEER-ID-SECRET-9b2c";
        public const string OtherPeerSecret = "OTHER-PEER-SECRET-4d1e";
        public const string LeaseSecretPrefix = "LEASE-SECRET-";
        public const string LocalEndpointSecret = "10.254.77.88";
        public const string RemoteEndpointSecret = "10.254.77.89";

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

        public static void NotNull(object value, string message)
        {
            if (value == null) throw new Exception("expected non-null: " + message);
        }

        public static void Null(object value, string message)
        {
            if (value != null) throw new Exception("expected null: " + message + " actual=" + value);
        }

        public static void Contains(string expectedSubstring, string text, string message)
        {
            if (text == null || !text.Contains(expectedSubstring))
                throw new Exception(message + " missing=[" + expectedSubstring + "]");
        }

        public static void NotContains(string forbiddenSubstring, string text, string message)
        {
            if (text != null && text.Contains(forbiddenSubstring))
                throw new Exception(message + " leaked=[" + forbiddenSubstring + "]");
        }

        public static Exception Throws<TException>(Action action, string expectedMessagePart = null) where TException : Exception
        {
            try { action(); }
            catch (TException ex)
            {
                if (expectedMessagePart != null && !ex.Message.Contains(expectedMessagePart))
                    throw new Exception("exception message [" + ex.Message + "] missing [" + expectedMessagePart + "]");
                return ex;
            }
            throw new Exception("expected " + typeof(TException).Name);
        }

        public static WiFiDirectDiagnosticException ExpectDiagSync(Action action, string code)
        {
            try { action(); }
            catch (WiFiDirectDiagnosticException ex)
            {
                Equal(code, ex.Code, "diagnostic error code");
                return ex;
            }
            throw new Exception("expected WiFiDirectDiagnosticException(" + code + ")");
        }

        public static async Task<WiFiDirectDiagnosticException> ExpectDiagAsync(Func<Task> action, string code)
        {
            try
            {
                await action().ConfigureAwait(false);
            }
            catch (WiFiDirectDiagnosticException ex)
            {
                Equal(code, ex.Code, "diagnostic error code");
                return ex;
            }
            catch (Exception ex)
            {
                throw new Exception("expected WiFiDirectDiagnosticException(" + code + ") but got " + ex.GetType().Name + ": " + ex.Message);
            }
            throw new Exception("expected WiFiDirectDiagnosticException(" + code + ") but no exception was thrown");
        }

        public static async Task WithTimeout(Task task, int milliseconds = 5000)
        {
            Task completed = await Task.WhenAny(task, Task.Delay(milliseconds)).ConfigureAwait(false);
            if (completed != task) throw new TimeoutException("await_timeout");
            await task.ConfigureAwait(false);
        }

        public static async Task WaitCompletion(DiagnosticSession session)
        {
            await WithTimeout(session.Completion).ConfigureAwait(false);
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

        public static ExplicitDiagnosticConsent Consent(
            DiagnosticRole role,
            string peerId = PeerSecret,
            DateTimeOffset? issuedAtUtc = null,
            DateTimeOffset? expiresAtUtc = null,
            bool approved = true)
        {
            return new ExplicitDiagnosticConsent(
                TrialSecret,
                role,
                peerId,
                issuedAtUtc ?? T0,
                expiresAtUtc ?? T0.AddMinutes(2),
                approved);
        }

        public static PreservationLease Lease(
            DiagnosticSession session,
            ManualDiagnosticClock clock,
            long sequence = 1,
            string leaseId = null,
            string nonce = null,
            DiagnosticRole? role = null,
            bool positive = true,
            DateTimeOffset? evidenceCapturedAtUtc = null,
            DateTimeOffset? issuedAtUtc = null,
            DateTimeOffset? expiresAtUtc = null)
        {
            DateTimeOffset now = clock.UtcNow;
            return new PreservationLease(
                leaseId ?? (LeaseSecretPrefix + sequence),
                nonce ?? session.SessionNonce,
                role ?? session.Role,
                sequence,
                evidenceCapturedAtUtc ?? now,
                issuedAtUtc ?? now,
                expiresAtUtc ?? now.AddSeconds(10),
                positive);
        }

        public static TestSetup Create(
            DiagnosticRole role,
            WiFiDirectDiagnosticOptions options = null,
            ManualDiagnosticClock clock = null,
            MockWiFiDirectBackend backend = null,
            string peerId = PeerSecret)
        {
            ManualDiagnosticClock selectedClock = clock ?? new ManualDiagnosticClock(T0);
            MockWiFiDirectBackend selectedBackend = backend ?? new MockWiFiDirectBackend();
            selectedBackend.Inspection = new PeerInspection(peerId, true, true);
            WiFiDirectDiagnosticAdapter adapter = new WiFiDirectDiagnosticAdapter(selectedBackend, selectedClock, options ?? new WiFiDirectDiagnosticOptions());
            DiagnosticSession session = adapter.CreateSession(Consent(role, peerId));
            return new TestSetup(adapter, session, selectedBackend, selectedClock, peerId);
        }

        public static void AssertRedacted(string json, string nonce)
        {
            NotContains(TrialSecret, json, "report trial id");
            NotContains(PeerSecret, json, "report peer id");
            NotContains(OtherPeerSecret, json, "report other peer id");
            NotContains(LeaseSecretPrefix, json, "report lease id");
            NotContains(LocalEndpointSecret, json, "report local address");
            NotContains(RemoteEndpointSecret, json, "report remote address");
            NotContains("49152", json, "report local service");
            NotContains("57443", json, "report remote service");
            NotContains("192.168.137", json, "report address");
            if (!string.IsNullOrEmpty(nonce)) NotContains(nonce, json, "report session nonce");
            NotNull(ParseJson(json), "valid JSON");
        }

        public static Dictionary<string, object> ParseJson(string json)
        {
            JavaScriptSerializer serializer = new JavaScriptSerializer();
            object parsed = serializer.DeserializeObject(json);
            Dictionary<string, object> obj = parsed as Dictionary<string, object>;
            if (obj == null) throw new Exception("not a JSON object");
            return obj;
        }

        public static object Field(object obj, string name)
        {
            Dictionary<string, object> dict = obj as Dictionary<string, object>;
            if (dict == null) throw new Exception("not an object");
            if (!dict.ContainsKey(name)) throw new Exception("missing field " + name);
            return dict[name];
        }
    }

    internal sealed class TestSetup
    {
        public TestSetup(
            WiFiDirectDiagnosticAdapter adapter,
            DiagnosticSession session,
            MockWiFiDirectBackend backend,
            ManualDiagnosticClock clock,
            string peerId)
        {
            Adapter = adapter;
            Session = session;
            Backend = backend;
            Clock = clock;
            PeerId = peerId;
        }

        public WiFiDirectDiagnosticAdapter Adapter { get; private set; }
        public DiagnosticSession Session { get; private set; }
        public MockWiFiDirectBackend Backend { get; private set; }
        public ManualDiagnosticClock Clock { get; private set; }
        public string PeerId { get; private set; }
    }
}
