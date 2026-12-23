using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace FastShare.Windows.Tests
{
    internal sealed class TestSuite
    {
        private readonly List<KeyValuePair<string, Action>> _tests = new List<KeyValuePair<string, Action>>();

        /// <summary>Optional substring filter for local debugging (--only text); null runs every test.</summary>
        public string Filter { get; set; }

        public void Add(string name, Action test)
        {
            _tests.Add(new KeyValuePair<string, Action>(name, test));
        }

        public int Run()
        {
            int failed = 0;
            foreach (KeyValuePair<string, Action> entry in _tests)
            {
                if (!string.IsNullOrEmpty(Filter) && entry.Key.IndexOf(Filter, StringComparison.OrdinalIgnoreCase) < 0) continue;
                try
                {
                    entry.Value();
                    Console.WriteLine("PASS " + entry.Key);
                    Console.Out.Flush();
                }
                catch (Exception exception)
                {
                    failed++;
                    Console.WriteLine("FAIL " + entry.Key + ": " + exception.Message);
                    Console.Out.Flush();
                }
            }
            Console.WriteLine(string.Format(CultureInfo.InvariantCulture, "SUMMARY {0} passed, {1} failed, {2} total", _tests.Count - failed, failed, _tests.Count));
            return failed;
        }
    }

    internal static class Check
    {
        public static void True(bool condition, string message)
        {
            if (!condition) throw new Exception(message);
        }

        public static void False(bool condition, string message)
        {
            if (condition) throw new Exception(message);
        }

        public static void Equal<T>(T expected, T actual, string message)
        {
            if (!EqualityComparer<T>.Default.Equals(expected, actual))
            {
                throw new Exception(string.Format("{0} Expected=[{1}] Actual=[{2}]", message, expected, actual));
            }
        }

        public static void StartsWith(string prefix, string value, string message)
        {
            if (value == null || !value.StartsWith(prefix, StringComparison.Ordinal))
            {
                throw new Exception(string.Format("{0} Expected prefix=[{1}] Actual=[{2}]", message, prefix, value));
            }
        }

        public static void Contains(string needle, string haystack, string message)
        {
            if (haystack == null || haystack.IndexOf(needle, StringComparison.Ordinal) < 0)
            {
                throw new Exception(string.Format("{0} Missing=[{1}] Actual=[{2}]", message, needle, haystack));
            }
        }

        public static void NotContains(string needle, string haystack, string message)
        {
            if (haystack != null && haystack.IndexOf(needle, StringComparison.Ordinal) >= 0)
            {
                throw new Exception(string.Format("{0} Unexpected=[{1}] Actual=[{2}]", message, needle, haystack));
            }
        }

        public static void SequenceEqual<T>(IEnumerable<T> expected, IEnumerable<T> actual, string message)
        {
            List<T> left = new List<T>(expected);
            List<T> right = new List<T>(actual);
            bool same = left.Count == right.Count;
            if (same)
            {
                for (int i = 0; i < left.Count; i++)
                {
                    if (!EqualityComparer<T>.Default.Equals(left[i], right[i]))
                    {
                        same = false;
                        break;
                    }
                }
            }
            if (!same)
            {
                throw new Exception(string.Format(
                    "{0} Expected=[{1}] Actual=[{2}]",
                    message,
                    string.Join(" | ", left.Select(item => Convert.ToString(item, CultureInfo.InvariantCulture)).ToArray()),
                    string.Join(" | ", right.Select(item => Convert.ToString(item, CultureInfo.InvariantCulture)).ToArray())));
            }
        }

        public static void Throws<T>(Action action, string message) where T : Exception
        {
            try
            {
                action();
            }
            catch (T)
            {
                return;
            }
            catch (Exception exception)
            {
                throw new Exception(string.Format("{0} Expected {1} but got {2}.", message, typeof(T).Name, exception.GetType().Name));
            }
            throw new Exception(string.Format("{0} Expected {1} but no exception was thrown.", message, typeof(T).Name));
        }
    }

    internal sealed class TempDir : IDisposable
    {
        public TempDir(string label)
        {
            Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "FastShare-OfflineTests-" + label + "-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path);
        }

        public string Path { get; private set; }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Path)) Directory.Delete(Path, true);
            }
            catch (Exception)
            {
            }
        }
    }

    internal static class TestProgram
    {
        [STAThread]
        public static int Main(string[] args)
        {
            // Offline helper child: either an explicit --fake-ftx scenario or an engine-shaped argv (send/receive/pair/trust)
            // routed here by MainWindow.EnginePathOverride. Never lets unknown argv fall through to the test suite.
            if (args != null && args.Length >= 1 && (args[0] == "--fake-ftx" || args[0] == "send" || args[0] == "receive" || args[0] == "pair" || args[0] == "trust" || args[0] == "identity" || args[0] == "discover"))
            {
                return FakeFtx.Run(args);
            }
            if (args != null && args.Length == 1 && args[0] == "--sleep-helper")
            {
                System.Threading.Thread.Sleep(60000);
                return 0;
            }

            TestSuite suite = new TestSuite();
            if (args != null)
            {
                for (int i = 0; i < args.Length - 1; i++)
                {
                    if (args[i] == "--only") suite.Filter = args[i + 1];
                }
            }
            RegisterValidation(suite);
            RegisterArguments(suite);
            RegisterProcessAndEngine(suite);
            RegisterParsingAndErrors(suite);
            FeatureTests.Register(suite);
            FeatureWpfTests.Register(suite);
            WpfSmokeTests.Register(suite);
            DirectLabTests.Register(suite);
            DirectLabSelectedTests.Register(suite);
            DirectModeTests.Register(suite);
            int failed = suite.Run();
            return failed == 0 ? 0 : 1;
        }

        private const string Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        private const string Q = "\"";
        private const string B = "\\";

        private static string GroupedPin(string pin)
        {
            return FastShareValidation.FormatPin(pin);
        }

        private static void RegisterValidation(TestSuite suite)
        {
            suite.Add("validation: IPv4 accepts explicit unicast addresses and normalizes whitespace", delegate
            {
                string normalized;
                string error;
                Check.True(FastShareValidation.TryNormalizeIPv4("192.168.1.20", out normalized, out error), "192.168.1.20 should be valid");
                Check.Equal("192.168.1.20", normalized, "canonical IPv4");
                Check.True(FastShareValidation.TryNormalizeIPv4(" 10.0.0.5 ", out normalized, out error), "surrounding whitespace should be trimmed");
                Check.Equal("10.0.0.5", normalized, "trimmed IPv4");
                Check.True(FastShareValidation.TryNormalizeIPv4("172.16.0.1", out normalized, out error), "172.16.0.1 should be valid");
                Check.True(FastShareValidation.TryNormalizeIPv4("127.0.0.1", out normalized, out error), "loopback is still an explicit numeric address");
                Check.True(FastShareValidation.TryNormalizeIPv4("100.64.0.7", out normalized, out error), "100.64.0.7 should be valid");
            });

            suite.Add("validation: IPv4 rejects hostnames, wildcard, multicast, broadcast, IPv6, and malformed forms", delegate
            {
                string[] invalid = new string[]
                {
                    null, "", "   ", "localhost", "receiver.local", "192.168.1", "192.168.1.2.3",
                    "192.168.1.256", "192.168.01.2", "192.168.1.2:9000", "192.168.1.-2", "+10.0.0.1",
                    "0.0.0.0", "0.1.2.3", "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",
                    "::1", "fe80::1", "127.1", "192.168.1.2/24", "192.168.1.2\\nignored"
                };
                foreach (string value in invalid)
                {
                    string normalized;
                    string error;
                    Check.False(FastShareValidation.TryNormalizeIPv4(value, out normalized, out error), "IPv4 should be rejected: " + (value ?? "<null>"));
                    Check.True(!string.IsNullOrEmpty(error), "rejection should explain the problem");
                    Check.True(normalized == null, "rejected IPv4 must not be normalized");
                }
            });

            suite.Add("validation: port accepts only whole numbers from 1 to 65535", delegate
            {
                int port;
                string error;
                Check.True(FastShareValidation.TryParsePort("1", out port, out error), "port 1");
                Check.Equal(1, port, "port 1 value");
                Check.True(FastShareValidation.TryParsePort(" 9000 ", out port, out error), "trimmed port");
                Check.Equal(9000, port, "trimmed port value");
                Check.True(FastShareValidation.TryParsePort("65535", out port, out error), "port 65535");
                Check.Equal(65535, port, "port 65535 value");
                foreach (string value in new string[] { null, "", " ", "0", "65536", "99999", "-1", "+80", "8 0", "80a", "0x50", "000000" })
                {
                    Check.False(FastShareValidation.TryParsePort(value, out port, out error), "port should be rejected: " + (value ?? "<null>"));
                    Check.True(!string.IsNullOrEmpty(error), "port rejection should explain the problem");
                }
            });

            suite.Add("validation: peer pin requires exactly 64 hex characters and strips only grouping separators and line breaks", delegate
            {
                string normalized;
                string error;
                Check.True(FastShareValidation.TryNormalizePin(Pin, out normalized, out error), "plain 64 hex");
                Check.Equal(Pin, normalized, "plain pin unchanged");
                Check.True(FastShareValidation.TryNormalizePin(GroupedPin(Pin).ToUpperInvariant(), out normalized, out error), "grouped uppercase pin");
                Check.Equal(Pin, normalized, "uppercase grouped pin normalized");
                string colons = string.Join(":", Enumerable.Range(0, 8).Select(i => Pin.Substring(i * 8, 8)).ToArray());
                Check.True(FastShareValidation.TryNormalizePin(colons, out normalized, out error), "colon grouped pin");
                Check.Equal(Pin, normalized, "colon grouped pin normalized");
                string hyphens = string.Join("-", Enumerable.Range(0, 8).Select(i => Pin.Substring(i * 8, 8)).ToArray());
                Check.True(FastShareValidation.TryNormalizePin(hyphens, out normalized, out error), "hyphen grouped pin");
                Check.Equal(Pin, normalized, "hyphen grouped pin normalized");
                Check.Equal(GroupedPin(Pin), FastShareValidation.FormatPin(Pin), "display formatting");
                string rows = string.Join(" ", Enumerable.Range(0, 4).Select(i => Pin.Substring(i * 8, 8)).ToArray()) + "\r\n" +
                    string.Join(" ", Enumerable.Range(4, 4).Select(i => Pin.Substring(i * 8, 8)).ToArray());
                Check.True(FastShareValidation.TryNormalizePin(rows, out normalized, out error), "two-line input should be accepted: " + error);
                Check.Equal(Pin, normalized, "two-line pin normalized");
                Check.Equal(rows.Replace("\r\n", "\n"), FastShareValidation.FormatPinRows(Pin), "readable two-row display");
                Check.Equal(71, FastShareValidation.FormatPinRows(Pin).Replace("\n", " ").Length, "grouped display contains 64 hex and 7 separator spaces");

                string[] invalid = new string[]
                {
                    "", Pin.Substring(1), Pin + "0", Pin + "g", Pin.Substring(0, 63) + "g",
                    Pin + "/", Pin + "_", Pin + "\n" + "x", "g" + Pin.Substring(1),
                    "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
                };
                foreach (string value in invalid)
                {
                    Check.False(FastShareValidation.TryNormalizePin(value, out normalized, out error), "pin should be rejected: " + value.Replace("\n", "\\n"));
                    Check.True(!string.IsNullOrEmpty(error), "pin rejection should explain the problem");
                }
                Check.False(FastShareValidation.TryNormalizePin(null, out normalized, out error), "null pin rejected");
            });

            suite.Add("validation: clipboard paste accepts only 64 hex with safe spaces or line breaks and rejects other formats", delegate
            {
                string normalized;
                string error;
                string[] accepted = new string[]
                {
                    Pin,
                    Pin.ToUpperInvariant(),
                    GroupedPin(Pin),
                    FastShareValidation.FormatPinRows(Pin),
                    "\r\n  " + FastShareValidation.FormatPinRows(Pin).Replace("\n", "\r\n") + "\t"
                };
                foreach (string value in accepted)
                {
                    Check.True(FastShareValidation.TryNormalizePastedPin(value, out normalized, out error), "paste should accept safe whitespace: " + error);
                    Check.Equal(Pin, normalized, "pasted pin normalized to 64 lowercase hex");
                }

                string[] rejected = new string[]
                {
                    null, "", "   \r\n\t", Pin.Substring(1), Pin + "0", "g" + Pin.Substring(1),
                    GroupedPin(Pin).Replace(' ', ':'), GroupedPin(Pin).Replace(' ', '-'),
                    "fingerprint: " + Pin, Pin + "!", "0x" + Pin.Substring(2),
                    Pin.Substring(0, 32) + "\u200B" + Pin.Substring(32),
                    Pin.Substring(0, 32) + "\u00A0" + Pin.Substring(32)
                };
                foreach (string value in rejected)
                {
                    Check.False(FastShareValidation.TryNormalizePastedPin(value, out normalized, out error), "paste should reject unexpected format: " + (value ?? "<null>").Replace("\r", "\\r").Replace("\n", "\\n").Replace("\t", "\\t"));
                    Check.True(!string.IsNullOrEmpty(error), "paste rejection should explain the expected format");
                    Check.True(normalized == null, "rejected paste produces no normalized value");
                    Check.True(!error.Contains(Pin), "paste errors never echo clipboard contents");
                }
            });

            suite.Add("validation: selected Windows files and folders including spaces, ampersands, apostrophes, and Unicode", delegate
            {
                using (TempDir temp = new TempDir("validation-paths"))
                {
                    string trickyDir = Path.Combine(temp.Path, "Shared & Files (Q4) 'final' \u00fc");
                    Directory.CreateDirectory(trickyDir);
                    string file = Path.Combine(trickyDir, "report 2026.pdf");
                    File.WriteAllText(file, "x");
                    string full;
                    string error;
                    Check.True(FastShareValidation.TryValidateSendFile(file, out full, out error), "valid file with special characters: " + error);
                    Check.Equal(file, full, "file path preserved");
                    Check.False(FastShareValidation.TryValidateSendFile(trickyDir, out full, out error), "folders are not sendable files");
                    Check.False(FastShareValidation.TryValidateSendFile(Path.Combine(trickyDir, "missing.pdf"), out full, out error), "missing file rejected");
                    Check.False(FastShareValidation.TryValidateSendFile("relative\\file.pdf", out full, out error), "relative file rejected");
                    Check.False(FastShareValidation.TryValidateSendFile("", out full, out error), "empty file rejected");

                    string folderWithSlash = trickyDir + "\\";
                    Check.True(FastShareValidation.TryValidateDestinationFolder(trickyDir, out full, out error), "existing destination folder: " + error);
                    Check.Equal(trickyDir, full, "folder path preserved");
                    Check.True(FastShareValidation.TryValidateDestinationFolder(folderWithSlash, out full, out error), "folder with trailing separator: " + error);
                    Check.Equal(folderWithSlash, full, "trailing separator preserved for safe quoting");
                    Check.False(FastShareValidation.TryValidateDestinationFolder(Path.Combine(temp.Path, "missing"), out full, out error), "missing destination rejected");
                    Check.False(FastShareValidation.TryValidateDestinationFolder(file, out full, out error), "a file is not a destination folder");
                    Check.False(FastShareValidation.TryValidateDestinationFolder("relative", out full, out error), "relative destination rejected");
                    Check.False(FastShareValidation.TryValidateDestinationFolder("", out full, out error), "empty destination rejected");
                }
            });

            suite.Add("validation: normalized request feeds send and receive confirmation summaries", delegate
            {
                using (TempDir temp = new TempDir("confirmation"))
                {
                    string folder = Path.Combine(temp.Path, "Inbox & Save");
                    Directory.CreateDirectory(folder);
                    string file = Path.Combine(temp.Path, "Quarterly report.pdf");
                    File.WriteAllText(file, "data");
                    TransferRequest rawSend = new TransferRequest
                    {
                        Kind = OperationKind.Send,
                        PeerIp = " 192.168.1.50 ",
                        LocalIp = "192.168.1.10",
                        Port = 9000,
                        PeerPin = GroupedPin(Pin).ToUpperInvariant(),
                        FilePath = file
                    };
                    TransferRequest normalized;
                    string error;
                    Check.True(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "send request should normalize: " + error);
                    Check.Equal("192.168.1.50", normalized.PeerIp, "peer IP normalized");
                    Check.Equal("192.168.1.10", normalized.LocalIp, "local IP normalized");
                    Check.Equal(Pin, normalized.PeerPin, "pin normalized");
                    ConfirmationSummary sendSummary = FastShareValidation.BuildConfirmation(normalized);
                    Check.Equal("Send this file?", sendSummary.Headline, "send headline");
                    Check.Contains("192.168.1.50:9000", sendSummary.Address, "send confirmation shows peer");
                    Check.Contains("192.168.1.10", sendSummary.Address, "send confirmation shows local bind");
                    Check.Equal(FastShareValidation.FormatPinRows(Pin), sendSummary.PinDisplay, "confirmation pin shown in two readable rows");
                    Check.Contains("01234567 89abcdef 01234567 89abcdef\n01234567 89abcdef 01234567 89abcdef", sendSummary.PinDisplay, "confirmation pin rows each hold 32 hex characters");
                    Check.Equal("File to send", sendSummary.PathLabel, "send path label");
                    Check.Equal(file, sendSummary.Path, "send path shown");
                    Check.Equal("Send file", sendSummary.ApproveLabel, "send approve label");
                    Check.Contains("firewall", sendSummary.Notice, "confirmation states firewall is untouched");
                    Check.NotContains("Wi-Fi Direct", sendSummary.Notice, "confirmation must not promote Wi-Fi Direct");

                    TransferRequest rawReceive = new TransferRequest
                    {
                        Kind = OperationKind.Receive,
                        LocalIp = " 192.168.1.10 ",
                        Port = 9001,
                        PeerPin = GroupedPin(Pin),
                        DestinationDirectory = folder
                    };
                    Check.True(FastShareValidation.TryNormalizeRequest(rawReceive, out normalized, out error), "receive request should normalize: " + error);
                    ConfirmationSummary receiveSummary = FastShareValidation.BuildConfirmation(normalized);
                    Check.Equal("Start listening for one sender?", receiveSummary.Headline, "receive headline");
                    Check.Contains("192.168.1.10:9001", receiveSummary.Address, "receive confirmation shows bind address");
                    Check.Contains("renames it", receiveSummary.Behavior, "receive confirmation states rename behavior");
                    Check.Equal("Save folder", receiveSummary.PathLabel, "receive path label");
                    Check.Equal(folder, receiveSummary.Path, "receive folder shown");
                    Check.Equal("Start listening", receiveSummary.ApproveLabel, "receive approve label");

                    rawSend.LocalIp = "0.0.0.0";
                    Check.False(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "wildcard bind must fail normalization");
                    Check.Contains("Local IPv4", error, "wildcard error identifies local IPv4");

                    rawSend.LocalIp = "192.168.1.10";
                    rawSend.PeerPin = Pin.Substring(1);
                    Check.False(FastShareValidation.TryNormalizeRequest(rawSend, out normalized, out error), "short pin must fail normalization");
                    Check.Contains("Peer fingerprint", error, "pin error identifies fingerprint");
                }
            });

            suite.Add("storage: per-user paths stay under LocalAppData and outside the app folder", delegate
            {
                EnginePaths current = EnginePaths.ForCurrentUser();
                string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                Check.Equal(Path.GetFullPath(Path.Combine(local, "FastShare")), current.AppDataRoot, "production root is LocalAppData\\FastShare");
                Check.Equal(Path.Combine(current.AppDataRoot, "identity"), current.IdentityDirectory, "identity directory");
                Check.Equal(Path.Combine(current.AppDataRoot, "journal"), current.JournalDirectory, "journal directory");
                Check.Equal(Path.Combine(current.JournalDirectory, "send.sqlite3"), current.SendJournal, "send journal");
                Check.Equal(Path.Combine(current.JournalDirectory, "receive.sqlite3"), current.ReceiveJournal, "receive journal");
                Check.False(current.AppDataRoot.StartsWith(AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase), "production state must not be in the app folder");

                using (TempDir temp = new TempDir("storage"))
                {
                    string localRoot = Path.Combine(temp.Path, "Local AppData Root");
                    EnginePaths paths = new EnginePaths(localRoot);
                    Check.Equal(Path.GetFullPath(Path.Combine(localRoot, "FastShare")), paths.AppDataRoot, "injected root");
                    Check.False(Directory.Exists(paths.AppDataRoot), "constructor must not create directories");
                    paths.EnsureDirectories();
                    Check.True(Directory.Exists(paths.IdentityDirectory), "identity directory created on request");
                    Check.True(Directory.Exists(paths.JournalDirectory), "journal directory created on request");
                    Check.Equal(0, Directory.GetFiles(paths.AppDataRoot, "*", SearchOption.AllDirectories).Length, "ensuring directories must not create files, pins, logs, or config");
                    Check.Throws<ArgumentException>(delegate { new EnginePaths("relative\\LocalAppData"); }, "relative LocalAppData root rejected");
                }
            });
        }

        private static readonly string[] ForbiddenEngineArguments = new string[]
        {
            "--to", "--advertise", "--vpn-only", "--quic", "--trust", "--clean-staging", "--name",
            "--require-local-ip", "--firewall", "discover", "pair", "firewall", "interfaces"
        };

        private static void AssertFixedArguments(FtxCommand command)
        {
            IEnumerable<string> forbidden = command.Arguments.Where(argument =>
                ForbiddenEngineArguments.Contains(argument, StringComparer.OrdinalIgnoreCase) ||
                argument.StartsWith("--firewall", StringComparison.OrdinalIgnoreCase));
            Check.Equal(0, forbidden.Count(), "forbidden discovery/firewall/VPN/trust/QUIC argument emitted");
            Check.False(command.Arguments.Contains("0.0.0.0"), "wildcard bind must never be emitted");
        }

        private static void RegisterArguments(TestSuite suite)
        {
            suite.Add("escaping: Windows quoting handles empty arguments, spaces, tabs, quotes, and trailing backslashes", delegate
            {
                Check.Equal(Q + Q, WindowsArgumentEscaper.Quote(""), "empty argument");
                Check.Equal("plain", WindowsArgumentEscaper.Quote("plain"), "plain argument unchanged");
                Check.Equal("C:" + B + "Folder" + B + "file.bin", WindowsArgumentEscaper.Quote("C:" + B + "Folder" + B + "file.bin"), "path without spaces unchanged");
                Check.Equal(Q + "a b" + Q, WindowsArgumentEscaper.Quote("a b"), "space requires quotes");
                Check.Equal(Q + "tab" + (char)9 + "here" + Q, WindowsArgumentEscaper.Quote("tab" + (char)9 + "here"), "tab requires quotes");
                Check.Equal(Q + "C:" + B + "My Folder" + B + B + Q, WindowsArgumentEscaper.Quote("C:" + B + "My Folder" + B), "trailing backslash is doubled before closing quote");
                Check.Equal(Q + "a" + B + Q + "b" + Q, WindowsArgumentEscaper.Quote("a" + Q + "b"), "embedded quote is escaped");
                Check.Equal(Q + "say " + B + Q + "hi" + B + Q + Q, WindowsArgumentEscaper.Quote("say " + Q + "hi" + Q), "multiple embedded quotes");
                Check.Equal(Q + "a" + B + B + B + Q + "b" + Q, WindowsArgumentEscaper.Quote("a" + B + Q + "b"), "backslash before quote is doubled plus the escape");
                Check.Equal(Q + "x" + B + B + B + B + B + Q + "y" + Q, WindowsArgumentEscaper.Quote("x" + B + B + Q + "y"), "two backslashes before quote");
                Check.Equal("a b", WindowsArgumentEscaper.Join(new string[] { "a", "b" }), "join separates plain arguments with one space");
            });

            suite.Add("escaping: every tricky argument round-trips through Windows CommandLineToArgvW", delegate
            {
                string[] vector = new string[]
                {
                    "plain", "", "two words", "C:" + B + "My Folder" + B, "a" + Q + "b", "a" + B + Q + "b",
                    "a" + B + B + Q + "b", "tail" + B + B, "tab" + (char)9 + "here", "line" + (char)10 + "break",
                    "unicode \u00fc \u4e2d\u6587", "amp & percent %PATH% (paren) caret ^ bang !", "-leading-dash", "--",
                    "quote" + Q + " and " + B + B + Q + " mixed", "C:" + B + "Program Files (x86)" + B + "Fast Share" + B
                };
                string commandLine = WindowsArgumentEscaper.Join(new string[] { "exe" }.Concat(vector));
                string[] parsed = ParseWindowsCommandLine(commandLine);
                Check.Equal(vector.Length + 1, parsed.Length, "argument count round-trip");
                Check.Equal("exe", parsed[0], "program name round-trip");
                for (int i = 0; i < vector.Length; i++)
                {
                    Check.Equal(vector[i], parsed[i + 1], "round-trip argument " + i.ToString(CultureInfo.InvariantCulture));
                }
            });

            suite.Add("arguments: send uses explicit numeric peer, concrete bind, manual pin, --tls, private state, and --", delegate
            {
                using (TempDir temp = new TempDir("args-send"))
                {
                    string engine = RequireEngine();
                    string folder = Path.Combine(temp.Path, "Shared & Files (Q4) 'final' \u00fc");
                    Directory.CreateDirectory(folder);
                    string file = Path.Combine(folder, "report 2026.pdf");
                    File.WriteAllText(file, "content");
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    TransferRequest request = new TransferRequest
                    {
                        Kind = OperationKind.Send,
                        PeerIp = " 192.168.1.50 ",
                        LocalIp = "192.168.1.10",
                        Port = 9123,
                        PeerPin = GroupedPin(Pin).ToUpperInvariant(),
                        FilePath = file
                    };
                    FtxCommand command = FtxCommandBuilder.BuildSend(request, paths, engine);
                    string[] expected = new string[]
                    {
                        "send", "--connect", "192.168.1.50:9123", "--bind", "192.168.1.10", "--peer", Pin, "--tls",
                        "--identity", paths.IdentityDirectory, "--journal", paths.SendJournal, "--", file
                    };
                    Check.SequenceEqual(expected, command.Arguments, "send argument vector");
                    Check.Equal(engine, command.FileName, "engine file name");
                    Check.Equal(1, command.Arguments.Count(argument => argument == "--tls"), "exactly one --tls");
                    Check.Equal(Pin, command.Arguments[command.Arguments.ToList().IndexOf("--peer") + 1], "normalized pin passed to ftx");
                    Check.Equal(file, command.Arguments[command.Arguments.Length - 1], "file stays one positional argument after --");
                    Check.Equal("--", command.Arguments[command.Arguments.Length - 2], "-- separates options from the selected path");
                    AssertFixedArguments(command);
                    Check.Contains(Q + file + Q, command.ToCommandLine(), "selected file with spaces is quoted on the command line");

                    request.LocalIp = "0.0.0.0";
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildSend(request, paths, engine); }, "wildcard local bind rejected by builder");
                    request.LocalIp = "192.168.1.10";
                    request.PeerIp = "receiver.local";
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildSend(request, paths, engine); }, "hostname receiver rejected by builder");
                    request.PeerIp = "192.168.1.50";
                    request.PeerPin = Pin.Substring(1);
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildSend(request, paths, engine); }, "short pin rejected by builder");
                    request.PeerPin = Pin;
                    request.FilePath = Path.Combine(temp.Path, "missing.pdf");
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildSend(request, paths, engine); }, "missing file rejected by builder");
                    request.FilePath = file;
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildSend(request, paths, "ftx.exe"); }, "relative engine path rejected");
                }
            });

            suite.Add("arguments: receive listens only on a concrete local IP with one pin, rename policy, and private journals", delegate
            {
                using (TempDir temp = new TempDir("args-receive"))
                {
                    string engine = RequireEngine();
                    string destination = Path.Combine(temp.Path, "Inbox & Saved (trusted) \u00fc") + "\\";
                    Directory.CreateDirectory(destination);
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    TransferRequest request = new TransferRequest
                    {
                        Kind = OperationKind.Receive,
                        LocalIp = "192.168.1.10",
                        Port = 9000,
                        PeerPin = GroupedPin(Pin),
                        DestinationDirectory = destination
                    };
                    FtxCommand command = FtxCommandBuilder.BuildReceive(request, paths, engine);
                    string[] expected = new string[]
                    {
                        "receive", "--listen", "192.168.1.10:9000", "--out", destination, "--collision", "rename",
                        "--confirm-offer", "--peer", Pin, "--tls", "--identity", paths.IdentityDirectory, "--journal", paths.ReceiveJournal
                    };
                    Check.SequenceEqual(expected, command.Arguments, "receive argument vector");
                    Check.True(command.Arguments.Contains("--confirm-offer"), "GUI receive always asks for explicit offer consent");
                    Check.False(command.Arguments.Contains("--advertise"), "receive is not advertised by default");
                    AssertFixedArguments(command);
                    Check.False(command.Arguments.Contains("--connect"), "receiver does not take a peer IP");
                    Check.False(command.Arguments.Contains("--"), "receiver has no trailing positional arguments");
                    string line = command.ToCommandLine();
                    Check.Contains(Q + destination + B + Q, line, "destination ending in a backslash doubles that backslash before the closing quote");
                    Check.Contains("--listen 192.168.1.10:9000 ", line, "listen address is a plain pinned argument with no wildcard");

                    request.LocalIp = "0.0.0.0";
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildReceive(request, paths, engine); }, "wildcard listen rejected by builder");
                    request.LocalIp = "192.168.1.10";
                    request.Port = 0;
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildReceive(request, paths, engine); }, "ephemeral port zero rejected");
                    request.Port = 9000;
                    request.DestinationDirectory = Path.Combine(temp.Path, "missing-folder");
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildReceive(request, paths, engine); }, "missing destination rejected by builder");
                    request.DestinationDirectory = destination;
                    request.PeerPin = "not-a-pin";
                    Check.Throws<ArgumentException>(delegate { FtxCommandBuilder.BuildReceive(request, paths, engine); }, "malformed pin rejected by builder");
                }
            });

            suite.Add("arguments: identity command targets only the per-user identity directory", delegate
            {
                using (TempDir temp = new TempDir("args-identity"))
                {
                    string engine = RequireEngine();
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    FtxCommand command = FtxCommandBuilder.BuildIdentity(paths, engine);
                    Check.SequenceEqual(new string[] { "identity", "--identity", paths.IdentityDirectory }, command.Arguments, "identity argument vector");
                    Check.Equal(engine, command.FileName, "identity engine");
                    Check.False(command.Arguments.Any(argument => argument.Contains("--peer") || argument.Contains("--journal") || argument.Contains("0.0.0.0")), "identity command carries no pin, journal, or bind");
                }
            });
        }

        private static string RequireEngine()
        {
            string engine = EngineLocator.Resolve();
            Check.True(engine != null, "bin\\ftx.exe should exist next to the test executable");
            Check.True(File.Exists(engine), "resolved engine file should exist: " + engine);
            Check.Equal("ftx.exe", Path.GetFileName(engine), "resolved engine file name");
            return engine;
        }

        private static ProcessOutcome Outcome(bool started, int exitCode, bool cancelled, string diagnostic)
        {
            return new ProcessOutcome
            {
                Started = started,
                ExitCode = exitCode,
                WasCancelled = cancelled,
                DiagnosticSummary = diagnostic ?? string.Empty
            };
        }

        private static void RegisterProcessAndEngine(TestSuite suite)
        {
            suite.Add("engine lookup: sibling ftx.exe wins, repo target\\release is the only fallback, no PATH search", delegate
            {
                using (TempDir temp = new TempDir("locator"))
                {
                    string repo = Path.Combine(temp.Path, "repo");
                    string bin = Path.Combine(repo, "apps", "windows", "bin");
                    string other = Path.Combine(temp.Path, "other");
                    string targetRelease = Path.Combine(repo, "target", "release");
                    Directory.CreateDirectory(bin);
                    Directory.CreateDirectory(other);
                    Directory.CreateDirectory(targetRelease);
                    string sibling = Path.Combine(bin, "ftx.exe");
                    File.WriteAllText(sibling, "sibling");
                    Check.Equal(sibling, EngineLocator.ResolveFrom(bin + "\\"), "sibling ftx.exe preferred");
                    File.Delete(sibling);
                    File.WriteAllText(Path.Combine(targetRelease, "ftx.exe"), "repo-engine");
                    Check.Equal(Path.Combine(targetRelease, "ftx.exe"), EngineLocator.ResolveFrom(bin + "\\"), "repo fallback from apps\\windows\\bin");
                    Check.True(EngineLocator.ResolveFrom(other + "\\") == null, "unrelated directory must not locate an engine");
                }
            });

            suite.Add("engine: real ftx.exe identity runs offline through the strict argument path into injected LocalAppData", delegate
            {
                using (TempDir temp = new TempDir("engine-identity"))
                {
                    string engine = RequireEngine();
                    string localRoot = Path.Combine(temp.Path, "Local AppData & Tests (\u00fc)");
                    EnginePaths paths = new EnginePaths(localRoot);
                    string[] before = Directory.GetFiles(AppDomain.CurrentDomain.BaseDirectory, "*", SearchOption.TopDirectoryOnly).Select(Path.GetFileName).OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToArray();
                    paths.EnsureDirectories();
                    FtxCommand command = FtxCommandBuilder.BuildIdentity(paths, engine);
                    ProcessOutcome outcome;
                    string fingerprint;
                    string error;
                    using (FtxSession session = new FtxSession(command, paths.AppDataRoot))
                    {
                        Check.True(session.Start(), "ftx.exe identity should start");
                        outcome = session.ReadAsync(null, null).GetAwaiter().GetResult();
                    }
                    Check.True(outcome.Started, "identity process started");
                    Check.Equal(0, outcome.ExitCode, "identity process exit code");
                    Check.False(outcome.WasCancelled, "identity process was not cancelled");
                    Check.True(EngineActions.TryInterpretIdentityOutcome(outcome, out fingerprint, out error), "identity parse should succeed: " + error);
                    Check.True(Regex.IsMatch(fingerprint, "^[0-9a-f]{64}$"), "fingerprint is lowercase 64 hex");
                    Check.Equal(GroupedPin(fingerprint), FastShareValidation.FormatPin(fingerprint), "fingerprint can be displayed in groups");

                    string[] files = Directory.GetFiles(paths.AppDataRoot, "*", SearchOption.AllDirectories)
                        .Select(path => path.Substring(paths.AppDataRoot.Length + 1).Replace('\\', '/'))
                        .OrderBy(name => name, StringComparer.Ordinal)
                        .ToArray();
                    Check.SequenceEqual(new string[] { "identity/identity.cert.der", "identity/identity.key.der" }, files, "identity creates only cert and key inside per-user state (no trust store, journal, pin, or log)");
                    Check.False(File.Exists(Path.Combine(paths.AppDataRoot, ".ftx-trust.sqlite")), "no trust store was created");
                    Check.False(File.Exists(paths.SendJournal) || File.Exists(paths.ReceiveJournal), "identity must not create journals");
                    foreach (string path in Directory.GetFiles(paths.AppDataRoot, "*", SearchOption.AllDirectories))
                    {
                        string text = File.ReadAllText(path);
                        Check.NotContains(Pin, text, "pin must never be persisted");
                    }
                    string[] after = Directory.GetFiles(AppDomain.CurrentDomain.BaseDirectory, "*", SearchOption.TopDirectoryOnly).Select(Path.GetFileName).OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToArray();
                    Check.SequenceEqual(before, after, "identity run writes nothing into the application folder");
                    Check.False(Directory.Exists(Path.Combine(paths.AppDataRoot, "logs")), "no log directory is created");
                }
            });

            suite.Add("process: missing ftx.exe fails gracefully and is reported without raw errors", delegate
            {
                using (TempDir temp = new TempDir("missing-engine"))
                {
                    string missing = Path.Combine(temp.Path, "missing ftx.exe");
                    using (FtxSession session = new FtxSession(new FtxCommand(missing, new string[0]), temp.Path))
                    {
                        Check.False(session.Start(), "missing executable should not start");
                        ProcessOutcome outcome = session.ReadAsync(null, null).GetAwaiter().GetResult();
                        Check.False(outcome.Started, "outcome should not be started");
                        OperationResult result = EngineActions.InterpretTransferOutcome(OperationKind.Send, outcome, new EngineOutputParser());
                        Check.Equal(StatusKind.Error, result.Kind, "missing engine status kind");
                        Check.Equal("ftx.exe could not be started", result.Title, "missing engine title");
                        Check.NotContains(temp.Path, result.Detail, "failure detail must not echo paths");
                    }
                    string fingerprint;
                    string error;
                    Check.False(EngineActions.TryInterpretIdentityOutcome(Outcome(false, -1, false, ""), out fingerprint, out error), "identity mismatch should fail");
                    Check.Contains("could not be started", error, "identity start error is curated");
                }
            });

            suite.Add("process: cancelling kills the owned child process and drains the session", delegate
            {
                using (TempDir temp = new TempDir("process-cancel"))
                {
                    string self = Process.GetCurrentProcess().MainModule.FileName;
                    FtxCommand command = new FtxCommand(self, new string[] { "--sleep-helper" });
                    using (FtxSession session = new FtxSession(command, temp.Path))
                    {
                        Check.True(session.Start(), "sleep helper should start without a shell");
                        System.Threading.Thread.Sleep(200);
                        int pid = session.ProcessId;
                        Check.True(pid > 0, "helper pid should be available");
                        System.Threading.Tasks.Task<ProcessOutcome> reading = session.ReadAsync(null, null);
                        session.Cancel();
                        Check.True(session.WaitForExit(4000), "cancel should terminate the helper promptly");
                        ProcessOutcome outcome = reading.GetAwaiter().GetResult();
                        Check.True(outcome.Started, "helper had started");
                        Check.True(outcome.WasCancelled, "outcome should be marked cancelled");
                        Check.True(outcome.ExitCode != 0, "killed child should have a non-zero exit code");
                        bool stillRunning = false;
                        try
                        {
                            Process remaining = Process.GetProcessById(pid);
                            stillRunning = !remaining.HasExited;
                        }
                        catch (ArgumentException)
                        {
                        }
                        catch (InvalidOperationException)
                        {
                        }
                        Check.False(stillRunning, "owned child process must be gone after cancel");
                        OperationResult result = EngineActions.InterpretTransferOutcome(OperationKind.Receive, outcome, new EngineOutputParser());
                        Check.Equal(StatusKind.Warning, result.Kind, "cancelled status kind");
                        Check.Equal("Cancelled", result.Title, "cancelled title");
                    }
                }
            });
        }

        private static EngineOutputParser ParserWith(params string[] lines)
        {
            EngineOutputParser parser = new EngineOutputParser();
            foreach (string line in lines) parser.ParseLine(line);
            return parser;
        }

        private static void RegisterParsingAndErrors(TestSuite suite)
        {
            suite.Add("parser: maps only known structured ftx lines and ignores raw output", delegate
            {
                EngineOutputParser parser = new EngineOutputParser();
                EngineEvent listening = parser.ParseLine("listening on 192.168.1.10:9000");
                Check.True(listening != null && listening.Kind == EngineEventKind.Listening && listening.Text == "192.168.1.10:9000", "listening line");
                EngineEvent accepted = parser.ParseLine("accepted 192.168.1.50:51321");
                Check.True(accepted != null && accepted.Kind == EngineEventKind.PeerAccepted && accepted.Text == "192.168.1.50:51321", "accepted line");
                EngineEvent connected = parser.ParseLine("connected to 192.168.1.50:9000");
                Check.True(connected != null && connected.Kind == EngineEventKind.Connected && connected.Text == "192.168.1.50:9000", "connected line");
                EngineEvent binding = parser.ParseLine("binding outgoing connection to 192.168.1.10");
                Check.True(binding != null && binding.Kind == EngineEventKind.BindingLocal && binding.Text == "192.168.1.10", "binding line");
                Check.True(parser.ParseLine("identity fingerprint " + Pin) == null, "engine identity greeting is not surfaced by the transfer parser");
                Check.True(parser.ParseLine("RAW-LOG-SECRET-42") == null, "unknown stdout is ignored");
                Check.True(parser.ParseLine("listening on <script>") == null, "malformed address is ignored");
                Check.True(parser.ParseLine("connected to 192.168.1.50:9000 extra") == null, "address must occupy the whole token");
                Check.True(parser.ParseLine("transfer xyz complete") == null, "malformed transfer id is ignored");
                Check.False(parser.TransferCompleteSeen, "no completion before a valid line");
                EngineEvent complete = parser.ParseLine("transfer " + new string('0', 32) + " complete");
                Check.True(complete != null && complete.Kind == EngineEventKind.TransferComplete, "transfer complete line");
                Check.True(parser.TransferCompleteSeen, "completion recorded");
            });

            suite.Add("parser: file results expose only sanitized display names, sizes, and saved/skipped state", delegate
            {
                EngineOutputParser parser = new EngineOutputParser();
                EngineEvent saved = parser.ParseLine("C:\\in -> archive\\report.pdf -> C:\\Inbox\\report (1).pdf (5368709120 bytes, saved)");
                Check.True(saved != null && saved.Kind == EngineEventKind.FileSaved, "saved file event");
                Check.Equal("report (1).pdf", saved.Text, "saved display name");
                Check.Equal(5368709120L, saved.Bytes, "large byte count parsed as 64-bit");
                EngineEvent skipped = parser.ParseLine("x.bin -> C:\\Inbox\\x.bin (12 bytes, skipped)");
                Check.True(skipped != null && skipped.Kind == EngineEventKind.FileSkipped && skipped.Text == "x.bin" && skipped.Bytes == 12, "skipped file event");
                Check.True(parser.ParseLine("x.bin -> C:\\Inbox\\x.bin (not-a-size bytes, saved)") == null, "invalid size ignored");
                Check.True(parser.ParseLine("x.bin -> C:\\Inbox\\x.bin (1 byte, saved)") == null, "malformed suffix ignored");
                Check.Equal(2, parser.Files.Count, "only two file results recorded");
                Check.Equal("report (1).pdf", parser.Files[0].DisplayName, "first recorded display name");
                Check.Contains("Inbox", "C:\\Inbox", "sanity");
                Check.NotContains("C:\\", saved.Text, "display event never exposes a directory path");
            });

            suite.Add("errors: friendly messages never echo raw stderr or secrets and classify common failures", delegate
            {
                string marker = "RAW-SECRET-42";
                List<KeyValuePair<string, string>> cases = new List<KeyValuePair<string, string>>();
                cases.Add(new KeyValuePair<string, string>("invalid --peer pin: expected 64 hexadecimal characters " + marker, "fingerprint"));
                cases.Add(new KeyValuePair<string, string>("TLS connect: peer certificate fingerprint mismatch " + marker, "verification"));
                cases.Add(new KeyValuePair<string, string>("os error 10061: connection refused " + marker, "refused"));
                cases.Add(new KeyValuePair<string, string>("connection timed out " + marker, "timed out"));
                cases.Add(new KeyValuePair<string, string>("Address already in use (os error 10048) " + marker, "port"));
                cases.Add(new KeyValuePair<string, string>("Access is denied. (os error 5) " + marker, "firewall"));
                cases.Add(new KeyValuePair<string, string>("cannot assign requested address (os error 10049) " + marker, "local IPv4"));
                cases.Add(new KeyValuePair<string, string>("No such file or directory (os error 2) " + marker, "no longer available"));
                cases.Add(new KeyValuePair<string, string>("No space left on device " + marker, "space"));
                cases.Add(new KeyValuePair<string, string>("digest mismatch " + marker, "intact"));
                cases.Add(new KeyValuePair<string, string>("connection reset by peer " + marker, "closed"));
                cases.Add(new KeyValuePair<string, string>("loading identity " + marker + ": permission denied", "identity"));
                cases.Add(new KeyValuePair<string, string>("totally unknown failure " + marker, "code 7"));
                foreach (KeyValuePair<string, string> item in cases)
                {
                    string message = FriendlyErrors.ForTransfer(item.Key, 7, OperationKind.Send);
                    Check.True(!string.IsNullOrEmpty(message), "error message should be present");
                    Check.Contains(item.Value, message, "classification for: " + item.Key.Substring(0, Math.Min(28, item.Key.Length)));
                    Check.NotContains(marker, message, "raw stderr marker leaked");
                    Check.NotContains("raw-secret-42", message, "raw stderr marker leaked in any case");
                }
                string identityError = FriendlyErrors.ForIdentity("loading identity " + marker + ": Access is denied", 1);
                Check.Contains("identity folder", identityError, "identity access error is curated");
                Check.NotContains(marker, identityError, "identity error must not expose raw stderr");
                Check.Contains("exit code 3", FriendlyErrors.ForIdentity("unexpected " + marker, 3), "identity default includes exit code only");
            });

            suite.Add("outcomes: completion requires exit code 0, a complete line, and structured file results", delegate
            {
                string[] completeAndSaved = new string[] { "transfer " + new string('a', 32) + " complete", "x -> C:\\out\\report.pdf (1048576 bytes, saved)" };
                EngineOutputParser sendParser = new EngineOutputParser();
                foreach (string line in completeAndSaved) sendParser.ParseLine(line);
                OperationResult sent = EngineActions.InterpretTransferOutcome(OperationKind.Send, Outcome(true, 0, false, ""), sendParser);
                Check.Equal(StatusKind.Success, sent.Kind, "send success kind");
                Check.Equal("File sent \u2014 Verified", sent.Title, "send success title");
                Check.Contains("Receiver saved", sent.Detail, "send success detail");
                Check.Contains("report.pdf", sent.Detail, "send result names file");
                Check.Contains("1.0 MiB", sent.Detail, "send result formats size with binary MiB");

                EngineOutputParser receiveParser = new EngineOutputParser();
                foreach (string line in completeAndSaved) receiveParser.ParseLine(line);
                OperationResult received = EngineActions.InterpretTransferOutcome(OperationKind.Receive, Outcome(true, 0, false, ""), receiveParser);
                Check.Equal(StatusKind.Success, received.Kind, "receive success kind");
                Check.Equal("File received \u2014 Verified", received.Title, "receive success title");
                Check.Contains("Saved as", received.Detail, "receive success detail");

                EngineOutputParser skippedParser = ParserWith("transfer " + new string('b', 32) + " complete", "x -> C:\\out\\x.bin (12 bytes, skipped)");
                OperationResult skipped = EngineActions.InterpretTransferOutcome(OperationKind.Receive, Outcome(true, 0, false, ""), skippedParser);
                Check.Equal(StatusKind.Warning, skipped.Kind, "skipped result is a warning");
                Check.Contains("skipped", skipped.Title.ToLowerInvariant(), "skipped title");

                OperationResult unconfirmed = EngineActions.InterpretTransferOutcome(OperationKind.Send, Outcome(true, 0, false, ""), new EngineOutputParser());
                Check.Equal(StatusKind.Error, unconfirmed.Kind, "exit 0 without completion is not success");
                Check.Equal("Transfer not confirmed", unconfirmed.Title, "unconfirmed title");
                Check.Contains("Nothing is reported", unconfirmed.Detail, "unconfirmed detail does not claim success");

                OperationResult failed = EngineActions.InterpretTransferOutcome(OperationKind.Send, Outcome(true, 1, false, "connection refused RAW-SECRET-42"), new EngineOutputParser());
                Check.Equal(StatusKind.Error, failed.Kind, "failed kind");
                Check.Equal("Could not send the file", failed.Title, "failed title");
                Check.Contains("refused", failed.Detail, "failed detail classified");
                Check.NotContains("RAW-SECRET-42", failed.Detail, "failure detail does not expose stderr");

                OperationResult cancelled = EngineActions.InterpretTransferOutcome(OperationKind.Receive, Outcome(true, 1, true, "anything"), new EngineOutputParser());
                Check.Equal(StatusKind.Warning, cancelled.Kind, "cancelled kind");
                Check.Equal("Cancelled", cancelled.Title, "cancelled title");

                string fp;
                string error;
                ProcessOutcome identityOutcome = Outcome(true, 0, false, "");
                identityOutcome.StandardOutput = Pin + "\n";
                Check.True(EngineActions.TryInterpretIdentityOutcome(identityOutcome, out fp, out error), "identity outcome parses: " + error);
                Check.Equal(Pin, fp, "identity fingerprint");
                identityOutcome.StandardOutput = "RAW-SECRET-42 not a fingerprint\n";
                Check.False(EngineActions.TryInterpretIdentityOutcome(identityOutcome, out fp, out error), "garbage identity response rejected");
                Check.NotContains("RAW-SECRET-42", error, "identity parse error does not echo stdout");
                ProcessOutcome missingIdentity = Outcome(true, 1, false, "loading identity RAW-SECRET-42: Access is denied");
                Check.False(EngineActions.TryInterpretIdentityOutcome(missingIdentity, out fp, out error), "failed identity rejected");
                Check.Contains("LocalAppData", error, "identity access error mentions per-user location");
                Check.NotContains("RAW-SECRET-42", error, "identity failure does not echo stderr");
            });

            suite.Add("format: byte sizes are stable for status messages", delegate
            {
                Check.Equal("0 B", EngineActions.FormatBytes(0), "zero bytes");
                Check.Equal("1023 B", EngineActions.FormatBytes(1023), "bytes below 1 KB");
                Check.Equal("1.0 KiB", EngineActions.FormatBytes(1024), "one KiB");
                Check.Equal("1.5 KiB", EngineActions.FormatBytes(1536), "one and a half KiB");
                Check.Equal("1.0 MiB", EngineActions.FormatBytes(1048576), "one MiB");
                Check.Equal("150 KiB", EngineActions.FormatBytes(150 * 1024), "large KiB value has no decimal");
                Check.Equal("1.0 GiB", EngineActions.FormatBytes(1073741824L), "one GiB");
                Check.Equal("unknown size", EngineActions.FormatBytes(-1), "negative size");
            });
        }

        [DllImport("shell32.dll", EntryPoint = "CommandLineToArgvW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CommandLineToArgvWNative([MarshalAs(UnmanagedType.LPWStr)] string commandLine, out int argumentCount);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        private static string[] ParseWindowsCommandLine(string commandLine)
        {
            int count;
            IntPtr pointer = CommandLineToArgvWNative(commandLine, out count);
            if (pointer == IntPtr.Zero) throw new Exception("CommandLineToArgvW failed.");
            try
            {
                string[] result = new string[count];
                for (int i = 0; i < count; i++)
                {
                    IntPtr item = Marshal.ReadIntPtr(pointer, i * IntPtr.Size);
                    result[i] = Marshal.PtrToStringUni(item);
                }
                return result;
            }
            finally
            {
                LocalFree(pointer);
            }
        }
    }
}
