using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace FastShare.Windows.Tests
{
    internal static class DirectLabTests
    {
        private const string Session = "0123456789abcdef0123456789abcdef";
        private const string Session2 = "fedcba9876543210fedcba9876543210";
        private const string Session3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        private const string PinA = "1111111111111111111111111111111111111111111111111111111111111111";
        private const string PinB = "2222222222222222222222222222222222222222222222222222222222222222";
        private const string LocalIp = "192.168.49.10";
        private const string PeerIp = "192.168.49.1";
        private const string OfferNameHex = "6469726563742d746573742e62696e"; // "direct-test.bin"
        private static Application _application;

        public static void Register(TestSuite suite)
        {
            suite.Add("Direct lab protocol: request JSON exact keys, strict types, flags, pins, endpoints and freshness", RequestParserTests);
            suite.Add("Direct lab protocol: native commands are fixed lower-hex grammar and never built from IPC text", CommandBuilderTests);
            suite.Add("Direct lab protocol: native status parser accepts exact forms and rejects malformed responses", StatusParserTests);
            suite.Add("Direct lab ABI: fastshare_direct_command is Cdecl byte[] on the trusted engine DLL and missing export fails gracefully", NativeAbiTests);
            suite.Add("Direct lab files: generated direct-test.bin pattern byte[i]=i%251, receive dir, path containment and verification", GeneratedFileTests);
            suite.Add("Direct lab evidence: unforced route must match source and the exact active Wi-Fi Direct virtual adapter", RouteEvaluatorTests);
            suite.Add("Direct lab bridge: no activation before arm, stale/bad requests ignored without touching status", BridgeNoActivationTests);
            suite.Add("Direct lab bridge: send open pending -> confirm pin -> start/renew/progress/done verified with receipt", BridgeSendFlowTests);
            suite.Add("Direct lab bridge: receive offer waits for local accept, then verifies the received file; decline ends declined", BridgeReceiveFlowTests);
            suite.Add("Direct lab bridge: mismatched offers and wrong roles are declined without user approval", BridgeOfferMismatchTests);
            suite.Add("Direct lab bridge: immutable session, pins, fresh age, advancing paired samples, seq and no revival", BridgeMatchingTests);
            suite.Add("Direct lab bridge: inactivity, route/adapter evidence loss and slow evidence cancel fail closed", BridgeFailClosedTests);
            suite.Add("Direct lab bridge: cancel/close requests and native failures fail closed", BridgeCancelAndNativeFailureTests);
            suite.Add("Direct lab protocol: optional receiver timing command, strict parsing and decimal MB/s math", TimingProtocolTests);
            suite.Add("Direct lab bridge: terminal close acknowledges ok only after verified native close and retains verified result", BridgeTerminalCloseTests);
            suite.Add("Direct lab bridge: receiver timing is optional, strictly validated, and retained after close with exact ok", BridgeReceiverTimingTests);
            suite.Add("WPF Direct lab: Advanced panel is disarmed at startup, stale files never activate, arm/confirm shows pin", DirectLabPanelStartupAndConfirmFlow);
            suite.Add("WPF Direct lab: approved session role and connection state are explicit before and after confirmation and listening", DirectLabRoleAndConnectionStateUi);
            suite.Add("WPF Direct lab: receive offer requires explicit Accept, then shows progress, verified result and receipt", DirectLabOfferAcceptFlow);
            suite.Add("WPF Direct lab: unhealthy evidence blocks start; Decline and Cancel test show terminal results", DirectLabDeclineCancelAndEvidenceFlow);
            suite.Add("WPF Direct lab: receiver timing shows short-test decimal MB/s and survives close ack ok; old DLL hides timing", DirectLabTimingUiFlow);
            suite.Add("Direct lab worker heartbeat: exact compact UTF-8 JSON without BOM, GetTickCount64 freshness and stale/format rejection", WorkerHeartbeatFormatTests);
            suite.Add("Direct lab worker heartbeat: armed loop publishes every <=100 ms, background transfer ignores foreground, disarm invalidates, re-arm advances seq", BridgeWorkerHeartbeatLifecycleTests);
            suite.Add("Direct lab worker heartbeat: stalled loop becomes stale, stops the active session and recovers; unwritable heartbeat blocks start", BridgeHeartbeatStallAndFailureTests);
            suite.Add("WPF Direct lab: minimized window completes a background transfer with a fresh worker heartbeat and cleans up on disarm", DirectLabMinimizedBackgroundFlow);
        }

        // ============================ Pure protocol tests ============================

        private static void RequestParserTests()
        {
            long now = DirectLabClock.NowMs();
            string valid = BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 4096, 0, 0, now, 10);
            DirectLabRequest request;
            string error;
            Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(valid), now, out request, out error), "valid open request: " + error);
            Check.Equal(Session, request.Session, "session parsed");
            Check.Equal(1L, request.Seq, "seq parsed");
            Check.Equal("open", request.Op, "op parsed");
            Check.True(request.Send, "send parsed");
            Check.Equal(LocalIp, request.LocalIp, "local ip parsed");
            Check.Equal(PeerIp, request.PeerIp, "peer ip parsed");
            Check.Equal(9440, request.Port, "port parsed");
            Check.Equal("", request.PeerPin, "empty pin on open");
            Check.Equal(4096, request.Bytes, "bytes parsed");
            Check.Equal(0L, request.AndroidSeq, "android seq");
            Check.Equal(0L, request.WindowsSeq, "windows seq");
            Check.Equal("11111", request.Flags, "flags");
            Check.True(request.Fresh, "fresh at issued_ms");
            Check.Equal(10L, request.EffectiveAgeMs, "age at issuance");
            // Elapsed since issued_ms is added to age_ms.
            long later = now + 120;
            Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(valid), later, out request, out error), "valid later: " + error);
            Check.Equal(130L, request.EffectiveAgeMs, "elapsed added to age_ms");
            Check.Equal(120L, request.ElapsedSinceIssuedMs, "elapsed computed");
            Check.True(request.Fresh, "age 130 still fresh");
            Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(valid), now + 490, out request, out error), "valid near boundary: " + error);
            Check.Equal(500L, request.EffectiveAgeMs, "boundary age");
            Check.False(request.Fresh, "age >= 500 is not fresh");
            // age_ms alone at/over 500 is never fresh.
            string oldAge = BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 4096, 0, 0, now, 500);
            Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(oldAge), now, out request, out error), "parses stale age");
            Check.False(request.Fresh, "age_ms 500 stale");
            // Future issued_ms is not fresh.
            string future = BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 4096, 0, 0, now + 1000, 0);
            Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(future), now, out request, out error), "parses future");
            Check.True(request.FutureIssued, "future flagged");
            Check.False(request.Fresh, "future not fresh");

            // Start requires a 64-hex peer pin and positive paired samples.
            string start = BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, PinB, 1000, 1, 1, now, 0);
            Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(start), now, out request, out error), "valid start: " + error);
            Check.Equal(PinB, request.PeerPin, "peer pin parsed");
            string[] startMissingSamples = new string[]
            {
                BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, PinB, 1000, 0, 1, now, 0),
                BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, PinB, 1000, 1, 0, now, 0),
                BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, "", 1000, 1, 1, now, 0),
                BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, new string('A', 64), 1000, 1, 1, now, 0),
                BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, PinB.Substring(1), 1000, 1, 1, now, 0)
            };
            foreach (string candidate in startMissingSamples)
            {
                Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(candidate), now, out request, out error), "invalid start accepted: " + candidate);
                Check.True(!string.IsNullOrEmpty(error), "invalid start explains rejection");
            }

            // Exact key set: every missing key and every extra key is rejected.
            string[] required = new string[] { "session", "seq", "op", "send", "local_ip", "peer_ip", "port", "peer_pin", "bytes", "android_seq", "windows_seq", "issued_ms", "age_ms", "flags" };
            foreach (string key in required)
            {
                string removed = RemoveKey(valid, key);
                Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(removed), now, out request, out error), "missing key accepted: " + key);
            }
            string[] extras = new string[]
            {
                valid.Substring(0, valid.Length - 1) + ",\"path\":\"C:\\\\temp\\\\direct-test.bin\"}",
                valid.Substring(0, valid.Length - 1) + ",\"command\":\"start " + Session + " send\"}",
                valid.Substring(0, valid.Length - 1) + ",\"session\":\"" + Session + "\"}"
            };
            foreach (string extra in extras)
            {
                Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(extra), now, out request, out error), "extra/duplicate key accepted");
            }

            // Strict scalar types and literals.
            string[] badShapes = new string[]
            {
                valid.Replace("\"seq\":1", "\"seq\":\"1\""),
                valid.Replace("\"seq\":1", "\"seq\":0"),
                valid.Replace("\"seq\":1", "\"seq\":-1"),
                valid.Replace("\"seq\":1", "\"seq\":1.0"),
                valid.Replace("\"seq\":1", "\"seq\":01"),
                valid.Replace("\"send\":true", "\"send\":\"true\""),
                valid.Replace("\"send\":true", "\"send\":1"),
                valid.Replace("\"send\":true", "\"send\":null"),
                valid.Replace("\"port\":9440", "\"port\":0"),
                valid.Replace("\"port\":9440", "\"port\":65536"),
                valid.Replace("\"bytes\":4096", "\"bytes\":0"),
                valid.Replace("\"bytes\":4096", "\"bytes\":10000001"),
                valid.Replace("\"op\":\"open\"", "\"op\":\"status\""),
                valid.Replace("\"op\":\"open\"", "\"op\":\"accept\""),
                valid.Replace("\"op\":\"open\"", "\"op\":\"open start\""),
                valid.Replace("\"flags\":\"11111\"", "\"flags\":\"1111\""),
                valid.Replace("\"flags\":\"11111\"", "\"flags\":\"11110\""),
                valid.Replace("\"flags\":\"11111\"", "\"flags\":\"111111\""),
                valid.Replace("\"flags\":\"11111\"", "\"flags\":\"1111a\""),
                valid.Replace("\"session\":\"" + Session + "\"", "\"session\":\"" + Session.ToUpperInvariant() + "\""),
                valid.Replace("\"session\":\"" + Session + "\"", "\"session\":\"" + Session.Substring(1) + "\""),
                valid.Replace("\"session\":\"" + Session + "\"", "\"session\":\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\""),
                valid.Replace("\"local_ip\":\"" + LocalIp + "\"", "\"local_ip\":\"8.8.8.8\""),
                valid.Replace("\"local_ip\":\"" + LocalIp + "\"", "\"local_ip\":\"127.0.0.1\""),
                valid.Replace("\"local_ip\":\"" + LocalIp + "\"", "\"local_ip\":\" 192.168.49.10\""),
                valid.Replace("\"local_ip\":\"" + LocalIp + "\"", "\"local_ip\":\"192.168.49.010\""),
                valid.Replace("\"peer_ip\":\"" + PeerIp + "\"", "\"peer_ip\":\"" + LocalIp + "\""),
                valid.Replace("\"peer_pin\":\"\"", "\"peer_pin\":\"" + PinB + "\""),
                valid.Replace("\"age_ms\":10", "\"age_ms\":-1"),
                valid.Replace("\"age_ms\":10", "\"age_ms\":1.5"),
                valid + " trailing",
                valid.Substring(0, valid.Length - 1),
                "[]",
                "{}",
                ""
            };
            foreach (string candidate in badShapes)
            {
                Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(candidate), now, out request, out error), "bad request accepted: " + candidate);
                Check.True(!string.IsNullOrEmpty(error), "bad request has error");
            }
            // Non-ASCII, control characters, escapes and oversize bodies are rejected.
            Check.False(DirectLabRequestParser.TryParse(Encoding.UTF8.GetBytes(valid.Replace("open", "op\\u0065n")), now, out request, out error), "escape rejected");
            byte[] withNul = Encoding.ASCII.GetBytes(valid + "\0");
            Check.False(DirectLabRequestParser.TryParse(withNul, now, out request, out error), "control byte rejected");
            byte[] huge = new byte[DirectLabRequestParser.MaxRequestBytes + 1];
            for (int i = 0; i < huge.Length; i++) huge[i] = (byte)' ';
            Check.False(DirectLabRequestParser.TryParse(huge, now, out request, out error), "oversize rejected");
            // Whitespace between tokens is fine; canonical content is unchanged.
            string spaced = valid.Replace("\",\"", "\", \"");
            Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(spaced), now, out request, out error), "json whitespace accepted: " + error);
            Check.Equal(Session, request.Session, "spaced session");
        }

        private static void CommandBuilderTests()
        {
            string command, error;
            Check.True(DirectLabCommands.TryOpen(Session, out command, out error), "open builds");
            Check.Equal("open " + Session, command, "open grammar");
            Check.True(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 4096, "C:\\Users\\Lab\\AppData\\FastShare\\direct-files\\" + Session + "\\direct-test.bin",
                5, 7, 123, "11111", out command, out error), "start builds: " + error);
            string path = Path.GetFullPath("C:\\Users\\Lab\\AppData\\FastShare\\direct-files\\" + Session + "\\direct-test.bin");
            string pathHex = DirectLabText.HexEncodeUtf8(path);
            Check.Equal("start " + Session + " send " + LocalIp + " " + PeerIp + " 9440 " + PinB + " 4096 " + pathHex + " 5 7 123 11111", command, "start grammar");
            Check.True(DirectLabCommands.TryStart(Session, false, LocalIp, PeerIp, 9440, PinB, 1000, "C:\\Data\\received", 1, 2, 0, "11111", out command, out error), "receive start builds: " + error);
            Check.Equal("start " + Session + " receive " + LocalIp + " " + PeerIp + " 9440 " + PinB + " 1000 " + DirectLabText.HexEncodeUtf8(Path.GetFullPath("C:\\Data\\received")) + " 1 2 0 11111", command, "receive grammar");
            Check.True(DirectLabCommands.TryRenew(Session, 9, 10, 42, "11111", out command, out error), "renew builds");
            Check.Equal("renew " + Session + " 9 10 42 11111", command, "renew grammar");
            Check.True(DirectLabCommands.TryAccept(Session, out command, out error), "accept builds");
            Check.Equal("accept " + Session, command, "accept grammar");
            Check.True(DirectLabCommands.TryDecline(Session, out command, out error), "decline builds");
            Check.Equal("decline " + Session, command, "decline grammar");
            Check.True(DirectLabCommands.TryCancel(Session, out command, out error), "cancel builds");
            Check.Equal("cancel " + Session, command, "cancel grammar");
            Check.True(DirectLabCommands.TryClose(Session, out command, out error), "close builds");
            Check.Equal("close " + Session, command, "close grammar");
            Check.True(DirectLabCommands.TryStatus(Session, out command, out error), "status builds");
            Check.Equal("status " + Session, command, "status grammar");
            // Path is UTF-8 lower hex and round-trips.
            string decoded, decodeError;
            Check.True(DirectLabText.TryHexDecodeUtf8(pathHex, 1024, out decoded, out decodeError), "path hex decodes");
            Check.Equal(path, decoded, "path hex round trip");
            Check.True(pathHex == pathHex.ToLowerInvariant(), "lower hex only");

            // Invalid fields never produce a command.
            Check.False(DirectLabCommands.TryOpen(Session.ToUpperInvariant(), out command, out error), "uppercase session rejected");
            Check.False(DirectLabCommands.TryOpen(Session + " ", out command, out error), "session whitespace rejected");
            Check.False(DirectLabCommands.TryOpen("open " + Session, out command, out error), "verb injection rejected");
            Check.False(DirectLabCommands.TryStart(Session, true, "8.8.8.8", PeerIp, 9440, PinB, 10, "C:\\x", 1, 1, 0, "11111", out command, out error), "public local ip rejected");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 0, PinB, 10, "C:\\x", 1, 1, 0, "11111", out command, out error), "port 0 rejected");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, "not-a-pin", 10, "C:\\x", 1, 1, 0, "11111", out command, out error), "bad pin rejected");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 10000001, "C:\\x", 1, 1, 0, "11111", out command, out error), "bytes over cap rejected");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 10, "relative\\path", 1, 1, 0, "11111", out command, out error), "relative path rejected");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 10, "C:\\bad\0path", 1, 1, 0, "11111", out command, out error), "NUL path rejected");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 10, "C:\\x", 1, 1, 0, "11110", out command, out error), "wrong flags rejected");
            Check.False(DirectLabCommands.TryRenew(Session, 1, 1, -1, "11111", out command, out error), "negative age rejected");
            Check.False(DirectLabCommands.TryRenew(Session, 1, 1, 0, "1111", out command, out error), "short flags rejected");
        }

        private static void StatusParserTests()
        {
            DirectLabNativeStatus status;
            string error;
            string[] simple = new string[] { "idle", "starting", "listening" };
            DirectLabNativeStatusKind[] kinds = new DirectLabNativeStatusKind[] { DirectLabNativeStatusKind.Idle, DirectLabNativeStatusKind.Starting, DirectLabNativeStatusKind.Listening };
            for (int i = 0; i < simple.Length; i++)
            {
                Check.True(DirectLabStatusParser.TryParse(simple[i], out status, out error), "parse " + simple[i] + ": " + error);
                Check.Equal(kinds[i], status.Kind, "kind " + simple[i]);
                Check.Equal(simple[i], status.Raw, "raw preserved");
            }
            Check.True(DirectLabStatusParser.TryParse("offer " + OfferNameHex + " 1000", out status, out error), "offer parses: " + error);
            Check.Equal(DirectLabNativeStatusKind.Offer, status.Kind, "offer kind");
            Check.Equal("direct-test.bin", status.OfferName, "offer name decoded");
            Check.Equal(1000, status.OfferBytes, "offer bytes");
            Check.True(DirectLabStatusParser.TryParse("progress 500 1000", out status, out error), "progress parses: " + error);
            Check.Equal(DirectLabNativeStatusKind.Progress, status.Kind, "progress kind");
            Check.Equal(500L, status.ProgressDone, "progress done");
            Check.Equal(1000L, status.ProgressTotal, "progress total");
            Check.True(DirectLabStatusParser.TryParse("progress 0 1000", out status, out error), "zero progress parses");
            Check.True(DirectLabStatusParser.TryParse("progress 1000 1000", out status, out error), "full progress parses");

            string sha = new string('a', 64);
            string receipt = "FastShare receipt\nsession=" + Session + "\nsha256=" + sha + "\n";
            string receiptHex = DirectLabText.HexEncodeUtf8(receipt);
            string done = "done 1000 987654321 " + sha + " " + receiptHex;
            Check.True(DirectLabStatusParser.TryParse(done, out status, out error), "done parses: " + error);
            Check.Equal(DirectLabNativeStatusKind.Done, status.Kind, "done kind");
            Check.Equal(1000L, status.DoneBytes, "done bytes");
            Check.Equal(987654321L, status.ElapsedNs, "elapsed ns");
            Check.Equal(sha, status.Sha256Hex, "sha hex");
            Check.Equal(receipt, status.ReceiptText, "receipt decoded");
            Check.Equal(receiptHex, status.ReceiptHex, "receipt hex kept");
            Check.True(DirectLabStatusParser.TryParse("done 1000 0 " + sha + " " + receiptHex, out status, out error), "zero elapsed ns accepted: " + error);
            Check.Equal(0L, status.ElapsedNs, "zero elapsed parsed");
            Check.True(DirectLabStatusParser.TryParse("error declined", out status, out error), "error parses: " + error);
            Check.Equal(DirectLabNativeStatusKind.Error, status.Kind, "error kind");
            Check.Equal("declined", status.ErrorCode, "error code");

            string[] bad = new string[]
            {
                null, "", " ", "idle ", " idle", "idle  extra", "idle idle", "IDLE", "unknown",
                "offer", "offer " + OfferNameHex, "offer " + OfferNameHex + " 0", "offer " + OfferNameHex + " 100000000001",
                "offer " + OfferNameHex.ToUpperInvariant() + " 1000", "offer 6 10", "offer zz 10",
                "offer 00 10", "offer c328 10", "offer " + OfferNameHex + " 1000 extra",
                "progress 1001 1000", "progress 0 0", "progress 01 10", "progress -1 10", "progress 10", "progress a b",
                "done 1000 -1 " + sha + " " + receiptHex, "done 1000 1 " + sha.ToUpperInvariant() + " " + receiptHex,
                "done 1000 1 " + sha.Substring(1) + " " + receiptHex, "done 0 1 " + sha + " " + receiptHex,
                "done 1000 1 " + sha + " " + receiptHex.ToUpperInvariant(), "done 1000 1 " + sha + " 6", "done 1000 1 " + sha + " 00",
                "done 1000 1 " + sha + " " + DirectLabText.HexEncodeUtf8("bad\0text"), "done 1000 1 " + sha + " ff",
                "done 1000 1 " + sha + " " + receiptHex + " extra",
                "error", "error Upper", "error bad-code", "error " + new string('a', 65), "error declined extra",
                "starting\0", "listening\r\n"
            };
            foreach (string candidate in bad)
            {
                Check.False(DirectLabStatusParser.TryParse(candidate, out status, out error), "bad status accepted: " + (candidate ?? "<null>").Replace("\0", "\\0").Replace("\r", "\\r").Replace("\n", "\\n"));
            }
        }

        private static void NativeAbiTests()
        {
            MethodInfo method = typeof(EngineDirectNativeClient).GetMethod("fastshare_direct_command", BindingFlags.Static | BindingFlags.NonPublic);
            Check.True(method != null, "fastshare_direct_command P/Invoke exists");
            Check.True(method.IsStatic, "P/Invoke is static");
            Check.Equal(typeof(UIntPtr), method.ReturnType, "returns usize as UIntPtr");
            ParameterInfo[] parameters = method.GetParameters();
            Check.Equal(4, parameters.Length, "four parameters");
            Check.Equal(typeof(byte[]), parameters[0].ParameterType, "input byte[]");
            Check.Equal(typeof(UIntPtr), parameters[1].ParameterType, "len UIntPtr");
            Check.Equal(typeof(byte[]), parameters[2].ParameterType, "output byte[]");
            Check.Equal(typeof(UIntPtr), parameters[3].ParameterType, "cap UIntPtr");
            object[] imports = method.GetCustomAttributes(typeof(DllImportAttribute), false);
            Check.Equal(1, imports.Length, "DllImport present");
            DllImportAttribute import = (DllImportAttribute)imports[0];
            Check.Equal("fastshare_engine.dll", import.Value, "DLL name");
            Check.Equal(CallingConvention.Cdecl, import.CallingConvention, "Cdecl");
            Check.Equal("fastshare_direct_command", import.EntryPoint, "entry point");
            object[] search = method.GetCustomAttributes(typeof(DefaultDllImportSearchPathsAttribute), false);
            Check.Equal(1, search.Length, "search paths present");
            Check.Equal(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32,
                ((DefaultDllImportSearchPathsAttribute)search[0]).Paths, "same trusted search paths as NativeTransfer");
            FieldInfo nativeLibrary = typeof(NativeTransfer).GetField("Library", BindingFlags.Static | BindingFlags.NonPublic);
            Check.True(nativeLibrary != null, "NativeTransfer library constant found");
            Check.Equal("fastshare_engine.dll", (string)nativeLibrary.GetRawConstantValue(), "same engine DLL as NativeTransfer");
            Check.Equal("fastshare_engine.dll", EngineDirectNativeClient.Library, "client uses same engine DLL");

            // The command client never throws on an engine without the new export and rejects unsafe input.
            EngineDirectNativeClient client = new EngineDirectNativeClient();
            string response, error;
            Check.False(client.TryExecute("status " + Session + "\0", out response, out error), "NUL command rejected");
            Check.False(client.TryExecute("", out response, out error), "empty command rejected");
            bool ok = client.TryExecute("status " + Session, out response, out error);
            if (!ok)
            {
                Check.True(!string.IsNullOrEmpty(error), "missing export or native error reported: " + error);
                Check.True(response == null, "no response on error");
            }
            else
            {
                Check.True(!string.IsNullOrEmpty(response), "response returned when export exists");
            }
            client.Dispose();
        }

        private static void GeneratedFileTests()
        {
            using (TempDir temp = new TempDir("direct-lab-files"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                int[] sizes = new int[] { 1, 2, 250, 251, 252, 1000, 4096 };
                for (int i = 0; i < sizes.Length; i++)
                {
                    int bytes = sizes[i];
                    string session = (i + 1).ToString("x32", CultureInfo.InvariantCulture);
                    string path, sha, error;
                    Check.True(DirectLabGeneratedFile.TryWriteSendArtifact(paths.AppDataRoot, session, bytes, out path, out sha, out error), "write artifact " + bytes + ": " + error);
                    string expectedPath = Path.Combine(paths.AppDataRoot, "direct-files", session, "direct-test.bin");
                    Check.Equal(Path.GetFullPath(expectedPath), path, "artifact path");
                    byte[] data = File.ReadAllBytes(path);
                    Check.Equal(bytes, data.Length, "artifact length");
                    for (int j = 0; j < data.Length; j++)
                    {
                        if (data[j] != (byte)(j % 251)) throw new Exception("pattern mismatch at " + j + " for size " + bytes);
                    }
                    using (SHA256 hasher = SHA256.Create())
                    {
                        string expectedSha = DirectLabText.ToLowerHex(hasher.ComputeHash(data));
                        Check.Equal(expectedSha, sha, "generated sha matches bytes");
                        Check.Equal(expectedSha, DirectLabGeneratedFile.ComputeFileSha256(path), "file hash matches");
                        Check.True(DirectLabGeneratedFile.TryVerifySendArtifact(paths.AppDataRoot, session, bytes, expectedSha, out error), "verify send artifact: " + error);
                        Check.False(DirectLabGeneratedFile.TryVerifySendArtifact(paths.AppDataRoot, session, bytes + 1, expectedSha, out error), "size mismatch rejected");
                        Check.False(DirectLabGeneratedFile.TryVerifySendArtifact(paths.AppDataRoot, session, bytes, new string('0', 64), out error), "hash mismatch rejected");
                        Check.True(DirectLabGeneratedFile.TryWriteSendArtifact(paths.AppDataRoot, session, bytes, out path, out sha, out error) == false, "session directory is never reused");
                    }
                }
                // Receive directory is created empty and verification requires exactly direct-test.bin with the expected hash.
                string receiveSession = "b".PadRight(32, 'b');
                string receiveDir, receiveError;
                Check.True(DirectLabGeneratedFile.TryCreateReceiveDirectory(paths.AppDataRoot, receiveSession, out receiveDir, out receiveError), "create receive dir: " + receiveError);
                Check.Equal(Path.Combine(paths.AppDataRoot, "direct-files", receiveSession, "received"), receiveDir, "receive dir path");
                Check.Equal(0, Directory.GetFileSystemEntries(receiveDir).Length, "receive dir is empty");
                byte[] payload = new byte[777];
                for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i % 251);
                string payloadSha;
                using (SHA256 hasher = SHA256.Create()) payloadSha = DirectLabText.ToLowerHex(hasher.ComputeHash(payload));
                Check.False(DirectLabGeneratedFile.TryVerifyReceivedArtifact(paths.AppDataRoot, receiveSession, payload.Length, payloadSha, out receiveError), "empty receive dir is not verified");
                File.WriteAllBytes(Path.Combine(receiveDir, "other.bin"), payload);
                Check.False(DirectLabGeneratedFile.TryVerifyReceivedArtifact(paths.AppDataRoot, receiveSession, payload.Length, payloadSha, out receiveError), "unexpected received file rejected");
                File.Delete(Path.Combine(receiveDir, "other.bin"));
                File.WriteAllBytes(Path.Combine(receiveDir, "direct-test.bin"), payload);
                Check.True(DirectLabGeneratedFile.TryVerifyReceivedArtifact(paths.AppDataRoot, receiveSession, payload.Length, payloadSha, out receiveError), "received artifact verified: " + receiveError);
                File.WriteAllBytes(Path.Combine(receiveDir, "extra.bin"), new byte[1]);
                Check.False(DirectLabGeneratedFile.TryVerifyReceivedArtifact(paths.AppDataRoot, receiveSession, payload.Length, payloadSha, out receiveError), "extra received entry rejected");
                // Path containment: traversal or non-session ids never resolve.
                string dir;
                Check.False(DirectLabPaths.TrySessionDirectory(paths.AppDataRoot, "..", out dir, out receiveError), "dot-dot rejected");
                Check.False(DirectLabPaths.TrySessionDirectory(paths.AppDataRoot, Session.ToUpperInvariant(), out dir, out receiveError), "uppercase session rejected");
                Check.False(DirectLabPaths.TrySessionDirectory(paths.AppDataRoot, Session + "\\..", out dir, out receiveError), "traversal rejected");
                Check.True(DirectLabPaths.TrySessionDirectory(paths.AppDataRoot, Session, out dir, out receiveError), "valid session resolves");
                Check.True(dir.StartsWith(Path.GetFullPath(Path.Combine(paths.AppDataRoot, "direct-files")) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase), "session directory stays under direct-files");
            }
        }

        private static void RouteEvaluatorTests()
        {
            DirectAdapterRecord wifi = new DirectAdapterRecord { IfIndex = 10, Up = true, Description = "Intel(R) Wi-Fi 6E AX211 160MHz", Unicast = new List<string> { LocalIp } };
            DirectAdapterRecord wfd = new DirectAdapterRecord { IfIndex = 20, Up = true, Description = "Microsoft Wi-Fi Direct Virtual Adapter", Unicast = new List<string> { LocalIp, "192.168.137.1" } };
            List<DirectAdapterRecord> adapters = new List<DirectAdapterRecord> { wifi, wfd };
            bool routeMatched, adapterMatched;
            Check.Equal("ok", DirectRouteEvaluator.Evaluate(20, LocalIp, adapters, LocalIp, out routeMatched, out adapterMatched), "WFD route accepted");
            Check.True(routeMatched && adapterMatched, "both matched");

            Check.Equal("route_unavailable", DirectRouteEvaluator.Evaluate(0, LocalIp, adapters, LocalIp, out routeMatched, out adapterMatched), "no route");
            Check.False(routeMatched, "no route not matched");
            Check.Equal("route_source_mismatch", DirectRouteEvaluator.Evaluate(20, "192.168.49.11", adapters, LocalIp, out routeMatched, out adapterMatched), "source mismatch rejected");
            Check.False(routeMatched, "source mismatch not matched");
            Check.Equal("lan_route", DirectRouteEvaluator.Evaluate(10, LocalIp, adapters, LocalIp, out routeMatched, out adapterMatched), "LAN adapter route rejected (no LAN fallback)");
            Check.True(routeMatched, "source matched LAN but adapter rejected");
            Check.False(adapterMatched, "LAN adapter not accepted");
            Check.Equal("adapter_missing", DirectRouteEvaluator.Evaluate(30, LocalIp, adapters, LocalIp, out routeMatched, out adapterMatched), "unknown interface rejected");

            DirectAdapterRecord down = new DirectAdapterRecord { IfIndex = 21, Up = false, Description = "Microsoft Wi-Fi Direct Virtual Adapter #2", Unicast = new List<string> { "192.168.50.1" } };
            adapters.Add(down);
            Check.Equal("adapter_down", DirectRouteEvaluator.Evaluate(21, LocalIp, adapters, LocalIp, out routeMatched, out adapterMatched), "down adapter rejected");
            DirectAdapterRecord wrongIp = new DirectAdapterRecord { IfIndex = 22, Up = true, Description = "Microsoft Wi-Fi Direct Virtual Adapter #3", Unicast = new List<string> { "192.168.51.1" } };
            adapters.Add(wrongIp);
            Check.Equal("adapter_source_mismatch", DirectRouteEvaluator.Evaluate(22, LocalIp, adapters, LocalIp, out routeMatched, out adapterMatched), "adapter without local source rejected");

            DirectAdapterRecord duplicate = new DirectAdapterRecord { IfIndex = 20, Up = true, Description = "Microsoft Wi-Fi Direct Virtual Adapter", Unicast = new List<string> { LocalIp } };
            adapters.Add(duplicate);
            Check.Equal("adapter_ambiguous", DirectRouteEvaluator.Evaluate(20, LocalIp, adapters, LocalIp, out routeMatched, out adapterMatched), "duplicate interface rejected");
            adapters.Remove(duplicate);
            DirectAdapterRecord secondWfd = new DirectAdapterRecord { IfIndex = 23, Up = true, Description = "Microsoft Wi-Fi Direct Virtual Adapter #4", Unicast = new List<string> { LocalIp } };
            adapters.Add(secondWfd);
            Check.Equal("adapter_ambiguous", DirectRouteEvaluator.Evaluate(20, LocalIp, adapters, LocalIp, out routeMatched, out adapterMatched), "two active WFD adapters with same source rejected");
            Check.True(DirectRouteEvaluator.IsWfdVirtualAdapter("Microsoft Wi-Fi Direct Virtual Adapter #2"), "numbered WFD adapter recognized");
            Check.True(DirectRouteEvaluator.IsWfdVirtualAdapter("Microsoft Wi-Fi Direct Virtual Adapter"), "plain WFD adapter recognized");
            Check.False(DirectRouteEvaluator.IsWfdVirtualAdapter("Intel(R) Wi-Fi 6E AX211 160MHz"), "physical Wi-Fi adapter is not a WFD virtual adapter");
            Check.False(DirectRouteEvaluator.IsWfdVirtualAdapter("TAP-Windows Adapter V9"), "VPN adapter is not a WFD virtual adapter");
            Check.False(DirectRouteEvaluator.IsWfdVirtualAdapter(""), "empty description rejected");
        }

        // ============================ Bridge tests ============================

        private static void BridgeNoActivationTests()
        {
            using (BridgeHarness h = new BridgeHarness())
            {
                // Nothing exists before arming.
                Check.False(Directory.Exists(h.Paths.AppDataRoot), "no app data folder before arm");
                Check.False(File.Exists(h.RequestPath), "no request file before arm");
                Check.False(File.Exists(h.StatusPath), "no status file before arm");

                // A stale request written before arming must never activate anything.
                long now = DirectLabClock.NowMs();
                Directory.CreateDirectory(Path.GetDirectoryName(h.RequestPath));
                File.WriteAllText(h.RequestPath, BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, now - 5000, 0), new UTF8Encoding(false));
                h.Arm();
                Thread.Sleep(120);
                Check.False(File.Exists(h.RequestPath), "pre-arm request is cleared on arm");
                Check.Equal(0, h.Native.Commands.Length, "no native command from pre-arm stale file");
                Check.False(File.Exists(h.StatusPath), "no status written for stale file");

                // Stale, future, malformed, extra-key and path-injection requests are consumed and ignored.
                string[] ignored = new string[]
                {
                    BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs() - 600, 0),
                    BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs() + 2000, 0),
                    "not json",
                    BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0).Replace("}", ",\"path\":\"C:\\\\evil.bin\"}"),
                    BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0).Replace("\"op\":\"open\"", "\"op\":\"start " + Session + " send\""),
                    BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0).Replace("\"flags\":\"11111\"", "\"flags\":\"11110\"")
                };
                for (int i = 0; i < ignored.Length; i++)
                {
                    h.WriteRequestAtomic(ignored[i]);
                    Thread.Sleep(45);
                }
                Check.Equal(0, h.Native.Commands.Length, "ignored requests never reach native");
                Check.False(File.Exists(h.StatusPath), "ignored requests never write status");
                Check.True(h.Snapshot.IgnoredCount >= ignored.Length, "ignored requests are counted: " + h.Snapshot.IgnoredCount);
                Check.False(h.Snapshot.HasSession, "no session created");
            }
        }

        private static void BridgeSendFlowTests()
        {
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 4096, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "pending"; }), "open pending; status=" + h.ReadStatus());
                Check.Equal("open " + Session, h.Native.Commands[0], "open command");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation && s.LocalPin == PinA; }), "awaiting confirmation snapshot");
                // Pending is preserved until local confirmation; nothing starts or generates yet.
                Thread.Sleep(80);
                Check.Equal("pending", StatusResult(h.ReadStatus()), "still pending without confirmation");
                Check.False(h.Native.Commands.Any(c => c.StartsWith("start ", StringComparison.Ordinal)), "no start before confirmation");
                Check.False(Directory.Exists(Path.Combine(h.Paths.AppDataRoot, "direct-files")), "no generated artifact before confirmation");

                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "pin preserved after confirmation; status=" + h.ReadStatus());
                string artifact = DirectLabGeneratedFile.SendFilePath(h.Paths.AppDataRoot, Session);
                Check.True(File.Exists(artifact), "generated send artifact exists");
                byte[] data = File.ReadAllBytes(artifact);
                Check.Equal(4096, data.Length, "artifact size");
                for (int i = 0; i < data.Length; i++) if (data[i] != (byte)(i % 251)) throw new Exception("pattern mismatch");
                Thread.Sleep(80);
                Check.Equal("pin " + PinA, StatusResult(h.ReadStatus()), "pin preserved until start");

                // A start that arrives before confirmation is rejected (covered elsewhere); now start.
                h.WriteRequestAtomic(BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 4096, 5, 7, DirectLabClock.NowMs(), 10));
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "start reports actual native status; status=" + h.ReadStatus());
                string startCommand = h.Native.Commands.First(c => c.StartsWith("start ", StringComparison.Ordinal));
                string[] tokens = startCommand.Split(' ');
                Check.Equal("start", tokens[0], "start verb");
                Check.Equal(Session, tokens[1], "start session");
                Check.Equal("send", tokens[2], "start role");
                Check.Equal(LocalIp, tokens[3], "start local ip");
                Check.Equal(PeerIp, tokens[4], "start peer ip");
                Check.Equal("9440", tokens[5], "start port");
                Check.Equal(PinB, tokens[6], "start peer pin");
                Check.Equal("4096", tokens[7], "start bytes");
                Check.Equal(DirectLabText.HexEncodeUtf8(Path.GetFullPath(artifact)), tokens[8], "start generated path hex");
                Check.Equal("5", tokens[9], "start android seq");
                Check.Equal("7", tokens[10], "start windows seq");
                Check.Equal("11111", tokens[12], "start flags");
                long ageAtNative;
                Check.True(long.TryParse(tokens[11], NumberStyles.None, CultureInfo.InvariantCulture, out ageAtNative), "start age integer");
                Check.True(ageAtNative >= 10 && ageAtNative < 500, "age_ms plus elapsed passed to native: " + ageAtNative);
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Starting && s.Confirmed && s.PeerPin == PinB; }), "starting snapshot");

                // Renew passes added age and advances paired samples.
                h.WriteRequestAtomic(BuildRequest(Session, 3, "renew", true, LocalIp, PeerIp, 9440, "", 4096, 6, 8, DirectLabClock.NowMs(), 20));
                Check.True(h.WaitFor(delegate { return h.Native.Commands.Any(c => c.StartsWith("renew ", StringComparison.Ordinal)); }), "renew reaches native");
                string renewCommand = h.Native.Commands.Last(c => c.StartsWith("renew ", StringComparison.Ordinal));
                string[] renewTokens = renewCommand.Split(' ');
                Check.Equal("renew", renewTokens[0], "renew verb");
                Check.Equal(Session, renewTokens[1], "renew session");
                Check.Equal("6", renewTokens[2], "renew android seq");
                Check.Equal("8", renewTokens[3], "renew windows seq");
                Check.Equal("11111", renewTokens[5], "renew flags");
                long renewAge;
                Check.True(long.TryParse(renewTokens[4], NumberStyles.None, CultureInfo.InvariantCulture, out renewAge), "renew age integer");
                Check.True(renewAge >= 20 && renewAge < 500, "renew age includes elapsed: " + renewAge);
                Check.True(h.WaitFor(delegate { return StatusSeq(h.ReadStatus()) == 3; }), "status seq advances on renew");

                // Progress, then done with an independently matching SHA-256 and receipt.
                h.Native.SetStatus("progress 1000 4096");
                Check.True(h.WaitStatus(delegate(string r) { return r == "progress 1000 4096"; }), "progress status written");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Transferring && s.ProgressDone == 1000; }), "progress snapshot");
                string sha = DirectLabGeneratedFile.ComputeFileSha256(artifact);
                string receipt = "FastShare Direct receipt\nsession=" + Session + "\nsha256=" + sha + "\nbytes=4096\n";
                string receiptHex = DirectLabText.HexEncodeUtf8(receipt);
                string doneStatus = "done 4096 123456789 " + sha + " " + receiptHex;
                h.Native.SetStatus(doneStatus);
                Check.True(h.WaitStatus(delegate(string r) { return r == doneStatus; }), "done status written verbatim; status=" + h.ReadStatus());
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Verified && s.Verified; }), "verified snapshot");
                DirectLabSnapshot verified = h.Snapshot;
                Check.Equal(4096L, verified.ResultBytes, "verified bytes");
                Check.Equal(123456789L, verified.ElapsedNs, "elapsed ns");
                Check.Equal(sha, verified.Sha256, "sha in snapshot");
                Check.Equal(receipt, verified.ReceiptText, "receipt decoded in snapshot");
                Check.Equal(doneStatus, verified.StatusResult, "status result is actual native done");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "native session closed after done");
                Check.True(h.WaitFor(delegate { return h.Native.Commands.Any(c => c == "close " + Session); }), "close recorded");

                // No revival after terminal: renew is rejected, no native renew and no status rewrite.
                int beforeRenew = h.Native.Commands.Count(c => c.StartsWith("renew ", StringComparison.Ordinal));
                long seqBefore = StatusSeq(h.ReadStatus());
                h.WriteRequestAtomic(BuildRequest(Session, 9, "renew", true, LocalIp, PeerIp, 9440, "", 4096, 20, 30, DirectLabClock.NowMs(), 0));
                Thread.Sleep(80);
                Check.Equal(beforeRenew, h.Native.Commands.Count(c => c.StartsWith("renew ", StringComparison.Ordinal)), "no renew after terminal");
                Check.Equal(seqBefore, StatusSeq(h.ReadStatus()), "status seq unchanged after rejected renew");
                Check.False(h.Native.Commands.Any(c => c.StartsWith("accept ", StringComparison.Ordinal) || c.StartsWith("decline ", StringComparison.Ordinal)), "no accept/decline without a native offer");
                Check.Equal("session_terminal", h.Snapshot.LastIgnored, "terminal renew ignored");
            }
        }

        private static void BridgeReceiveFlowTests()
        {
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", false, LocalIp, PeerIp, 9440, "", 1000, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation && s.StatusResult == "pending"; }), "receive open pending");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "receive pin");
                string receiveDir = DirectLabGeneratedFile.ReceiveDirectoryPath(h.Paths.AppDataRoot, Session);
                Check.True(Directory.Exists(receiveDir), "received directory exists");
                Check.Equal(0, Directory.GetFileSystemEntries(receiveDir).Length, "received directory is empty before transfer");

                h.WriteRequestAtomic(BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, PinB, 1000, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "receive start");
                string startCommand = h.Native.Commands.First(c => c.StartsWith("start ", StringComparison.Ordinal));
                Check.Equal("receive", startCommand.Split(' ')[2], "receive role");
                Check.Equal(DirectLabText.HexEncodeUtf8(Path.GetFullPath(receiveDir)), startCommand.Split(' ')[8], "receive path hex is the empty received subdirectory");

                h.Native.SetStatus("listening");
                Check.True(h.WaitStatus(delegate(string r) { return r == "listening"; }), "listening status");
                string offerStatus = "offer " + OfferNameHex + " 1000";
                h.Native.SetStatus(offerStatus);
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.OfferPending && s.OfferToken != 0 && s.OfferName == "direct-test.bin" && s.OfferBytes == 1000; }), "offer pending snapshot");
                Check.True(h.WaitStatus(delegate(string r) { return r == offerStatus; }), "offer status written");
                long token = h.Snapshot.OfferToken;
                // Nothing is accepted without the local user.
                Thread.Sleep(120);
                Check.False(h.Native.Commands.Any(c => c.StartsWith("accept ", StringComparison.Ordinal)), "offer is never auto-accepted");
                Check.Equal(DirectLabPhase.OfferPending, h.Snapshot.Phase, "still waiting for local approval");

                // A stale token cannot accept.
                h.Bridge.AcceptOffer(token + 999);
                Thread.Sleep(50);
                Check.False(h.Native.Commands.Any(c => c.StartsWith("accept ", StringComparison.Ordinal)), "stale token ignored");

                h.Bridge.AcceptOffer(token);
                Check.True(h.WaitFor(delegate { return h.Native.Commands.Any(c => c == "accept " + Session); }), "accept command sent after local approval");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Accepted; }), "accepted phase");
                h.Native.SetStatus("progress 500 1000");
                Check.True(h.WaitStatus(delegate(string r) { return r == "progress 500 1000"; }), "receive progress");
                byte[] payload = new byte[1000];
                for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i % 251);
                string sha;
                using (SHA256 hasher = SHA256.Create()) sha = DirectLabText.ToLowerHex(hasher.ComputeHash(payload));
                File.WriteAllBytes(Path.Combine(receiveDir, "direct-test.bin"), payload);
                string receipt = "FastShare Direct receive receipt\nbytes=1000\n";
                string doneStatus = "done 1000 5000000 " + sha + " " + DirectLabText.HexEncodeUtf8(receipt);
                h.Native.SetStatus(doneStatus);
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Verified && s.Verified && s.ReceiptText == receipt; }), "receive verified");
                Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "done status written");
            }

            // Decline path: native decline is sent only after the local user declines.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", false, LocalIp, PeerIp, 9440, "", 500, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "pin");
                h.WriteRequestAtomic(BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, PinB, 500, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "start");
                h.Native.SetStatus("offer " + OfferNameHex + " 500");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.OfferPending && s.OfferToken != 0; }), "offer pending");
                long token = h.Snapshot.OfferToken;
                h.Bridge.DeclineOffer(token);
                Check.True(h.WaitFor(delegate { return h.Native.Commands.Any(c => c == "decline " + Session); }), "decline command sent");
                Check.True(h.WaitStatus(delegate(string r) { return r == "error declined"; }), "native declined status written; status=" + h.ReadStatus());
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Declined && s.StatusResult == "error declined" && !s.Verified; }), "declined terminal");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "session closed after decline");
            }
        }

        private static void BridgeOfferMismatchTests()
        {
            // Wrong offered name is declined automatically and never shown for approval.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartReceiveToOffer(h, 800, "offer " + DirectLabText.HexEncodeUtf8("evil.bin") + " 800");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.StatusResult == "error offer_mismatch"; }), "name mismatch fails closed");
                Check.Equal(0L, h.Snapshot.OfferToken, "no offer token for mismatched offer");
                Check.False(h.Native.Commands.Any(c => c.StartsWith("accept ", StringComparison.Ordinal) || c.StartsWith("decline ", StringComparison.Ordinal)), "mismatched offer is never accepted or declined on the user's behalf");
                Check.True(h.Native.Commands.Any(c => c == "cancel " + Session), "mismatched offer cancelled natively");
                Check.True(h.WaitStatus(delegate(string r) { return r == "error offer_mismatch"; }), "mismatch result written");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "session closed");
            }
            // Wrong offered size is declined automatically.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartReceiveToOffer(h, 800, "offer " + OfferNameHex + " 799");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.StatusResult == "error offer_mismatch"; }), "size mismatch fails closed");
                Check.False(h.Native.Commands.Any(c => c.StartsWith("accept ", StringComparison.Ordinal) || c.StartsWith("decline ", StringComparison.Ordinal)), "size mismatch never accepted or declined on the user's behalf");
                Check.True(h.Native.Commands.Any(c => c == "cancel " + Session), "size mismatch cancelled natively");
            }
            // An offer on the send role is a role mismatch and is declined.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 800, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open send");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "pin");
                h.WriteRequestAtomic(BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 800, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "start send");
                h.Native.SetStatus("offer " + OfferNameHex + " 800");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.StatusResult == "error offer_mismatch"; }), "send-role offer rejected");
                Check.False(h.Native.Commands.Any(c => c.StartsWith("accept ", StringComparison.Ordinal) || c.StartsWith("decline ", StringComparison.Ordinal)), "send-role offer never accepted or declined on the user's behalf");
                Check.True(h.Native.Commands.Any(c => c == "cancel " + Session), "send-role offer cancelled natively");
            }
        }

        private static void BridgeMatchingTests()
        {
            // Longer heartbeat so the many deliberate rejections below do not race inactivity.
            using (BridgeHarness h = new BridgeHarness(new DirectLabTimings { WorkerTickMs = 5, EvidenceIntervalMs = 25, StatusPollMs = 8, ConfirmTimeoutMs = 5000, StartTimeoutMs = 5000, CancelGraceMs = 120, JoinTimeoutMs = 2500, ActiveHeartbeatMs = 3000 }))
            {
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 2048, 10, 20, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open");
                // Start before local confirmation is ignored: still pending, no start.
                h.WriteRequestAtomic(BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 2048, 11, 21, DirectLabClock.NowMs(), 0));
                Thread.Sleep(60);
                Check.False(h.Native.Commands.Any(c => c.StartsWith("start ", StringComparison.Ordinal)), "start before confirmation ignored");
                Check.Equal("pending", StatusResult(h.ReadStatus()), "still pending");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "pin");

                // Pre-start renew can keep the confirmed session alive, binds the peer pin and advances the paired samples.
                h.WriteRequestAtomic(BuildRequest(Session, 2, "renew", true, LocalIp, PeerIp, 9440, PinB, 2048, 11, 21, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitFor(delegate { return StatusSeq(h.ReadStatus()) == 2; }), "pre-start renew updates seq");
                Check.Equal("pin " + PinA, StatusResult(h.ReadStatus()), "pre-start renew preserves pin result");
                Check.False(h.Native.Commands.Any(c => c.StartsWith("renew ", StringComparison.Ordinal)), "pre-start renew does not call native renew");

                // Every immutable field, pin, flag, sequence, age and role must match the approved session.
                string[] rejectedStarts = new string[]
                {
                    BuildRequest(Session, 3, "start", false, LocalIp, PeerIp, 9440, PinB, 2048, 12, 22, DirectLabClock.NowMs(), 0), // role changed
                    BuildRequest(Session, 3, "start", true, "192.168.49.11", PeerIp, 9440, PinB, 2048, 12, 22, DirectLabClock.NowMs(), 0), // route changed
                    BuildRequest(Session, 3, "start", true, LocalIp, "192.168.49.2", 9440, PinB, 2048, 12, 22, DirectLabClock.NowMs(), 0), // peer changed
                    BuildRequest(Session, 3, "start", true, LocalIp, PeerIp, 9441, PinB, 2048, 12, 22, DirectLabClock.NowMs(), 0), // port changed
                    BuildRequest(Session, 3, "start", true, LocalIp, PeerIp, 9440, PinB, 2049, 12, 22, DirectLabClock.NowMs(), 0), // size changed
                    BuildRequest(Session, 3, "start", true, LocalIp, PeerIp, 9440, PinA, 2048, 12, 22, DirectLabClock.NowMs(), 0), // pin changed after pre-start renew
                    BuildRequest(Session, 3, "start", true, LocalIp, PeerIp, 9440, PinB, 2048, 12, 22, DirectLabClock.NowMs(), 0).Replace("\"flags\":\"11111\"", "\"flags\":\"11110\""),
                    BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 2048, 12, 22, DirectLabClock.NowMs(), 0), // seq not increasing
                    BuildRequest(Session, 3, "start", true, LocalIp, PeerIp, 9440, PinB, 2048, 11, 22, DirectLabClock.NowMs(), 0), // android seq not advancing
                    BuildRequest(Session, 3, "start", true, LocalIp, PeerIp, 9440, PinB, 2048, 12, 21, DirectLabClock.NowMs(), 0), // windows seq not advancing
                    BuildRequest(Session, 3, "start", true, LocalIp, PeerIp, 9440, PinB, 2048, 12, 22, DirectLabClock.NowMs() - 600, 0), // stale
                    BuildRequest(Session, 3, "start", true, LocalIp, PeerIp, 9440, PinB, 2048, 12, 22, DirectLabClock.NowMs(), 490) // age_ms + elapsed >= 500
                };
                foreach (string candidate in rejectedStarts)
                {
                    h.WriteRequestAtomic(candidate);
                    Thread.Sleep(40);
                    Check.False(h.Native.Commands.Any(c => c.StartsWith("start ", StringComparison.Ordinal)), "mismatched start reached native: " + candidate);
                    Check.Equal("pin " + PinA, StatusResult(h.ReadStatus()), "rejected start never changes pin status");
                }

                // Valid start with the next seq and advancing paired samples.
                h.WriteRequestAtomic(BuildRequest(Session, 3, "start", true, LocalIp, PeerIp, 9440, PinB, 2048, 12, 22, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "valid start accepted after renew");
                Check.True(h.WaitFor(delegate { return h.Native.Commands.Any(c => c.StartsWith("start ", StringComparison.Ordinal)); }), "start command sent");

                // Renew checks: non-advancing paired samples, stale seq, stale age and changed immutable fields are rejected.
                int renewCount = h.Native.Commands.Count(c => c.StartsWith("renew ", StringComparison.Ordinal));
                string[] rejectedRenews = new string[]
                {
                    BuildRequest(Session, 4, "renew", true, LocalIp, PeerIp, 9440, "", 2048, 12, 23, DirectLabClock.NowMs(), 0),
                    BuildRequest(Session, 4, "renew", true, LocalIp, PeerIp, 9440, "", 2048, 13, 22, DirectLabClock.NowMs(), 0),
                    BuildRequest(Session, 3, "renew", true, LocalIp, PeerIp, 9440, "", 2048, 13, 23, DirectLabClock.NowMs(), 0),
                    BuildRequest(Session, 4, "renew", true, LocalIp, PeerIp, 9440, "", 2048, 13, 23, DirectLabClock.NowMs() - 600, 0),
                    BuildRequest(Session, 4, "renew", false, LocalIp, PeerIp, 9440, "", 2048, 13, 23, DirectLabClock.NowMs(), 0),
                    BuildRequest(Session, 4, "renew", true, LocalIp, PeerIp, 9440, PinA, 2048, 13, 23, DirectLabClock.NowMs(), 0),
                    BuildRequest(Session, 4, "renew", true, LocalIp, PeerIp, 9440, "", 2048, 13, 23, DirectLabClock.NowMs(), 0).Replace("\"flags\":\"11111\"", "\"flags\":\"11011\"")
                };
                foreach (string candidate in rejectedRenews)
                {
                    h.WriteRequestAtomic(candidate);
                    Thread.Sleep(35);
                    Check.Equal(renewCount, h.Native.Commands.Count(c => c.StartsWith("renew ", StringComparison.Ordinal)), "rejected renew reached native: " + candidate);
                }
                // Keep the heartbeat alive and then verify a valid renew.
                h.WriteRequestAtomic(BuildRequest(Session, 4, "renew", true, LocalIp, PeerIp, 9440, PinB, 2048, 13, 23, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitFor(delegate { return h.Native.Commands.Any(c => c.StartsWith("renew ", StringComparison.Ordinal)); }), "valid renew reaches native; status=" + h.ReadStatus() + " phase=" + h.Snapshot.Phase + " detail=" + h.Snapshot.ErrorDetail + " ignored=" + h.Snapshot.LastIgnored + " cmds=" + string.Join(" | ", h.Native.Commands));
                Check.True(h.WaitFor(delegate { return StatusSeq(h.ReadStatus()) == 4; }), "renew seq written");

                // Supervisor cancel: matching session cancels, closes and cannot be revived.
                h.WriteRequestAtomic(BuildRequest(Session, 5, "cancel", true, LocalIp, PeerIp, 9440, "", 2048, 13, 23, DirectLabClock.NowMs() - 5000, 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error cancelled"; }), "cancel result written; status=" + h.ReadStatus());
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Cancelled; }), "cancelled phase");
                Check.True(h.Native.Commands.Any(c => c == "cancel " + Session), "native cancel sent");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "native close sent");
                int commandsAfterCancel = h.Native.Commands.Length;
                h.WriteRequestAtomic(BuildRequest(Session, 6, "start", true, LocalIp, PeerIp, 9440, PinB, 2048, 14, 24, DirectLabClock.NowMs(), 0));
                Thread.Sleep(60);
                h.WriteRequestAtomic(BuildRequest(Session, 7, "renew", true, LocalIp, PeerIp, 9440, "", 2048, 15, 25, DirectLabClock.NowMs(), 0));
                Thread.Sleep(60);
                Check.Equal(commandsAfterCancel, h.Native.Commands.Length, "no revival after cancel");
                Check.Equal("error cancelled", StatusResult(h.ReadStatus()), "cancelled status preserved");
                // A retired session id can never be reopened; a fresh session id works.
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 2048, 0, 0, DirectLabClock.NowMs(), 0));
                Thread.Sleep(70);
                Check.Equal(commandsAfterCancel, h.Native.Commands.Length, "retired session id rejected before native");
                h.WriteRequestAtomic(BuildRequest(Session2, 1, "open", false, LocalIp, PeerIp, 9440, "", 2048, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.SessionId == Session2 && s.Phase == DirectLabPhase.AwaitingConfirmation && s.StatusResult == "pending"; }), "fresh session id opens after terminal");
                // A second open while a session is pending is rejected.
                int openCount = h.Native.Commands.Count(c => c.StartsWith("open ", StringComparison.Ordinal));
                h.WriteRequestAtomic(BuildRequest(Session3, 1, "open", false, LocalIp, PeerIp, 9440, "", 2048, 0, 0, DirectLabClock.NowMs(), 0));
                Thread.Sleep(70);
                Check.Equal(openCount, h.Native.Commands.Count(c => c.StartsWith("open ", StringComparison.Ordinal)), "second open while busy rejected");
                Check.Equal(Session2, h.Snapshot.SessionId, "first session remains current");
            }
        }

        private static void BridgeFailClosedTests()
        {
            // Inactivity: no renew within the active heartbeat cancels natively and closes.
            using (BridgeHarness h = new BridgeHarness(new DirectLabTimings { WorkerTickMs = 5, EvidenceIntervalMs = 20, StatusPollMs = 8, ActiveHeartbeatMs = 110, ConfirmTimeoutMs = 5000, StartTimeoutMs = 5000, JoinTimeoutMs = 2500 }))
            {
                StartSend(h, 1024);
                Check.True(h.WaitStatus(delegate(string r) { return r == "error inactivity"; }, 2000), "inactivity result; status=" + h.ReadStatus());
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "inactivity"; }), "inactivity snapshot");
                Check.True(h.Native.Commands.Any(c => c == "cancel " + Session), "inactivity cancels natively");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "inactivity closes natively");
                int count = h.Native.Commands.Length;
                h.WriteRequestAtomic(BuildRequest(Session, 3, "renew", true, LocalIp, PeerIp, 9440, "", 1024, 4, 4, DirectLabClock.NowMs(), 0));
                Thread.Sleep(70);
                Check.Equal(count, h.Native.Commands.Length, "expired session cannot be revived by renew");
            }
            // Renew keeps the session alive past the heartbeat window.
            using (BridgeHarness h = new BridgeHarness(new DirectLabTimings { WorkerTickMs = 5, EvidenceIntervalMs = 20, StatusPollMs = 8, ActiveHeartbeatMs = 160, ConfirmTimeoutMs = 5000, StartTimeoutMs = 5000, JoinTimeoutMs = 2500 }))
            {
                StartSend(h, 1024);
                for (int i = 0; i < 5; i++)
                {
                    Thread.Sleep(60);
                    h.WriteRequestAtomic(BuildRequest(Session, 3 + i, "renew", true, LocalIp, PeerIp, 9440, "", 1024, 3 + i, 3 + i, DirectLabClock.NowMs(), 0));
                }
                Check.True(h.WaitFor(delegate { return StatusSeq(h.ReadStatus()) == 7; }), "renews keep session alive");
                Check.False(h.Snapshot.IsTerminal, "session not terminated while renewing");
                Check.False(h.Native.Commands.Any(c => c == "cancel " + Session), "no cancel while renewing");
            }
            // Route/adapter evidence loss before start: start never reaches native.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "pin");
                h.Evidence.Healthy = false;
                h.Evidence.Reason = "lan_route";
                h.WriteRequestAtomic(BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 1024, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error lan_route"; }), "evidence failure before start; status=" + h.ReadStatus());
                Check.False(h.Native.Commands.Any(c => c.StartsWith("start ", StringComparison.Ordinal)), "no native start when evidence fails");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "opened session closed on refusal");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "lan_route"; }), "error snapshot");
            }
            // Slow evidence sample (>= 500 ms) fails closed before start.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 512, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "pin");
                h.Evidence.DurationMs = 600;
                h.WriteRequestAtomic(BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 512, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error evidence_stale"; }), "slow evidence rejected; status=" + h.ReadStatus());
                Check.False(h.Native.Commands.Any(c => c.StartsWith("start ", StringComparison.Ordinal)), "slow evidence never starts");
            }
            // Route/adapter evidence loss during an active session cancels immediately and never falls back.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSend(h, 1024);
                Check.True(h.Native.Commands.Any(c => c.StartsWith("start ", StringComparison.Ordinal)), "started");
                h.Evidence.Healthy = false;
                h.Evidence.Reason = "lan_route";
                Check.True(h.WaitStatus(delegate(string r) { return r == "error lan_route"; }, 2000), "route loss during transfer; status=" + h.ReadStatus());
                Check.True(h.Native.Commands.Any(c => c == "cancel " + Session), "evidence loss cancels natively");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "evidence loss closes natively");
                Check.Equal(1, h.Native.Commands.Count(c => c.StartsWith("start ", StringComparison.Ordinal)), "no retry or LAN fallback start");
                h.Evidence.Healthy = true;
                Thread.Sleep(80);
                Check.True(h.Snapshot.IsTerminal, "lost evidence cannot be revived by healthy samples");
            }
            // Background/minimized window (diagnostic foreground false) is healthy while route and adapter match.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Evidence.Foreground = false;
                StartSend(h, 1024);
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "start accepted without foreground");
                Check.False(h.Native.Commands.Any(c => c == "cancel " + Session), "foreground loss alone never cancels");
                Check.False(h.Snapshot.IsTerminal, "background session stays active");
            }
        }

        private static void BridgeCancelAndNativeFailureTests()
        {
            // Pending session: supervisor cancel closes and reports error cancelled.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open");
                h.WriteRequestAtomic(BuildRequest(Session, 2, "cancel", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error cancelled"; }), "pending cancel");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Cancelled; }), "cancelled");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "pending cancel closes native session");
                Check.False(h.Native.Commands.Any(c => c.StartsWith("cancel ", StringComparison.Ordinal)), "pending cancel does not call native cancel");
            }
            // Confirmed session: supervisor close releases and reports idle.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", false, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "pin");
                h.WriteRequestAtomic(BuildRequest(Session, 2, "close", false, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "idle"; }), "close reports idle; status=" + h.ReadStatus());
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Closed; }), "closed phase");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "close sent");
            }
            // Native open failure writes error open_failed and retires the session.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Native.FailOpen = true;
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error open_failed"; }), "open failure reported");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "open_failed"; }), "open failure snapshot");
                h.Native.FailOpen = false;
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Thread.Sleep(70);
                Check.Equal(1, h.Native.Commands.Count(c => c.StartsWith("open ", StringComparison.Ordinal)), "failed session id retired");
            }
            // Bad open response (uppercase pin) fails closed.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Native.OpenResponse = "pin " + new string('A', 64);
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error open_failed"; }), "bad pin response rejected");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "bad open closed natively");
            }
            // Native start failure reports error start_failed and closes.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Native.FailStart = true;
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "pin");
                h.WriteRequestAtomic(BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 1024, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error start_failed"; }), "start failure reported; status=" + h.ReadStatus());
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.StatusResult == "error start_failed"; }), "start failure snapshot");
            }
            // Native renew failure cancels and closes.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSend(h, 1024);
                h.Native.FailRenew = true;
                h.WriteRequestAtomic(BuildRequest(Session, 3, "renew", true, LocalIp, PeerIp, 9440, "", 1024, 3, 3, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error renew_failed"; }), "renew failure reported; status=" + h.ReadStatus());
                Check.True(h.Native.Commands.Any(c => c == "cancel " + Session), "renew failure cancels");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "renew failure closes");
            }
            // A renew racing with completion reports the actual verified done status instead of masking it.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSend(h, 1024);
                h.Native.FailRenew = true;
                string artifact = DirectLabGeneratedFile.SendFilePath(h.Paths.AppDataRoot, Session);
                string sha = DirectLabGeneratedFile.ComputeFileSha256(artifact);
                string doneStatus = "done 1024 7000 " + sha + " " + DirectLabText.HexEncodeUtf8("receipt");
                h.Native.SetStatus(doneStatus);
                h.WriteRequestAtomic(BuildRequest(Session, 3, "renew", true, LocalIp, PeerIp, 9440, "", 1024, 3, 3, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == doneStatus; }, 2000), "renew race reports done; status=" + h.ReadStatus());
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Verified && s.Verified; }), "renew race verifies");
            }
            // Verification failure when the native SHA-256 does not match the file on disk.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSend(h, 1024);
                h.Native.SetStatus("done 1024 1000 " + new string('0', 64) + " " + DirectLabText.HexEncodeUtf8("receipt"));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error verification_failed"; }, 2000), "hash mismatch fails verification; status=" + h.ReadStatus());
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && !s.Verified; }), "not verified");
            }
        }

        // ============================ WPF review UI tests ============================

        private static void DirectLabPanelStartupAndConfirmFlow()
        {
            using (TempDir temp = new TempDir("direct-lab-ui-startup"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                FakeDirectNative native = new FakeDirectNative();
                FakeDirectEvidence evidence = new FakeDirectEvidence();
                MainWindow window = OpenLabWindow(paths, native, evidence, FastUiTimings());
                try
                {
                    Check.False(window.DirectLabArmed, "Direct lab is not armed at startup");
                    Check.False(Directory.Exists(paths.AppDataRoot), "startup creates no Direct lab storage");
                    Check.Equal(0, native.Commands.Length, "startup runs no native direct command");
                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "AdvancedPanel").Visibility, "Advanced collapsed at startup");
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    Border panel = Ui<Border>(window, "DirectLabPanel");
                    Check.True(panel.IsVisible, "Direct lab panel visible in Advanced alongside the readiness check");
                    Check.True(Ui<Button>(window, "DirectCheck").IsVisible, "existing Check Wi-Fi Direct remains");
                    Check.Equal("Arm Direct lab", Ui<Button>(window, "DirectLabArmButton").Content as string, "arm button label");
                    Check.Contains("Not armed", Ui<TextBlock>(window, "DirectLabStateText").Text, "startup state text");
                    Check.Equal(Visibility.Collapsed, Ui<Border>(window, "DirectLabConfirmPanel").Visibility, "confirm panel hidden");
                    Check.Equal(Visibility.Collapsed, Ui<Border>(window, "DirectLabOfferPanel").Visibility, "offer panel hidden");
                    Check.Equal(Visibility.Collapsed, Ui<Border>(window, "DirectLabResultPanel").Visibility, "result panel hidden");
                    Check.Equal(Visibility.Collapsed, Ui<Button>(window, "DirectLabCancelButton").Visibility, "cancel hidden");
                    Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "DirectLabEvidenceText").Visibility, "evidence hidden");

                    // A stale request left before arming must never activate anything.
                    string bridgeDir = DirectLabPaths.BridgeDirectory(paths.AppDataRoot);
                    Directory.CreateDirectory(bridgeDir);
                    File.WriteAllText(DirectLabPaths.RequestPath(paths.AppDataRoot),
                        BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs() - 5000, 0), new UTF8Encoding(false));
                    Thread.Sleep(60);
                    Check.Equal(0, native.Commands.Length, "stale pre-arm file does nothing while disarmed");

                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return window.DirectLabArmed && (Ui<Button>(window, "DirectLabArmButton").Content as string) == "Disarm Direct lab"; }, 2000), "clicking Arm arms the lab");
                    Check.Contains("Armed", Ui<TextBlock>(window, "DirectLabStateText").Text, "armed state text");
                    Check.Equal(Visibility.Visible, Ui<TextBlock>(window, "DirectLabEvidenceText").Visibility, "evidence line visible when armed");
                    Thread.Sleep(100);
                    Check.Equal(0, native.Commands.Length, "stale pre-arm request cleared and never executed");
                    Check.False(File.Exists(DirectLabPaths.StatusPath(paths.AppDataRoot)), "no status from stale pre-arm request");

                    // A stale request written after arming is consumed and ignored.
                    File.WriteAllText(DirectLabPaths.RequestPath(paths.AppDataRoot),
                        BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs() - 800, 0), new UTF8Encoding(false));
                    Thread.Sleep(90);
                    Check.Equal(0, native.Commands.Length, "stale post-arm request ignored");
                    Check.False(File.Exists(DirectLabPaths.StatusPath(paths.AppDataRoot)), "no status for ignored request");

                    // Fresh open: pending until the user confirms locally.
                    AtomicFile.WriteAllBytesAtomic(DirectLabPaths.RequestPath(paths.AppDataRoot),
                        new UTF8Encoding(false).GetBytes(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0)));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Visible; }, 2500), "confirm panel appears for fresh open");
                    Check.Equal("pending", StatusResult(File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot))), "status pending before confirmation");
                    string details = Ui<TextBlock>(window, "DirectLabConfirmDetails").Text;
                    Check.Contains(Session, details, "confirmation shows session");
                    Check.Contains("Send direct-test.bin", details, "confirmation shows role and generated file");
                    Check.Contains("1,024 bytes", details, "confirmation shows size");
                    Check.Contains(LocalIp + " \u2192 " + PeerIp + " : 9440", details, "confirmation shows route");
                    Check.Contains(PinA, details, "confirmation shows local pin");
                    Check.Contains("No network settings are changed", details, "confirmation states no network changes");
                    Check.True(Ui<Button>(window, "DirectLabConfirmButton").IsEnabled && Ui<Button>(window, "DirectLabDenyButton").IsEnabled, "confirm and deny enabled");
                    Check.False(Directory.Exists(Path.Combine(paths.AppDataRoot, "direct-files")), "nothing generated before confirmation");

                    Click(Ui<Button>(window, "DirectLabConfirmButton"));
                    Check.True(WaitFor(window, delegate { return StatusResult(File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot))) == "pin " + PinA; }, 2500), "confirm writes pin result");
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Collapsed; }, 1500), "confirm panel hides after confirmation");
                    Check.Contains("Session confirmed", Ui<TextBlock>(window, "DirectLabStateText").Text, "state shows confirmed");
                    Check.Contains(PinA, Ui<TextBlock>(window, "DirectLabStateText").Text, "state preserves pin");
                    Check.True(File.Exists(DirectLabGeneratedFile.SendFilePath(paths.AppDataRoot, Session)), "generated file created on confirmation");

                    // Disarm via the same button.
                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return !window.DirectLabArmed; }, 2000), "clicking Disarm stops the lab");
                    Check.Equal("Arm Direct lab", Ui<Button>(window, "DirectLabArmButton").Content as string, "arm label restored");
                    Check.Contains("Not armed", Ui<TextBlock>(window, "DirectLabStateText").Text, "disarmed state text");
                    Check.Equal(Visibility.Collapsed, Ui<Border>(window, "DirectLabConfirmPanel").Visibility, "confirm panel hidden after disarm");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        private static void DirectLabRoleAndConnectionStateUi()
        {
            using (TempDir temp = new TempDir("direct-lab-ui-role-state"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                FakeDirectNative native = new FakeDirectNative();
                FakeDirectEvidence evidence = new FakeDirectEvidence();
                MainWindow window = OpenLabWindow(paths, native, evidence, FastUiTimings());
                try
                {
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    TextBlock roleText = Ui<TextBlock>(window, "DirectLabSessionRoleText");
                    Check.Equal(Visibility.Collapsed, roleText.Visibility, "role/connection line hidden while disarmed");
                    Check.Equal(Visibility.Collapsed, Ui<Border>(window, "DirectLabConfirmPanel").Visibility, "confirm panel hidden");

                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return window.DirectLabArmed; }, 2000), "armed");
                    Check.Equal(Visibility.Collapsed, roleText.Visibility, "role/connection line hidden before a session");

                    WriteRequest(paths, BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Visible; }, 2500), "confirm panel visible");
                    string details = Ui<TextBlock>(window, "DirectLabConfirmDetails").Text;
                    Check.Contains("Windows sends this file", details, "confirmation states the Windows file role");
                    Check.Contains("not approved yet", details, "confirmation states approval is still pending");
                    Check.Equal(Visibility.Visible, roleText.Visibility, "role/connection line visible with a session");
                    Check.Contains("Session role: Windows sends (send)", roleText.Text, "role line names the session role");
                    Check.Contains("approval required", roleText.Text, "role line says approval is required before start");

                    Click(Ui<Button>(window, "DirectLabConfirmButton"));
                    Check.True(WaitFor(window, delegate { string current = Ui<TextBlock>(window, "DirectLabSessionRoleText").Text; return current.Contains("approved") && current.Contains("waiting for supervisor start"); }, 2500), "role line shows approved and awaiting start");
                    Check.Contains("Approved role: Windows sends", Ui<TextBlock>(window, "DirectLabStateText").Text, "state text repeats approved role");
                    Check.Contains("Session role: Windows sends (send)", roleText.Text, "approved role retained");
                    Check.Contains("approved; waiting for supervisor start", roleText.Text, "connection state distinguishes not yet started");

                    WriteRequest(paths, BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 1024, 1, 1, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return window.DirectLabBridge != null && window.DirectLabBridge.Snapshot.Phase == DirectLabPhase.Starting; }, 2500), "starting phase reached");
                    native.SetStatus("listening");
                    Check.True(WaitFor(window, delegate { return window.DirectLabBridge != null && window.DirectLabBridge.Snapshot.Phase == DirectLabPhase.Listening; }, 2500), "listening phase reached");
                    Check.Contains("approved; listening for the approved peer", roleText.Text, "connection state distinguishes listening");
                    Check.Contains("Approved role: Windows sends", Ui<TextBlock>(window, "DirectLabStateText").Text, "listening state keeps approved role");

                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return !window.DirectLabArmed; }, 2000), "disarmed");
                    Check.Equal(Visibility.Collapsed, roleText.Visibility, "role/connection line hidden after disarm");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        private static void DirectLabOfferAcceptFlow()
        {
            using (TempDir temp = new TempDir("direct-lab-ui-accept"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                FakeDirectNative native = new FakeDirectNative();
                FakeDirectEvidence evidence = new FakeDirectEvidence();
                MainWindow window = OpenLabWindow(paths, native, evidence, FastUiTimings());
                try
                {
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return window.DirectLabArmed; }, 2000), "armed");

                    WriteRequest(paths, BuildRequest(Session, 1, "open", false, LocalIp, PeerIp, 9440, "", 1000, 0, 0, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Visible; }, 2500), "confirm panel");
                    Check.Contains("Receive direct-test.bin", Ui<TextBlock>(window, "DirectLabConfirmDetails").Text, "receive role shown");
                    Click(Ui<Button>(window, "DirectLabConfirmButton"));
                    Check.True(WaitFor(window, delegate { return StatusResult(File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot))) == "pin " + PinA; }, 2500), "pin");
                    Check.True(Directory.Exists(DirectLabGeneratedFile.ReceiveDirectoryPath(paths.AppDataRoot, Session)), "empty received directory created");

                    WriteRequest(paths, BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, PinB, 1000, 1, 1, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return StatusResult(File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot))) == "starting"; }, 2500), "start status");
                    Check.Equal("receive", native.Commands.First(c => c.StartsWith("start ", StringComparison.Ordinal)).Split(' ')[2], "receive start command");

                    native.SetStatus("offer " + OfferNameHex + " 1000");
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabOfferPanel").Visibility == Visibility.Visible; }, 2500), "offer panel appears");
                    Check.Contains("direct-test.bin", Ui<TextBlock>(window, "DirectLabOfferText").Text, "offer text names the file");
                    Check.Contains("1,000", Ui<TextBlock>(window, "DirectLabOfferText").Text, "offer text shows size");
                    Check.Contains("needs your approval", Ui<TextBlock>(window, "DirectLabStateText").Text, "state asks for approval");
                    Check.True(Ui<Button>(window, "DirectLabAcceptButton").IsEnabled && Ui<Button>(window, "DirectLabDeclineButton").IsEnabled, "accept and decline enabled");
                    Check.Equal(Visibility.Visible, Ui<Button>(window, "DirectLabCancelButton").Visibility, "cancel available during offer");
                    Thread.Sleep(140);
                    Check.False(native.Commands.Any(c => c.StartsWith("accept ", StringComparison.Ordinal)), "offer never auto-accepted in the UI");
                    Check.Equal(Visibility.Visible, Ui<Border>(window, "DirectLabOfferPanel").Visibility, "offer remains pending until user decides");

                    Click(Ui<Button>(window, "DirectLabAcceptButton"));
                    Check.True(WaitFor(window, delegate { return native.Commands.Any(c => c == "accept " + Session); }, 2500), "Accept button sends native accept");
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabOfferPanel").Visibility == Visibility.Collapsed; }, 1500), "offer panel hides after accept");

                    native.SetStatus("progress 500 1000");
                    Check.True(WaitFor(window, delegate { return Ui<StackPanel>(window, "DirectLabProgressPanel").Visibility == Visibility.Visible && Math.Abs(Ui<ProgressBar>(window, "DirectLabProgress").Value - 500) < 0.01; }, 2500), "progress panel and bar update");
                    Check.Contains("500 / 1,000 bytes (50%)", Ui<TextBlock>(window, "DirectLabProgressText").Text, "progress text");
                    Check.Contains("Receiving direct-test.bin", Ui<TextBlock>(window, "DirectLabProgressText").Text, "progress direction");

                    byte[] payload = new byte[1000];
                    for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i % 251);
                    string sha;
                    using (SHA256 hasher = SHA256.Create()) sha = DirectLabText.ToLowerHex(hasher.ComputeHash(payload));
                    File.WriteAllBytes(Path.Combine(DirectLabGeneratedFile.ReceiveDirectoryPath(paths.AppDataRoot, Session), "direct-test.bin"), payload);
                    string receipt = "FastShare Direct receipt\nsession=" + Session + "\nsha256=" + sha + "\n";
                    string doneStatus = "done 1000 250000000 " + sha + " " + DirectLabText.HexEncodeUtf8(receipt);
                    native.SetStatus(doneStatus);
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabResultPanel").Visibility == Visibility.Visible; }, 2500), "result panel appears");
                    Check.Equal("Verified", Ui<TextBlock>(window, "DirectLabResultTitle").Text, "verified title");
                    Check.Contains(sha, Ui<TextBlock>(window, "DirectLabResultDetail").Text, "detail shows sha");
                    Check.Contains("0.250 s", Ui<TextBlock>(window, "DirectLabResultDetail").Text, "detail shows elapsed");
                    Check.Equal(receipt, Ui<TextBox>(window, "DirectLabReceiptBox").Text, "receipt shown verbatim");
                    Check.Equal(Visibility.Visible, Ui<TextBox>(window, "DirectLabReceiptBox").Visibility, "receipt visible");
                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "DirectLabProgressPanel").Visibility, "progress hidden at terminal");
                    Check.Equal(Visibility.Collapsed, Ui<Button>(window, "DirectLabCancelButton").Visibility, "cancel hidden at terminal");
                    Check.Contains("Verified", Ui<TextBlock>(window, "DirectLabStateText").Text, "state shows verified");
                    Check.Equal(doneStatus, StatusResult(File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot))), "done status written");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        private static void DirectLabDeclineCancelAndEvidenceFlow()
        {
            using (TempDir temp = new TempDir("direct-lab-ui-decline-cancel"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                FakeDirectNative native = new FakeDirectNative();
                FakeDirectEvidence evidence = new FakeDirectEvidence();
                MainWindow window = OpenLabWindow(paths, native, evidence, FastUiTimings());
                try
                {
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return window.DirectLabArmed; }, 2000), "armed");

                    // 1. Unhealthy evidence (LAN route) blocks start before any native start; UI shows Not verified.
                    evidence.Healthy = false;
                    evidence.Reason = "lan_route";
                    WriteRequest(paths, BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 512, 0, 0, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Visible; }, 2500), "confirm panel");
                    Click(Ui<Button>(window, "DirectLabConfirmButton"));
                    Check.True(WaitFor(window, delegate { return StatusResult(File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot))) == "pin " + PinA; }, 2500), "pin");
                    WriteRequest(paths, BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 512, 1, 1, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabResultPanel").Visibility == Visibility.Visible; }, 2500), "result panel for evidence failure");
                    Check.Equal("Not verified", Ui<TextBlock>(window, "DirectLabResultTitle").Text, "evidence failure title");
                    Check.Contains("error lan_route", Ui<TextBlock>(window, "DirectLabResultDetail").Text, "evidence failure detail");
                    Check.Contains("Stopped", Ui<TextBlock>(window, "DirectLabStateText").Text, "state shows stopped");
                    Check.False(native.Commands.Any(c => c.StartsWith("start ", StringComparison.Ordinal)), "no native start with LAN route evidence");
                    Check.Equal(Visibility.Collapsed, Ui<TextBox>(window, "DirectLabReceiptBox").Visibility, "no receipt for failure");

                    // 2. Receive offer declined by the user.
                    evidence.Healthy = true;
                    WriteRequest(paths, BuildRequest(Session2, 1, "open", false, LocalIp, PeerIp, 9440, "", 300, 0, 0, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Visible && Ui<TextBlock>(window, "DirectLabConfirmDetails").Text.Contains(Session2); }, 2500), "second session confirm panel");
                    Click(Ui<Button>(window, "DirectLabConfirmButton"));
                    Check.True(WaitFor(window, delegate { return StatusResult(File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot))) == "pin " + PinA && File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot)).Contains(Session2); }, 2500), "second pin");
                    WriteRequest(paths, BuildRequest(Session2, 2, "start", false, LocalIp, PeerIp, 9440, PinB, 300, 1, 1, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return native.Commands.Any(c => c.StartsWith("start " + Session2 + " ", StringComparison.Ordinal)); }, 2500), "second start");
                    native.SetStatus("offer " + OfferNameHex + " 300");
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabOfferPanel").Visibility == Visibility.Visible; }, 2500), "second offer panel");
                    Click(Ui<Button>(window, "DirectLabDeclineButton"));
                    Check.True(WaitFor(window, delegate { return native.Commands.Any(c => c == "decline " + Session2); }, 2500), "Decline button sends native decline");
                    Check.True(WaitFor(window, delegate { return Ui<TextBlock>(window, "DirectLabResultTitle").Text == "Declined" && Ui<Border>(window, "DirectLabResultPanel").Visibility == Visibility.Visible; }, 2500), "declined result shown");
                    Check.Contains("error declined", Ui<TextBlock>(window, "DirectLabResultDetail").Text, "declined detail");
                    Check.False(native.Commands.Any(c => c.StartsWith("accept ", StringComparison.Ordinal)), "declined offer never accepted");

                    // 3. Active session cancelled from the UI Cancel test button.
                    WriteRequest(paths, BuildRequest(Session3, 1, "open", false, LocalIp, PeerIp, 9440, "", 300, 0, 0, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Visible && Ui<TextBlock>(window, "DirectLabConfirmDetails").Text.Contains(Session3); }, 2500), "third confirm panel");
                    Click(Ui<Button>(window, "DirectLabConfirmButton"));
                    Check.True(WaitFor(window, delegate { return File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot)).Contains(Session3) && StatusResult(File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot))) == "pin " + PinA; }, 2500), "third pin");
                    native.SetStatus("starting");
                    WriteRequest(paths, BuildRequest(Session3, 2, "start", false, LocalIp, PeerIp, 9440, PinB, 300, 1, 1, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return native.Commands.Any(c => c.StartsWith("start " + Session3 + " ", StringComparison.Ordinal)); }, 2500), "third start");
                    Check.True(WaitFor(window, delegate { return Ui<Button>(window, "DirectLabCancelButton").Visibility == Visibility.Visible; }, 1500), "cancel button visible while active");
                    Click(Ui<Button>(window, "DirectLabCancelButton"));
                    Check.True(WaitFor(window, delegate { return native.Commands.Any(c => c == "cancel " + Session3); }, 2500), "Cancel test sends native cancel");
                    Check.True(WaitFor(window, delegate { return Ui<TextBlock>(window, "DirectLabResultTitle").Text == "Cancelled"; }, 2500), "cancelled result shown");
                    Check.Contains("error user_cancelled", Ui<TextBlock>(window, "DirectLabResultDetail").Text, "cancelled detail");
                    Check.True(native.Commands.Any(c => c == "close " + Session3), "Cancel test closes native session");
                    Check.Equal("error user_cancelled", StatusResult(File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot))), "cancel status written");
                    Check.Equal(Visibility.Collapsed, Ui<Button>(window, "DirectLabCancelButton").Visibility, "cancel hidden after terminal");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        // ============================ Terminal close and optional timing ============================

        private static void TimingProtocolTests()
        {
            string command, error;
            Check.True(DirectLabCommands.TryTiming(Session, out command, out error), "timing builds: " + error);
            Check.Equal("timing " + Session, command, "timing grammar");
            Check.False(DirectLabCommands.TryTiming(Session.ToUpperInvariant(), out command, out error), "uppercase session rejected for timing");
            Check.False(DirectLabCommands.TryTiming("timing " + Session, out command, out error), "injected verb rejected for timing");

            DirectLabTiming timing;
            Check.True(DirectLabTimingParser.TryParse("timing 1 2", out timing, out error), "minimal timing: " + error);
            Check.Equal(1L, timing.PayloadNs, "payload ns");
            Check.Equal(2L, timing.VerifiedNs, "verified ns");
            Check.True(DirectLabTimingParser.TryParse("timing 50000000 100000000", out timing, out error), "receiver timing: " + error);
            Check.True(timing.IsValidFor(250000000), "timing within overall is valid");
            Check.True(timing.IsValidFor(100000000), "timing equal to overall is valid");
            Check.False(timing.IsValidFor(99999999), "timing beyond overall is invalid");
            Check.False(timing.IsValidFor(0), "zero overall makes timing invalid");
            DirectLabTiming reversed = new DirectLabTiming { PayloadNs = 200, VerifiedNs = 100 };
            Check.False(reversed.IsValidFor(500), "payload after verification is invalid");
            DirectLabTiming zeroPayload = new DirectLabTiming { PayloadNs = 0, VerifiedNs = 100 };
            Check.False(zeroPayload.IsValidFor(500), "zero payload interval is invalid");
            DirectLabTiming zeroVerified = new DirectLabTiming { PayloadNs = 100, VerifiedNs = 0 };
            Check.False(zeroVerified.IsValidFor(500), "zero verified interval is invalid");

            string[] bad = new string[]
            {
                null, "", " ", "timing", "timing 1", "timing 1 2 3", "timing 0 2", "timing 1 0", "timing -1 2", "timing 1 -2",
                "timing 01 2", "timing 1 02", "timing 1.0 2", "timing 1e3 2", "TIMING 1 2", "Timing 1 2",
                " timing 1 2", "timing 1 2 ", "timing  1 2", "timing 1  2", "error invalid", "error unsupported",
                "timing a b", "timing 9223372036854775808 9223372036854775808", "timing 1 2" + new string(' ', 130)
            };
            foreach (string candidate in bad)
            {
                Check.False(DirectLabTimingParser.TryParse(candidate, out timing, out error), "bad timing accepted: " + (candidate ?? "<null>"));
                Check.True(!string.IsNullOrEmpty(error), "bad timing has error");
            }

            Check.True(Math.Abs(DirectLabTiming.DecimalMegabytesPerSecond(1000000, 1000000000L) - 1.0) < 1e-12, "1 MB in 1 s = 1.000 MB/s (decimal)");
            Check.True(Math.Abs(DirectLabTiming.DecimalMegabytesPerSecond(1000, 50000000L) - 0.02) < 1e-12, "1000 bytes in 50 ms = 0.020 MB/s");
            Check.True(Math.Abs(DirectLabTiming.DecimalMegabytesPerSecond(1000, 100000000L) - 0.01) < 1e-12, "1000 bytes in 100 ms = 0.010 MB/s");
            Check.True(Math.Abs(DirectLabTiming.DecimalMegabytesPerSecond(10000000, 2000000000L) - 5.0) < 1e-12, "10 MB in 2 s = 5.000 MB/s");
            Check.Equal(0.0, DirectLabTiming.DecimalMegabytesPerSecond(0, 1000), "zero bytes gives zero rate");
            Check.Equal(0.0, DirectLabTiming.DecimalMegabytesPerSecond(1000, 0), "zero interval gives zero rate");
            Check.Equal("0.020", DirectLabTiming.FormatMegabytesPerSecond(0.02), "rate formatting");
            Check.Equal("50.000", DirectLabTiming.FormatMilliseconds(50000000L), "payload interval formatting");
            Check.Equal("100.000", DirectLabTiming.FormatMilliseconds(100000000L), "verified interval formatting");
        }

        private static void BridgeTerminalCloseTests()
        {
            // Prior successful close: terminal transition closes natively; terminal close acks exact ok
            // without a second native close (one-shot native contract answers "error session").
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Native.OneShotClose = true;
                string sha, receipt, doneStatus;
                SendToVerified(h, 2048, out sha, out receipt, out doneStatus, null);
                Check.True(h.Snapshot.NativeClosed, "terminal transition verified native close");
                Check.Equal(1, h.Native.CloseCalls, "one native close at terminal transition");
                Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "done status written before close");

                h.WriteRequestAtomic(BuildRequest(Session, 3, "close", true, LocalIp, PeerIp, 9440, "", 2048, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "ok"; }), "terminal close ack ok; status=" + h.ReadStatus());
                Check.Equal("{\"session\":\"" + Session + "\",\"seq\":3,\"result\":\"ok\"}", h.ReadStatus(), "close response is exact ok");
                Check.Equal(1, h.Native.CloseCalls, "prior verified close reused (no second native close)");
                DirectLabSnapshot acked = h.Snapshot;
                Check.Equal(DirectLabPhase.Verified, acked.Phase, "phase stays verified");
                Check.True(acked.Verified && acked.NativeClosed && acked.NativeCloseError == null, "verified and verified-close retained");
                Check.Equal(receipt, acked.ReceiptText, "receipt retained after close ack");
                Check.Equal(sha, acked.Sha256, "sha retained after close ack");
                Check.Equal(2048L, acked.ResultBytes, "bytes retained after close ack");
                Check.Equal(250000000L, acked.ElapsedNs, "elapsed retained after close ack");
                Check.Equal("ok", acked.StatusResult, "snapshot result is ok");

                // Same or older seq never rewrites status.
                h.WriteRequestAtomic(BuildRequest(Session, 3, "close", true, LocalIp, PeerIp, 9440, "", 2048, 1, 1, DirectLabClock.NowMs(), 0));
                Thread.Sleep(60);
                Check.Equal(3L, StatusSeq(h.ReadStatus()), "same seq close ignored");
                h.WriteRequestAtomic(BuildRequest(Session, 2, "close", true, LocalIp, PeerIp, 9440, "", 2048, 1, 1, DirectLabClock.NowMs(), 0));
                Thread.Sleep(60);
                Check.Equal(3L, StatusSeq(h.ReadStatus()), "older seq close ignored");
                Check.Equal("ok", StatusResult(h.ReadStatus()), "status unchanged for non-newer close");

                // Matching session, immutable fields and pin are required.
                string[] mismatched = new string[]
                {
                    BuildRequest(Session2, 9, "close", true, LocalIp, PeerIp, 9440, "", 2048, 1, 1, DirectLabClock.NowMs(), 0),
                    BuildRequest(Session, 9, "close", false, LocalIp, PeerIp, 9440, "", 2048, 1, 1, DirectLabClock.NowMs(), 0),
                    BuildRequest(Session, 9, "close", true, LocalIp, PeerIp, 9440, "", 2047, 1, 1, DirectLabClock.NowMs(), 0),
                    BuildRequest(Session, 9, "close", true, LocalIp, "192.168.49.2", 9440, "", 2048, 1, 1, DirectLabClock.NowMs(), 0),
                    BuildRequest(Session, 9, "close", true, LocalIp, PeerIp, 9440, PinA, 2048, 1, 1, DirectLabClock.NowMs(), 0)
                };
                foreach (string candidate in mismatched)
                {
                    h.WriteRequestAtomic(candidate);
                    Thread.Sleep(45);
                }
                Check.Equal(3L, StatusSeq(h.ReadStatus()), "mismatched close never acknowledged");
                Check.Equal("ok", StatusResult(h.ReadStatus()), "status unchanged after mismatched close");
                Check.Equal(1, h.Native.CloseCalls, "no native close for mismatched close");

                // Another strictly newer matching close is acknowledged ok using the prior verified close.
                h.WriteRequestAtomic(BuildRequest(Session, 4, "close", true, LocalIp, PeerIp, 9440, PinB, 2048, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return StatusSeq(h.ReadStatus()) == 4 && r == "ok"; }), "second terminal close ok");
                Check.Equal(1, h.Native.CloseCalls, "still no second native close");
                Check.True(h.Snapshot.Verified && h.Snapshot.ReceiptText == receipt, "verified retained after repeated close");
            }

            // Failed native close at terminal transition is not swallowed: terminal close surfaces
            // error close_failed (never ok), retries natively, and acknowledges ok only after "ok".
            using (BridgeHarness h = new BridgeHarness())
            {
                string sha, receipt, doneStatus;
                SendToVerified(h, 1024, out sha, out receipt, out doneStatus, "error busy");
                DirectLabSnapshot verified = h.Snapshot;
                Check.False(verified.NativeClosed, "failed close is not verified");
                Check.Equal("error busy", verified.NativeCloseError, "native close failure recorded");
                Check.True(verified.Verified && verified.ReceiptText == receipt, "verified retained despite close failure");
                Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "done result still reported");
                Check.Equal(1, h.Native.CloseCalls, "close attempted once at terminal transition");

                h.WriteRequestAtomic(BuildRequest(Session, 3, "close", true, LocalIp, PeerIp, 9440, "", 1024, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error close_failed"; }), "close failure surfaced; status=" + h.ReadStatus());
                Check.Equal(3L, StatusSeq(h.ReadStatus()), "close failure uses the close seq");
                Check.Equal(2, h.Native.CloseCalls, "native close retried");
                DirectLabSnapshot failed = h.Snapshot;
                Check.False(failed.NativeClosed, "still not verified closed");
                Check.Equal("error busy", failed.NativeCloseError, "native close error kept");
                Check.True(failed.Verified && failed.ReceiptText == receipt, "verified retained after close failure");

                h.Native.CloseError = null;
                h.Native.OneShotClose = true;
                h.WriteRequestAtomic(BuildRequest(Session, 4, "close", true, LocalIp, PeerIp, 9440, "", 1024, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "ok"; }), "close retry ok; status=" + h.ReadStatus());
                Check.Equal("{\"session\":\"" + Session + "\",\"seq\":4,\"result\":\"ok\"}", h.ReadStatus(), "exact ok after retry");
                Check.Equal(3, h.Native.CloseCalls, "native close verified on retry");
                DirectLabSnapshot acked = h.Snapshot;
                Check.True(acked.NativeClosed && acked.NativeCloseError == null, "verified close recorded, error cleared");
                Check.True(acked.Verified && acked.ReceiptText == receipt, "verified retained after retry close");

                h.WriteRequestAtomic(BuildRequest(Session, 5, "close", true, LocalIp, PeerIp, 9440, "", 1024, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return StatusSeq(h.ReadStatus()) == 5 && r == "ok"; }), "close after verified retry ok");
                Check.Equal(3, h.Native.CloseCalls, "no extra native close after verified retry");
            }

            // Terminal error session: close ack ok keeps the error phase and reason.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Native.OneShotClose = true;
                StartSend(h, 1024);
                h.Native.SetStatus("error failed");
                Check.True(h.WaitStatus(delegate(string r) { return r == "error failed"; }), "error status");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.NativeClosed; }), "error terminal closed natively");
                h.WriteRequestAtomic(BuildRequest(Session, 3, "close", true, LocalIp, PeerIp, 9440, "", 1024, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "ok"; }), "error session terminal close ok");
                DirectLabSnapshot acked = h.Snapshot;
                Check.Equal(DirectLabPhase.Error, acked.Phase, "phase stays error");
                Check.Equal("failed", acked.ErrorDetail, "error detail retained");
                Check.True(acked.NativeClosed && !acked.Verified, "closed and not verified");
                Check.Equal(1, h.Native.CloseCalls, "prior close reused for error session");
                Check.Equal("{\"session\":\"" + Session + "\",\"seq\":3,\"result\":\"ok\"}", h.ReadStatus(), "exact ok for error session");
            }

            // Close before any terminal result is unchanged: it reports idle and closes natively.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", false, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open for non-terminal close");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "pin for non-terminal close");
                h.WriteRequestAtomic(BuildRequest(Session, 2, "close", false, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "idle"; }), "non-terminal close reports idle");
                Check.True(h.Snapshot.NativeClosed, "non-terminal close verified native close");
            }
        }

        private static void BridgeReceiverTimingTests()
        {
            // Receiver: timing queried after independent verification and before close; stats retained after ok ack.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Native.TimingResponse = "timing 50000000 100000000";
                string sha, receipt, doneStatus;
                ReceiveToVerified(h, 1000, 250000000L, out sha, out receipt, out doneStatus);
                DirectLabSnapshot snap = h.Snapshot;
                Check.True(snap.Verified && snap.TimingAvailable, "verified with timing");
                Check.Equal(50000000L, snap.TimingPayloadNs, "payload interval ns");
                Check.Equal(100000000L, snap.TimingVerifiedNs, "verification interval ns");
                Check.True(Math.Abs(snap.TimingPayloadMBps - 0.02) < 1e-12, "payload decimal MB/s: " + snap.TimingPayloadMBps.ToString("R", CultureInfo.InvariantCulture));
                Check.True(Math.Abs(snap.TimingVerifiedMBps - 0.01) < 1e-12, "verification decimal MB/s: " + snap.TimingVerifiedMBps.ToString("R", CultureInfo.InvariantCulture));
                Check.Equal(receipt, snap.ReceiptText, "receipt retained with timing");
                string[] commands = h.Native.Commands;
                int timingIndex = Array.IndexOf(commands, "timing " + Session);
                int closeIndex = Array.IndexOf(commands, "close " + Session);
                Check.True(timingIndex >= 0, "timing command sent for receiver");
                Check.True(closeIndex > timingIndex, "timing queried before close");
                Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "file status stays the done status (timing is not IPC)");
                Check.Equal(1, h.Native.CloseCalls, "close once after timing");

                h.WriteRequestAtomic(BuildRequest(Session, 3, "close", false, LocalIp, PeerIp, 9440, "", 1000, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "ok"; }), "close ack ok after timing; status=" + h.ReadStatus());
                Check.Equal("{\"session\":\"" + Session + "\",\"seq\":3,\"result\":\"ok\"}", h.ReadStatus(), "close response stays exact ok");
                DirectLabSnapshot after = h.Snapshot;
                Check.Equal(DirectLabPhase.Verified, after.Phase, "phase stays verified after close");
                Check.True(after.Verified && after.NativeClosed && after.TimingAvailable, "verified, closed and timing retained after close");
                Check.Equal(50000000L, after.TimingPayloadNs, "payload ns retained after close");
                Check.Equal(100000000L, after.TimingVerifiedNs, "verified ns retained after close");
                Check.True(Math.Abs(after.TimingPayloadMBps - 0.02) < 1e-12 && Math.Abs(after.TimingVerifiedMBps - 0.01) < 1e-12, "rates retained after close");
                Check.Equal(receipt, after.ReceiptText, "receipt retained after close");
            }

            // Old DLL / absent / error / invalid timing: verified unchanged, no timing, no failure.
            string[] absentTiming = new string[]
            {
                null, "error invalid", "error unsupported", "", "timing 50000000 300000000", "timing 200000000 100000000",
                "timing 0 100000000", "timing 50000000 0", "timing 50000000", "timing 50000000 100000000 extra",
                "timing 050000000 100000000", "timing -1 100000000", "error busy"
            };
            foreach (string response in absentTiming)
            {
                using (BridgeHarness h = new BridgeHarness())
                {
                    h.Native.TimingResponse = response;
                    string sha, receipt, doneStatus;
                    ReceiveToVerified(h, 500, 250000000L, out sha, out receipt, out doneStatus);
                    DirectLabSnapshot snap = h.Snapshot;
                    Check.True(snap.Verified, "verified kept with absent/invalid timing: " + (response ?? "<null>"));
                    Check.False(snap.TimingAvailable, "no timing for absent/invalid reply: " + (response ?? "<null>"));
                    Check.Equal(0L, snap.TimingPayloadNs, "no payload interval");
                    Check.Equal(0L, snap.TimingVerifiedNs, "no verified interval");
                    Check.Equal(0.0, snap.TimingPayloadMBps, "no payload rate");
                    Check.Equal(0.0, snap.TimingVerifiedMBps, "no verified rate");
                    Check.Equal(receipt, snap.ReceiptText, "receipt unchanged");
                    Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "done status unchanged");
                    Check.True(snap.NativeClosed, "close still verified");
                    Check.Equal(1, h.Native.CloseCalls, "close once");
                    Check.True(h.Native.Commands.Contains("timing " + Session), "timing was attempted");
                }
            }
            // Overall elapsed 0 cannot validate any positive timing interval.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Native.TimingResponse = "timing 1000 2000";
                string sha, receipt, doneStatus;
                ReceiveToVerified(h, 200, 0L, out sha, out receipt, out doneStatus);
                Check.True(h.Snapshot.Verified, "verified with zero overall elapsed");
                Check.False(h.Snapshot.TimingAvailable, "positive timing cannot fit zero overall elapsed");
                Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "done status unchanged");
            }
            // Sender never queries timing, even when the DLL would answer.
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Native.TimingResponse = "timing 1000 2000";
                StartSend(h, 1024);
                string sha = DirectLabGeneratedFile.ComputeFileSha256(DirectLabGeneratedFile.SendFilePath(h.Paths.AppDataRoot, Session));
                string doneStatus = "done 1024 250000000 " + sha + " " + DirectLabText.HexEncodeUtf8("receipt");
                h.Native.SetStatus(doneStatus);
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Verified && s.Verified; }), "sender verified");
                Check.False(h.Snapshot.TimingAvailable, "sender has no timing");
                Check.False(h.Native.Commands.Any(c => c.StartsWith("timing ", StringComparison.Ordinal)), "timing never queried for sender");
            }
        }

        private static void DirectLabTimingUiFlow()
        {
            using (TempDir temp = new TempDir("direct-lab-ui-timing"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                FakeDirectNative native = new FakeDirectNative();
                FakeDirectEvidence evidence = new FakeDirectEvidence();
                MainWindow window = OpenLabWindow(paths, native, evidence, FastUiTimings());
                try
                {
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return window.DirectLabArmed; }, 2000), "armed");

                    // Receiver with timing support: decimal MB/s for both intervals, clearly short-test only.
                    native.TimingResponse = "timing 50000000 100000000";
                    string receipt = "FastShare Direct receipt\nshort test\n";
                    string sha = UiReceiveToVerified(window, paths, native, Session, receipt, 250000000L);
                    TextBlock timing = Ui<TextBlock>(window, "DirectLabTimingText");
                    Check.Equal(Visibility.Visible, timing.Visibility, "timing shown for receiver");
                    Check.Contains("Short test", timing.Text, "short-test label");
                    Check.Contains("approval to durable write", timing.Text, "payload boundary");
                    Check.Contains("0.020 MB/s", timing.Text, "payload decimal MB/s shown");
                    Check.Contains("0.010 MB/s", timing.Text, "verification decimal MB/s shown");
                    Check.Contains("50.000 ms", timing.Text, "payload interval shown");
                    Check.Contains("100.000 ms", timing.Text, "verification interval shown");
                    Check.Contains("Sustained speed remains unmeasured", timing.Text, "short test scope");
                    int timingIndex = Array.IndexOf(native.Commands, "timing " + Session);
                    int closeIndex = Array.IndexOf(native.Commands, "close " + Session);
                    Check.True(timingIndex >= 0 && closeIndex > timingIndex, "UI timing query happens before native close");

                    // Terminal close acknowledges exact ok in IPC while UI keeps verified result, receipt and timing.
                    WriteRequest(paths, BuildRequest(Session, 3, "close", false, LocalIp, PeerIp, 9440, "", 1000, 1, 1, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return StatusResult(SafeRead(DirectLabPaths.StatusPath(paths.AppDataRoot))) == "ok"; }, 2500), "close ack ok");
                    Check.Equal("{\"session\":\"" + Session + "\",\"seq\":3,\"result\":\"ok\"}", SafeRead(DirectLabPaths.StatusPath(paths.AppDataRoot)), "close response exact ok");
                    Check.True(WaitFor(window, delegate { return Ui<TextBlock>(window, "DirectLabResultTitle").Text == "Verified" && Ui<TextBlock>(window, "DirectLabTimingText").Visibility == Visibility.Visible && window.DirectLabBridge.Snapshot.NativeClosed; }, 1500), "UI retains verified and timing after close");
                    Check.Equal(Visibility.Visible, Ui<Border>(window, "DirectLabResultPanel").Visibility, "result panel still visible after close");
                    Check.Equal(receipt, Ui<TextBox>(window, "DirectLabReceiptBox").Text, "receipt retained after close");
                    Check.Contains(sha, Ui<TextBlock>(window, "DirectLabResultDetail").Text, "verified sha retained after close");
                    Check.Contains("0.020 MB/s", Ui<TextBlock>(window, "DirectLabTimingText").Text, "payload rate retained after close");
                    Check.Contains("0.010 MB/s", Ui<TextBlock>(window, "DirectLabTimingText").Text, "verification rate retained after close");
                    Check.Contains("Verified", Ui<TextBlock>(window, "DirectLabStateText").Text, "verified state retained after close");
                    DirectLabSnapshot snap = window.DirectLabBridge.Snapshot;
                    Check.True(snap.Verified && snap.TimingAvailable && snap.NativeClosed, "snapshot retains verified, timing and closed");
                    Check.Equal("ok", snap.StatusResult, "snapshot status is ok");
                    Check.Equal(50000000L, snap.TimingPayloadNs, "snapshot payload ns retained");
                    Check.Equal(100000000L, snap.TimingVerifiedNs, "snapshot verified ns retained");

                    // Old DLL (timing answers "error invalid"): verified unchanged, no timing shown.
                    native.TimingResponse = null;
                    string receipt2 = "FastShare Direct receipt\nold dll\n";
                    string sha2 = UiReceiveToVerified(window, paths, native, Session2, receipt2, 250000000L);
                    Check.Equal("Verified", Ui<TextBlock>(window, "DirectLabResultTitle").Text, "old DLL still verified");
                    Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "DirectLabTimingText").Visibility, "no timing shown for old DLL");
                    Check.Equal(receipt2, Ui<TextBox>(window, "DirectLabReceiptBox").Text, "old DLL receipt retained");
                    Check.Contains(sha2, Ui<TextBlock>(window, "DirectLabResultDetail").Text, "old DLL sha retained");
                    DirectLabSnapshot oldSnap = window.DirectLabBridge.Snapshot;
                    Check.True(oldSnap.Verified && !oldSnap.TimingAvailable, "old DLL verified without timing");
                    Check.Contains("timing " + Session2, string.Join(" | ", native.Commands), "timing was attempted for old DLL");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        // ============================ Worker heartbeat and background operation ============================

        private static void WorkerHeartbeatFormatTests()
        {
            string root = Path.Combine(Path.GetTempPath(), "FastShare-heartbeat-path");
            Check.Equal(Path.Combine(root, "direct-bridge", "worker.json"), DirectLabPaths.WorkerPath(root), "worker path is fixed under app data");
            Check.Equal("worker.json", DirectLabPaths.WorkerFileName, "fixed worker filename");
            long tick = 987654321012L;
            byte[] payload = DirectLabWorkerHeartbeat.BuildPayload(4242, 7, tick);
            string text = Encoding.UTF8.GetString(payload);
            Check.Equal("{\"version\":1,\"pid\":4242,\"seq\":7,\"tick_ms\":987654321012,\"armed\":true}", text, "exact compact JSON key order and values");
            Check.Equal((byte)'{', payload[0], "first byte is { with no UTF-8 BOM");
            Check.Equal(text.Length, payload.Length, "ASCII payload length matches byte count");
            Check.Equal(0x7D, (int)payload[payload.Length - 1], "payload ends with } and no newline");
            DirectLabWorkerHeartbeatRecord record;
            string error;
            Check.True(DirectLabWorkerHeartbeat.TryValidate(payload, tick, out record, out error), "fresh at the same GetTickCount64 tick: " + error);
            Check.Equal(1, record.Version, "version parsed");
            Check.Equal(4242, record.Pid, "pid parsed");
            Check.Equal(7L, record.Seq, "seq parsed");
            Check.Equal(tick, record.TickMs, "tick_ms parsed");
            Check.True(record.Armed, "armed parsed");
            Check.True(DirectLabWorkerHeartbeat.TryValidate(payload, tick + 499, out record, out error), "age 499 ms is fresh");
            Check.True(DirectLabWorkerHeartbeat.IsFresh(tick, tick + 499), "freshness helper at 499 ms");
            Check.False(DirectLabWorkerHeartbeat.TryValidate(payload, tick + 500, out record, out error), "age 500 ms is stale");
            Check.Equal("stale_heartbeat", error, "stale error code");
            Check.False(DirectLabWorkerHeartbeat.IsFresh(tick, tick + 500), "freshness helper at 500 ms");
            Check.False(DirectLabWorkerHeartbeat.TryValidate(payload, tick - 1, out record, out error), "future tick is rejected");
            Check.Equal("future_tick", error, "future error code");

            // Saved stale copy proof: a heartbeat that claims armed:true is rejected once its tick is 500 ms old.
            Check.False(DirectLabWorkerHeartbeat.TryValidate(payload, tick + 60000, out record, out error), "saved armed copy is stale later");
            Check.Equal("stale_heartbeat", error, "saved copy stale code");

            byte[] bom = new byte[payload.Length + 3];
            bom[0] = 0xEF; bom[1] = 0xBB; bom[2] = 0xBF;
            Buffer.BlockCopy(payload, 0, bom, 3, payload.Length);
            Check.False(DirectLabWorkerHeartbeat.TryValidate(bom, tick, out record, out error), "UTF-8 BOM rejected");
            Check.Equal("bom_not_allowed", error, "BOM error code");

            string[] bad = new string[]
            {
                "",
                " " + text,
                text + " ",
                text + "\n",
                text + "\r\n",
                text.Replace("\"version\":1", "\"version\":2"),
                text.Replace("\"version\":1", "\"version\":1.0"),
                text.Replace("\"armed\":true", "\"armed\":false"),
                text.Replace("\"armed\":true", "\"armed\":1"),
                text.Replace("\"pid\":4242", "\"pid\":0"),
                text.Replace("\"pid\":4242", "\"pid\":-1"),
                text.Replace("\"pid\":4242", "\"pid\":2147483648"),
                text.Replace("\"seq\":7", "\"seq\":0"),
                text.Replace("\"seq\":7", "\"seq\":-7"),
                text.Replace("\"seq\":7", "\"seq\":07"),
                text.Replace("\"seq\":7", "\"seq\":7,\"seq\":7"),
                text.Replace("\"tick_ms\":987654321012", "\"tick_ms\":-1"),
                text.Replace("\"tick_ms\":987654321012", "\"tick_ms\":0987654321012"),
                text.Replace(",\"armed\":true", ""),
                text.Replace("}", ",\"extra\":1}"),
                text.Replace("\"version\":1,", ""),
                text.Replace("\"armed\":true", "\"armed\":true,\"session\":\"x\""),
                "{\"version\":1,\"pid\":4242,\"seq\":7,\"armed\":true,\"tick_ms\":987654321012}",
                text.Replace("987654321012", "987654321012.0"),
                text.Replace("987654321012", "9.8e11")
            };
            foreach (string candidate in bad)
            {
                byte[] bytes = new UTF8Encoding(false).GetBytes(candidate);
                Check.False(DirectLabWorkerHeartbeat.TryValidate(bytes, tick, out record, out error), "bad heartbeat accepted: " + candidate);
                Check.True(!string.IsNullOrEmpty(error), "bad heartbeat has an error code");
                Check.True(record == null, "bad heartbeat returns no record");
            }
            Check.False(DirectLabWorkerHeartbeat.TryValidate(new byte[] { 0x7B, 0xFF, 0x7D }, tick, out record, out error), "invalid UTF-8 rejected");
            Check.Equal("invalid_utf8", error, "invalid UTF-8 error");
            Check.False(DirectLabWorkerHeartbeat.TryValidate(null, tick, out record, out error), "null rejected");
            Check.False(DirectLabWorkerHeartbeat.TryValidate(new byte[5000], tick, out record, out error), "oversize rejected");
        }

        private static void BridgeWorkerHeartbeatLifecycleTests()
        {
            using (BridgeHarness h = new BridgeHarness(new DirectLabTimings { WorkerTickMs = 5, EvidenceIntervalMs = 20, StatusPollMs = 8, ConfirmTimeoutMs = 5000, StartTimeoutMs = 5000, CancelGraceMs = 120, JoinTimeoutMs = 2500, ActiveHeartbeatMs = 5000 }))
            {
                string workerPath = DirectLabPaths.WorkerPath(h.Paths.AppDataRoot);
                Check.Equal(Path.Combine(h.Paths.AppDataRoot, "direct-bridge", "worker.json"), workerPath, "fixed app-private worker path");
                Check.False(File.Exists(workerPath), "no worker heartbeat before arm");
                Stopwatch armWatch = Stopwatch.StartNew();
                h.Arm();
                DirectLabWorkerHeartbeatRecord first = null;
                Check.True(h.WaitFor(delegate { first = ReadValidHeartbeatOrNull(workerPath); return first != null; }, 500), "fresh heartbeat appears within 500 ms of arm");
                armWatch.Stop();
                Check.True(armWatch.ElapsedMilliseconds < 500, "first heartbeat fresh under 500 ms; took " + armWatch.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture) + " ms");
                int pid = Process.GetCurrentProcess().Id;
                Check.Equal(1, first.Version, "version 1");
                Check.Equal(pid, first.Pid, "pid is the live WPF process");
                Check.True(first.Seq >= 1, "seq is positive");
                Check.True(first.Armed, "armed is true");
                long nowTick = DirectLabClock.NowMs();
                Check.True(nowTick >= first.TickMs && nowTick - first.TickMs < 500, "tick_ms is a fresh GetTickCount64 tick");

                // Exact compact JSON, no BOM/newline, and no session, pin or address data.
                byte[] raw = ReadHeartbeatBytes(workerPath);
                Check.True(raw != null && raw.Length > 0, "heartbeat bytes readable");
                string rawText = Encoding.UTF8.GetString(raw);
                Check.False(raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF, "no UTF-8 BOM");
                Check.Equal((byte)'{', raw[0], "starts with {");
                Check.Equal((byte)'}', raw[raw.Length - 1], "ends with }");
                Check.Contains("\"version\":1,\"pid\":" + pid.ToString(CultureInfo.InvariantCulture) + ",\"seq\":", rawText, "compact key order");
                Check.Contains(",\"tick_ms\":", rawText, "tick_ms present");
                Check.True(rawText.EndsWith(",\"armed\":true}", StringComparison.Ordinal), "exact armed:true suffix");
                Check.NotContains(Session, rawText, "heartbeat has no session id");
                Check.NotContains(PinA, rawText, "heartbeat has no local pin");
                Check.NotContains(LocalIp, rawText, "heartbeat has no local address");
                Check.NotContains(PeerIp, rawText, "heartbeat has no peer address");

                // Armed idle cadence: seq strictly advances, tick gaps stay <=100 ms, each record is fresh.
                List<DirectLabWorkerHeartbeatRecord> samples = new List<DirectLabWorkerHeartbeatRecord>();
                Stopwatch cadenceWatch = Stopwatch.StartNew();
                while (cadenceWatch.ElapsedMilliseconds < 450)
                {
                    DirectLabWorkerHeartbeatRecord record = ReadValidHeartbeatOrNull(workerPath);
                    if (record != null && (samples.Count == 0 || record.Seq != samples[samples.Count - 1].Seq))
                    {
                        if (samples.Count > 0) Check.True(record.Seq > samples[samples.Count - 1].Seq, "seq strictly advances");
                        samples.Add(record);
                    }
                    Thread.Sleep(6);
                }
                Check.True(samples.Count >= 5, "heartbeat keeps updating while armed idle; samples=" + samples.Count.ToString(CultureInfo.InvariantCulture));
                long maxGap = 0;
                for (int i = 1; i < samples.Count; i++)
                {
                    long gap = samples[i].TickMs - samples[i - 1].TickMs;
                    Check.True(gap >= 0, "tick_ms is monotonic");
                    if (gap > maxGap) maxGap = gap;
                }
                Check.True(maxGap > 0 && maxGap <= 100, "heartbeat tick gap <=100 ms; max=" + maxGap.ToString(CultureInfo.InvariantCulture));

                // Background transfer: foreground diagnostic false never blocks or cancels; route/adapter remain required.
                h.Evidence.Foreground = false;
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open accepted in background");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "explicit confirmation pin in background");
                h.WriteRequestAtomic(BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 1024, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "start accepted in background; status=" + h.ReadStatus());
                h.Native.SetStatus("progress 512 1024");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Transferring && s.ProgressDone == 512; }), "progress in background");
                DirectLabWorkerHeartbeatRecord beforeProgress = ReadValidHeartbeat(workerPath);
                Check.True(h.WaitFor(delegate
                {
                    DirectLabWorkerHeartbeatRecord record = ReadValidHeartbeatOrNull(workerPath);
                    return record != null && record.Seq > beforeProgress.Seq;
                }, 500), "heartbeat advances during background transfer");
                string artifact = DirectLabGeneratedFile.SendFilePath(h.Paths.AppDataRoot, Session);
                string sha = DirectLabGeneratedFile.ComputeFileSha256(artifact);
                string receipt = "FastShare Direct receipt\nsession=" + Session + "\nbytes=1024\n";
                string doneStatus = "done 1024 250000000 " + sha + " " + DirectLabText.HexEncodeUtf8(receipt);
                h.Native.SetStatus(doneStatus);
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Verified && s.Verified; }), "verified in background; status=" + h.ReadStatus());
                Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "background done status written");
                Check.False(h.Native.Commands.Any(c => c == "cancel " + Session), "no foreground-related cancel");
                Check.True(ReadValidHeartbeatOrNull(workerPath) != null, "heartbeat fresh after background transfer");

                // Disarm invalidates immediately and keeps the fixed file absent.
                byte[] lastBytes = ReadHeartbeatBytes(workerPath);
                DirectLabWorkerHeartbeatRecord last;
                string lastError;
                Check.True(DirectLabWorkerHeartbeat.TryValidate(lastBytes, DirectLabClock.NowMs(), out last, out lastError), "last heartbeat valid before disarm: " + lastError);
                h.Bridge.Disarm();
                Check.False(h.Snapshot.Armed, "disarmed snapshot");
                Check.False(File.Exists(workerPath), "worker.json removed synchronously on disarm");
                Thread.Sleep(120);
                Check.False(File.Exists(workerPath), "worker.json stays removed after disarm");
                // Stale proof for the last published bytes: accepted at 499 ms, rejected at 500 ms and in the future.
                DirectLabWorkerHeartbeatRecord parsed;
                string staleError;
                Check.True(DirectLabWorkerHeartbeat.TryValidate(lastBytes, last.TickMs + 499, out parsed, out staleError), "last heartbeat still fresh at 499 ms: " + staleError);
                Check.False(DirectLabWorkerHeartbeat.TryValidate(lastBytes, last.TickMs + 500, out parsed, out staleError), "last heartbeat stale at 500 ms");
                Check.Equal("stale_heartbeat", staleError, "stale proof error code");
                Check.False(DirectLabWorkerHeartbeat.TryValidate(lastBytes, last.TickMs - 1, out parsed, out staleError), "future tick rejected");
                Check.Equal("future_tick", staleError, "future tick error code");

                // Re-arm publishes a new fresh heartbeat with the same pid and strictly higher process-wide seq.
                h.Arm();
                DirectLabWorkerHeartbeatRecord rearmed = null;
                Check.True(h.WaitFor(delegate { rearmed = ReadValidHeartbeatOrNull(workerPath); return rearmed != null; }, 500), "re-arm publishes fresh heartbeat");
                Check.True(rearmed.Seq > last.Seq, "re-arm seq strictly increases; old=" + last.Seq.ToString(CultureInfo.InvariantCulture) + " new=" + rearmed.Seq.ToString(CultureInfo.InvariantCulture));
                Check.Equal(pid, rearmed.Pid, "same process pid after re-arm");
                h.Bridge.Disarm();
                Check.False(File.Exists(workerPath), "second disarm removes worker.json");
            }
        }

        private static void BridgeHeartbeatStallAndFailureTests()
        {
            // A blocked worker loop leaves an armed:true file on disk that becomes stale at 500 ms;
            // the recovered loop stops the active session instead of continuing without a live heartbeat.
            using (BridgeHarness h = new BridgeHarness(new DirectLabTimings { WorkerTickMs = 5, EvidenceIntervalMs = 20, StatusPollMs = 8, ConfirmTimeoutMs = 5000, StartTimeoutMs = 5000, CancelGraceMs = 120, JoinTimeoutMs = 2500, ActiveHeartbeatMs = 5000 }))
            {
                string workerPath = DirectLabPaths.WorkerPath(h.Paths.AppDataRoot);
                h.Arm();
                Check.True(h.WaitFor(delegate { return ReadValidHeartbeatOrNull(workerPath) != null; }, 500), "heartbeat before stall");
                StartSend(h, 1024);
                Check.True(h.WaitFor(delegate { return h.Native.StatusCalls >= 1; }, 500), "forced start status poll completed");
                h.Native.BlockStatusOnceMs = 900;
                Check.True(h.WaitFor(delegate { return h.Native.StatusBlockEntered; }, 500), "periodic status call entered the block");
                DirectLabWorkerHeartbeatRecord before = ReadValidHeartbeat(workerPath);
                bool becameStale = false;
                Stopwatch staleWatch = Stopwatch.StartNew();
                while (staleWatch.ElapsedMilliseconds < 1000)
                {
                    byte[] bytes = ReadHeartbeatBytes(workerPath);
                    DirectLabWorkerHeartbeatRecord staleRecord;
                    string staleError;
                    if (bytes != null && !DirectLabWorkerHeartbeat.TryValidate(bytes, DirectLabClock.NowMs(), out staleRecord, out staleError) && staleError == "stale_heartbeat")
                    {
                        string raw = Encoding.UTF8.GetString(bytes);
                        Check.Contains("\"armed\":true}", raw, "stale on-disk file still claims armed:true");
                        DirectLabWorkerHeartbeatRecord frozen;
                        string frozenError;
                        Check.True(DirectLabWorkerHeartbeat.TryValidate(bytes, before.TickMs, out frozen, out frozenError), "frozen heartbeat parses at its own tick: " + frozenError);
                        Check.Equal(before.Seq, frozen.Seq, "stale heartbeat seq is frozen");
                        Check.Equal(before.TickMs, frozen.TickMs, "stale heartbeat tick is frozen");
                        becameStale = true;
                        break;
                    }
                    Thread.Sleep(8);
                }
                Check.True(becameStale, "blocked worker heartbeat becomes stale at >=500 ms while armed:true remains on disk");
                Check.True(h.WaitStatus(delegate(string r) { return r == "error heartbeat_stalled"; }, 2500), "stalled worker stops the active session; status=" + h.ReadStatus());
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "heartbeat_stalled"; }), "heartbeat_stalled snapshot");
                Check.True(h.Native.Commands.Any(c => c == "cancel " + Session), "stall cancels natively");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "stall closes natively");
                Check.True(h.WaitFor(delegate { return ReadValidHeartbeatOrNull(workerPath) != null; }, 800), "heartbeat recovers fresh after the stall");
            }

            // A heartbeat path that cannot be written fails closed before any native start.
            using (BridgeHarness h = new BridgeHarness(new DirectLabTimings { WorkerTickMs = 5, EvidenceIntervalMs = 20, StatusPollMs = 8, ConfirmTimeoutMs = 5000, StartTimeoutMs = 5000, CancelGraceMs = 120, JoinTimeoutMs = 2500, ActiveHeartbeatMs = 5000 }))
            {
                string workerPath = DirectLabPaths.WorkerPath(h.Paths.AppDataRoot);
                Directory.CreateDirectory(Path.GetDirectoryName(workerPath));
                Directory.CreateDirectory(workerPath);
                h.Arm();
                Thread.Sleep(50);
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error heartbeat_unavailable"; }, 2500), "unwritable heartbeat fails closed; status=" + h.ReadStatus());
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "heartbeat_unavailable"; }), "heartbeat_unavailable snapshot");
                Check.False(h.Native.Commands.Any(c => c.StartsWith("start ", StringComparison.Ordinal)), "no start when the heartbeat cannot be published");
                Check.True(h.Native.Commands.Any(c => c == "close " + Session), "opened session closed when heartbeat is unavailable");
            }
        }

        private static void DirectLabMinimizedBackgroundFlow()
        {
            using (TempDir temp = new TempDir("direct-lab-ui-minimized"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                FakeDirectNative native = new FakeDirectNative();
                FakeDirectEvidence evidence = new FakeDirectEvidence();
                MainWindow window = OpenLabWindow(paths, native, evidence, FastUiTimings());
                string workerPath = DirectLabPaths.WorkerPath(paths.AppDataRoot);
                try
                {
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return window.DirectLabArmed; }, 2000), "armed");
                    Check.True(WaitFor(window, delegate { return ReadValidHeartbeatOrNull(workerPath) != null; }, 500), "heartbeat appears after arm");

                    window.WindowState = WindowState.Minimized;
                    Pump(window);
                    Check.Equal(WindowState.Minimized, window.WindowState, "window is minimized");
                    evidence.Foreground = false; // minimized/background diagnostic: no foreground focus

                    WriteRequest(paths, BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Visible; }, 2500), "confirm panel appears while minimized");
                    Click(Ui<Button>(window, "DirectLabConfirmButton"));
                    Check.True(WaitFor(window, delegate
                    {
                        string json = SafeRead(DirectLabPaths.StatusPath(paths.AppDataRoot));
                        return json != null && StatusResult(json) == "pin " + PinA;
                    }, 2500), "explicit confirmation works while minimized");
                    WriteRequest(paths, BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 1024, 1, 1, DirectLabClock.NowMs(), 0));
                    Check.True(WaitFor(window, delegate { return native.Commands.Any(c => c.StartsWith("start " + Session + " ", StringComparison.Ordinal)); }, 2500), "start reaches native while minimized");
                    native.SetStatus("progress 512 1024");
                    Check.True(WaitFor(window, delegate
                    {
                        return Ui<StackPanel>(window, "DirectLabProgressPanel").Visibility == Visibility.Visible
                            && Math.Abs(Ui<ProgressBar>(window, "DirectLabProgress").Value - 512) < 0.01;
                    }, 2500), "progress UI updates while minimized");

                    DirectLabWorkerHeartbeatRecord first = ReadValidHeartbeat(workerPath);
                    Check.True(WaitFor(window, delegate
                    {
                        DirectLabWorkerHeartbeatRecord record = ReadValidHeartbeatOrNull(workerPath);
                        return record != null && record.Seq > first.Seq;
                    }, 500), "heartbeat advances during minimized transfer");
                    Check.Equal(WindowState.Minimized, window.WindowState, "window stays minimized during transfer");
                    Check.False(evidence.Foreground, "foreground diagnostic stays false during transfer");

                    string sha = ComputePatternSha(1024);
                    string receipt = "FastShare Direct receipt\nsession=" + Session + "\n";
                    string doneStatus = "done 1024 250000000 " + sha + " " + DirectLabText.HexEncodeUtf8(receipt);
                    native.SetStatus(doneStatus);
                    Check.True(WaitFor(window, delegate
                    {
                        return Ui<Border>(window, "DirectLabResultPanel").Visibility == Visibility.Visible
                            && Ui<TextBlock>(window, "DirectLabResultTitle").Text == "Verified";
                    }, 2500), "verified result shown while minimized");
                    Check.Equal(doneStatus, StatusResult(File.ReadAllText(DirectLabPaths.StatusPath(paths.AppDataRoot))), "verified status written while minimized");
                    Check.False(native.Commands.Any(c => c == "cancel " + Session), "no cancel from minimized/background state");
                    DirectLabWorkerHeartbeatRecord during = ReadValidHeartbeat(workerPath);
                    Check.True(during.Seq > first.Seq, "heartbeat sequence advanced while minimized");

                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return !window.DirectLabArmed; }, 2000), "disarm works while minimized");
                    Check.False(File.Exists(workerPath), "worker.json removed on disarm");
                }
                finally
                {
                    window.Close();
                }
                Check.False(File.Exists(workerPath), "worker.json removed on close");
            }
        }

        private static byte[] ReadHeartbeatBytes(string path)
        {
            try
            {
                using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (stream.Length <= 0 || stream.Length > 4096) return null;
                    byte[] buffer = new byte[(int)stream.Length];
                    int read = 0;
                    while (read < buffer.Length)
                    {
                        int count = stream.Read(buffer, read, buffer.Length - read);
                        if (count <= 0) break;
                        read += count;
                    }
                    if (read != buffer.Length) return null;
                    return buffer;
                }
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        private static DirectLabWorkerHeartbeatRecord ReadValidHeartbeatOrNull(string path)
        {
            byte[] bytes = ReadHeartbeatBytes(path);
            if (bytes == null) return null;
            DirectLabWorkerHeartbeatRecord record;
            string error;
            return DirectLabWorkerHeartbeat.TryValidate(bytes, DirectLabClock.NowMs(), out record, out error) ? record : null;
        }

        private static DirectLabWorkerHeartbeatRecord ReadValidHeartbeat(string path)
        {
            DirectLabWorkerHeartbeatRecord record = ReadValidHeartbeatOrNull(path);
            Check.True(record != null, "expected a fresh valid worker heartbeat at " + Path.GetFileName(path));
            return record;
        }

        // ============================ Helpers ============================

        private static DirectLabTimings FastUiTimings()
        {
            return new DirectLabTimings
            {
                WorkerTickMs = 5,
                EvidenceIntervalMs = 20,
                StatusPollMs = 8,
                ActiveHeartbeatMs = 5000,
                ConfirmTimeoutMs = 5000,
                StartTimeoutMs = 5000,
                CancelGraceMs = 120,
                JoinTimeoutMs = 2500
            };
        }

        private static void StartSend(BridgeHarness h, int bytes)
        {
            h.Arm();
            h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", bytes, 0, 0, DirectLabClock.NowMs(), 0));
            Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open for start");
            h.Bridge.ConfirmSession();
            Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "pin for start");
            h.WriteRequestAtomic(BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, bytes, 1, 1, DirectLabClock.NowMs(), 0));
            Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "start for flow; status=" + h.ReadStatus());
        }

        private static void StartReceiveToOffer(BridgeHarness h, int bytes, string offerStatus)
        {
            h.Arm();
            h.WriteRequestAtomic(BuildRequest(Session, 1, "open", false, LocalIp, PeerIp, 9440, "", bytes, 0, 0, DirectLabClock.NowMs(), 0));
            Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "receive open");
            h.Bridge.ConfirmSession();
            Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "receive pin");
            h.WriteRequestAtomic(BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, PinB, bytes, 1, 1, DirectLabClock.NowMs(), 0));
            Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "receive start");
            h.Native.SetStatus(offerStatus);
        }

        private static void ReceiveStart(BridgeHarness h, int bytes)
        {
            h.Arm();
            h.WriteRequestAtomic(BuildRequest(Session, 1, "open", false, LocalIp, PeerIp, 9440, "", bytes, 0, 0, DirectLabClock.NowMs(), 0));
            Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "receive open");
            h.Bridge.ConfirmSession();
            Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "receive pin");
            h.WriteRequestAtomic(BuildRequest(Session, 2, "start", false, LocalIp, PeerIp, 9440, PinB, bytes, 1, 1, DirectLabClock.NowMs(), 0));
            Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "receive start");
        }

        private static void ReceiveToVerified(BridgeHarness h, int bytes, long overallNs, out string sha, out string receipt, out string doneStatus)
        {
            ReceiveStart(h, bytes);
            sha = ComputePatternSha(bytes);
            WritePatternFile(Path.Combine(DirectLabGeneratedFile.ReceiveDirectoryPath(h.Paths.AppDataRoot, Session), "direct-test.bin"), bytes);
            receipt = "FastShare Direct receipt\nsession=" + Session + "\nbytes=" + bytes.ToString(CultureInfo.InvariantCulture) + "\n";
            doneStatus = "done " + bytes.ToString(CultureInfo.InvariantCulture) + " " + overallNs.ToString(CultureInfo.InvariantCulture) + " " + sha + " " + DirectLabText.HexEncodeUtf8(receipt);
            h.Native.SetStatus(doneStatus);
            Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Verified && s.Verified; }), "receiver verified; status=" + h.ReadStatus());
            Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "done status written for receiver");
        }

        private static void SendToVerified(BridgeHarness h, int bytes, out string sha, out string receipt, out string doneStatus, string closeError)
        {
            StartSend(h, bytes);
            sha = DirectLabGeneratedFile.ComputeFileSha256(DirectLabGeneratedFile.SendFilePath(h.Paths.AppDataRoot, Session));
            receipt = "FastShare Direct receipt\nsession=" + Session + "\nbytes=" + bytes.ToString(CultureInfo.InvariantCulture) + "\n";
            doneStatus = "done " + bytes.ToString(CultureInfo.InvariantCulture) + " 250000000 " + sha + " " + DirectLabText.HexEncodeUtf8(receipt);
            h.Native.CloseError = closeError;
            h.Native.SetStatus(doneStatus);
            Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Verified && s.Verified; }), "sender verified; status=" + h.ReadStatus());
            Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "done status written for sender");
        }

        private static string ComputePatternSha(int bytes)
        {
            byte[] payload = new byte[bytes];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i % 251);
            using (SHA256 hasher = SHA256.Create()) return DirectLabText.ToLowerHex(hasher.ComputeHash(payload));
        }

        private static void WritePatternFile(string path, int bytes)
        {
            byte[] payload = new byte[bytes];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i % 251);
            File.WriteAllBytes(path, payload);
        }

        private static string SafeRead(string path)
        {
            try { return File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8) : null; }
            catch (IOException) { return null; }
        }

        private static string UiReceiveToVerified(MainWindow window, EnginePaths paths, FakeDirectNative native, string session, string receipt, long elapsedNs)
        {
            const int bytes = 1000;
            string statusPath = DirectLabPaths.StatusPath(paths.AppDataRoot);
            WriteRequest(paths, BuildRequest(session, 1, "open", false, LocalIp, PeerIp, 9440, "", bytes, 0, 0, DirectLabClock.NowMs(), 0));
            Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Visible && Ui<TextBlock>(window, "DirectLabConfirmDetails").Text.Contains(session); }, 2500), "confirm panel for " + session);
            Click(Ui<Button>(window, "DirectLabConfirmButton"));
            Check.True(WaitFor(window, delegate { string json = SafeRead(statusPath); return json != null && json.Contains(session) && StatusResult(json) == "pin " + PinA; }, 2500), "pin for " + session);
            WriteRequest(paths, BuildRequest(session, 2, "start", false, LocalIp, PeerIp, 9440, PinB, bytes, 1, 1, DirectLabClock.NowMs(), 0));
            Check.True(WaitFor(window, delegate { return native.Commands.Any(c => c.StartsWith("start " + session + " ", StringComparison.Ordinal)); }, 2500), "start for " + session);
            native.SetStatus("offer " + OfferNameHex + " " + bytes.ToString(CultureInfo.InvariantCulture));
            Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabOfferPanel").Visibility == Visibility.Visible; }, 2500), "offer panel for " + session);
            Click(Ui<Button>(window, "DirectLabAcceptButton"));
            Check.True(WaitFor(window, delegate { return native.Commands.Any(c => c == "accept " + session); }, 2500), "accept for " + session);
            native.SetStatus("progress " + bytes.ToString(CultureInfo.InvariantCulture) + " " + bytes.ToString(CultureInfo.InvariantCulture));
            Check.True(WaitFor(window, delegate { return Ui<StackPanel>(window, "DirectLabProgressPanel").Visibility == Visibility.Visible && Math.Abs(Ui<ProgressBar>(window, "DirectLabProgress").Value - bytes) < 0.01; }, 2500), "progress for " + session);
            string sha = ComputePatternSha(bytes);
            WritePatternFile(Path.Combine(DirectLabGeneratedFile.ReceiveDirectoryPath(paths.AppDataRoot, session), "direct-test.bin"), bytes);
            string doneStatus = "done " + bytes.ToString(CultureInfo.InvariantCulture) + " " + elapsedNs.ToString(CultureInfo.InvariantCulture) + " " + sha + " " + DirectLabText.HexEncodeUtf8(receipt);
            native.SetStatus(doneStatus);
            Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabResultPanel").Visibility == Visibility.Visible && Ui<TextBlock>(window, "DirectLabResultTitle").Text == "Verified" && Ui<TextBlock>(window, "DirectLabResultDetail").Text.Contains(sha); }, 2500), "verified UI for " + session);
            return sha;
        }

        private static string BuildRequest(string session, long seq, string op, bool send, string localIp, string peerIp, int port,
            string peerPin, int bytes, long androidSeq, long windowsSeq, long issuedMs, long ageMs, string flags = "11111")
        {
            return "{\"session\":\"" + session + "\",\"seq\":" + seq.ToString(CultureInfo.InvariantCulture)
                + ",\"op\":\"" + op + "\",\"send\":" + (send ? "true" : "false")
                + ",\"local_ip\":\"" + localIp + "\",\"peer_ip\":\"" + peerIp + "\""
                + ",\"port\":" + port.ToString(CultureInfo.InvariantCulture)
                + ",\"peer_pin\":\"" + peerPin + "\""
                + ",\"bytes\":" + bytes.ToString(CultureInfo.InvariantCulture)
                + ",\"android_seq\":" + androidSeq.ToString(CultureInfo.InvariantCulture)
                + ",\"windows_seq\":" + windowsSeq.ToString(CultureInfo.InvariantCulture)
                + ",\"issued_ms\":" + issuedMs.ToString(CultureInfo.InvariantCulture)
                + ",\"age_ms\":" + ageMs.ToString(CultureInfo.InvariantCulture)
                + ",\"flags\":\"" + flags + "\"}";
        }

        private static string RemoveKey(string json, string key)
        {
            string marker = "\"" + key + "\":";
            int start = json.IndexOf(marker, StringComparison.Ordinal);
            if (start < 0) throw new Exception("key not found: " + key);
            int end = json.IndexOf(',', start);
            if (end < 0)
            {
                int close = json.LastIndexOf('}');
                int previousComma = json.LastIndexOf(',', close);
                return json.Substring(0, previousComma) + json.Substring(close);
            }
            return json.Substring(0, start) + json.Substring(end + 1);
        }

        private static string StatusResult(string json)
        {
            if (json == null) return null;
            const string marker = "\"result\":\"";
            int start = json.IndexOf(marker, StringComparison.Ordinal);
            if (start < 0) return null;
            start += marker.Length;
            int end = json.IndexOf('"', start);
            if (end < 0) return null;
            return json.Substring(start, end - start);
        }

        private static long StatusSeq(string json)
        {
            if (json == null) return -1;
            const string marker = "\"seq\":";
            int start = json.IndexOf(marker, StringComparison.Ordinal);
            if (start < 0) return -1;
            start += marker.Length;
            int end = start;
            while (end < json.Length && json[end] >= '0' && json[end] <= '9') end++;
            long value;
            if (end == start || !long.TryParse(json.Substring(start, end - start), NumberStyles.None, CultureInfo.InvariantCulture, out value)) return -1;
            return value;
        }

        private static void WriteRequest(EnginePaths paths, string json)
        {
            Directory.CreateDirectory(DirectLabPaths.BridgeDirectory(paths.AppDataRoot));
            AtomicFile.WriteAllBytesAtomic(DirectLabPaths.RequestPath(paths.AppDataRoot), new UTF8Encoding(false).GetBytes(json));
        }

        private sealed class BridgeHarness : IDisposable
        {
            internal readonly TempDir Temp;
            internal readonly EnginePaths Paths;
            internal readonly FakeDirectNative Native;
            internal readonly FakeDirectEvidence Evidence;
            internal readonly DirectLabBridge Bridge;
            internal readonly DirectLabTimings Timings;

            internal BridgeHarness(DirectLabTimings timings = null)
            {
                Temp = new TempDir("direct-lab-bridge");
                Paths = new EnginePaths(Path.Combine(Temp.Path, "LocalAppData"));
                Native = new FakeDirectNative();
                Evidence = new FakeDirectEvidence();
                Timings = timings ?? new DirectLabTimings
                {
                    WorkerTickMs = 5,
                    EvidenceIntervalMs = 25,
                    StatusPollMs = 8,
                    ConfirmTimeoutMs = 5000,
                    StartTimeoutMs = 5000,
                    CancelGraceMs = 120,
                    JoinTimeoutMs = 2500
                };
                Bridge = new DirectLabBridge(Paths, Native, Evidence, Timings, delegate(DirectLabSnapshot s) { });
            }

            internal DirectLabSnapshot Snapshot { get { return Bridge.Snapshot; } }
            internal string RequestPath { get { return DirectLabPaths.RequestPath(Paths.AppDataRoot); } }
            internal string StatusPath { get { return DirectLabPaths.StatusPath(Paths.AppDataRoot); } }

            internal void Arm()
            {
                string error;
                Check.True(Bridge.TryArm(out error), "arm failed: " + error);
            }

            internal void WriteRequestAtomic(string json)
            {
                Directory.CreateDirectory(DirectLabPaths.BridgeDirectory(Paths.AppDataRoot));
                AtomicFile.WriteAllBytesAtomic(RequestPath, new UTF8Encoding(false).GetBytes(json));
            }

            internal string ReadStatus()
            {
                try
                {
                    return File.Exists(StatusPath) ? File.ReadAllText(StatusPath, Encoding.UTF8) : null;
                }
                catch (IOException)
                {
                    return null;
                }
            }

            internal bool WaitFor(Func<bool> condition, int timeoutMilliseconds = 3000)
            {
                Stopwatch watch = Stopwatch.StartNew();
                while (watch.ElapsedMilliseconds < timeoutMilliseconds)
                {
                    if (condition()) return true;
                    Thread.Sleep(5);
                }
                return condition();
            }

            internal bool WaitStatus(Func<string, bool> predicate, int timeoutMilliseconds = 3000)
            {
                return WaitFor(delegate
                {
                    string json = ReadStatus();
                    return json != null && predicate(StatusResult(json));
                }, timeoutMilliseconds);
            }

            internal bool WaitSnapshot(Func<DirectLabSnapshot, bool> predicate, int timeoutMilliseconds = 3000)
            {
                return WaitFor(delegate { return predicate(Bridge.Snapshot); }, timeoutMilliseconds);
            }

            public void Dispose()
            {
                try { Bridge.Dispose(); } catch (Exception) { }
                Temp.Dispose();
            }
        }

        private sealed class FakeDirectNative : IDirectNativeClient
        {
            private readonly object _gate = new object();
            private readonly List<string> _commands = new List<string>();
            private string _status = "idle";
            private string _pin = PinA;
            internal string OpenResponse;
            internal bool FailOpen;
            internal bool FailStart;
            internal bool FailRenew;
            internal string FailCode = "native_error";
            internal string StatusAfterStart = "starting";
            internal string StatusAfterDecline = "error declined";
            internal volatile string TimingResponse;
            internal volatile string CloseError;
            internal volatile bool OneShotClose;
            internal volatile int BlockStatusOnceMs;
            internal volatile bool StatusBlockEntered;
            private bool _closed;
            private int _closeCalls;
            private int _statusCalls;

            internal string[] Commands
            {
                get { lock (_gate) { return _commands.ToArray(); } }
            }

            internal int CloseCalls
            {
                get { lock (_gate) { return _closeCalls; } }
            }

            internal int StatusCalls
            {
                get { lock (_gate) { return _statusCalls; } }
            }

            internal void SetStatus(string status)
            {
                lock (_gate) { _status = status; }
            }

            public bool TryExecute(string command, out string response, out string error)
            {
                response = null;
                error = null;
                lock (_gate)
                {
                    _commands.Add(command);
                    string[] parts = command.Split(' ');
                    switch (parts[0])
                    {
                        case "open":
                            if (FailOpen) { error = FailCode; return false; }
                            _closed = false;
                            response = OpenResponse ?? ("pin " + _pin);
                            return true;
                        case "start":
                            if (FailStart) { error = FailCode; return false; }
                            _status = StatusAfterStart;
                            response = "ok";
                            return true;
                        case "renew":
                            if (FailRenew) { error = FailCode; return false; }
                            response = "ok";
                            return true;
                        case "accept":
                            response = "ok";
                            return true;
                        case "decline":
                            _status = StatusAfterDecline;
                            response = "ok";
                            return true;
                        case "cancel":
                            _status = "idle";
                            response = "ok";
                            return true;
                        case "close":
                            // Mirrors the native contract: one-shot close answers "ok" only when
                            // it removes the current session; a removed session answers "error session".
                            _closeCalls++;
                            if (OneShotClose && _closed) { response = "error session"; return true; }
                            if (CloseError != null) { response = CloseError; return true; }
                            _closed = true;
                            _status = "idle";
                            response = "ok";
                            return true;
                        case "timing":
                            // Absent TimingResponse simulates an old DLL that does not know "timing".
                            response = TimingResponse ?? "error invalid";
                            return true;
                        case "status":
                            _statusCalls++;
                            int blockMs = BlockStatusOnceMs;
                            if (blockMs > 0)
                            {
                                BlockStatusOnceMs = 0;
                                StatusBlockEntered = true;
                                Thread.Sleep(blockMs);
                            }
                            response = _status;
                            return true;
                        default:
                            error = "unexpected_command";
                            return false;
                    }
                }
            }

            public void Dispose()
            {
            }
        }

        private sealed class FakeDirectEvidence : IDirectEvidenceSource
        {
            private long _sequence;
            internal volatile bool Healthy = true;
            internal volatile string Reason = "ok";
            internal volatile int DurationMs = 0;
            // Diagnostic only. Setting it false simulates a minimized/background window;
            // route and adapter evidence still decide health.
            internal volatile bool Foreground = true;

            public DirectEvidenceSample Sample(string localIp, string peerIp)
            {
                bool healthy = Healthy;
                bool foreground = Foreground;
                return new DirectEvidenceSample
                {
                    Sequence = Interlocked.Increment(ref _sequence),
                    TakenAtMs = 0,
                    DurationMs = DurationMs,
                    Foreground = foreground,
                    RouteMatched = healthy,
                    AdapterMatched = healthy,
                    Reason = healthy ? "ok" : Reason
                };
            }

            public void Dispose()
            {
            }
        }

        private sealed class LabSuggester : IWifiAddressSuggester
        {
            public bool TrySuggest(out string address, out string reason)
            {
                address = null;
                reason = "No active Wi-Fi IPv4 address was found.";
                return false;
            }
        }

        private static void EnsureApplication()
        {
            if (Application.Current == null)
            {
                _application = new Application();
                _application.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            }
        }

        private static MainWindow OpenLabWindow(EnginePaths paths, FakeDirectNative native, FakeDirectEvidence evidence, DirectLabTimings timings)
        {
            EnsureApplication();
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
            MainWindow window = new MainWindow(paths, new LabSuggester());
            window.WiFiBandDetectorOverride = new StubWiFiBandDetector();
            window.AnimationsOverride = false;
            window.FitToWorkAreaOnShow = false;
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.Left = -32000;
            window.Top = -32000;
            window.ShowInTaskbar = false;
            window.ShowActivated = false;
            window.Width = 920;
            window.Height = 740;
            window.DirectLabNativeOverride = native;
            window.DirectLabEvidenceOverride = evidence;
            window.DirectLabTimingsOverride = timings;
            window.Show();
            Pump(window);
            return window;
        }

        private static void Pump(MainWindow window)
        {
            window.UpdateLayout();
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
        }

        private static bool WaitFor(MainWindow window, Func<bool> condition, int timeoutMilliseconds)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMilliseconds)
            {
                window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                window.UpdateLayout();
                if (condition()) return true;
                Thread.Sleep(8);
            }
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
            return condition();
        }

        private static T Ui<T>(MainWindow window, string name) where T : class
        {
            T element = window.RootVisual.FindName(name) as T;
            Check.True(element != null, "Missing UI element: " + name);
            return element;
        }

        private static void Click(Button button)
        {
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent, button));
        }
    }
}
