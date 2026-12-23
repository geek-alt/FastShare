using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;

namespace FastShare.Windows.Tests
{
    /// <summary>
    /// Local helper child used as a mock ftx.exe in offline tests. It performs no network,
    /// adb, registry, or firewall work; it only prints the documented stdout contracts and
    /// reads one stdin line for the pairing SAS prompt.
    /// </summary>
    internal static class FakeFtx
    {
        public const string PairedPin = "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321";
        public const string InvitationSecretB64 = "AAECAwQFBgcICQoLDA0ODw";
        public const string InvitationNonceB64 = "EBESExQVFhcYGRobHB0eHw";
        public const string InvitationFingerprintB64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        public const string InvitationUri = "ftx://pair?v=1&h=192.168.1.10&p=45123&s=" + InvitationSecretB64 + "&n=" + InvitationNonceB64 + "&f=" + InvitationFingerprintB64 + "&e=1893456000&name=TestPC";

        public static int Run(string[] args)
        {
            if (args == null || args.Length == 0) return 64;
            string scenario;
            int argOffset;
            if (args[0] == "--fake-ftx")
            {
                if (args.Length < 2) return 64;
                scenario = args[1];
                argOffset = 2;
            }
            else
            {
                // Invoked like the real engine by the UI: the scenario comes from the test environment.
                argOffset = 0;
                scenario = Environment.GetEnvironmentVariable("FAKEFTX_SCENARIO");
                if (string.IsNullOrEmpty(scenario))
                {
                    switch (args[0])
                    {
                        case "send": scenario = "send-quick"; break;
                        case "receive": scenario = "receive-full-states"; break;
                        case "pair": scenario = "pair-invite"; break;
                        case "trust": scenario = "trust-remove"; break;
                        case "discover": scenario = "discover-nearby"; break;
                        default: scenario = "unknown"; break;
                    }
                }
            }
            Capture(scenario, args, argOffset);
            switch (scenario)
            {
                case "env-probe":
                    Out("FASTSHARE_PROGRESS=" + (Environment.GetEnvironmentVariable("FASTSHARE_PROGRESS") ?? "<unset>"));
                    return 0;
                case "send-quick":
                    return SendQuick();
                case "send-full-states":
                    return SendFullStates();
                case "send-gap":
                    return SendGap();
                case "send-spam":
                    return SendSpam();
                case "send-direct-single":
                    return SendDirectSingle();
                case "send-direct-multi":
                    return SendDirectMulti();
                case "send-direct-pair":
                    return SendDirectPair("success");
                case "send-direct-pair-fail-second":
                    return SendDirectPair("fail-second");
                case "send-direct-pair-same-receipt":
                    return SendDirectPair("same-receipt");
                case "send-direct-pair-missing-marker":
                    return SendDirectPair("missing-marker");
                case "send-skip":
                    Out("binding outgoing connection to 192.168.1.10");
                    Out("connected to 192.168.1.50:9440");
                    Out("FTX_AUTHENTICATED");
                    Out("FTX_PROGRESS 0 1048576");
                    Out("FTX_PROGRESS 1048576 1048576");
                    Out("transfer " + new string('a', 32) + " complete");
                    Out("C:\\in -> C:\\out\\archive.zip (1048576 bytes, skipped)");
                    return 0;
                case "send-fail":
                    Out("FTX_AUTHENTICATED");
                    Out("FTX_PROGRESS 0 4194304");
                    Out("FTX_PROGRESS 524288 4194304");
                    Err("connection reset by peer RAW-SECRET-42");
                    return 3;
                case "send-refused":
                    Err("connect to 192.168.1.77:9440 failed: connection refused (os error 10061) RAW-SECRET-42");
                    return 1;
                case "hang-after-progress":
                    Out("binding outgoing connection to 127.0.0.1");
                    Out("connected to 127.0.0.1:41235");
                    Out("FTX_AUTHENTICATED");
                    Out("FTX_PREPARING 0 4194304");
                    Out("FTX_PREPARING 1048576 4194304");
                    Out("FTX_PROGRESS 0 4194304");
                    Out("FTX_PROGRESS 1048576 4194304");
                    Thread.Sleep(60000);
                    return 0;
                case "receive-full-states":
                    return ReceiveFullStates(false);
                case "receive-direct-full":
                    return ReceiveFullStates(true);
                case "receive-hang-listening":
                    return ReceiveHangListening();
                case "receive-multi-offer":
                    return ReceiveMultiOffer();
                case "discover-nearby":
                    return DiscoverNearby();
                case "discover-hang":
                    Thread.Sleep(60000);
                    return 0;
                case "receive-listen-fail":
                    Err("binding 127.0.0.1:9440: address already in use (os error 10048) RAW-SECRET-42");
                    return 1;
                case "pair-invite":
                    return PairInvite(args);
                case "trust-remove":
                    return TrustRemove(args);
                default:
                    Err("unknown fake scenario RAW-SECRET-42");
                    return 65;
            }
        }

        private static void Capture(string scenario, string[] args, int argOffset)
        {
            try
            {
                string capture = Environment.GetEnvironmentVariable("FAKEFTX_CAPTURE");
                if (string.IsNullOrEmpty(capture)) return;
                StringBuilder line = new StringBuilder();
                line.Append("scenario=").Append(scenario);
                line.Append("|env=").Append(Environment.GetEnvironmentVariable("FASTSHARE_PROGRESS") ?? "<unset>");
                line.Append("|args=").Append(string.Join("\u001f", args.Skip(argOffset).ToArray()));
                lock (typeof(FakeFtx))
                {
                    File.AppendAllText(capture, line.ToString() + "\n");
                }
            }
            catch (Exception)
            {
            }
        }

        private static readonly StreamWriter Utf8Out = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false));

        private static string HexOf(string value)
        {
            return BitConverter.ToString(Encoding.UTF8.GetBytes(value)).Replace("-", string.Empty).ToLowerInvariant();
        }

        private static bool ReadOfferDecision()
        {
            string line = Console.In.ReadLine();
            return line != null && line.Trim().ToLowerInvariant() == "accept";
        }

        private static void Out(string line)
        {
            // Always UTF-8, like the real engine, even when stdout is redirected on a non-UTF-8 code page.
            Utf8Out.Write(line + "\n");
            Utf8Out.Flush();
        }

        private static void Err(string line)
        {
            Console.Error.Write(line + "\n");
            Console.Error.Flush();
        }

        private static int SendQuick()
        {
            Out("binding outgoing connection to 192.168.1.10");
            Out("connected to 192.168.1.50:9440");
            Out("FTX_AUTHENTICATED");
            Out("FTX_PREPARING 0 1048576");
            Out("FTX_PREPARING 1048576 1048576");
            Out("FTX_WAITING");
            Thread.Sleep(40);
            Out("FTX_PROGRESS 0 4194304");
            Out("FTX_PROGRESS 1048576 4194304");
            // Late informational lines must never revert the Connected / Sending state.
            Out("identity fingerprint " + new string('a', 64));
            Out("connected to 192.168.1.50:9440");
            Out("binding outgoing connection to 192.168.1.10");
            Out("listening on 192.168.1.10:9440");
            Out("identity fingerprint " + new string('b', 64));
            Thread.Sleep(60);
            Out("FTX_PROGRESS 2097152 4194304");
            Thread.Sleep(60);
            Out("FTX_PROGRESS 4194304 4194304");
            Out("transfer " + new string('c', 32) + " complete");
            Thread.Sleep(220);
            Out("C:\\in\\file.bin -> C:\\out\\file.bin (4194304 bytes, saved)");
            Thread.Sleep(120);
            return 0;
        }

        private static int SendFullStates()
        {
            Out("binding outgoing connection to 192.168.1.10");
            Out("connected to 192.168.1.50:9440");
            Out("identity fingerprint " + new string('a', 64));
            Out("FTX_AUTHENTICATED");
            Thread.Sleep(160);
            Out("FTX_PREPARING 0 10485760");
            Thread.Sleep(120);
            Out("FTX_PREPARING 5242880 10485760");
            Thread.Sleep(320);
            Out("FTX_PREPARING 10485760 10485760");
            Out("FTX_WAITING");
            Thread.Sleep(200);
            Out("FTX_PROGRESS 0 4194304");
            Thread.Sleep(160);
            Out("FTX_PROGRESS 1048576 4194304");
            Thread.Sleep(300);
            Out("FTX_PROGRESS 2097152 4194304");
            Thread.Sleep(160);
            Out("FTX_PROGRESS 4194304 4194304");
            Thread.Sleep(60);
            Out("transfer " + new string('c', 32) + " complete");
            Thread.Sleep(360);
            Out("C:\\in\\file.bin -> C:\\out\\file.bin (4194304 bytes, saved)");
            Thread.Sleep(320);
            return 0;
        }

        private static int SendGap()
        {
            Out("binding outgoing connection to 192.168.1.10");
            Out("connected to 192.168.1.50:9440");
            Out("FTX_AUTHENTICATED");
            Out("FTX_PROGRESS 0 2097152");
            Thread.Sleep(100);
            Out("FTX_PROGRESS 524288 2097152");
            // 700 ms with no counter updates: the UI must show a stall instead of a stale speed or ETA.
            Thread.Sleep(700);
            Out("FTX_PROGRESS 1048576 2097152");
            Thread.Sleep(150);
            Out("FTX_PROGRESS 2097152 2097152");
            Out("transfer " + new string('d', 32) + " complete");
            Out("C:\\in\\gap.bin -> C:\\out\\gap.bin (2097152 bytes, saved)");
            Thread.Sleep(100);
            return 0;
        }

        private static int SendSpam()
        {
            Out("binding outgoing connection to 192.168.1.10");
            Out("connected to 192.168.1.50:9440");
            Out("FTX_AUTHENTICATED");
            const long total = 100000000;
            const long broadcastTotal = 600;
            for (int i = 0; i <= 590; i++)
            {
                Out("FTX_PROGRESS " + ((long)i * total / broadcastTotal).ToString(CultureInfo.InvariantCulture) + " " + total.ToString(CultureInfo.InvariantCulture));
            }
            // Let the coalesced low-priority UI turn render while the burst is paused at 590/600.
            Thread.Sleep(320);
            Out("FTX_PROGRESS " + total.ToString(CultureInfo.InvariantCulture) + " " + total.ToString(CultureInfo.InvariantCulture));
            Out("transfer " + new string('e', 32) + " complete");
            Out("C:\\in\\spam.bin -> C:\\out\\spam.bin (" + total.ToString(CultureInfo.InvariantCulture) + " bytes, saved)");
            return 0;
        }

        private static int SendDirectSingle()
        {
            Out("binding outgoing connection to 192.168.49.6");
            Out("connected to 192.168.49.1:45000");
            Out("FTX_AUTHENTICATED");
            Out("FTX_PREPARING 0 4096");
            Out("FTX_PREPARING 4096 4096");
            Out("FTX_WAITING");
            Thread.Sleep(20);
            Out("FTX_PROGRESS 0 4096");
            Thread.Sleep(15);
            Out("FTX_PROGRESS 4096 4096");
            Out("FTX_RECEIPT " + new string('d', 64) + ".fsreceipt");
            Out("transfer " + new string('e', 32) + " complete");
            Out("file-sha256 " + new string('f', 64));
            Out("C:\\in\\holiday photo.jpg -> C:\\out\\holiday photo.jpg (4096 bytes, saved)");
            Thread.Sleep(30);
            return 0;
        }

        private static int SendDirectMulti()
        {
            Out("binding outgoing connection to 192.168.49.6");
            Out("connected to 192.168.49.1:45000");
            Out("FTX_AUTHENTICATED");
            Out("FTX_PREPARING 0 6144");
            Out("FTX_PREPARING 6144 6144");
            Out("FTX_WAITING");
            Thread.Sleep(20);
            Out("FTX_PROGRESS 0 6144");
            Thread.Sleep(15);
            Out("FTX_PROGRESS 6144 6144");
            Out("FTX_RECEIPT " + new string('d', 64) + ".fsreceipt");
            Out("transfer " + new string('e', 32) + " complete");
            Out("file-sha256 " + new string('1', 64));
            Out("file-sha256 " + new string('2', 64));
            Out("file-sha256 " + new string('3', 64));
            Out("C:\\in\\one.bin -> C:\\out\\one.bin (1024 bytes, saved)");
            Out("C:\\in\\two.bin -> C:\\out\\two.bin (2048 bytes, saved)");
            Out("C:\\in\\three.bin -> C:\\out\\three.bin (3072 bytes, saved)");
            Thread.Sleep(30);
            return 0;
        }

        private static int SendDirectPair(string mode)
        {
            string r1 = new string('1', 64) + ".fsreceipt";
            string r2 = new string('2', 64) + ".fsreceipt";
            Out("binding outgoing connection to 192.168.49.6");
            Out("connected to 192.168.49.1:45000");
            Out("FTX_AUTHENTICATED");
            Out("FTX_PREPARING 0 1000000");
            Thread.Sleep(20);
            Out("FTX_PREPARING 1000000 1000000");
            Out("FTX_WAITING");
            Thread.Sleep(20);
            Out("FTX_PROGRESS 0 1000000");
            Thread.Sleep(25);
            Out("FTX_PROGRESS 500000 1000000");
            Thread.Sleep(25);
            Out("FTX_PROGRESS 1000000 1000000");
            Out("FTX_RECEIPT " + r1);
            Out("transfer " + new string('a', 32) + " complete");
            Out("C:\\in\\pair-one.bin -> C:\\out\\pair-one.bin (1000000 bytes, saved)");
            Thread.Sleep(30);
            if (mode != "missing-marker") Out("FTX_REUSED " + r1);
            // A measurable gap before the second file's preparation begins.
            Thread.Sleep(110);
            if (mode == "fail-second")
            {
                Out("FTX_PREPARING 0 2000000");
                Thread.Sleep(20);
                Out("FTX_PROGRESS 0 2000000");
                Thread.Sleep(25);
                Out("FTX_PROGRESS 400000 2000000");
                Err("connection reset by peer RAW-SECRET-42");
                return 3;
            }
            Out("FTX_PREPARING 0 2000000");
            Thread.Sleep(25);
            Out("FTX_PREPARING 2000000 2000000");
            Out("FTX_WAITING");
            Thread.Sleep(20);
            Out("FTX_PROGRESS 0 2000000");
            Thread.Sleep(50);
            Out("FTX_PROGRESS 1000000 2000000");
            Thread.Sleep(50);
            Out("FTX_PROGRESS 2000000 2000000");
            Out("FTX_RECEIPT " + (mode == "same-receipt" ? r1 : r2));
            Out("transfer " + new string('b', 32) + " complete");
            Out("file-sha256 " + new string('c', 64));
            Out("C:\\in\\pair-two.bin -> C:\\out\\pair-two.bin (2000000 bytes, saved)");
            Thread.Sleep(60);
            return 0;
        }

        private static int ReceiveHangListening()
        {
            Out("listening on 192.168.1.10:9440");
            Thread.Sleep(60000);
            return 0;
        }

        private static int ReceiveFullStates(bool directReceipt)
        {
            Out("listening on 192.168.1.10:9440");
            Thread.Sleep(90);
            Out("accepted 192.168.1.77:51000");
            Thread.Sleep(90);
            Out("identity fingerprint " + new string('a', 64));
            if (directReceipt) Out("key-exchange X25519MLKEM768");
            Out("FTX_AUTHENTICATED");
            Thread.Sleep(200);
            // Tests may supply one long fake offer path; default stays the short baseline.
            string offerPath = Environment.GetEnvironmentVariable("FAKEFTX_OFFER_PATH");
            Out("FTX_OFFER 1 8388608 " + HexOf(string.IsNullOrEmpty(offerPath) ? "movies/movie.bin" : offerPath));
            if (!ReadOfferDecision())
            {
                Err("offer declined by receiver");
                return 5;
            }
            Thread.Sleep(180);
            Out("FTX_PROGRESS 0 8388608");
            Thread.Sleep(160);
            Out("FTX_PROGRESS 2097152 8388608");
            Thread.Sleep(260);
            Out("FTX_PROGRESS 4194304 8388608");
            Thread.Sleep(140);
            Out("FTX_PROGRESS 8388608 8388608");
            Thread.Sleep(80);
            Out("FTX_PROGRESS 8388608 8388608");
            if (directReceipt) Out("FTX_RECEIPT " + new string('d', 64) + ".fsreceipt");
            Out("transfer " + new string('f', 32) + " complete");
            if (directReceipt) Out("file-sha256 " + new string('f', 64));
            Thread.Sleep(340);
            Out("C:\\in\\movie.bin -> C:\\out\\movie.bin (8388608 bytes, saved)");
            Thread.Sleep(280);
            return 0;
        }

        private static int ReceiveMultiOffer()
        {
            Out("listening on 192.168.1.10:9440");
            Thread.Sleep(60);
            Out("accepted 192.168.1.77:51000");
            Thread.Sleep(60);
            Out("FTX_AUTHENTICATED");
            Thread.Sleep(120);
            Out("FTX_OFFER 3 10737418240 " + HexOf("clips/../Quarterly Report 2026.pdf"));
            if (!ReadOfferDecision())
            {
                Err("offer declined by receiver");
                return 5;
            }
            Thread.Sleep(120);
            Out("FTX_PROGRESS 0 10737418240");
            Thread.Sleep(120);
            Out("FTX_PROGRESS 10737418240 10737418240");
            Out("transfer " + new string('9', 32) + " complete");
            Out("C:\\in\\clip.bin -> C:\\out\\Quarterly Report 2026.pdf (10737418240 bytes, saved)");
            return 0;
        }

        private static int DiscoverNearby()
        {
            Out("browsing for _fastshare._tcp.local. for 2s...");
            Out("FTX_NEARBY " + PairedPin + " 192.168.1.44 9555");
            Out("FTX_NEARBY " + PairedPin + " 10.0.0.9 9440");
            Out("FTX_NEARBY " + PairedPin + " 8.8.8.8 9440");
            Out("FTX_NEARBY " + new string('7', 64) + " 192.168.1.45 9441");
            Out("FTX_NEARBY " + new string('9', 64) + " 192.168.1.50 9440");
            Out("FTX_NEARBY not-a-pin 192.168.1.51 9440");
            Out("FTX_NEARBY " + PairedPin + " 192.168.1.52 0");
            Out("unrelated stdout line");
            Thread.Sleep(80);
            return 0;
        }

        private static int PairInvite(string[] args)
        {
            string mode = Environment.GetEnvironmentVariable("FAKEFTX_PAIR_MODE") ?? "success";
            Out("invitation: " + InvitationUri);
            string[] qr = new string[]
            {
                Fit("", 25),
                Fit("  \u2588\u2580\u2580\u2580\u2580\u2580\u2588 \u2584\u2580\u2584 \u2588\u2580\u2580\u2580\u2580\u2580\u2588", 25),
                Fit("  \u2588 \u2584\u2584\u2584 \u2588 \u2580 \u2580 \u2588 \u2584\u2584\u2584 \u2588", 25),
                Fit("  \u2580\u2580\u2580\u2580\u2580\u2580\u2580 \u2584 \u2584 \u2580\u2580\u2580\u2580\u2580\u2580\u2580", 25),
                Fit("", 25)
            };
            foreach (string row in qr) Out(row);
            Out("local fingerprint " + new string('1', 64));
            Out("waiting up to 120s for the other device...");
            if (mode == "timeout")
            {
                Thread.Sleep(180);
                Err("pairing timed out");
                return 1;
            }
            if (mode == "hang")
            {
                Thread.Sleep(60000);
                return 0;
            }
            if (mode == "sas-only")
            {
                // Prints SAS and the prompt, then waits for an answer without follow-up noise.
                Out("incoming pairing from " + (Environment.GetEnvironmentVariable("FAKEFTX_PAIR_PEER") ?? "192.168.1.77:51888"));
                Out("SAS: K7M2Q-9XW4P");
                Utf8Out.Write("Does the other device show the same SAS? [y/N] ");
                Utf8Out.Flush();
                string answerOnly = Console.In.ReadLine();
                if (answerOnly != null && answerOnly.Trim().ToLowerInvariant() == "y") return PairSuccess(args);
                Err("SAS mismatch; pairing aborted");
                return 2;
            }
            Thread.Sleep(120);
            Out("incoming pairing from " + (Environment.GetEnvironmentVariable("FAKEFTX_PAIR_PEER") ?? "192.168.1.77:51888"));
            Thread.Sleep(70);
            Out("SAS: K7M2Q-9XW4P");
            // Exactly like the real CLI: the question has no trailing newline, so the next line is glued to it.
            Utf8Out.Write("Does the other device show the same SAS? [y/N] ");
            Utf8Out.Flush();
            string answer = Console.In.ReadLine();
            if (answer != null && answer.Trim().ToLowerInvariant() == "y")
            {
                return PairSuccess(args);
            }
            Err("SAS mismatch; pairing aborted");
            return 2;
        }

        private static int PairSuccess(string[] args)
        {
            string trust = ValueAfter(args, "--trust");
            if (!string.IsNullOrEmpty(trust))
            {
                try
                {
                    string directory = Path.GetDirectoryName(trust);
                    if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
                    File.WriteAllText(trust, "fake-trust-store");
                }
                catch (Exception)
                {
                }
            }
            Thread.Sleep(40);
            Out("paired with Pixel 9 (" + PairedPin + ")");
            return 0;
        }

        private static int TrustRemove(string[] args)
        {
            int trustIndex = Array.IndexOf(args, "trust");
            if (trustIndex < 0 || trustIndex + 2 >= args.Length || args[trustIndex + 1] != "remove") return 64;
            string trust = ValueAfter(args, "--trust");
            if (string.IsNullOrEmpty(trust)) return 64;
            if (File.Exists(trust)) File.Delete(trust);
            Out("removed " + args[trustIndex + 2]);
            return 0;
        }

        public static string ValueAfter(string[] args, string flag)
        {
            for (int i = 0; i + 1 < args.Length; i++)
            {
                if (args[i] == flag) return args[i + 1];
            }
            return null;
        }

        private static string Fit(string value, int width)
        {
            if (value.Length >= width) return value.Substring(0, width);
            return value + new string(' ', width - value.Length);
        }
    }
}
