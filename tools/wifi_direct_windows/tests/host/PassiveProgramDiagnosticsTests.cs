using System;
using System.Collections.Generic;
using System.IO;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.WiFiDirect.Windows.Host.Tests
{
    public static class PassiveProgramDiagnosticsTests
    {
        public static void PassiveProgramSpacesFirstSampleAfterWorkerBaseline()
        {
            H.Equal(1075.5, PassiveProgram.FirstSampleDue(1000.5, 75, true), "worker cadence");
            H.Equal(1000.5, PassiveProgram.FirstSampleDue(1000.5, 75, false), "no worker baseline");
        }

        private sealed class GateRun
        {
            public int Exit;
            public string Output = "";
            public int WarmupCalls;
            public int Captures;
            public int AssociationCalls;
        }

        private static PassiveRawObservation Raw(
            bool? wifi = true, bool? vpn = true, bool? routes = true, bool? foreground = true, bool? tcp = true)
        {
            return new PassiveRawObservation
            {
                Wifi = wifi,
                Vpn = vpn,
                Routes = routes,
                Foreground = foreground,
                Tcp = tcp
            };
        }

        private static GateRun Run(
            bool warmupOk,
            PassiveRawObservation raw,
            bool? association,
            bool associationThrow = false,
            bool captureThrow = false)
        {
            MockPassiveSignalSource source = new MockPassiveSignalSource();
            source.Handler = delegate
            {
                if (captureThrow) throw new InvalidOperationException("capture failure");
                return raw;
            };
            MockAssociationProvider associationProvider = new MockAssociationProvider
            {
                Value = association,
                Throw = associationThrow
            };
            StringWriter writer = new StringWriter();
            int warmupCalls = 0;
            long tick = 424242L;
            double mono = 1000.0;
            int exit = PassiveProgram.RunBaselineGate(
                delegate { warmupCalls++; return warmupOk; },
                source,
                associationProvider,
                writer,
                delegate { return tick; },
                delegate { double value = mono; mono += 250.0; return value; });
            return new GateRun
            {
                Exit = exit,
                Output = writer.ToString(),
                WarmupCalls = warmupCalls,
                Captures = source.Captures,
                AssociationCalls = associationProvider.Calls
            };
        }

        private static Dictionary<string, object> ParseSingle(GateRun run, string label)
        {
            H.True(run.Output.EndsWith("\n", StringComparison.Ordinal), label + " terminal newline");
            string line = run.Output.Substring(0, run.Output.Length - 1);
            H.False(line.Contains("\n") || line.Contains("\r"), label + " exactly one compact line");
            Dictionary<string, object> parsed;
            string error;
            H.True(MiniJson.TryParseObject(line, out parsed, out error), label + " JSON parses: " + error);
            string[] keys = { "version", "endpoint", "seq", "sampled_ms", "elapsed_ms", "healthy", "reason", "checks" };
            H.Equal(keys.Length, parsed.Count, label + " exact top-level schema keys");
            foreach (string key in keys) H.True(parsed.ContainsKey(key), label + " key " + key);
            H.Equal(1L, parsed["version"], label + " schema version");
            H.Equal("windows", parsed["endpoint"], label + " endpoint");
            H.Equal(1L, parsed["seq"], label + " terminal seq");
            H.Equal(424242L, parsed["sampled_ms"], label + " fresh sampled_ms");
            return parsed;
        }

        private static bool? NullableBool(Dictionary<string, object> checks, string key)
        {
            H.True(checks.ContainsKey(key), "checks key present " + key);
            object value = checks[key];
            if (value == null) return null;
            H.True(value is bool, "checks key bool/null " + key);
            return (bool)value;
        }

        [HostTest]
        public static void PassiveProgramBaselineRawFailuresEmitOneTerminalSampleWithoutRetry()
        {
            string[] names = { "wifi", "vpn", "routes", "foreground", "tcp" };
            string[] unknownReasons = { "wifi_unknown", "vpn_unknown", "routes_unknown", "foreground_unknown", "tcp_unknown" };
            string[] downReasons = { "wifi_disconnected", "vpn_inactive", "routes_missing", "foreground_lost", "tcp_lost" };
            for (int i = 0; i < names.Length; i++)
            {
                for (int mode = 0; mode < 2; mode++)
                {
                    bool? bad = mode == 0 ? (bool?)null : false;
                    PassiveRawObservation raw;
                    switch (names[i])
                    {
                        case "wifi": raw = Raw(wifi: bad); break;
                        case "vpn": raw = Raw(vpn: bad); break;
                        case "routes": raw = Raw(routes: bad); break;
                        case "foreground": raw = Raw(foreground: bad); break;
                        default: raw = Raw(tcp: bad); break;
                    }
                    string expectedReason = mode == 0 ? unknownReasons[i] : downReasons[i];
                    GateRun run = Run(true, raw, false);
                    H.Equal(1, run.Exit, names[i] + " nonzero exit");
                    H.Equal(1, run.WarmupCalls, names[i] + " warmup once");
                    H.Equal(1, run.Captures, names[i] + " no extra Capture after failure");
                    H.Equal(0, run.AssociationCalls, names[i] + " association not observed after raw failure");
                    Dictionary<string, object> parsed = ParseSingle(run, names[i] + "/" + mode);
                    H.Equal(false, parsed["healthy"], names[i] + " terminal unhealthy");
                    H.Equal(expectedReason, parsed["reason"], names[i] + " fixed existing reason");
                    H.Equal(250L, parsed["elapsed_ms"], names[i] + " cold elapsed recorded");
                    Dictionary<string, object> checks = (Dictionary<string, object>)parsed["checks"];
                    for (int check = 0; check < names.Length; check++)
                    {
                        bool? actual = NullableBool(checks, names[check]);
                        if (check == i) H.Equal(bad, actual, names[i] + " failed check preserved");
                        else H.Equal(true, actual, names[i] + " other raw check true");
                    }
                    H.Equal(null, NullableBool(checks, "association"), names[i] + " association unknown without observation");
                }
            }

            // Capture exception is a baseline failure without retry; raw null maps wifi_unknown.
            GateRun threw = Run(true, null, true, captureThrow: true);
            H.Equal(1, threw.Exit, "capture exception nonzero exit");
            H.Equal(1, threw.Captures, "capture exception no retry");
            H.Equal(0, threw.AssociationCalls, "capture exception no association observation");
            Dictionary<string, object> thrown = ParseSingle(threw, "capture_throw");
            H.Equal(false, thrown["healthy"], "capture exception unhealthy");
            H.Equal("wifi_unknown", thrown["reason"], "capture exception fixed reason");
            H.Equal(250L, thrown["elapsed_ms"], "capture exception cold elapsed");
            Dictionary<string, object> thrownChecks = (Dictionary<string, object>)thrown["checks"];
            foreach (string key in new[] { "wifi", "vpn", "routes", "foreground", "tcp", "association" })
            {
                H.Equal(null, NullableBool(thrownChecks, key), "capture exception check unknown " + key);
            }
        }

        [HostTest]
        public static void PassiveProgramAssociationBaselineFailuresEmitSpecificFixedReason()
        {
            bool?[] values = { false, null, true };
            bool[] throwing = { false, false, true };
            string[] expected = { "association_lost", "association_unknown", "association_unknown" };
            for (int i = 0; i < values.Length; i++)
            {
                GateRun run = Run(true, Raw(), values[i], associationThrow: throwing[i]);
                H.Equal(1, run.Exit, "association case exit " + i);
                H.Equal(1, run.Captures, "association case one Capture " + i);
                H.Equal(1, run.AssociationCalls, "association case one Observe " + i);
                Dictionary<string, object> parsed = ParseSingle(run, "association_" + i);
                H.Equal(false, parsed["healthy"], "association case unhealthy " + i);
                H.Equal(expected[i], parsed["reason"], "association case fixed reason " + i);
                H.Equal(250L, parsed["elapsed_ms"], "association case cold elapsed " + i);
                Dictionary<string, object> checks = (Dictionary<string, object>)parsed["checks"];
                foreach (string key in new[] { "wifi", "vpn", "routes", "foreground", "tcp" })
                {
                    H.Equal(true, NullableBool(checks, key), "association case raw check true " + key);
                }
                bool? expectedAssociation = throwing[i] ? (bool?)null : values[i];
                H.Equal(expectedAssociation, NullableBool(checks, "association"), "association case check value " + i);
            }
        }

        [HostTest]
        public static void PassiveProgramWarmupFailureEmitsTcpUnknownWithoutCaptureAndBaselineSuccessStaysSilent()
        {
            GateRun failed = Run(false, null, true);
            H.Equal(1, failed.Exit, "warmup failure nonzero exit");
            H.Equal(1, failed.WarmupCalls, "warmup attempted once");
            H.Equal(0, failed.Captures, "warmup failure performs no Capture");
            H.Equal(0, failed.AssociationCalls, "warmup failure performs no association observation");
            Dictionary<string, object> parsed = ParseSingle(failed, "warmup_failure");
            H.Equal(false, parsed["healthy"], "warmup failure unhealthy");
            H.Equal("tcp_unknown", parsed["reason"], "warmup failure tcp_unknown");
            H.Equal(0L, parsed["elapsed_ms"], "warmup failure zero elapsed terminal sample");
            Dictionary<string, object> checks = (Dictionary<string, object>)parsed["checks"];
            foreach (string key in new[] { "wifi", "vpn", "routes", "foreground", "tcp", "association" })
            {
                H.Equal(null, NullableBool(checks, key), "warmup failure check unknown " + key);
            }

            GateRun ok = Run(true, Raw(), true);
            H.Equal(0, ok.Exit, "healthy baseline passes with zero exit");
            H.Equal("", ok.Output, "healthy baseline emits no terminal failure sample");
            H.Equal(1, ok.WarmupCalls, "healthy baseline warms once");
            H.Equal(1, ok.Captures, "healthy baseline captures once");
            H.Equal(1, ok.AssociationCalls, "healthy baseline observes association once");
        }
    }
}
