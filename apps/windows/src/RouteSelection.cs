using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace FastShare.Windows
{
    // Route labels used for local timing history. Each route owns a separate file.
    internal enum ShareRoute
    {
        Lan,
        AndroidDirect,
        WindowsDirect
    }

    // Estimates are advisory. They never authorize a connection or identify a peer.
    // Success time = Setup + Preparation * decimal MB + decimal MB / Rate + Verification.
    internal sealed class RouteEstimate
    {
        internal const int ReliableAttempts = 30;
        internal const int MaxVerified = 7;
        internal const int MaxOutcomes = 100;
        internal static readonly TimeSpan HistoryWindow = TimeSpan.FromDays(30);
        private const double MaxFailureSeconds = 86400.0;

        internal readonly double Setup, Rate;
        // Preparation is seconds per decimal MB; Verification is fixed seconds.
        internal readonly double Preparation, Verification;
        internal readonly int Count;
        internal readonly int Attempts, Failures;
        internal readonly bool ReliableSample;
        // True when preparation and verification were folded into Rate (legacy or coarse events).
        internal readonly bool CombinedRate;
        // Mean elapsed seconds of failed setup attempts. Zero when there are no failures.
        internal readonly double FailureSeconds;

        internal RouteEstimate(double setup, double rate, int count)
            : this(setup, 0.0, rate, 0.0, count, 0, 0, 0.0, false, false)
        {
        }

        internal RouteEstimate(double setup, double preparation, double rate, double verification, int count)
            : this(setup, preparation, rate, verification, count, 0, 0, 0.0, false, false)
        {
        }

        internal RouteEstimate(double setup, double preparation, double rate, double verification, int count,
            int attempts, int failures, double failureSeconds, bool reliableSample, bool combinedRate)
        {
            Setup = setup; Preparation = preparation; Rate = rate; Verification = verification;
            Count = count; Attempts = attempts; Failures = failures; FailureSeconds = failureSeconds;
            ReliableSample = reliableSample; CombinedRate = combinedRate;
        }

        private static bool Finite(double value)
        {
            return !double.IsNaN(value) && !double.IsInfinity(value);
        }

        internal static bool ValidSetup(double setup)
        {
            return Finite(setup) && setup >= 0 && setup <= 300;
        }

        internal static bool Valid(double setup, double rate)
        {
            return ValidSetup(setup) && Finite(rate) && rate > 0 && rate <= 5000;
        }

        internal static bool Valid(double setup, double preparation, double rate, double verification)
        {
            return Valid(setup, rate) && Finite(preparation) && preparation >= 0 && preparation <= 300
                && Finite(verification) && verification >= 0 && verification <= 300;
        }

        internal static bool ValidFailureSeconds(double seconds)
        {
            return Finite(seconds) && seconds >= 0 && seconds <= MaxFailureSeconds;
        }

        internal static bool Valid(RouteEstimate estimate)
        {
            return estimate != null
                && Valid(estimate.Setup, estimate.Preparation, estimate.Rate, estimate.Verification)
                && estimate.Count >= 0
                && estimate.Attempts >= 0 && estimate.Failures >= 0 && estimate.Failures <= estimate.Attempts
                && Finite(estimate.FailureSeconds) && estimate.FailureSeconds >= 0
                && (!estimate.ReliableSample || (estimate.Attempts >= ReliableAttempts && estimate.Count > 0))
                && (!estimate.CombinedRate || (estimate.Preparation == 0 && estimate.Verification == 0));
        }

        internal double Seconds(long bytes)
        {
            if (bytes < 0 || !Valid(this)) return double.PositiveInfinity;
            double megabytes = bytes / 1000000.0;
            double seconds = Setup + Preparation * megabytes + megabytes / Rate + Verification;
            return Finite(seconds) ? seconds : double.PositiveInfinity;
        }

        // One attempt on this route, then at most one fallback success if it fails.
        // Sparse history is success-only; the fallback is supplied by the caller and never recursed into.
        internal double ExpectedSeconds(long bytes, double fallbackSeconds)
        {
            if (bytes < 0 || !Finite(fallbackSeconds) || fallbackSeconds < 0) return double.PositiveInfinity;
            double success = Seconds(bytes);
            if (!Finite(success)) return double.PositiveInfinity;
            if (!ReliableSample) return success;
            double probability = (Attempts - Failures) / (double)Attempts;
            double meanFailure = Failures == 0 ? 0.0 : FailureSeconds;
            double expected = probability * success + (1.0 - probability) * (meanFailure + fallbackSeconds);
            return Finite(expected) ? expected : double.PositiveInfinity;
        }

        internal static bool? ChooseDirect(long bytes, RouteEstimate lan, RouteEstimate direct)
        {
            double local = lan == null ? double.PositiveInfinity : lan.Seconds(bytes);
            double p2p = direct == null || !DirectSend.ValidSize(bytes)
                ? double.PositiveInfinity : direct.Seconds(bytes);
            if (p2p >= 3600) p2p = double.PositiveInfinity;
            if (double.IsInfinity(local) && double.IsInfinity(p2p)) return null;
            return p2p < local;
        }

        internal string Describe(long bytes)
        {
            double seconds = Seconds(bytes);
            if (!Finite(seconds)) return "unavailable estimate";
            double preparationSeconds = Preparation * (bytes / 1000000.0);
            var text = new StringBuilder();
            text.AppendFormat(CultureInfo.CurrentCulture, "{0:N1} s (", seconds);
            if (CombinedRate)
                text.AppendFormat(CultureInfo.CurrentCulture, "{0:N1} s setup + {1:N1} MB/s combined rate fallback", Setup, Rate);
            else if (Preparation == 0 && Verification == 0)
                text.AppendFormat(CultureInfo.CurrentCulture, "{0:N1} s setup + {1:N1} MB/s", Setup, Rate);
            else
                text.AppendFormat(CultureInfo.CurrentCulture, "{0:N1} s setup + {1:N2} s prep + {2:N1} MB/s + {3:N1} s verify",
                    Setup, preparationSeconds, Rate, Verification);
            if (Count == 0)
                text.Append("; initial estimate, 0 verified sends");
            else
                text.AppendFormat(CultureInfo.CurrentCulture, "; {0} verified {1}", Count, Count == 1 ? "send" : "sends");
            text.AppendFormat(CultureInfo.CurrentCulture, ", {0} {1}, {2} failed",
                Attempts, Attempts == 1 ? "attempt" : "attempts", Failures);
            // Do not surface an empirical probability until there are enough attempts and verified history.
            if (ReliableSample)
            {
                double probability = (Attempts - Failures) / (double)Attempts;
                text.AppendFormat(CultureInfo.CurrentCulture, ", {0:N0}% established", probability * 100.0);
            }
            text.Append(")");
            return text.ToString();
        }
    }

    // Same measurement boundary on both routes: start to TLS authentication
    // (plus Direct discovery/join), then preparation through WaitingForReceiver;
    // the receiver review interval is excluded. Payload rate runs from the first
    // zero-byte progress to the last pre-commit progress (the final byte event is
    // not used). Fixed verification is the elapsed tail minus the payload time
    // extrapolated to all bytes, so bytes after the last sample are not counted twice.
    // Negative residuals, incoherent final timestamps or coarse zero-to-final
    // progress use the labeled combined rate over preparation, payload and verification.
    internal sealed class SendObservation
    {
        private double authenticated = -1, waiting = -1, first = -1;
        private double lastPayload = -1, lastProgress = -1, finalProgress = -1;
        private long total, done, lastPayloadBytes, saved;
        private bool invalid, complete, savedSeen;

        // Authentication is tracked independently from later throughput or skip invalidation.
        internal bool Authenticated
        {
            get { return authenticated >= 0; }
        }

        private static bool ValidTime(double now)
        {
            return !double.IsNaN(now) && !double.IsInfinity(now) && now >= 0;
        }

        internal void Observe(EngineEvent e, double now)
        {
            if (e == null) return;
            switch (e.Kind)
            {
                case EngineEventKind.Authenticated:
                    if (authenticated >= 0 || !ValidTime(now)) invalid = true;
                    else authenticated = now;
                    break;
                case EngineEventKind.WaitingForReceiver:
                    if (waiting >= 0 || !ValidTime(now)) invalid = true;
                    else waiting = now;
                    break;
                case EngineEventKind.Progress:
                    if (!ValidTime(now)) { invalid = true; break; }
                    if (first < 0)
                    {
                        if (e.Bytes != 0) { invalid = true; break; }
                        first = now;
                        total = e.TotalBytes;
                    }
                    else if (now < first || (lastProgress >= 0 && now < lastProgress))
                    {
                        invalid = true;
                    }
                    lastProgress = now;
                    if (e.TotalBytes != total || e.Bytes < done || e.Bytes > total) invalid = true;
                    done = e.Bytes;
                    if (e.Bytes == total && total > 0) finalProgress = now;
                    // Keep only progress strictly before the final byte; the commit event is avoided.
                    if (e.Bytes > 0 && e.Bytes < total)
                    {
                        if (now <= first) invalid = true;
                        else { lastPayload = now; lastPayloadBytes = e.Bytes; }
                    }
                    break;
                case EngineEventKind.TransferComplete: complete = true; break;
                case EngineEventKind.FileSkipped: invalid = true; break;
                case EngineEventKind.FileSaved:
                    if (savedSeen) invalid = true;
                    savedSeen = true;
                    saved = e.Bytes;
                    break;
            }
        }

        internal RouteEstimate Finish(double elapsed, double extraSetup, bool verified)
        {
            if (!verified || invalid || !complete || !savedSeen || authenticated < 0 || waiting < authenticated ||
                first < waiting || !ValidTime(elapsed) || elapsed <= first || done != total || saved != total ||
                total < 1000000 || !DirectSend.ValidSize(total) ||
                !RouteEstimate.ValidSetup(extraSetup) ||
                !RouteEstimate.ValidSetup(extraSetup + authenticated)) return null;
            double setup = extraSetup + authenticated;
            double preparationSeconds = waiting - authenticated;
            double elapsedSeconds = elapsed - first;
            double totalMegabytes = total / 1000000.0;
            if (elapsedSeconds <= 0) return null;
            if (lastPayload >= 0 && lastPayload > first && lastPayload < elapsed &&
                lastPayloadBytes > 0 && lastPayloadBytes < total &&
                (finalProgress < 0 || (finalProgress >= lastPayload && finalProgress <= elapsed)))
            {
                double payloadSeconds = lastPayload - first;
                double payloadRate = lastPayloadBytes / 1000000.0 / payloadSeconds;
                // Payload rate already extrapolates all bytes; only the residual after that
                // payload finish is fixed verification. Negative or incoherent tails fall back.
                double residual = elapsedSeconds - totalMegabytes / payloadRate;
                if (residual >= 0)
                {
                    var separated = new RouteEstimate(setup, preparationSeconds / totalMegabytes, payloadRate, residual, 1);
                    if (RouteEstimate.Valid(separated)) return separated;
                }
            }
            double combinedSeconds = preparationSeconds + elapsedSeconds;
            if (combinedSeconds <= 0) return null;
            double combinedRate = totalMegabytes / combinedSeconds;
            var combined = new RouteEstimate(setup, 0.0, combinedRate, 0.0, 1, 0, 0, 0.0, false, true);
            return RouteEstimate.Valid(combined) ? combined : null;
        }
    }

    internal sealed class RouteHistory
    {
        private readonly string path;
        private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
        private static readonly object Gate = new object();
        private const long MaxFileBytes = 32768;

        internal RouteHistory(string root, string pin, bool direct)
            : this(root, pin, direct ? "direct" : "lan")
        {
        }

        internal RouteHistory(string root, string pin, ShareRoute route)
            : this(root, pin, RouteLabel(route))
        {
        }

        private static string RouteLabel(ShareRoute route)
        {
            switch (route)
            {
                case ShareRoute.Lan: return "lan";
                case ShareRoute.AndroidDirect: return "android-direct";
                case ShareRoute.WindowsDirect: return "windows-direct";
                default: throw new ArgumentOutOfRangeException("route");
            }
        }

        private RouteHistory(string root, string pin, string label)
        {
            if (root == null) throw new ArgumentNullException("root");
            if (pin == null) throw new ArgumentNullException("pin");
            using (var sha = SHA256.Create())
            {
                string key = BitConverter.ToString(sha.ComputeHash(Encoding.ASCII.GetBytes(pin.ToLowerInvariant()))).Replace("-", "");
                path = Path.Combine(root, "route-" + key + "-" + label + ".csv");
            }
        }

        private sealed class Sample
        {
            internal long Ticks;
            internal double Setup, Preparation, Rate, Verification;
            internal bool Combined;
        }

        private sealed class Outcome
        {
            internal long Ticks;
            internal bool Success;
            internal double FailureSeconds;
        }

        private sealed class History
        {
            internal List<Sample> Verified = new List<Sample>();
            internal List<Outcome> Outcomes = new List<Outcome>();
        }

        private History Read()
        {
            var history = new History();
            if (!File.Exists(path)) return history;
            var info = new FileInfo(path);
            if (info.Length > MaxFileBytes || (info.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Unexpected timing file");
            var now = DateTime.UtcNow;
            long oldest = now.Subtract(RouteEstimate.HistoryWindow).Ticks;
            long newest = now.Ticks;
            foreach (var line in File.ReadAllLines(path))
            {
                var parts = line.Split(',');
                long ticks;
                if (parts.Length == 3)
                {
                    // Legacy rows folded preparation and verification into the rate.
                    double setup, rate;
                    if (long.TryParse(parts[0], NumberStyles.None, Inv, out ticks) && InWindow(ticks, oldest, newest)
                        && double.TryParse(parts[1], NumberStyles.Float, Inv, out setup)
                        && double.TryParse(parts[2], NumberStyles.Float, Inv, out rate)
                        && RouteEstimate.Valid(setup, rate))
                        history.Verified.Add(new Sample { Ticks = ticks, Setup = setup, Rate = rate, Combined = true });
                }
                else if (parts.Length == 4 && parts[0] == "E")
                {
                    int success;
                    double failure;
                    if (long.TryParse(parts[1], NumberStyles.None, Inv, out ticks) && InWindow(ticks, oldest, newest)
                        && int.TryParse(parts[2], NumberStyles.None, Inv, out success)
                        && (success == 0 || success == 1)
                        && double.TryParse(parts[3], NumberStyles.Float, Inv, out failure))
                    {
                        if (success == 1 && failure == 0.0)
                            history.Outcomes.Add(new Outcome { Ticks = ticks, Success = true });
                        else if (success == 0 && RouteEstimate.ValidFailureSeconds(failure))
                            history.Outcomes.Add(new Outcome { Ticks = ticks, Success = false, FailureSeconds = failure });
                    }
                }
                else if (parts.Length == 7 && parts[0] == "V")
                {
                    double setup, preparation, rate, verification;
                    int combined;
                    if (long.TryParse(parts[1], NumberStyles.None, Inv, out ticks) && InWindow(ticks, oldest, newest)
                        && double.TryParse(parts[2], NumberStyles.Float, Inv, out setup)
                        && double.TryParse(parts[3], NumberStyles.Float, Inv, out preparation)
                        && double.TryParse(parts[4], NumberStyles.Float, Inv, out rate)
                        && double.TryParse(parts[5], NumberStyles.Float, Inv, out verification)
                        && int.TryParse(parts[6], NumberStyles.None, Inv, out combined)
                        && (combined == 0 || combined == 1)
                        && RouteEstimate.Valid(setup, preparation, rate, verification)
                        && (combined == 0 || (preparation == 0 && verification == 0)))
                        history.Verified.Add(new Sample { Ticks = ticks, Setup = setup, Preparation = preparation,
                            Rate = rate, Verification = verification, Combined = combined == 1 });
                }
            }
            history.Verified = history.Verified.OrderByDescending(s => s.Ticks).Take(RouteEstimate.MaxVerified).ToList();
            history.Outcomes = history.Outcomes.OrderByDescending(o => o.Ticks).Take(RouteEstimate.MaxOutcomes).ToList();
            return history;
        }

        private static bool InWindow(long ticks, long oldest, long newest)
        {
            return ticks >= oldest && ticks <= newest;
        }

        private static string FormatSample(Sample s)
        {
            return string.Format(Inv, "V,{0},{1:R},{2:R},{3:R},{4:R},{5}",
                s.Ticks, s.Setup, s.Preparation, s.Rate, s.Verification, s.Combined ? 1 : 0);
        }

        private static string FormatOutcome(Outcome o)
        {
            return string.Format(Inv, "E,{0},{1},{2:R}",
                o.Ticks, o.Success ? 1 : 0, o.Success ? 0.0 : o.FailureSeconds);
        }

        private void Trim(History history)
        {
            var now = DateTime.UtcNow;
            long oldest = now.Subtract(RouteEstimate.HistoryWindow).Ticks;
            long newest = now.Ticks;
            history.Verified.RemoveAll(s => !InWindow(s.Ticks, oldest, newest));
            history.Outcomes.RemoveAll(o => !InWindow(o.Ticks, oldest, newest));
            history.Verified = history.Verified.OrderByDescending(s => s.Ticks).Take(RouteEstimate.MaxVerified).ToList();
            history.Outcomes = history.Outcomes.OrderByDescending(o => o.Ticks).Take(RouteEstimate.MaxOutcomes).ToList();
        }

        private void Commit(History history)
        {
            string temp = path + "." + Guid.NewGuid().ToString("N");
            try
            {
                var lines = new List<string>();
                lines.AddRange(history.Verified.Take(RouteEstimate.MaxVerified).Select(FormatSample));
                lines.AddRange(history.Outcomes.Take(RouteEstimate.MaxOutcomes).Select(FormatOutcome));
                File.WriteAllLines(temp, lines);
                if (File.Exists(path)) File.Replace(temp, path, null);
                else File.Move(temp, path);
            }
            catch (Exception) { /* Optional local history cannot block sending. */ }
            finally { try { File.Delete(temp); } catch (Exception) { } }
        }

        private static double Median(IEnumerable<double> values)
        {
            var ordered = values.OrderBy(x => x).ToArray();
            return (ordered[(ordered.Length - 1) / 2] + ordered[ordered.Length / 2]) / 2;
        }

        private static RouteEstimate WithReliability(RouteEstimate initial, History history, bool hasVerifiedHistory)
        {
            int failures = history.Outcomes.Count(o => !o.Success);
            double failureSeconds = failures == 0 ? 0.0 : history.Outcomes.Where(o => !o.Success).Sum(o => o.FailureSeconds) / failures;
            bool reliable = hasVerifiedHistory && history.Outcomes.Count >= RouteEstimate.ReliableAttempts;
            return new RouteEstimate(initial.Setup, initial.Preparation, initial.Rate, initial.Verification, initial.Count,
                history.Outcomes.Count, failures, failureSeconds, reliable, initial.CombinedRate);
        }

        internal RouteEstimate Estimate(RouteEstimate initial)
        {
            if (initial == null) return null;
            History history = null;
            lock (Gate)
            {
                try { history = Read(); }
                catch (Exception) { return initial; /* Optional local history cannot block sending. */ }
            }
            if (history.Verified.Count == 0)
            {
                if (history.Outcomes.Count == 0) return initial;
                return WithReliability(initial, history, false);
            }
            // Legacy-style samples without preparation or verification are combined-rate fallbacks.
            // Never mix models: use the majority cohort of the latest seven, with ties preferring separated.
            var separated = history.Verified.Where(s => !(s.Combined || (s.Preparation == 0 && s.Verification == 0))).ToList();
            var combinedRows = history.Verified.Where(s => s.Combined || (s.Preparation == 0 && s.Verification == 0)).ToList();
            bool combined = combinedRows.Count > separated.Count;
            var used = combined ? combinedRows : separated;
            double setup = Median(used.Select(s => s.Setup));
            double preparation = Median(used.Select(s => s.Preparation));
            double rate = Median(used.Select(s => s.Rate));
            double verification = Median(used.Select(s => s.Verification));
            int failures = history.Outcomes.Count(o => !o.Success);
            double failureSeconds = failures == 0 ? 0.0 : history.Outcomes.Where(o => !o.Success).Sum(o => o.FailureSeconds) / failures;
            bool reliable = history.Outcomes.Count >= RouteEstimate.ReliableAttempts;
            var estimate = new RouteEstimate(setup, combined ? 0.0 : preparation, rate, combined ? 0.0 : verification,
                used.Count, history.Outcomes.Count, failures, failureSeconds, reliable, combined);
            return RouteEstimate.Valid(estimate) ? estimate : initial;
        }

        internal void Record(RouteEstimate sample)
        {
            if (!RouteEstimate.Valid(sample)) return;
            lock (Gate)
            {
                try
                {
                    var history = Read();
                    long ticks = DateTime.UtcNow.Ticks;
                    bool combined = sample.CombinedRate || (sample.Preparation == 0 && sample.Verification == 0);
                    history.Verified.Insert(0, new Sample { Ticks = ticks, Setup = sample.Setup,
                        Preparation = sample.Preparation, Rate = sample.Rate, Verification = sample.Verification,
                        Combined = combined });
                    history.Outcomes.Insert(0, new Outcome { Ticks = ticks, Success = true });
                    Trim(history);
                    Commit(history);
                }
                catch (Exception) { /* Delivery has already succeeded. */ }
            }
        }

        // An authenticated transfer that was not verified still tells us setup succeeded.
        internal void RecordEstablished()
        {
            lock (Gate)
            {
                try
                {
                    var history = Read();
                    history.Outcomes.Insert(0, new Outcome { Ticks = DateTime.UtcNow.Ticks, Success = true });
                    Trim(history);
                    Commit(history);
                }
                catch (Exception) { /* Optional local history cannot block sending. */ }
            }
        }

        // A setup failure contributes elapsed time spent before giving up, never throughput.
        internal void RecordFailure(double elapsedSeconds)
        {
            if (!RouteEstimate.ValidFailureSeconds(elapsedSeconds)) return;
            lock (Gate)
            {
                try
                {
                    var history = Read();
                    history.Outcomes.Insert(0, new Outcome { Ticks = DateTime.UtcNow.Ticks, Success = false,
                        FailureSeconds = elapsedSeconds });
                    Trim(history);
                    Commit(history);
                }
                catch (Exception) { /* Optional local history cannot block sending. */ }
            }
        }

        internal void Forget()
        {
            lock (Gate) try { File.Delete(path); } catch (Exception) { }
        }
    }
}
