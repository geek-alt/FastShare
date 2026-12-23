using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace FastShare.Windows
{
    // Estimates are advisory. They never authorize a connection or identify a peer.
    internal sealed class RouteEstimate
    {
        internal readonly double Setup, Rate;
        internal readonly int Count;

        internal RouteEstimate(double setup, double rate, int count)
        {
            Setup = setup; Rate = rate; Count = count;
        }

        internal double Seconds(long bytes)
        {
            if (bytes < 0 || !Valid(Setup, Rate)) return double.PositiveInfinity;
            return Setup + bytes / 1000000.0 / Rate;
        }

        internal static bool Valid(double setup, double rate)
        {
            return setup >= 0 && setup <= 300 && rate > 0 && rate <= 5000;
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
            return string.Format(CultureInfo.CurrentCulture, "{0:N1} s  ({1:N1} s setup + {2:N1} MB/s, {3})",
                Seconds(bytes), Setup, Rate, Count == 0 ? "initial estimate" :
                Count == 1 ? "1 verified send" : Count + " verified sends");
        }
    }

    // Same measurement boundary on both routes: start to TLS authentication
    // (plus Direct discovery/join), then preparation and payload through commit.
    // Exclude the receiver review interval from the rate.
    internal sealed class SendObservation
    {
        private double authenticated = -1, waiting = -1, first = -1;
        private long total, done, saved;
        private bool invalid, complete;

        internal void Observe(EngineEvent e, double now)
        {
            switch (e.Kind)
            {
                case EngineEventKind.Authenticated:
                    if (authenticated >= 0) invalid = true;
                    authenticated = now;
                    break;
                case EngineEventKind.WaitingForReceiver:
                    if (waiting >= 0) invalid = true;
                    waiting = now;
                    break;
                case EngineEventKind.Progress:
                    if (first < 0)
                    {
                        if (e.Bytes != 0) invalid = true;
                        first = now;
                        total = e.TotalBytes;
                    }
                    if (e.TotalBytes != total || e.Bytes < done || e.Bytes > total) invalid = true;
                    done = e.Bytes;
                    break;
                case EngineEventKind.TransferComplete: complete = true; break;
                case EngineEventKind.FileSkipped: invalid = true; break;
                case EngineEventKind.FileSaved:
                    if (saved != 0) invalid = true;
                    saved = e.Bytes;
                    break;
            }
        }

        internal RouteEstimate Finish(double elapsed, double extraSetup, bool verified)
        {
            if (!verified || invalid || !complete || authenticated < 0 || waiting < authenticated ||
                first < waiting || elapsed <= first || done != total || saved != total ||
                total < 1000000 || !DirectSend.ValidSize(total)) return null;
            double seconds = waiting - authenticated + elapsed - first;
            double setup = extraSetup + authenticated;
            double rate = total / 1000000.0 / seconds;
            return RouteEstimate.Valid(setup, rate) ? new RouteEstimate(setup, rate, 1) : null;
        }
    }

    internal sealed class RouteHistory
    {
        private readonly string path;
        private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
        private static readonly object Gate = new object();

        internal RouteHistory(string root, string pin, bool direct)
        {
            using (var sha = SHA256.Create())
            {
                string key = BitConverter.ToString(sha.ComputeHash(Encoding.ASCII.GetBytes(pin.ToLowerInvariant()))).Replace("-", "");
                path = Path.Combine(root, "route-" + key + (direct ? "-direct" : "-lan") + ".csv");
            }
        }

        private sealed class Sample
        {
            internal long Ticks;
            internal double Setup, Rate;
            public override string ToString()
            {
                return string.Format(Inv, "{0},{1:R},{2:R}", Ticks, Setup, Rate);
            }
        }

        private List<Sample> Read()
        {
            var samples = new List<Sample>();
            if (!File.Exists(path)) return samples;
            var info = new FileInfo(path);
            if (info.Length > 4096 || (info.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Unexpected timing file");
            var now = DateTime.UtcNow;
            foreach (var line in File.ReadAllLines(path))
            {
                var parts = line.Split(',');
                var s = new Sample();
                if (parts.Length == 3 && long.TryParse(parts[0], NumberStyles.None, Inv, out s.Ticks)
                    && s.Ticks >= now.AddDays(-30).Ticks && s.Ticks <= now.Ticks
                    && double.TryParse(parts[1], NumberStyles.Float, Inv, out s.Setup)
                    && double.TryParse(parts[2], NumberStyles.Float, Inv, out s.Rate)
                    && RouteEstimate.Valid(s.Setup, s.Rate)) samples.Add(s);
            }
            return samples.OrderByDescending(s => s.Ticks).Take(7).ToList();
        }

        private static double Median(IEnumerable<double> values)
        {
            var ordered = values.OrderBy(x => x).ToArray();
            return (ordered[(ordered.Length - 1) / 2] + ordered[ordered.Length / 2]) / 2;
        }

        internal RouteEstimate Estimate(RouteEstimate initial)
        {
            lock (Gate) try
            {
                var samples = Read();
                if (samples.Count > 0)
                    return new RouteEstimate(Median(samples.Select(s => s.Setup)), Median(samples.Select(s => s.Rate)), samples.Count);
            }
            catch (Exception) { /* Optional local history cannot block sending. */ }
            return initial;
        }

        internal void Record(RouteEstimate sample)
        {
            if (sample == null || !RouteEstimate.Valid(sample.Setup, sample.Rate)) return;
            lock (Gate)
            {
                string temp = path + "." + Guid.NewGuid().ToString("N");
                try
                {
                    var samples = Read();
                    samples.Insert(0, new Sample { Ticks = DateTime.UtcNow.Ticks, Setup = sample.Setup, Rate = sample.Rate });
                    File.WriteAllLines(temp, samples.Take(7).Select(s => s.ToString()));
                    if (File.Exists(path)) File.Replace(temp, path, null);
                    else File.Move(temp, path);
                }
                catch (Exception) { /* Delivery has already succeeded. */ }
                finally { try { File.Delete(temp); } catch (Exception) { } }
            }
        }

        internal void Forget()
        {
            lock (Gate) try { File.Delete(path); } catch (Exception) { }
        }
    }
}
