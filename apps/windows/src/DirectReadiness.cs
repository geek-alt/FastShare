using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Windows.Devices.Enumeration;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.Windows
{
    internal static class DirectReadiness
    {
        // A saved association may have no enabled device interface. Do not select by display name.
        internal const string Query = "System.Devices.Aep.ProtocolId:=\"{0407d24e-53de-4c9a-9ba1-9ced54641188}\" AND System.Devices.Aep.IsPaired:=System.StructuredQueryType.Boolean#True";

        private static async Task<Tuple<int,int>> SavedAsync(CancellationToken token)
        {
            var records = await DeviceInformation.FindAllAsync(Query,
                new string[] { "System.Devices.Aep.IsPaired", "System.Devices.Aep.IsPresent" }, DeviceInformationKind.AssociationEndpoint)
                .AsTask(token).ConfigureAwait(false);
            var ids = new HashSet<string>(StringComparer.Ordinal);
            var present = new HashSet<string>(StringComparer.Ordinal);
            foreach (DeviceInformation item in records)
            {
                if (item.Id.StartsWith("WiFiDirect#", StringComparison.OrdinalIgnoreCase)
                    && item.Pairing != null && item.Pairing.IsPaired)
                {
                    ids.Add(item.Id);
                    object visible;
                    if (item.Properties.TryGetValue("System.Devices.Aep.IsPresent", out visible)
                        && visible is bool && (bool)visible) present.Add(item.Id);
                }
            }
            return Tuple.Create(ids.Count, present.Count);
        }

        internal static async Task<string> CheckAsync(CancellationToken token)
        {
            var count = await SavedAsync(token).ConfigureAwait(false);
            var summary = "Saved Wi-Fi Direct records: " + count.Item1 +
                ". Reported present: " + count.Item2 + ". ";
            if (count.Item1 == 0) return summary + "No paired endpoint found.";
            PassiveForegroundSelection selection;
            using (var process = Process.GetCurrentProcess())
                if (!PassiveForegroundSelection.TryCreateKnown((uint)process.Id, out selection))
                    return summary + "Cannot verify FastShare foreground ownership.";
            using (var source = new NativeWindowsPassiveSource(selection))
            using (var association = new NativeWindowsAssociationProvider())
            {
                for (int i = 0; i <= 8; ++i)
                {
                    if (i > 0) await Task.Delay(250, token).ConfigureAwait(false);
                    token.ThrowIfCancellationRequested();
                    if (!source.SelectPersistentControls(i == 8))
                        return summary + "Cannot establish persistent TCP controls.";
                }
                var clock = Stopwatch.StartNew();
                int samples = 0;
                long last = 0;
                while (true)
                {
                    token.ThrowIfCancellationRequested();
                    long now = clock.ElapsedMilliseconds;
                    if (now - last >= 500) return summary + "Monitoring gap. Direct transfer blocked.";
                    last = now;
                    var sample = PassiveSampleCollector.Collect(++samples, source, association,
                        PassiveClock.TickNowMs, PassiveClock.MonotonicMs);
                    if (!sample.Healthy || sample.ElapsedMs > 100)
                        return summary + "Check stopped at sample " + samples + ": " +
                            (sample.ElapsedMs > 100 ? "slow sample" : sample.Reason.Replace('_', ' ')) + ".";
                    if (now >= 6000) break;
                    await Task.Delay(80, token).ConfigureAwait(false);
                }
                return summary + samples + " stable samples in 6 seconds. No peer authenticated or connected.";
            }
        }
    }
}