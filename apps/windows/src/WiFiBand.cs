using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace FastShare.Windows
{
    public enum WiFiBand
    {
        Unknown,
        Band24,
        Band5,
        Band6
    }

    /// <summary>
    /// Trustworthy Wi-Fi adapter facts read from read-only OS metadata. It intentionally contains
    /// only the card model, active band, driver-supported bands, Wi-Fi Direct GO capability flags
    /// and the signal percentage used to choose a 6 GHz vs 5 GHz suggestion. SSID, BSSID, IP and
    /// other unrelated lines are never parsed or stored.
    /// </summary>
    public sealed class WiFiBandMetadata
    {
        public string CardModel { get; set; }
        public WiFiBand ActiveBand { get; set; }
        public bool SupportedBandsKnown { get; set; }
        public bool Supported24 { get; set; }
        public bool Supported5 { get; set; }
        public bool Supported6 { get; set; }
        public bool? P2pGo5GHz { get; set; }
        public bool? P2pGo6GHz { get; set; }
        public int? SignalPercent { get; set; }

        public static WiFiBandMetadata Unknown { get { return new WiFiBandMetadata(); } }

        /// <summary>Verified 2.4-only hardware: driver bands are known and contain only 2.4 GHz.</summary>
        public bool IsVerified24Only
        {
            get { return SupportedBandsKnown && Supported24 && !Supported5 && !Supported6; }
        }

        /// <summary>Signal is strong only when the read-only interface output reported a high value; otherwise not strong.</summary>
        public bool IsStrongSignal
        {
            get { return SignalPercent.HasValue && SignalPercent.Value >= 70; }
        }

        public bool Supports(WiFiBand band)
        {
            if (!SupportedBandsKnown) return false;
            switch (band)
            {
                case WiFiBand.Band24: return Supported24;
                case WiFiBand.Band5: return Supported5;
                case WiFiBand.Band6: return Supported6;
                default: return false;
            }
        }

        public static string BandDisplayName(WiFiBand band)
        {
            switch (band)
            {
                case WiFiBand.Band24: return "2.4 GHz";
                case WiFiBand.Band5: return "5 GHz";
                case WiFiBand.Band6: return "6 GHz";
                default: return "Unknown";
            }
        }

        public static string BandListDisplay(WiFiBandMetadata metadata)
        {
            if (metadata == null || !metadata.SupportedBandsKnown) return "Unknown";
            List<string> bands = new List<string>();
            if (metadata.Supported24) bands.Add("2.4 GHz");
            if (metadata.Supported5) bands.Add("5 GHz");
            if (metadata.Supported6) bands.Add("6 GHz");
            return bands.Count == 0 ? "Unknown" : string.Join(", ", bands.ToArray());
        }

        public static string P2pGoDisplay(bool? five, bool? six)
        {
            if (!five.HasValue && !six.HasValue) return "Unknown";
            return "5 GHz: " + (five.HasValue ? (five.Value ? "Supported" : "Not Supported") : "Unknown") +
                " · 6 GHz: " + (six.HasValue ? (six.Value ? "Supported" : "Not Supported") : "Unknown");
        }

        public override string ToString()
        {
            // Keep incidental formatting free of any raw OS output.
            return "WiFiBandMetadata(" + BandDisplayName(ActiveBand) + ")";
        }
    }

    public interface IWiFiBandDetector
    {
        Task<WiFiBandMetadata> DetectAsync(CancellationToken cancellationToken);
    }

    /// <summary>
    /// Read-only netsh metadata detector. Uses the absolute System32\netsh.exe path, never a shell
    /// or PATH lookup, runs asynchronously with a short bounded timeout, and discards every line
    /// that is not a whitelisted English field used for band/capability facts. Any ambiguity,
    /// unsupported locale, timeout, non-zero exit or inconsistent result fails closed to Unknown.
    /// It performs no scan, no connect/disconnect, and changes no Wi-Fi or system setting.
    /// </summary>
    public sealed class NetshWiFiBandDetector : IWiFiBandDetector
    {
        public const int CommandTimeoutMilliseconds = 2000;
        public const string InterfacesArguments = "wlan show interfaces";
        public const string DriversArguments = "wlan show drivers";
        public const string CapabilitiesArguments = "wlan show wirelesscapabilities";

        /// <summary>Fixed absolute OS path; never resolved through PATH or the current directory.</summary>
        public static string NetshExecutablePath
        {
            get
            {
                string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (string.IsNullOrWhiteSpace(windows) || !Path.IsPathRooted(windows)) return null;
                return Path.GetFullPath(Path.Combine(windows, "System32", "netsh.exe"));
            }
        }

        public async Task<WiFiBandMetadata> DetectAsync(CancellationToken cancellationToken)
        {
            try
            {
                if (cancellationToken.IsCancellationRequested) return WiFiBandMetadata.Unknown;
                string interfaces = await RunNetshAsync(InterfacesArguments, cancellationToken).ConfigureAwait(false);
                if (cancellationToken.IsCancellationRequested || string.IsNullOrEmpty(interfaces)) return WiFiBandMetadata.Unknown;
                // If no single trustworthy English interface row can be selected, stop before
                // querying drivers/capabilities and fail closed (covers unsupported locales).
                if (SelectedAdapterFromInterfaces(interfaces) == null) return WiFiBandMetadata.Unknown;
                Task<string> driversTask = RunNetshAsync(DriversArguments, cancellationToken);
                Task<string> capabilitiesTask = RunNetshAsync(CapabilitiesArguments, cancellationToken);
                string[] results = await Task.WhenAll(driversTask, capabilitiesTask).ConfigureAwait(false);
                if (cancellationToken.IsCancellationRequested) return WiFiBandMetadata.Unknown;
                return ParseOutputs(interfaces, results.Length > 0 ? results[0] : null, results.Length > 1 ? results[1] : null);
            }
            catch (OperationCanceledException)
            {
                return WiFiBandMetadata.Unknown;
            }
            catch (Exception)
            {
                return WiFiBandMetadata.Unknown;
            }
        }

        private static async Task<string> RunNetshAsync(string arguments, CancellationToken cancellationToken)
        {
            try
            {
                return await Task.Run(async delegate
                {
                    string executable = NetshExecutablePath;
                    if (string.IsNullOrEmpty(executable) || !File.Exists(executable)) return null;
                    ProcessStartInfo startInfo = new ProcessStartInfo();
                    startInfo.FileName = executable;
                    startInfo.Arguments = arguments;
                    startInfo.UseShellExecute = false;
                    startInfo.CreateNoWindow = true;
                    startInfo.WindowStyle = ProcessWindowStyle.Hidden;
                    startInfo.RedirectStandardOutput = true;
                    startInfo.RedirectStandardError = true;
                    startInfo.RedirectStandardInput = false;
                    Process process = new Process();
                    try
                    {
                        if (cancellationToken.IsCancellationRequested) return null;
                        process.StartInfo = startInfo;
                        if (!process.Start()) return null;
                        Task<string> outputTask = process.StandardOutput.ReadToEndAsync();
                        Task<string> errorTask = process.StandardError.ReadToEndAsync();
                        Task waitTask = Task.Run(delegate { try { process.WaitForExit(); } catch (Exception) { } });
                        Task timeoutTask = Task.Delay(CommandTimeoutMilliseconds, cancellationToken);
                        Task finished = await Task.WhenAny(waitTask, timeoutTask).ConfigureAwait(false);
                        if (finished != waitTask)
                        {
                            try { if (!process.HasExited) process.Kill(); } catch (Exception) { }
                            try { await waitTask.ConfigureAwait(false); } catch (Exception) { }
                            return null;
                        }
                        await waitTask.ConfigureAwait(false);
                        if (cancellationToken.IsCancellationRequested) return null;
                        string output = await outputTask.ConfigureAwait(false);
                        try { await errorTask.ConfigureAwait(false); } catch (Exception) { }
                        return process.ExitCode == 0 ? output : null;
                    }
                    catch (Exception)
                    {
                        return null;
                    }
                    finally
                    {
                        try { if (!process.HasExited) process.Kill(); } catch (Exception) { }
                        try { process.Dispose(); } catch (Exception) { }
                    }
                }, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception)
            {
                return null;
            }
        }

        private sealed class AdapterRow
        {
            public string Name;
            public string Description;
            public string State;
            public WiFiBand Band = WiFiBand.Unknown;
            public int? SignalPercent;
        }

        private sealed class OutputSection
        {
            public string InterfaceName;
            public List<string> Lines = new List<string>();
        }

        private static AdapterRow SelectedAdapterFromInterfaces(string interfacesOutput)
        {
            List<AdapterRow> rows = ParseInterfaces(interfacesOutput);
            if (rows.Count == 0) return null;
            List<AdapterRow> connected = new List<AdapterRow>();
            foreach (AdapterRow row in rows)
            {
                if (!string.IsNullOrEmpty(row.State) && string.Equals(row.State.Trim(), "connected", StringComparison.OrdinalIgnoreCase))
                {
                    connected.Add(row);
                }
            }
            if (connected.Count == 1) return connected[0];
            if (connected.Count > 1) return null;
            // No connected row: only a single recognizable adapter can be scoped safely.
            return rows.Count == 1 ? rows[0] : null;
        }

        private static List<AdapterRow> ParseInterfaces(string output)
        {
            List<AdapterRow> rows = new List<AdapterRow>();
            if (string.IsNullOrEmpty(output)) return rows;
            AdapterRow current = null;
            string[] lines = output.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string line in lines)
            {
                string label;
                string value;
                if (!TrySplitField(line, out label, out value)) continue;
                if (string.Equals(label, "Name", StringComparison.OrdinalIgnoreCase))
                {
                    current = new AdapterRow();
                    current.Name = value;
                    rows.Add(current);
                    continue;
                }
                if (current == null) continue;
                if (string.Equals(label, "Description", StringComparison.OrdinalIgnoreCase)) current.Description = value;
                else if (string.Equals(label, "State", StringComparison.OrdinalIgnoreCase)) current.State = value;
                else if (string.Equals(label, "Band", StringComparison.OrdinalIgnoreCase)) current.Band = ParseBand(value);
                else if (string.Equals(label, "Signal", StringComparison.OrdinalIgnoreCase)) current.SignalPercent = ParseSignal(value);
                // Every other line (SSID, BSSID, IP, MAC, GUID, rates, profile, etc.) is discarded.
            }
            return rows;
        }

        private static bool TrySplitField(string line, out string label, out string value)
        {
            label = null;
            value = null;
            if (string.IsNullOrEmpty(line)) return false;
            int colon = line.IndexOf(':');
            if (colon <= 0) return false;
            label = line.Substring(0, colon).Trim();
            value = line.Substring(colon + 1).Trim();
            return label.Length > 0;
        }

        private static WiFiBand ParseBand(string value)
        {
            if (string.IsNullOrEmpty(value)) return WiFiBand.Unknown;
            string trimmed = value.Trim();
            if (string.Equals(trimmed, "2.4 GHz", StringComparison.OrdinalIgnoreCase)) return WiFiBand.Band24;
            if (string.Equals(trimmed, "5 GHz", StringComparison.OrdinalIgnoreCase)) return WiFiBand.Band5;
            if (string.Equals(trimmed, "6 GHz", StringComparison.OrdinalIgnoreCase)) return WiFiBand.Band6;
            return WiFiBand.Unknown;
        }

        private static int? ParseSignal(string value)
        {
            if (string.IsNullOrEmpty(value)) return null;
            string trimmed = value.Trim();
            if (!trimmed.EndsWith("%", StringComparison.Ordinal)) return null;
            string number = trimmed.Substring(0, trimmed.Length - 1).Trim();
            int percent;
            if (!int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out percent)) return null;
            if (percent < 0 || percent > 100) return null;
            return percent;
        }

        private static List<OutputSection> SplitOutputSections(string output)
        {
            List<OutputSection> sections = new List<OutputSection>();
            if (string.IsNullOrEmpty(output)) return sections;
            OutputSection current = new OutputSection();
            sections.Add(current);
            string[] lines = output.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string line in lines)
            {
                string label;
                string value;
                if (TrySplitField(line, out label, out value) && string.Equals(label, "Interface name", StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrEmpty(current.InterfaceName) || current.Lines.Count > 0)
                    {
                        current = new OutputSection();
                        sections.Add(current);
                    }
                    current.InterfaceName = value;
                    continue;
                }
                if (!string.IsNullOrWhiteSpace(line)) current.Lines.Add(line);
            }
            // Drop an empty leading section when the output starts directly with Interface name.
            sections.RemoveAll(delegate(OutputSection section)
            {
                return string.IsNullOrEmpty(section.InterfaceName) && (section.Lines == null || section.Lines.Count == 0);
            });
            return sections;
        }

        private static OutputSection SelectScopedSection(string output, string adapterName)
        {
            List<OutputSection> sections = SplitOutputSections(output);
            if (sections.Count == 0) return null;
            if (sections.Count == 1)
            {
                OutputSection only = sections[0];
                if (!string.IsNullOrEmpty(only.InterfaceName))
                {
                    if (string.IsNullOrEmpty(adapterName)) return null;
                    if (!string.Equals(only.InterfaceName.Trim(), adapterName.Trim(), StringComparison.OrdinalIgnoreCase)) return null;
                }
                return only;
            }
            if (string.IsNullOrEmpty(adapterName)) return null;
            OutputSection match = null;
            foreach (OutputSection section in sections)
            {
                if (string.IsNullOrEmpty(section.InterfaceName)) continue;
                if (!string.Equals(section.InterfaceName.Trim(), adapterName.Trim(), StringComparison.OrdinalIgnoreCase)) continue;
                if (match != null) return null; // duplicate sections: ambiguous
                match = section;
            }
            return match;
        }

        private sealed class DriverBands
        {
            public bool Known;
            public bool Band24;
            public bool Band5;
            public bool Band6;
        }

        private static DriverBands ParseDriverBands(OutputSection section)
        {
            DriverBands result = new DriverBands();
            if (section == null || section.Lines == null) return result;
            bool has24 = false, has5 = false, has6 = false;
            int? statedCount = null;
            bool invalidCount = false;
            foreach (string raw in section.Lines)
            {
                string line = raw.Trim();
                string label;
                string value;
                if (TrySplitField(line, out label, out value) && string.Equals(label, "Number of supported bands", StringComparison.OrdinalIgnoreCase))
                {
                    int parsed;
                    if (int.TryParse(value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out parsed) && parsed >= 1 && parsed <= 3)
                    {
                        statedCount = parsed;
                    }
                    else
                    {
                        invalidCount = true;
                    }
                    continue;
                }
                if (StartsWithBandToken(line, "2.4 GHz")) has24 = true;
                else if (StartsWithBandToken(line, "5 GHz")) has5 = true;
                else if (StartsWithBandToken(line, "6 GHz")) has6 = true;
            }
            int count = (has24 ? 1 : 0) + (has5 ? 1 : 0) + (has6 ? 1 : 0);
            bool known = count > 0 && !invalidCount;
            if (statedCount.HasValue && statedCount.Value != count) known = false;
            if (statedCount.HasValue == false && count == 0) known = false;
            if (known)
            {
                result.Known = true;
                result.Band24 = has24;
                result.Band5 = has5;
                result.Band6 = has6;
            }
            return result;
        }

        private static bool StartsWithBandToken(string line, string token)
        {
            if (string.IsNullOrEmpty(line)) return false;
            if (string.Equals(line, token, StringComparison.OrdinalIgnoreCase)) return true;
            if (line.Length <= token.Length) return false;
            if (!line.StartsWith(token, StringComparison.OrdinalIgnoreCase)) return false;
            char next = line[token.Length];
            return next == ' ' || next == '\t' || next == '[';
        }

        private sealed class GoSupport
        {
            public bool? Five;
            public bool? Six;
            public bool FiveConflict;
            public bool SixConflict;
        }

        private static GoSupport ParseGoSupport(OutputSection section)
        {
            GoSupport result = new GoSupport();
            if (section == null || section.Lines == null) return result;
            foreach (string raw in section.Lines)
            {
                string label;
                string value;
                if (!TrySplitField(raw, out label, out value)) continue;
                if (string.Equals(label, "P2P GO on 5 GHz", StringComparison.OrdinalIgnoreCase))
                {
                    bool? parsed = ParseSupportValue(value);
                    if (!parsed.HasValue) continue;
                    if (result.Five.HasValue && result.Five.Value != parsed.Value) result.FiveConflict = true;
                    result.Five = parsed;
                }
                else if (string.Equals(label, "P2P GO on 6 GHz", StringComparison.OrdinalIgnoreCase))
                {
                    bool? parsed = ParseSupportValue(value);
                    if (!parsed.HasValue) continue;
                    if (result.Six.HasValue && result.Six.Value != parsed.Value) result.SixConflict = true;
                    result.Six = parsed;
                }
            }
            if (result.FiveConflict) result.Five = null;
            if (result.SixConflict) result.Six = null;
            return result;
        }

        private static bool? ParseSupportValue(string value)
        {
            if (string.IsNullOrEmpty(value)) return null;
            string trimmed = value.Trim();
            if (string.Equals(trimmed, "Supported", StringComparison.OrdinalIgnoreCase)) return true;
            if (string.Equals(trimmed, "Not Supported", StringComparison.OrdinalIgnoreCase)) return false;
            return null;
        }

        private static string CleanModel(string value)
        {
            if (string.IsNullOrEmpty(value)) return null;
            StringBuilder builder = new StringBuilder(Math.Min(value.Length, 120));
            for (int i = 0; i < value.Length && builder.Length < 120; i++)
            {
                char c = value[i];
                if (char.IsControl(c)) continue;
                builder.Append(c);
            }
            string cleaned = builder.ToString().Trim();
            return cleaned.Length == 0 ? null : cleaned;
        }

        /// <summary>Pure parser used by the detector and regression tests. Never returns or logs raw output.</summary>
        internal static WiFiBandMetadata ParseOutputs(string interfacesOutput, string driversOutput, string capabilitiesOutput)
        {
            WiFiBandMetadata metadata = WiFiBandMetadata.Unknown;
            AdapterRow selected = SelectedAdapterFromInterfaces(interfacesOutput);
            if (selected == null) return metadata;
            metadata.CardModel = CleanModel(selected.Description);
            metadata.ActiveBand = selected.Band;
            metadata.SignalPercent = selected.SignalPercent;

            DriverBands bands = ParseDriverBands(SelectScopedSection(driversOutput, selected.Name));
            if (bands.Known)
            {
                metadata.SupportedBandsKnown = true;
                metadata.Supported24 = bands.Band24;
                metadata.Supported5 = bands.Band5;
                metadata.Supported6 = bands.Band6;
            }

            GoSupport go = ParseGoSupport(SelectScopedSection(capabilitiesOutput, selected.Name));
            metadata.P2pGo5GHz = go.Five;
            metadata.P2pGo6GHz = go.Six;

            // Cross-check active band against driver-supported bands. Any contradiction fails
            // closed for band/GO claims instead of presenting untrustworthy data.
            if (metadata.ActiveBand != WiFiBand.Unknown && metadata.SupportedBandsKnown && !metadata.Supports(metadata.ActiveBand))
            {
                metadata.ActiveBand = WiFiBand.Unknown;
                metadata.SupportedBandsKnown = false;
                metadata.Supported24 = metadata.Supported5 = metadata.Supported6 = false;
                metadata.P2pGo5GHz = null;
                metadata.P2pGo6GHz = null;
            }
            return metadata;
        }
    }
}
