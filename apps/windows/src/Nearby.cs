using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace FastShare.Windows
{
    public sealed class NearbyPeer
    {
        public string Pin { get; set; }
        public string Ip { get; set; }
        public int Port { get; set; }
    }

    /// <summary>
    /// Parses only the documented nearby discovery line:
    ///   FTX_NEARBY &lt;64hex_fp&gt; &lt;ipv4&gt; &lt;port&gt;
    /// Every other stdout line is ignored. Nothing is logged or persisted by this parser.
    /// </summary>
    public sealed class DiscoveryOutputParser
    {
        private static readonly Regex NearbyRegex = new Regex(
            "^FTX_NEARBY ([0-9A-Fa-f]{64}) ([0-9]{1,3}(?:\\.[0-9]{1,3}){3}) ([0-9]{1,5})$",
            RegexOptions.Compiled | RegexOptions.CultureInvariant);

        public NearbyPeer ParseLine(string line)
        {
            if (string.IsNullOrEmpty(line)) return null;
            Match match = NearbyRegex.Match(line);
            if (!match.Success) return null;
            string pin;
            string pinError;
            if (!FastShareValidation.TryNormalizePin(match.Groups[1].Value, out pin, out pinError)) return null;
            string ip;
            string ipError;
            if (!FastShareValidation.TryNormalizeIPv4(match.Groups[2].Value, out ip, out ipError)) return null;
            int port;
            if (!int.TryParse(match.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out port)) return null;
            if (port < 1 || port > 65535) return null;
            return new NearbyPeer { Pin = pin, Ip = ip, Port = port };
        }
    }

    /// <summary>
    /// Ephemeral address hint learned from an explicit nearby search. Kept in memory only:
    /// it is never written to devices.json, the ftx trust store, or any log.
    /// </summary>
    public sealed class NearbyHint
    {
        public NearbyHint(string pin, string ip, int port)
        {
            Pin = pin;
            Ip = ip;
            Port = port;
        }

        public string Pin { get; private set; }
        public string Ip { get; private set; }
        public int Port { get; private set; }
    }

    /// <summary>Fail-closed validation for discovered hints: RFC 1918 private and same subnet as this PC.</summary>
    public static class NearbyHintRules
    {
        public static bool TryValidate(string localIp, string subnetMask, NearbyPeer peer, out string reason)
        {
            reason = null;
            if (peer == null) { reason = "No nearby result."; return false; }
            string local;
            string error;
            if (!FastShareValidation.TryNormalizeIPv4(localIp, out local, out error) || !FastShareValidation.IsPrivateIPv4(local))
            {
                reason = "This PC has no private LAN IPv4 address to compare the nearby result with.";
                return false;
            }
            if (!FastShareValidation.IsPrivateIPv4(peer.Ip))
            {
                reason = "The nearby address is not a private LAN address.";
                return false;
            }
            if (string.Equals(local, peer.Ip, StringComparison.Ordinal))
            {
                reason = "The nearby address is this PC itself.";
                return false;
            }
            if (peer.Port < 1 || peer.Port > 65535)
            {
                reason = "The nearby port is not valid.";
                return false;
            }
            uint maskValue;
            string normalizedMask;
            string maskError;
            if (!TryNormalizeSubnetMask(subnetMask, out normalizedMask, out maskError))
            {
                reason = "The local subnet mask is unknown or not usable.";
                return false;
            }
            maskValue = ToUInt(normalizedMask);
            uint localValue = ToUInt(local);
            uint candidateValue = ToUInt(peer.Ip);
            if ((localValue & maskValue) != (candidateValue & maskValue))
            {
                reason = "The nearby address is on a different subnet.";
                return false;
            }
            return true;
        }

        /// <summary>
        /// Mask-specific normalization: subnet masks legitimately contain 255 in the leading
        /// octet(s) (for example 255.255.255.0), which host validation must keep rejecting as
        /// a destination address. A usable mask is four strict decimal octets, non-zero, and
        /// contiguous (all one bits followed by all zero bits). Host validation is not relaxed.
        /// </summary>
        public static bool TryNormalizeSubnetMask(string input, out string normalized, out string error)
        {
            normalized = null;
            error = null;
            uint mask;
            if (!TryParseMask(input, out mask))
            {
                error = "Enter a subnet mask as four decimal octets, for example 255.255.255.0.";
                return false;
            }
            if (mask == 0)
            {
                error = "The subnet mask 0.0.0.0 is not usable.";
                return false;
            }
            if (!IsContiguousMask(mask))
            {
                error = "The subnet mask must be contiguous, for example 255.255.255.0 or 255.255.0.0.";
                return false;
            }
            normalized = string.Join(".", new string[]
            {
                ((mask >> 24) & 0xFF).ToString(CultureInfo.InvariantCulture),
                ((mask >> 16) & 0xFF).ToString(CultureInfo.InvariantCulture),
                ((mask >> 8) & 0xFF).ToString(CultureInfo.InvariantCulture),
                (mask & 0xFF).ToString(CultureInfo.InvariantCulture)
            });
            return true;
        }

        private static bool TryParseMask(string text, out uint mask)
        {
            mask = 0;
            if (string.IsNullOrEmpty(text)) return false;
            string[] parts = text.Trim().Split('.');
            if (parts.Length != 4) return false;
            for (int i = 0; i < 4; i++)
            {
                string part = parts[i];
                if (part.Length == 0 || part.Length > 3) return false;
                if (part.Length > 1 && part[0] == '0') return false;
                int value;
                if (!int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out value) || value < 0 || value > 255) return false;
                mask = (mask << 8) | (uint)value;
            }
            return true;
        }

        private static uint ToUInt(string normalizedIp)
        {
            string[] parts = normalizedIp.Split('.');
            uint value = 0;
            for (int i = 0; i < 4; i++)
            {
                value = (value << 8) | uint.Parse(parts[i], CultureInfo.InvariantCulture);
            }
            return value;
        }

        private static bool IsContiguousMask(uint mask)
        {
            uint inverted = ~mask;
            return (inverted & (inverted + 1)) == 0;
        }
    }

    public static class LocalSubnet
    {
        /// <summary>One interface IPv4 address together with its IPAddress subnet mask (metadata only).</summary>
        internal sealed class InterfaceMaskEntry
        {
            public InterfaceMaskEntry(string address, IPAddress mask)
            {
                Address = address;
                Mask = mask;
            }

            public string Address { get; private set; }
            public IPAddress Mask { get; private set; }
        }

        /// <summary>Test seam: supplies local IPv4/mask metadata so tests exercise the IPAddress mask path without touching real interfaces.</summary>
        internal static Func<IEnumerable<InterfaceMaskEntry>> InterfaceMaskSourceOverrideForTests { get; set; }

        /// <summary>
        /// Normalizes an IPAddress subnet mask through the mask-specific rules (the exact path
        /// used for unicast.IPv4Mask). Never calls host validation on a mask value.
        /// </summary>
        internal static bool TryNormalizeMask(IPAddress netmask, out string normalized, out string error)
        {
            normalized = null;
            error = null;
            if (netmask == null)
            {
                error = "No IPv4 subnet mask is available.";
                return false;
            }
            if (netmask.AddressFamily != AddressFamily.InterNetwork)
            {
                error = "Only an IPv4 subnet mask is usable.";
                return false;
            }
            return NearbyHintRules.TryNormalizeSubnetMask(netmask.ToString(), out normalized, out error);
        }

        /// <summary>
        /// Reads the IPv4 subnet mask for one of this PC's own interface addresses using .NET
        /// network-interface metadata only (no socket, no packet, no DNS). The mask is normalized
        /// with mask-specific rules, so ordinary masks such as 255.255.255.0 are accepted.
        /// </summary>
        public static bool TryGetSubnetMask(string localIp, out string mask)
        {
            mask = null;
            string normalized;
            string error;
            if (!FastShareValidation.TryNormalizeIPv4(localIp, out normalized, out error)) return false;
            try
            {
                Func<IEnumerable<InterfaceMaskEntry>> source = InterfaceMaskSourceOverrideForTests;
                IEnumerable<InterfaceMaskEntry> entries = source != null ? source() : ReadSystemInterfaceMasks();
                if (entries == null) return false;
                foreach (InterfaceMaskEntry entry in entries)
                {
                    if (entry == null || entry.Mask == null || string.IsNullOrEmpty(entry.Address)) continue;
                    string candidate;
                    if (!FastShareValidation.TryNormalizeIPv4(entry.Address, out candidate, out error)) continue;
                    if (!string.Equals(candidate, normalized, StringComparison.Ordinal)) continue;
                    IPAddress netmask = entry.Mask;
                    string maskText;
                    if (TryNormalizeMask(netmask, out maskText, out error))
                    {
                        mask = maskText;
                        return true;
                    }
                }
            }
            catch (Exception)
            {
            }
            return false;
        }

        private static IEnumerable<InterfaceMaskEntry> ReadSystemInterfaceMasks()
        {
            List<InterfaceMaskEntry> entries = new List<InterfaceMaskEntry>();
            foreach (NetworkInterface networkInterface in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (networkInterface.OperationalStatus != OperationalStatus.Up) continue;
                if (networkInterface.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    networkInterface.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                IPInterfaceProperties properties = networkInterface.GetIPProperties();
                foreach (UnicastIPAddressInformation unicast in properties.UnicastAddresses)
                {
                    if (unicast.Address == null || unicast.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    IPAddress netmask = unicast.IPv4Mask;
                    if (netmask == null) continue;
                    entries.Add(new InterfaceMaskEntry(unicast.Address.ToString(), netmask));
                }
            }
            return entries;
        }
    }
}
