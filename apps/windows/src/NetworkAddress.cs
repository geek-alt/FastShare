using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace FastShare.Windows
{
    /// <summary>Plain snapshot of one local network interface, used for deterministic offline tests.</summary>
    public sealed class InterfaceAddressSnapshot
    {
        public string Name { get; set; }
        public NetworkInterfaceType Type { get; set; }
        public OperationalStatus Status { get; set; }
        public bool IsLoopback { get; set; }
        public bool IsTunnel { get; set; }
        public IList<string> Ipv4Addresses { get; set; }
        /// <summary>Dotted subnet masks parallel to Ipv4Addresses (empty string when unavailable).</summary>
        public IList<string> Ipv4Masks { get; set; }
        /// <summary>Gateway IPv4 addresses reported for this interface (local metadata only; never contacted).</summary>
        public IList<string> Gateways { get; set; }

        public InterfaceAddressSnapshot()
        {
            Ipv4Addresses = new List<string>();
            Ipv4Masks = new List<string>();
            Gateways = new List<string>();
        }
    }

    public interface IWifiAddressSuggester
    {
        bool TrySuggest(out string address, out string reason);
    }

    /// <summary>
    /// Suggests this PC's active Wi-Fi IPv4 address using only local .NET network-interface
    /// metadata. It opens no socket, sends no packet, and performs no DNS or external lookup.
    /// A suggestion is returned only when exactly one usable IPv4 address exists across
    /// active, non-loopback, non-tunnel Wi-Fi interfaces; zero or several candidates are ambiguous.
    /// </summary>
    public sealed class WifiAddressSuggester : IWifiAddressSuggester
    {
        private readonly Func<IEnumerable<InterfaceAddressSnapshot>> _source;

        public WifiAddressSuggester()
            : this(ReadSystemInterfaces)
        {
        }

        public WifiAddressSuggester(Func<IEnumerable<InterfaceAddressSnapshot>> source)
        {
            if (source == null) throw new ArgumentNullException("source");
            _source = source;
        }

        public bool TrySuggest(out string address, out string reason)
        {
            IEnumerable<InterfaceAddressSnapshot> snapshots;
            try
            {
                snapshots = _source();
            }
            catch (Exception)
            {
                address = null;
                reason = "Local network interfaces could not be read.";
                return false;
            }
            return SelectUnambiguous(snapshots, out address, out reason);
        }

        public static bool SelectUnambiguous(IEnumerable<InterfaceAddressSnapshot> snapshots, out string address, out string reason)
        {
            address = null;
            reason = null;
            if (snapshots == null)
            {
                reason = "No active Wi-Fi IPv4 address was found.";
                return false;
            }
            List<string> candidates = new List<string>();
            foreach (InterfaceAddressSnapshot snapshot in snapshots)
            {
                if (snapshot == null) continue;
                if (snapshot.Status != OperationalStatus.Up) continue;
                if (snapshot.Type != NetworkInterfaceType.Wireless80211) continue;
                if (snapshot.IsLoopback || snapshot.IsTunnel) continue;
                if (snapshot.Ipv4Addresses == null) continue;
                foreach (string raw in snapshot.Ipv4Addresses)
                {
                    string normalized;
                    string error;
                    if (!FastShareValidation.TryNormalizeIPv4(raw, out normalized, out error)) continue;
                    string[] octets = normalized.Split('.');
                    if (octets[0] == "127") continue;          // loopback
                    if (octets[0] == "169" && octets[1] == "254") continue; // link-local / APIPA
                    if (!candidates.Contains(normalized)) candidates.Add(normalized);
                }
            }
            if (candidates.Count == 1)
            {
                address = candidates[0];
                reason = "Active Wi-Fi address";
                return true;
            }
            if (candidates.Count == 0)
            {
                reason = "No active Wi-Fi IPv4 address was found. Connect to Wi-Fi or type this PC's IP.";
            }
            else
            {
                reason = "More than one active Wi-Fi IPv4 address was found. Type this PC's IP.";
            }
            return false;
        }

        internal static IEnumerable<InterfaceAddressSnapshot> ReadSystemInterfaces()
        {
            List<InterfaceAddressSnapshot> result = new List<InterfaceAddressSnapshot>();
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            foreach (NetworkInterface networkInterface in interfaces)
            {
                InterfaceAddressSnapshot snapshot = new InterfaceAddressSnapshot();
                snapshot.Name = networkInterface.Name;
                snapshot.Type = networkInterface.NetworkInterfaceType;
                snapshot.Status = networkInterface.OperationalStatus;
                snapshot.IsLoopback = networkInterface.NetworkInterfaceType == NetworkInterfaceType.Loopback;
                snapshot.IsTunnel = networkInterface.NetworkInterfaceType == NetworkInterfaceType.Tunnel;
                try
                {
                    IPInterfaceProperties properties = networkInterface.GetIPProperties();
                    foreach (UnicastIPAddressInformation unicast in properties.UnicastAddresses)
                    {
                        if (unicast.Address != null && unicast.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            snapshot.Ipv4Addresses.Add(unicast.Address.ToString());
                            snapshot.Ipv4Masks.Add(unicast.IPv4Mask == null ? string.Empty : unicast.IPv4Mask.ToString());
                        }
                    }
                    foreach (GatewayIPAddressInformation gateway in properties.GatewayAddresses)
                    {
                        if (gateway.Address != null && gateway.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            snapshot.Gateways.Add(gateway.Address.ToString());
                        }
                    }
                }
                catch (Exception)
                {
                }
                result.Add(snapshot);
            }
            return result;
        }
    }

    /// <summary>Selected Offline Wi-Fi network facts derived only from local .NET NIC metadata.</summary>
    public sealed class OfflineWifiInfo
    {
        public string LocalIp { get; set; }
        public int PrefixLength { get; set; }
        public string SubnetMask { get; set; }
        public string GatewayHint { get; set; }
        public string InterfaceName { get; set; }

        /// <summary>Human-readable local/subnet state; never includes SSID (which is never read).</summary>
        public string Describe()
        {
            return LocalIp + "/" + PrefixLength.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    public interface IOfflineWifiDetector
    {
        bool TryDetect(out OfflineWifiInfo info, out string reason);
    }

    /// <summary>
    /// Offline Wi-Fi detector: reads only local .NET network-interface metadata. It never joins,
    /// switches, or enables Wi-Fi, never touches profiles/VPN/firewall/routes, never reads SSID
    /// or Location, and never sends traffic. Fail-closed rules:
    ///  - exactly one usable private IPv4 address across active non-loopback non-tunnel Wi-Fi interfaces;
    ///  - a valid contiguous subnet mask on that address;
    ///  - gateway hints are used only when exactly one distinct on-link private IPv4 gateway exists;
    ///    more than one on-link private gateway is ambiguous and fails closed; zero means no hint.
    /// </summary>
    public sealed class OfflineWifiDetector : IOfflineWifiDetector
    {
        private readonly Func<IEnumerable<InterfaceAddressSnapshot>> _source;

        public OfflineWifiDetector()
            : this(WifiAddressSuggester.ReadSystemInterfaces)
        {
        }

        public OfflineWifiDetector(Func<IEnumerable<InterfaceAddressSnapshot>> source)
        {
            if (source == null) throw new ArgumentNullException("source");
            _source = source;
        }

        public bool TryDetect(out OfflineWifiInfo info, out string reason)
        {
            IEnumerable<InterfaceAddressSnapshot> snapshots;
            try
            {
                snapshots = _source();
            }
            catch (Exception)
            {
                info = null;
                reason = "Local network interfaces could not be read. Nothing was changed.";
                return false;
            }
            return Select(snapshots, out info, out reason);
        }

        public static bool Select(IEnumerable<InterfaceAddressSnapshot> snapshots, out OfflineWifiInfo info, out string reason)
        {
            info = null;
            reason = null;
            if (snapshots == null)
            {
                reason = "No active Wi-Fi adapter with a private IPv4 address was found. Join your phone\u2019s network in Windows Wi-Fi, then choose Use this connection again.";
                return false;
            }
            InterfaceAddressSnapshot selected = null;
            string localIp = null;
            string mask = null;
            int prefix = 0;
            int candidates = 0;
            foreach (InterfaceAddressSnapshot snapshot in snapshots)
            {
                if (snapshot == null) continue;
                if (snapshot.Status != OperationalStatus.Up) continue;
                if (snapshot.Type != NetworkInterfaceType.Wireless80211) continue;
                if (snapshot.IsLoopback || snapshot.IsTunnel) continue;
                if (snapshot.Ipv4Addresses == null) continue;
                for (int i = 0; i < snapshot.Ipv4Addresses.Count; i++)
                {
                    string normalized;
                    string error;
                    if (!FastShareValidation.TryNormalizeIPv4(snapshot.Ipv4Addresses[i], out normalized, out error)) continue;
                    if (!FastShareValidation.IsPrivateIPv4(normalized)) continue; // private RFC1918 only; APIPA/loopback/public ignored
                    candidates++;
                    if (candidates > 1) continue;
                    string candidateMask = snapshot.Ipv4Masks != null && i < snapshot.Ipv4Masks.Count ? snapshot.Ipv4Masks[i] : null;
                    int candidatePrefix = FastShareValidation.MaskToPrefix(candidateMask);
                    if (candidatePrefix < 8 || candidatePrefix > 30)
                    {
                        reason = "The Wi-Fi subnet prefix must be between 8 and 30 for Offline Wi-Fi. This network cannot be used; nothing was changed.";
                        return false;
                    }
                    selected = snapshot;
                    localIp = normalized;
                    mask = FastShareValidation.PrefixToMask(candidatePrefix);
                    prefix = candidatePrefix;
                }
            }
            if (candidates == 0)
            {
                reason = "No active private IPv4 Wi-Fi address was found. On this PC, join your phone\u2019s network in Windows Wi-Fi (and disconnect from other Wi-Fi), then choose Use this connection again.";
                return false;
            }
            if (candidates > 1)
            {
                reason = "More than one active private IPv4 Wi-Fi address was found. Disconnect other Wi-Fi networks so only your phone\u2019s network is active, then try again. Nothing was changed.";
                return false;
            }

            // Gateway hint: only one distinct on-link private IPv4 gateway is unambiguous. More than one fails closed.
            List<string> onLinkGateways = new List<string>();
            if (selected.Gateways != null)
            {
                foreach (string raw in selected.Gateways)
                {
                    string gateway;
                    string error;
                    if (!FastShareValidation.TryNormalizeIPv4(raw, out gateway, out error)) continue;
                    if (!FastShareValidation.IsPrivateIPv4(gateway)) continue;
                    if (string.Equals(gateway, localIp, StringComparison.Ordinal)) continue;
                    if (!FastShareValidation.IsInSubnet(gateway, localIp, prefix)) continue;
                    if (!onLinkGateways.Contains(gateway)) onLinkGateways.Add(gateway);
                }
            }
            if (onLinkGateways.Count > 1)
            {
                reason = "More than one on-link private gateway was reported on this Wi-Fi network, so no phone address hint can be trusted. Nothing was changed; check your phone\u2019s network or use Pair phone.";
                return false;
            }
            info = new OfflineWifiInfo
            {
                LocalIp = localIp,
                PrefixLength = prefix,
                SubnetMask = mask,
                GatewayHint = onLinkGateways.Count == 1 ? onLinkGateways[0] : null,
                InterfaceName = selected.Name
            };
            reason = null;
            return true;
        }
    }
}
