using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace FastShare.WiFiDirect.Windows.Host
{
    /// <summary>
    /// Read-only Windows IP Helper probe used only while a diagnostic connection
    /// exists, to build the private evidence reply. It resolves the local endpoint
    /// IP to exactly one active interface, reads that interface's octet counters
    /// and independently asks GetBestRoute2 which interface/source the system
    /// would select for the peer. The bridge engine emits a connected reply only
    /// when Code=matched, RouteCheck=matched and both counters are known;
    /// unavailable/failed/thrown/missing evidence fails closed. It never changes
    /// routes, bindings or settings.
    /// </summary>
    public sealed class WindowsTopologyProbe : ITopologyProbe
    {
        private const uint AF_UNSPEC = 0;
        private const uint AF_INET = 2;
        private const uint AF_INET6 = 23;
        private const uint GAA_FLAG_SKIP_ANYCAST = 0x0002;
        private const uint GAA_FLAG_SKIP_MULTICAST = 0x0004;
        private const uint GAA_FLAG_SKIP_DNS_SERVER = 0x0008;
        private const uint ERROR_BUFFER_OVERFLOW = 111;
        private const uint ERROR_SUCCESS = 0;
        private const uint IF_OPER_STATUS_UP = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct IP_ADAPTER_ADDRESSES
        {
            public uint Length;
            public uint IfIndex;
            public IntPtr Next;
            public IntPtr AdapterName;
            public IntPtr FirstUnicastAddress;
            public IntPtr FirstAnycastAddress;
            public IntPtr FirstMulticastAddress;
            public IntPtr FirstDnsServerAddress;
            public IntPtr DnsSuffix;
            public IntPtr Description;
            public IntPtr FriendlyName;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
            public byte[] PhysicalAddress;
            public uint PhysicalAddressLength;
            public uint Flags;
            public uint Mtu;
            public uint IfType;
            public uint OperStatus;
            public uint Ipv6IfIndex;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IP_ADAPTER_UNICAST_ADDRESS
        {
            public uint Length;
            public uint Flags;
            public IntPtr Next;
            public IntPtr AddressLpSockaddr;
            public int AddressSockaddrLength;
        }

        [StructLayout(LayoutKind.Explicit, Size = 28)]
        private struct SOCKADDR_INET
        {
            [FieldOffset(0)] public ushort Family;
            [FieldOffset(2)] public ushort Port;
            [FieldOffset(4)] public uint Ipv4Address;
            [FieldOffset(4)] public uint FlowInfo;
            [FieldOffset(8)] public uint Addr0;
            [FieldOffset(12)] public uint Addr1;
            [FieldOffset(16)] public uint Addr2;
            [FieldOffset(20)] public uint Addr3;
            [FieldOffset(24)] public uint ScopeId;
        }

        // MIB_IF_ROW2 is 1352 bytes on Windows. Only fields at fixed documented
        // offsets are read after GetIfEntry2 fills the native row.
        [StructLayout(LayoutKind.Explicit, Size = 1352)]
        private struct MIB_IF_ROW2
        {
            [FieldOffset(8)] public uint InterfaceIndex;
            [FieldOffset(1208)] public ulong InOctets;
            [FieldOffset(1280)] public ulong OutOctets;
        }

        /// <summary>Offline ABI layout self-check; touches no native API.</summary>
        internal static string ValidateAbiLayout()
        {
            if (Marshal.SizeOf(typeof(SOCKADDR_INET)) != 28) return "sockaddr_inet_size";
            if (Marshal.SizeOf(typeof(MIB_IF_ROW2)) != 1352) return "mib_if_row2_size";
            if ((int)Marshal.OffsetOf(typeof(MIB_IF_ROW2), "InterfaceIndex") != 8) return "mib_if_row2_interface_index_offset";
            if ((int)Marshal.OffsetOf(typeof(MIB_IF_ROW2), "InOctets") != 1208) return "mib_if_row2_in_octets_offset";
            if ((int)Marshal.OffsetOf(typeof(MIB_IF_ROW2), "OutOctets") != 1280) return "mib_if_row2_out_octets_offset";
            if ((int)Marshal.OffsetOf(typeof(IP_ADAPTER_UNICAST_ADDRESS), "AddressLpSockaddr") != (IntPtr.Size == 8 ? 16 : 12)) return "unicast_address_offset";
            if ((int)Marshal.OffsetOf(typeof(IP_ADAPTER_ADDRESSES), "FirstUnicastAddress") != (IntPtr.Size == 8 ? 24 : 16)) return "adapter_addresses_first_unicast_offset";
            if ((int)Marshal.OffsetOf(typeof(IP_ADAPTER_ADDRESSES), "OperStatus") != (IntPtr.Size == 8 ? 104 : 68)) return "adapter_addresses_oper_status_offset";
            return null;
        }

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetAdaptersAddresses(uint family, uint flags, IntPtr reserved, IntPtr adapterAddresses, ref uint sizePointer);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetIfEntry2(ref MIB_IF_ROW2 row);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetBestRoute2(
            IntPtr interfaceLuid,
            uint interfaceIndex,
            ref SOCKADDR_INET sourceAddress,
            ref SOCKADDR_INET destinationAddress,
            uint addressSortOptions,
            IntPtr bestRoute,
            out SOCKADDR_INET bestSourceAddress);

        public TopologyProbeResult Observe(string localIp, string peerIp)
        {
            IPAddress local;
            IPAddress peer;
            if (!IPAddress.TryParse(localIp ?? string.Empty, out local) || !IPAddress.TryParse(peerIp ?? string.Empty, out peer))
                return Failure("endpoint_invalid");
            if (local.AddressFamily != peer.AddressFamily)
                return Failure("endpoint_family_mismatch");

            try
            {
                return ObserveCore(local, peer);
            }
            catch
            {
                return Failure("probe_unavailable");
            }
        }

        private static TopologyProbeResult ObserveCore(IPAddress local, IPAddress peer)
        {
            List<int> matched = FindMatchingInterfaces(local);
            if (matched.Count == 0) return Failure("interface_not_found");
            if (matched.Count > 1) return Failure("interface_ambiguous");
            int interfaceIndex = matched[0];

            ulong? tx = null;
            ulong? rx = null;
            try
            {
                MIB_IF_ROW2 row = new MIB_IF_ROW2();
                row.InterfaceIndex = (uint)interfaceIndex;
                if (GetIfEntry2(ref row) == ERROR_SUCCESS)
                {
                    tx = row.OutOctets;
                    rx = row.InOctets;
                }
            }
            catch
            {
                // Counters are reported as unknown (null) when not observable.
            }

            string routeCheck = "unavailable";
            try
            {
                SOCKADDR_INET source;
                SOCKADDR_INET destination;
                if (TryToSockaddr(local, out source) && TryToSockaddr(peer, out destination))
                {
                    IntPtr routeBuffer = Marshal.AllocHGlobal(512);
                    try
                    {
                        for (int i = 0; i < 512; i++) Marshal.WriteByte(routeBuffer, i, 0);
                        SOCKADDR_INET bestSource;
                        uint status = GetBestRoute2(IntPtr.Zero, 0, ref source, ref destination, 0, routeBuffer, out bestSource);
                        if (status == ERROR_SUCCESS)
                        {
                            int routeIndex = Marshal.ReadInt32(routeBuffer, 8);
                            if (routeIndex != interfaceIndex)
                            {
                                routeCheck = "mismatch";
                            }
                            else
                            {
                                IPAddress bestSourceAddress = ParseSockaddr(bestSource);
                                if (bestSourceAddress == null || IsUnspecified(bestSourceAddress))
                                {
                                    routeCheck = "unavailable";
                                }
                                else if (!bestSourceAddress.Equals(local))
                                {
                                    routeCheck = "mismatch";
                                }
                                else
                                {
                                    routeCheck = "matched";
                                }
                            }
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(routeBuffer);
                    }
                }
            }
            catch
            {
                routeCheck = "unavailable";
            }

            if (routeCheck == "mismatch")
            {
                return new TopologyProbeResult
                {
                    Success = false,
                    Code = "route_mismatch",
                    InterfaceIndex = interfaceIndex,
                    TxBytes = tx,
                    RxBytes = rx,
                    RouteCheck = "mismatch"
                };
            }
            return new TopologyProbeResult
            {
                Success = true,
                Code = "matched",
                InterfaceIndex = interfaceIndex,
                TxBytes = tx,
                RxBytes = rx,
                RouteCheck = routeCheck
            };
        }

        private static List<int> FindMatchingInterfaces(IPAddress local)
        {
            HashSet<int> matches = new HashSet<int>();
            uint size = 16 * 1024;
            IntPtr buffer = IntPtr.Zero;
            try
            {
                for (int attempt = 0; attempt < 4; attempt++)
                {
                    buffer = Marshal.AllocHGlobal((int)size);
                    uint result = GetAdaptersAddresses(
                        AF_UNSPEC,
                        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                        IntPtr.Zero,
                        buffer,
                        ref size);
                    if (result == ERROR_BUFFER_OVERFLOW)
                    {
                        Marshal.FreeHGlobal(buffer);
                        buffer = IntPtr.Zero;
                        continue;
                    }
                    if (result != ERROR_SUCCESS) return new List<int>();

                    IntPtr current = buffer;
                    int guard = 0;
                    while (current != IntPtr.Zero && guard++ < 65536)
                    {
                        IP_ADAPTER_ADDRESSES adapter = Marshal.PtrToStructure<IP_ADAPTER_ADDRESSES>(current);
                        if (adapter.OperStatus == IF_OPER_STATUS_UP)
                        {
                            int index = local.AddressFamily == AddressFamily.InterNetwork
                                ? (int)adapter.IfIndex
                                : (int)(adapter.Ipv6IfIndex != 0 ? adapter.Ipv6IfIndex : adapter.IfIndex);
                            IntPtr unicastPtr = adapter.FirstUnicastAddress;
                            int unicastGuard = 0;
                            while (unicastPtr != IntPtr.Zero && unicastGuard++ < 256)
                            {
                                IP_ADAPTER_UNICAST_ADDRESS unicast = Marshal.PtrToStructure<IP_ADAPTER_UNICAST_ADDRESS>(unicastPtr);
                                if (unicast.AddressLpSockaddr != IntPtr.Zero && unicast.AddressSockaddrLength >= 16)
                                {
                                    SOCKADDR_INET sockaddr = Marshal.PtrToStructure<SOCKADDR_INET>(unicast.AddressLpSockaddr);
                                    IPAddress address = ParseSockaddr(sockaddr);
                                    if (address != null && address.Equals(local) && index > 0)
                                    {
                                        matches.Add(index);
                                    }
                                }
                                unicastPtr = unicast.Next;
                            }
                        }
                        current = adapter.Next;
                    }
                    return new List<int>(matches);
                }
                return new List<int>();
            }
            finally
            {
                if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            }
        }

        private static TopologyProbeResult Failure(string code)
        {
            return new TopologyProbeResult
            {
                Success = false,
                Code = code,
                InterfaceIndex = null,
                TxBytes = null,
                RxBytes = null,
                RouteCheck = "not_checked"
            };
        }

        private static bool TryToSockaddr(IPAddress address, out SOCKADDR_INET sockaddr)
        {
            sockaddr = new SOCKADDR_INET();
            byte[] bytes = address.GetAddressBytes();
            if (bytes.Length == 4)
            {
                sockaddr.Family = (ushort)AF_INET;
                sockaddr.Ipv4Address = BitConverter.ToUInt32(bytes, 0);
                return true;
            }
            if (bytes.Length == 16)
            {
                sockaddr.Family = (ushort)AF_INET6;
                sockaddr.Addr0 = BitConverter.ToUInt32(bytes, 0);
                sockaddr.Addr1 = BitConverter.ToUInt32(bytes, 4);
                sockaddr.Addr2 = BitConverter.ToUInt32(bytes, 8);
                sockaddr.Addr3 = BitConverter.ToUInt32(bytes, 12);
                if (address.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    try
                    {
                        long scope = address.ScopeId;
                        if (scope >= 0 && scope <= uint.MaxValue) sockaddr.ScopeId = (uint)scope;
                    }
                    catch { }
                }
                return true;
            }
            return false;
        }

        private static IPAddress ParseSockaddr(SOCKADDR_INET sockaddr)
        {
            if (sockaddr.Family == AF_INET)
            {
                return new IPAddress(BitConverter.GetBytes(sockaddr.Ipv4Address));
            }
            if (sockaddr.Family == AF_INET6)
            {
                byte[] bytes = new byte[16];
                Buffer.BlockCopy(BitConverter.GetBytes(sockaddr.Addr0), 0, bytes, 0, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(sockaddr.Addr1), 0, bytes, 4, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(sockaddr.Addr2), 0, bytes, 8, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(sockaddr.Addr3), 0, bytes, 12, 4);
                return new IPAddress(bytes, (long)sockaddr.ScopeId);
            }
            return null;
        }

        private static bool IsUnspecified(IPAddress address)
        {
            return address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
        }
    }
}
