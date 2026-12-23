using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace FastShare.WiFiDirect.Windows.Passive
{
    /// <summary>
    /// Native read-only passive source. Allowed Native WLAN queries are exactly the
    /// three non-location opcodes 6 (interface state), 8 (channel number) and 19
    /// (realtime connection quality). No scan, current-connection/location query,
    /// MSM notification, set/change call, authorization call, runtime
    /// activation, transport creation or payload path exists. All adapter names, descriptions and TCP tuples remain
    /// internal and are never returned in PassiveRawObservation or JSON.
    /// </summary>
    public sealed class NativeWindowsPassiveSource : IPassiveSignalSource, ILabWorkerProofSource
    {
        internal static readonly int AllowedInterfaceStateOpcode = 6;
        internal static readonly int AllowedChannelNumberOpcode = 8;
        internal static readonly int AllowedRealtimeQualityOpcode = 19;
        internal static readonly int WlanInterfaceInfoHeaderBytes = 8;
        internal static readonly int WlanInterfaceInfoStride = 532; // GUID(16) + WCHAR[256](512) + state(4)
        internal static readonly int WlanInterfaceStateOffset = 528;
        internal static readonly int SockaddrInetBytes = 28;
        internal static readonly int TcpV4RowBytes = 24;
        internal static readonly int TcpV6RowBytes = 56;
        private const int MaxWlanInterfaces = 64;
        private const int MaxTcpRows = 2048;
        private const int WlanInterfaceStateConnected = 1;
        private static readonly int QualityHeaderBytes = 24;
        private static readonly int QualityLinkBytes = 272;
        private const uint AF_UNSPEC = 0;
        private const uint AF_INET = 2;
        private const uint AF_INET6 = 23;
        private const uint GAA_FLAG_SKIP_ANYCAST = 0x0002;
        private const uint GAA_FLAG_SKIP_MULTICAST = 0x0004;
        private const uint GAA_FLAG_SKIP_DNS_SERVER = 0x0008;
        private const uint ERROR_SUCCESS = 0;
        private const uint ERROR_INSUFFICIENT_BUFFER = 122;
        private const uint IF_OPER_STATUS_UP = 1;
        private const uint IF_TYPE_SOFTWARE_LOOPBACK = 24;
        private const int TCP_TABLE_OWNER_PID_CONNECTIONS = 4;
        private const int MIB_TCP_STATE_ESTAB = 5;

        private static readonly string[] VpnKeywords =
        {
            "vpn", "wireguard", "wintun", "openvpn", "tailscale", "zerotier",
            "anyconnect", "globalprotect", "fortinet", "pulse secure", "pulsesecure",
            "cloudflare warp", "tap-windows", "check point", "checkpoint", "sangfor",
            "protonvpn", "mullvad", "nordlynx", "ivpn", "surfshark", "tunnelbear",
            "windscribe", "hide.me", "hotspot shield", "cisco systems vpn", "juniper",
            "fortissl", "sonicwall", "netextender", "big-ip", "ikev2", "l2tp", "pptp", "sstp"
        };

        private readonly object _tcpGate = new object();
        private readonly ForegroundOwnershipTracker _foregroundOwnership;
        private readonly LabWorkerProofTracker _labWorkerProof;
        private readonly Func<HashSet<string>, bool> _tcpReader;
        private IntPtr _wlanHandle = IntPtr.Zero;
        private HashSet<string> _tcpBaseline;
        private bool _tcpBaselineCaptured;
        private bool _tcpWarmupStarted;
        private bool _tcpWarmupFailed;
        private HashSet<string> _tcpCandidates;

        // Only connections observed throughout the idle warm-up may become
        // controls. Freeze before the first monitored sample; never replace a
        // lost control. Any read/intersection/freeze failure latches warm-up as
        // failed so a later CaptureTcp cannot fall back to a fresh baseline.
        // Read-only GetExtendedTcpTable queries only.
        internal bool SelectPersistentControls(bool freeze)
        {
            HashSet<string> current = new HashSet<string>(StringComparer.Ordinal);
            lock (_tcpGate)
            {
                if (_tcpWarmupFailed || _tcpBaselineCaptured) return false;
                _tcpWarmupStarted = true;
            }
            if (!ReadTcpControls(current))
            {
                lock (_tcpGate)
                {
                    _tcpWarmupFailed = true;
                    _tcpCandidates = null;
                }
                return false;
            }
            lock (_tcpGate)
            {
                if (_tcpWarmupFailed || _tcpBaselineCaptured) return false;
                if (_tcpCandidates == null) _tcpCandidates = current;
                else _tcpCandidates.IntersectWith(current);
                if (_tcpCandidates.Count == 0)
                {
                    _tcpWarmupFailed = true;
                    _tcpCandidates = null;
                    return false;
                }
                if (freeze)
                {
                    _tcpBaseline = _tcpCandidates;
                    _tcpCandidates = null;
                    _tcpBaselineCaptured = true;
                }
                return true;
            }
        }

        // Runs the idle warm-up sequence and freezes the final persistent control
        // set. Returns false on the first failure; the failure is latched in the
        // source so CaptureTcp stays fail-closed unknown.
        internal bool WarmupPersistentControls(int intervals, Action<int> sleep)
        {
            if (intervals < 0) return false;
            if (sleep == null) sleep = Thread.Sleep;
            for (int i = 0; i <= intervals; i++)
            {
                if (i > 0) sleep(250);
                if (!SelectPersistentControls(i == intervals)) return false;
            }
            return true;
        }

        private bool ReadTcpControls(HashSet<string> current)
        {
            if (_tcpReader != null) return _tcpReader(current) && current.Count <= MaxTcpRows;
            return ReadTcpFamily(AF_INET, current) && ReadTcpFamily(AF_INET6, current)
                && current.Count <= MaxTcpRows;
        }

        public NativeWindowsPassiveSource() : this(null)
        {
        }

        public NativeWindowsPassiveSource(PassiveForegroundSelection foregroundSelection)
            : this(foregroundSelection, null)
        {
        }

        internal NativeWindowsPassiveSource(PassiveForegroundSelection foregroundSelection, Func<HashSet<string>, bool> tcpReader)
            : this(foregroundSelection, tcpReader, null)
        {
        }

        internal NativeWindowsPassiveSource(
            PassiveForegroundSelection foregroundSelection,
            Func<HashSet<string>, bool> tcpReader,
            ILabWorkerProofSnapshotProvider labWorkerProvider)
        {
            if (foregroundSelection != null && foregroundSelection.UsesLabWorkerProof)
            {
                // Exact lab bin-direct-file selection replaces window
                // foreground ownership with live worker proof for the whole
                // monitoring lifetime (no foreground window query).
                _labWorkerProof = new LabWorkerProofTracker(
                    foregroundSelection,
                    labWorkerProvider ?? new NativeLabWorkerSnapshotProvider());
            }
            else
            {
                _foregroundOwnership = new ForegroundOwnershipTracker(
                    foregroundSelection, new NativeForegroundSnapshotProvider());
            }
            _tcpReader = tcpReader;
        }

        public bool UsesLabWorkerProof
        {
            get { return _labWorkerProof != null; }
        }

        // --------------------- Read-only native P/Invoke ---------------------

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        private static extern uint WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr clientHandle);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        private static extern uint WlanCloseHandle(IntPtr clientHandle, IntPtr reserved);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        private static extern uint WlanEnumInterfaces(IntPtr clientHandle, IntPtr reserved, out IntPtr interfaceList);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        private static extern uint WlanQueryInterface(IntPtr clientHandle, ref Guid interfaceGuid, int opcode, IntPtr reserved, out uint dataSize, out IntPtr data, out int opcodeValueType);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        private static extern void WlanFreeMemory(IntPtr memory);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetAdaptersAddresses(uint family, uint flags, IntPtr reserved, IntPtr adapterAddresses, ref uint sizePointer);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetBestRoute2(
            IntPtr interfaceLuid,
            uint interfaceIndex,
            IntPtr sourceAddress,
            ref SOCKADDR_INET destinationAddress,
            uint addressSortOptions,
            IntPtr bestRoute,
            out SOCKADDR_INET bestSourceAddress);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref uint size, [MarshalAs(UnmanagedType.Bool)] bool order, uint addressFamily, int tableClass, uint reserved);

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

        private sealed class AdapterRecord
        {
            public int IfIndex;
            public int Ipv6IfIndex;
            public bool IsVpn;
            public List<IPAddress> Unicast = new List<IPAddress>();
        }

        private enum RouteStatus
        {
            Unknown = 0,
            Invalid = 1,
            Absent = 2,
            Valid = 3
        }

        private struct RouteProbe
        {
            public RouteStatus Status;
            public bool IsVpn;
        }

        internal static string ValidateAbiLayout()
        {
            if (Marshal.SizeOf(typeof(SOCKADDR_INET)) != SockaddrInetBytes) return "sockaddr_inet_size";
            if (WlanInterfaceInfoStride != 16 + 256 * 2 + 4) return "wlan_interface_info_stride";
            if (WlanInterfaceInfoHeaderBytes != 8) return "wlan_interface_list_header";
            if (WlanInterfaceStateOffset != 16 + 256 * 2) return "wlan_interface_state_offset";
            if (TcpV4RowBytes != 24) return "tcp_v4_row_size";
            if (TcpV6RowBytes != 56) return "tcp_v6_row_size";
            if (QualityHeaderBytes != 24 || QualityLinkBytes != 272) return "quality_layout";
            if (AllowedInterfaceStateOpcode != 6 || AllowedChannelNumberOpcode != 8 || AllowedRealtimeQualityOpcode != 19) return "allowed_wlan_opcodes";
            return null;
        }

        private static bool IsAllowedOpcode(int opcode)
        {
            return opcode == AllowedInterfaceStateOpcode
                || opcode == AllowedChannelNumberOpcode
                || opcode == AllowedRealtimeQualityOpcode;
        }

        public PassiveRawObservation Capture()
        {
            PassiveRawObservation result = new PassiveRawObservation();
            // WLAN queries are independent of IP Helper and foreground
            // sampling. Join within the same timed observation; no reuse.
            var wifi = System.Threading.Tasks.Task.Run<bool?>(() => CaptureWifi());
            try
            {
                RouteProbeResult routeVpn = CaptureRoutesAndVpn();
                result.Routes = routeVpn.Routes;
                result.Vpn = routeVpn.Vpn;
            }
            catch { result.Routes = null; result.Vpn = null; }
            if (_labWorkerProof != null)
            {
                result.WorkerProof = true;
                try { result.Active = _labWorkerProof.Observe(); }
                catch { result.Active = null; }
            }
            else
            {
                try { result.Foreground = CaptureForeground(); }
                catch { result.Foreground = null; }
            }
            try { result.Tcp = CaptureTcp(); }
            catch { result.Tcp = null; }
            try { result.Wifi = wifi.GetAwaiter().GetResult(); }
            catch { result.Wifi = null; }
            return result;
        }

        public void Dispose()
        {
            IntPtr handle = _wlanHandle;
            _wlanHandle = IntPtr.Zero;
            if (handle != IntPtr.Zero)
            {
                try { WlanCloseHandle(handle, IntPtr.Zero); }
                catch { }
            }
        }

        // ------------------------------ WLAN ------------------------------

        private bool EnsureWlanOpen()
        {
            if (_wlanHandle != IntPtr.Zero) return true;
            uint negotiated;
            IntPtr handle;
            uint rc = WlanOpenHandle(2, IntPtr.Zero, out negotiated, out handle);
            if (rc != ERROR_SUCCESS || handle == IntPtr.Zero)
            {
                if (handle != IntPtr.Zero)
                {
                    try { WlanCloseHandle(handle, IntPtr.Zero); }
                    catch { }
                }
                return false;
            }
            _wlanHandle = handle;
            return true;
        }

        // Shared with the diagnostic association source: runs the existing
        // three allowed checks (interface state, channel, realtime quality)
        // for one interface GUID on an already-open WLAN handle.
        internal static bool CheckWifiInterface(IntPtr wlanHandle, Guid interfaceGuid)
        {
            bool QueryAllowedWlan(Guid guid, int opcode, out uint size, out IntPtr data)
            {
                size = 0;
                data = IntPtr.Zero;
                if (!IsAllowedOpcode(opcode)) return false;
                int valueType;
                uint rc = WlanQueryInterface(wlanHandle, ref guid, opcode, IntPtr.Zero, out size, out data, out valueType);
                if (rc != ERROR_SUCCESS || data == IntPtr.Zero || size == 0)
                {
                    if (data != IntPtr.Zero)
                    {
                        try { WlanFreeMemory(data); }
                        catch { }
                    }
                    data = IntPtr.Zero;
                    size = 0;
                    return false;
                }
                return true;
            }

            uint stateSize;
            IntPtr stateData;
            bool stateOk = false;
            if (QueryAllowedWlan(interfaceGuid, AllowedInterfaceStateOpcode, out stateSize, out stateData))
            {
                try
                {
                    if (stateSize >= 4)
                        stateOk = Marshal.ReadInt32(stateData, 0) == WlanInterfaceStateConnected;
                }
                finally { WlanFreeMemory(stateData); }
            }

            uint channelSize;
            IntPtr channelData;
            bool channelOk = false;
            if (QueryAllowedWlan(interfaceGuid, AllowedChannelNumberOpcode, out channelSize, out channelData))
            {
                try
                {
                    if (channelSize >= 4)
                    {
                        uint channel = (uint)Marshal.ReadInt32(channelData, 0);
                        channelOk = channel > 0 && channel <= 65535;
                    }
                }
                finally { WlanFreeMemory(channelData); }
            }

            uint qualitySize;
            IntPtr qualityData;
            bool qualityOk = false;
            if (QueryAllowedWlan(interfaceGuid, AllowedRealtimeQualityOpcode, out qualitySize, out qualityData))
            {
                try
                {
                    if (qualitySize >= QualityHeaderBytes)
                    {
                        uint links = (uint)Marshal.ReadInt32(qualityData, 20);
                        uint linkQuality = (uint)Marshal.ReadInt32(qualityData, 4);
                        qualityOk = links >= 1 && links <= 8
                            && qualitySize >= QualityHeaderBytes + links * QualityLinkBytes
                            && linkQuality <= 100;
                    }
                }
                finally { WlanFreeMemory(qualityData); }
            }

            return stateOk && channelOk && qualityOk;
        }

        private bool? CaptureWifi()
        {
            if (!EnsureWlanOpen()) return null;
            IntPtr list = IntPtr.Zero;
            try
            {
                uint rc = WlanEnumInterfaces(_wlanHandle, IntPtr.Zero, out list);
                if (rc != ERROR_SUCCESS || list == IntPtr.Zero) return null;
                int count = Marshal.ReadInt32(list, 0);
                if (count < 0 || count > MaxWlanInterfaces) return null;
                bool anyConnected = false;
                bool unknown = false;
                for (int i = 0; i < count; i++)
                {
                    IntPtr info = IntPtr.Add(list, WlanInterfaceInfoHeaderBytes + i * WlanInterfaceInfoStride);
                    Guid interfaceGuid = Marshal.PtrToStructure<Guid>(info);
                    int state = Marshal.ReadInt32(info, WlanInterfaceStateOffset);
                    if (state != WlanInterfaceStateConnected) continue;
                    anyConnected = true;

                    if (!CheckWifiInterface(_wlanHandle, interfaceGuid)) unknown = true;
                }
                if (unknown) return null;
                return anyConnected ? (bool?)true : false;
            }
            catch
            {
                return null;
            }
            finally
            {
                if (list != IntPtr.Zero)
                {
                    try { WlanFreeMemory(list); }
                    catch { }
                }
            }
        }

        // ------------------------------ Routes / VPN ------------------------------

        private struct RouteProbeResult
        {
            public bool? Routes;
            public bool? Vpn;
        }

        private RouteProbeResult CaptureRoutesAndVpn()
        {
            List<AdapterRecord> adapters;
            if (!ReadActiveAdapters(out adapters))
                return new RouteProbeResult { Routes = null, Vpn = null };

            IPAddress v4Destination = IPAddress.Parse("1.1.1.1");
            IPAddress v6Destination = IPAddress.Parse("2606:4700:4700::1111");
            RouteProbe v4 = ProbeRoute(v4Destination, false, adapters);
            RouteProbe v6 = ProbeRoute(v6Destination, true, adapters);
            if (v4.Status == RouteStatus.Unknown || v6.Status == RouteStatus.Unknown)
                return new RouteProbeResult { Routes = null, Vpn = null };

            bool v4Valid = v4.Status == RouteStatus.Valid;
            bool v6ValidOrAbsent = v6.Status == RouteStatus.Valid || v6.Status == RouteStatus.Absent;
            bool routes = v4Valid && v6ValidOrAbsent;
            bool v4Vpn = v4Valid && v4.IsVpn;
            bool v6VpnPreserved = v6.Status == RouteStatus.Absent || (v6.Status == RouteStatus.Valid && v6.IsVpn);
            bool vpn = routes && v4Vpn && v6VpnPreserved;
            return new RouteProbeResult { Routes = routes, Vpn = vpn };
        }

        private static bool ReadActiveAdapters(out List<AdapterRecord> adapters)
        {
            adapters = new List<AdapterRecord>();
            uint size = 16 * 1024;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                IntPtr buffer = IntPtr.Zero;
                try
                {
                    buffer = Marshal.AllocHGlobal((int)size);
                    uint rc = GetAdaptersAddresses(
                        AF_UNSPEC,
                        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                        IntPtr.Zero,
                        buffer,
                        ref size);
                    if (rc == 122) // ERROR_BUFFER_OVERFLOW
                    {
                        if (size == 0 || size > int.MaxValue) return false;
                        continue;
                    }
                    if (rc != ERROR_SUCCESS) return false;

                    IntPtr current = buffer;
                    int guard = 0;
                    while (current != IntPtr.Zero && guard++ < 65536)
                    {
                        IP_ADAPTER_ADDRESSES row = Marshal.PtrToStructure<IP_ADAPTER_ADDRESSES>(current);
                        bool loopback = row.IfType == IF_TYPE_SOFTWARE_LOOPBACK;
                        if (row.OperStatus == IF_OPER_STATUS_UP && !loopback && (row.IfIndex != 0 || row.Ipv6IfIndex != 0))
                        {
                            string friendly = row.FriendlyName != IntPtr.Zero ? (Marshal.PtrToStringUni(row.FriendlyName) ?? string.Empty) : string.Empty;
                            string description = row.Description != IntPtr.Zero ? (Marshal.PtrToStringUni(row.Description) ?? string.Empty) : string.Empty;
                            AdapterRecord adapter = new AdapterRecord
                            {
                                IfIndex = unchecked((int)row.IfIndex),
                                Ipv6IfIndex = unchecked((int)row.Ipv6IfIndex),
                                IsVpn = IsVpnAdapter(friendly, description)
                            };
                            IntPtr unicastPtr = row.FirstUnicastAddress;
                            int unicastGuard = 0;
                            while (unicastPtr != IntPtr.Zero && unicastGuard++ < 256)
                            {
                                IP_ADAPTER_UNICAST_ADDRESS unicast = Marshal.PtrToStructure<IP_ADAPTER_UNICAST_ADDRESS>(unicastPtr);
                                if (unicast.AddressLpSockaddr != IntPtr.Zero && unicast.AddressSockaddrLength >= 16)
                                {
                                    // Read the family first: an IPv4 sockaddr is only 16
                                    // bytes, so never marshal the 28-byte SOCKADDR_INET
                                    // unless the reported length covers an IPv6 address.
                                    ushort family = unchecked((ushort)Marshal.ReadInt16(unicast.AddressLpSockaddr, 0));
                                    if (family == AF_INET)
                                    {
                                        byte[] addressBytes = new byte[4];
                                        Marshal.Copy(IntPtr.Add(unicast.AddressLpSockaddr, 4), addressBytes, 0, 4);
                                        adapter.Unicast.Add(new IPAddress(addressBytes));
                                    }
                                    else if (family == AF_INET6 && unicast.AddressSockaddrLength >= SockaddrInetBytes)
                                    {
                                        SOCKADDR_INET sockaddr = Marshal.PtrToStructure<SOCKADDR_INET>(unicast.AddressLpSockaddr);
                                        IPAddress address = ParseSockaddr(sockaddr);
                                        if (address != null) adapter.Unicast.Add(address);
                                    }
                                }
                                unicastPtr = unicast.Next;
                            }
                            adapters.Add(adapter);
                        }
                        current = row.Next;
                    }
                    return true;
                }
                finally
                {
                    if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
                }
            }
            return false;
        }

        private static bool IsVpnAdapter(string friendlyName, string description)
        {
            string combined = ((friendlyName ?? string.Empty) + " " + (description ?? string.Empty)).ToLowerInvariant();
            for (int i = 0; i < VpnKeywords.Length; i++)
            {
                if (combined.IndexOf(VpnKeywords[i], StringComparison.Ordinal) >= 0) return true;
            }
            return false;
        }

        private static RouteProbe ProbeRoute(IPAddress destination, bool ipv6, List<AdapterRecord> adapters)
        {
            SOCKADDR_INET dest;
            if (!TryToSockaddr(destination, out dest)) return new RouteProbe { Status = RouteStatus.Unknown };
            IntPtr routeBuffer = Marshal.AllocHGlobal(512);
            try
            {
                for (int i = 0; i < 512; i++) Marshal.WriteByte(routeBuffer, i, 0);
                SOCKADDR_INET bestSource;
                uint rc = GetBestRoute2(IntPtr.Zero, 0, IntPtr.Zero, ref dest, 0, routeBuffer, out bestSource);
                if (rc != ERROR_SUCCESS)
                {
                    // Explicit IPv6 route absence (no route/protocol) is distinguished
                    // from an unknown failure; IPv4 absence remains known down.
                    if (ipv6 && (rc == 50 || rc == 1168 || rc == 1231 || rc == 1232 || rc == 1234))
                        return new RouteProbe { Status = RouteStatus.Absent };
                    return new RouteProbe { Status = RouteStatus.Unknown };
                }
                int routeIndex = Marshal.ReadInt32(routeBuffer, 8);
                IPAddress source = ParseSockaddr(bestSource);
                if (routeIndex <= 0 || source == null || IsUnspecified(source) || IPAddress.IsLoopback(source))
                    return new RouteProbe { Status = RouteStatus.Invalid };

                AdapterRecord selected = null;
                for (int i = 0; i < adapters.Count; i++)
                {
                    AdapterRecord a = adapters[i];
                    bool indexMatch = ipv6
                        ? (a.Ipv6IfIndex == routeIndex || a.IfIndex == routeIndex)
                        : a.IfIndex == routeIndex;
                    if (indexMatch) { selected = a; break; }
                }
                if (selected == null) return new RouteProbe { Status = RouteStatus.Invalid };
                bool sourceMatches = false;
                for (int i = 0; i < selected.Unicast.Count; i++)
                {
                    if (selected.Unicast[i].Equals(source)) { sourceMatches = true; break; }
                }
                if (!sourceMatches) return new RouteProbe { Status = RouteStatus.Invalid };
                return new RouteProbe { Status = RouteStatus.Valid, IsVpn = selected.IsVpn };
            }
            finally
            {
                Marshal.FreeHGlobal(routeBuffer);
            }
        }

        private static SOCKADDR_INET ToSockaddr(IPAddress address)
        {
            SOCKADDR_INET result = new SOCKADDR_INET();
            byte[] bytes = address.GetAddressBytes();
            if (bytes.Length == 4)
            {
                result.Family = (ushort)AF_INET;
                result.Ipv4Address = BitConverter.ToUInt32(bytes, 0);
            }
            else if (bytes.Length == 16)
            {
                result.Family = (ushort)AF_INET6;
                result.Addr0 = BitConverter.ToUInt32(bytes, 0);
                result.Addr1 = BitConverter.ToUInt32(bytes, 4);
                result.Addr2 = BitConverter.ToUInt32(bytes, 8);
                result.Addr3 = BitConverter.ToUInt32(bytes, 12);
                try
                {
                    long scope = address.ScopeId;
                    if (scope >= 0 && scope <= uint.MaxValue) result.ScopeId = (uint)scope;
                }
                catch { }
            }
            return result;
        }

        private static bool TryToSockaddr(IPAddress address, out SOCKADDR_INET sockaddr)
        {
            sockaddr = ToSockaddr(address);
            return sockaddr.Family == AF_INET || sockaddr.Family == AF_INET6;
        }

        private static IPAddress ParseSockaddr(SOCKADDR_INET sockaddr)
        {
            if (sockaddr.Family == AF_INET)
                return new IPAddress(BitConverter.GetBytes(sockaddr.Ipv4Address));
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

        // ------------------------------ Foreground ------------------------------

        private bool? CaptureForeground()
        {
            // No explicit trusted selection -> unknown (null), never guessed.
            // Normal ready selection rechecks bound process identity and visible
            // unminimized top-level foreground window ownership every sample.
            // Lab bin-direct-file uses _labWorkerProof instead of this method.
            return _foregroundOwnership.Observe();
        }

        // ------------------------------ Persistent TCP controls ------------------------------

        internal bool? CaptureTcp()
        {
            HashSet<string> current = new HashSet<string>(StringComparer.Ordinal);
            if (!ReadTcpControls(current)) return null;
            lock (_tcpGate)
            {
                if (_tcpWarmupFailed) return null;
                if (_tcpWarmupStarted && !_tcpBaselineCaptured) return null;
                if (!_tcpBaselineCaptured)
                {
                    // Standalone monitor without host warm-up: first successful
                    // capture binds the baseline exactly as before.
                    _tcpBaseline = new HashSet<string>(current, StringComparer.Ordinal);
                    _tcpBaselineCaptured = true;
                }
                if (_tcpBaseline.Count == 0) return false;
                foreach (string key in _tcpBaseline)
                {
                    if (!current.Contains(key)) return false;
                }
                return true;
            }
        }

        private static bool ReadTcpFamily(uint family, HashSet<string> keys)
        {
            uint initialSize = 0;
            uint rc = GetExtendedTcpTable(IntPtr.Zero, ref initialSize, false, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
            if (rc == ERROR_SUCCESS && initialSize == 0) return true;
            if (rc != ERROR_SUCCESS && rc != ERROR_INSUFFICIENT_BUFFER) return false;
            if (initialSize == 0 || initialSize > 64 * 1024 * 1024) return false;
            uint size = initialSize;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                IntPtr buffer = IntPtr.Zero;
                try
                {
                    buffer = Marshal.AllocHGlobal((int)size);
                    uint actual = size;
                    rc = GetExtendedTcpTable(buffer, ref actual, false, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
                    if (rc == ERROR_INSUFFICIENT_BUFFER)
                    {
                        if (actual == 0 || actual > 64 * 1024 * 1024) return false;
                        size = actual;
                        continue;
                    }
                    if (rc != ERROR_SUCCESS) return false;
                    return ParseTcpTable(buffer, actual, family, keys);
                }
                finally
                {
                    if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
                }
            }
            return false;
        }

        private static bool ParseTcpTable(IntPtr buffer, uint byteSize, uint family, HashSet<string> keys)
        {
            if (buffer == IntPtr.Zero || byteSize < 4) return false;
            int count = Marshal.ReadInt32(buffer, 0);
            if (count < 0 || count > MaxTcpRows) return false;
            int rowSize = family == AF_INET ? TcpV4RowBytes : TcpV6RowBytes;
            long required = 4L + (long)count * rowSize;
            if (required > byteSize) return false;
            for (int i = 0; i < count; i++)
            {
                IntPtr row = IntPtr.Add(buffer, 4 + i * rowSize);
                if (family == AF_INET)
                {
                    int state = Marshal.ReadInt32(row, 0);
                    if (state != MIB_TCP_STATE_ESTAB) continue;
                    uint localAddress = unchecked((uint)Marshal.ReadInt32(row, 4));
                    uint localPort = unchecked((uint)Marshal.ReadInt32(row, 8));
                    uint remoteAddress = unchecked((uint)Marshal.ReadInt32(row, 12));
                    uint remotePort = unchecked((uint)Marshal.ReadInt32(row, 16));
                    if ((remoteAddress & 0xFF) == 127) continue;
                    keys.Add("4:" + localAddress.ToString("x8") + ":" + (localPort & 0xFFFF).ToString("x4") + ":" + remoteAddress.ToString("x8") + ":" + (remotePort & 0xFFFF).ToString("x4"));
                }
                else
                {
                    int state = Marshal.ReadInt32(row, 48);
                    if (state != MIB_TCP_STATE_ESTAB) continue;
                    byte[] localAddress = new byte[16];
                    byte[] remoteAddress = new byte[16];
                    Marshal.Copy(IntPtr.Add(row, 0), localAddress, 0, 16);
                    Marshal.Copy(IntPtr.Add(row, 24), remoteAddress, 0, 16);
                    if (IsLoopbackV6(remoteAddress)) continue;
                    uint localPort = unchecked((uint)Marshal.ReadInt32(row, 20));
                    uint remotePort = unchecked((uint)Marshal.ReadInt32(row, 44));
                    keys.Add("6:" + Hex(localAddress) + ":" + (localPort & 0xFFFF).ToString("x4") + ":" + Hex(remoteAddress) + ":" + (remotePort & 0xFFFF).ToString("x4"));
                }
                if (keys.Count > MaxTcpRows) return false;
            }
            return true;
        }

        private static bool IsLoopbackV6(byte[] address)
        {
            if (address == null || address.Length != 16) return false;
            for (int i = 0; i < 15; i++) if (address[i] != 0) return false;
            return address[15] == 1;
        }

        private static string Hex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2"));
            return sb.ToString();
        }
    }
}
