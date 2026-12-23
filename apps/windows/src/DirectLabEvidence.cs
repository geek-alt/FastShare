using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.Windows
{
    internal sealed class DirectEvidenceSample
    {
        internal long Sequence;
        internal long TakenAtMs;
        internal long DurationMs;
        internal bool Foreground; // Diagnostic only; never required during transfers.
        internal bool RouteMatched;
        internal bool AdapterMatched;
        internal string Reason;

        internal bool Healthy
        {
            // Foreground focus is diagnostic only. Transfers run in the background while the
            // worker heartbeat is live; the unforced route and exact active Wi-Fi Direct adapter
            // (and supervisor-side access point/identity checks) remain mandatory.
            get { return Reason == "ok" && RouteMatched && AdapterMatched; }
        }
    }

    /// <summary>Read-only local evidence: diagnostic foreground state plus an unforced route check.</summary>
    internal interface IDirectEvidenceSource : IDisposable
    {
        DirectEvidenceSample Sample(string localIp, string peerIp);
    }

    internal sealed class DirectAdapterRecord
    {
        internal int IfIndex;
        internal bool Up;
        internal bool Loopback;
        internal string Description;
        internal List<string> Unicast = new List<string>();
    }

    /// <summary>
    /// Pure route evaluation: the unforced system route to the peer must return
    /// the approved local source and select the exact active Wi-Fi Direct virtual
    /// adapter that owns that source. A LAN, VPN or other adapter is rejected.
    /// </summary>
    internal static class DirectRouteEvaluator
    {
        internal static bool MatchesConnectedIndex(IList<DirectAdapterRecord> adapters, string localIp, int route, int expected)
        {
            if (route <= 0 || route != expected || adapters == null) return false;
            int indexes = 0, owners = 0;
            foreach (var a in adapters) {
                if (a == null) continue;
                if (a.IfIndex == route) indexes++;
                if (!a.Up || a.Loopback || a.Unicast == null || !a.Unicast.Contains(localIp)) continue;
                if (a.IfIndex != route) return false;
                owners++;
            }
            return indexes == 1 && owners == 1;
        }

        internal static bool IsWfdVirtualAdapter(string description)
        {
            if (string.IsNullOrEmpty(description)) return false;
            string lower = description.ToLowerInvariant();
            return lower.Contains("wi-fi direct virtual adapter") || lower.Contains("wifi direct virtual adapter");
        }

        internal static string Evaluate(int routeIndex, string bestSource, IList<DirectAdapterRecord> adapters, string localIp,
            out bool routeMatched, out bool adapterMatched)
        {
            routeMatched = false;
            adapterMatched = false;
            if (routeIndex <= 0) return "route_unavailable";
            if (!string.Equals(bestSource, localIp, StringComparison.Ordinal)) return "route_source_mismatch";
            routeMatched = true;
            if (adapters == null) return "adapter_missing";

            DirectAdapterRecord selected = null;
            int indexMatches = 0;
            int wfdLocalMatches = 0;
            DirectAdapterRecord wfdLocal = null;
            for (int i = 0; i < adapters.Count; i++)
            {
                DirectAdapterRecord adapter = adapters[i];
                if (adapter == null) continue;
                if (adapter.IfIndex == routeIndex)
                {
                    selected = adapter;
                    indexMatches++;
                }
                if (adapter.Up && !adapter.Loopback && IsWfdVirtualAdapter(adapter.Description)
                    && adapter.Unicast != null && adapter.Unicast.Contains(localIp))
                {
                    wfdLocalMatches++;
                    if (wfdLocalMatches == 1) wfdLocal = adapter;
                }
            }
            if (indexMatches == 0 || selected == null) return "adapter_missing";
            if (indexMatches > 1) return "adapter_ambiguous";
            if (!selected.Up) return "adapter_down";
            if (selected.Loopback) return "adapter_loopback";
            if (!IsWfdVirtualAdapter(selected.Description)) return "lan_route";
            if (selected.Unicast == null || !selected.Unicast.Contains(localIp)) return "adapter_source_mismatch";
            if (wfdLocalMatches != 1 || !ReferenceEquals(wfdLocal, selected)) return "adapter_ambiguous";
            adapterMatched = true;
            return "ok";
        }
    }

    /// <summary>
    /// Native read-only evidence source. GetBestRoute2 is called unforced
    /// (null interface LUID, index 0, null source). No network setting, route,
    /// firewall, VPN or adapter state is changed.
    /// </summary>
    internal sealed class NativeDirectEvidenceSource : IDirectEvidenceSource
    {
        private static readonly Stopwatch Clock = Stopwatch.StartNew();
        private readonly ForegroundOwnershipTracker _foreground;
        private readonly bool _hasForegroundSelection;
        private long _sequence;

        private const uint AF_INET = 2;
        private const uint GAA_FLAG_SKIP_ANYCAST = 0x0002;
        private const uint GAA_FLAG_SKIP_MULTICAST = 0x0004;
        private const uint GAA_FLAG_SKIP_DNS_SERVER = 0x0008;
        private const uint ERROR_SUCCESS = 0;
        private const uint ERROR_BUFFER_OVERFLOW = 111;
        private const uint ERROR_INSUFFICIENT_BUFFER = 122;
        private const uint IF_OPER_STATUS_UP = 1;
        private const uint IF_TYPE_SOFTWARE_LOOPBACK = 24;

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
            [FieldOffset(8)] public uint Addr0;
            [FieldOffset(12)] public uint Addr1;
            [FieldOffset(16)] public uint Addr2;
            [FieldOffset(20)] public uint Addr3;
            [FieldOffset(24)] public uint ScopeId;
        }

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

        internal NativeDirectEvidenceSource()
        {
            PassiveForegroundSelection selection;
            if (PassiveForegroundSelection.TryCreateKnown((uint)Process.GetCurrentProcess().Id, out selection))
            {
                _foreground = new ForegroundOwnershipTracker(selection, new NativeForegroundSnapshotProvider());
                _hasForegroundSelection = true;
            }
        }

        internal static long MonotonicMs()
        {
            return Clock.ElapsedMilliseconds;
        }

        public DirectEvidenceSample Sample(string localIp, string peerIp)
        {
            return SampleConnectedPair(localIp, peerIp, 0);
        }

        // Only the regular WinRT session supplies a verified, newly active
        // wireless index. The lab's name-based guard stays unchanged.
        internal DirectEvidenceSample SampleConnectedPair(string localIp, string peerIp, int connectedIndex)
        {
            Stopwatch watch = Stopwatch.StartNew();
            DirectEvidenceSample sample = new DirectEvidenceSample
            {
                Sequence = Interlocked.Increment(ref _sequence),
                TakenAtMs = MonotonicMs(),
                Foreground = false,
                RouteMatched = false,
                AdapterMatched = false,
                Reason = "evidence_error"
            };
            try
            {
                bool? foreground = null;
                if (_hasForegroundSelection)
                {
                    try { foreground = _foreground.Observe(); }
                    catch (Exception) { foreground = null; }
                }
                sample.Foreground = foreground == true;

                string routeReason = "route_unavailable";
                bool routeMatched = false;
                bool adapterMatched = false;
                try
                {
                    List<DirectAdapterRecord> adapters;
                    IPAddress peer;
                    if (IPAddress.TryParse(peerIp ?? string.Empty, out peer)
                        && peer.AddressFamily == AddressFamily.InterNetwork
                        && TryReadAdapters(out adapters))
                    {
                        SOCKADDR_INET destination = ToSockaddr(peer);
                        IntPtr routeBuffer = Marshal.AllocHGlobal(512);
                        try
                        {
                            for (int i = 0; i < 512; i++) Marshal.WriteByte(routeBuffer, i, 0);
                            SOCKADDR_INET bestSource;
                            // Unforced: null interface LUID, index 0, null source address.
                            uint rc = GetBestRoute2(IntPtr.Zero, 0, IntPtr.Zero, ref destination, 0, routeBuffer, out bestSource);
                            if (rc == ERROR_SUCCESS)
                            {
                                int routeIndex = Marshal.ReadInt32(routeBuffer, 8);
                                IPAddress source = ParseSockaddr(bestSource);
                                routeReason = DirectRouteEvaluator.Evaluate(routeIndex, source == null ? null : source.ToString(),
                                    adapters, localIp, out routeMatched, out adapterMatched);
                                if (connectedIndex > 0 && routeMatched) {
                                    adapterMatched = DirectRouteEvaluator.MatchesConnectedIndex(
                                        adapters, localIp, routeIndex, connectedIndex);
                                    routeReason = adapterMatched ? "ok" : "Direct interface mismatch";
                                }
                            }
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(routeBuffer);
                        }
                    }
                }
                catch (Exception)
                {
                    routeReason = "route_unavailable";
                    routeMatched = false;
                    adapterMatched = false;
                }
                sample.RouteMatched = routeMatched;
                sample.AdapterMatched = adapterMatched;
                // Losing or minimizing the window never overrides healthy route/adapter evidence.
                sample.Reason = routeReason;
            }
            catch (Exception)
            {
                sample.Reason = "evidence_error";
                sample.Foreground = false;
                sample.RouteMatched = false;
                sample.AdapterMatched = false;
            }
            watch.Stop();
            sample.DurationMs = watch.ElapsedMilliseconds;
            return sample;
        }

        private static bool TryReadAdapters(out List<DirectAdapterRecord> adapters)
        {
            adapters = new List<DirectAdapterRecord>();
            uint size = 16 * 1024;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                IntPtr buffer = IntPtr.Zero;
                try
                {
                    buffer = Marshal.AllocHGlobal((int)size);
                    uint rc = GetAdaptersAddresses(
                        AF_INET,
                        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                        IntPtr.Zero,
                        buffer,
                        ref size);
                    if (rc == ERROR_BUFFER_OVERFLOW || rc == ERROR_INSUFFICIENT_BUFFER)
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
                        DirectAdapterRecord adapter = new DirectAdapterRecord
                        {
                            IfIndex = unchecked((int)row.IfIndex),
                            Up = row.OperStatus == IF_OPER_STATUS_UP,
                            Loopback = row.IfType == IF_TYPE_SOFTWARE_LOOPBACK,
                            Description = row.Description != IntPtr.Zero ? (Marshal.PtrToStringUni(row.Description) ?? string.Empty) : string.Empty
                        };
                        IntPtr unicastPtr = row.FirstUnicastAddress;
                        int unicastGuard = 0;
                        while (unicastPtr != IntPtr.Zero && unicastGuard++ < 256)
                        {
                            IP_ADAPTER_UNICAST_ADDRESS unicast = Marshal.PtrToStructure<IP_ADAPTER_UNICAST_ADDRESS>(unicastPtr);
                            if (unicast.AddressLpSockaddr != IntPtr.Zero && unicast.AddressSockaddrLength >= 16)
                            {
                                ushort family = unchecked((ushort)Marshal.ReadInt16(unicast.AddressLpSockaddr, 0));
                                if (family == AF_INET)
                                {
                                    byte[] addressBytes = new byte[4];
                                    Marshal.Copy(IntPtr.Add(unicast.AddressLpSockaddr, 4), addressBytes, 0, 4);
                                    adapter.Unicast.Add(new IPAddress(addressBytes).ToString());
                                }
                            }
                            unicastPtr = unicast.Next;
                        }
                        adapters.Add(adapter);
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

        private static SOCKADDR_INET ToSockaddr(IPAddress address)
        {
            SOCKADDR_INET result = new SOCKADDR_INET();
            byte[] bytes = address.GetAddressBytes();
            if (bytes.Length == 4)
            {
                result.Family = (ushort)AF_INET;
                result.Ipv4Address = BitConverter.ToUInt32(bytes, 0);
            }
            return result;
        }

        private static IPAddress ParseSockaddr(SOCKADDR_INET sockaddr)
        {
            if (sockaddr.Family == AF_INET)
                return new IPAddress(BitConverter.GetBytes(sockaddr.Ipv4Address));
            return null;
        }

        public void Dispose()
        {
        }
    }
}
