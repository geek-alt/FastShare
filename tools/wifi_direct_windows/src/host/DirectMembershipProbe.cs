using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using FastShare.WiFiDirect.Windows;

namespace FastShare.WiFiDirect.Windows.Host
{
    internal enum DirectMembershipSnapshotStatus
    {
        Complete = 0,
        Failed = 1
    }

    internal sealed class DirectMembershipSnapshot
    {
        public DirectMembershipSnapshotStatus AdapterQueryStatus = DirectMembershipSnapshotStatus.Failed;
        public int AdapterMatches;
        public DirectMembershipSnapshotStatus ModeQueryStatus = DirectMembershipSnapshotStatus.Failed;
        public uint OperationMode;
    }

    internal interface IWindowsDirectMembershipSnapshotSource : IDisposable
    {
        DirectMembershipSnapshot Capture(DirectMembershipQuery query, int timeoutMs);
    }

    /// <summary>
    /// Independent Windows Direct membership evidence:
    ///   1. Exact selected peer: current event-driven DeviceWatcher snapshot for
    ///      the explicitly approved selected peer (started after prepare
    ///      authorization, armed on accepted start) must show a new post-start
    ///      connected transition, ready/paired exact record, and no revocation;
    ///      a fresh synchronous WinRT device IsConnected must also be true.
    ///   2. Direct interface/address binding: GetAdaptersAddresses must find
    ///      exactly one active adapter at the endpoint interface index holding the
    ///      local endpoint address whose driver description is the Microsoft
    ///      Wi-Fi Direct Virtual Adapter; its AdapterName GUID is the exact adapter
    ///      GUID used for the WLAN query.
    ///   3. Independent current WFD role: WlanQueryInterface(12)
    ///      (wlan_intf_opcode_current_operation_mode) on that exact adapter GUID
    ///      must report exactly DOT11_OPERATION_MODE_WFD_GROUP_OWNER (0x20) for
    ///      Windows-GO configurations or DOT11_OPERATION_MODE_WFD_CLIENT (0x40)
    ///      for Windows-client configurations. Independent BSS/IBSS or any other
    ///      or combined mode is rejected. The adapter is not required to enumerate
    ///      as an extra connected station; no WLAN interface enumeration is used.
    /// Every call repeats the read-only queries; nothing is cached. The whole
    /// observation is bounded to 100 ms; a slow/timed-out observation latches
    /// unavailable permanently so it is never repeated. Any unavailable, slow,
    /// ambiguous or wrong result fails closed.
    /// </summary>
    public sealed class WindowsDirectMembershipProbe : IDirectMembershipProbe, IDisposable
    {
        public const int MaxObservationMs = 100;
        private readonly IWindowsDirectMembershipSnapshotSource _source;
        private int _disposed;
        private int _latchedSlow;
        private Task<DirectMembershipSnapshot> _lateTask;

        public WindowsDirectMembershipProbe()
            : this(new NativeWindowsDirectMembershipSnapshotSource())
        {
        }

        internal WindowsDirectMembershipProbe(IWindowsDirectMembershipSnapshotSource source)
        {
            if (source == null) throw new ArgumentNullException("source");
            _source = source;
        }

        public DirectMembershipObservation Observe(DirectMembershipQuery query)
        {
            string queryError = ValidateQuery(query);
            if (queryError != null) return DirectMembershipObservation.Failure(queryError);
            if (Volatile.Read(ref _disposed) != 0) return DirectMembershipObservation.Failure("membership_unavailable");
            if (Volatile.Read(ref _latchedSlow) != 0) return DirectMembershipObservation.Failure("membership_unavailable");

            Task<DirectMembershipSnapshot> task;
            Stopwatch stopwatch = Stopwatch.StartNew();
            try
            {
                task = Task.Run(() => _source.Capture(query, MaxObservationMs));
            }
            catch
            {
                return DirectMembershipObservation.Failure("membership_unavailable");
            }
            while (!task.IsCompleted)
            {
                long elapsed = stopwatch.ElapsedMilliseconds;
                int remaining = MaxObservationMs - (int)elapsed;
                if (remaining <= 0) break;
                try { task.Wait(Math.Min(remaining, 5)); }
                catch (AggregateException) { break; }
            }
            bool slow = !task.IsCompleted || stopwatch.ElapsedMilliseconds > MaxObservationMs;
            if (slow)
            {
                // A slow observation is never retried: latch unavailable and
                // return within the 100 ms Stopwatch bound while the abandoned
                // task is observed and the source is disposed when it eventually ends.
                Interlocked.Exchange(ref _latchedSlow, 1);
                Volatile.Write(ref _lateTask, task);
                ObserveLateTask(task);
                return DirectMembershipObservation.Failure("membership_unavailable");
            }
            if (task.IsFaulted || task.IsCanceled)
            {
                Exception ignored = task.Exception;
                return DirectMembershipObservation.Failure("membership_unavailable");
            }
            DirectMembershipSnapshot snapshot = task.Result;
            return Evaluate(query, snapshot);
        }

        internal static string ValidateQuery(DirectMembershipQuery query)
        {
            if (query == null) return "membership_query_invalid";
            if (!query.Role.IsDefined()) return "membership_query_invalid";
            if (string.IsNullOrWhiteSpace(query.SelectedPeer) || query.SelectedPeer.Length > 1024)
                return "membership_query_invalid";
            for (int i = 0; i < query.SelectedPeer.Length; i++)
                if (char.IsControl(query.SelectedPeer[i])) return "membership_query_invalid";
            IPAddress local;
            IPAddress peer;
            if (!IPAddress.TryParse(query.LocalIp ?? string.Empty, out local)
                || !IPAddress.TryParse(query.PeerIp ?? string.Empty, out peer))
                return "membership_query_invalid";
            if (local.AddressFamily != peer.AddressFamily) return "membership_query_invalid";
            if (IPAddress.IsLoopback(local) || IPAddress.IsLoopback(peer)) return "membership_query_invalid";
            if (IsUnspecified(local) || IsUnspecified(peer)) return "membership_query_invalid";
            if (local.Equals(peer)) return "membership_query_invalid";
            if (query.InterfaceIndex <= 0) return "membership_query_invalid";
            return null;
        }

        internal static uint ExpectedOperationMode(DiagnosticRole role)
        {
            switch (role)
            {
                case DiagnosticRole.AndroidGoWindowsClient:
                    return NativeWindowsDirectMembershipSnapshotSource.Dot11OperationModeWfdClient;
                case DiagnosticRole.WindowsGoAndroidClient:
                    return NativeWindowsDirectMembershipSnapshotSource.Dot11OperationModeWfdGroupOwner;
                default:
                    return 0;
            }
        }

        internal static DirectMembershipObservation Evaluate(DirectMembershipQuery query, DirectMembershipSnapshot snapshot)
        {
            if (query == null) return DirectMembershipObservation.Failure("membership_query_invalid");
            uint expectedMode = ExpectedOperationMode(query.Role);
            if (expectedMode == 0) return DirectMembershipObservation.Failure("membership_query_invalid");
            DirectPeerWatcherSnapshot watcher = query.PeerWatcher;
            if (watcher == null || !watcher.Started)
                return DirectMembershipObservation.Failure("membership_watcher_unavailable");
            if (watcher.Revoked)
                return DirectMembershipObservation.Failure(NormalizeWatcherRevoke(watcher.RevokeCode));
            if (!watcher.Ready)
                return DirectMembershipObservation.Failure("membership_watcher_not_ready");
            if (!watcher.ExactPeerPresent || !watcher.ExactPeerPaired)
                return DirectMembershipObservation.Failure("membership_not_member");
            if (!watcher.PostStartTransition)
                return DirectMembershipObservation.Failure("membership_no_post_start_transition");
            if (!watcher.ExactPeerConnected)
                return DirectMembershipObservation.Failure("membership_not_member");
            if (!query.LiveDeviceConnected.HasValue)
                return DirectMembershipObservation.Failure("membership_unavailable");
            if (!query.LiveDeviceConnected.Value)
                return DirectMembershipObservation.Failure("membership_not_member");
            if (snapshot == null) return DirectMembershipObservation.Failure("membership_unavailable");

            if (snapshot.AdapterQueryStatus != DirectMembershipSnapshotStatus.Complete)
                return DirectMembershipObservation.Failure("membership_unavailable");
            if (snapshot.AdapterMatches == 0)
                return DirectMembershipObservation.Failure("membership_interface_mismatch");
            if (snapshot.AdapterMatches != 1)
                return DirectMembershipObservation.Failure("membership_interface_ambiguous");

            if (snapshot.ModeQueryStatus != DirectMembershipSnapshotStatus.Complete)
                return DirectMembershipObservation.Failure("membership_unavailable");
            uint mode = snapshot.OperationMode;
            if (mode == expectedMode) { }
            else if ((mode & expectedMode) != 0)
                return DirectMembershipObservation.Failure("membership_mode_ambiguous");
            else
                return DirectMembershipObservation.Failure("membership_wrong_mode");

            return new DirectMembershipObservation
            {
                Member = true,
                Code = "member",
                SelectedPeer = query.SelectedPeer,
                LocalIp = query.LocalIp,
                PeerIp = query.PeerIp,
                InterfaceIndex = query.InterfaceIndex
            };
        }

        internal static string NormalizeWatcherRevoke(string code)
        {
            switch (code)
            {
                case "membership_watcher_lost":
                case "membership_watcher_removed":
                case "membership_watcher_stopped":
                case "membership_watcher_ambiguous":
                case "membership_watcher_not_paired":
                case "membership_watcher_revoked":
                case "membership_watcher_unavailable":
                    return code;
                default:
                    return "membership_watcher_revoked";
            }
        }

        private static bool IsUnspecified(IPAddress address)
        {
            return address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
        }

        private static void ObserveLateTask(Task task)
        {
            if (task == null) return;
            _ = task.ContinueWith(
                t => { Exception ignored = t.Exception; },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        /// <summary>Offline ABI layout self-check; touches no native API.</summary>
        public static string ValidateAbiLayout()
        {
            string error = NativeWindowsDirectMembershipSnapshotSource.ValidateAbiLayout();
            if (error != null) return error;
            if (Marshal.SizeOf(typeof(NativeWindowsDirectMembershipSnapshotSource.IP_ADAPTER_UNICAST_ADDRESS)) != (IntPtr.Size == 8 ? 32 : 20))
                return "membership_unicast_address_size";
            return null;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            Task<DirectMembershipSnapshot> late = Volatile.Read(ref _lateTask);
            if (late != null && !late.IsCompleted)
            {
                // Never dispose the native source concurrently with an abandoned
                // slow capture; dispose once that task completes.
                late.ContinueWith(
                    t => { Exception ignored = t.Exception; try { _source.Dispose(); } catch { } },
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
                return;
            }
            try { _source.Dispose(); }
            catch { }
        }
    }

    internal sealed class NativeWindowsDirectMembershipSnapshotSource : IWindowsDirectMembershipSnapshotSource
    {
        internal static readonly int CurrentOperationModeOpcode = 12;
        internal static readonly uint Dot11OperationModeWfdDevice = 0x10;
        internal static readonly uint Dot11OperationModeWfdGroupOwner = 0x20;
        internal static readonly uint Dot11OperationModeWfdClient = 0x40;
        private const int MaxAdapters = 65536;
        private const int MaxUnicastPerAdapter = 256;
        private const uint AF_UNSPEC = 0;
        private const uint GAA_FLAG_SKIP_ANYCAST = 0x0002;
        private const uint GAA_FLAG_SKIP_MULTICAST = 0x0004;
        private const uint GAA_FLAG_SKIP_DNS_SERVER = 0x0008;
        private const uint ERROR_SUCCESS = 0;
        private const uint ERROR_BUFFER_OVERFLOW = 111;
        private const uint IF_OPER_STATUS_UP = 1;

        [StructLayout(LayoutKind.Sequential)]
        internal struct IP_ADAPTER_ADDRESSES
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
        internal struct IP_ADAPTER_UNICAST_ADDRESS
        {
            public uint Length;
            public uint Flags;
            public IntPtr Next;
            public IntPtr AddressLpSockaddr;
            public int AddressSockaddrLength;
        }

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        private static extern uint WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr clientHandle);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        private static extern uint WlanCloseHandle(IntPtr clientHandle, IntPtr reserved);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        private static extern uint WlanQueryInterface(IntPtr clientHandle, ref Guid interfaceGuid, int opcode, IntPtr reserved, out uint dataSize, out IntPtr data, out int opcodeValueType);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        private static extern void WlanFreeMemory(IntPtr memory);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern uint GetAdaptersAddresses(uint family, uint flags, IntPtr reserved, IntPtr adapterAddresses, ref uint sizePointer);

        private IntPtr _wlanHandle = IntPtr.Zero;
        private bool _disposed;

        internal static string ValidateAbiLayout()
        {
            if (CurrentOperationModeOpcode != 12) return "membership_operation_mode_opcode";
            if (Dot11OperationModeWfdGroupOwner != 0x20) return "membership_wfd_go_constant";
            if (Dot11OperationModeWfdClient != 0x40) return "membership_wfd_client_constant";
            if (Dot11OperationModeWfdDevice != 0x10) return "membership_wfd_device_constant";
            return null;
        }

        public DirectMembershipSnapshot Capture(DirectMembershipQuery query, int timeoutMs)
        {
            DirectMembershipSnapshot snapshot = new DirectMembershipSnapshot();
            if (_disposed || query == null) return snapshot;
            try
            {
                Guid? adapterGuid;
                CaptureAdapterBinding(query, snapshot, out adapterGuid);
                if (snapshot.AdapterQueryStatus == DirectMembershipSnapshotStatus.Complete
                    && snapshot.AdapterMatches == 1 && adapterGuid.HasValue)
                    CaptureCurrentOperationMode(adapterGuid.Value, snapshot);
                else
                    snapshot.ModeQueryStatus = DirectMembershipSnapshotStatus.Failed;
            }
            catch
            {
                snapshot.AdapterQueryStatus = DirectMembershipSnapshotStatus.Failed;
                snapshot.ModeQueryStatus = DirectMembershipSnapshotStatus.Failed;
            }
            return snapshot;
        }

        private static void CaptureAdapterBinding(DirectMembershipQuery query, DirectMembershipSnapshot snapshot, out Guid? adapterGuid)
        {
            adapterGuid = null;
            IPAddress local;
            if (!IPAddress.TryParse(query.LocalIp ?? string.Empty, out local))
            {
                snapshot.AdapterQueryStatus = DirectMembershipSnapshotStatus.Failed;
                return;
            }
            uint size = 16 * 1024;
            IntPtr buffer = IntPtr.Zero;
            try
            {
                for (int attempt = 0; attempt < 4; attempt++)
                {
                    buffer = Marshal.AllocHGlobal((int)size);
                    uint rc = GetAdaptersAddresses(
                        AF_UNSPEC,
                        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                        IntPtr.Zero,
                        buffer,
                        ref size);
                    if (rc == ERROR_BUFFER_OVERFLOW)
                    {
                        Marshal.FreeHGlobal(buffer);
                        buffer = IntPtr.Zero;
                        if (size == 0 || size > int.MaxValue) break;
                        continue;
                    }
                    if (rc != ERROR_SUCCESS) break;

                    int matches = 0;
                    Guid parsedGuid = Guid.Empty;
                    IntPtr current = buffer;
                    int guard = 0;
                    while (current != IntPtr.Zero && guard++ < MaxAdapters)
                    {
                        IP_ADAPTER_ADDRESSES adapter = Marshal.PtrToStructure<IP_ADAPTER_ADDRESSES>(current);
                        if (adapter.OperStatus == IF_OPER_STATUS_UP && AdapterIndexMatches(adapter, local, query.InterfaceIndex))
                        {
                            string description = adapter.Description != IntPtr.Zero
                                ? (Marshal.PtrToStringUni(adapter.Description) ?? string.Empty)
                                : string.Empty;
                            if (IsDirectVirtualAdapter(description) && AdapterHasUnicast(adapter, local))
                            {
                                matches++;
                                if (matches == 1 && adapter.AdapterName != IntPtr.Zero)
                                {
                                    string name = Marshal.PtrToStringAnsi(adapter.AdapterName);
                                    Guid guid;
                                    if (!string.IsNullOrEmpty(name) && Guid.TryParse(name, out guid))
                                        parsedGuid = guid;
                                }
                            }
                        }
                        current = adapter.Next;
                    }
                    snapshot.AdapterQueryStatus = DirectMembershipSnapshotStatus.Complete;
                    snapshot.AdapterMatches = matches;
                    if (matches == 1 && parsedGuid != Guid.Empty) adapterGuid = parsedGuid;
                    return;
                }
                snapshot.AdapterQueryStatus = DirectMembershipSnapshotStatus.Failed;
            }
            finally
            {
                if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            }
        }

        private static bool AdapterIndexMatches(IP_ADAPTER_ADDRESSES adapter, IPAddress local, int interfaceIndex)
        {
            if (local.AddressFamily == AddressFamily.InterNetwork)
                return adapter.IfIndex == (uint)interfaceIndex;
            uint v6 = adapter.Ipv6IfIndex != 0 ? adapter.Ipv6IfIndex : adapter.IfIndex;
            return v6 == (uint)interfaceIndex;
        }

        private static bool IsDirectVirtualAdapter(string description)
        {
            if (string.IsNullOrEmpty(description)) return false;
            string lower = description.ToLowerInvariant();
            return lower.Contains("wi-fi direct virtual adapter")
                || lower.Contains("wifi direct virtual adapter");
        }

        private static bool AdapterHasUnicast(IP_ADAPTER_ADDRESSES adapter, IPAddress local)
        {
            IntPtr unicastPtr = adapter.FirstUnicastAddress;
            int guard = 0;
            while (unicastPtr != IntPtr.Zero && guard++ < MaxUnicastPerAdapter)
            {
                IP_ADAPTER_UNICAST_ADDRESS unicast = Marshal.PtrToStructure<IP_ADAPTER_UNICAST_ADDRESS>(unicastPtr);
                if (unicast.AddressLpSockaddr != IntPtr.Zero && unicast.AddressSockaddrLength >= 16)
                {
                    ushort family = unchecked((ushort)Marshal.ReadInt16(unicast.AddressLpSockaddr, 0));
                    if (family == 2 && local.AddressFamily == AddressFamily.InterNetwork)
                    {
                        byte[] bytes = new byte[4];
                        Marshal.Copy(IntPtr.Add(unicast.AddressLpSockaddr, 4), bytes, 0, 4);
                        if (new IPAddress(bytes).Equals(local)) return true;
                    }
                    else if (family == 23 && local.AddressFamily == AddressFamily.InterNetworkV6
                        && unicast.AddressSockaddrLength >= 28)
                    {
                        byte[] bytes = new byte[16];
                        Marshal.Copy(IntPtr.Add(unicast.AddressLpSockaddr, 8), bytes, 0, 16);
                        if (new IPAddress(bytes).Equals(local)) return true;
                    }
                }
                unicastPtr = unicast.Next;
            }
            return false;
        }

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

        private void CaptureCurrentOperationMode(Guid adapterGuid, DirectMembershipSnapshot snapshot)
        {
            snapshot.ModeQueryStatus = DirectMembershipSnapshotStatus.Failed;
            if (!EnsureWlanOpen()) return;
            uint size;
            IntPtr data;
            int valueType;
            uint rc = WlanQueryInterface(
                _wlanHandle, ref adapterGuid, CurrentOperationModeOpcode, IntPtr.Zero,
                out size, out data, out valueType);
            if (rc != ERROR_SUCCESS || data == IntPtr.Zero || size < 4)
            {
                if (data != IntPtr.Zero)
                {
                    try { WlanFreeMemory(data); }
                    catch { }
                }
                return;
            }
            try
            {
                snapshot.OperationMode = unchecked((uint)Marshal.ReadInt32(data, 0));
                snapshot.ModeQueryStatus = DirectMembershipSnapshotStatus.Complete;
            }
            finally
            {
                try { WlanFreeMemory(data); }
                catch { }
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            IntPtr handle = _wlanHandle;
            _wlanHandle = IntPtr.Zero;
            if (handle != IntPtr.Zero)
            {
                try { WlanCloseHandle(handle, IntPtr.Zero); }
                catch { }
            }
        }
    }
}
