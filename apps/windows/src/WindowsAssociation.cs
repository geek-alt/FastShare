using System;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace FastShare.WiFiDirect.Windows.Passive
{
    public enum WindowsAssociationQueryStatus
    {
        Complete = 0,
        AccessDenied = 1,
        Ambiguous = 2,
        Failed = 3
    }

    /// <summary>
    /// Redacted association snapshot. Raw SSID/BSSID/profile values are never
    /// present: only a per-run private opaque token is exposed for comparison.
    /// </summary>
    public sealed class WindowsAssociationSnapshot
    {
        public WindowsAssociationQueryStatus Status = WindowsAssociationQueryStatus.Failed;
        public int ConnectedStationCount;
        public bool ValidInfrastructureState;
        public string OpaqueAssociationToken;
    }

    public interface IWindowsAssociationSnapshotSource : IDisposable
    {
        WindowsAssociationSnapshot Capture();
    }

    /// <summary>
    /// Optional opt-in original-AP association provider. It binds once to the
    /// first valid single-station infrastructure association token and latches
    /// any later loss, roam, ambiguity or query denial permanently.
    /// </summary>
    public sealed class NativeWindowsAssociationProvider : IPassiveAssociationProvider, IDisposable
    {
        private readonly object _gate = new object();
        private readonly IWindowsAssociationSnapshotSource _source;
        private bool _bound;
        private string _boundToken;
        private bool _latched;
        private bool? _latchedValue;
        private bool _disposed;

        public NativeWindowsAssociationProvider() : this(new NativeWindowsAssociationSnapshotSource())
        {
        }

        internal NativeWindowsAssociationProvider(IWindowsAssociationSnapshotSource source)
        {
            if (source == null) throw new ArgumentNullException("source");
            _source = source;
        }

        public bool? Observe()
        {
            lock (_gate)
            {
                if (_disposed) return null;
                if (_latched) return _latchedValue;
                WindowsAssociationSnapshot snapshot;
                try { snapshot = _source.Capture(); }
                catch { snapshot = null; }
                if (snapshot == null || snapshot.Status != WindowsAssociationQueryStatus.Complete)
                {
                    bool? failure = null;
                    if (_bound) Latch(failure);
                    return failure;
                }
                if (snapshot.ConnectedStationCount == 0)
                {
                    bool? failure = false;
                    if (_bound) Latch(failure);
                    return failure;
                }
                if (snapshot.ConnectedStationCount != 1)
                {
                    bool? failure = null;
                    if (_bound) Latch(failure);
                    return failure;
                }
                if (!snapshot.ValidInfrastructureState)
                {
                    bool? failure = false;
                    if (_bound) Latch(failure);
                    return failure;
                }
                if (string.IsNullOrEmpty(snapshot.OpaqueAssociationToken))
                {
                    bool? failure = null;
                    if (_bound) Latch(failure);
                    return failure;
                }
                if (!_bound)
                {
                    _bound = true;
                    _boundToken = snapshot.OpaqueAssociationToken;
                    return true;
                }
                if (string.Equals(snapshot.OpaqueAssociationToken, _boundToken, StringComparison.Ordinal))
                    return true;
                bool? changed = false;
                Latch(changed);
                return changed;
            }
        }

        private bool? Latch(bool? value)
        {
            _latched = true;
            _latchedValue = value;
            return value;
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
            }
            try { _source.Dispose(); }
            catch { }
        }
    }

    /// <summary>
    /// Separate narrow read-only WLAN association source. Its only WLAN query
    /// opcode is 7 (current connection) on the single connected interface.
    /// It never scans, changes profiles, registers notifications or writes
    /// network identifiers. Raw BSSID bytes are used transiently only to
    /// derive a per-run HMAC-SHA256 opaque token and are discarded immediately;
    /// SSID and profile fields are never read or copied.
    /// </summary>
    internal sealed class NativeWindowsAssociationSnapshotSource : IWindowsAssociationSnapshotSource
    {
        internal static readonly int CurrentConnectionOpcode = 7;
        internal static readonly int WlanInterfaceInfoHeaderBytes = 8;
        internal static readonly int WlanInterfaceInfoStride = 532;
        internal static readonly int WlanInterfaceStateOffset = 528;
        internal static readonly int WlanInterfaceStateNotReady = 0;
        internal static readonly int WlanInterfaceStateConnected = 1;
        internal static readonly int WlanInterfaceStateDisconnected = 3;
        internal static readonly int Dot11BssTypeInfrastructure = 1;
        internal static readonly int ConnectionStateOffset = 0;
        internal static readonly int AssociationAttributesOffset = 520;
        internal static readonly int BssTypeOffset = 556;
        internal static readonly int BssidOffset = 560;
        internal static readonly int BssidLength = 6;
        internal static readonly int ConnectionAttributesMinBytes = 604;
        private const int MaxWlanInterfaces = 64;
        private const uint ERROR_SUCCESS = 0;
        private const uint ERROR_ACCESS_DENIED = 5;
        private const uint ERROR_PRIVILEGE_NOT_HELD = 1314;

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

        private readonly byte[] _tokenKey;
        private IntPtr _wlanHandle = IntPtr.Zero;
        private bool _disposed;

        public NativeWindowsAssociationSnapshotSource()
        {
            _tokenKey = new byte[32];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(_tokenKey);
            }
        }

        internal static string ValidateAbiLayout()
        {
            if (CurrentConnectionOpcode != 7) return "association_opcode";
            if (WlanInterfaceInfoHeaderBytes != 8) return "wlan_interface_list_header";
            if (WlanInterfaceInfoStride != 16 + 256 * 2 + 4) return "wlan_interface_info_stride";
            if (WlanInterfaceStateOffset != 16 + 256 * 2) return "wlan_interface_state_offset";
            if (Dot11BssTypeInfrastructure != 1) return "infrastructure_bss_type";
            if (AssociationAttributesOffset != 8 + 256 * 2) return "association_attributes_offset";
            if (BssTypeOffset != AssociationAttributesOffset + 36) return "bss_type_offset";
            if (BssidOffset != AssociationAttributesOffset + 40) return "bssid_offset";
            if (BssidLength != 6) return "bssid_length";
            if (ConnectionAttributesMinBytes != AssociationAttributesOffset + 68 + 16) return "connection_attributes_size";
            return null;
        }

        internal static string ComputeAssociationToken(byte[] key, Guid interfaceGuid, byte[] bssid)
        {
            if (key == null || key.Length < 16) throw new ArgumentException("key");
            if (bssid == null || bssid.Length != BssidLength) throw new ArgumentException("bssid");
            byte[] domain = Encoding.ASCII.GetBytes("fastshare-wlan-association-v1");
            byte[] guidBytes = interfaceGuid.ToByteArray();
            byte[] input = new byte[domain.Length + 1 + guidBytes.Length + bssid.Length];
            Buffer.BlockCopy(domain, 0, input, 0, domain.Length);
            input[domain.Length] = 0;
            Buffer.BlockCopy(guidBytes, 0, input, domain.Length + 1, guidBytes.Length);
            Buffer.BlockCopy(bssid, 0, input, domain.Length + 1 + guidBytes.Length, bssid.Length);
            try
            {
                using (HMACSHA256 hmac = new HMACSHA256(key))
                {
                    byte[] digest = hmac.ComputeHash(input);
                    StringBuilder sb = new StringBuilder(digest.Length * 2);
                    for (int i = 0; i < digest.Length; i++)
                        sb.Append(digest[i].ToString("x2", CultureInfo.InvariantCulture));
                    return sb.ToString();
                }
            }
            finally
            {
                Array.Clear(input, 0, input.Length);
            }
        }

        public WindowsAssociationSnapshot Capture()
        {
            WindowsAssociationSnapshot result = new WindowsAssociationSnapshot();
            if (_disposed)
            {
                result.Status = WindowsAssociationQueryStatus.Failed;
                return result;
            }
            IntPtr list = IntPtr.Zero;
            try
            {
                if (!EnsureWlanOpen())
                {
                    result.Status = WindowsAssociationQueryStatus.Failed;
                    return result;
                }
                uint enumRc = WlanEnumInterfaces(_wlanHandle, IntPtr.Zero, out list);
                if (enumRc != ERROR_SUCCESS || list == IntPtr.Zero)
                {
                    result.Status = IsDenied(enumRc) ? WindowsAssociationQueryStatus.AccessDenied : WindowsAssociationQueryStatus.Failed;
                    return result;
                }
                int count = Marshal.ReadInt32(list, 0);
                if (count < 0 || count > MaxWlanInterfaces)
                {
                    result.Status = WindowsAssociationQueryStatus.Ambiguous;
                    return result;
                }
                int connectedCount = 0;
                Guid connectedGuid = Guid.Empty;
                bool ambiguousState = false;
                for (int i = 0; i < count; i++)
                {
                    IntPtr info = IntPtr.Add(list, WlanInterfaceInfoHeaderBytes + i * WlanInterfaceInfoStride);
                    Guid interfaceGuid = Marshal.PtrToStructure<Guid>(info);
                    int state = Marshal.ReadInt32(info, WlanInterfaceStateOffset);
                    if (state == WlanInterfaceStateConnected)
                    {
                        connectedCount++;
                        if (connectedCount == 1) connectedGuid = interfaceGuid;
                    }
                    else if (state == WlanInterfaceStateNotReady || state == WlanInterfaceStateDisconnected)
                    {
                        continue;
                    }
                    else
                    {
                        ambiguousState = true;
                    }
                }
                if (ambiguousState || connectedCount > 1)
                {
                    result.Status = WindowsAssociationQueryStatus.Ambiguous;
                    result.ConnectedStationCount = connectedCount;
                    return result;
                }
                result.Status = WindowsAssociationQueryStatus.Complete;
                result.ConnectedStationCount = connectedCount;
                if (connectedCount == 0) return result;

                uint size;
                IntPtr data;
                int valueType;
                uint queryRc = WlanQueryInterface(
                    _wlanHandle, ref connectedGuid, CurrentConnectionOpcode, IntPtr.Zero,
                    out size, out data, out valueType);
                if (queryRc != ERROR_SUCCESS || data == IntPtr.Zero || size == 0)
                {
                    if (data != IntPtr.Zero)
                    {
                        try { WlanFreeMemory(data); }
                        catch { }
                    }
                    result.Status = IsDenied(queryRc) ? WindowsAssociationQueryStatus.AccessDenied : WindowsAssociationQueryStatus.Failed;
                    return result;
                }
                try
                {
                    if (size < ConnectionAttributesMinBytes)
                    {
                        result.Status = WindowsAssociationQueryStatus.Ambiguous;
                        return result;
                    }
                    int state = Marshal.ReadInt32(data, ConnectionStateOffset);
                    int bssType = Marshal.ReadInt32(data, BssTypeOffset);
                    byte[] bssid = new byte[BssidLength];
                    Marshal.Copy(IntPtr.Add(data, BssidOffset), bssid, 0, BssidLength);
                    bool valid = state == WlanInterfaceStateConnected
                        && bssType == Dot11BssTypeInfrastructure
                        && IsValidBssid(bssid);
                    if (valid)
                        result.OpaqueAssociationToken = ComputeAssociationToken(_tokenKey, connectedGuid, bssid);
                    Array.Clear(bssid, 0, bssid.Length);
                    result.ValidInfrastructureState = valid;
                    return result;
                }
                finally
                {
                    try { WlanFreeMemory(data); }
                    catch { }
                }
            }
            catch
            {
                result = new WindowsAssociationSnapshot { Status = WindowsAssociationQueryStatus.Failed };
                return result;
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

        private static bool IsDenied(uint rc)
        {
            return rc == ERROR_ACCESS_DENIED || rc == ERROR_PRIVILEGE_NOT_HELD;
        }

        private static bool IsValidBssid(byte[] bssid)
        {
            if (bssid == null || bssid.Length != BssidLength) return false;
            bool any = false;
            bool allOnes = true;
            for (int i = 0; i < bssid.Length; i++)
            {
                if (bssid[i] != 0) any = true;
                if (bssid[i] != 0xFF) allOnes = false;
            }
            if (!any || allOnes) return false;
            return (bssid[0] & 1) == 0;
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
