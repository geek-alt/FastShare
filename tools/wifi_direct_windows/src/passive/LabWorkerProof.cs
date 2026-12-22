using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using FastShare.WiFiDirect.Windows.Passive;
using Microsoft.Win32.SafeHandles;

namespace FastShare.WiFiDirect.Windows.Passive
{
    public enum LabWorkerProofFileStatus
    {
        Valid = 0,
        Absent = 1,
        Malformed = 2,
        Untrusted = 3
    }

    /// <summary>Strict parsed contents of the lab worker heartbeat file.</summary>
    public sealed class LabWorkerProofRecord
    {
        public int Version;
        public uint Pid;
        public long Seq;
        public long TickMs;
        public bool Armed;
    }

    /// <summary>
    /// Strict compact UTF-8 (no BOM, no whitespace, exact key order/types)
    /// parser for worker.json:
    /// {"version":1,"pid":int,"seq":positive int,"tick_ms":int,"armed":true}
    /// </summary>
    public static class LabWorkerProofJson
    {
        public const int MaxBytes = 256;
        private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

        public static bool TryParse(byte[] bytes, out LabWorkerProofRecord record)
        {
            record = null;
            if (bytes == null || bytes.Length < 1 || bytes.Length > MaxBytes) return false;
            if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) return false;
            string text;
            try { text = StrictUtf8.GetString(bytes); }
            catch { return false; }
            if (string.IsNullOrEmpty(text)) return false;
            int pos = 0;
            if (!ReadLiteral(text, ref pos, "{\"version\":1,\"pid\":")) return false;
            ulong pid;
            if (!ReadDigits(text, ref pos, uint.MaxValue, out pid)) return false;
            if (pid == 0) return false;
            if (!ReadLiteral(text, ref pos, ",\"seq\":")) return false;
            ulong seq;
            if (!ReadDigits(text, ref pos, (ulong)long.MaxValue, out seq)) return false;
            if (seq == 0) return false;
            if (!ReadLiteral(text, ref pos, ",\"tick_ms\":")) return false;
            ulong tick;
            if (!ReadDigits(text, ref pos, (ulong)long.MaxValue, out tick)) return false;
            if (!ReadLiteral(text, ref pos, ",\"armed\":")) return false;
            bool armed;
            if (pos < text.Length && string.CompareOrdinal(text, pos, "true", 0, 4) == 0)
            {
                armed = true;
                pos += 4;
            }
            else if (pos < text.Length && string.CompareOrdinal(text, pos, "false", 0, 5) == 0)
            {
                armed = false;
                pos += 5;
            }
            else return false;
            if (pos >= text.Length || text[pos] != '}') return false;
            pos++;
            if (pos != text.Length) return false;
            record = new LabWorkerProofRecord
            {
                Version = 1,
                Pid = (uint)pid,
                Seq = (long)seq,
                TickMs = (long)tick,
                Armed = armed
            };
            return true;
        }

        private static bool ReadLiteral(string text, ref int pos, string literal)
        {
            if (text == null || pos < 0 || pos + literal.Length > text.Length) return false;
            if (string.CompareOrdinal(text, pos, literal, 0, literal.Length) != 0) return false;
            pos += literal.Length;
            return true;
        }

        private static bool ReadDigits(string text, ref int pos, ulong max, out ulong value)
        {
            value = 0;
            if (text == null || pos >= text.Length) return false;
            int start = pos;
            while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9')
            {
                ulong digit = (ulong)(text[pos] - '0');
                if (value > (max - digit) / 10UL) return false;
                value = value * 10UL + digit;
                pos++;
            }
            int length = pos - start;
            if (length == 0) return false;
            if (length > 1 && text[start] == '0') return false;
            return true;
        }
    }

    public sealed class LabWorkerProofSnapshot
    {
        public LabWorkerProofFileStatus FileStatus = LabWorkerProofFileStatus.Malformed;
        public LabWorkerProofRecord Record;
        public ForegroundQueryStatus ProcessStatus = ForegroundQueryStatus.Failed;
        public bool ProcessExists;
        public bool ProcessActive;
        public string ImagePath;
        public long CreationTimeFileTime;
        public long NowFileTime;
        public bool IdentityStable;
        public long NowTickMs = -1;
    }

    public interface ILabWorkerProofSnapshotProvider
    {
        LabWorkerProofSnapshot Capture(PassiveForegroundSelection selection);
    }

    /// <summary>
    /// Optional source marker: this source uses live lab worker proof in place
    /// of foreground-window ownership for its entire sampling lifetime.
    /// </summary>
    public interface ILabWorkerProofSource
    {
        bool UsesLabWorkerProof { get; }
    }

    /// <summary>
    /// Fail-closed lab worker proof tracker. The selected PID is bound to its
    /// creation time on first observation; each sample requires the exact
    /// running image, fresh monotonic non-replayed worker evidence with
    /// armed=true, and exact configured PID. Disarm/death and evidence replay,
    /// staleness, malformed or untrusted documents revoke the binding closed.
    /// </summary>
    public sealed class LabWorkerProofTracker
    {
        private readonly object _gate = new object();
        private readonly PassiveForegroundSelection _selection;
        private readonly ILabWorkerProofSnapshotProvider _provider;
        private bool _bound;
        private bool _bindingRejected;
        private long _boundCreationFileTime;
        private long _lastSeq = -1;
        private long _lastTickMs = -1;

        public LabWorkerProofTracker(PassiveForegroundSelection selection, ILabWorkerProofSnapshotProvider provider)
        {
            if (provider == null) throw new ArgumentNullException("provider");
            _selection = selection;
            _provider = provider;
        }

        public bool? Observe()
        {
            if (_selection == null || !_selection.UsesLabWorkerProof) return null;
            lock (_gate)
            {
                if (_bindingRejected) return null;
                LabWorkerProofSnapshot snapshot;
                try { snapshot = _provider.Capture(_selection); }
                catch { snapshot = null; }
                if (snapshot == null)
                {
                    if (!_bound) _bindingRejected = true;
                    return null;
                }

                if (snapshot.ProcessStatus != ForegroundQueryStatus.Complete)
                {
                    if (!_bound) _bindingRejected = true;
                    return null;
                }
                if (!snapshot.ProcessExists)
                {
                    _bindingRejected = true;
                    return false;
                }
                if (!snapshot.ProcessActive)
                {
                    _bindingRejected = true;
                    return false;
                }
                if (string.IsNullOrEmpty(snapshot.ImagePath))
                {
                    if (!_bound) _bindingRejected = true;
                    return null;
                }
                if (!string.Equals(snapshot.ImagePath, _selection.ImagePath, StringComparison.OrdinalIgnoreCase))
                {
                    _bindingRejected = true;
                    return false;
                }
                if (snapshot.CreationTimeFileTime <= 0 || snapshot.NowFileTime <= 0
                    || snapshot.CreationTimeFileTime > snapshot.NowFileTime)
                {
                    if (!_bound) _bindingRejected = true;
                    return null;
                }
                if (!snapshot.IdentityStable)
                {
                    if (!_bound) _bindingRejected = true;
                    return null;
                }
                if (!_bound)
                {
                    _bound = true;
                    _boundCreationFileTime = snapshot.CreationTimeFileTime;
                }
                else if (snapshot.CreationTimeFileTime != _boundCreationFileTime)
                {
                    _bindingRejected = true;
                    return false;
                }

                if (snapshot.FileStatus != LabWorkerProofFileStatus.Valid || snapshot.Record == null)
                {
                    _bindingRejected = true;
                    return null;
                }
                LabWorkerProofRecord record = snapshot.Record;
                if (record.Version != 1 || record.Pid != _selection.ProcessId)
                {
                    _bindingRejected = true;
                    return false;
                }
                if (record.Seq <= _lastSeq || record.TickMs < _lastTickMs)
                {
                    // Replayed, duplicate or non-monotonic worker evidence can
                    // never refresh liveness again.
                    _bindingRejected = true;
                    return null;
                }
                long nowTick = snapshot.NowTickMs;
                if (nowTick < 0 || record.TickMs > nowTick || nowTick - record.TickMs >= 500)
                {
                    _bindingRejected = true;
                    return null;
                }
                if (!record.Armed)
                {
                    _bindingRejected = true;
                    return false;
                }
                _lastSeq = record.Seq;
                _lastTickMs = record.TickMs;
                return true;
            }
        }
    }

    /// <summary>
    /// Native strict reader for the fixed per-user worker heartbeat document.
    /// The directory components and file must be real (no reparse points), the
    /// file must be a single-link regular disk file owned by the current token
    /// owner, and the opened handle's final path must equal the fixed expected
    /// path. Only compact UTF-8 without BOM and exact schema bytes are accepted.
    /// </summary>
    internal static class LabWorkerProofFile
    {
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x80;
        private const int FILE_ATTRIBUTE_DIRECTORY = 0x10;
        private const int FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
        private const int FILE_TYPE_DISK = 1;
        private const int ERROR_FILE_NOT_FOUND = 2;
        private const int ERROR_PATH_NOT_FOUND = 3;
        private const int SE_FILE_OBJECT = 1;
        private const uint OWNER_SECURITY_INFORMATION = 0x00000001;
        private const uint TOKEN_QUERY = 0x00000008;
        private const int TokenOwner = 4;
        private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern int GetFileAttributesW(string fileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr CreateFileW(string fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(IntPtr handle, out BY_HANDLE_FILE_INFORMATION information);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern int GetFileType(IntPtr handle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern uint GetFinalPathNameByHandleW(IntPtr handle, StringBuilder path, uint pathLength, uint flags);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr memory);

        [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern uint GetSecurityInfo(IntPtr handle, int objectType, uint securityInfo, out IntPtr ownerSid, out IntPtr groupSid, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);

        [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr stringSid);

        [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetTokenInformation(IntPtr tokenHandle, int tokenInformationClass, IntPtr tokenInformation, int tokenInformationLength, out int returnLength);

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint LowDateTime;
            public uint HighDateTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public FILETIME CreationTime;
            public FILETIME LastAccessTime;
            public FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        internal static string ResolveLocalAppDataRoot()
        {
            string env = Environment.GetEnvironmentVariable("LOCALAPPDATA");
            if (!string.IsNullOrWhiteSpace(env))
            {
                try
                {
                    if (Path.IsPathRooted(env)) return Path.GetFullPath(env);
                }
                catch { }
            }
            string folder = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(folder)) return null;
            try { return Path.IsPathRooted(folder) ? Path.GetFullPath(folder) : null; }
            catch { return null; }
        }

        internal static string ExpectedWorkerPath(string localAppDataRoot)
        {
            if (string.IsNullOrWhiteSpace(localAppDataRoot)) return null;
            try
            {
                if (!Path.IsPathRooted(localAppDataRoot)) return null;
                string root = Path.GetFullPath(localAppDataRoot);
                return Path.GetFullPath(Path.Combine(root, "FastShare", "direct-bridge", "worker.json"));
            }
            catch { return null; }
        }

        internal static LabWorkerProofFileStatus ReadStrict(string localAppDataRoot, out LabWorkerProofRecord record)
        {
            record = null;
            if (string.IsNullOrWhiteSpace(localAppDataRoot)) return LabWorkerProofFileStatus.Untrusted;
            string root;
            string expectedPath;
            try
            {
                if (!Path.IsPathRooted(localAppDataRoot)) return LabWorkerProofFileStatus.Untrusted;
                root = Path.GetFullPath(localAppDataRoot);
                expectedPath = ExpectedWorkerPath(root);
            }
            catch { return LabWorkerProofFileStatus.Untrusted; }
            if (expectedPath == null) return LabWorkerProofFileStatus.Untrusted;

            string fastShareDir = Path.Combine(root, "FastShare");
            string bridgeDir = Path.Combine(fastShareDir, "direct-bridge");
            LabWorkerProofFileStatus dirStatus = ValidateRealDirectory(fastShareDir);
            if (dirStatus != LabWorkerProofFileStatus.Valid) return dirStatus;
            dirStatus = ValidateRealDirectory(bridgeDir);
            if (dirStatus != LabWorkerProofFileStatus.Valid) return dirStatus;

            int attributes = GetFileAttributesW(expectedPath);
            if (attributes == -1)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return LabWorkerProofFileStatus.Absent;
                return LabWorkerProofFileStatus.Untrusted;
            }
            if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
                return LabWorkerProofFileStatus.Untrusted;

            IntPtr handle = CreateFileW(expectedPath, GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
            if (handle == InvalidHandleValue)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return LabWorkerProofFileStatus.Absent;
                return LabWorkerProofFileStatus.Untrusted;
            }
            try
            {
                if (GetFileType(handle) != FILE_TYPE_DISK) return LabWorkerProofFileStatus.Untrusted;
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(handle, out info)) return LabWorkerProofFileStatus.Untrusted;
                if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return LabWorkerProofFileStatus.Untrusted;
                if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return LabWorkerProofFileStatus.Untrusted;
                if (info.NumberOfLinks != 1) return LabWorkerProofFileStatus.Untrusted;
                if (info.FileSizeHigh != 0 || info.FileSizeLow > (uint)LabWorkerProofJson.MaxBytes)
                    return LabWorkerProofFileStatus.Untrusted;
                if (info.FileSizeLow == 0) return LabWorkerProofFileStatus.Malformed;

                StringBuilder finalPathBuffer = new StringBuilder(32768);
                uint finalLength = GetFinalPathNameByHandleW(handle, finalPathBuffer, (uint)finalPathBuffer.Capacity, 0);
                if (finalLength == 0 || finalLength >= finalPathBuffer.Capacity) return LabWorkerProofFileStatus.Untrusted;
                string finalPath = NormalizeFinalPath(finalPathBuffer.ToString());
                if (finalPath == null || !string.Equals(finalPath, expectedPath, StringComparison.OrdinalIgnoreCase))
                    return LabWorkerProofFileStatus.Untrusted;
                if (!IsCurrentTokenOwner(handle)) return LabWorkerProofFileStatus.Untrusted;

                byte[] bytes;
                using (SafeFileHandle safe = new SafeFileHandle(handle, false))
                using (FileStream stream = new FileStream(safe, FileAccess.Read, 256, false))
                {
                    byte[] buffer = new byte[LabWorkerProofJson.MaxBytes + 1];
                    int total = 0;
                    while (total < buffer.Length)
                    {
                        int read = stream.Read(buffer, total, buffer.Length - total);
                        if (read <= 0) break;
                        total += read;
                    }
                    if (total <= 0 || total > LabWorkerProofJson.MaxBytes) return LabWorkerProofFileStatus.Malformed;
                    bytes = new byte[total];
                    Buffer.BlockCopy(buffer, 0, bytes, 0, total);
                }
                LabWorkerProofRecord parsed;
                if (!LabWorkerProofJson.TryParse(bytes, out parsed)) return LabWorkerProofFileStatus.Malformed;
                record = parsed;
                return LabWorkerProofFileStatus.Valid;
            }
            catch
            {
                return LabWorkerProofFileStatus.Untrusted;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        private static LabWorkerProofFileStatus ValidateRealDirectory(string path)
        {
            int attributes = GetFileAttributesW(path);
            if (attributes == -1)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return LabWorkerProofFileStatus.Absent;
                return LabWorkerProofFileStatus.Untrusted;
            }
            if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) return LabWorkerProofFileStatus.Untrusted;
            if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return LabWorkerProofFileStatus.Untrusted;
            return LabWorkerProofFileStatus.Valid;
        }

        private static string NormalizeFinalPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            string value = path;
            if (value.StartsWith("\\\\?\\UNC\\", StringComparison.OrdinalIgnoreCase))
                value = "\\\\" + value.Substring(8);
            else if (value.StartsWith("\\\\?\\", StringComparison.Ordinal))
                value = value.Substring(4);
            try { return Path.GetFullPath(value); }
            catch { return null; }
        }

        private static string CurrentTokenOwnerSid()
        {
            IntPtr token = IntPtr.Zero;
            IntPtr buffer = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, out token) || token == IntPtr.Zero) return null;
                int needed;
                GetTokenInformation(token, TokenOwner, IntPtr.Zero, 0, out needed);
                if (needed <= 0 || needed > 1024) return null;
                buffer = Marshal.AllocHGlobal(needed);
                if (!GetTokenInformation(token, TokenOwner, buffer, needed, out needed)) return null;
                IntPtr ownerSid = Marshal.ReadIntPtr(buffer);
                if (ownerSid == IntPtr.Zero) return null;
                return SidToString(ownerSid);
            }
            catch { return null; }
            finally
            {
                if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
                if (token != IntPtr.Zero) CloseHandle(token);
            }
        }

        private static bool IsCurrentTokenOwner(IntPtr fileHandle)
        {
            string currentOwner = CurrentTokenOwnerSid();
            if (string.IsNullOrEmpty(currentOwner)) return false;
            IntPtr ownerSid = IntPtr.Zero;
            IntPtr groupSid = IntPtr.Zero;
            IntPtr dacl = IntPtr.Zero;
            IntPtr sacl = IntPtr.Zero;
            IntPtr descriptor = IntPtr.Zero;
            try
            {
                uint rc = GetSecurityInfo(fileHandle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                    out ownerSid, out groupSid, out dacl, out sacl, out descriptor);
                if (rc != 0 || descriptor == IntPtr.Zero || ownerSid == IntPtr.Zero) return false;
                string fileOwner = SidToString(ownerSid);
                return !string.IsNullOrEmpty(fileOwner)
                    && string.Equals(fileOwner, currentOwner, StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
            finally
            {
                if (descriptor != IntPtr.Zero)
                {
                    try { LocalFree(descriptor); }
                    catch { }
                }
            }
        }

        private static string SidToString(IntPtr sid)
        {
            if (sid == IntPtr.Zero) return null;
            IntPtr stringSid = IntPtr.Zero;
            try
            {
                if (!ConvertSidToStringSidW(sid, out stringSid) || stringSid == IntPtr.Zero) return null;
                return Marshal.PtrToStringUni(stringSid);
            }
            finally
            {
                if (stringSid != IntPtr.Zero)
                {
                    try { LocalFree(stringSid); }
                    catch { }
                }
            }
        }
    }

    /// <summary>
    /// Read-only native provider for the live lab worker proof snapshot. It
    /// queries the exact selected process identity (no activation or focus)
    /// and reads the fixed per-user worker.json strictly.
    /// </summary>
    internal sealed class NativeLabWorkerSnapshotProvider : ILabWorkerProofSnapshotProvider
    {
        private readonly string _localAppDataRoot;
        private readonly Func<long> _tickProvider;

        public NativeLabWorkerSnapshotProvider()
            : this(LabWorkerProofFile.ResolveLocalAppDataRoot(), null)
        {
        }

        internal NativeLabWorkerSnapshotProvider(string localAppDataRoot)
            : this(localAppDataRoot, null)
        {
        }

        internal NativeLabWorkerSnapshotProvider(string localAppDataRoot, Func<long> tickProvider)
        {
            _localAppDataRoot = localAppDataRoot;
            _tickProvider = tickProvider ?? PassiveClock.TickNowMs;
        }

        public LabWorkerProofSnapshot Capture(PassiveForegroundSelection selection)
        {
            LabWorkerProofSnapshot snapshot = new LabWorkerProofSnapshot();
            try
            {
                if (selection == null)
                {
                    snapshot.ProcessStatus = ForegroundQueryStatus.Failed;
                    snapshot.FileStatus = LabWorkerProofFileStatus.Malformed;
                    return snapshot;
                }
                if (selection.ProcessId == NativeLabProcessIdentityReader.CurrentProcessId())
                {
                    snapshot.ProcessStatus = ForegroundQueryStatus.Ambiguous;
                    snapshot.FileStatus = LabWorkerProofFileStatus.Malformed;
                    return snapshot;
                }

                NativeLabProcessIdentity before = NativeLabProcessIdentityReader.ReadProcess(selection.ProcessId);
                snapshot.ProcessStatus = before.Status;
                snapshot.ProcessExists = before.Exists;
                snapshot.ProcessActive = before.Active;
                snapshot.ImagePath = before.ImagePath;
                snapshot.CreationTimeFileTime = before.CreationTimeFileTime;
                if (before.Status != ForegroundQueryStatus.Complete || !before.Exists || !before.Active)
                {
                    snapshot.NowTickMs = ReadTick();
                    return snapshot;
                }

                snapshot.NowFileTime = NativeLabProcessIdentityReader.ReadNowFileTime();
                LabWorkerProofRecord record;
                snapshot.FileStatus = LabWorkerProofFile.ReadStrict(_localAppDataRoot, out record);
                snapshot.Record = record;

                NativeLabProcessIdentity after = NativeLabProcessIdentityReader.ReadProcess(selection.ProcessId);
                if (after.Status != ForegroundQueryStatus.Complete)
                {
                    snapshot.ProcessStatus = after.Status;
                    snapshot.IdentityStable = false;
                    snapshot.NowTickMs = ReadTick();
                    return snapshot;
                }
                if (!after.Exists)
                {
                    snapshot.ProcessExists = false;
                    snapshot.IdentityStable = false;
                    snapshot.NowTickMs = ReadTick();
                    return snapshot;
                }
                snapshot.ProcessActive = after.Active;
                snapshot.IdentityStable = after.Active
                    && after.CreationTimeFileTime == before.CreationTimeFileTime
                    && string.Equals(after.ImagePath, before.ImagePath, StringComparison.OrdinalIgnoreCase);
                snapshot.NowTickMs = ReadTick();
                return snapshot;
            }
            catch
            {
                snapshot.ProcessStatus = ForegroundQueryStatus.Failed;
                snapshot.FileStatus = LabWorkerProofFileStatus.Untrusted;
                snapshot.IdentityStable = false;
                snapshot.NowTickMs = ReadTick();
                return snapshot;
            }
        }

        private long ReadTick()
        {
            try
            {
                long value = _tickProvider();
                return value >= 0 ? value : -1;
            }
            catch { return -1; }
        }
    }

    internal sealed class NativeLabProcessIdentity
    {
        public ForegroundQueryStatus Status = ForegroundQueryStatus.Failed;
        public bool Exists;
        public bool Active;
        public string ImagePath;
        public long CreationTimeFileTime;
    }

    internal static class NativeLabProcessIdentityReader
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint STILL_ACTIVE = 259;
        private const int ERROR_ACCESS_DENIED = 5;
        private const int ERROR_INVALID_PARAMETER = 87;
        private const int ERROR_NOT_FOUND = 1168;

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern uint GetProcessId(IntPtr process);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder exeName, ref uint size);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessTimes(IntPtr process, out FILETIME creationTime, out FILETIME exitTime, out FILETIME kernelTime, out FILETIME userTime);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern void GetSystemTimeAsFileTime(out FILETIME fileTime);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint GetCurrentProcessId();

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint LowDateTime;
            public uint HighDateTime;
        }

        internal static uint CurrentProcessId()
        {
            return GetCurrentProcessId();
        }

        internal static long ReadNowFileTime()
        {
            try
            {
                FILETIME now;
                GetSystemTimeAsFileTime(out now);
                return ((long)now.HighDateTime << 32) | (long)now.LowDateTime;
            }
            catch { return 0; }
        }

        internal static NativeLabProcessIdentity ReadProcess(uint processId)
        {
            IntPtr handle = IntPtr.Zero;
            try
            {
                handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
                if (handle == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_INVALID_PARAMETER || error == ERROR_NOT_FOUND)
                        return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.Complete, Exists = false };
                    if (error == ERROR_ACCESS_DENIED)
                        return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.AccessDenied };
                    return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.Failed };
                }
                uint actualPid = GetProcessId(handle);
                if (actualPid == 0) return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.Failed };
                if (actualPid != processId) return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.Ambiguous };

                StringBuilder imagePath = new StringBuilder(32768);
                uint pathLength = (uint)imagePath.Capacity;
                if (!QueryFullProcessImageNameW(handle, 0, imagePath, ref pathLength))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_ACCESS_DENIED)
                        return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.AccessDenied };
                    return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.Failed };
                }
                if (pathLength == 0 || pathLength >= imagePath.Capacity)
                    return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.Failed };

                FILETIME creation, exit, kernel, user;
                if (!GetProcessTimes(handle, out creation, out exit, out kernel, out user))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_ACCESS_DENIED)
                        return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.AccessDenied };
                    return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.Failed };
                }
                uint exitCode;
                if (!GetExitCodeProcess(handle, out exitCode))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_ACCESS_DENIED)
                        return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.AccessDenied };
                    return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.Failed };
                }
                long creationFileTime = ((long)creation.HighDateTime << 32) | (long)creation.LowDateTime;
                if (creationFileTime <= 0)
                    return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.Failed };

                return new NativeLabProcessIdentity
                {
                    Status = ForegroundQueryStatus.Complete,
                    Exists = true,
                    Active = exitCode == STILL_ACTIVE,
                    ImagePath = imagePath.ToString(),
                    CreationTimeFileTime = creationFileTime
                };
            }
            catch
            {
                return new NativeLabProcessIdentity { Status = ForegroundQueryStatus.Failed };
            }
            finally
            {
                if (handle != IntPtr.Zero)
                {
                    try { CloseHandle(handle); }
                    catch { }
                }
            }
        }
    }
}
