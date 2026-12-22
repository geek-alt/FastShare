using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace FastShare.WiFiDirect.Windows.Passive
{
    public enum ForegroundQueryStatus
    {
        Complete = 0,
        AccessDenied = 1,
        Ambiguous = 2,
        Failed = 3
    }

    /// <summary>
    /// Pure foreground evidence snapshot. Tests inject these snapshots; the
    /// native provider fills them from read-only, non-activating queries. No
    /// PID, executable path or window title is ever emitted in sample JSON.
    /// </summary>
    public sealed class ForegroundEvidenceSnapshot
    {
        public ForegroundQueryStatus ProcessStatus = ForegroundQueryStatus.Failed;
        public bool ProcessExists;
        public bool ProcessActive;
        public string ImagePath;
        public long CreationTimeFileTime;
        public long NowFileTime;
        public bool IdentityStable;

        public ForegroundQueryStatus WindowStatus = ForegroundQueryStatus.Failed;
        public bool ForegroundWindowExists;
        public bool ForegroundWindowValid;
        public uint ForegroundWindowProcessId;
        public bool ForegroundWindowVisible;
        public bool ForegroundWindowMinimized;
        public bool ForegroundWindowTopLevel;
        public int OwnedVisibleUnminimizedTopLevelWindowCount;
    }

    public interface IForegroundSnapshotProvider
    {
        ForegroundEvidenceSnapshot Capture(PassiveForegroundSelection selection);
    }

    /// <summary>
    /// Explicit trusted selection of one FastShare foreground process. The
    /// image path must be the exact known workspace ready app path. There is
    /// no name/process autodetection and no selection means unknown.
    /// </summary>
    public sealed class PassiveForegroundSelection
    {
        public uint ProcessId { get; private set; }
        public string ImagePath { get; private set; }

        /// <summary>
        /// True only for the exact fixed lab bin-direct-file app image. Lab
        /// monitoring uses the live worker heartbeat proof instead of window
        /// foreground ownership; normal ready diagnostics keep foreground.
        /// </summary>
        public bool UsesLabWorkerProof { get; private set; }

        private PassiveForegroundSelection() { }

        public static string KnownWorkspaceReadyAppPath()
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string root = Path.GetFullPath(Path.Combine(baseDir, "..", "..", ".."));
            return Path.GetFullPath(Path.Combine(root, "apps", "windows", "ready", "FastShare.exe"));
        }

        public static string KnownLabAppPath()
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string root = Path.GetFullPath(Path.Combine(baseDir, "..", "..", ".."));
            return Path.GetFullPath(Path.Combine(root, "apps", "windows", "bin-direct-file", "FastShare.exe"));
        }

        public static bool TryCreateKnown(uint processId, out PassiveForegroundSelection selection)
        {
            return TryCreate(processId, KnownWorkspaceReadyAppPath(), out selection);
        }

        /// <summary>
        /// Explicit operator/supervisor selection of one exact process image path.
        /// Use only for a separately supplied trusted foreground app.
        /// </summary>
        public static bool TryCreateExplicit(uint processId, string appPath, out PassiveForegroundSelection selection)
        {
            selection = null;
            if (processId == 0) return false;
            if (string.IsNullOrWhiteSpace(appPath)) return false;
            string normalized;
            try
            {
                if (!Path.IsPathRooted(appPath)) return false;
                normalized = Path.GetFullPath(appPath);
            }
            catch
            {
                return false;
            }
            if (!normalized.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return false;
            string labPath = KnownLabAppPath();
            selection = new PassiveForegroundSelection
            {
                ProcessId = processId,
                ImagePath = normalized,
                UsesLabWorkerProof = string.Equals(normalized, labPath, StringComparison.OrdinalIgnoreCase)
            };
            return true;
        }

        public static bool TryCreate(uint processId, string appPath, out PassiveForegroundSelection selection)
        {
            selection = null;
            if (processId == 0) return false;
            if (string.IsNullOrWhiteSpace(appPath)) return false;
            string normalized;
            try
            {
                if (!Path.IsPathRooted(appPath)) return false;
                normalized = Path.GetFullPath(appPath);
            }
            catch
            {
                return false;
            }
            string known = KnownWorkspaceReadyAppPath();
            string lab = KnownLabAppPath();
            bool isLab = string.Equals(normalized, lab, StringComparison.OrdinalIgnoreCase);
            if (isLab) known = lab;
            if (!string.Equals(normalized, known, StringComparison.OrdinalIgnoreCase)) return false;
            selection = new PassiveForegroundSelection
            {
                ProcessId = processId,
                ImagePath = known,
                UsesLabWorkerProof = isLab
            };
            return true;
        }
    }

    /// <summary>
    /// Fail-closed per-sample foreground ownership tracker. The selected PID is
    /// bound to one validated process start time on first observation; every
    /// sample re-reads process identity and foreground/window ownership.
    /// </summary>
    public sealed class ForegroundOwnershipTracker
    {
        private readonly object _gate = new object();
        private readonly PassiveForegroundSelection _selection;
        private readonly IForegroundSnapshotProvider _provider;
        private bool _bound;
        private bool _bindingRejected;
        private long _boundCreationFileTime;

        public ForegroundOwnershipTracker(PassiveForegroundSelection selection, IForegroundSnapshotProvider provider)
        {
            if (provider == null) throw new ArgumentNullException("provider");
            _selection = selection;
            _provider = provider;
        }

        public bool? Observe()
        {
            if (_selection == null) return null;
            lock (_gate)
            {
                if (_bindingRejected) return null;
                ForegroundEvidenceSnapshot snapshot;
                try { snapshot = _provider.Capture(_selection); }
                catch { snapshot = null; }
                if (snapshot == null)
                {
                    if (!_bound) _bindingRejected = true;
                    return null;
                }
                return EvaluateLocked(snapshot);
            }
        }

        private bool? EvaluateLocked(ForegroundEvidenceSnapshot snapshot)
        {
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

            if (snapshot.WindowStatus != ForegroundQueryStatus.Complete) return null;
            if (!snapshot.ForegroundWindowExists || !snapshot.ForegroundWindowValid) return false;
            if (snapshot.ForegroundWindowProcessId == 0) return null;
            if (snapshot.ForegroundWindowProcessId != _selection.ProcessId) return false;
            if (!snapshot.ForegroundWindowVisible) return false;
            if (snapshot.ForegroundWindowMinimized) return false;
            if (!snapshot.ForegroundWindowTopLevel) return false;
            if (snapshot.OwnedVisibleUnminimizedTopLevelWindowCount <= 0) return false;
            if (snapshot.OwnedVisibleUnminimizedTopLevelWindowCount != 1) return null;
            return true;
        }
    }

    /// <summary>
    /// Read-only native snapshot provider: explicit PID identity (image path,
    /// start time, active state, stability across the capture) and foreground
    /// top-level window visibility/minimized/ownership. It never activates,
    /// changes, closes or messages any window or process.
    /// </summary>
    internal sealed class NativeForegroundSnapshotProvider : IForegroundSnapshotProvider
    {
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const uint STILL_ACTIVE = 259;
        private const uint GA_ROOT = 2;
        private const int ERROR_ACCESS_DENIED = 5;
        private const int ERROR_INVALID_PARAMETER = 87;
        private const int ERROR_NOT_FOUND = 1168;
        private const int MaxOwnedTopLevelWindows = 1024;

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

        [DllImport("user32.dll", ExactSpelling = true)]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll", ExactSpelling = true)]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

        [DllImport("user32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsWindow(IntPtr hWnd);

        [DllImport("user32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsIconic(IntPtr hWnd);

        [DllImport("user32.dll", ExactSpelling = true)]
        private static extern IntPtr GetAncestor(IntPtr hWnd, uint flags);

        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint LowDateTime;
            public uint HighDateTime;
        }

        private sealed class ProcessIdentity
        {
            public ForegroundQueryStatus Status = ForegroundQueryStatus.Failed;
            public bool Exists;
            public bool Active;
            public string ImagePath;
            public long CreationTimeFileTime;
        }

        public ForegroundEvidenceSnapshot Capture(PassiveForegroundSelection selection)
        {
            ForegroundEvidenceSnapshot snapshot = new ForegroundEvidenceSnapshot();
            if (selection == null)
            {
                snapshot.ProcessStatus = ForegroundQueryStatus.Failed;
                snapshot.WindowStatus = ForegroundQueryStatus.Failed;
                return snapshot;
            }
            if (selection.ProcessId == GetCurrentProcessId())
            {
                snapshot.ProcessStatus = ForegroundQueryStatus.Ambiguous;
                snapshot.WindowStatus = ForegroundQueryStatus.Failed;
                return snapshot;
            }

            ProcessIdentity before = ReadProcess(selection.ProcessId);
            snapshot.ProcessStatus = before.Status;
            snapshot.ProcessExists = before.Exists;
            snapshot.ProcessActive = before.Active;
            snapshot.ImagePath = before.ImagePath;
            snapshot.CreationTimeFileTime = before.CreationTimeFileTime;
            if (before.Status != ForegroundQueryStatus.Complete || !before.Exists || !before.Active)
                return snapshot;

            long nowFileTime = ReadNowFileTime();
            if (nowFileTime <= 0)
            {
                snapshot.ProcessStatus = ForegroundQueryStatus.Failed;
                return snapshot;
            }
            snapshot.NowFileTime = nowFileTime;

            ReadWindow(selection.ProcessId, snapshot);

            ProcessIdentity after = ReadProcess(selection.ProcessId);
            if (after.Status != ForegroundQueryStatus.Complete)
            {
                snapshot.ProcessStatus = after.Status;
                snapshot.IdentityStable = false;
                return snapshot;
            }
            if (!after.Exists)
            {
                snapshot.ProcessExists = false;
                snapshot.IdentityStable = false;
                return snapshot;
            }
            bool same = after.Active
                && after.CreationTimeFileTime == before.CreationTimeFileTime
                && string.Equals(after.ImagePath, before.ImagePath, StringComparison.OrdinalIgnoreCase);
            snapshot.IdentityStable = same;
            return snapshot;
        }

        private static long ReadNowFileTime()
        {
            try
            {
                FILETIME now;
                GetSystemTimeAsFileTime(out now);
                return FileTimeToLong(now);
            }
            catch
            {
                return 0;
            }
        }

        private static long FileTimeToLong(FILETIME value)
        {
            return ((long)value.HighDateTime << 32) | (long)value.LowDateTime;
        }

        private static ProcessIdentity ReadProcess(uint processId)
        {
            IntPtr handle = IntPtr.Zero;
            try
            {
                handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
                if (handle == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_INVALID_PARAMETER || error == ERROR_NOT_FOUND)
                        return new ProcessIdentity { Status = ForegroundQueryStatus.Complete, Exists = false };
                    if (error == ERROR_ACCESS_DENIED)
                        return new ProcessIdentity { Status = ForegroundQueryStatus.AccessDenied };
                    return new ProcessIdentity { Status = ForegroundQueryStatus.Failed };
                }
                uint actualPid = GetProcessId(handle);
                if (actualPid == 0) return new ProcessIdentity { Status = ForegroundQueryStatus.Failed };
                if (actualPid != processId) return new ProcessIdentity { Status = ForegroundQueryStatus.Ambiguous };

                StringBuilder imagePath = new StringBuilder(32768);
                uint pathLength = (uint)imagePath.Capacity;
                if (!QueryFullProcessImageNameW(handle, 0, imagePath, ref pathLength))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_ACCESS_DENIED)
                        return new ProcessIdentity { Status = ForegroundQueryStatus.AccessDenied };
                    return new ProcessIdentity { Status = ForegroundQueryStatus.Failed };
                }
                if (pathLength == 0 || pathLength >= imagePath.Capacity)
                    return new ProcessIdentity { Status = ForegroundQueryStatus.Failed };

                FILETIME creation, exit, kernel, user;
                if (!GetProcessTimes(handle, out creation, out exit, out kernel, out user))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_ACCESS_DENIED)
                        return new ProcessIdentity { Status = ForegroundQueryStatus.AccessDenied };
                    return new ProcessIdentity { Status = ForegroundQueryStatus.Failed };
                }
                uint exitCode;
                if (!GetExitCodeProcess(handle, out exitCode))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_ACCESS_DENIED)
                        return new ProcessIdentity { Status = ForegroundQueryStatus.AccessDenied };
                    return new ProcessIdentity { Status = ForegroundQueryStatus.Failed };
                }
                long creationFileTime = FileTimeToLong(creation);
                if (creationFileTime <= 0)
                    return new ProcessIdentity { Status = ForegroundQueryStatus.Failed };

                return new ProcessIdentity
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
                return new ProcessIdentity { Status = ForegroundQueryStatus.Failed };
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

        private static void ReadWindow(uint selectedProcessId, ForegroundEvidenceSnapshot snapshot)
        {
            try
            {
                IntPtr foreground = GetForegroundWindow();
                if (foreground == IntPtr.Zero)
                {
                    snapshot.WindowStatus = ForegroundQueryStatus.Complete;
                    snapshot.ForegroundWindowExists = false;
                    return;
                }
                if (!IsWindow(foreground))
                {
                    snapshot.WindowStatus = ForegroundQueryStatus.Complete;
                    snapshot.ForegroundWindowExists = false;
                    snapshot.ForegroundWindowValid = false;
                    return;
                }
                uint ownerProcessId;
                uint threadId = GetWindowThreadProcessId(foreground, out ownerProcessId);
                if (threadId == 0 || ownerProcessId == 0)
                {
                    snapshot.WindowStatus = ForegroundQueryStatus.Failed;
                    return;
                }
                snapshot.ForegroundWindowExists = true;
                snapshot.ForegroundWindowValid = true;
                snapshot.ForegroundWindowProcessId = ownerProcessId;
                snapshot.ForegroundWindowVisible = IsWindowVisible(foreground);
                snapshot.ForegroundWindowMinimized = IsIconic(foreground);
                snapshot.ForegroundWindowTopLevel = GetAncestor(foreground, GA_ROOT) == foreground;

                int ownedCount = 0;
                bool overflow = false;
                EnumWindowsProc callback = delegate(IntPtr hWnd, IntPtr lParam)
                {
                    uint pid;
                    if (GetWindowThreadProcessId(hWnd, out pid) == 0 || pid != selectedProcessId) return true;
                    if (!IsWindowVisible(hWnd) || IsIconic(hWnd)) return true;
                    ownedCount++;
                    if (ownedCount > MaxOwnedTopLevelWindows)
                    {
                        overflow = true;
                        return false;
                    }
                    return true;
                };
                bool enumerated = EnumWindows(callback, IntPtr.Zero);
                if (overflow || !enumerated)
                {
                    snapshot.WindowStatus = ForegroundQueryStatus.Ambiguous;
                    return;
                }
                snapshot.OwnedVisibleUnminimizedTopLevelWindowCount = ownedCount;
                snapshot.WindowStatus = ForegroundQueryStatus.Complete;
            }
            catch
            {
                snapshot.WindowStatus = ForegroundQueryStatus.Failed;
            }
        }
    }
}
