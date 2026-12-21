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
    public sealed class AdbOutcome
    {
        public bool Started { get; set; }
        public int ExitCode { get; set; }
        public bool TimedOut { get; set; }
        public string StandardOutput { get; set; }
    }

    /// <summary>
    /// Exact adb argument vectors for USB mode. Nothing else is ever emitted: no server
    /// restarts, no settings, no permissions, no shell, no Wi-Fi commands.
    /// </summary>
    public static class UsbAdb
    {
        public static string[] BuildDevices()
        {
            return new string[] { "devices" };
        }

        public static string[] BuildForward(int phonePort)
        {
            RequirePort(phonePort, "phonePort");
            return new string[] { "-d", "forward", "--no-rebind", "tcp:0", "tcp:" + phonePort.ToString(CultureInfo.InvariantCulture) };
        }

        public static string[] BuildRemoveForward(int localPort)
        {
            RequirePort(localPort, "localPort");
            return new string[] { "-d", "forward", "--remove", "tcp:" + localPort.ToString(CultureInfo.InvariantCulture) };
        }

        public static string[] BuildReverse(int phonePort, int pcPort)
        {
            RequirePort(phonePort, "phonePort");
            RequirePort(pcPort, "pcPort");
            return new string[]
            {
                "-d", "reverse", "--no-rebind",
                "tcp:" + phonePort.ToString(CultureInfo.InvariantCulture),
                "tcp:" + pcPort.ToString(CultureInfo.InvariantCulture)
            };
        }

        public static string[] BuildRemoveReverse(int phonePort)
        {
            RequirePort(phonePort, "phonePort");
            return new string[] { "-d", "reverse", "--remove", "tcp:" + phonePort.ToString(CultureInfo.InvariantCulture) };
        }

        private static void RequirePort(int port, string name)
        {
            if (port < 1 || port > 65535) throw new ArgumentOutOfRangeException(name, "A concrete port from 1 to 65535 is required.");
        }

        /// <summary>
        /// Parses "adb devices" and succeeds only for exactly one physical/USB device in the
        /// authorized "device" state. Emulators and every unauthorized/offline/unknown entry
        /// are not accepted; the error is curated and never includes raw adb output.
        /// </summary>
        public static bool TryParseSingleAuthorizedDevice(string stdout, out string serial, out string error)
        {
            serial = null;
            error = null;
            List<KeyValuePair<string, string>> entries = new List<KeyValuePair<string, string>>();
            if (!string.IsNullOrEmpty(stdout))
            {
                string[] lines = stdout.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                foreach (string rawLine in lines)
                {
                    string line = rawLine.Trim();
                    if (line.Length == 0) continue;
                    if (line.StartsWith("List of devices attached", StringComparison.OrdinalIgnoreCase)) continue;
                    if (line.StartsWith("*", StringComparison.Ordinal)) continue;
                    if (line.StartsWith("adb server", StringComparison.OrdinalIgnoreCase)) continue;
                    if (line.IndexOf("daemon", StringComparison.OrdinalIgnoreCase) >= 0 && line.IndexOf('\t') < 0) continue;
                    string[] parts = line.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length < 2) continue;
                    string deviceSerial = parts[0];
                    string state = parts[1].ToLowerInvariant();
                    if (deviceSerial.StartsWith("emulator-", StringComparison.OrdinalIgnoreCase)) continue;
                    entries.Add(new KeyValuePair<string, string>(deviceSerial, state));
                }
            }
            if (entries.Count == 0)
            {
                error = "No USB phone was found. Connect one phone with a data cable, unlock it, and allow USB debugging for this PC.";
                return false;
            }
            if (entries.Count > 1)
            {
                error = "More than one USB device is connected. USB mode works with exactly one authorized phone; disconnect the others.";
                return false;
            }
            string onlyState = entries[0].Value;
            if (onlyState == "device")
            {
                serial = entries[0].Key;
                return true;
            }
            if (onlyState == "unauthorized")
            {
                error = "The connected phone has not authorized this PC for USB debugging. Unlock the phone, allow USB debugging, then try again.";
                return false;
            }
            if (onlyState == "offline")
            {
                error = "The connected phone is offline in ADB. Reconnect the USB cable or wake the phone, then try again.";
                return false;
            }
            error = "The connected USB device is not authorized and ready for ADB. FastShare changes no ADB settings or permissions.";
            return false;
        }

        /// <summary>Parses the local port printed by "adb -d forward --no-rebind tcp:0 tcp:PORT".</summary>
        public static bool TryParseForwardPort(string stdout, out int port)
        {
            port = 0;
            if (string.IsNullOrEmpty(stdout)) return false;
            string trimmed = stdout.Trim();
            if (trimmed.Length == 0 || trimmed.Length > 5) return false;
            for (int i = 0; i < trimmed.Length; i++)
            {
                if (trimmed[i] < '0' || trimmed[i] > '9') return false;
            }
            int parsed;
            if (!int.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out parsed)) return false;
            if (parsed < 1 || parsed > 65535) return false;
            port = parsed;
            return true;
        }

        public static string DescribeAdbNotStarted()
        {
            return "adb.exe was not found or could not be started. Install Android platform-tools or use Wi-Fi instead.";
        }
    }

    public interface IUsbAdb
    {
        Task<AdbOutcome> ListDevicesAsync(CancellationToken cancellationToken);
        Task<AdbOutcome> ForwardAsync(int phonePort, CancellationToken cancellationToken);
        Task<AdbOutcome> RemoveForwardAsync(int localPort);
        Task<AdbOutcome> ReverseAsync(int phonePort, int pcPort, CancellationToken cancellationToken);
        Task<AdbOutcome> RemoveReverseAsync(int phonePort);
    }

    public static class AdbLocator
    {
        /// <summary>Finds adb.exe without a shell: explicit env roots, the default SDK folder, then PATH.</summary>
        public static string Resolve()
        {
            List<string> candidates = new List<string>();
            string androidHome = Environment.GetEnvironmentVariable("ANDROID_HOME");
            string androidSdkRoot = Environment.GetEnvironmentVariable("ANDROID_SDK_ROOT");
            if (!string.IsNullOrWhiteSpace(androidHome)) candidates.Add(Path.Combine(androidHome.Trim(), "platform-tools", "adb.exe"));
            if (!string.IsNullOrWhiteSpace(androidSdkRoot)) candidates.Add(Path.Combine(androidSdkRoot.Trim(), "platform-tools", "adb.exe"));
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(local)) candidates.Add(Path.Combine(local, "Android", "Sdk", "platform-tools", "adb.exe"));
            string pathVariable = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            foreach (string entry in pathVariable.Split(Path.PathSeparator))
            {
                string trimmed = entry.Trim().Trim('"');
                if (trimmed.Length == 0) continue;
                try
                {
                    candidates.Add(Path.Combine(trimmed, "adb.exe"));
                }
                catch (Exception)
                {
                }
            }
            foreach (string candidate in candidates)
            {
                try
                {
                    if (File.Exists(candidate)) return Path.GetFullPath(candidate);
                }
                catch (Exception)
                {
                }
            }
            return null;
        }
    }

    /// <summary>
    /// Production adb runner. Every call runs on a background task with a bounded timeout;
    /// output is bounded and never logged. FASTSHARE_PROGRESS is never passed to adb.
    /// </summary>
    public sealed class AdbUsb : IUsbAdb
    {
        private readonly string _adbPath;
        private readonly int _timeoutMilliseconds;

        public AdbUsb(string adbPath, int timeoutMilliseconds = 15000)
        {
            _adbPath = adbPath;
            _timeoutMilliseconds = timeoutMilliseconds;
        }

        public static AdbUsb ForCurrentUser()
        {
            return new AdbUsb(AdbLocator.Resolve());
        }

        public Task<AdbOutcome> ListDevicesAsync(CancellationToken cancellationToken)
        {
            return RunAsync(UsbAdb.BuildDevices(), _timeoutMilliseconds, cancellationToken);
        }

        public Task<AdbOutcome> ForwardAsync(int phonePort, CancellationToken cancellationToken)
        {
            return RunAsync(UsbAdb.BuildForward(phonePort), _timeoutMilliseconds, cancellationToken);
        }

        public Task<AdbOutcome> RemoveForwardAsync(int localPort)
        {
            return RunAsync(UsbAdb.BuildRemoveForward(localPort), 6000, CancellationToken.None);
        }

        public Task<AdbOutcome> ReverseAsync(int phonePort, int pcPort, CancellationToken cancellationToken)
        {
            return RunAsync(UsbAdb.BuildReverse(phonePort, pcPort), _timeoutMilliseconds, cancellationToken);
        }

        public Task<AdbOutcome> RemoveReverseAsync(int phonePort)
        {
            return RunAsync(UsbAdb.BuildRemoveReverse(phonePort), 6000, CancellationToken.None);
        }

        private Task<AdbOutcome> RunAsync(string[] arguments, int timeoutMilliseconds, CancellationToken cancellationToken)
        {
            string adbPath = _adbPath;
            return Task.Run(delegate { return Run(adbPath, arguments, timeoutMilliseconds, cancellationToken); });
        }

        private static AdbOutcome Run(string adbPath, string[] arguments, int timeoutMilliseconds, CancellationToken cancellationToken)
        {
            AdbOutcome outcome = new AdbOutcome { ExitCode = -1 };
            if (string.IsNullOrEmpty(adbPath)) return outcome;
            Process process = null;
            try
            {
                ProcessStartInfo info = new ProcessStartInfo();
                info.FileName = adbPath;
                info.Arguments = WindowsArgumentEscaper.Join(arguments);
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardInput = true;
                info.RedirectStandardOutput = true;
                info.RedirectStandardError = true;
                info.EnvironmentVariables.Remove("FASTSHARE_PROGRESS");
                process = new Process();
                process.StartInfo = info;
                if (!process.Start()) return outcome;
                outcome.Started = true;
                try { process.StandardInput.Close(); }
                catch (Exception) { }
                Task<string> stdoutTask = ReadBoundedAsync(process.StandardOutput, 16384);
                Task<string> stderrTask = ReadBoundedAsync(process.StandardError, 4096);
                using (cancellationToken.Register(delegate
                {
                    try { if (process != null && !process.HasExited) process.Kill(); }
                    catch (Exception) { }
                }))
                {
                    if (!process.WaitForExit(timeoutMilliseconds))
                    {
                        outcome.TimedOut = true;
                        try { process.Kill(); } catch (Exception) { }
                        try { process.WaitForExit(2000); } catch (Exception) { }
                    }
                    else
                    {
                        try { outcome.ExitCode = process.ExitCode; } catch (Exception) { outcome.ExitCode = -1; }
                    }
                }
                try { if (stdoutTask.Wait(1000)) outcome.StandardOutput = stdoutTask.Result; } catch (Exception) { }
                try { stderrTask.Wait(500); } catch (Exception) { }
                return outcome;
            }
            catch (Exception)
            {
                return outcome;
            }
            finally
            {
                if (process != null)
                {
                    try { process.Dispose(); } catch (Exception) { }
                }
            }
        }

        private static Task<string> ReadBoundedAsync(StreamReader reader, int limit)
        {
            return Task.Run(delegate
            {
                StringBuilder builder = new StringBuilder();
                try
                {
                    char[] buffer = new char[1024];
                    int read;
                    while ((read = reader.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        int remaining = limit - builder.Length;
                        if (remaining > 0) builder.Append(buffer, 0, Math.Min(remaining, read));
                    }
                }
                catch (Exception)
                {
                }
                return builder.ToString();
            });
        }
    }

    public enum UsbMappingKind
    {
        None,
        Forward,
        Reverse
    }

    /// <summary>
    /// Tracks exactly the one ADB mapping this app created for the current operation.
    /// Cleanup runs at most once per owned mapping, uses the exact port, and is safe to call
    /// from the transfer's finally block and synchronously from window close.
    /// </summary>
    public sealed class OwnedUsbMapping
    {
        private readonly IUsbAdb _adb;
        private readonly object _gate = new object();
        private UsbMappingKind _kind = UsbMappingKind.None;
        private int _port;
        private Task<bool> _release;

        public OwnedUsbMapping(IUsbAdb adb)
        {
            if (adb == null) throw new ArgumentNullException("adb");
            _adb = adb;
        }

        public UsbMappingKind Kind
        {
            get { lock (_gate) { return _kind; } }
        }

        public int Port
        {
            get { lock (_gate) { return _port; } }
        }

        public bool Own(UsbMappingKind kind, int port)
        {
            if (kind == UsbMappingKind.None) throw new ArgumentException("A mapping kind is required.", "kind");
            if (port < 1 || port > 65535) throw new ArgumentOutOfRangeException("port");
            lock (_gate)
            {
                if (_kind != UsbMappingKind.None || _release != null) return false;
                _kind = kind;
                _port = port;
                return true;
            }
        }

        public Task<bool> ReleaseAsync()
        {
            lock (_gate)
            {
                if (_kind == UsbMappingKind.None) return Task.FromResult(true);
                if (_release == null)
                {
                    UsbMappingKind kind = _kind;
                    int port = _port;
                    IUsbAdb adb = _adb;
                    _release = Task.Run(async delegate
                    {
                        try
                        {
                            AdbOutcome outcome = kind == UsbMappingKind.Forward
                                ? await adb.RemoveForwardAsync(port).ConfigureAwait(false)
                                : await adb.RemoveReverseAsync(port).ConfigureAwait(false);
                            return outcome != null && outcome.Started && outcome.ExitCode == 0;
                        }
                        catch (Exception)
                        {
                            return false;
                        }
                    });
                }
                return _release;
            }
        }

        /// <summary>Bounded synchronous cleanup for window close. Never loops or waits indefinitely.</summary>
        public bool ReleaseSync(int timeoutMilliseconds)
        {
            Task<bool> task = ReleaseAsync();
            try
            {
                return task.Wait(timeoutMilliseconds) && task.Result;
            }
            catch (Exception)
            {
                return false;
            }
        }
    }
}
