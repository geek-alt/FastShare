using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace FastShare.Windows
{
    /// <summary>
    /// Storage locations for FastShare's private per-user state under LocalAppData. Nothing
    /// here is inside the application folder. Identity, journals, the ftx trust store and the
    /// local device profile are only created by explicit user actions.
    /// </summary>
    public sealed class EnginePaths
    {
        public EnginePaths(string localAppDataRoot)
        {
            if (string.IsNullOrWhiteSpace(localAppDataRoot) || !Path.IsPathRooted(localAppDataRoot))
            {
                throw new ArgumentException("A rooted per-user LocalAppData path is required.", "localAppDataRoot");
            }
            string localRoot = Path.GetFullPath(localAppDataRoot);
            AppDataRoot = Path.GetFullPath(Path.Combine(localRoot, "FastShare"));
            IdentityDirectory = Path.Combine(AppDataRoot, "identity");
            JournalDirectory = Path.Combine(AppDataRoot, "journal");
            SendJournal = Path.Combine(JournalDirectory, "send.sqlite3");
            ReceiveJournal = Path.Combine(JournalDirectory, "receive.sqlite3");
            TrustStore = Path.Combine(AppDataRoot, "trust.sqlite3");
            DevicesFile = Path.Combine(AppDataRoot, "devices.json");
            AppearanceFile = Path.Combine(AppDataRoot, "appearance.json");
            SelectionFile = Path.Combine(AppDataRoot, "selection.json");
        }

        public string AppDataRoot { get; private set; }
        public string IdentityDirectory { get; private set; }
        public string JournalDirectory { get; private set; }
        public string SendJournal { get; private set; }
        public string ReceiveJournal { get; private set; }
        /// <summary>ftx.exe paired-peer trust store written only by "ftx pair invite --trust".</summary>
        public string TrustStore { get; private set; }
        /// <summary>This app's local remembered-device profile (name, pin, address per device).</summary>
        public string DevicesFile { get; private set; }
        /// <summary>Separate appearance-only preference (color-blind mode). Never stores devices, pins, or identity.</summary>
        public string AppearanceFile { get; private set; }
        /// <summary>Last explicit saved-phone selection / manual preference (never identity or trust).</summary>
        public string SelectionFile { get; private set; }

        public static EnginePaths ForCurrentUser()
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData))
            {
                throw new InvalidOperationException("The per-user LocalAppData folder is not available.");
            }
            return new EnginePaths(localAppData);
        }

        /// <summary>
        /// Call only from a user action. Creates only this app's own per-user directories;
        /// it does not touch firewall rules, permissions, the registry, or the application folder.
        /// </summary>
        public void EnsureDirectories()
        {
            Directory.CreateDirectory(AppDataRoot);
            Directory.CreateDirectory(IdentityDirectory);
            Directory.CreateDirectory(JournalDirectory);
        }
    }

    /// <summary>
    /// Locates the existing engine without consulting PATH or the current directory.
    /// The sibling copy placed by build.ps1 wins; a repo build tree is the only fallback.
    /// </summary>
    public static class EngineLocator
    {
        public const string EngineFileName = "ftx.exe";

        public static string Resolve()
        {
            return ResolveFrom(AppDomain.CurrentDomain.BaseDirectory);
        }

        public static string ResolveFrom(string baseDirectory)
        {
            if (string.IsNullOrWhiteSpace(baseDirectory)) return null;
            try
            {
                string sibling = Path.GetFullPath(Path.Combine(baseDirectory, EngineFileName));
                if (File.Exists(sibling)) return sibling;
                string repoFallback = Path.GetFullPath(Path.Combine(baseDirectory, "..", "..", "..", "target", "release", EngineFileName));
                if (File.Exists(repoFallback)) return repoFallback;
            }
            catch (Exception)
            {
                return null;
            }
            return null;
        }
    }

    public sealed class ProcessOutcome
    {
        public bool Started { get; internal set; }
        public int ExitCode { get; internal set; }
        public bool WasCancelled { get; internal set; }
        public bool StreamFailure { get; internal set; }
        internal string DiagnosticSummary { get; set; }
        internal string StandardOutput { get; set; }
    }

    internal sealed class BoundedText
    {
        private readonly StringBuilder _builder = new StringBuilder();
        private readonly int _limit;

        public BoundedText(int limit)
        {
            _limit = limit;
        }

        public void Append(char[] buffer, int count)
        {
            int remaining = _limit - _builder.Length;
            if (remaining <= 0 || count <= 0) return;
            int take = Math.Min(remaining, count);
            _builder.Append(buffer, 0, take);
        }

        public override string ToString()
        {
            return _builder.ToString();
        }
    }

    /// <summary>
    /// One owned ftx.exe child process. No shell is involved (UseShellExecute=false).
    /// stdout and stderr are consumed asynchronously, bounded in memory, and never logged.
    /// </summary>
    public sealed class FtxSession : IDisposable
    {
        private const int DeclineGraceMilliseconds = 1500;
        private readonly FtxCommand _command;
        private readonly string _workingDirectory;
        private readonly bool _leaveInputOpen;
        private readonly object _gate = new object();
        private NativeTransfer _native;
        private Process _process;
        private bool _startAttempted;
        private bool _disposed;
        private int _declineRequested;
        private volatile bool _cancelRequested;

        public FtxSession(FtxCommand command, string workingDirectory)
            : this(command, workingDirectory, false)
        {
        }

        /// <summary>
        /// leaveInputOpen keeps stdin available for interactive confirmation (pairing SAS only).
        /// Transfer, identity, trust and adb children have stdin closed immediately.
        /// </summary>
        public FtxSession(FtxCommand command, string workingDirectory, bool leaveInputOpen)
        {
            if (command == null) throw new ArgumentNullException("command");
            if (string.IsNullOrWhiteSpace(workingDirectory)) throw new ArgumentException("A working directory is required.", "workingDirectory");
            _command = command;
            _workingDirectory = workingDirectory;
            _leaveInputOpen = leaveInputOpen;
        }

        public int ProcessId
        {
            get
            {
                lock (_gate)
                {
                    if (_process == null) return 0;
                    try { return _process.Id; } catch (Exception) { return 0; }
                }
            }
        }

        public bool Start()
        {
            if (_startAttempted) return false;
            _startAttempted = true;
            if (NativeTransfer.Available(_command))
            {
                lock (_gate)
                {
                    if (_disposed) return false;
                    _native = new NativeTransfer(_command);
                }
                if (_cancelRequested) Cancel();
                return true;
            }
            Process process = new Process();
            try
            {
                ProcessStartInfo info = new ProcessStartInfo();
                info.FileName = _command.FileName;
                info.Arguments = _command.ToCommandLine();
                info.WorkingDirectory = _workingDirectory;
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardInput = true;
                info.RedirectStandardOutput = true;
                info.RedirectStandardError = true;
                info.StandardOutputEncoding = new UTF8Encoding(false);
                info.StandardErrorEncoding = new UTF8Encoding(false);
                // The progress contract is opt-in per transfer child. Other children never inherit it,
                // even if the parent environment happens to contain the variable.
                if (_command.RequestProgress)
                {
                    info.EnvironmentVariables["FASTSHARE_PROGRESS"] = "1";
                }
                else
                {
                    info.EnvironmentVariables.Remove("FASTSHARE_PROGRESS");
                }
                process.StartInfo = info;
                if (!process.Start())
                {
                    process.Dispose();
                    return false;
                }
                if (!_leaveInputOpen)
                {
                    try { process.StandardInput.Close(); }
                    catch (IOException) { }
                    catch (ObjectDisposedException) { }
                }
                lock (_gate)
                {
                    _process = process;
                }
                if (_cancelRequested) Cancel();
                return true;
            }
            catch (Exception)
            {
                try { process.Dispose(); } catch (Exception) { }
                return false;
            }
        }

        /// <summary>
        /// Writes one answer line to an interactive child (pairing SAS confirmation only).
        /// Returns false if the child is gone or stdin is closed. Never logs the content.
        /// </summary>
        public bool WriteInputLine(string line)
        {
            NativeTransfer native;
            Process process;
            lock (_gate)
            {
                if (_disposed) return false;
                native = _native;
                process = _process;
            }
            if (native != null) return native.Decide(line);
            if (process == null) return false;
            try
            {
                process.StandardInput.Write((line ?? string.Empty) + "\n");
                process.StandardInput.Flush();
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        public Task<ProcessOutcome> ReadAsync(EngineOutputParser parser, Action<EngineEvent> onEvent)
        {
            NativeTransfer native;
            Process process;
            lock (_gate)
            {
                if (_disposed) return Task.FromResult(new ProcessOutcome { Started = false, ExitCode = -1 });
                native = _native;
                process = _process;
            }
            if (native != null) return native.Run(parser, onEvent);
            if (process == null)
            {
                return Task.FromResult(new ProcessOutcome { Started = false, ExitCode = -1 });
            }
            return Task.Run(delegate
            {
                return Pump(
                    process,
                    delegate(string line)
                    {
                        if (parser == null) return;
                        EngineEvent parsed = null;
                        try { parsed = parser.ParseLine(line); }
                        catch (Exception) { parsed = null; }
                        if (parsed != null && onEvent != null)
                        {
                            try { onEvent(parsed); }
                            catch (Exception) { }
                        }
                    },
                    null,
                    parser == null);
            });
        }

        public Task<ProcessOutcome> ReadPairingAsync(PairingOutputParser parser, Action<PairingEvent> onEvent)
        {
            Process process;
            lock (_gate)
            {
                process = _process;
            }
            if (process == null)
            {
                return Task.FromResult(new ProcessOutcome { Started = false, ExitCode = -1 });
            }
            return Task.Run(delegate
            {
                return Pump(
                    process,
                    delegate(string line)
                    {
                        if (parser == null) return;
                        IList<PairingEvent> events = null;
                        try { events = parser.ParseLine(line); }
                        catch (Exception) { events = null; }
                        if (events != null && onEvent != null)
                        {
                            for (int i = 0; i < events.Count; i++)
                            {
                                try { onEvent(events[i]); }
                                catch (Exception) { }
                            }
                        }
                    },
                    delegate(string partial)
                    {
                        if (parser == null) return;
                        IList<PairingEvent> events = null;
                        try { events = parser.ObservePartial(partial); }
                        catch (Exception) { events = null; }
                        if (events != null && onEvent != null)
                        {
                            for (int i = 0; i < events.Count; i++)
                            {
                                try { onEvent(events[i]); }
                                catch (Exception) { }
                            }
                        }
                    },
                    false);
            });
        }

        /// <summary>Reads bounded nearby discovery output on a background task; only FTX_NEARBY lines are surfaced.</summary>
        public Task<ProcessOutcome> ReadDiscoveryAsync(DiscoveryOutputParser parser, Action<NearbyPeer> onPeer)
        {
            Process process;
            lock (_gate)
            {
                process = _process;
            }
            if (process == null)
            {
                return Task.FromResult(new ProcessOutcome { Started = false, ExitCode = -1 });
            }
            return Task.Run(delegate
            {
                return Pump(
                    process,
                    delegate(string line)
                    {
                        if (parser == null || onPeer == null) return;
                        NearbyPeer peer = null;
                        try { peer = parser.ParseLine(line); }
                        catch (Exception) { peer = null; }
                        if (peer != null)
                        {
                            try { onPeer(peer); }
                            catch (Exception) { }
                        }
                    },
                    null,
                    false);
            });
        }

        /// <summary>
        /// Background stdout pump. Reads characters (not ReadLine) so a prompt without a
        /// trailing newline is still observed, keeps line contents byte-for-byte except for
        /// the line terminator, and never blocks the dispatcher. Raw stderr stays bounded in memory.
        /// </summary>
        private ProcessOutcome Pump(Process process, Action<string> onLine, Action<string> onPartial, bool captureStdout)
        {
            ProcessOutcome outcome = new ProcessOutcome { Started = true, ExitCode = -1 };
            BoundedText diagnostic = new BoundedText(8192);
            StringBuilder capturedStdout = new StringBuilder();
            Task errorTask = Task.Run(delegate { Drain(process.StandardError, diagnostic); });
            try
            {
                StreamReader reader = process.StandardOutput;
                char[] buffer = new char[2048];
                StringBuilder pending = new StringBuilder();
                int read;
                while ((read = reader.Read(buffer, 0, buffer.Length)) > 0)
                {
                    for (int i = 0; i < read; i++)
                    {
                        char c = buffer[i];
                        if (c == '\n')
                        {
                            string line = pending.ToString();
                            pending.Length = 0;
                            if (line.Length > 0 && line[line.Length - 1] == '\r') line = line.Substring(0, line.Length - 1);
                            EmitLine(line, captureStdout, capturedStdout, onLine);
                        }
                        else
                        {
                            pending.Append(c);
                            if (pending.Length > 16384) pending.Length = 16384;
                        }
                    }
                    if (onPartial != null && pending.Length > 0)
                    {
                        try { onPartial(pending.ToString()); }
                        catch (Exception) { }
                    }
                }
                if (pending.Length > 0)
                {
                    string last = pending.ToString();
                    if (last.Length > 0 && last[last.Length - 1] == '\r') last = last.Substring(0, last.Length - 1);
                    EmitLine(last, captureStdout, capturedStdout, onLine);
                }
            }
            catch (Exception)
            {
                outcome.StreamFailure = true;
            }

            try { errorTask.Wait(); }
            catch (Exception) { outcome.StreamFailure = true; }

            try
            {
                process.WaitForExit();
                outcome.ExitCode = process.ExitCode;
            }
            catch (Exception)
            {
                outcome.StreamFailure = true;
                outcome.ExitCode = -1;
            }

            outcome.DiagnosticSummary = diagnostic.ToString();
            outcome.StandardOutput = capturedStdout.ToString();
            outcome.WasCancelled = _cancelRequested && outcome.ExitCode != 0;
            return outcome;
        }

        private static void EmitLine(string line, bool captureStdout, StringBuilder capturedStdout, Action<string> onLine)
        {
            if (captureStdout)
            {
                if (capturedStdout.Length < 4096)
                {
                    capturedStdout.Append(line);
                    capturedStdout.Append('\n');
                }
                return;
            }
            if (onLine != null)
            {
                try { onLine(line); }
                catch (Exception) { }
            }
        }

        private static void Drain(StreamReader reader, BoundedText sink)
        {
            try
            {
                char[] buffer = new char[1024];
                int read;
                while ((read = reader.Read(buffer, 0, buffer.Length)) > 0)
                {
                    sink.Append(buffer, read);
                }
            }
            catch (Exception)
            {
            }
        }

        /// <summary>
        /// Declines an incoming offer without blocking the UI and without racing the child's
        /// negative protocol response. If the decline line is delivered, the owned worker gets a
        /// short bounded grace period to send the rejection and finish normally before a fallback
        /// cancels it. If the line cannot be delivered, the child is cancelled immediately.
        /// </summary>
        internal void DeclineAndStop()
        {
            if (Interlocked.Exchange(ref _declineRequested, 1) != 0) return;
            bool written;
            try { written = WriteInputLine("decline"); }
            catch (Exception) { written = false; }
            if (!written)
            {
                Cancel();
                return;
            }
            Task.Delay(DeclineGraceMilliseconds).ContinueWith(delegate
            {
                try
                {
                    if (IsWorkerRunning()) Cancel();
                }
                catch (Exception) { }
            }, TaskScheduler.Default);
        }

        private bool IsWorkerRunning()
        {
            NativeTransfer native;
            Process process;
            lock (_gate)
            {
                if (_disposed) return false;
                native = _native;
                process = _process;
            }
            if (native != null) return native.IsRunning;
            if (process == null) return false;
            try { return !process.HasExited; }
            catch (Exception) { return false; }
        }

        /// <summary>
        /// Stops the owned child immediately. Used by Cancel, by failed declines, by the bounded
        /// decline fallback, and by window close.
        /// </summary>
        public void Cancel()
        {
            _cancelRequested = true;
            NativeTransfer native;
            Process process;
            lock (_gate)
            {
                native = _native;
                process = _process;
            }
            if (native != null) { native.Cancel(); return; }
            if (process == null) return;
            try
            {
                if (!process.HasExited) process.Kill();
            }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
            catch (NotSupportedException) { }
        }

        public bool WaitForExit(int milliseconds)
        {
            NativeTransfer native;
            Process process;
            lock (_gate)
            {
                native = _native;
                process = _process;
            }
            if (native != null) return native.Wait(milliseconds);
            if (process == null) return true;
            try
            {
                return process.WaitForExit(milliseconds);
            }
            catch (Exception)
            {
                return false;
            }
        }

        public void Dispose()
        {
            NativeTransfer native;
            Process process;
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                native = _native;
                _native = null;
                process = _process;
                _process = null;
            }
            if (native != null)
            {
                try { native.Cancel(); } catch (Exception) { }
                return;
            }
            if (process == null) return;
            try
            {
                if (!process.HasExited) process.Kill();
            }
            catch (Exception) { }
            try { process.Dispose(); }
            catch (Exception) { }
        }
    }

    /// <summary>
    /// Converts only known ftx.exe stdout lines into structured UI events. Unknown lines,
    /// fingerprint/greeting lines, and all stderr content are deliberately discarded, so raw
    /// engine output never reaches the UI or a file.
    /// </summary>
    public sealed class EngineOutputParser
    {
        private static readonly Regex FileLineRegex = new Regex(
            "^(.+) -> (.+) \\((\\d+) bytes, (saved|skipped)\\)$",
            RegexOptions.Compiled | RegexOptions.CultureInvariant);
        private static readonly Regex NumericAddressRegex = new Regex(
            "^[0-9A-Fa-f.:\\[\\]%]{2,48}$",
            RegexOptions.Compiled | RegexOptions.CultureInvariant);
        private static readonly Regex CounterLineRegex = new Regex(
            "^FTX_(PROGRESS|PREPARING) ([0-9]{1,18}) ([0-9]{1,18})$",
            RegexOptions.Compiled | RegexOptions.CultureInvariant);
        private static readonly Regex OfferLineRegex = new Regex(
            "^FTX_OFFER ([0-9]{1,7}) ([0-9]{1,18}) ([0-9A-Fa-f]{2,4096})$",
            RegexOptions.Compiled | RegexOptions.CultureInvariant);
        private static readonly Regex ReusedLineRegex = new Regex(
            "\\AFTX_REUSED ([a-f0-9]{64}\\.fsreceipt)\\z",
            RegexOptions.Compiled | RegexOptions.CultureInvariant);

        private readonly List<EngineFileResult> _files = new List<EngineFileResult>();

        private string authenticatedPin;
        public string SignedReceipt { get; private set; }
        public string FirstSignedReceipt { get; private set; }
        public string SecondSignedReceipt { get; private set; }
        public bool ReusedSeen { get; private set; }
        public string ReusedReceipt { get; private set; }
        public string PairProtocolError { get; private set; }
        private string exchange;
        private string digest;
        public string Receipt { get; private set; }

        public bool TransferCompleteSeen { get; private set; }
        public bool AuthenticatedSeen { get; private set; }
        public long LastProgressDone { get; private set; }
        public long LastProgressTotal { get; private set; }
        public long LastPreparingDone { get; private set; }
        public long LastPreparingTotal { get; private set; }
        public bool OfferSeen { get; private set; }
        public bool WaitingForReceiverSeen { get; private set; }

        /// <summary>True only after the strict reuse marker confirms the first signed receipt.</summary>
        public bool PairFirstVerified
        {
            get { return ReusedSeen && FirstSignedReceipt != null && ReusedReceipt == FirstSignedReceipt; }
        }

        /// <summary>True only for a complete reused session with distinct receipts and second-transfer completion.</summary>
        public bool PairSecondVerified
        {
            get
            {
                return PairFirstVerified && PairProtocolError == null && SecondSignedReceipt != null &&
                    SignedReceipt == SecondSignedReceipt && SecondSignedReceipt != FirstSignedReceipt &&
                    TransferCompleteSeen;
            }
        }

        public IList<EngineFileResult> Files
        {
            get { return _files.AsReadOnly(); }
        }

        public EngineEvent ParseLine(string line)
        {
            if (string.IsNullOrEmpty(line)) return null;

            if (line.StartsWith("FTX_TRUSTED ", StringComparison.Ordinal) && !OfferSeen) {
                var pin = line.Substring("FTX_TRUSTED ".Length);
                authenticatedPin = IsHexRange(pin, 64, 64) ? pin : null;
                return null;
            }
            if (Regex.IsMatch(line, @"\AFTX_RECEIPT [a-f0-9]{64}\.fsreceipt\z")) {
                RecordReceipt(line.Substring("FTX_RECEIPT ".Length));
                return null;
            }
            Match reused = ReusedLineRegex.Match(line);
            if (reused.Success) return HandleReused(reused.Groups[1].Value);
            if (line == "key-exchange X25519MLKEM768" || line == "key-exchange X25519" || line == "key-exchange other")
            {
                exchange = line.Substring("key-exchange ".Length);
                return null;
            }
            if (TransferCompleteSeen && line.StartsWith("file-sha256 ", StringComparison.Ordinal))
            {
                string hash = line.Substring("file-sha256 ".Length);
                digest = IsHexRange(hash, 64, 64) ? hash : null;
                return null;
            }
            if (line.StartsWith("listening on ", StringComparison.Ordinal))
            {
                return AddressEvent(EngineEventKind.Listening, line.Substring("listening on ".Length));
            }
            if (line.StartsWith("accepted ", StringComparison.Ordinal))
            {
                return AddressEvent(EngineEventKind.PeerAccepted, line.Substring("accepted ".Length));
            }
            if (line.StartsWith("connected to ", StringComparison.Ordinal))
            {
                return AddressEvent(EngineEventKind.Connected, line.Substring("connected to ".Length));
            }
            if (line.StartsWith("binding outgoing connection to ", StringComparison.Ordinal))
            {
                return AddressEvent(EngineEventKind.BindingLocal, line.Substring("binding outgoing connection to ".Length));
            }
            if (string.Equals(line, "FTX_AUTHENTICATED", StringComparison.Ordinal))
            {
                AuthenticatedSeen = true;
                return new EngineEvent { Kind = EngineEventKind.Authenticated };
            }
            if (string.Equals(line, "FTX_WAITING", StringComparison.Ordinal))
            {
                WaitingForReceiverSeen = true;
                return new EngineEvent { Kind = EngineEventKind.WaitingForReceiver };
            }

            Match offer = OfferLineRegex.Match(line);
            if (offer.Success)
            {
                int count;
                long total;
                if (!int.TryParse(offer.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out count)) return null;
                if (!long.TryParse(offer.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out total)) return null;
                if (count < 1 || count > 1000000 || total < 0) return null;
                string hex = offer.Groups[3].Value;
                if ((hex.Length % 2) != 0) return null;
                byte[] bytes;
                try
                {
                    bytes = new byte[hex.Length / 2];
                    for (int i = 0; i < bytes.Length; i++)
                    {
                        bytes[i] = byte.Parse(hex.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    }
                }
                catch (Exception)
                {
                    return null;
                }
                string relativePath;
                try
                {
                    relativePath = new UTF8Encoding(false, true).GetString(bytes);
                }
                catch (Exception)
                {
                    return null;
                }
                if (relativePath.Length == 0) return null;
                OfferSeen = true;
                return new EngineEvent { Kind = EngineEventKind.Offer, OfferCount = count, OfferTotalBytes = total, OfferPath = relativePath, AuthenticatedPin = authenticatedPin };
            }

            Match counters = CounterLineRegex.Match(line);
            if (counters.Success)
            {
                long done;
                long total;
                if (!long.TryParse(counters.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out done)) return null;
                if (!long.TryParse(counters.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out total)) return null;
                if (total < 0 || done < 0 || done > total) return null;
                if (counters.Groups[1].Value == "PROGRESS")
                {
                    LastProgressDone = done;
                    LastProgressTotal = total;
                    return new EngineEvent { Kind = EngineEventKind.Progress, Bytes = done, TotalBytes = total };
                }
                LastPreparingDone = done;
                LastPreparingTotal = total;
                return new EngineEvent { Kind = EngineEventKind.Preparing, Bytes = done, TotalBytes = total };
            }

            if (line.StartsWith("transfer ", StringComparison.Ordinal) && line.EndsWith(" complete", StringComparison.Ordinal))
            {
                string id = line.Substring("transfer ".Length, line.Length - "transfer ".Length - " complete".Length);
                if (IsHexRange(id, 16, 128))
                {
                    TransferCompleteSeen = true;
                    return new EngineEvent { Kind = EngineEventKind.TransferComplete };
                }
                return null;
            }

            Match match = FileLineRegex.Match(line);
            if (match.Success)
            {
                long bytes;
                if (!long.TryParse(match.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture, out bytes))
                {
                    return null;
                }
                bool skipped = match.Groups[4].Value == "skipped";
                string displayName = SafeDisplayName(match.Groups[2].Value);
                if (_files.Count == 0 && !skipped && digest != null && exchange != null)
                    Receipt = "TLS 1.3 · " + exchange + " · " + DateTime.UtcNow.ToString("u") + "\nSHA-256: " + digest;
                else Receipt = null;
                digest = null;
                _files.Add(new EngineFileResult { DisplayName = displayName, Bytes = bytes, Skipped = skipped });
                return new EngineEvent
                {
                    Kind = skipped ? EngineEventKind.FileSkipped : EngineEventKind.FileSaved,
                    Text = displayName,
                    Bytes = bytes
                };
            }
            return null;
        }

        private void RecordReceipt(string receipt)
        {
            if (!ReusedSeen)
            {
                if (FirstSignedReceipt == null) FirstSignedReceipt = receipt;
                else if (PairProtocolError == null) PairProtocolError = "more than one signed receipt arrived before the reuse marker";
                SignedReceipt = receipt;
                return;
            }
            if (SecondSignedReceipt == null)
            {
                SecondSignedReceipt = receipt;
                if (receipt == FirstSignedReceipt && PairProtocolError == null)
                    PairProtocolError = "both transfers reported the same signed receipt";
            }
            else if (PairProtocolError == null)
            {
                PairProtocolError = "more than one signed receipt arrived after the reuse marker";
            }
            SignedReceipt = receipt;
        }

        private EngineEvent HandleReused(string markerReceipt)
        {
            if (ReusedSeen)
            {
                if (PairProtocolError == null) PairProtocolError = "more than one reuse marker arrived";
                return null;
            }
            if (FirstSignedReceipt == null)
                PairProtocolError = "the reuse marker arrived before the first signed receipt";
            else if (markerReceipt != FirstSignedReceipt)
                PairProtocolError = "the reuse marker does not match the first signed receipt";
            ReusedSeen = true;
            ReusedReceipt = markerReceipt;
            // Reset every transfer/progress field so only the second transfer is reported after this marker.
            SignedReceipt = null;
            SecondSignedReceipt = null;
            LastProgressDone = 0;
            LastProgressTotal = 0;
            LastPreparingDone = 0;
            LastPreparingTotal = 0;
            TransferCompleteSeen = false;
            WaitingForReceiverSeen = false;
            OfferSeen = false;
            digest = null;
            Receipt = null;
            _files.Clear();
            return new EngineEvent { Kind = EngineEventKind.Reused, Text = markerReceipt };
        }

        private static EngineEvent AddressEvent(EngineEventKind kind, string address)
        {
            if (!NumericAddressRegex.IsMatch(address)) return null;
            return new EngineEvent { Kind = kind, Text = address };
        }

        private static bool IsHexRange(string value, int minLength, int maxLength)
        {
            if (value == null || value.Length < minLength || value.Length > maxLength) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!hex) return false;
            }
            return true;
        }

        private static string SafeDisplayName(string committedPath)
        {
            string name = null;
            try
            {
                string trimmed = committedPath.TrimEnd('\\', '/');
                name = Path.GetFileName(trimmed);
            }
            catch (Exception)
            {
                name = null;
            }
            if (string.IsNullOrEmpty(name)) return "file";
            StringBuilder builder = new StringBuilder(Math.Min(name.Length, 120));
            for (int i = 0; i < name.Length && builder.Length < 120; i++)
            {
                char c = name[i];
                if (char.IsControl(c)) continue;
                builder.Append(c);
            }
            string cleaned = builder.ToString().Trim();
            if (cleaned.Length == 0) return "file";
            return cleaned;
        }
    }

    /// <summary>
    /// Curated, user-facing explanations chosen from bounded stderr keywords. Raw stderr,
    /// paths, and arbitrary engine output are never returned for display.
    /// </summary>
    public static class FriendlyErrors
    {
        public const string PinRejected = "The peer fingerprint was rejected. Enter exactly 64 hexadecimal characters for the other device's SPKI SHA-256 fingerprint.";
        public const string PeerVerificationFailed = "Secure peer verification failed. The other device did not prove the fingerprint you entered, or it is not presenting the expected identity. Check the fingerprint and try again.";
        public const string ConnectionRefused = "The receiver refused the connection. Make sure it is listening, and check the IPv4 address and port.";
        public const string ConnectionTimedOut = "The connection timed out. Check that both devices are on the same trusted LAN and that the addresses are correct.";
        public const string PortUnavailable = "That local port is already in use or cannot be bound. Choose another port and try again.";
        public const string BindFailed = "The selected local IPv4 address could not be used. Enter this PC's address on the trusted LAN, not 0.0.0.0 or another device's address.";
        public const string AccessDenied = "Windows denied access. FastShare does not change firewall rules or system settings; ask your administrator if ftx.exe is being blocked.";
        public const string PathMissing = "A selected file or folder is no longer available. Choose it again.";
        public const string DiskSpace = "The destination does not have enough free space to finish the transfer.";
        public const string IntegrityFailed = "The file could not be verified as intact. Nothing was reported as complete.";
        public const string ConnectionClosed = "The connection closed unexpectedly. Check that both devices approve the same fingerprint and remain on the trusted LAN, then try again.";
        public const string LocalIdentity = "ftx.exe could not load or create the local identity in FastShare's per-user LocalAppData folder.";

        public static string ForTransfer(string diagnosticSummary, int exitCode, OperationKind kind)
        {
            string diagnostic = (diagnosticSummary ?? string.Empty).ToLowerInvariant();

            if (Has(diagnostic, "offer declined")) return "The receiver declined the offer or could not verify the sender.";
            if (Has(diagnostic, "--require-local-ip") || Has(diagnostic, "--offline-prefix"))
                return "The required network address or route could not be verified.";
            if (Has(diagnostic, "os error 10053")) return "The local network stack aborted the connection.";
            if (Has(diagnostic, "os error 10065")) return "The selected receiver is unreachable on this network.";
            if (Has(diagnostic, "invalid --peer pin") || Has(diagnostic, "peer pin") && Has(diagnostic, "invalid"))
            {
                return PinRejected;
            }
            if (Has(diagnostic, "loading identity") || Has(diagnostic, "identity.cert") || Has(diagnostic, "identity.key"))
            {
                return LocalIdentity;
            }
            if (Has(diagnostic, "certificate") || Has(diagnostic, "fingerprint") || Has(diagnostic, "handshake") ||
                Has(diagnostic, "pairing_required") || Has(diagnostic, "not paired") || Has(diagnostic, "bad signature") ||
                Has(diagnostic, "unknown issuer"))
            {
                return PeerVerificationFailed;
            }
            if (Has(diagnostic, "connection refused") || Has(diagnostic, "actively refused") || Has(diagnostic, "os error 10061"))
            {
                return ConnectionRefused;
            }
            if (Has(diagnostic, "timed out") || Has(diagnostic, "timeout") || Has(diagnostic, "os error 10060"))
            {
                return ConnectionTimedOut;
            }
            if (Has(diagnostic, "address already in use") || Has(diagnostic, "os error 10048") ||
                Has(diagnostic, "only one usage of each socket address"))
            {
                return PortUnavailable;
            }
            if (Has(diagnostic, "access is denied") || Has(diagnostic, "permission denied") ||
                Has(diagnostic, "os error 5") || Has(diagnostic, "os error 10013") || Has(diagnostic, "forbidden"))
            {
                return AccessDenied;
            }
            if (Has(diagnostic, "cannot assign requested address") || Has(diagnostic, "os error 10049") ||
                Has(diagnostic, "binding ") || Has(diagnostic, "failed to lookup address") ||
                Has(diagnostic, "no such device"))
            {
                return BindFailed;
            }
            if (Has(diagnostic, "no such file") || Has(diagnostic, "os error 2") ||
                Has(diagnostic, "cannot find the file") || Has(diagnostic, "not found"))
            {
                return PathMissing;
            }
            if (Has(diagnostic, "no space left") || Has(diagnostic, "disk full") ||
                Has(diagnostic, "not enough space") || Has(diagnostic, "disk i/o error"))
            {
                return DiskSpace;
            }
            if (Has(diagnostic, "digest mismatch") || Has(diagnostic, "hash mismatch") ||
                Has(diagnostic, "integrity") || Has(diagnostic, "checksum") || Has(diagnostic, "verification failed"))
            {
                return IntegrityFailed;
            }
            if (Has(diagnostic, "connection reset") || Has(diagnostic, "os error 10054") ||
                Has(diagnostic, "broken pipe") || Has(diagnostic, "unexpected eof") ||
                Has(diagnostic, "early eof") || Has(diagnostic, "closed before"))
            {
                return ConnectionClosed;
            }

            string action = kind == OperationKind.Send ? "sending the file" : "receiving the file";
            return string.Format(
                CultureInfo.InvariantCulture,
                "ftx.exe exited with code {0} before {1} completed. Check the addresses, port, and fingerprint, then try again.",
                exitCode,
                action);
        }

        public static string ForIdentity(string diagnosticSummary, int exitCode)
        {
            string diagnostic = (diagnosticSummary ?? string.Empty).ToLowerInvariant();
            if (Has(diagnostic, "access is denied") || Has(diagnostic, "permission denied") ||
                Has(diagnostic, "os error 5") || Has(diagnostic, "os error 10013"))
            {
                return "ftx.exe could not access FastShare's per-user identity folder under LocalAppData. Check that folder's access and try again.";
            }
            if (Has(diagnostic, "identity") || Has(diagnostic, "certificate") || Has(diagnostic, "private key"))
            {
                return "ftx.exe could not load or create the local identity in FastShare's per-user LocalAppData folder. Try again; if it keeps failing, check that folder's access.";
            }
            return string.Format(
                CultureInfo.InvariantCulture,
                "ftx.exe could not read the local fingerprint (exit code {0}). Make sure the existing ftx.exe is available, then try again.",
                exitCode);
        }

        private static bool Has(string text, string value)
        {
            return text.IndexOf(value, StringComparison.Ordinal) >= 0;
        }
    }

    public static class EngineActions
    {
        private static string SafeFileLabel(string path, long bytes)
        {
            string name = null;
            try
            {
                string trimmed = (path ?? string.Empty).TrimEnd('\\', '/');
                name = Path.GetFileName(trimmed);
            }
            catch (Exception) { name = null; }
            if (string.IsNullOrEmpty(name)) name = "file";
            return "\"" + name + "\" (" + FormatBytes(bytes) + ")";
        }

        /// <summary>
        /// Two Direct files share one authenticated session. Success requires the strict reuse marker,
        /// two distinct signed receipts, and second-transfer completion; a verified first file is still
        /// reported honestly when the second transfer fails.
        /// </summary>
        public static OperationResult InterpretDirectPairOutcome(ProcessOutcome outcome, EngineOutputParser parser,
            string firstPath, string secondPath, long firstBytes, long secondBytes)
        {
            if (outcome == null) throw new ArgumentNullException("outcome");
            string firstLabel = SafeFileLabel(firstPath, firstBytes);
            string secondLabel = SafeFileLabel(secondPath, secondBytes);
            // A first signed receipt is emitted only after the first transfer verified; the strict
            // reuse marker is additionally required below before the pair can ever report success.
            bool firstVerified = parser != null && parser.FirstSignedReceipt != null;
            string firstLine = firstVerified
                ? "First file verified: " + firstLabel + " (receipt " + parser.FirstSignedReceipt + "). "
                : string.Empty;
            if (!outcome.Started)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Error,
                    Title = "ftx.exe could not be started",
                    Detail = "Make sure the existing ftx.exe is next to FastShare.exe, then try again."
                };
            }
            if (outcome.WasCancelled)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Warning,
                    Title = firstVerified ? "Stopped after the first file was verified" : "Cancelled",
                    Detail = firstLine + "The second file was not sent. Any partial staging data remains in your per-user FastShare journal."
                };
            }
            if (outcome.ExitCode != 0)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Error,
                    Title = firstVerified ? "First file verified; second file failed" : "Could not send the two files",
                    Detail = firstLine + "Second file not verified: " + FriendlyErrors.ForTransfer(outcome.DiagnosticSummary, outcome.ExitCode, OperationKind.Send)
                };
            }
            if (parser == null || !parser.TransferCompleteSeen)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Error,
                    Title = firstVerified ? "First file verified; second file not confirmed" : "Second file not confirmed",
                    Detail = firstLine + "ftx.exe exited without confirming that the second file completed. Nothing is reported as verified for the second file."
                };
            }
            if (!parser.PairSecondVerified)
            {
                string reason = parser.PairProtocolError;
                if (string.IsNullOrEmpty(reason))
                {
                    if (!parser.ReusedSeen) reason = "the two-file reuse marker (FTX_REUSED) was missing";
                    else if (parser.FirstSignedReceipt == null) reason = "the first signed receipt was missing";
                    else if (parser.SecondSignedReceipt == null) reason = "the second signed receipt was missing";
                    else if (parser.SecondSignedReceipt == parser.FirstSignedReceipt) reason = "both files reported the same signed receipt";
                    else reason = "two distinct signed receipts were not both confirmed";
                }
                return new OperationResult
                {
                    Kind = StatusKind.Error,
                    Title = firstVerified ? "First file verified; second file not verified" : "Could not verify both files",
                    Detail = firstLine + "The second file is not reported as verified: " + reason + "."
                };
            }
            return new OperationResult
            {
                Kind = StatusKind.Success,
                Title = "2 files sent \u2014 Verified",
                Detail = "Both files were sent over one authenticated Wi-Fi Direct connection and verified. Receiver saved " +
                    firstLabel + " and " + secondLabel + ".\nFirst receipt: " + parser.FirstSignedReceipt +
                    "\nSecond receipt: " + parser.SecondSignedReceipt +
                    (parser.Receipt == null ? string.Empty : "\n" + parser.Receipt)
            };
        }

        public static OperationResult InterpretTransferOutcome(OperationKind kind, ProcessOutcome outcome, EngineOutputParser parser)
        {
            if (outcome == null) throw new ArgumentNullException("outcome");
            bool send = kind == OperationKind.Send;
            string errorTitle = send ? "Could not send the file" : "Could not receive the file";

            if (!outcome.Started)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Error,
                    Title = "ftx.exe could not be started",
                    Detail = "Make sure the existing ftx.exe is next to FastShare.exe, then try again."
                };
            }
            if (outcome.WasCancelled)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Warning,
                    Title = "Cancelled",
                    Detail = "ftx.exe was stopped. The operation did not complete; any partial staging data remains in your per-user FastShare journal."
                };
            }
            if (outcome.ExitCode != 0)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Error,
                    Title = errorTitle,
                    Detail = FriendlyErrors.ForTransfer(outcome.DiagnosticSummary, outcome.ExitCode, kind)
                };
            }
            if (parser == null || !parser.TransferCompleteSeen)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Error,
                    Title = "Transfer not confirmed",
                    Detail = "ftx.exe exited without reporting a completed transfer. Nothing is reported as saved or sent; check the details and try again."
                };
            }

            List<string> saved = new List<string>();
            List<string> skipped = new List<string>();
            foreach (EngineFileResult file in parser.Files)
            {
                string label = string.Format(
                    CultureInfo.InvariantCulture,
                    "\"{0}\" ({1})",
                    file.DisplayName,
                    FormatBytes(file.Bytes));
                if (file.Skipped) skipped.Add(label);
                else saved.Add(label);
            }

            if (saved.Count > 0)
            {
                string detail = string.Format(
                    CultureInfo.InvariantCulture,
                    "Transfer complete and verified. {0} {1}.",
                    send ? "Receiver saved" : "Saved as",
                    saved.Count > 5 ? saved.Count + " files" : string.Join(", ", saved.ToArray()));
                if (skipped.Count > 0)
                {
                    detail += " Skipped: " + (skipped.Count > 5 ? skipped.Count + " files" : string.Join(", ", skipped.ToArray())) + ".";
                }
                return new OperationResult
                {
                    Kind = StatusKind.Success,
                    Title = saved.Count > 1 ? (send ? "Files sent — Verified" : "Files received — Verified") :
                        (send ? "File sent \u2014 Verified" : "File received \u2014 Verified"),
                    Detail = detail + (parser.Receipt == null ? "" : "\n" + parser.Receipt)
                };
            }
            if (skipped.Count > 0)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Warning,
                    Title = "Transfer finished; file skipped",
                    Detail = string.Format(
                        CultureInfo.InvariantCulture,
                        "ftx.exe reported the file as skipped ({0}). Nothing was saved under that name.",
                        string.Join(", ", skipped.ToArray()))
                };
            }
            return new OperationResult
            {
                Kind = StatusKind.Success,
                Title = send ? "File sent \u2014 Verified" : "File received \u2014 Verified",
                Detail = "Transfer complete and verified. ftx.exe confirmed that the transfer finished."
            };
        }

        public static bool TryInterpretIdentityOutcome(ProcessOutcome outcome, out string fingerprint, out string error)
        {
            fingerprint = null;
            error = null;
            if (outcome == null || !outcome.Started)
            {
                error = "ftx.exe could not be started. Make sure the existing ftx.exe is next to FastShare.exe, then try again.";
                return false;
            }
            if (outcome.WasCancelled)
            {
                error = "Reading the local fingerprint was interrupted.";
                return false;
            }
            if (outcome.ExitCode != 0)
            {
                error = FriendlyErrors.ForIdentity(outcome.DiagnosticSummary, outcome.ExitCode);
                return false;
            }

            string text = outcome.StandardOutput ?? string.Empty;
            string[] lines = text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string line in lines)
            {
                string candidate = line.Trim().ToLowerInvariant();
                if (candidate.Length == FastShareValidation.PinHexLength && FastShareValidation.IsNormalizedPin(candidate))
                {
                    fingerprint = candidate;
                    return true;
                }
            }
            error = "ftx.exe returned an unexpected response while reading the local fingerprint. Try again.";
            return false;
        }

        public static string FormatBytes(long bytes)
        {
            if (bytes < 0) return "unknown size";
            if (bytes < 1024) return bytes.ToString(CultureInfo.InvariantCulture) + " B";
            // Truthful binary size units to match TransferProgress / progress labels (MiB, GiB, ...).
            string[] units = new string[] { "KiB", "MiB", "GiB", "TiB" };
            double value = bytes;
            int unit = -1;
            while (value >= 1024 && unit < units.Length - 1)
            {
                value /= 1024.0;
                unit++;
            }
            string format = value >= 100 ? "0" : "0.0";
            return value.ToString(format, CultureInfo.InvariantCulture) + " " + units[unit];
        }
    }
}