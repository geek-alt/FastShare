using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace FastShare.Windows
{
    // One blocking transfer per worker. No UI thread callback is allowed to
    // unwind across the C ABI. An offer is declined unless explicitly accepted.
    internal sealed class NativeTransfer
    {
        private const string Library = "fastshare_engine.dll";
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int Event(int kind, IntPtr bytes, UIntPtr length);
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern int fs_transfer_v1(long id, byte[] args, UIntPtr length, Event callback);
        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        private static extern void fs_cancel(long id);

        private static long next;
        private readonly long id = Interlocked.Increment(ref next);
        private readonly TaskCompletionSource<bool> decision = new TaskCompletionSource<bool>();
        private volatile bool cancelled;
        private volatile bool awaitingDecision;
        private volatile Task<ProcessOutcome> task;
        private readonly FtxCommand command;
        internal NativeTransfer(FtxCommand value) { command = value; }

        internal static bool Available(FtxCommand value)
        {
            return Environment.Is64BitProcess && value.RequestProgress && value.Arguments.Length > 0
                && (value.Arguments[0] == "send" || value.Arguments[0] == "receive")
                && string.Equals(Path.GetFullPath(value.FileName), Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ftx.exe"), StringComparison.OrdinalIgnoreCase)
                && File.Exists(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, Library));
        }
        internal bool Decide(string line)
        {
            return awaitingDecision && decision.TrySetResult(!cancelled && line == "accept");
        }
        internal void Cancel()
        {
            cancelled = true;
            decision.TrySetResult(false);
            try { fs_cancel(id); } catch (Exception) { }
        }
        internal bool IsRunning
        {
            get
            {
                Task<ProcessOutcome> current = task;
                return current != null && !current.IsCompleted;
            }
        }
        internal bool Wait(int ms) { return task == null || task.Wait(ms); }
        internal Task<ProcessOutcome> Run(EngineOutputParser parser, Action<EngineEvent> emit)
        {
            if (task != null) throw new InvalidOperationException();
            task = Task.Run(() => {
                string diagnostic = "";
                int code = -1;
                try
                {
                    var utf8 = new UTF8Encoding(false, true);
                    foreach (string arg in command.Arguments)
                        if (arg == null || arg.IndexOf('\0') >= 0) throw new ArgumentException();
                    byte[] args = utf8.GetBytes(string.Join("\0", command.Arguments));
                    code = fs_transfer_v1(id, args, (UIntPtr)args.Length, delegate(int kind, IntPtr ptr, UIntPtr length) {
                        try
                        {
                            if (cancelled) return 0;
                            if (kind == 3) return 1;
                            if (length.ToUInt64() > 65536) return 0;
                            var bytes = new byte[(int)length.ToUInt64()];
                            Marshal.Copy(ptr, bytes, 0, bytes.Length);
                            string line = utf8.GetString(bytes);
                            if (kind == 1) { diagnostic = line; return 0; }
                            EngineEvent parsed = parser.ParseLine(line);
                            if (parsed == null || emit == null) return 0;
                            if (kind == 2 && parsed.Kind != EngineEventKind.Offer) return 0;
                            awaitingDecision = kind == 2;
                            emit(parsed);
                            return kind == 2 && decision.Task.Wait(90000) && decision.Task.Result && !cancelled ? 1 : 0;
                        }
                        catch (Exception) { return 0; }
                        finally { awaitingDecision = false; }
                    });
                }
                catch (Exception error) { diagnostic = error.Message; }
                return new ProcessOutcome { Started = true, ExitCode = code, WasCancelled = cancelled,
                    DiagnosticSummary = diagnostic, StandardOutput = "" };
            });
            return task;
        }
    }
}
