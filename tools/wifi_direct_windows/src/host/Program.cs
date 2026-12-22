using System;
using System.IO;
using System.Text;
using System.Threading;
using FastShare.WiFiDirect.Windows;
using FastShare.WiFiDirect.Windows.Passive;

namespace FastShare.WiFiDirect.Windows.Host
{
    internal static class Program
    {
        /// <summary>
        /// Standard executable entry point (bin/DirectBridge.exe). Startup performs no
        /// authorization and no radio/startup action. It waits for private stdin
        /// commands; EOF tears down any owned session and exits silently.
        /// Optional trusted process-level settings supplied by the operator/supervisor:
        ///   --foreground-pid PID --foreground-app-path PATH
        ///   --verify-association
        ///   --prepare-timeout-ms N
        /// They are never taken from protocol requests or guessed at runtime.
        /// </summary>
        private static int Main(string[] args)
        {
            NativeWindowsAssociationProvider association = null;
            WindowsDirectMembershipProbe membershipProbe = null;
            WarmTcpBaseline warmTcp = null;
            try
            {
                if (Environment.OSVersion.Platform != PlatformID.Win32NT) return 1;
                bool verifyAssociation = false;
                bool warmTcp30 = false;
                string foregroundPidText = null;
                string foregroundPath = null;
                long prepareTimeoutMs = 0;
                for (int i = 0; args != null && i < args.Length; i++)
                {
                    string arg = args[i];
                    if (arg == "--verify-association" && !verifyAssociation)
                    {
                        verifyAssociation = true;
                        continue;
                    }
                    if (arg == "--warm-tcp-30" && !warmTcp30)
                    {
                        warmTcp30 = true;
                        continue;
                    }
                    if (arg == "--foreground-pid" && foregroundPidText == null && i + 1 < args.Length)
                    {
                        foregroundPidText = args[++i];
                        continue;
                    }
                    if (arg == "--foreground-app-path" && foregroundPath == null && i + 1 < args.Length)
                    {
                        foregroundPath = args[++i];
                        continue;
                    }
                    if (arg == "--prepare-timeout-ms" && prepareTimeoutMs == 0 && i + 1 < args.Length)
                    {
                        if (!long.TryParse(args[++i], out prepareTimeoutMs)
                            || prepareTimeoutMs < 1000 || prepareTimeoutMs > 30000)
                            return 1;
                        continue;
                    }
                    return 1;
                }
                if ((foregroundPidText == null) != (foregroundPath == null)) return 1;

                PassiveForegroundSelection foregroundSelection = null;
                if (foregroundPidText != null)
                {
                    uint foregroundPid;
                    if (!uint.TryParse(foregroundPidText, out foregroundPid)
                        || !PassiveForegroundSelection.TryCreateExplicit(foregroundPid, foregroundPath, out foregroundSelection))
                        return 1;
                }
                // Opt-in 30-second TCP baseline is permitted only for the
                // association-verified host bound to the exact foreground selection.
                if (warmTcp30 && (!verifyAssociation || foregroundSelection == null)) return 1;

                Func<IPassiveSignalSource> sourceFactory;
                if (warmTcp30)
                {
                    // Prewarm immediately at process start (before metadata probing or
                    // reading stdin) with 120 x 250 ms intersection tracking, then keep
                    // checking the frozen controls until the guardian takes ownership.
                    NativeWindowsPassiveSource warmSource = new NativeWindowsPassiveSource(foregroundSelection);
                    warmTcp = new WarmTcpBaseline(warmSource);
                    warmTcp.Start();
                    if (!warmTcp.WaitForFreeze())
                    {
                        warmTcp.Shutdown();
                        warmTcp = null;
                        return 1;
                    }
                    WarmTcpBaseline baseline = warmTcp;
                    sourceFactory = () => baseline.TakeForGuardian();
                }
                else
                {
                    // A short read-only idle warm-up selects only TCP connections that
                    // remain present across every observation. A final discarded capture
                    // absorbs cold JIT/native initialization before the first monitored
                    // sample. The source keeps its WLAN handle and selected TCP controls.
                    sourceFactory = delegate
                    {
                        NativeWindowsPassiveSource source = new NativeWindowsPassiveSource(foregroundSelection);
                        try
                        {
                            // Any warm-up read/freeze/empty-control failure is fatal for
                            // this source; never fall back to capturing a fresh baseline
                            // on the first monitored sample.
                            if (!source.WarmupPersistentControls(8, null))
                                throw new InvalidOperationException("tcp_control_warmup_failed");
                            try { source.Capture(); } catch { }
                            return source;
                        }
                        catch
                        {
                            try { source.Dispose(); } catch { }
                            throw;
                        }
                    };
                }

                // Metadata-only pairing API probe; no enumeration, object construction,
                // pairing or radio action is performed at startup.
                PairingApiMetadata pairing = WinRtPairingApiMetadata.ProbeMetadataOnly();
                IHostClock clock = new WindowsHostClock();
                IWiFiDirectBackend backend = new WinRTWiFiDirectBackend();
                ITopologyProbe topology = new WindowsTopologyProbe();
                membershipProbe = new WindowsDirectMembershipProbe();
                if (verifyAssociation) association = new NativeWindowsAssociationProvider();
                HostOptions options = new HostOptions
                {
                    PassiveAssociationProvider = association,
                    DirectMembershipProbe = membershipProbe,
                    // Lazy factory: no watcher is created at startup/idle; the
                    // engine invokes it only after explicit prepare authorization
                    // and exact paired-peer validation, before radio start.
                    DirectPeerWatcherFactory = () => new WindowsDirectPeerWatcher()
                };
                if (prepareTimeoutMs != 0) options.PrepareTimeoutMs = prepareTimeoutMs;

                DirectBridgeEngine engine = new DirectBridgeEngine(backend, clock, topology, pairing,
                    options, sourceFactory, association);

                using (Stream stdin = Console.OpenStandardInput())
                using (Stream stdout = Console.OpenStandardOutput())
                using (StreamReader reader = new StreamReader(stdin, new UTF8Encoding(false), false, 4096, false))
                using (StreamWriter writer = new StreamWriter(stdout, new UTF8Encoding(false), 4096, false) { AutoFlush = false })
                {
                    if (warmTcp30)
                    {
                        byte[] ready = Encoding.ASCII.GetBytes("tcp-ready\n");
                        stdout.Write(ready, 0, ready.Length);
                        stdout.Flush();
                    }
                    DirectBridgeHostLoop.Run(reader, writer, engine);
                }
                return 0;
            }
            catch
            {
                // Never write diagnostics or identifiers to stdout.
                return 1;
            }
            finally
            {
                if (warmTcp != null)
                {
                    try { warmTcp.Shutdown(); } catch { }
                }
                if (association != null)
                {
                    try { association.Dispose(); } catch { }
                }
                if (membershipProbe != null)
                {
                    try { membershipProbe.Dispose(); } catch { }
                }
            }
        }

        /// <summary>
        /// Owns the opt-in 30-second TCP baseline. One background thread performs
        /// the 120 x 250 ms persistent-control intersection, freezes the survivors,
        /// and immediately keeps checking those exact frozen controls with no
        /// sleeping gap until the guardian takes ownership. Loss is latched; the
        /// baseline is never reselected and a lost source is never handed off.
        /// </summary>
        private sealed class WarmTcpBaseline
        {
            private readonly NativeWindowsPassiveSource _source;
            private readonly object _gate = new object();
            private readonly ManualResetEventSlim _freezeCompleted = new ManualResetEventSlim(false);
            private readonly ManualResetEventSlim _checkerDone = new ManualResetEventSlim(false);
            private Thread _thread;
            private bool _warmupFailed;
            private bool _frozen;
            private bool _failed;
            private bool _handedOff;
            private bool _ownershipTransferred;
            private bool _stop;

            public WarmTcpBaseline(NativeWindowsPassiveSource source)
            {
                if (source == null) throw new ArgumentNullException("source");
                _source = source;
            }

            public void Start()
            {
                Thread thread = new Thread(Run)
                {
                    IsBackground = true,
                    Name = "fastshare-tcp-warm-30"
                };
                _thread = thread;
                thread.Start();
            }

            public bool WaitForFreeze()
            {
                _freezeCompleted.Wait();
                lock (_gate)
                {
                    return _frozen && !_warmupFailed;
                }
            }

            private void Run()
            {
                try
                {
                    bool warm;
                    try { warm = _source.WarmupPersistentControls(120, null); }
                    catch { warm = false; }
                    if (!warm)
                    {
                        lock (_gate) _warmupFailed = true;
                        _freezeCompleted.Set();
                        return;
                    }
                    lock (_gate)
                    {
                        if (_stop)
                        {
                            _warmupFailed = true;
                            _freezeCompleted.Set();
                            return;
                        }
                        _frozen = true;
                    }
                    _freezeCompleted.Set();
                    // Continue checking the frozen controls on this same thread until
                    // the guardian claims the source; there is no idle gap while waiting.
                    while (true)
                    {
                        lock (_gate)
                        {
                            if (_handedOff || _stop) return;
                        }
                        bool? controls;
                        try { controls = _source.CaptureTcp(); }
                        catch { controls = null; }
                        lock (_gate)
                        {
                            if (_stop) return;
                            if (controls != true)
                            {
                                _failed = true;
                                return;
                            }
                            if (_handedOff) return;
                        }
                        Thread.Sleep(50);
                    }
                }
                finally
                {
                    _checkerDone.Set();
                }
            }

            public IPassiveSignalSource TakeForGuardian()
            {
                Thread thread;
                lock (_gate)
                {
                    if (_warmupFailed || !_frozen) throw new InvalidOperationException("tcp_warmup_not_ready");
                    if (_failed) throw new InvalidOperationException("tcp_control_lost");
                    if (_stop) throw new InvalidOperationException("tcp_warmup_stopped");
                    if (_handedOff || _ownershipTransferred) throw new InvalidOperationException("tcp_baseline_consumed");
                    _handedOff = true;
                    thread = _thread;
                }
                // Let the checker finish any in-flight observation before the
                // guardian's monitor starts sampling the same source.
                if (thread != null && thread != Thread.CurrentThread)
                {
                    if (!_checkerDone.Wait(1000))
                    {
                        lock (_gate) _failed = true;
                        throw new InvalidOperationException("tcp_control_check_stalled");
                    }
                }
                lock (_gate)
                {
                    if (_failed) throw new InvalidOperationException("tcp_control_lost");
                    if (_stop) throw new InvalidOperationException("tcp_warmup_stopped");
                    _ownershipTransferred = true;
                    return _source;
                }
            }

            public void Shutdown()
            {
                Thread thread;
                lock (_gate)
                {
                    _stop = true;
                    thread = _thread;
                }
                if (thread != null && thread != Thread.CurrentThread && thread.IsAlive)
                {
                    try { thread.Join(1000); } catch { }
                }
                bool dispose;
                lock (_gate) dispose = !_ownershipTransferred;
                if (dispose && (thread == null || !thread.IsAlive))
                {
                    try { _source.Dispose(); } catch { }
                }
            }
        }
    }
}
