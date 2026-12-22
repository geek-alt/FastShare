using System;
using System.IO;
using System.Text;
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
            try
            {
                if (Environment.OSVersion.Platform != PlatformID.Win32NT) return 1;
                bool verifyAssociation = false;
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

                // A short read-only idle warm-up selects only TCP connections that
                // remain present across every observation. A final discarded capture
                // absorbs cold JIT/native initialization before the first monitored
                // sample. The source keeps its WLAN handle and selected TCP controls.
                Func<IPassiveSignalSource> sourceFactory = delegate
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
                DirectBridgeEngine engine = new DirectBridgeEngine(backend, clock, topology, pairing,
                    options, sourceFactory, association);

                using (Stream stdin = Console.OpenStandardInput())
                using (Stream stdout = Console.OpenStandardOutput())
                using (StreamReader reader = new StreamReader(stdin, new UTF8Encoding(false), false, 4096, false))
                using (StreamWriter writer = new StreamWriter(stdout, new UTF8Encoding(false), 4096, false) { AutoFlush = false })
                {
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
    }
}
