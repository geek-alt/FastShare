using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace FastShare.Windows
{
    /// <summary>
    /// Windows command-line quoting compatible with CommandLineToArgvW and the MSVC CRT,
    /// which is how Rust's std::env::args receives arguments.
    /// </summary>
    public static class WindowsArgumentEscaper
    {
        public static string Quote(string argument)
        {
            if (argument == null) throw new ArgumentNullException("argument");
            if (argument.Length == 0) return "\"\"";

            bool needsQuotes = false;
            for (int i = 0; i < argument.Length; i++)
            {
                char c = argument[i];
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f' || c == '"')
                {
                    needsQuotes = true;
                    break;
                }
            }
            if (!needsQuotes) return argument;

            StringBuilder builder = new StringBuilder(argument.Length + 8);
            builder.Append('"');
            int backslashes = 0;
            for (int i = 0; i < argument.Length; i++)
            {
                char c = argument[i];
                if (c == '\\')
                {
                    backslashes++;
                    continue;
                }
                if (c == '"')
                {
                    builder.Append('\\', backslashes * 2 + 1);
                    builder.Append('"');
                    backslashes = 0;
                    continue;
                }
                if (backslashes > 0)
                {
                    builder.Append('\\', backslashes);
                    backslashes = 0;
                }
                builder.Append(c);
            }
            if (backslashes > 0)
            {
                builder.Append('\\', backslashes * 2);
            }
            builder.Append('"');
            return builder.ToString();
        }

        public static string Join(IEnumerable<string> arguments)
        {
            if (arguments == null) throw new ArgumentNullException("arguments");
            List<string> quoted = new List<string>();
            foreach (string argument in arguments)
            {
                quoted.Add(Quote(argument));
            }
            return string.Join(" ", quoted.ToArray());
        }
    }

    /// <summary>
    /// Builds the complete, fixed-shape ftx.exe command lines. There is no free-form option input.
    /// Transfer builders never emit discovery, advertising, firewall, VPN, QUIC, or trust flags;
    /// pairing/trust removal have their own explicit builders (pair invite never emits --yes).
    /// </summary>
    public static class FtxCommandBuilder
    {
        public static FtxCommand BuildSend(TransferRequest request, EnginePaths paths, string enginePath)
        {
            if (paths == null) throw new ArgumentNullException("paths");
            RequireEnginePath(enginePath);
            TransferRequest normalized;
            string error;
            if (!FastShareValidation.TryNormalizeRequest(request, out normalized, out error))
            {
                throw new ArgumentException(error, "request");
            }
            if (normalized.Kind != OperationKind.Send)
            {
                throw new ArgumentException("Expected a send request.", "request");
            }
            if (normalized.Transport == TransportKind.Usb && normalized.Port < 1)
            {
                throw new ArgumentException("Port: A concrete loopback port allocated by adb forward is required before starting ftx.exe.", "request");
            }

            List<string> arguments = new List<string>();
            arguments.Add("send");
            arguments.Add("--connect");
            arguments.Add(normalized.PeerIp + ":" + normalized.Port.ToString(CultureInfo.InvariantCulture));
            arguments.Add("--bind");
            arguments.Add(normalized.LocalIp);
            AddOfflineGuard(arguments, normalized);
            arguments.Add("--peer");
            arguments.Add(normalized.PeerPin);
            arguments.Add("--tls");
            arguments.Add("--identity");
            arguments.Add(paths.IdentityDirectory);
            arguments.Add("--journal");
            arguments.Add(paths.SendJournal);
            if (normalized.Offline && normalized.DirectStream)
            {
                // First-class Wi-Fi Direct always uses the guarded Direct stream. A multi-file
                // selection is one normal manifest; only the explicit advanced legacy two-file
                // reuse flow emits --direct-reuse (exactly two preselected files on one session).
                if (normalized.DirectReuse)
                {
                    if (normalized.ExtraFiles == null || normalized.SendFolder || normalized.ExtraFiles.Length != 1)
                        throw new ArgumentException("Wi-Fi Direct two-file reuse requires exactly two preselected files.", "request");
                    arguments.Add("--direct-stream");
                    arguments.Add("--direct-reuse");
                }
                else
                {
                    arguments.Add("--direct-stream");
                }
            }
            if (normalized.Offline && Environment.GetEnvironmentVariable("FASTSHARE_MEASURE_SEND") == "1")
            {
                arguments.Add("--measure-route");
                arguments.Add("guarded-wifi");
                arguments.Add("--measure");
                arguments.Add(System.IO.Path.Combine(System.IO.Path.GetDirectoryName(paths.SendJournal),
                    "send-stages-" + Guid.NewGuid().ToString("N") + ".jsonl"));
            }
            if (normalized.SendFolder) arguments.Add("--folder");
            arguments.Add("--");
            arguments.Add(normalized.FilePath);
            if (normalized.ExtraFiles != null) arguments.AddRange(normalized.ExtraFiles);
            // FASTSHARE_PROGRESS=1 is attached to this child only by FtxSession.
            return new FtxCommand(enginePath, arguments.ToArray(), true);
        }

        public static FtxCommand BuildReceive(TransferRequest request, EnginePaths paths, string enginePath)
        {
            if (paths == null) throw new ArgumentNullException("paths");
            RequireEnginePath(enginePath);
            TransferRequest normalized;
            string error;
            if (!FastShareValidation.TryNormalizeRequest(request, out normalized, out error))
            {
                throw new ArgumentException(error, "request");
            }
            if (normalized.Kind != OperationKind.Receive)
            {
                throw new ArgumentException("Expected a receive request.", "request");
            }

            List<string> arguments = new List<string>();
            arguments.Add("receive");
            arguments.Add("--listen");
            arguments.Add(normalized.LocalIp + ":" + normalized.Port.ToString(CultureInfo.InvariantCulture));
            arguments.Add("--out");
            arguments.Add(normalized.DestinationDirectory);
            arguments.Add("--collision");
            arguments.Add("rename");
            if (normalized.Advertise && !normalized.Offline)
            {
                // Normal Wi-Fi LAN receive only, on explicit visibility opt-in. Offline Wi-Fi and USB never advertise.
                // Advertise with a stable friendly Windows name instead of the engine's default process-id name.
                arguments.Add("--advertise");
                arguments.Add("--name");
                arguments.Add(AdvertisedServiceName);
            }
            // Every GUI receive waits for an explicit Accept/Decline of the incoming file offer (stdin: accept).
            arguments.Add("--confirm-offer");
            AddOfflineGuard(arguments, normalized);
            if (normalized.Transport == TransportKind.Direct)
            {
                // Simple Direct receive is an offline-guarded listener that accepts only the exact
                // approved phone IP on the Direct link. No LAN, VPN, wildcard or advertisement path.
                if (!normalized.RequirePeerIp || string.IsNullOrEmpty(normalized.PeerIp))
                    throw new ArgumentException("Wi-Fi Direct receive needs the exact approved phone IPv4 address (--require-peer-ip).", "request");
                arguments.Add("--require-peer-ip");
                arguments.Add(normalized.PeerIp);
            }
            arguments.Add("--peer");
            arguments.Add(normalized.TrustedPins == null ? normalized.PeerPin : string.Join(",", normalized.TrustedPins));
            arguments.Add("--tls");
            arguments.Add("--identity");
            arguments.Add(paths.IdentityDirectory);
            arguments.Add("--journal");
            arguments.Add(paths.ReceiveJournal);
            // FASTSHARE_PROGRESS=1 is attached to this child only by FtxSession.
            return new FtxCommand(enginePath, arguments.ToArray(), true);
        }

        public static FtxCommand BuildIdentity(EnginePaths paths, string enginePath)
        {
            if (paths == null) throw new ArgumentNullException("paths");
            RequireEnginePath(enginePath);
            return new FtxCommand(enginePath, new string[]
            {
                "identity",
                "--identity",
                paths.IdentityDirectory
            });
        }

        /// <summary>Stable Windows mDNS service name used only when an explicit receive opts into --advertise.</summary>
        public const string AdvertisedServiceName = "FastShare-PC";
        public const string NearbyDiscoveryTimeoutSeconds = "6";

        /// <summary>
        /// Explicit bounded nearby discovery scoped to one concrete private Wi-Fi IPv4 address
        /// (no browsing of unrelated virtual/VPN interfaces). Never runs automatically.
        /// </summary>
        public static FtxCommand BuildDiscoverNearby(string enginePath, string bindIp)
        {
            RequireEnginePath(enginePath);
            string normalized;
            string error;
            if (!FastShareValidation.TryNormalizeIPv4(bindIp, out normalized, out error) || !FastShareValidation.IsPrivateIPv4(normalized))
            {
                throw new ArgumentException("Local IPv4: A concrete private Wi-Fi IPv4 address is required for nearby discovery.", "bindIp");
            }
            return new FtxCommand(enginePath, new string[] { "discover", "--nearby", "--bind", normalized, "--timeout", NearbyDiscoveryTimeoutSeconds });
        }

        /// <summary>Legacy overload kept only so old callers fail clearly instead of browsing all interfaces.</summary>
        public static FtxCommand BuildDiscoverNearby(string enginePath)
        {
            RequireEnginePath(enginePath);
            throw new ArgumentException("Local IPv4: A concrete private Wi-Fi IPv4 address is required for nearby discovery.", "bindIp");
        }

        /// <summary>
        /// Starts a short-lived pairing invitation for one phone on the chosen local IPv4 address.
        /// The SAS is always confirmed interactively: --yes is never emitted.
        /// </summary>
        public static FtxCommand BuildPairInvite(string localIp, EnginePaths paths, string enginePath)
        {
            if (paths == null) throw new ArgumentNullException("paths");
            RequireEnginePath(enginePath);
            string normalizedIp;
            string error;
            if (!FastShareValidation.TryNormalizeIPv4(localIp, out normalizedIp, out error))
            {
                throw new ArgumentException("Local IPv4: " + error, "localIp");
            }
            return new FtxCommand(enginePath, new string[]
            {
                "pair",
                "invite",
                "--bind",
                normalizedIp + ":0",
                "--host",
                normalizedIp,
                "--identity",
                paths.IdentityDirectory,
                "--trust",
                paths.TrustStore
            });
        }

        /// <summary>
        /// Removes exactly one peer fingerprint from the app's own ftx trust store.
        /// </summary>
        public static FtxCommand BuildTrustRemove(string peerPin, EnginePaths paths, string enginePath)
        {
            if (paths == null) throw new ArgumentNullException("paths");
            RequireEnginePath(enginePath);
            string normalizedPin;
            string error;
            if (!FastShareValidation.TryNormalizePin(peerPin, out normalizedPin, out error))
            {
                throw new ArgumentException("Peer fingerprint: " + error, "peerPin");
            }
            return new FtxCommand(enginePath, new string[]
            {
                "trust",
                "remove",
                normalizedPin,
                "--trust",
                paths.TrustStore
            });
        }

        /// <summary>
        /// Explicit Offline Wi-Fi only: mandatory strict engine guard. Normal LAN and USB commands never emit these.
        /// </summary>
        private static void AddOfflineGuard(List<string> arguments, TransferRequest normalized)
        {
            if (!normalized.Offline) return;
            arguments.Add("--require-local-ip");
            arguments.Add(normalized.LocalIp);
            arguments.Add("--offline-prefix");
            arguments.Add(normalized.OfflinePrefix.ToString(CultureInfo.InvariantCulture));
        }

        private static void RequireEnginePath(string enginePath)
        {
            if (string.IsNullOrWhiteSpace(enginePath) || !FastShareValidation.IsFullyQualifiedWindowsPath(enginePath))
            {
                throw new ArgumentException("The path to ftx.exe must be an absolute Windows path.", "enginePath");
            }
        }
    }
}
