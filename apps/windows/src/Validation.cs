using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace FastShare.Windows
{
    /// <summary>
    /// Strict, display-independent validation for everything FastShare passes to ftx.exe.
    /// Normalized values are the only values accepted by the command builder.
    /// </summary>
    public static class FastShareValidation
    {
        public const int PinHexLength = 64;

        public static bool TryNormalizeIPv4(string input, out string normalized, out string error)
        {
            normalized = null;
            error = null;
            if (input == null)
            {
                error = "Enter a numeric IPv4 address, for example 192.168.1.20.";
                return false;
            }

            string value = input.Trim();
            if (value.Length == 0)
            {
                error = "Enter a numeric IPv4 address, for example 192.168.1.20.";
                return false;
            }

            string[] parts = value.Split('.');
            if (parts.Length != 4)
            {
                error = "Enter a numeric IPv4 address with four decimal octets; hostnames and port numbers are not accepted.";
                return false;
            }

            int[] octets = new int[4];
            for (int i = 0; i < 4; i++)
            {
                string part = parts[i];
                if (part.Length == 0 || part.Length > 3)
                {
                    error = "Each IPv4 octet must contain one to three decimal digits.";
                    return false;
                }
                if (part.Length > 1 && part[0] == '0')
                {
                    error = "Use plain decimal IPv4 octets without leading zeros.";
                    return false;
                }
                for (int j = 0; j < part.Length; j++)
                {
                    char c = part[j];
                    if (c < '0' || c > '9')
                    {
                        error = "The IPv4 address may contain only decimal digits and dots.";
                        return false;
                    }
                }
                int octet = int.Parse(part, NumberStyles.None, CultureInfo.InvariantCulture);
                if (octet > 255)
                {
                    error = "Each IPv4 octet must be between 0 and 255.";
                    return false;
                }
                octets[i] = octet;
            }

            if (octets[0] == 0)
            {
                error = "0.0.0.0 and other 0.x addresses are not concrete destinations; enter an explicit unicast IPv4 address.";
                return false;
            }
            if (octets[0] >= 224)
            {
                error = "Multicast, reserved, and broadcast IPv4 addresses are not accepted.";
                return false;
            }

            normalized = string.Join(".", new string[]
            {
                octets[0].ToString(CultureInfo.InvariantCulture),
                octets[1].ToString(CultureInfo.InvariantCulture),
                octets[2].ToString(CultureInfo.InvariantCulture),
                octets[3].ToString(CultureInfo.InvariantCulture)
            });
            return true;
        }

        public static bool TryParsePort(string input, out int port, out string error)
        {
            port = 0;
            error = null;
            if (input == null)
            {
                error = "Enter a port from 1 to 65535.";
                return false;
            }
            string value = input.Trim();
            if (value.Length == 0)
            {
                error = "Enter a port from 1 to 65535.";
                return false;
            }
            if (value.Length > 5)
            {
                error = "Port must be a whole number from 1 to 65535.";
                return false;
            }
            for (int i = 0; i < value.Length; i++)
            {
                if (value[i] < '0' || value[i] > '9')
                {
                    error = "Port must contain decimal digits only.";
                    return false;
                }
            }
            int parsed;
            if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed) || parsed < 1 || parsed > 65535)
            {
                error = "Port must be a whole number from 1 to 65535.";
                return false;
            }
            port = parsed;
            return true;
        }

        public static bool TryNormalizePin(string input, out string normalized, out string error)
        {
            normalized = null;
            error = null;
            if (string.IsNullOrEmpty(input))
            {
                error = "Enter the other device's 64-character SPKI SHA-256 fingerprint.";
                return false;
            }

            StringBuilder builder = new StringBuilder(PinHexLength);
            for (int i = 0; i < input.Length; i++)
            {
                char c = input[i];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ':' || c == '-')
                {
                    continue;
                }
                int value = HexValue(c);
                if (value < 0)
                {
                    error = "The fingerprint may contain only hexadecimal characters (0-9 and a-f), optionally grouped with spaces, colons, hyphens, or line breaks.";
                    return false;
                }
                if (builder.Length >= PinHexLength)
                {
                    error = "The fingerprint must be exactly 64 hexadecimal characters.";
                    return false;
                }
                builder.Append("0123456789abcdef"[value]);
            }

            if (builder.Length != PinHexLength)
            {
                error = string.Format(
                    CultureInfo.InvariantCulture,
                    "The fingerprint must be exactly 64 hexadecimal characters (currently {0}).",
                    builder.Length);
                return false;
            }

            normalized = builder.ToString();
            return true;
        }

        /// <summary>
        /// Strict normalization for the explicit Paste action: only spaces, tabs, and
        /// line breaks are ignored; everything else must be ASCII hex and total exactly 64.
        /// Colons, hyphens, labels, zero-width characters, and other formats are rejected.
        /// </summary>
        public static bool TryNormalizePastedPin(string input, out string normalized, out string error)
        {
            normalized = null;
            error = null;
            if (string.IsNullOrEmpty(input))
            {
                error = "Clipboard text is empty. Copy a 64-character fingerprint and choose Paste.";
                return false;
            }

            StringBuilder builder = new StringBuilder(PinHexLength);
            for (int i = 0; i < input.Length; i++)
            {
                char c = input[i];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
                {
                    continue;
                }
                int value = HexValue(c);
                if (value < 0)
                {
                    error = "Clipboard text is not a fingerprint. Paste exactly 64 hexadecimal characters; only spaces and line breaks are ignored.";
                    return false;
                }
                if (builder.Length >= PinHexLength)
                {
                    error = "Clipboard text is not a fingerprint. It contains more than 64 hexadecimal characters.";
                    return false;
                }
                builder.Append("0123456789abcdef"[value]);
            }

            if (builder.Length != PinHexLength)
            {
                error = "Clipboard text is not a fingerprint. It must contain exactly 64 hexadecimal characters after spaces and line breaks are ignored.";
                return false;
            }

            normalized = builder.ToString();
            return true;
        }

        public static string FormatPin(string normalizedPin)
        {
            if (!IsNormalizedPin(normalizedPin))
            {
                throw new ArgumentException("Expected a normalized 64-character hexadecimal fingerprint.", "normalizedPin");
            }
            string[] groups = new string[PinHexLength / 8];
            for (int i = 0; i < groups.Length; i++)
            {
                groups[i] = normalizedPin.Substring(i * 8, 8);
            }
            return string.Join(" ", groups);
        }

        /// <summary>
        /// Formats the normalized value as two selectable rows of 32 hex characters
        /// (four groups of eight per row). Copy actions use the unspaced normalized value.
        /// </summary>
        public static string FormatPinRows(string normalizedPin)
        {
            if (!IsNormalizedPin(normalizedPin))
            {
                throw new ArgumentException("Expected a normalized 64-character hexadecimal fingerprint.", "normalizedPin");
            }
            string[] groups = new string[PinHexLength / 8];
            for (int i = 0; i < groups.Length; i++)
            {
                groups[i] = normalizedPin.Substring(i * 8, 8);
            }
            return string.Join(" ", groups, 0, 4) + "\n" + string.Join(" ", groups, 4, 4);
        }

        public static bool IsNormalizedPin(string value)
        {
            if (value == null || value.Length != PinHexLength) return false;
            for (int i = 0; i < value.Length; i++)
            {
                if (HexValue(value[i]) < 0) return false;
            }
            return true;
        }

        public static bool IsFullyQualifiedWindowsPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            if (path.IndexOf('\0') >= 0) return false;
            if (path.Length >= 3 && IsAsciiLetter(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/'))
            {
                return true;
            }
            if (path.Length >= 2 && path[0] == '\\' && path[1] == '\\')
            {
                return true;
            }
            return false;
        }

        public static bool TryValidateSendFile(string path, out string fullPath, out string error)
        {
            fullPath = null;
            error = null;
            if (string.IsNullOrWhiteSpace(path))
            {
                error = "Choose a file to send.";
                return false;
            }
            if (!IsFullyQualifiedWindowsPath(path))
            {
                error = "Choose the file with the file picker so that a full Windows path is used.";
                return false;
            }
            if (path.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
            {
                error = "The selected file path contains characters Windows does not allow.";
                return false;
            }
            try
            {
                if (!File.Exists(path))
                {
                    error = "The selected file no longer exists. Choose it again.";
                    return false;
                }
                FileAttributes attributes = File.GetAttributes(path);
                if ((attributes & FileAttributes.Directory) != 0)
                {
                    error = "Choose a regular file, not a folder.";
                    return false;
                }
            }
            catch (Exception exception)
            {
                if (!(exception is IOException) && !(exception is UnauthorizedAccessException) &&
                    !(exception is ArgumentException) && !(exception is NotSupportedException) &&
                    !(exception is System.Security.SecurityException))
                {
                    throw;
                }
                error = "The selected file cannot be accessed. Choose it again.";
                return false;
            }
            fullPath = path;
            return true;
        }

        public static bool TryValidateDestinationFolder(string path, out string fullPath, out string error)
        {
            fullPath = null;
            error = null;
            if (string.IsNullOrWhiteSpace(path))
            {
                error = "Choose a folder for received files.";
                return false;
            }
            if (!IsFullyQualifiedWindowsPath(path))
            {
                error = "Choose the folder with the folder picker so that a full Windows path is used.";
                return false;
            }
            if (path.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
            {
                error = "The selected folder path contains characters Windows does not allow.";
                return false;
            }
            try
            {
                if (!Directory.Exists(path))
                {
                    error = "The selected folder no longer exists. Choose it again.";
                    return false;
                }
            }
            catch (Exception exception)
            {
                if (!(exception is IOException) && !(exception is UnauthorizedAccessException) &&
                    !(exception is ArgumentException) && !(exception is NotSupportedException) &&
                    !(exception is System.Security.SecurityException))
                {
                    throw;
                }
                error = "The selected folder cannot be accessed. Choose it again.";
                return false;
            }
            fullPath = path;
            return true;
        }

        /// <summary>
        /// Validates a request and returns a copy containing only normalized values.
        /// Wi-Fi requests use explicit LAN addresses. USB requests are forced to concrete
        /// loopback (127.0.0.1) with TLS and the known pin; callers cannot supply another address.
        /// </summary>
        public static bool TryNormalizeRequest(TransferRequest input, out TransferRequest normalized, out string error)
        {
            normalized = null;
            error = null;
            if (input == null)
            {
                error = "No operation was specified.";
                return false;
            }
            if (input.Kind != OperationKind.Send && input.Kind != OperationKind.Receive)
            {
                error = "Unknown operation.";
                return false;
            }
            bool direct = input.Transport == TransportKind.Direct;
            if (input.Transport != TransportKind.Wifi && input.Transport != TransportKind.Usb && !direct)
            {
                error = "Unknown connection type.";
                return false;
            }
            if (input.Offline && input.Transport == TransportKind.Usb)
            {
                // Offline mode is Wi-Fi only; reject before USB port fields are considered.
                error = "Offline Wi-Fi: Offline mode is only available over Wi-Fi or Wi-Fi Direct, never USB.";
                return false;
            }

            string pin;
            string pinError;
            if (!TryNormalizePin(input.PeerPin, out pin, out pinError))
            {
                error = "Peer fingerprint: " + pinError;
                return false;
            }

            bool send = input.Kind == OperationKind.Send;
            TransferRequest result = new TransferRequest
            {
                Kind = input.Kind,
                Transport = input.Transport,
                PeerPin = pin
            };
            if (input.Offline || direct)
            {
                if (input.OfflinePrefix < 8 || input.OfflinePrefix > 30)
                {
                    error = (direct ? "Wi-Fi Direct prefix: The Direct subnet prefix must be from 8 to 30." : "Offline prefix: The offline Wi-Fi subnet prefix must be from 8 to 30.");
                    return false;
                }
                result.Offline = true;
                result.OfflinePrefix = input.OfflinePrefix;
                // First-class Direct always uses the guarded Direct stream (rolling ACKs/OS buffers) for both roles.
                result.DirectStream = direct || (send && input.DirectStream);
                result.DirectReuse = send && input.DirectReuse;
                result.RequirePeerIp = direct && !send;
            }
            else
            {
                result.Offline = false;
                result.OfflinePrefix = 0;
            }

            if (input.Transport == TransportKind.Wifi || direct)
            {
                if (direct)
                {
                    if (input.Port != DirectSend.Port)
                    {
                        error = "Port: Wi-Fi Direct always uses port " + DirectSend.Port.ToString(CultureInfo.InvariantCulture) + ".";
                        return false;
                    }
                }
                else if (input.Port < 1 || input.Port > 65535)
                {
                    error = "Port: Port must be a whole number from 1 to 65535.";
                    return false;
                }
                string localIp;
                string localError;
                if (!TryNormalizeIPv4(input.LocalIp, out localIp, out localError))
                {
                    error = "Local IPv4: " + localError;
                    return false;
                }
                result.Port = input.Port;
                result.LocalIp = localIp;
                if (result.Offline && !IsPrivateIPv4(localIp))
                {
                    error = direct
                        ? "Local IPv4: Wi-Fi Direct needs the private IPv4 address assigned when this PC joins the phone's Direct group."
                        : "Local IPv4: Offline Wi-Fi needs a private Wi-Fi IPv4 address on the phone's network.";
                    return false;
                }

                if (send)
                {
                    string peerIp;
                    string peerError;
                    if (!TryNormalizeIPv4(input.PeerIp, out peerIp, out peerError))
                    {
                        error = "Receiver IPv4: " + peerError;
                        return false;
                    }
                    result.PeerIp = peerIp;
                    if (direct)
                    {
                        if (!IsPrivateIPv4(peerIp))
                        {
                            error = "Receiver IPv4: Wi-Fi Direct needs the phone's private IPv4 address in the Direct group.";
                            return false;
                        }
                        if (string.Equals(peerIp, result.LocalIp, StringComparison.Ordinal))
                        {
                            error = "Receiver IPv4: The phone's Wi-Fi Direct address must be different from this PC's address.";
                            return false;
                        }
                    }
                    if (result.Offline && !IsInSubnet(peerIp, result.LocalIp, result.OfflinePrefix))
                    {
                        error = direct
                            ? "Receiver IPv4: The phone address is outside this PC\u2019s Wi-Fi Direct subnet (/" + result.OfflinePrefix.ToString(CultureInfo.InvariantCulture) + ")."
                            : "Receiver IPv4: The phone address is outside this PC\u2019s offline Wi-Fi subnet (/" + result.OfflinePrefix.ToString(CultureInfo.InvariantCulture) + "). Use Find nearby or Pair phone on this network.";
                        return false;
                    }
                }
                else if (direct)
                {
                    string peerIp;
                    string peerError;
                    if (!TryNormalizeIPv4(input.PeerIp, out peerIp, out peerError))
                    {
                        error = "Sender IPv4: " + peerError;
                        return false;
                    }
                    if (!IsPrivateIPv4(peerIp))
                    {
                        error = "Sender IPv4: Wi-Fi Direct needs the phone's private IPv4 address in the Direct group.";
                        return false;
                    }
                    if (string.Equals(peerIp, result.LocalIp, StringComparison.Ordinal))
                    {
                        error = "Sender IPv4: The phone's Wi-Fi Direct address must be different from this PC's address.";
                        return false;
                    }
                    if (!IsInSubnet(peerIp, result.LocalIp, result.OfflinePrefix))
                    {
                        error = "Sender IPv4: The phone address is outside this PC\u2019s Wi-Fi Direct subnet (/" + result.OfflinePrefix.ToString(CultureInfo.InvariantCulture) + ").";
                        return false;
                    }
                    result.PeerIp = peerIp;
                }
            }
            else
            {
                if (input.PhonePort < 1 || input.PhonePort > 65535)
                {
                    error = "Phone port: Phone port must be a whole number from 1 to 65535.";
                    return false;
                }
                result.PhonePort = input.PhonePort;
                // USB is always loopback-only. Any caller-supplied LAN address is ignored.
                result.LocalIp = "127.0.0.1";
                result.PeerIp = "127.0.0.1";
                if (send)
                {
                    // The PC-side port is allocated by "adb -d forward --no-rebind tcp:0 ..." at run time.
                    // Zero means "not allocated yet" and is replaced before ftx.exe is started.
                    if (input.Port != 0 && (input.Port < 1 || input.Port > 65535))
                    {
                        error = "Port: Port must be a whole number from 1 to 65535.";
                        return false;
                    }
                    result.Port = input.Port;
                }
                else
                {
                    if (input.Port < 1 || input.Port > 65535)
                    {
                        error = "Port: Port must be a whole number from 1 to 65535.";
                        return false;
                    }
                    result.Port = input.Port;
                }
            }

            // LAN visibility is a receive-only, Wi-Fi-LAN-only choice. USB, Offline Wi-Fi and Wi-Fi Direct never advertise.
            result.Advertise = !send && input.Transport == TransportKind.Wifi && input.Advertise && !result.Offline;
            if (input.TrustedPins != null) {
                if (!result.Advertise || input.TrustedPins.Length < 1 || input.TrustedPins.Length > 256)
                { error = "Choose trusted devices for nearby receive."; return false; }
                foreach (string p in input.TrustedPins)
                    if (!IsNormalizedPin(p)) { error = "Invalid trusted device key."; return false; }
                result.TrustedPins = (string[])input.TrustedPins.Clone();
            }

            if (send)
            {
                string filePath;
                string fileError;
                if (input.SendFolder)
                {
                    error = "Choose a local folder below the drive root, without symbolic links.";
                    if (input.ExtraFiles != null || !IsFullyQualifiedWindowsPath(input.FilePath) ||
                        input.FilePath.StartsWith(@"\\", StringComparison.Ordinal) || !Directory.Exists(input.FilePath))
                        return false;
                    try
                    {
                        var dir = new DirectoryInfo(input.FilePath);
                        if (dir.Parent == null || new DriveInfo(dir.Root.FullName).DriveType == DriveType.Network) return false;
                        for (var p = dir; p != null; p = p.Parent)
                            if ((p.Attributes & FileAttributes.ReparsePoint) != 0) return false;
                        filePath = dir.FullName;
                    }
                    catch (Exception) { return false; }
                    result.SendFolder = true;
                    error = null;
                }
                else if (!TryValidateSendFile(input.FilePath, out filePath, out fileError))
                {
                    error = "File: " + fileError;
                    return false;
                }
                result.FilePath = filePath;
                if (input.ExtraFiles != null)
                {
                    var all = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { Path.GetFileName(filePath) };
                    int length = filePath.Length + 4;
                    if (input.ExtraFiles.Length == 0 || input.ExtraFiles.Length >= 10000)
                    { error = "Select between 2 and 10,000 files."; return false; }
                    result.ExtraFiles = new string[input.ExtraFiles.Length];
                    for (int i = 0; i < input.ExtraFiles.Length; i++)
                    {
                        string path;
                        if (!TryValidateDroppedLocalFile(input.ExtraFiles[i], out path, out error)) return false;
                        length += path.Length + 4;
                        if (!all.Add(Path.GetFileName(path)) || length > 28000)
                        { error = "Duplicate names or too many paths. Choose a folder or select ZIP instead."; return false; }
                        result.ExtraFiles[i] = path;
                    }
                }
            }
            else
            {
                string folder;
                string folderError;
                if (!TryValidateDestinationFolder(input.DestinationDirectory, out folder, out folderError))
                {
                    error = "Save folder: " + folderError;
                    return false;
                }
                result.DestinationDirectory = folder;
            }

            normalized = result;
            return true;
        }

        public static ConfirmationSummary BuildConfirmation(TransferRequest normalized)
        {
            if (normalized == null) throw new ArgumentNullException("normalized");
            if (!IsNormalizedPin(normalized.PeerPin))
            {
                throw new ArgumentException("The request must be normalized before review.", "normalized");
            }
            bool send = normalized.Kind == OperationKind.Send;
            bool usb = normalized.Transport == TransportKind.Usb;
            bool directMode = normalized.Transport == TransportKind.Direct;
            string approve = send ? "Send file" : "Start listening";

            if (directMode)
            {
                string directGuard = string.Format(CultureInfo.InvariantCulture,
                    " (Wi-Fi Direct \u00b7 /{0} subnet enforced by ftx.exe with --require-local-ip {1} --offline-prefix {0}{2})",
                    normalized.OfflinePrefix, normalized.LocalIp, send ? string.Empty : " --require-peer-ip " + normalized.PeerIp);
                return new ConfirmationSummary
                {
                    Headline = send ? (normalized.SendFolder || normalized.ExtraFiles != null ? "Send this selection over Wi-Fi Direct?" : "Send this file over Wi-Fi Direct?") : "Start listening over Wi-Fi Direct?",
                    Intro = "ftx.exe will run over the phone-hosted Wi-Fi Direct connection with pinned TLS, the exact peer below, and the strict local-address/subnet guard. No LAN fallback is used.",
                    Mode = send
                        ? (normalized.SendFolder || normalized.ExtraFiles != null ? normalized.SelectionLabel + " over Wi-Fi Direct" : "Send one file over Wi-Fi Direct (Android-hosted group)")
                        : "Receive one file over Wi-Fi Direct (Android-hosted group)",
                    Address = send
                        ? string.Format(CultureInfo.InvariantCulture, "Connect to {0}:{1}, binding this PC to {2}{3}", normalized.PeerIp, normalized.Port, normalized.LocalIp, directGuard)
                        : string.Format(CultureInfo.InvariantCulture, "Listen on {0}:{1} for the exact phone {2} and accept one sender{3}", normalized.LocalIp, normalized.Port, normalized.PeerIp, directGuard),
                    Behavior = send
                        ? "One outbound pinned TLS connection on port 45000. Wi-Fi Direct only: ftx.exe requires this PC\u2019s local address and rejects any peer outside this /" + normalized.OfflinePrefix.ToString(CultureInfo.InvariantCulture) + " subnet. No LAN fallback."
                        : "One pinned TLS listener on port 45000. Wi-Fi Direct only: ftx.exe requires this PC\u2019s local address, rejects any sender outside this /" + normalized.OfflinePrefix.ToString(CultureInfo.InvariantCulture) + " subnet, and accepts only the exact phone " + normalized.PeerIp + ". Files are renamed, never overwritten. Incoming offers wait for your explicit Accept or Decline; nothing is saved unless you accept and verification succeeds.",
                    PinDisplay = FormatPinRows(normalized.PeerPin),
                    PathLabel = send ? normalized.SelectionLabel : "Save folder",
                    Path = send ? normalized.SelectionPaths : normalized.DestinationDirectory,
                    Notice = "Approve only if you obtained this fingerprint directly from the other device. FastShare does not open firewall rules or save the pin. Wi-Fi Direct changes no Wi-Fi profile, VPN, route, or firewall setting.",
                    ApproveLabel = approve
                };
            }

            if (!usb)
            {
                string offlineSuffix = normalized.Offline
                    ? string.Format(CultureInfo.InvariantCulture, " (Offline Wi-Fi \u00b7 /{0} subnet enforced by ftx.exe with --require-local-ip {1} --offline-prefix {0})", normalized.OfflinePrefix, normalized.LocalIp)
                    : string.Empty;
                return new ConfirmationSummary
                {
                    Headline = send ? (normalized.SendFolder || normalized.ExtraFiles != null ? "Send this selection?" : normalized.Offline ? "Send this file over Offline Wi-Fi?" : "Send this file?") : (normalized.Offline ? "Start listening over Offline Wi-Fi?" : "Start listening for one sender?"),
                    Intro = normalized.Offline
                        ? "ftx.exe will run over the phone's Offline Wi-Fi with pinned TLS, the exact peer below, and the strict local-address/subnet guard. Check every value before you continue."
                        : "ftx.exe will run with TLS and the exact pinned peer below. Check every value before you continue.",
                    Mode = send
                        ? (normalized.SendFolder || normalized.ExtraFiles != null ? normalized.SelectionLabel : normalized.Offline ? "Send one file over Offline Wi-Fi (phone hotspot, no router)" : "Send one file to the approved receiver")
                        : (normalized.Offline ? "Receive one file over Offline Wi-Fi (phone hotspot, no router)" : "Receive one file from the approved sender"),
                    Address = send
                        ? string.Format(CultureInfo.InvariantCulture, "Connect to {0}:{1}, binding this PC to {2}{3}", normalized.PeerIp, normalized.Port, normalized.LocalIp, offlineSuffix)
                        : string.Format(
                            CultureInfo.InvariantCulture,
                            "Listen on {0}:{1} and accept one sender{2}{3}",
                            normalized.LocalIp,
                            normalized.Port,
                            normalized.Advertise ? " (visible to nearby phones for this receive only)" : " (not advertised; the sender enters this address)",
                            offlineSuffix),
                    Behavior = send
                        ? "One outbound TLS connection." + (normalized.Offline ? " Offline Wi-Fi only: ftx.exe requires this PC\u2019s local address and rejects any peer outside this /" + normalized.OfflinePrefix.ToString(CultureInfo.InvariantCulture) + " subnet. No fallback transport." : " No discovery, no fallback transport.")
                        : "One pinned TLS listener. If the incoming name exists, ftx.exe renames it; files are never overwritten." +
                          (normalized.Offline ? " Offline Wi-Fi only: ftx.exe requires this PC\u2019s local address and rejects any sender outside this /" + normalized.OfflinePrefix.ToString(CultureInfo.InvariantCulture) + " subnet." : "") +
                          (normalized.Advertise ? " Advertised over mDNS while listening so nearby phones can find this PC." : "") +
                          " Incoming offers wait for your explicit Accept or Decline; nothing is saved unless you accept and verification succeeds.",
                    PinDisplay = FormatPinRows(normalized.PeerPin),
                    PathLabel = send ? normalized.SelectionLabel : "Save folder",
                    Path = send ? normalized.SelectionPaths : normalized.DestinationDirectory,
                    Notice = "Approve only if you obtained this fingerprint directly from the other device. FastShare does not discover devices, open firewall rules, or save the pin." +
                             (normalized.Offline ? " Offline Wi-Fi changes no Wi-Fi profile, VPN, route, or firewall setting." : string.Empty),
                    ApproveLabel = approve
                };
            }

            return new ConfirmationSummary
            {
                Headline = send ? (normalized.SendFolder || normalized.ExtraFiles != null ? "Send this selection over USB?" : "Send this file over USB?") : "Start listening over USB?",
                Intro = "ftx.exe will run over the USB cable with TLS and the exact pinned peer below. Check every value before you continue.",
                Mode = send
                    ? (normalized.SendFolder || normalized.ExtraFiles != null ? normalized.SelectionLabel + " over USB" : "Send one file to the authorized phone over USB (ADB)")
                    : "Receive one file from the authorized phone over USB (ADB)",
                Address = send
                    ? string.Format(
                        CultureInfo.InvariantCulture,
                        "USB cable only: adb -d forward --no-rebind tcp:0 tcp:{0} maps a free loopback port on this PC to the phone, then ftx.exe connects to 127.0.0.1 and binds 127.0.0.1",
                        normalized.PhonePort)
                    : string.Format(
                        CultureInfo.InvariantCulture,
                        "USB cable only: ftx.exe listens on 127.0.0.1:{0}; adb -d reverse --no-rebind maps phone port {1} to this PC's port {0}",
                        normalized.Port,
                        normalized.PhonePort),
                Behavior = send
                    ? "Exactly one authorized USB device. Loopback pinned TLS only. The adb mapping is removed when the transfer ends. No Wi-Fi fallback."
                    : "Exactly one authorized USB device. Loopback pinned TLS listener; existing names are renamed by ftx.exe. The adb mapping is removed when receiving ends. Incoming offers wait for your explicit Accept or Decline. No Wi-Fi fallback.",
                PinDisplay = FormatPinRows(normalized.PeerPin),
                PathLabel = send ? normalized.SelectionLabel : "Save folder",
                Path = send ? normalized.SelectionPaths : normalized.DestinationDirectory,
                Notice = "USB mode changes no ADB settings, permissions, firewall rules, or network configuration. Keep the phone connected until the transfer finishes. FastShare never falls back to Wi-Fi.",
                ApproveLabel = approve
            };
        }

        /// <summary>
        /// Safe, bounded display name for an offered relative path: only the final path segment
        /// is shown, control characters are dropped, and the result is capped at 80 characters.
        /// </summary>
        public static string SanitizeOfferFileName(string relativePath)
        {
            if (string.IsNullOrEmpty(relativePath)) return "file";
            string trimmed = relativePath.TrimEnd('/', '\\');
            int cut = trimmed.LastIndexOfAny(new char[] { '/', '\\' });
            string leaf = cut >= 0 ? trimmed.Substring(cut + 1) : trimmed;
            StringBuilder builder = new StringBuilder(82);
            int valid = 0;
            for (int i = 0; i < leaf.Length; i++)
            {
                char c = leaf[i];
                if (char.IsControl(c)) continue;
                if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') continue;
                if (c == '\u200B' || c == '\u200C' || c == '\u200D' || c == '\uFEFF') continue;
                valid++;
                if (builder.Length < 82) builder.Append(c);
            }
            string cleaned = builder.ToString().Trim().Trim('.').Trim();
            if (cleaned.Length == 0) return "file";
            if (valid > 80 || cleaned.Length > 80)
            {
                cleaned = cleaned.Substring(0, Math.Min(79, cleaned.Length)).TrimEnd() + "\u2026";
            }
            return cleaned;
        }

        /// <summary>
        /// Strict validation for a dropped or command-line file: exactly one regular file on a
        /// local drive, fully qualified. URLs, UNC/network shares, mapped network drives,
        /// relative paths, and folders are rejected. Read-only check; starts nothing.
        /// </summary>
        public static bool TryValidateDroppedLocalFile(string path, out string fullPath, out string error)
        {
            fullPath = null;
            error = null;
            if (string.IsNullOrWhiteSpace(path)) { error = "Drop one local file."; return false; }
            string value = path.Trim();
            if (value.IndexOf('\0') >= 0) { error = "The dropped path is not valid."; return false; }
            if (value.StartsWith("\\\\", StringComparison.Ordinal))
            {
                error = "Network shares and UNC paths are not accepted. Drop one file stored on this PC.";
                return false;
            }
            if (value.Length < 3 || !IsAsciiLetter(value[0]) || value[1] != ':' || (value[2] != '\\' && value[2] != '/'))
            {
                error = "Drop one local file using a full path on a local drive. Links and URLs are ignored.";
                return false;
            }
            string localPath;
            string fileError;
            if (!TryValidateSendFile(value, out localPath, out fileError)) { error = fileError; return false; }
            try
            {
                string root = Path.GetPathRoot(localPath);
                if (string.IsNullOrEmpty(root)) { error = "The dropped file is not on a local drive."; return false; }
                DriveInfo drive = new DriveInfo(root);
                if (drive.DriveType == DriveType.Network || drive.DriveType == DriveType.NoRootDirectory)
                {
                    error = "Network drives are not accepted. Drop one file stored on this PC.";
                    return false;
                }
            }
            catch (Exception)
            {
                error = "The dropped file is not on a local drive.";
                return false;
            }
            fullPath = localPath;
            return true;
        }

        /// <summary>Dotted subnet mask for a prefix length 0..32.</summary>
        public static string PrefixToMask(int prefix)
        {
            if (prefix < 0 || prefix > 32) throw new ArgumentOutOfRangeException("prefix");
            uint value = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
            return string.Format(
                CultureInfo.InvariantCulture,
                "{0}.{1}.{2}.{3}",
                (value >> 24) & 0xFF,
                (value >> 16) & 0xFF,
                (value >> 8) & 0xFF,
                value & 0xFF);
        }

        /// <summary>Converts a contiguous dotted decimal mask (for example 255.255.255.0) to its prefix length; -1 if invalid.</summary>
        public static int MaskToPrefix(string mask)
        {
            if (string.IsNullOrWhiteSpace(mask)) return -1;
            string[] parts = mask.Trim().Split('.');
            if (parts.Length != 4) return -1;
            uint value = 0;
            for (int i = 0; i < 4; i++)
            {
                string part = parts[i];
                if (part.Length == 0 || part.Length > 3) return -1;
                if (part.Length > 1 && part[0] == '0') return -1;
                int octet;
                if (!int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out octet) || octet < 0 || octet > 255) return -1;
                value = (value << 8) | (uint)octet;
            }
            uint inverted = ~value;
            if ((inverted & (inverted + 1)) != 0) return -1;
            int prefix = 0;
            uint bits = value;
            while (bits != 0)
            {
                prefix += (int)(bits & 1u);
                bits >>= 1;
            }
            return prefix;
        }

        /// <summary>True when both normalized IPv4 addresses are inside the same prefix network as networkIp.</summary>
        public static bool IsInSubnet(string address, string networkIp, int prefix)
        {
            string a;
            string n;
            string error;
            if (prefix < 8 || prefix > 30) return false;
            if (!TryNormalizeIPv4(address, out a, out error) || !TryNormalizeIPv4(networkIp, out n, out error)) return false;
            uint mask = 0xFFFFFFFFu << (32 - prefix);
            return (ToUInt32(a) & mask) == (ToUInt32(n) & mask);
        }

        private static uint ToUInt32(string normalized)
        {
            string[] parts = normalized.Split('.');
            uint value = 0;
            for (int i = 0; i < 4; i++) value = (value << 8) | uint.Parse(parts[i], CultureInfo.InvariantCulture);
            return value;
        }

        /// <summary>True only for RFC 1918 private IPv4 addresses (10/8, 172.16/12, 192.168/16).</summary>
        public static bool IsPrivateIPv4(string address)
        {
            string normalized;
            string error;
            if (!TryNormalizeIPv4(address, out normalized, out error)) return false;
            string[] octets = normalized.Split('.');
            int a = int.Parse(octets[0], CultureInfo.InvariantCulture);
            int b = int.Parse(octets[1], CultureInfo.InvariantCulture);
            if (a == 10) return true;
            if (a == 172 && b >= 16 && b <= 31) return true;
            if (a == 192 && b == 168) return true;
            return false;
        }

        private static bool IsAsciiLetter(char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        }

        private static int HexValue(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }
    }
}