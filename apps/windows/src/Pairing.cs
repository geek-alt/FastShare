using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace FastShare.Windows
{
    /// <summary>
    /// Parsed ftx://pair?... invitation. The invitation secret is kept only in memory for
    /// validation and is never rendered, persisted, logged, or included in an error message.
    /// </summary>
    public sealed class PairingInvitation
    {
        public const int SecretBytes = 16;
        public const int NonceBytes = 16;
        public const int FingerprintBytes = 32;

        public string Host { get; private set; }
        public int Port { get; private set; }
        public byte[] Secret { get; private set; }
        public byte[] Nonce { get; private set; }
        public string FingerprintHex { get; private set; }
        public ulong ExpiresAtUnix { get; private set; }
        public string Name { get; private set; }

        public override string ToString()
        {
            // Never serialize the secret or token-bearing URI.
            return "PairingInvitation(" + Host + ":" + Port.ToString(CultureInfo.InvariantCulture) + ")";
        }

        public static bool TryParse(string uri, out PairingInvitation invitation, out string error)
        {
            invitation = null;
            error = null;
            if (string.IsNullOrEmpty(uri)) { error = "The pairing invitation was empty."; return false; }
            string trimmed = uri.Trim();
            const string prefix = "ftx://pair?";
            if (!trimmed.StartsWith(prefix, StringComparison.Ordinal))
            {
                error = "The pairing invitation did not use the expected format.";
                return false;
            }
            string query = trimmed.Substring(prefix.Length);
            if (query.Length == 0 || query.Length > 4096)
            {
                error = "The pairing invitation was not valid.";
                return false;
            }

            string version = null, host = null, port = null, secret = null, nonce = null, fingerprint = null, expiry = null, name = null;
            foreach (string pair in query.Split('&'))
            {
                int equals = pair.IndexOf('=');
                if (equals <= 0)
                {
                    error = "The pairing invitation was malformed.";
                    return false;
                }
                string key = pair.Substring(0, equals);
                string rawValue = pair.Substring(equals + 1);
                string value;
                try { value = Uri.UnescapeDataString(rawValue); }
                catch (Exception) { error = "The pairing invitation was malformed."; return false; }
                switch (key)
                {
                    case "v": version = value; break;
                    case "h": host = value; break;
                    case "p": port = value; break;
                    case "s": secret = value; break;
                    case "n": nonce = value; break;
                    case "f": fingerprint = value; break;
                    case "e": expiry = value; break;
                    case "name": name = value; break;
                    default:
                        error = "The pairing invitation contained an unknown field.";
                        return false;
                }
            }

            if (version != "1")
            {
                error = "The pairing invitation version is not supported.";
                return false;
            }
            if (string.IsNullOrEmpty(host) || host.Length > 255 || HasControl(host))
            {
                error = "The pairing invitation host was not valid.";
                return false;
            }
            int parsedPort;
            if (!TryParsePort(port, out parsedPort))
            {
                error = "The pairing invitation port was not valid.";
                return false;
            }
            byte[] secretBytes;
            byte[] nonceBytes;
            byte[] fingerprintBytes;
            if (!TryDecodeBase64Url(secret, SecretBytes, out secretBytes) ||
                !TryDecodeBase64Url(nonce, NonceBytes, out nonceBytes) ||
                !TryDecodeBase64Url(fingerprint, FingerprintBytes, out fingerprintBytes))
            {
                error = "The pairing invitation security fields were not valid.";
                return false;
            }
            ulong parsedExpiry;
            if (!TryParseUInt64(expiry, out parsedExpiry))
            {
                error = "The pairing invitation expiry was not valid.";
                return false;
            }
            if (name == null || name.Length > 256 || HasControl(name))
            {
                error = "The pairing invitation name was not valid.";
                return false;
            }

            StringBuilder hex = new StringBuilder(FingerprintBytes * 2);
            for (int i = 0; i < fingerprintBytes.Length; i++) hex.Append(fingerprintBytes[i].ToString("x2", CultureInfo.InvariantCulture));
            invitation = new PairingInvitation
            {
                Host = host,
                Port = parsedPort,
                Secret = secretBytes,
                Nonce = nonceBytes,
                FingerprintHex = hex.ToString(),
                ExpiresAtUnix = parsedExpiry,
                Name = name
            };
            return true;
        }

        private static bool TryParsePort(string value, out int port)
        {
            port = 0;
            if (string.IsNullOrEmpty(value) || value.Length > 5) return false;
            for (int i = 0; i < value.Length; i++) if (value[i] < '0' || value[i] > '9') return false;
            int parsed;
            if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed)) return false;
            if (parsed < 1 || parsed > 65535) return false;
            port = parsed;
            return true;
        }

        private static bool TryParseUInt64(string value, out ulong parsed)
        {
            parsed = 0;
            if (string.IsNullOrEmpty(value) || value.Length > 20) return false;
            for (int i = 0; i < value.Length; i++) if (value[i] < '0' || value[i] > '9') return false;
            return ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed);
        }

        /// <summary>Strict URL_SAFE_NO_PAD decoding: only A-Z a-z 0-9 - _ and the exact unpadded length.</summary>
        private static bool TryDecodeBase64Url(string value, int expectedBytes, out byte[] bytes)
        {
            bytes = null;
            if (value == null) return false;
            int expectedChars = ((expectedBytes * 8) + 5) / 6;
            if (value.Length != expectedChars) return false;
            StringBuilder standard = new StringBuilder(value.Length + 4);
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) standard.Append(c);
                else if (c == '-') standard.Append('+');
                else if (c == '_') standard.Append('/');
                else return false;
            }
            standard.Append('=', (4 - (value.Length % 4)) % 4);
            try
            {
                byte[] decoded = Convert.FromBase64String(standard.ToString());
                if (decoded.Length != expectedBytes) return false;
                bytes = decoded;
                return true;
            }
            catch (FormatException)
            {
                return false;
            }
        }

        private static bool HasControl(string value)
        {
            for (int i = 0; i < value.Length; i++)
            {
                if (char.IsControl(value[i])) return true;
            }
            return false;
        }
    }

    public enum PairingEventKind
    {
        Invitation,
        InvitationInvalid,
        QrUpdated,
        Waiting,
        IncomingPeer,
        Sas,
        Prompt,
        Paired
    }

    public sealed class PairingEvent
    {
        public PairingEventKind Kind { get; set; }
        public string Text { get; set; }
    }

    /// <summary>
    /// Converts known stdout lines from "ftx pair invite" into UI-safe signals. The raw
    /// invitation URI (which contains the pairing secret) is parsed and dropped; it is
    /// never returned, displayed, logged, or stored. The Unicode QR block returned by the
    /// CLI is captured verbatim (leading/trailing spaces are significant).
    /// </summary>
    public sealed class PairingOutputParser
    {
        public const string PromptQuestion = "Does the other device show the same SAS?";
        private const string PromptMarker = "Does the other device show the same SAS? [y/N] ";

        private readonly List<string> _qrLines = new List<string>();
        private bool _qrOpen;
        private int _qrWidth;
        private bool _promptEmitted;

        public PairingInvitation Invitation { get; private set; }
        public IList<string> QrLines { get { return _qrLines.AsReadOnly(); } }
        public string PeerIp { get; private set; }
        public string Sas { get; private set; }
        public string PeerName { get; private set; }
        public string PeerPin { get; private set; }
        public bool PairedSeen { get; private set; }
        public bool PromptSeen { get; private set; }
        public int WaitingSeconds { get; private set; }

        public IList<PairingEvent> ObservePartial(string buffer)
        {
            List<PairingEvent> events = new List<PairingEvent>();
            if (_promptEmitted || string.IsNullOrEmpty(buffer)) return events;
            if (buffer.IndexOf(PromptQuestion, StringComparison.Ordinal) >= 0)
            {
                _promptEmitted = true;
                PromptSeen = true;
                events.Add(new PairingEvent { Kind = PairingEventKind.Prompt });
            }
            return events;
        }

        public IList<PairingEvent> ParseLine(string line)
        {
            List<PairingEvent> events = new List<PairingEvent>();
            if (string.IsNullOrEmpty(line)) return events;

            // ftx prints the [y/N] question without a newline, so the next engine line can
            // arrive glued to it ("... [y/N] paired with Pixel (pin)").
            if (line.StartsWith(PromptQuestion, StringComparison.Ordinal))
            {
                PromptSeen = true;
                if (!_promptEmitted)
                {
                    _promptEmitted = true;
                    events.Add(new PairingEvent { Kind = PairingEventKind.Prompt });
                }
                int marker = line.IndexOf("[y/N]", StringComparison.Ordinal);
                if (marker < 0) return events;
                int start = marker + "[y/N]".Length;
                while (start < line.Length && line[start] == ' ') start++;
                if (start >= line.Length) return events;
                line = line.Substring(start);
            }

            if (line.StartsWith("invitation: ", StringComparison.Ordinal))
            {
                string uri = line.Substring("invitation: ".Length);
                PairingInvitation invitation;
                string error;
                if (PairingInvitation.TryParse(uri, out invitation, out error))
                {
                    Invitation = invitation;
                    _qrLines.Clear();
                    _qrWidth = 0;
                    _qrOpen = true;
                    events.Add(new PairingEvent { Kind = PairingEventKind.Invitation });
                }
                else
                {
                    events.Add(new PairingEvent { Kind = PairingEventKind.InvitationInvalid });
                }
                return events;
            }

            if (line.StartsWith("local fingerprint ", StringComparison.Ordinal))
            {
                // The QR block is complete once the local fingerprint line arrives.
                _qrOpen = false;
                return events;
            }

            if (_qrOpen && IsQrLine(line))
            {
                _qrLines.Add(line);
                events.Add(new PairingEvent { Kind = PairingEventKind.QrUpdated });
                return events;
            }

            if (line.StartsWith("waiting up to ", StringComparison.Ordinal))
            {
                string rest = line.Substring("waiting up to ".Length);
                int s = rest.IndexOf('s');
                int seconds;
                if (s > 0 && int.TryParse(rest.Substring(0, s), NumberStyles.None, CultureInfo.InvariantCulture, out seconds))
                {
                    WaitingSeconds = seconds;
                }
                events.Add(new PairingEvent { Kind = PairingEventKind.Waiting });
                return events;
            }

            if (line.StartsWith("incoming pairing from ", StringComparison.Ordinal))
            {
                string endpoint = line.Substring("incoming pairing from ".Length).Trim();
                string ip;
                TryParsePeerIp(endpoint, out ip);
                if (ip != null) PeerIp = ip;
                events.Add(new PairingEvent { Kind = PairingEventKind.IncomingPeer, Text = ip });
                return events;
            }

            if (line.StartsWith("SAS: ", StringComparison.Ordinal))
            {
                string sas = line.Substring("SAS: ".Length).Trim();
                if (IsValidSas(sas))
                {
                    Sas = sas;
                    events.Add(new PairingEvent { Kind = PairingEventKind.Sas, Text = sas });
                }
                return events;
            }

            if (line.StartsWith("paired with ", StringComparison.Ordinal))
            {
                string body = line.Substring("paired with ".Length).TrimEnd();
                if (!body.EndsWith(")", StringComparison.Ordinal)) return events;
                int open = body.LastIndexOf(" (", StringComparison.Ordinal);
                if (open <= 0) return events;
                string pin = body.Substring(open + 2, body.Length - open - 3).Trim().ToLowerInvariant();
                if (!FastShareValidation.IsNormalizedPin(pin)) return events;
                PeerName = SanitizeName(body.Substring(0, open));
                PeerPin = pin;
                PairedSeen = true;
                events.Add(new PairingEvent { Kind = PairingEventKind.Paired, Text = PeerName });
                return events;
            }

            return events;
        }

        private bool IsQrLine(string line)
        {
            if (line.Length < 8) return false;
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (c == ' ' || c == '\u2580' || c == '\u2584' || c == '\u2588') continue;
                return false;
            }
            if (_qrWidth == 0) _qrWidth = line.Length;
            // Block rows and all-space quiet-zone rows (including the leading and trailing rows) share one width.
            return line.Length == _qrWidth;
        }

        public static bool IsValidSas(string sas)
        {
            if (string.IsNullOrEmpty(sas) || sas.Length != 11 || sas[5] != '-') return false;
            for (int i = 0; i < sas.Length; i++)
            {
                if (i == 5) continue;
                char c = sas[i];
                bool digit = c >= '0' && c <= '9';
                bool letter = c >= 'A' && c <= 'Z' && c != 'I' && c != 'L' && c != 'O' && c != 'U';
                if (!digit && !letter) return false;
            }
            return true;
        }

        public static string SanitizeName(string name)
        {
            if (string.IsNullOrEmpty(name)) return "Phone";
            StringBuilder builder = new StringBuilder(Math.Min(name.Length, 80));
            for (int i = 0; i < name.Length && builder.Length < 80; i++)
            {
                char c = name[i];
                if (char.IsControl(c)) continue;
                builder.Append(c);
            }
            string cleaned = builder.ToString().Trim();
            return cleaned.Length == 0 ? "Phone" : cleaned;
        }

        private static void TryParsePeerIp(string endpoint, out string ip)
        {
            ip = null;
            if (string.IsNullOrEmpty(endpoint)) return;
            string host;
            if (endpoint[0] == '[')
            {
                int close = endpoint.IndexOf(']');
                if (close < 0) return;
                host = endpoint.Substring(1, close - 1);
            }
            else
            {
                int colon = endpoint.LastIndexOf(':');
                if (colon <= 0) return;
                host = endpoint.Substring(0, colon);
            }
            IPAddress parsed;
            if (!IPAddress.TryParse(host, out parsed)) return;
            if (parsed.AddressFamily != AddressFamily.InterNetwork) return;
            string normalized;
            string error;
            if (FastShareValidation.TryNormalizeIPv4(parsed.ToString(), out normalized, out error)) ip = normalized;
        }
    }

    public static class PairingOutcomeInterpreter
    {
        public static OperationResult Interpret(ProcessOutcome outcome, PairingOutputParser parser, bool userDeclined)
        {
            if (outcome == null || !outcome.Started)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Error,
                    Title = "Pairing could not start",
                    Detail = "ftx.exe was not found or could not be started. Make sure it is next to FastShare.exe, then try again."
                };
            }
            if (userDeclined)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Warning,
                    Title = "Pairing declined",
                    Detail = "The codes were not confirmed on this PC, so pairing stopped. Nothing was saved."
                };
            }
            if (outcome.WasCancelled)
            {
                return new OperationResult
                {
                    Kind = StatusKind.Warning,
                    Title = "Pairing cancelled",
                    Detail = "Pairing was stopped. Nothing was saved."
                };
            }
            if (outcome.ExitCode != 0)
            {
                string diagnostic = (outcome.DiagnosticSummary ?? string.Empty).ToLowerInvariant();
                string title;
                string detail;
                if (Has(diagnostic, "timed out") || Has(diagnostic, "timeout"))
                {
                    title = "Pairing code expired";
                    detail = "The pairing code expired before a phone connected. Choose Pair phone to show a new code.";
                }
                else if (Has(diagnostic, "sas mismatch") || Has(diagnostic, "declined") || Has(diagnostic, "pairing rejected"))
                {
                    title = "Pairing was not confirmed";
                    detail = "This PC and the phone did not both confirm the same code. Nothing was saved; start a new pairing code to try again.";
                }
                else if (Has(diagnostic, "address already in use") || Has(diagnostic, "binding ") || Has(diagnostic, "cannot assign requested address") || Has(diagnostic, "os error 10048") || Has(diagnostic, "os error 10049"))
                {
                    title = "Pairing listener could not open";
                    detail = "This PC could not listen on that local IPv4 address. Check the Wi-Fi address and try again.";
                }
                else if (Has(diagnostic, "access is denied") || Has(diagnostic, "permission denied") || Has(diagnostic, "os error 5"))
                {
                    title = "Pairing could not use per-user storage";
                    detail = "ftx.exe could not use FastShare's folder under LocalAppData. Check access and try again.";
                }
                else if (Has(diagnostic, "invalid pairing secret") || Has(diagnostic, "expired") || Has(diagnostic, "fingerprint") ||
                    Has(diagnostic, "handshake") || Has(diagnostic, "certificate") || Has(diagnostic, "tls") || Has(diagnostic, "pairing"))
                {
                    title = "Pairing security check failed";
                    detail = "The invitation was not accepted. Nothing was saved; start a new pairing code and scan it again.";
                }
                else
                {
                    title = "Pairing did not complete";
                    detail = string.Format(
                        CultureInfo.InvariantCulture,
                        "ftx.exe exited with code {0} before pairing finished. Nothing was saved. Choose Pair phone to try again.",
                        outcome.ExitCode);
                }
                return new OperationResult { Kind = StatusKind.Error, Title = title, Detail = detail };
            }
            if (parser == null || !parser.PairedSeen || !FastShareValidation.IsNormalizedPin(parser.PeerPin))
            {
                return new OperationResult
                {
                    Kind = StatusKind.Error,
                    Title = "Pairing not confirmed",
                    Detail = "ftx.exe exited without confirming a paired phone. Nothing was saved."
                };
            }
            string name = PairingOutputParser.SanitizeName(parser.PeerName);
            return new OperationResult
            {
                Kind = StatusKind.Success,
                Title = "Paired with " + name,
                Detail = "Saved to Devices with its fingerprint and address. Choose it to send or receive."
            };
        }

        private static bool Has(string text, string value)
        {
            return text.IndexOf(value, StringComparison.Ordinal) >= 0;
        }
    }
}
