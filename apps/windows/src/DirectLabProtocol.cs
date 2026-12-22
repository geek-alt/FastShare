using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace FastShare.Windows
{
    /// <summary>Monotonic host tick used by the supervisor request schema (GetTickCount64).</summary>
    internal static class DirectLabClock
    {
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern ulong GetTickCount64();

        internal static long NowMs()
        {
            return (long)GetTickCount64();
        }
    }

    internal static class DirectLabText
    {
        internal const int SessionHexLength = 32;
        internal const int PinHexLength = 64;
        internal const int Sha256HexLength = 64;
        internal const string Flags = "11111";
        internal const int MaxTestBytes = 10000000;
        internal const long MaxFileBytes = 100000000000L;
        internal static bool ValidSize(long bytes)
        {
            return bytes >= 1 && bytes <= MaxFileBytes;
        }
        internal const int RequestMaxAgeMs = 500;

        internal static bool IsLowerHex(string value, int exactLength)
        {
            if (value == null || value.Length != exactLength) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
                if (!hex) return false;
            }
            return true;
        }

        internal static bool IsLowerHexEven(string value, int maxLength)
        {
            if (value == null || value.Length == 0 || value.Length > maxLength || (value.Length & 1) != 0) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
                if (!hex) return false;
            }
            return true;
        }

        internal static string ToLowerHex(byte[] bytes)
        {
            const string digits = "0123456789abcdef";
            char[] chars = new char[bytes.Length * 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                chars[i * 2] = digits[bytes[i] >> 4];
                chars[i * 2 + 1] = digits[bytes[i] & 0x0F];
            }
            return new string(chars);
        }

        internal static string HexEncodeUtf8(string text)
        {
            if (text == null) throw new ArgumentNullException("text");
            return ToLowerHex(new UTF8Encoding(false, true).GetBytes(text));
        }

        internal static bool TryHexDecodeUtf8(string hex, int maxBytes, out string text, out string error)
        {
            text = null;
            error = null;
            if (!IsLowerHexEven(hex, maxBytes * 2))
            {
                error = "invalid_hex";
                return false;
            }
            byte[] bytes = new byte[hex.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                bytes[i] = (byte)((HexValue(hex[i * 2]) << 4) | HexValue(hex[i * 2 + 1]));
            }
            for (int i = 0; i < bytes.Length; i++)
            {
                if (bytes[i] == 0)
                {
                    error = "nul_in_text";
                    return false;
                }
            }
            try
            {
                text = new UTF8Encoding(false, true).GetString(bytes);
            }
            catch (DecoderFallbackException)
            {
                error = "invalid_utf8";
                return false;
            }
            return true;
        }

        internal static int HexValue(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        }

        internal static bool TryParseDecimal(string token, long min, long max, out long value)
        {
            value = 0;
            if (string.IsNullOrEmpty(token) || token.Length > 19) return false;
            if (token.Length > 1 && token[0] == '0') return false;
            for (int i = 0; i < token.Length; i++)
            {
                if (token[i] < '0' || token[i] > '9') return false;
            }
            long parsed;
            if (!long.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out parsed)) return false;
            if (parsed < min || parsed > max) return false;
            value = parsed;
            return true;
        }

        /// <summary>Canonical RFC 1918 private IPv4 literal without whitespace or leading zeros.</summary>
        internal static bool IsCanonicalPrivateIPv4(string value)
        {
            if (value == null) return false;
            string normalized;
            string error;
            return FastShareValidation.TryNormalizeIPv4(value, out normalized, out error)
                && string.Equals(normalized, value, StringComparison.Ordinal)
                && FastShareValidation.IsPrivateIPv4(value);
        }

        internal static bool IsSafeErrorCode(string value)
        {
            if (string.IsNullOrEmpty(value) || value.Length > 64) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
                if (!ok) return false;
            }
            return true;
        }

        internal static string SanitizeForDisplay(string value, int maxLength)
        {
            if (value == null) return string.Empty;
            StringBuilder builder = new StringBuilder(Math.Min(value.Length, maxLength));
            for (int i = 0; i < value.Length && builder.Length < maxLength; i++)
            {
                char c = value[i];
                builder.Append(char.IsControl(c) ? ' ' : c);
            }
            return builder.ToString();
        }
    }

    /// <summary>
    /// Strictly validated supervisor request. The schema is flat, exact and
    /// ASCII-only; every field is validated before any native command is built.
    /// </summary>
    internal sealed class DirectLabRequest
    {
        internal string Session;
        internal long Seq;
        internal string Op;
        internal bool Send;
        internal string LocalIp;
        internal string PeerIp;
        internal int Port;
        internal string PeerPin;
        internal long Bytes;
        internal long AndroidSeq;
        internal long WindowsSeq;
        internal long IssuedMs;
        internal long AgeMs;
        internal string Flags;

        // Selected-file mode carries both extra keys; generated mode carries neither.
        internal bool Selected;
        internal string NameHex;
        internal string OriginalName;
        internal string Sha256;

        internal long ElapsedSinceIssuedMs;
        internal long EffectiveAgeMs;
        internal bool FutureIssued;
        internal bool Fresh;
    }

    internal static class DirectLabRequestParser
    {
        internal const int MaxRequestBytes = 4096;
        private const int MaxKeyLength = 32;
        private const int MaxStringLength = 512;

        private static readonly string[] RequiredKeys = new string[]
        {
            "session", "seq", "op", "send", "local_ip", "peer_ip", "port", "peer_pin",
            "bytes", "android_seq", "windows_seq", "issued_ms", "age_ms", "flags"
        };

        private struct JsonValue
        {
            internal int Kind; // 1 string, 2 integer, 3 boolean
            internal string Text;
            internal long Integer;
            internal bool Boolean;
        }

        internal static bool TryParse(byte[] utf8, long nowMs, out DirectLabRequest request, out string error)
        {
            request = null;
            error = null;
            if (utf8 == null || utf8.Length == 0) { error = "empty_request"; return false; }
            if (utf8.Length > MaxRequestBytes) { error = "request_too_large"; return false; }
            for (int i = 0; i < utf8.Length; i++)
            {
                if (utf8[i] < 0x20 || utf8[i] > 0x7E) { error = "non_ascii_request"; return false; }
            }
            string text = Encoding.ASCII.GetString(utf8);
            int pos = 0;
            Dictionary<string, JsonValue> values;
            if (!TryParseObject(text, ref pos, out values, out error)) return false;
            SkipWhitespace(text, ref pos);
            if (pos != text.Length) { error = "trailing_data"; return false; }

            for (int i = 0; i < RequiredKeys.Length; i++)
            {
                if (!values.ContainsKey(RequiredKeys[i])) { error = "missing_key"; return false; }
            }
            bool hasNameHex = values.ContainsKey("name_hex");
            bool hasSha256 = values.ContainsKey("sha256");
            if (hasNameHex != hasSha256) { error = "incomplete_selection_binding"; return false; }
            int expectedKeys = RequiredKeys.Length + (hasNameHex ? 2 : 0);
            if (values.Count != expectedKeys) { error = "unexpected_key"; return false; }

            DirectLabRequest r = new DirectLabRequest();
            if (!ReadString(values, "session", out r.Session, out error)) return false;
            if (!DirectLabText.IsLowerHex(r.Session, DirectLabText.SessionHexLength)) { error = "invalid_session"; return false; }

            long seq;
            if (!ReadInteger(values, "seq", out seq, out error)) return false;
            if (seq < 1 || seq > int.MaxValue) { error = "invalid_seq"; return false; }
            r.Seq = seq;

            if (!ReadString(values, "op", out r.Op, out error)) return false;
            if (r.Op != "open" && r.Op != "start" && r.Op != "renew" && r.Op != "cancel" && r.Op != "close")
            {
                error = "invalid_op";
                return false;
            }

            if (!ReadBool(values, "send", out r.Send, out error)) return false;
            if (!ReadString(values, "local_ip", out r.LocalIp, out error)) return false;
            if (!ReadString(values, "peer_ip", out r.PeerIp, out error)) return false;
            if (!DirectLabText.IsCanonicalPrivateIPv4(r.LocalIp)) { error = "invalid_local_ip"; return false; }
            if (!DirectLabText.IsCanonicalPrivateIPv4(r.PeerIp)) { error = "invalid_peer_ip"; return false; }
            if (r.LocalIp == r.PeerIp) { error = "identical_endpoints"; return false; }

            long port;
            if (!ReadInteger(values, "port", out port, out error)) return false;
            if (port < 1 || port > 65535) { error = "invalid_port"; return false; }
            r.Port = (int)port;

            if (!ReadString(values, "peer_pin", out r.PeerPin, out error)) return false;
            if (r.Op == "open")
            {
                if (r.PeerPin.Length != 0) { error = "peer_pin_must_be_empty_on_open"; return false; }
            }
            else if (r.Op == "start")
            {
                if (!DirectLabText.IsLowerHex(r.PeerPin, DirectLabText.PinHexLength)) { error = "invalid_peer_pin"; return false; }
            }
            else
            {
                if (r.PeerPin.Length != 0 && !DirectLabText.IsLowerHex(r.PeerPin, DirectLabText.PinHexLength))
                {
                    error = "invalid_peer_pin";
                    return false;
                }
            }

            long bytes;
            if (!ReadInteger(values, "bytes", out bytes, out error)) return false;
            if (!DirectLabText.ValidSize(bytes) || (bytes > DirectLabText.MaxTestBytes && !hasNameHex))
            { error = "invalid_bytes"; return false; }
            r.Bytes = bytes;

            long androidSeq;
            if (!ReadInteger(values, "android_seq", out androidSeq, out error)) return false;
            if (androidSeq < 0 || androidSeq > int.MaxValue) { error = "invalid_android_seq"; return false; }
            r.AndroidSeq = androidSeq;

            long windowsSeq;
            if (!ReadInteger(values, "windows_seq", out windowsSeq, out error)) return false;
            if (windowsSeq < 0 || windowsSeq > int.MaxValue) { error = "invalid_windows_seq"; return false; }
            r.WindowsSeq = windowsSeq;

            if (r.Op == "start" || r.Op == "renew")
            {
                if (r.AndroidSeq < 1 || r.WindowsSeq < 1) { error = "paired_samples_required"; return false; }
            }

            long issued;
            if (!ReadInteger(values, "issued_ms", out issued, out error)) return false;
            if (issued < 0) { error = "invalid_issued_ms"; return false; }
            r.IssuedMs = issued;

            long age;
            if (!ReadInteger(values, "age_ms", out age, out error)) return false;
            if (age < 0 || age > int.MaxValue) { error = "invalid_age_ms"; return false; }
            r.AgeMs = age;

            if (!ReadString(values, "flags", out r.Flags, out error)) return false;
            if (!string.Equals(r.Flags, DirectLabText.Flags, StringComparison.Ordinal)) { error = "invalid_flags"; return false; }

            if (hasNameHex)
            {
                if (!ReadString(values, "name_hex", out r.NameHex, out error)) return false;
                if (!DirectLabSelectionName.TryDecodeHexName(r.NameHex, out r.OriginalName, out error)) return false;
                if (!ReadString(values, "sha256", out r.Sha256, out error)) return false;
                if (!DirectLabText.IsLowerHex(r.Sha256, DirectLabText.Sha256HexLength)) { error = "invalid_sha256"; return false; }
                r.Selected = true;
            }

            r.FutureIssued = r.IssuedMs > nowMs;
            r.ElapsedSinceIssuedMs = r.FutureIssued ? 0 : nowMs - r.IssuedMs;
            long effectiveAge = r.AgeMs + r.ElapsedSinceIssuedMs;
            if (effectiveAge < r.AgeMs) effectiveAge = long.MaxValue;
            r.EffectiveAgeMs = effectiveAge;
            r.Fresh = !r.FutureIssued && r.AgeMs < DirectLabText.RequestMaxAgeMs
                && effectiveAge >= 0 && effectiveAge < DirectLabText.RequestMaxAgeMs;
            request = r;
            return true;
        }

        private static bool ReadString(Dictionary<string, JsonValue> values, string key, out string value, out string error)
        {
            value = null;
            error = null;
            JsonValue item = values[key];
            if (item.Kind != 1) { error = "wrong_type_" + key; return false; }
            value = item.Text;
            return true;
        }

        private static bool ReadInteger(Dictionary<string, JsonValue> values, string key, out long value, out string error)
        {
            value = 0;
            error = null;
            JsonValue item = values[key];
            if (item.Kind != 2) { error = "wrong_type_" + key; return false; }
            value = item.Integer;
            return true;
        }

        private static bool ReadBool(Dictionary<string, JsonValue> values, string key, out bool value, out string error)
        {
            value = false;
            error = null;
            JsonValue item = values[key];
            if (item.Kind != 3) { error = "wrong_type_" + key; return false; }
            value = item.Boolean;
            return true;
        }

        private static bool TryParseObject(string text, ref int pos, out Dictionary<string, JsonValue> values, out string error)
        {
            values = new Dictionary<string, JsonValue>(StringComparer.Ordinal);
            error = null;
            SkipWhitespace(text, ref pos);
            if (pos >= text.Length || text[pos] != '{') { error = "not_object"; return false; }
            pos++;
            SkipWhitespace(text, ref pos);
            if (pos < text.Length && text[pos] == '}') { pos++; return true; }
            while (true)
            {
                SkipWhitespace(text, ref pos);
                string key;
                if (!TryParseString(text, ref pos, MaxKeyLength, out key, out error)) return false;
                if (values.ContainsKey(key)) { error = "duplicate_key"; return false; }
                SkipWhitespace(text, ref pos);
                if (pos >= text.Length || text[pos] != ':') { error = "expected_colon"; return false; }
                pos++;
                SkipWhitespace(text, ref pos);
                JsonValue value;
                if (!TryParseValue(text, ref pos, out value, out error)) return false;
                values[key] = value;
                SkipWhitespace(text, ref pos);
                if (pos >= text.Length) { error = "unterminated_object"; return false; }
                if (text[pos] == ',') { pos++; continue; }
                if (text[pos] == '}') { pos++; return true; }
                error = "expected_comma_or_end";
                return false;
            }
        }

        private static bool TryParseValue(string text, ref int pos, out JsonValue value, out string error)
        {
            value = new JsonValue();
            error = null;
            if (pos >= text.Length) { error = "missing_value"; return false; }
            char c = text[pos];
            if (c == '"')
            {
                string s;
                if (!TryParseString(text, ref pos, MaxStringLength, out s, out error)) return false;
                value.Kind = 1;
                value.Text = s;
                return true;
            }
            if (c == 't')
            {
                if (pos + 4 <= text.Length && string.CompareOrdinal(text, pos, "true", 0, 4) == 0)
                {
                    pos += 4;
                    value.Kind = 3;
                    value.Boolean = true;
                    return true;
                }
                error = "invalid_literal";
                return false;
            }
            if (c == 'f')
            {
                if (pos + 5 <= text.Length && string.CompareOrdinal(text, pos, "false", 0, 5) == 0)
                {
                    pos += 5;
                    value.Kind = 3;
                    value.Boolean = false;
                    return true;
                }
                error = "invalid_literal";
                return false;
            }
            if (c >= '0' && c <= '9')
            {
                int start = pos;
                while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
                if (pos < text.Length && (text[pos] == '.' || text[pos] == 'e' || text[pos] == 'E' || text[pos] == '+' || text[pos] == '-'))
                {
                    error = "non_integer_number";
                    return false;
                }
                string token = text.Substring(start, pos - start);
                long parsed;
                if (!DirectLabText.TryParseDecimal(token, 0, long.MaxValue, out parsed))
                {
                    error = "invalid_integer";
                    return false;
                }
                value.Kind = 2;
                value.Integer = parsed;
                return true;
            }
            error = "unsupported_value";
            return false;
        }

        private static bool TryParseString(string text, ref int pos, int maxLength, out string value, out string error)
        {
            value = null;
            error = null;
            if (pos >= text.Length || text[pos] != '"') { error = "expected_string"; return false; }
            pos++;
            int start = pos;
            while (pos < text.Length && text[pos] != '"')
            {
                char c = text[pos];
                if (c < 0x20 || c > 0x7E || c == '\\') { error = "invalid_string_character"; return false; }
                pos++;
                if (pos - start > maxLength) { error = "string_too_long"; return false; }
            }
            if (pos >= text.Length) { error = "unterminated_string"; return false; }
            value = text.Substring(start, pos - start);
            pos++;
            return true;
        }

        private static void SkipWhitespace(string text, ref int pos)
        {
            while (pos < text.Length)
            {
                char c = text[pos];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') pos++;
                else break;
            }
        }
    }

    /// <summary>Builds the fixed native command grammar from validated fields only.</summary>
    internal static class DirectLabCommands
    {
        internal static bool TryOpen(string session, out string command, out string error)
        {
            return TrySimple("open", session, out command, out error);
        }

        internal static bool TryStart(string session, bool send, string localIp, string peerIp, int port, string peerPin,
            long bytes, string path, long androidSeq, long windowsSeq, long ageMs, string flags, out string command, out string error)
        {
            return TryStart(session, send, localIp, peerIp, port, peerPin, bytes, path, androidSeq, windowsSeq, ageMs, flags, null, null, out command, out error);
        }

        // Selected-file mode appends exactly two final tokens (NAME_HEX SHA256) to the
        // normal start command. Generated mode passes null for both and is unchanged.
        internal static bool TryStart(string session, bool send, string localIp, string peerIp, int port, string peerPin,
            long bytes, string path, long androidSeq, long windowsSeq, long ageMs, string flags, string selectionNameHex,
            string selectionSha256, out string command, out string error)
        {
            command = null;
            error = null;
            if (!ValidateSession(session, out error)) return false;
            if (!DirectLabText.IsCanonicalPrivateIPv4(localIp) || !DirectLabText.IsCanonicalPrivateIPv4(peerIp) || localIp == peerIp)
            {
                error = "invalid_endpoints";
                return false;
            }
            if (port < 1 || port > 65535) { error = "invalid_port"; return false; }
            if (!DirectLabText.IsLowerHex(peerPin, DirectLabText.PinHexLength)) { error = "invalid_peer_pin"; return false; }
            if (!DirectLabText.ValidSize(bytes) || (bytes > DirectLabText.MaxTestBytes && selectionNameHex == null)) { error = "invalid_bytes"; return false; }
            if (androidSeq < 0 || androidSeq > int.MaxValue || windowsSeq < 0 || windowsSeq > int.MaxValue) { error = "invalid_samples"; return false; }
            if (ageMs < 0 || ageMs > int.MaxValue) { error = "invalid_age"; return false; }
            if (!string.Equals(flags, DirectLabText.Flags, StringComparison.Ordinal)) { error = "invalid_flags"; return false; }
            string pathHex;
            if (!TryEncodePath(path, out pathHex, out error)) return false;
            bool selected = selectionNameHex != null || selectionSha256 != null;
            if (selected)
            {
                if (selectionNameHex == null || selectionSha256 == null) { error = "incomplete_selection_binding"; return false; }
                string decodedName;
                if (!DirectLabSelectionName.TryDecodeHexName(selectionNameHex, out decodedName, out error)) return false;
                if (!DirectLabText.IsLowerHex(selectionSha256, DirectLabText.Sha256HexLength)) { error = "invalid_sha256"; return false; }
            }
            command = "start " + session + " " + (send ? "send" : "receive") + " " + localIp + " " + peerIp + " "
                + port.ToString(CultureInfo.InvariantCulture) + " " + peerPin + " " + bytes.ToString(CultureInfo.InvariantCulture)
                + " " + pathHex + " " + androidSeq.ToString(CultureInfo.InvariantCulture) + " " + windowsSeq.ToString(CultureInfo.InvariantCulture)
                + " " + ageMs.ToString(CultureInfo.InvariantCulture) + " " + flags;
            if (selected) command += " " + selectionNameHex + " " + selectionSha256;
            return true;
        }

        internal static bool TryRenew(string session, long androidSeq, long windowsSeq, long ageMs, string flags, out string command, out string error)
        {
            command = null;
            error = null;
            if (!ValidateSession(session, out error)) return false;
            if (androidSeq < 0 || androidSeq > int.MaxValue || windowsSeq < 0 || windowsSeq > int.MaxValue) { error = "invalid_samples"; return false; }
            if (ageMs < 0 || ageMs > int.MaxValue) { error = "invalid_age"; return false; }
            if (!string.Equals(flags, DirectLabText.Flags, StringComparison.Ordinal)) { error = "invalid_flags"; return false; }
            command = "renew " + session + " " + androidSeq.ToString(CultureInfo.InvariantCulture) + " "
                + windowsSeq.ToString(CultureInfo.InvariantCulture) + " " + ageMs.ToString(CultureInfo.InvariantCulture) + " " + flags;
            return true;
        }

        internal static bool TryAccept(string session, out string command, out string error) { return TrySimple("accept", session, out command, out error); }
        internal static bool TryDecline(string session, out string command, out string error) { return TrySimple("decline", session, out command, out error); }
        internal static bool TryCancel(string session, out string command, out string error) { return TrySimple("cancel", session, out command, out error); }
        internal static bool TryClose(string session, out string command, out string error) { return TrySimple("close", session, out command, out error); }
        internal static bool TryStatus(string session, out string command, out string error) { return TrySimple("status", session, out command, out error); }

        // Optional receiver timing query. Old engines answer "error ..." (or do not export the
        // direct ABI at all); callers must treat any non-"timing ..." reply as absent timing.
        internal static bool TryTiming(string session, out string command, out string error) { return TrySimple("timing", session, out command, out error); }

        private static bool TrySimple(string verb, string session, out string command, out string error)
        {
            command = null;
            error = null;
            if (verb != "open" && verb != "accept" && verb != "decline" && verb != "cancel" && verb != "close" && verb != "status" && verb != "timing")
            {
                error = "invalid_verb";
                return false;
            }
            if (!ValidateSession(session, out error)) return false;
            command = verb + " " + session;
            return true;
        }

        private static bool ValidateSession(string session, out string error)
        {
            error = null;
            if (!DirectLabText.IsLowerHex(session, DirectLabText.SessionHexLength))
            {
                error = "invalid_session";
                return false;
            }
            return true;
        }

        private static bool TryEncodePath(string path, out string hex, out string error)
        {
            hex = null;
            error = null;
            if (string.IsNullOrEmpty(path) || path.Length > 1024) { error = "invalid_path"; return false; }
            char[] invalid = Path.GetInvalidPathChars();
            for (int i = 0; i < path.Length; i++)
            {
                char c = path[i];
                if (c < 0x20 || c == '\0' || Array.IndexOf(invalid, c) >= 0) { error = "invalid_path"; return false; }
            }
            string full;
            try
            {
                if (!Path.IsPathRooted(path)) { error = "invalid_path"; return false; }
                full = Path.GetFullPath(path);
            }
            catch (Exception) { error = "invalid_path"; return false; }
            hex = DirectLabText.HexEncodeUtf8(full);
            return true;
        }
    }

    internal enum DirectLabNativeStatusKind
    {
        Idle = 0,
        Starting = 1,
        Listening = 2,
        Offer = 3,
        Progress = 4,
        Done = 5,
        Error = 6
    }

    internal sealed class DirectLabNativeStatus
    {
        internal DirectLabNativeStatusKind Kind;
        internal string Raw;
        internal string OfferName;
        internal long OfferBytes;
        internal long ProgressDone;
        internal long ProgressTotal;
        internal long DoneBytes;
        internal long ElapsedNs;
        internal string Sha256Hex;
        internal string ReceiptHex;
        internal string ReceiptText;
        internal string ErrorCode;
    }

    internal static class DirectLabStatusParser
    {
        internal const int MaxStatusChars = 65536;

        internal static bool TryParse(string response, out DirectLabNativeStatus status, out string error)
        {
            status = null;
            error = null;
            if (string.IsNullOrEmpty(response) || response.Length > MaxStatusChars) { error = "empty_or_oversize_status"; return false; }
            for (int i = 0; i < response.Length; i++)
            {
                char c = response[i];
                if (c != ' ' && (c < 0x21 || c > 0x7E)) { error = "invalid_status_character"; return false; }
            }
            if (response[0] == ' ' || response[response.Length - 1] == ' ' || response.IndexOf("  ", StringComparison.Ordinal) >= 0)
            {
                error = "invalid_status_spacing";
                return false;
            }
            string[] parts = response.Split(' ');
            DirectLabNativeStatus parsed = new DirectLabNativeStatus { Raw = response };
            switch (parts[0])
            {
                case "idle":
                    if (parts.Length != 1) { error = "invalid_status_arity"; return false; }
                    parsed.Kind = DirectLabNativeStatusKind.Idle;
                    status = parsed;
                    return true;
                case "starting":
                    if (parts.Length != 1) { error = "invalid_status_arity"; return false; }
                    parsed.Kind = DirectLabNativeStatusKind.Starting;
                    status = parsed;
                    return true;
                case "listening":
                    if (parts.Length != 1) { error = "invalid_status_arity"; return false; }
                    parsed.Kind = DirectLabNativeStatusKind.Listening;
                    status = parsed;
                    return true;
                case "offer":
                    {
                        if (parts.Length != 3) { error = "invalid_status_arity"; return false; }
                        string name;
                        if (!DirectLabText.TryHexDecodeUtf8(parts[1], 1024, out name, out error)) return false;
                        long bytes;
                        if (!DirectLabText.TryParseDecimal(parts[2], 1, DirectLabText.MaxFileBytes, out bytes) || !DirectLabText.ValidSize(bytes)) { error = "invalid_offer_bytes"; return false; }
                        parsed.Kind = DirectLabNativeStatusKind.Offer;
                        parsed.OfferName = name;
                        parsed.OfferBytes = bytes;
                        status = parsed;
                        return true;
                    }
                case "progress":
                    {
                        if (parts.Length != 3) { error = "invalid_status_arity"; return false; }
                        long done, total;
                        if (!DirectLabText.TryParseDecimal(parts[1], 0, DirectLabText.MaxFileBytes, out done)) { error = "invalid_progress_done"; return false; }
                        if (!DirectLabText.TryParseDecimal(parts[2], 1, DirectLabText.MaxFileBytes, out total) || !DirectLabText.ValidSize(total)) { error = "invalid_progress_total"; return false; }
                        if (done > total) { error = "progress_exceeds_total"; return false; }
                        parsed.Kind = DirectLabNativeStatusKind.Progress;
                        parsed.ProgressDone = done;
                        parsed.ProgressTotal = total;
                        status = parsed;
                        return true;
                    }
                case "done":
                    {
                        if (parts.Length != 5) { error = "invalid_status_arity"; return false; }
                        long bytes, elapsed;
                        if (!DirectLabText.TryParseDecimal(parts[1], 1, DirectLabText.MaxFileBytes, out bytes) || !DirectLabText.ValidSize(bytes)) { error = "invalid_done_bytes"; return false; }
                        if (!DirectLabText.TryParseDecimal(parts[2], 0, long.MaxValue, out elapsed)) { error = "invalid_elapsed"; return false; }
                        if (!DirectLabText.IsLowerHex(parts[3], DirectLabText.Sha256HexLength)) { error = "invalid_sha256"; return false; }
                        string receipt;
                        if (!DirectLabText.TryHexDecodeUtf8(parts[4], 8192, out receipt, out error)) return false;
                        parsed.Kind = DirectLabNativeStatusKind.Done;
                        parsed.DoneBytes = bytes;
                        parsed.ElapsedNs = elapsed;
                        parsed.Sha256Hex = parts[3];
                        parsed.ReceiptHex = parts[4];
                        parsed.ReceiptText = receipt;
                        status = parsed;
                        return true;
                    }
                case "error":
                    {
                        if (parts.Length != 2) { error = "invalid_status_arity"; return false; }
                        if (!DirectLabText.IsSafeErrorCode(parts[1])) { error = "invalid_error_code"; return false; }
                        parsed.Kind = DirectLabNativeStatusKind.Error;
                        parsed.ErrorCode = parts[1];
                        status = parsed;
                        return true;
                    }
                default:
                    error = "unknown_status";
                    return false;
            }
        }
    }

    /// <summary>
    /// Optional receiver timing from "timing SESSION" -> "timing PAYLOAD_NS VERIFIED_NS".
    /// PAYLOAD_NS is the monotonic approval-to-durable-write interval; VERIFIED_NS is
    /// approval-to-verification. Both must be positive and no larger than the overall
    /// done ELAPSED_NS, with payload <= verified. These are short-test diagnostics only,
    /// never a sustained throughput result.
    /// </summary>
    internal sealed class DirectLabTiming
    {
        internal long PayloadNs;
        internal long VerifiedNs;

        internal bool IsValidFor(long overallNs)
        {
            return PayloadNs > 0 && VerifiedNs > 0 && overallNs > 0
                && PayloadNs <= VerifiedNs && VerifiedNs <= overallNs;
        }

        /// <summary>Decimal MB/s (1 MB = 1,000,000 bytes) from a byte count and nanosecond interval.</summary>
        internal static double DecimalMegabytesPerSecond(long bytes, long nanoseconds)
        {
            if (bytes <= 0 || nanoseconds <= 0) return 0.0;
            return bytes * 1000.0 / nanoseconds;
        }

        internal static string FormatMegabytesPerSecond(double value)
        {
            if (double.IsNaN(value) || double.IsInfinity(value) || value < 0.0) return "0.000";
            return value.ToString("0.000", CultureInfo.InvariantCulture);
        }

        internal static string FormatMilliseconds(long nanoseconds)
        {
            if (nanoseconds < 0) nanoseconds = 0;
            return (nanoseconds / 1000000.0).ToString("0.000", CultureInfo.InvariantCulture);
        }
    }

    internal static class DirectLabTimingParser
    {
        internal const int MaxTimingChars = 128;

        internal static bool TryParse(string response, out DirectLabTiming timing, out string error)
        {
            timing = null;
            error = null;
            if (string.IsNullOrEmpty(response) || response.Length > MaxTimingChars) { error = "empty_or_oversize_timing"; return false; }
            for (int i = 0; i < response.Length; i++)
            {
                char c = response[i];
                if (c < 0x20 || c > 0x7E) { error = "invalid_timing_character"; return false; }
            }
            if (response[0] == ' ' || response[response.Length - 1] == ' ' || response.IndexOf("  ", StringComparison.Ordinal) >= 0)
            {
                error = "invalid_timing_spacing";
                return false;
            }
            string[] parts = response.Split(' ');
            if (parts.Length != 3 || !string.Equals(parts[0], "timing", StringComparison.Ordinal)) { error = "invalid_timing_form"; return false; }
            long payload, verified;
            if (!DirectLabText.TryParseDecimal(parts[1], 1, long.MaxValue, out payload)) { error = "invalid_payload_ns"; return false; }
            if (!DirectLabText.TryParseDecimal(parts[2], 1, long.MaxValue, out verified)) { error = "invalid_verified_ns"; return false; }
            timing = new DirectLabTiming { PayloadNs = payload, VerifiedNs = verified };
            return true;
        }
    }

    internal interface IDirectNativeClient : IDisposable
    {
        bool TryExecute(string command, out string response, out string error);
    }

    /// <summary>
    /// Calls the trusted engine DLL (same fastshare_engine.dll as NativeTransfer).
    /// Only commands built by DirectLabCommands are ever passed; IPC text is never
    /// executed. A 0 return means error; UTF-8 output has no terminator.
    /// </summary>
    internal sealed class EngineDirectNativeClient : IDirectNativeClient
    {
        internal const string Library = "fastshare_engine.dll";
        internal const int OutputCapacity = 65536;
        internal const int MaxCommandBytes = 4096;

        [DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
        private static extern UIntPtr fastshare_direct_command(byte[] input, UIntPtr length, byte[] output, UIntPtr capacity);

        internal static bool EngineFilePresent()
        {
            try
            {
                return Environment.Is64BitProcess
                    && File.Exists(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, Library));
            }
            catch (Exception)
            {
                return false;
            }
        }

        public bool TryExecute(string command, out string response, out string error)
        {
            response = null;
            error = null;
            if (string.IsNullOrEmpty(command) || command.Length > MaxCommandBytes) { error = "invalid_command"; return false; }
            for (int i = 0; i < command.Length; i++)
            {
                char c = command[i];
                if (c < 0x20 || c > 0x7E) { error = "invalid_command"; return false; }
            }
            byte[] input = Encoding.ASCII.GetBytes(command);
            byte[] output = new byte[OutputCapacity];
            UIntPtr written;
            try
            {
                written = fastshare_direct_command(input, (UIntPtr)input.Length, output, (UIntPtr)output.Length);
            }
            catch (EntryPointNotFoundException)
            {
                error = "direct_command_unavailable";
                return false;
            }
            catch (DllNotFoundException)
            {
                error = "engine_missing";
                return false;
            }
            catch (BadImageFormatException)
            {
                error = "engine_incompatible";
                return false;
            }
            catch (Exception)
            {
                error = "native_call_failed";
                return false;
            }
            ulong count = written.ToUInt64();
            if (count == 0) { error = "native_error"; return false; }
            if (count > (ulong)output.Length) { error = "native_overflow"; return false; }
            try
            {
                response = new UTF8Encoding(false, true).GetString(output, 0, (int)count);
            }
            catch (DecoderFallbackException)
            {
                error = "native_invalid_utf8";
                return false;
            }
            if (string.IsNullOrEmpty(response)) { error = "native_empty"; return false; }
            return true;
        }

        public void Dispose()
        {
        }
    }

    /// <summary>Fixed app-private locations and atomic file helpers for the Direct lab bridge.</summary>
    internal static class DirectLabPaths
    {
        internal const string BridgeFolderName = "direct-bridge";
        internal const string FilesFolderName = "direct-files";
        internal const string RequestFileName = "file-request.json";
        internal const string ClaimedFileName = "file-request.claimed";
        internal const string StatusFileName = "file-status.json";
        internal const string WorkerFileName = "worker.json";

        internal static string BridgeDirectory(string appDataRoot)
        {
            return Path.Combine(appDataRoot, BridgeFolderName);
        }

        internal static string RequestPath(string appDataRoot)
        {
            return Path.Combine(BridgeDirectory(appDataRoot), RequestFileName);
        }

        internal static string ClaimedPath(string appDataRoot)
        {
            return Path.Combine(BridgeDirectory(appDataRoot), ClaimedFileName);
        }

        internal static string StatusPath(string appDataRoot)
        {
            return Path.Combine(BridgeDirectory(appDataRoot), StatusFileName);
        }

        // Fixed app-private heartbeat location. No IPC or user input selects this path.
        internal static string WorkerPath(string appDataRoot)
        {
            return Path.Combine(BridgeDirectory(appDataRoot), WorkerFileName);
        }

        internal static bool TrySessionDirectory(string appDataRoot, string session, out string directory, out string error)
        {
            directory = null;
            error = null;
            if (string.IsNullOrWhiteSpace(appDataRoot) || !Path.IsPathRooted(appDataRoot)) { error = "invalid_app_data_root"; return false; }
            if (!DirectLabText.IsLowerHex(session, DirectLabText.SessionHexLength)) { error = "invalid_session"; return false; }
            try
            {
                string filesRoot = Path.GetFullPath(Path.Combine(appDataRoot, FilesFolderName));
                string candidate = Path.GetFullPath(Path.Combine(filesRoot, session));
                string prefix = filesRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
                if (!candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) { error = "path_outside_root"; return false; }
                directory = candidate;
                return true;
            }
            catch (Exception)
            {
                error = "invalid_path";
                return false;
            }
        }
    }

    internal static class AtomicFile
    {
        private const uint MOVEFILE_REPLACE_EXISTING = 0x1;
        private const uint MOVEFILE_WRITE_THROUGH = 0x8;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileExW(string existingFileName, string newFileName, uint flags);

        internal static void WriteAllBytesAtomic(string path, byte[] bytes)
        {
            string directory = Path.GetDirectoryName(path);
            if (string.IsNullOrEmpty(directory)) throw new InvalidOperationException("Target folder is missing.");
            Directory.CreateDirectory(directory);
            string temp = Path.Combine(directory, Path.GetFileName(path) + ".tmp-" + Guid.NewGuid().ToString("N"));
            try
            {
                using (FileStream stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    stream.Write(bytes, 0, bytes.Length);
                    stream.Flush(true);
                }
                if (!MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                {
                    int code = Marshal.GetLastWin32Error();
                    if (File.Exists(path))
                    {
                        File.Replace(temp, path, null, true);
                    }
                    else
                    {
                        File.Move(temp, path);
                    }
                }
            }
            finally
            {
                try { if (File.Exists(temp)) File.Delete(temp); } catch (Exception) { }
            }
        }

        // Same temp-file + atomic replace protocol without a durable flush. Used only for
        // the high-frequency worker heartbeat, where freshness matters and partial reads
        // are prevented by the atomic rename.
        internal static void WriteAllBytesAtomicFast(string path, byte[] bytes)
        {
            string directory = Path.GetDirectoryName(path);
            if (string.IsNullOrEmpty(directory)) throw new InvalidOperationException("Target folder is missing.");
            Directory.CreateDirectory(directory);
            string temp = Path.Combine(directory, Path.GetFileName(path) + ".tmp-" + Guid.NewGuid().ToString("N"));
            try
            {
                using (FileStream stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.None))
                {
                    stream.Write(bytes, 0, bytes.Length);
                }
                bool moved = false;
                for (int attempt = 0; attempt < 4 && !moved; attempt++)
                {
                    if (MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING)) { moved = true; break; }
                    int code = Marshal.GetLastWin32Error();
                    // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION / ERROR_ACCESS_DENIED:
                    // a concurrent reader may hold the previous file briefly.
                    if (code != 32 && code != 33 && code != 5) break;
                    Thread.Sleep(1);
                }
                if (!moved)
                {
                    if (File.Exists(path))
                    {
                        File.Replace(temp, path, null, false);
                    }
                    else
                    {
                        File.Move(temp, path);
                    }
                }
            }
            finally
            {
                try { if (File.Exists(temp)) File.Delete(temp); } catch (Exception) { }
            }
        }
    }

    internal sealed class DirectLabWorkerHeartbeatRecord
    {
        internal int Version;
        internal int Pid;
        internal long Seq;
        internal long TickMs;
        internal bool Armed;
    }

    /// <summary>
    /// Fixed-schema background worker heartbeat published atomically as
    /// direct-bridge/worker.json while the Direct lab is armed. The compact
    /// UTF-8 (no BOM) object has exactly version, pid, seq, tick_ms and armed;
    /// tick_ms is a GetTickCount64 tick and readers require age &lt; 500 ms.
    /// </summary>
    internal static class DirectLabWorkerHeartbeat
    {
        internal const int Version = 1;
        internal const int MaxAgeMs = 500;
        internal const int WriteIntervalMs = 25;
        internal const int MaxLoopSleepMs = 50;
        internal const int MaxBytes = 4096;
        internal const string Prefix = "{\"version\":1,\"pid\":";
        internal const string SeqMarker = ",\"seq\":";
        internal const string TickMarker = ",\"tick_ms\":";
        internal const string Suffix = ",\"armed\":true}";

        internal static byte[] BuildPayload(int pid, long seq, long tickMs)
        {
            if (pid <= 0) throw new ArgumentOutOfRangeException("pid");
            if (seq <= 0) throw new ArgumentOutOfRangeException("seq");
            if (tickMs < 0) throw new ArgumentOutOfRangeException("tickMs");
            string json = Prefix + pid.ToString(CultureInfo.InvariantCulture)
                + SeqMarker + seq.ToString(CultureInfo.InvariantCulture)
                + TickMarker + tickMs.ToString(CultureInfo.InvariantCulture)
                + Suffix;
            return new UTF8Encoding(false).GetBytes(json);
        }

        internal static bool IsFresh(long tickMs, long nowTickMs)
        {
            return tickMs >= 0 && nowTickMs >= tickMs && nowTickMs - tickMs < MaxAgeMs;
        }

        internal static bool TryValidate(byte[] bytes, long nowTickMs, out DirectLabWorkerHeartbeatRecord record, out string error)
        {
            record = null;
            error = null;
            if (bytes == null || bytes.Length == 0) { error = "empty_heartbeat"; return false; }
            if (bytes.Length > MaxBytes) { error = "heartbeat_too_large"; return false; }
            if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) { error = "bom_not_allowed"; return false; }
            string text;
            try { text = new UTF8Encoding(false, true).GetString(bytes); }
            catch (DecoderFallbackException) { error = "invalid_utf8"; return false; }
            if (!text.StartsWith(Prefix, StringComparison.Ordinal)) { error = "invalid_heartbeat"; return false; }
            int pos = Prefix.Length;
            long pid;
            if (!TryReadDecimal(text, ref pos, 1, int.MaxValue, out pid)) { error = "invalid_pid"; return false; }
            if (pos + SeqMarker.Length > text.Length || string.CompareOrdinal(text, pos, SeqMarker, 0, SeqMarker.Length) != 0) { error = "invalid_heartbeat"; return false; }
            pos += SeqMarker.Length;
            long seq;
            if (!TryReadDecimal(text, ref pos, 1, long.MaxValue, out seq)) { error = "invalid_seq"; return false; }
            if (pos + TickMarker.Length > text.Length || string.CompareOrdinal(text, pos, TickMarker, 0, TickMarker.Length) != 0) { error = "invalid_heartbeat"; return false; }
            pos += TickMarker.Length;
            long tickMs;
            if (!TryReadDecimal(text, ref pos, 0, long.MaxValue, out tickMs)) { error = "invalid_tick"; return false; }
            string tail = text.Substring(pos);
            if (tail == ",\"armed\":false}") { error = "not_armed"; return false; }
            if (!string.Equals(tail, Suffix, StringComparison.Ordinal)) { error = "invalid_heartbeat"; return false; }
            if (nowTickMs < tickMs) { error = "future_tick"; return false; }
            if (nowTickMs - tickMs >= MaxAgeMs) { error = "stale_heartbeat"; return false; }
            record = new DirectLabWorkerHeartbeatRecord
            {
                Version = Version,
                Pid = (int)pid,
                Seq = seq,
                TickMs = tickMs,
                Armed = true
            };
            return true;
        }

        private static bool TryReadDecimal(string text, ref int pos, long min, long max, out long value)
        {
            value = 0;
            int start = pos;
            if (pos >= text.Length || text[pos] < '0' || text[pos] > '9') return false;
            if (text[pos] == '0' && pos + 1 < text.Length && text[pos + 1] >= '0' && text[pos + 1] <= '9') return false;
            while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9')
            {
                int digit = text[pos] - '0';
                if (value > (max - digit) / 10) return false;
                value = value * 10 + digit;
                pos++;
            }
            if (pos == start || value < min || value > max)
            {
                value = 0;
                return false;
            }
            return true;
        }
    }

    /// <summary>
    /// The only payload this lab may create: direct-test.bin with byte[i] = i % 251
    /// under direct-files/&lt;session&gt;/, or an empty received/ subdirectory.
    /// </summary>
    internal static class DirectLabGeneratedFile
    {
        internal const string FileName = "direct-test.bin";
        internal const string ReceivedFolderName = "received";
        internal const int MaxBytes = DirectLabText.MaxTestBytes;

        internal static byte PatternByte(int index)
        {
            return (byte)(index % 251);
        }

        internal static string SendFilePath(string appDataRoot, string session)
        {
            string directory, error;
            if (!DirectLabPaths.TrySessionDirectory(appDataRoot, session, out directory, out error)) return null;
            return Path.Combine(directory, FileName);
        }

        internal static string ReceiveDirectoryPath(string appDataRoot, string session)
        {
            string directory, error;
            if (!DirectLabPaths.TrySessionDirectory(appDataRoot, session, out directory, out error)) return null;
            return Path.Combine(directory, ReceivedFolderName);
        }

        internal static bool SessionDirectoryExists(string appDataRoot, string session)
        {
            string directory, error;
            if (!DirectLabPaths.TrySessionDirectory(appDataRoot, session, out directory, out error)) return true;
            return Directory.Exists(directory) || File.Exists(directory);
        }

        internal static bool TryWriteSendArtifact(string appDataRoot, string session, long bytes, out string path, out string sha256, out string error)
        {
            path = null;
            sha256 = null;
            error = null;
            if (bytes < 1 || bytes > MaxBytes) { error = "invalid_bytes"; return false; }
            string directory;
            if (!DirectLabPaths.TrySessionDirectory(appDataRoot, session, out directory, out error)) return false;
            if (Directory.Exists(directory) || File.Exists(directory)) { error = "session_directory_exists"; return false; }
            try
            {
                Directory.CreateDirectory(directory);
                path = Path.Combine(directory, FileName);
                byte[] chunk = new byte[251 * 256];
                for (int i = 0; i < chunk.Length; i++) chunk[i] = (byte)(i % 251);
                using (SHA256 hasher = SHA256.Create())
                using (FileStream stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    int written = 0;
                    while (written < bytes)
                    {
                        int count = (int)Math.Min(chunk.Length, bytes - written);
                        stream.Write(chunk, 0, count);
                        hasher.TransformBlock(chunk, 0, count, null, 0);
                        written += count;
                    }
                    hasher.TransformFinalBlock(new byte[0], 0, 0);
                    stream.Flush(true);
                    sha256 = DirectLabText.ToLowerHex(hasher.Hash);
                }
                return true;
            }
            catch (Exception)
            {
                path = null;
                sha256 = null;
                error = "artifact_write_failed";
                return false;
            }
        }

        internal static bool TryCreateReceiveDirectory(string appDataRoot, string session, out string directory, out string error)
        {
            directory = null;
            error = null;
            string sessionDirectory;
            if (!DirectLabPaths.TrySessionDirectory(appDataRoot, session, out sessionDirectory, out error)) return false;
            if (Directory.Exists(sessionDirectory) || File.Exists(sessionDirectory)) { error = "session_directory_exists"; return false; }
            try
            {
                Directory.CreateDirectory(sessionDirectory);
                directory = Path.Combine(sessionDirectory, ReceivedFolderName);
                Directory.CreateDirectory(directory);
                if (Directory.GetFileSystemEntries(directory).Length != 0)
                {
                    error = "receive_directory_not_empty";
                    return false;
                }
                return true;
            }
            catch (Exception)
            {
                directory = null;
                error = "artifact_create_failed";
                return false;
            }
        }

        internal static string ComputeFileSha256(string path)
        {
            using (SHA256 hasher = SHA256.Create())
            using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                byte[] hash = hasher.ComputeHash(stream);
                return DirectLabText.ToLowerHex(hash);
            }
        }

        internal static bool TryVerifySendArtifact(string appDataRoot, string session, long bytes, string expectedSha256, out string error)
        {
            error = null;
            string path = SendFilePath(appDataRoot, session);
            if (path == null || !File.Exists(path)) { error = "send_file_missing"; return false; }
            FileInfo info = new FileInfo(path);
            if (info.Length != bytes) { error = "send_size_mismatch"; return false; }
            string actual;
            try { actual = ComputeFileSha256(path); }
            catch (Exception) { error = "send_hash_unreadable"; return false; }
            if (!string.Equals(actual, expectedSha256, StringComparison.Ordinal)) { error = "send_hash_mismatch"; return false; }
            return true;
        }

        internal static bool TryVerifyReceivedArtifact(string appDataRoot, string session, long bytes, string expectedSha256, out string error)
        {
            error = null;
            string directory = ReceiveDirectoryPath(appDataRoot, session);
            if (directory == null || !Directory.Exists(directory)) { error = "received_directory_missing"; return false; }
            string[] entries;
            try { entries = Directory.GetFileSystemEntries(directory); }
            catch (Exception) { error = "received_unreadable"; return false; }
            if (entries.Length != 1) { error = "received_unexpected_entries"; return false; }
            string file = entries[0];
            if (!File.Exists(file) || !string.Equals(Path.GetFileName(file), FileName, StringComparison.OrdinalIgnoreCase))
            {
                error = "received_unexpected_file";
                return false;
            }
            FileInfo info;
            try { info = new FileInfo(file); }
            catch (Exception) { error = "received_unreadable"; return false; }
            if (info.Length != bytes) { error = "received_size_mismatch"; return false; }
            string actual;
            try { actual = ComputeFileSha256(file); }
            catch (Exception) { error = "received_hash_unreadable"; return false; }
            if (!string.Equals(actual, expectedSha256, StringComparison.Ordinal)) { error = "received_hash_mismatch"; return false; }
            return true;
        }
    }
}
