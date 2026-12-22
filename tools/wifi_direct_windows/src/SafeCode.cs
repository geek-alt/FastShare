using System;
using System.Globalization;
using System.Text;

namespace FastShare.WiFiDirect.Windows
{
    internal static class SafeCode
    {
        public static bool IsValid(string code)
        {
            if (string.IsNullOrEmpty(code) || code.Length > 64) return false;
            for (int i = 0; i < code.Length; i++)
            {
                char c = code[i];
                bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
                if (!ok) return false;
            }
            return true;
        }

        public static string Normalize(string code, string fallback)
        {
            return IsValid(code) ? code : fallback;
        }

        public static string Iso(DateTimeOffset value)
        {
            return value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
        }

        public static bool FixedTimeEquals(string left, string right)
        {
            if (left == null || right == null) return false;
            byte[] a = Encoding.UTF8.GetBytes(left);
            byte[] b = Encoding.UTF8.GetBytes(right);
            int diff = a.Length ^ b.Length;
            int length = Math.Min(a.Length, b.Length);
            for (int i = 0; i < length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }
    }

    public sealed class WiFiDirectDiagnosticException : Exception
    {
        public WiFiDirectDiagnosticException(string code)
            : base(SafeCode.Normalize(code, "diagnostic_failure"))
        {
            Code = SafeCode.Normalize(code, "diagnostic_failure");
        }

        public string Code { get; private set; }
    }
}
