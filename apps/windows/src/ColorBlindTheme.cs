using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace FastShare.Windows
{
    public enum AppearanceMode
    {
        Default,
        RedGreen,
        BlueYellow,
        HighContrast
    }

    /// <summary>Separate per-user appearance preference (LocalAppData FastShare appearance.json). No device/identity/network state.</summary>
    public static class AppearancePreferences
    {
        public static AppearanceMode LoadMode(EnginePaths paths)
        {
            if (paths == null) return AppearanceMode.Default;
            try
            {
                string path = paths.AppearanceFile;
                if (!File.Exists(path)) return AppearanceMode.Default;
                string text = File.ReadAllText(path).Trim();
                if (text.Length == 0 || text.Length > 1024) return AppearanceMode.Default;
                AppearanceMode mode;
                if (Enum.TryParse<AppearanceMode>(ReadString(text, "mode"), true, out mode)) return mode;
                if (text.IndexOf("colorBlindMode\":true", StringComparison.OrdinalIgnoreCase) >= 0 || text.IndexOf("colorBlindMode=true", StringComparison.OrdinalIgnoreCase) >= 0) return AppearanceMode.RedGreen;
                return AppearanceMode.Default;
            }
            catch (Exception) { return AppearanceMode.Default; }
        }

        public static string ModeKey(AppearanceMode mode)
        {
            switch (mode)
            {
                case AppearanceMode.RedGreen: return "redGreen";
                case AppearanceMode.BlueYellow: return "blueYellow";
                case AppearanceMode.HighContrast: return "highContrast";
                default: return "default";
            }
        }

        /// <summary>Writes only the app's own appearance preference. Read-only default load never creates folders.</summary>
        public static bool SaveMode(EnginePaths paths, AppearanceMode mode)
        {
            if (paths == null) return false;
            try
            {
                paths.EnsureDirectories();
                string target = paths.AppearanceFile;
                string temp = target + ".tmp-" + Guid.NewGuid().ToString("N");
                File.WriteAllText(temp, "{\"version\":2,\"mode\":\"" + ModeKey(mode) + "\"}", new UTF8Encoding(false));
                if (File.Exists(target)) File.Copy(temp, target, true);
                else File.Move(temp, target);
                if (File.Exists(temp)) { try { File.Delete(temp); } catch (Exception) { } }
                return true;
            }
            catch (Exception) { return false; }
        }

        public static bool LoadColorBlindMode(EnginePaths paths) { return LoadMode(paths) != AppearanceMode.Default; }
        public static bool SaveColorBlindMode(EnginePaths paths, bool enabled) { return SaveMode(paths, enabled ? AppearanceMode.RedGreen : AppearanceMode.Default); }

        private static string ReadString(string json, string key)
        {
            string needle = "\"" + key + "\":\"";
            int start = json.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
            if (start < 0) return null;
            start += needle.Length;
            int end = json.IndexOf('"', start);
            if (end < 0) return null;
            return json.Substring(start, end - start);
        }
    }

    public sealed class ThemePalette
    {
        public Color Canvas, Soft, Border, Ink, Secondary, Disabled, DisabledBg;
        public Color Primary, PrimaryHover, PrimaryPressed, Highlight, Accent2, LightAccent;
        public Color SuccessBg, SuccessText, ErrorBg, ErrorText, ErrorBorder, Scrim;
    }

    /// <summary>
    /// Opt-in accessible appearance palettes applied live through dynamic theme brush resources and
    /// explicit palette colors for code-created visuals. Distinct palette per choice:
    /// Default (porcelain/cobalt), Red–green (blue #1646A9 + deep amber #874600 on cream #FFF2CD, ink #0D1930, white),
    /// Blue–yellow (dark teal + raspberry), High contrast (monochrome, strong borders and symbols).
    /// The visual tree is never rebuilt, QR bitmaps are never touched, and reduced motion stays independent.
    /// </summary>
    public static class ColorBlindTheme
    {
        // Backwards-compatible constants (Red–green palette).
        public static readonly Color Blue = Color.FromRgb(0x16, 0x46, 0xA9);
        public static readonly Color BluePressed = Color.FromRgb(0x0F, 0x34, 0x80);
        public static readonly Color Amber = Color.FromRgb(0x87, 0x46, 0x00);
        public static readonly Color Cream = Color.FromRgb(0xFF, 0xF2, 0xCD);
        public static readonly Color Canvas = Color.FromRgb(0xFF, 0xF9, 0xE9);
        public static readonly Color Ink = Color.FromRgb(0x0D, 0x19, 0x30);
        public static readonly Color SecondaryText = Color.FromRgb(0x5B, 0x43, 0x00);
        public static readonly Color Boundary = Color.FromRgb(0x6B, 0x5A, 0x2A);
        public static readonly Color Highlight = Color.FromRgb(0x1C, 0x55, 0xC4);
        public static readonly Color LightAmber = Color.FromRgb(0xE8, 0xC9, 0x7A);

        public static readonly ThemePalette DefaultPalette = new ThemePalette
        {
            Canvas = Hex(0xF5F7FC), Soft = Hex(0xEAF0FF), Border = Hex(0xDFE5F0), Ink = Hex(0x101B38), Secondary = Hex(0x536380),
            Disabled = Hex(0x93A0B7), DisabledBg = Hex(0xDCE4F5),
            Primary = Hex(0x2656E8), PrimaryHover = Hex(0x1943CC), PrimaryPressed = Hex(0x1537A8), Highlight = Hex(0x3E6BFF),
            Accent2 = Hex(0x65CFFF), LightAccent = Hex(0x9FB4E8),
            SuccessBg = Hex(0xE3F7EF), SuccessText = Hex(0x0A7F5C), ErrorBg = Hex(0xFDECEC), ErrorText = Hex(0xC9353B),
            ErrorBorder = Hex(0xF3C4C6), Scrim = Color.FromArgb(0x99, 0x10, 0x1B, 0x38)
        };

        public static readonly ThemePalette RedGreenPalette = new ThemePalette
        {
            Canvas = Hex(0xFFF9E9), Soft = Hex(0xFFF2CD), Border = Hex(0x6B5A2A), Ink = Hex(0x0D1930), Secondary = Hex(0x5B4300),
            Disabled = Hex(0x6B5A2A), DisabledBg = Hex(0xE8D9AE),
            Primary = Blue, PrimaryHover = BluePressed, PrimaryPressed = Hex(0x0B2A66), Highlight = Hex(0x1C55C4),
            Accent2 = Amber, LightAccent = Hex(0xE8C97A),
            SuccessBg = Hex(0xEAF2FF), SuccessText = Blue, ErrorBg = Hex(0xFCEBC8), ErrorText = Amber,
            ErrorBorder = Amber, Scrim = Color.FromArgb(0x99, 0x0D, 0x19, 0x30)
        };

        public static readonly ThemePalette BlueYellowPalette = new ThemePalette
        {
            Canvas = Hex(0xF1FAF7), Soft = Hex(0xD6F0E9), Border = Hex(0x0B4A43), Ink = Hex(0x06302B), Secondary = Hex(0x0E403A),
            Disabled = Hex(0x476862), DisabledBg = Hex(0xC3E2DA),
            Primary = Hex(0x075E54), PrimaryHover = Hex(0x064D45), PrimaryPressed = Hex(0x043C36), Highlight = Hex(0x0C7265),
            Accent2 = Hex(0xB0124A), LightAccent = Hex(0xE7A3BC),
            SuccessBg = Hex(0xDDF3EC), SuccessText = Hex(0x075E54), ErrorBg = Hex(0xFCE4EC), ErrorText = Hex(0xA01048),
            ErrorBorder = Hex(0xB0124A), Scrim = Color.FromArgb(0x99, 0x06, 0x30, 0x2B)
        };

        public static readonly ThemePalette HighContrastPalette = new ThemePalette
        {
            Canvas = Hex(0xFFFFFF), Soft = Hex(0xF2F2F2), Border = Hex(0x000000), Ink = Hex(0x000000), Secondary = Hex(0x000000),
            Disabled = Hex(0x3A3A3A), DisabledBg = Hex(0xE6E6E6),
            Primary = Hex(0x000000), PrimaryHover = Hex(0x262626), PrimaryPressed = Hex(0x000000), Highlight = Hex(0x000000),
            Accent2 = Hex(0x000000), LightAccent = Hex(0xD9D9D9),
            SuccessBg = Hex(0xE6E6E6), SuccessText = Hex(0x000000), ErrorBg = Hex(0xFAFAFA), ErrorText = Hex(0x000000),
            ErrorBorder = Hex(0x000000), Scrim = Color.FromArgb(0x99, 0x00, 0x00, 0x00)
        };

        private enum Role
        {
            Canvas, Soft, Border, Ink, Secondary, Disabled, DisabledBg, Primary, PrimaryHover, PrimaryPressed,
            Highlight, Accent2, LightAccent, SuccessBg, SuccessText, ErrorBg, ErrorText, ErrorBorder, Scrim
        }

        private static readonly Dictionary<Color, Role> DefaultRoleLookup = BuildDefaultRoleLookup();
        private static readonly Dictionary<string, Color> DefaultBrushColors = BuildDefaultBrushColors();

        public static Color Hex(uint value) { return Color.FromRgb((byte)(value >> 16), (byte)(value >> 8), (byte)value); }

        public static ThemePalette GetPalette(AppearanceMode mode)
        {
            switch (mode)
            {
                case AppearanceMode.RedGreen: return RedGreenPalette;
                case AppearanceMode.BlueYellow: return BlueYellowPalette;
                case AppearanceMode.HighContrast: return HighContrastPalette;
                default: return DefaultPalette;
            }
        }

        public static string DisplayName(AppearanceMode mode)
        {
            switch (mode)
            {
                case AppearanceMode.RedGreen: return "Red–green";
                case AppearanceMode.BlueYellow: return "Blue–yellow";
                case AppearanceMode.HighContrast: return "High contrast";
                default: return "Default";
            }
        }

        /// <summary>Folder artwork resource suffix for the palette; Default uses the base resource key.</summary>
        public static string ArtworkSuffix(AppearanceMode mode)
        {
            switch (mode)
            {
                case AppearanceMode.RedGreen: return "Cb";
                case AppearanceMode.BlueYellow: return "By";
                case AppearanceMode.HighContrast: return "Hc";
                default: return string.Empty;
            }
        }

        private static Color ColorOf(ThemePalette p, Role role)
        {
            switch (role)
            {
                case Role.Canvas: return p.Canvas;
                case Role.Soft: return p.Soft;
                case Role.Border: return p.Border;
                case Role.Ink: return p.Ink;
                case Role.Secondary: return p.Secondary;
                case Role.Disabled: return p.Disabled;
                case Role.DisabledBg: return p.DisabledBg;
                case Role.Primary: return p.Primary;
                case Role.PrimaryHover: return p.PrimaryHover;
                case Role.PrimaryPressed: return p.PrimaryPressed;
                case Role.Highlight: return p.Highlight;
                case Role.Accent2: return p.Accent2;
                case Role.LightAccent: return p.LightAccent;
                case Role.SuccessBg: return p.SuccessBg;
                case Role.SuccessText: return p.SuccessText;
                case Role.ErrorBg: return p.ErrorBg;
                case Role.ErrorText: return p.ErrorText;
                case Role.ErrorBorder: return p.ErrorBorder;
                default: return p.Scrim;
            }
        }

        /// <summary>Palette color lookup by semantic role name (used by tests and previews).</summary>
        public static Color RoleColor(ThemePalette palette, string role)
        {
            Role parsed = (Role)Enum.Parse(typeof(Role), role, true);
            return ColorOf(palette, parsed);
        }

        private static Dictionary<Color, Role> BuildDefaultRoleLookup()
        {
            Dictionary<Color, Role> m = new Dictionary<Color, Role>();
            Action<uint[], Role> addAll = delegate(uint[] colors, Role role) { foreach (uint c in colors) m[Hex(c)] = role; };
            addAll(new uint[] { 0xF5F7FC, 0xF3F6FB, 0xF3F7FF, 0xF7F7F2, 0xF8F9F5 }, Role.Canvas);
            addAll(new uint[] { 0xEAF0FF, 0xE9EEF9, 0xDCE6FA, 0xDCE7FF, 0xE1E9F8 }, Role.Soft);
            addAll(new uint[] { 0xDFE5F0, 0xD7DEEB, 0xE6ECF5 }, Role.Border);
            addAll(new uint[] { 0x101B38, 0x24365C }, Role.Ink);
            addAll(new uint[] { 0x536380 }, Role.Secondary);
            addAll(new uint[] { 0x93A0B7 }, Role.Disabled);
            addAll(new uint[] { 0xDCE4F5 }, Role.DisabledBg);
            addAll(new uint[] { 0x2656E8, 0xC9D8FA, 0xB9C9F5, 0xC9D8FF, 0xCAD8FA }, Role.Primary);
            addAll(new uint[] { 0x1943CC }, Role.PrimaryHover);
            addAll(new uint[] { 0x1537A8 }, Role.PrimaryPressed);
            addAll(new uint[] { 0x3E6BFF }, Role.Highlight);
            addAll(new uint[] { 0x65CFFF }, Role.Accent2);
            addAll(new uint[] { 0x9FB4E8, 0x9BE0FF }, Role.LightAccent);
            addAll(new uint[] { 0xE3F7EF }, Role.SuccessBg);
            addAll(new uint[] { 0x0A7F5C, 0x0A6B4B, 0x2F7D77 }, Role.SuccessText);
            addAll(new uint[] { 0xFDECEC, 0xFFF4D9, 0xFEF4F4, 0xFBE0E1 }, Role.ErrorBg);
            addAll(new uint[] { 0xC9353B, 0xE5484D, 0xAA3429, 0x8A5A00, 0x7A4A00 }, Role.ErrorText);
            addAll(new uint[] { 0xF3C4C6, 0xE4BBB5, 0xBFE3D5, 0xE8C97A }, Role.ErrorBorder);
            m[Color.FromArgb(0x99, 0x10, 0x1B, 0x38)] = Role.Scrim;
            m[Color.FromArgb(0x99, 0x17, 0x2C, 0x29)] = Role.Scrim;
            return m;
        }

        private static Dictionary<string, Color> BuildDefaultBrushColors()
        {
            // Every color literal used in MainWindow.xaml outside the DrawingImage artwork resources.
            string[] keys = new string[] {
                "101B38","1537A8","1943CC","24365C","2656E8","536380","65CFFF","93A0B7","99101B38",
                "B9C9F5","C9353B","C9D8FA","C9D8FF","CAD8FA","D7DEEB","DCE4F5","DCE6FA","DCE7FF",
                "DFE5F0","E1E9F8","E6ECF5","E9EEF9","EAF0FF","F2FFFFFF","F3C4C6","F3F6FB","F3F7FF",
                "F5F7FC","FBE0E1","FEF4F4","FFFFFF","874600","DCE7FF","FFF4D9","8A5A00","E8C97A"
            };
            Dictionary<string, Color> result = new Dictionary<string, Color>(StringComparer.OrdinalIgnoreCase);
            foreach (string key in keys)
            {
                uint value = uint.Parse(key, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                Color color;
                if (key.Length == 8) color = Color.FromArgb((byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value);
                else color = Hex(value);
                result[key] = color;
            }
            return result;
        }

        /// <summary>Maps a default-palette color to the selected appearance. Unknown decorative colors stay as-is; white stays white.</summary>
        public static Color MapFromDefault(Color color, AppearanceMode target)
        {
            if (target == AppearanceMode.Default) return color;
            if (color.A == 0) return color;
            if (color.R == 255 && color.G == 255 && color.B == 255) return color;
            Role role;
            if (!DefaultRoleLookup.TryGetValue(color, out role)) return color;
            return ColorOf(GetPalette(target), role);
        }

        public static Color MapColor(Color color, AppearanceMode target)
        {
            // Alias kept for callers that previously remapped arbitrary theme colors.
            return MapFromDefault(color, target);
        }

        public static Brush MapBrush(Brush brush, AppearanceMode target)
        {
            SolidColorBrush solid = brush as SolidColorBrush;
            if (solid == null) return brush;
            Color mapped = MapFromDefault(solid.Color, target);
            if (mapped == solid.Color) return brush;
            SolidColorBrush result = new SolidColorBrush(mapped);
            result.Opacity = solid.Opacity;
            result.Freeze();
            return result;
        }

        /// <summary>Updates the root resource brushes consumed by DynamicResource references across the live visual tree.</summary>
        public static void ApplyDynamicBrushes(ResourceDictionary resources, AppearanceMode target)
        {
            if (resources == null) return;
            foreach (KeyValuePair<string, Color> pair in DefaultBrushColors)
            {
                Color mapped = MapFromDefault(pair.Value, target);
                SolidColorBrush brush = new SolidColorBrush(mapped);
                brush.Freeze();
                resources["C_" + pair.Key.ToUpperInvariant()] = brush;
            }
        }

        public static double ContrastRatio(Color a, Color b)
        {
            double la = RelativeLuminance(a), lb = RelativeLuminance(b);
            double light = Math.Max(la, lb), dark = Math.Min(la, lb);
            return (light + 0.05) / (dark + 0.05);
        }

        private static double RelativeLuminance(Color color)
        {
            Func<byte, double> channel = delegate(byte value)
            {
                double c = value / 255.0;
                return c <= 0.03928 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
            };
            return 0.2126 * channel(color.R) + 0.7152 * channel(color.G) + 0.0722 * channel(color.B);
        }
    }
}
