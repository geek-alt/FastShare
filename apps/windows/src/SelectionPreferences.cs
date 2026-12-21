using System;
using System.IO;
using System.Text;

namespace FastShare.Windows
{
    /// <summary>Ephemeral-looking but persistent UI selection preference: which saved phone was last chosen, or explicit manual entry.</summary>
    public sealed class DeviceSelectionPreference
    {
        public string LastSelectedPin { get; set; }
        public bool Manual { get; set; }
        public bool ExplicitSelection { get; set; }
    }

    /// <summary>
    /// Tiny separate local UI preference (LocalAppData\FastShare\selection.json). It stores only
    /// the last explicitly selected saved-phone fingerprint or the manual-entry flag, so startup and
    /// mode changes can restore the right picker state. It never stores trust, identity, or manual pin text.
    /// </summary>
    public static class SelectionPreferences
    {
        public static DeviceSelectionPreference Load(EnginePaths paths)
        {
            DeviceSelectionPreference result = new DeviceSelectionPreference();
            if (paths == null) return result;
            try
            {
                string path = paths.SelectionFile;
                if (!File.Exists(path)) return result;
                string text = File.ReadAllText(path);
                if (string.IsNullOrWhiteSpace(text) || text.Length > 2048) return result;
                int idx = text.IndexOf("\"lastSelectedPin\":\"", StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                {
                    int start = idx + "\"lastSelectedPin\":\"".Length;
                    int end = text.IndexOf('"', start);
                    if (end > start)
                    {
                        string pin = text.Substring(start, end - start).Trim().ToLowerInvariant();
                        if (FastShareValidation.IsNormalizedPin(pin)) result.LastSelectedPin = pin;
                    }
                }
                bool manual;
                if (TryReadBool(text, "manual", out manual)) result.Manual = manual;
                bool explicitSelection;
                if (TryReadBool(text, "explicit", out explicitSelection)) result.ExplicitSelection = explicitSelection;
                if (!string.IsNullOrEmpty(result.LastSelectedPin)) result.ExplicitSelection = true;
                if (result.Manual) result.LastSelectedPin = null;
                return result;
            }
            catch (Exception)
            {
                return new DeviceSelectionPreference();
            }
        }

        /// <summary>Writes only the local picker preference; never contacts the engine or touches devices.json.</summary>
        public static bool Save(EnginePaths paths, DeviceSelectionPreference preference)
        {
            if (paths == null || preference == null) return false;
            try
            {
                paths.EnsureDirectories();
                string pin = preference.Manual ? string.Empty : (preference.LastSelectedPin ?? string.Empty);
                if (!string.IsNullOrEmpty(pin) && !FastShareValidation.IsNormalizedPin(pin)) pin = string.Empty;
                string json = "{\"version\":1,\"manual\":" + (preference.Manual ? "true" : "false")
                    + ",\"explicit\":" + (preference.ExplicitSelection || preference.Manual || !string.IsNullOrEmpty(pin) ? "true" : "false")
                    + ",\"lastSelectedPin\":\"" + pin + "\"}";
                string target = paths.SelectionFile;
                string temp = target + ".tmp-" + Guid.NewGuid().ToString("N");
                File.WriteAllText(temp, json, new UTF8Encoding(false));
                if (File.Exists(target)) File.Copy(temp, target, true);
                else File.Move(temp, target);
                if (File.Exists(temp)) { try { File.Delete(temp); } catch (Exception) { } }
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static bool TryReadBool(string text, string key, out bool value)
        {
            value = false;
            string needle = "\"" + key + "\":";
            int idx = text.IndexOf(needle, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return false;
            string tail = text.Substring(idx + needle.Length).TrimStart();
            if (tail.StartsWith("true", StringComparison.OrdinalIgnoreCase)) { value = true; return true; }
            if (tail.StartsWith("false", StringComparison.OrdinalIgnoreCase)) { value = false; return true; }
            return false;
        }
    }
}
