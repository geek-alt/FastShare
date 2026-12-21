using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Threading.Tasks;

namespace FastShare.Windows
{
    /// <summary>
    /// One remembered device in this Windows user's local FastShare profile. The Pin is
    /// immutable after the profile is created: the only way a pin enters a profile is a
    /// completed pairing or an explicitly remembered verified transfer.
    /// </summary>
    public sealed class DeviceProfile
    {
        internal DeviceProfile(string id, string name, string pin, string address, bool paired, string addedUtc)
        {
            Id = id;
            Name = name;
            Pin = pin;
            Address = address ?? string.Empty;
            Paired = paired;
            AddedUtc = addedUtc ?? string.Empty;
        }

        public string Id { get; private set; }
        public string Name { get; private set; }
        public string Pin { get; private set; }
        public string Address { get; private set; }
        public bool Paired { get; private set; }
        public string AddedUtc { get; private set; }

        internal void UpdateAddress(string normalizedAddress)
        {
            Address = normalizedAddress ?? string.Empty;
        }

        internal void UpdateFromPairing(string name, string address)
        {
            Name = name;
            if (!string.IsNullOrEmpty(address)) Address = address;
            Paired = true;
        }
    }

    [DataContract]
    internal sealed class DeviceFileDto
    {
        [DataMember(Name = "version", Order = 0)] public int Version { get; set; }
        [DataMember(Name = "devices", Order = 1)] public List<DeviceDto> Devices { get; set; }
    }

    [DataContract]
    internal sealed class DeviceDto
    {
        [DataMember(Name = "id", Order = 0)] public string Id { get; set; }
        [DataMember(Name = "name", Order = 1)] public string Name { get; set; }
        [DataMember(Name = "pin", Order = 2)] public string Pin { get; set; }
        [DataMember(Name = "address", Order = 3)] public string Address { get; set; }
        [DataMember(Name = "paired", Order = 4)] public bool Paired { get; set; }
        [DataMember(Name = "addedUtc", Order = 5)] public string AddedUtc { get; set; }
    }

    /// <summary>
    /// Local device profile stored at %LOCALAPPDATA%\FastShare\devices.json. Loading is
    /// read-only and tolerant of a missing or damaged file. Saving only happens after an
    /// explicit user action (pairing completed, remember, forget, or editing an address).
    /// </summary>
    public sealed class DeviceStore
    {
        private const int CurrentVersion = 1;
        private readonly EnginePaths _paths;
        private readonly List<DeviceProfile> _devices = new List<DeviceProfile>();
        private readonly object _gate = new object();
        private bool _dirty;
        private Task _saveWorker;

        public bool LastSaveFailed { get; private set; }

        public DeviceStore(EnginePaths paths)
        {
            if (paths == null) throw new ArgumentNullException("paths");
            _paths = paths;
            Load();
        }

        public IList<DeviceProfile> Devices
        {
            get { return _devices.AsReadOnly(); }
        }

        public DeviceProfile Find(string id)
        {
            if (string.IsNullOrEmpty(id)) return null;
            foreach (DeviceProfile device in _devices)
            {
                if (string.Equals(device.Id, id, StringComparison.Ordinal)) return device;
            }
            return null;
        }

        public DeviceProfile FindByPin(string pin)
        {
            if (string.IsNullOrEmpty(pin)) return null;
            foreach (DeviceProfile device in _devices)
            {
                if (string.Equals(device.Pin, pin, StringComparison.Ordinal)) return device;
            }
            return null;
        }

        /// <summary>Adds a new profile. Existing profiles (and their pins) are never modified here.</summary>
        public DeviceProfile Add(string name, string pin, string address, bool paired)
        {
            string normalizedPin;
            string error;
            if (!FastShareValidation.TryNormalizePin(pin, out normalizedPin, out error) || normalizedPin != pin)
            {
                throw new ArgumentException("A normalized 64-character fingerprint is required.", "pin");
            }
            string normalizedAddress = NormalizeAddressOrEmpty(address);
            string cleanedName = MakeUniqueName(PairingOutputParser.SanitizeName(name), null);
            DeviceProfile profile = new DeviceProfile(
                Guid.NewGuid().ToString("N"),
                cleanedName,
                normalizedPin,
                normalizedAddress,
                paired,
                DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture));
            _devices.Add(profile);
            return profile;
        }

        /// <summary>
        /// Saves a peer that completed pairing. A fresh pairing may refresh the name and
        /// address for the same fingerprint and marks it as paired/trusted; the pin itself
        /// is identical and is never replaced by a different pin.
        /// </summary>
        public DeviceProfile SavePairedPeer(string name, string pin, string address)
        {
            DeviceProfile existing = FindByPin(pin);
            if (existing != null)
            {
                existing.UpdateFromPairing(PairingOutputParser.SanitizeName(name), NormalizeAddressOrEmpty(address));
                return existing;
            }
            DeviceProfile added = Add(name, pin, address, true);
            return added;
        }

        /// <summary>
        /// Remembers a fingerprint only after a manually pinned transfer was verified.
        /// If the fingerprint is already saved, that existing profile is returned untouched
        /// (its name, address, and pin are never overwritten silently).
        /// </summary>
        public DeviceProfile RememberVerified(string name, string pin, string address)
        {
            DeviceProfile existing = FindByPin(pin);
            if (existing != null) return existing;
            return Add(name, pin, address, false);
        }

        /// <summary>Changes only the address of a saved device. Returns false for an invalid address.</summary>
        public bool SetAddress(string id, string address)
        {
            DeviceProfile device = Find(id);
            if (device == null) return false;
            string trimmed = (address ?? string.Empty).Trim();
            if (trimmed.Length == 0)
            {
                device.UpdateAddress(string.Empty);
                return true;
            }
            string normalized;
            string error;
            if (!FastShareValidation.TryNormalizeIPv4(trimmed, out normalized, out error)) return false;
            device.UpdateAddress(normalized);
            return true;
        }

        public bool Remove(string id)
        {
            DeviceProfile device = Find(id);
            if (device == null) return false;
            return _devices.Remove(device);
        }

        private static string NormalizeAddressOrEmpty(string address)
        {
            if (string.IsNullOrWhiteSpace(address)) return string.Empty;
            string normalized;
            string error;
            if (FastShareValidation.TryNormalizeIPv4(address.Trim(), out normalized, out error)) return normalized;
            return string.Empty;
        }

        private string MakeUniqueName(string baseName, string excludeId)
        {
            string root = string.IsNullOrWhiteSpace(baseName) ? "Phone" : baseName.Trim();
            if (root.Length > 60) root = root.Substring(0, 60).Trim();
            string candidate = root;
            int suffix = 2;
            while (NameExists(candidate, excludeId))
            {
                candidate = root + " (" + suffix.ToString(CultureInfo.InvariantCulture) + ")";
                suffix++;
            }
            return candidate;
        }

        private bool NameExists(string name, string excludeId)
        {
            foreach (DeviceProfile device in _devices)
            {
                if (excludeId != null && string.Equals(device.Id, excludeId, StringComparison.Ordinal)) continue;
                if (string.Equals(device.Name, name, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private void Load()
        {
            try
            {
                string path = _paths.DevicesFile;
                if (!File.Exists(path)) return;
                byte[] bytes = File.ReadAllBytes(path);
                if (bytes.Length == 0 || bytes.Length > 1024 * 1024) return;
                DataContractJsonSerializer serializer = new DataContractJsonSerializer(typeof(DeviceFileDto));
                DeviceFileDto dto;
                using (MemoryStream stream = new MemoryStream(bytes))
                {
                    dto = serializer.ReadObject(stream) as DeviceFileDto;
                }
                if (dto == null || dto.Version != CurrentVersion || dto.Devices == null) return;
                foreach (DeviceDto item in dto.Devices)
                {
                    if (item == null || item.Pin == null) continue;
                    string pin;
                    string pinError;
                    if (!FastShareValidation.TryNormalizePin(item.Pin, out pin, out pinError)) continue;
                    if (FindByPin(pin) != null) continue;
                    string id = string.IsNullOrWhiteSpace(item.Id) ? Guid.NewGuid().ToString("N") : item.Id.Trim();
                    if (Find(id) != null) id = Guid.NewGuid().ToString("N");
                    _devices.Add(new DeviceProfile(
                        id,
                        PairingOutputParser.SanitizeName(item.Name),
                        pin,
                        NormalizeAddressOrEmpty(item.Address),
                        item.Paired,
                        item.AddedUtc ?? string.Empty));
                }
            }
            catch (Exception)
            {
                // A damaged or unreadable profile is ignored; it is never rewritten on load.
                _devices.Clear();
            }
        }

        /// <summary>Serializes the profile. Call from a background task, not on the dispatcher during a transfer.</summary>
        public bool Save()
        {
            string tempPath = null;
            try
            {
                _paths.EnsureDirectories();
                DeviceFileDto dto = new DeviceFileDto { Version = CurrentVersion, Devices = new List<DeviceDto>() };
                foreach (DeviceProfile device in _devices)
                {
                    dto.Devices.Add(new DeviceDto
                    {
                        Id = device.Id,
                        Name = device.Name,
                        Pin = device.Pin,
                        Address = device.Address,
                        Paired = device.Paired,
                        AddedUtc = device.AddedUtc
                    });
                }
                DataContractJsonSerializer serializer = new DataContractJsonSerializer(typeof(DeviceFileDto));
                byte[] bytes;
                using (MemoryStream stream = new MemoryStream())
                {
                    serializer.WriteObject(stream, dto);
                    bytes = stream.ToArray();
                }
                string target = _paths.DevicesFile;
                tempPath = target + ".tmp-" + Guid.NewGuid().ToString("N");
                File.WriteAllBytes(tempPath, bytes);
                if (File.Exists(target))
                {
                    try
                    {
                        File.Replace(tempPath, target, null);
                    }
                    catch (Exception)
                    {
                        File.Copy(tempPath, target, true);
                        try { File.Delete(tempPath); } catch (Exception) { }
                    }
                }
                else
                {
                    File.Move(tempPath, target);
                }
                tempPath = null;
                LastSaveFailed = false;
                return true;
            }
            catch (Exception)
            {
                LastSaveFailed = true;
                if (tempPath != null)
                {
                    try { File.Delete(tempPath); } catch (Exception) { }
                }
                return false;
            }
        }

        /// <summary>
        /// Coalesced background save for frequent small edits (typing an address). Never
        /// blocks the dispatcher; FlushAsync waits for completion in tests or before exit.
        /// </summary>
        public void SaveInBackground()
        {
            lock (_gate)
            {
                _dirty = true;
                if (_saveWorker != null && !_saveWorker.IsCompleted) return;
                _saveWorker = Task.Run(new Action(SaveLoop));
            }
        }

        private void SaveLoop()
        {
            while (true)
            {
                lock (_gate)
                {
                    if (!_dirty)
                    {
                        _saveWorker = null;
                        return;
                    }
                    _dirty = false;
                }
                Save();
            }
        }

        public Task FlushAsync()
        {
            lock (_gate)
            {
                return _saveWorker ?? Task.CompletedTask;
            }
        }
    }
}
