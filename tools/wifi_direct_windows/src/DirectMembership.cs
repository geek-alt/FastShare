using System;
using System.Collections.Generic;
using Windows.Devices.Enumeration;

namespace FastShare.WiFiDirect.Windows
{
    /// <summary>
    /// Exact session binding supplied to an independent Direct membership probe.
    /// SelectedPeer is the supervisor-selected peer id; the remaining fields are
    /// the current endpoint/interface binding from the diagnostic session.
    /// </summary>
    public sealed class DirectMembershipQuery
    {
        public string SelectedPeer { get; set; }
        public string LocalIp { get; set; }
        public string PeerIp { get; set; }
        public int InterfaceIndex { get; set; }
        /// <summary>Expected Windows WFD role for the bound configuration (client or group owner).</summary>
        public DiagnosticRole Role { get; set; }
        /// <summary>Current event-driven exact-peer watcher state; null fails closed.</summary>
        public DirectPeerWatcherSnapshot PeerWatcher { get; set; }
        /// <summary>Fresh synchronous WinRT connection-handle IsConnected value; true required.</summary>
        public bool? LiveDeviceConnected { get; set; }
    }

    /// <summary>
    /// Result of one independent, current membership observation. Member is true
    /// only when every binding check passed; the echo fields are private binding
    /// data compared by the host and never emitted in replies.
    /// </summary>
    public sealed class DirectMembershipObservation
    {
        public bool Member { get; set; }
        public string Code { get; set; }
        public string SelectedPeer { get; set; }
        public string LocalIp { get; set; }
        public string PeerIp { get; set; }
        public int? InterfaceIndex { get; set; }

        public static DirectMembershipObservation Failure(string code)
        {
            return new DirectMembershipObservation
            {
                Member = false,
                Code = string.IsNullOrEmpty(code) ? "membership_unavailable" : code
            };
        }
    }

    /// <summary>
    /// Read-only independent membership observer. It must not infer membership
    /// from the WinRT connection handle, endpoint pairs, route or interface alone.
    /// Every call must produce current evidence or fail closed.
    /// </summary>
    public interface IDirectMembershipProbe
    {
        DirectMembershipObservation Observe(DirectMembershipQuery query);
    }

    /// <summary>Thread-safe snapshot of the live exact-peer session watcher.</summary>
    public sealed class DirectPeerWatcherSnapshot
    {
        public bool Started { get; set; }
        public bool Ready { get; set; }
        public bool Revoked { get; set; }
        public string RevokeCode { get; set; }
        public bool ExactPeerPresent { get; set; }
        public bool ExactPeerPaired { get; set; }
        public bool ExactPeerConnected { get; set; }
        public bool PostStartTransition { get; set; }
    }

    /// <summary>
    /// Event-driven exact paired AEP watcher bound to one explicitly approved
    /// session/selected peer. It is created/started only after prepare
    /// authorization and peer validation, before radio start, and disposed on
    /// every session exit. It never performs a synchronous FindAll/CreateFromId
    /// query and never starts at ambient startup/idle.
    /// </summary>
    public interface IDirectPeerSessionWatcher : IDisposable
    {
        /// <summary>Starts the watcher for the exact selected peer; false on failure.</summary>
        bool Start(string selectedPeerId);
        /// <summary>Called on accepted start before radio activation; discards any old positive and requires a new post-start connected transition.</summary>
        bool ArmPostStart();
        /// <summary>Current live watcher state; never returns cached pre-start positive as a post-start transition.</summary>
        DirectPeerWatcherSnapshot Snapshot();
        /// <summary>Raised once when the live watcher revokes (loss/removal/stopped/ambiguity/not paired).</summary>
        event Action<string> Revoked;
    }

    /// <summary>
    /// Windows DeviceWatcher implementation for paired Wi-Fi Direct association
    /// endpoints. The watcher is scoped to one exact selected DeviceInformation.Id:
    /// every event is matched ordinally, non-matching records are ignored and never
    /// stored, and duplicate/ambiguous exact records, removal, disconnect,
    /// unpaired state, stopped/aborted watcher or missing properties revoke
    /// permanently. Initial enumeration events are never accepted as post-start
    /// connected transitions; only a new event carrying IsConnected=true after
    /// EnumerationCompleted and ArmPostStart counts.
    /// </summary>
    public sealed class WindowsDirectPeerWatcher : IDirectPeerSessionWatcher
    {
        private const string DirectAepQuery = "System.Devices.Aep.ProtocolId:=\"{0407d24e-53de-4c9a-9ba1-9ced54641188}\" AND System.Devices.Aep.IsPaired:=System.StructuredQueryType.Boolean#True";
        private const string IsPairedProperty = "System.Devices.Aep.IsPaired";
        private const string IsConnectedProperty = "System.Devices.Aep.IsConnected";
        private readonly object _gate = new object();
        private readonly string[] _properties = { IsPairedProperty, IsConnectedProperty };
        private DeviceWatcher _watcher;
        private string _selectedPeer;
        private bool _started;
        private bool _enumerationCompleted;
        private bool _exactPresent;
        private bool _exactPaired;
        private bool _exactConnected;
        private bool _postStartArmed;
        private bool _postStartTransition;
        private bool _revoked;
        private string _revokeCode;
        private bool _disposed;

        public event Action<string> Revoked;

        public bool Start(string selectedPeerId)
        {
            if (string.IsNullOrWhiteSpace(selectedPeerId) || selectedPeerId.Length > 1024) return false;
            for (int i = 0; i < selectedPeerId.Length; i++)
                if (char.IsControl(selectedPeerId[i])) return false;
            lock (_gate)
            {
                if (_disposed || _started) return false;
            }
            DeviceWatcher watcher = null;
            try
            {
                watcher = DeviceInformation.CreateWatcher(
                    DirectAepQuery, _properties, DeviceInformationKind.AssociationEndpoint);
                if (watcher == null) return false;
                lock (_gate)
                {
                    if (_disposed || _started)
                    {
                        try { watcher.Stop(); } catch { }
                        return false;
                    }
                    _selectedPeer = selectedPeerId;
                    _watcher = watcher;
                    _started = true;
                    _enumerationCompleted = false;
                    _exactPresent = false;
                    _exactPaired = false;
                    _exactConnected = false;
                    _postStartArmed = false;
                    _postStartTransition = false;
                    _revoked = false;
                    _revokeCode = null;
                }
                watcher.Added += OnAdded;
                watcher.Updated += OnUpdated;
                watcher.Removed += OnRemoved;
                watcher.EnumerationCompleted += OnEnumerationCompleted;
                watcher.Stopped += OnStopped;
                watcher.Start();
                return true;
            }
            catch
            {
                if (watcher != null)
                {
                    try { watcher.Added -= OnAdded; } catch { }
                    try { watcher.Updated -= OnUpdated; } catch { }
                    try { watcher.Removed -= OnRemoved; } catch { }
                    try { watcher.EnumerationCompleted -= OnEnumerationCompleted; } catch { }
                    try { watcher.Stopped -= OnStopped; } catch { }
                    try { watcher.Stop(); } catch { }
                }
                lock (_gate)
                {
                    if (_watcher == watcher) _watcher = null;
                    _started = false;
                }
                return false;
            }
        }

        public bool ArmPostStart()
        {
            lock (_gate)
            {
                if (_disposed || !_started || _revoked) return false;
                // An existing link is not owned by this trial. Never adopt it,
                // even if the driver repeats a connected event after arming.
                if (!_enumerationCompleted || !_exactPresent || !_exactPaired
                    || _exactConnected || _postStartArmed) return false;
                _postStartArmed = true;
                _postStartTransition = false;
                _exactConnected = false;
                return true;
            }
        }

        public DirectPeerWatcherSnapshot Snapshot()
        {
            lock (_gate)
            {
                return new DirectPeerWatcherSnapshot
                {
                    Started = _started,
                    Ready = _enumerationCompleted,
                    Revoked = _revoked,
                    RevokeCode = _revokeCode,
                    ExactPeerPresent = _exactPresent,
                    ExactPeerPaired = _exactPaired,
                    ExactPeerConnected = _exactConnected,
                    PostStartTransition = _postStartTransition
                };
            }
        }

        private void OnAdded(DeviceWatcher sender, DeviceInformation info)
        {
            string code = null;
            lock (_gate)
            {
                if (!IsCurrentLocked(sender)) return;
                if (info == null || !string.Equals(info.Id, _selectedPeer, StringComparison.Ordinal)) return;
                if (_exactPresent)
                {
                    if (RevokeLocked("membership_watcher_ambiguous")) code = _revokeCode;
                }
                else
                {
                    _exactPresent = true;
                    bool paired;
                    bool? connected;
                    ReadProperties(info.Properties, out paired, out connected);
                    if (!paired)
                    {
                        if (RevokeLocked("membership_watcher_not_paired")) code = _revokeCode;
                    }
                    else
                    {
                        _exactPaired = true;
                        _exactConnected = connected == true;
                        if (_enumerationCompleted && _postStartArmed && connected == true)
                            _postStartTransition = true;
                    }
                }
            }
            if (code != null) RaiseRevoked(code);
        }

        private void OnUpdated(DeviceWatcher sender, DeviceInformationUpdate update)
        {
            string code = null;
            lock (_gate)
            {
                if (!IsCurrentLocked(sender)) return;
                if (update == null || !string.Equals(update.Id, _selectedPeer, StringComparison.Ordinal)) return;
                if (!_exactPresent)
                {
                    if (RevokeLocked("membership_watcher_ambiguous")) code = _revokeCode;
                }
                else
                {
                    object rawPaired = null;
                    object rawConnected = null;
                    bool hasPaired = update.Properties != null && update.Properties.TryGetValue(IsPairedProperty, out rawPaired);
                    bool hasConnected = update.Properties != null && update.Properties.TryGetValue(IsConnectedProperty, out rawConnected);
                    if (hasPaired)
                    {
                        if (!(rawPaired is bool) || !(bool)rawPaired)
                        {
                            if (RevokeLocked("membership_watcher_not_paired")) code = _revokeCode;
                        }
                    }
                    if (code == null && hasConnected)
                    {
                        bool connected = rawConnected is bool && (bool)rawConnected;
                        if (connected)
                        {
                            _exactConnected = true;
                            if (_enumerationCompleted && _postStartArmed) _postStartTransition = true;
                        }
                        else
                        {
                            _exactConnected = false;
                            // Disconnect after a live post-start connection is a
                            // permanent loss for this session; idle false before
                            // connection is normal and does not revoke.
                            if (_postStartTransition && RevokeLocked("membership_watcher_lost")) code = _revokeCode;
                        }
                    }
                }
            }
            if (code != null) RaiseRevoked(code);
        }

        private void OnRemoved(DeviceWatcher sender, DeviceInformationUpdate update)
        {
            string code = null;
            lock (_gate)
            {
                if (!IsCurrentLocked(sender)) return;
                if (update == null || !string.Equals(update.Id, _selectedPeer, StringComparison.Ordinal)) return;
                if (RevokeLocked("membership_watcher_removed")) code = _revokeCode;
            }
            if (code != null) RaiseRevoked(code);
        }

        private void OnEnumerationCompleted(DeviceWatcher sender, object args)
        {
            lock (_gate)
            {
                if (!IsCurrentLocked(sender)) return;
                _enumerationCompleted = true;
            }
        }

        private void OnStopped(DeviceWatcher sender, object args)
        {
            string code = null;
            lock (_gate)
            {
                if (!IsCurrentLocked(sender)) return;
                if (RevokeLocked("membership_watcher_stopped")) code = _revokeCode;
            }
            if (code != null) RaiseRevoked(code);
        }

        private bool IsCurrentLocked(DeviceWatcher sender)
        {
            return !_disposed && _started && !_revoked && sender != null && ReferenceEquals(sender, _watcher);
        }

        private bool RevokeLocked(string code)
        {
            if (_revoked) return false;
            _revoked = true;
            _revokeCode = code;
            _postStartTransition = false;
            _exactConnected = false;
            return true;
        }

        private static void ReadProperties(IReadOnlyDictionary<string, object> properties, out bool paired, out bool? connected)
        {
            paired = false;
            connected = null;
            if (properties == null) return;
            object raw;
            if (properties.TryGetValue(IsPairedProperty, out raw) && raw is bool) paired = (bool)raw;
            if (properties.TryGetValue(IsConnectedProperty, out raw) && raw is bool) connected = (bool)raw;
        }

        private void RaiseRevoked(string code)
        {
            Action<string> handler = Revoked;
            if (handler == null) return;
            try { handler(code); }
            catch { }
        }

        public void Dispose()
        {
            DeviceWatcher watcher;
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                watcher = _watcher;
                _watcher = null;
                _started = false;
                Revoked = null;
            }
            if (watcher == null) return;
            try { watcher.Added -= OnAdded; } catch { }
            try { watcher.Updated -= OnUpdated; } catch { }
            try { watcher.Removed -= OnRemoved; } catch { }
            try { watcher.EnumerationCompleted -= OnEnumerationCompleted; } catch { }
            try { watcher.Stopped -= OnStopped; } catch { }
            try { watcher.Stop(); } catch { }
        }
    }
}
