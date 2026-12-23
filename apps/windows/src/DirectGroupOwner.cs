using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Windows.Devices.Enumeration;
using Windows.Devices.WiFiDirect;
using Windows.Foundation;

namespace FastShare.Windows
{
    internal enum DirectPeerRequestDecision
    {
        Reject = 0,
        Accept = 1,
        Ambiguous = 2
    }

    /// <summary>
    /// One explicitly approved incoming native Wi-Fi Direct request. The raw
    /// WinRT request stays alive until the caller accepts or rejects it.
    /// </summary>
    internal sealed class IncomingDirectRequest : IDisposable
    {
        private WiFiDirectConnectionRequest native;
        private int disposed;

        internal IncomingDirectRequest(WiFiDirectConnectionRequest request, DeviceInformation device, string deviceId)
        {
            native = request;
            Device = device;
            DeviceId = deviceId;
        }

        internal DeviceInformation Device { get; private set; }
        internal string DeviceId { get; private set; }
        internal bool PairingKnown { get; set; }
        internal bool IsPaired { get; set; }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            WiFiDirectConnectionRequest current = native;
            native = null;
            if (current != null)
            {
                try { current.Dispose(); }
                catch (Exception) { }
            }
        }
    }

    /// <summary>
    /// Diagnostic-only Windows autonomous group owner. It enables the native
    /// Wi-Fi Direct autonomous GO role, explicitly disables legacy access-point
    /// mode, and accepts only one exact, already-approved peer request. There is
    /// no hotspot, pairing, routing, naming or fallback behavior in this class.
    /// </summary>
    internal sealed class DirectGroupOwner : IDisposable
    {
        private const string PairedSelector =
            "System.Devices.Aep.ProtocolId:=\"{0407d24e-53de-4c9a-9ba1-9ced54641188}\" AND System.Devices.Aep.IsPaired:=System.StructuredQueryType.Boolean#True";

        // The autonomous GO advertises itself via native GO beacons. A separate
        // listen-state discovery setting exposed a non-owner peer and led to the
        // old Android group being reinvoked, so keep listen-state discovery off.
        internal const WiFiDirectAdvertisementListenStateDiscoverability DiagnosticListenStateDiscoverability =
            WiFiDirectAdvertisementListenStateDiscoverability.None;

        private readonly object gate = new object();
        private readonly string approvedPeerId;
        private readonly WiFiDirectAdvertisementPublisher publisher;
        private readonly WiFiDirectConnectionListener listener;
        private readonly TypedEventHandler<WiFiDirectAdvertisementPublisher, WiFiDirectAdvertisementPublisherStatusChangedEventArgs> publisherHandler;
        private readonly TypedEventHandler<WiFiDirectConnectionListener, WiFiDirectConnectionRequestedEventArgs> listenerHandler;
        private readonly TaskCompletionSource<bool> advertiseTcs =
            new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<IncomingDirectRequest> requestTcs =
            new TaskCompletionSource<IncomingDirectRequest>(TaskCreationOptions.RunContinuationsAsynchronously);

        private IncomingDirectRequest pending;
        private bool released;
        private bool ambiguous;
        private bool autonomous;
        private bool legacyEnabled;
        private WiFiDirectAdvertisementPublisherStatus status = WiFiDirectAdvertisementPublisherStatus.Created;

        internal DirectGroupOwner(string approvedPeerId)
        {
            if (!IsUsablePeerId(approvedPeerId)) throw new ArgumentException("approved_peer_invalid", "approvedPeerId");
            this.approvedPeerId = approvedPeerId;
            publisher = new WiFiDirectAdvertisementPublisher();
            listener = new WiFiDirectConnectionListener();
            publisherHandler = OnPublisherStatusChanged;
            listenerHandler = OnConnectionRequested;
            OwnerLog("owner_created");
        }

        // Diagnostic-only trace for the Windows group-owner path: lets a failed
        // join distinguish "listener never fired" from "request rejected".
        internal static void OwnerLog(string message)
        {
            try
            {
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FastShare");
                Directory.CreateDirectory(dir);
                string file = Path.Combine(dir, "direct-owner.log");
                if (File.Exists(file) && (new FileInfo(file).Length >= 262144 ||
                        (File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)) return;
                File.AppendAllText(file, DateTime.UtcNow.ToString("O") + " " + message + "\r\n");
            }
            catch (Exception) { }
        }

        internal bool AutonomousGroupOwnerEnabled
        {
            get { lock (gate) return autonomous; }
        }

        internal bool LegacyModeEnabled
        {
            get { lock (gate) return legacyEnabled; }
        }

        internal bool AdvertisingActive
        {
            get { lock (gate) return !released && status == WiFiDirectAdvertisementPublisherStatus.Started; }
        }

        /// <summary>
        /// True only while advertising is active and no duplicate, malformed or
        /// competing request has made this session ambiguous. Used for setup and
        /// ongoing monitor checks.
        /// </summary>
        internal bool SessionValid
        {
            get
            {
                lock (gate)
                {
                    return SessionRemainsValid(released, status == WiFiDirectAdvertisementPublisherStatus.Started, ambiguous);
                }
            }
        }

        internal static bool IsUsablePeerId(string value)
        {
            if (string.IsNullOrWhiteSpace(value) || value.Length > 1024) return false;
            for (int i = 0; i < value.Length; i++)
            {
                if (char.IsControl(value[i])) return false;
            }
            return true;
        }

        // WinRT names the association endpoint of an in-flight connection request
        // with the peer AEP id plus this suffix; FromIdAsync still takes the full
        // request id, while the saved pairing is keyed by the base AEP id.
        private const string PendingRequestSuffix = "_PendingRequest";

        internal static string PeerIdForMatch(string requestedDeviceId)
        {
            if (requestedDeviceId != null && requestedDeviceId.EndsWith(PendingRequestSuffix, StringComparison.Ordinal)
                && requestedDeviceId.Length > PendingRequestSuffix.Length)
                return requestedDeviceId.Substring(0, requestedDeviceId.Length - PendingRequestSuffix.Length);
            return requestedDeviceId;
        }

        internal static bool MatchesApprovedPeer(string requestedDeviceId, string approvedDeviceId)
        {
            if (!IsUsablePeerId(requestedDeviceId) || !IsUsablePeerId(approvedDeviceId)) return false;
            if (string.Equals(requestedDeviceId, approvedDeviceId, StringComparison.Ordinal)) return true;
            string baseId = PeerIdForMatch(requestedDeviceId);
            return baseId != null && baseId.Length < requestedDeviceId.Length
                && string.Equals(baseId, approvedDeviceId, StringComparison.Ordinal);
        }

        internal static bool AdvertisementReadbackValid(bool autonomousEnabled, bool legacyModeEnabled)
        {
            return autonomousEnabled && !legacyModeEnabled;
        }

        internal static DirectPeerRequestDecision DecidePeerRequest(string requestedDeviceId, string approvedDeviceId,
            bool requestPending, bool ambiguousRequest, bool releasedOwner)
        {
            if (releasedOwner) return DirectPeerRequestDecision.Reject;
            if (!MatchesApprovedPeer(requestedDeviceId, approvedDeviceId)) return DirectPeerRequestDecision.Reject;
            if (ambiguousRequest || requestPending) return DirectPeerRequestDecision.Ambiguous;
            return DirectPeerRequestDecision.Accept;
        }

        internal static bool RequestApproved(string requestedDeviceId, string approvedDeviceId,
            bool pairingKnown, bool isPaired)
        {
            return pairingKnown && isPaired && MatchesApprovedPeer(requestedDeviceId, approvedDeviceId);
        }

        // Logs only whether a request id is usable, pending and matching. The raw
        // WinRT request id (which embeds the peer address) is never logged.
        internal static string RequestLogSummary(string requestedDeviceId, string approvedDeviceId)
        {
            if (requestedDeviceId == null) return "redacted present=false";
            bool usable = IsUsablePeerId(requestedDeviceId);
            bool pending = requestedDeviceId.EndsWith(PendingRequestSuffix, StringComparison.Ordinal)
                && requestedDeviceId.Length > PendingRequestSuffix.Length;
            bool matches = MatchesApprovedPeer(requestedDeviceId, approvedDeviceId);
            return "redacted present=true usable=" + usable + " pending=" + pending + " matches=" + matches;
        }

        // Diagnostic-only, session-local re-pair consent. Re-pairing is allowed
        // only for the exact selected peer that was verified paired before the
        // session, only when the user explicitly consented, and only when the
        // live request has a known unpaired state (never an unknown state).
        internal static bool RepairEligible(bool previouslyPairedVerified, bool allowDiagnosticRepair,
            string requestedDeviceId, string approvedDeviceId, bool pairingKnown, bool isPaired)
        {
            return previouslyPairedVerified && allowDiagnosticRepair && pairingKnown && !isPaired
                && MatchesApprovedPeer(requestedDeviceId, approvedDeviceId);
        }

        internal static bool ShouldAcceptCustomPairingEvent(bool operationActive, bool sameCustomPairing,
            DevicePairingKinds pairingKind, string eventDeviceId, string liveRequestId, string approvedPeerId,
            bool liveRequest, bool cancellationRequested)
        {
            if (!operationActive || !sameCustomPairing || pairingKind != DevicePairingKinds.ConfirmOnly) return false;
            if (!liveRequest || cancellationRequested) return false;
            if (!MatchesApprovedPeer(liveRequestId, approvedPeerId)) return false;
            if (!MatchesApprovedPeer(eventDeviceId, approvedPeerId)) return false;
            return string.Equals(eventDeviceId, liveRequestId, StringComparison.Ordinal);
        }

        internal static bool RepairPairingResultAccepted(DevicePairingResultStatus status)
        {
            return status == DevicePairingResultStatus.Paired || status == DevicePairingResultStatus.AlreadyPaired;
        }

        internal static bool RepairVerificationComplete(DevicePairingResultStatus status, bool exactVerifiedPaired,
            bool liveRequest, bool cancellationRequested)
        {
            return RepairPairingResultAccepted(status) && exactVerifiedPaired && liveRequest && !cancellationRequested;
        }

        internal static bool PairedRecordMatches(string recordId, string baseId, bool isPaired)
        {
            return isPaired && IsUsablePeerId(baseId) && string.Equals(recordId, baseId, StringComparison.Ordinal);
        }

        internal static bool CanWaitForSingleRequest(bool releasedOwner, bool advertisingStarted, bool ambiguousRequest)
        {
            return !releasedOwner && advertisingStarted && !ambiguousRequest;
        }

        internal static bool CanUsePendingRequest(bool releasedOwner, bool advertisingStarted,
            bool ambiguousRequest, bool pendingIsRequest)
        {
            return CanWaitForSingleRequest(releasedOwner, advertisingStarted, ambiguousRequest) && pendingIsRequest;
        }

        internal static bool SessionRemainsValid(bool releasedOwner, bool advertisingStarted, bool ambiguousRequest)
        {
            return !releasedOwner && advertisingStarted && !ambiguousRequest;
        }

        internal bool CanAcceptRequest(IncomingDirectRequest request)
        {
            lock (gate)
            {
                return request != null && CanUsePendingRequest(released,
                    status == WiFiDirectAdvertisementPublisherStatus.Started, ambiguous,
                    ReferenceEquals(pending, request));
            }
        }

        /// <summary>
        /// Explicit native autonomous GO setup: autonomous GO on, legacy access
        /// point off, both verified, listen-state discoverability None (the
        /// autonomous GO advertises itself via native GO beacons), then Start.
        /// </summary>
        internal void Start()
        {
            lock (gate)
            {
                if (released) throw new InvalidOperationException("group_owner_released");
            }
            WiFiDirectAdvertisement advertisement = publisher.Advertisement;
            if (advertisement == null) throw new InvalidOperationException("advertisement_missing");
            advertisement.IsAutonomousGroupOwnerEnabled = true;
            WiFiDirectLegacySettings legacy = advertisement.LegacySettings;
            if (legacy == null) throw new InvalidOperationException("legacy_settings_missing");
            legacy.IsEnabled = false;
            // The autonomous GO advertises itself; separate listen-state discovery
            // exposed a non-owner peer and led to old Android group reinvocation.
            advertisement.ListenStateDiscoverability = DiagnosticListenStateDiscoverability;

            bool autonomousReadback = advertisement.IsAutonomousGroupOwnerEnabled;
            bool legacyReadback = legacy.IsEnabled;
            if (!AdvertisementReadbackValid(autonomousReadback, legacyReadback))
                throw new InvalidOperationException(legacyReadback ? "legacy_mode_not_disabled" : "autonomous_go_not_enabled");
            lock (gate)
            {
                autonomous = autonomousReadback;
                legacyEnabled = legacyReadback;
            }

            // Subscribe before Start so an immediate request or abort is observed.
            listener.ConnectionRequested += listenerHandler;
            publisher.StatusChanged += publisherHandler;
            publisher.Start();

            lock (gate)
            {
                status = publisher.Status;
                CompleteAdvertisingWaitLocked(status);
            }
            OwnerLog("publisher_start status=" + status);
        }

        private void CompleteAdvertisingWaitLocked(WiFiDirectAdvertisementPublisherStatus current)
        {
            if (current == WiFiDirectAdvertisementPublisherStatus.Started) advertiseTcs.TrySetResult(true);
            else if (current == WiFiDirectAdvertisementPublisherStatus.Stopped
                || current == WiFiDirectAdvertisementPublisherStatus.Aborted) advertiseTcs.TrySetResult(false);
        }

        internal async Task<bool> WaitForAdvertisingStartedAsync(CancellationToken cancellationToken)
        {
            Task<bool> task;
            lock (gate)
            {
                if (released) throw new InvalidOperationException("group_owner_released");
                if (status == WiFiDirectAdvertisementPublisherStatus.Started) return true;
                if (status == WiFiDirectAdvertisementPublisherStatus.Stopped
                    || status == WiFiDirectAdvertisementPublisherStatus.Aborted) return false;
                task = advertiseTcs.Task;
            }
            return await WaitWithCancellationAsync(task, cancellationToken).ConfigureAwait(false);
        }

        internal async Task<IncomingDirectRequest> WaitForApprovedRequestAsync(CancellationToken cancellationToken)
        {
            Task<IncomingDirectRequest> task = null;
            IncomingDirectRequest ready = null;
            lock (gate)
            {
                bool started = status == WiFiDirectAdvertisementPublisherStatus.Started;
                if (released) throw new InvalidOperationException("group_owner_released");
                if (!started) throw new InvalidOperationException("advertising_stopped");
                if (!CanWaitForSingleRequest(false, started, ambiguous))
                    throw new InvalidOperationException("peer_ambiguous");
                // A legitimate first request may already have arrived between Start
                // and this call. Consume that exact pending request; never reject it
                // merely because it won the race with the waiter.
                ready = pending;
                if (ready == null) task = requestTcs.Task;
            }
            IncomingDirectRequest request = ready ?? await WaitWithCancellationAsync(task, cancellationToken).ConfigureAwait(false);
            if (request == null) throw new InvalidOperationException("peer_ambiguous");
            cancellationToken.ThrowIfCancellationRequested();

            bool pairingKnown = false;
            bool isPaired = false;
            try
            {
                DeviceInformation pairingInfo = request.Device;
                DeviceInformationPairing pairing = pairingInfo == null ? null : pairingInfo.Pairing;
                if (pairing != null && pairing.IsPaired)
                {
                    pairingKnown = true;
                    isPaired = true;
                }
                else
                {
                    isPaired = await IsAepPairedAsync(request.DeviceId, cancellationToken).ConfigureAwait(false);
                    pairingKnown = true;
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception) { pairingKnown = false; isPaired = false; }

            lock (gate)
            {
                bool started = status == WiFiDirectAdvertisementPublisherStatus.Started;
                if (released) throw new InvalidOperationException("group_owner_released");
                OwnerLog("request_verified pairingKnown=" + pairingKnown + " isPaired=" + isPaired);
                if (!started) throw new InvalidOperationException("advertising_stopped");
                // The completed task cannot be revoked. Re-check the live state after
                // the asynchronous pairing lookup: a duplicate request or advertising
                // stop may have made this pending request ambiguous in the meantime.
                if (!CanUsePendingRequest(false, started, ambiguous, ReferenceEquals(pending, request)))
                    throw new InvalidOperationException("peer_ambiguous");
                request.PairingKnown = pairingKnown;
                request.IsPaired = isPaired;
            }
            return request;
        }

        internal static async Task<bool> VerifyExactPairedAsync(string requestedDeviceId, string approvedDeviceId,
            CancellationToken cancellationToken)
        {
            if (!MatchesApprovedPeer(requestedDeviceId, approvedDeviceId)) return false;
            return await IsAepPairedAsync(requestedDeviceId, cancellationToken).ConfigureAwait(false);
        }

        private static async Task<bool> IsAepPairedAsync(string deviceId, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var operation = DeviceInformation.FindAllAsync(PairedSelector,
                new[] { "System.Devices.Aep.IsPaired" }, DeviceInformationKind.AssociationEndpoint);
            DeviceInformationCollection records = await operation.AsTask(cancellationToken).ConfigureAwait(false);
            if (records == null) return false;
            string baseId = PeerIdForMatch(deviceId);
            foreach (DeviceInformation record in records)
            {
                if (record != null && PairedRecordMatches(record.Id, baseId,
                    record.Pairing != null && record.Pairing.IsPaired)) return true;
            }
            return false;
        }

        private static async Task<T> WaitWithCancellationAsync<T>(Task<T> task, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (task.IsCompleted) return await task.ConfigureAwait(false);
            var canceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (cancellationToken.Register(delegate { canceled.TrySetResult(true); }))
            {
                Task completed = await Task.WhenAny(task, canceled.Task).ConfigureAwait(false);
                if (completed == task) return await task.ConfigureAwait(false);
                throw new OperationCanceledException(cancellationToken);
            }
        }

        private void OnPublisherStatusChanged(WiFiDirectAdvertisementPublisher sender,
            WiFiDirectAdvertisementPublisherStatusChangedEventArgs args)
        {
            OwnerLog("publisher_status=" + args.Status + " error=" + args.Error);
            lock (gate)
            {
                if (released) return;
                status = args.Status;
                CompleteAdvertisingWaitLocked(status);
                if (status == WiFiDirectAdvertisementPublisherStatus.Stopped
                    || status == WiFiDirectAdvertisementPublisherStatus.Aborted)
                {
                    // Wakes a pending wait with a fail-closed result instead of leaving setup
                    // blocked until the outer connection deadline.
                    ambiguous = true;
                    requestTcs.TrySetResult(null);
                }
            }
        }

        private void OnConnectionRequested(WiFiDirectConnectionListener sender,
            WiFiDirectConnectionRequestedEventArgs args)
        {
            OwnerLog("connection_requested");
            WiFiDirectConnectionRequest native = null;
            DeviceInformation info = null;
            string requestedId = null;
            bool malformed = false;
            try
            {
                native = args.GetConnectionRequest();
                if (native != null)
                {
                    info = native.DeviceInformation;
                    requestedId = info == null ? null : info.Id;
                }
                else
                {
                    malformed = true;
                }
            }
            catch (Exception)
            {
                malformed = native == null;
            }

            OwnerLog("request " + RequestLogSummary(requestedId, approvedPeerId) + " malformed=" + malformed + " native=" + (native != null) + " info=" + (info != null));
            if (malformed || native == null || info == null || string.IsNullOrEmpty(requestedId))
            {
                if (native != null)
                {
                    try { native.Dispose(); }
                    catch (Exception) { }
                }
                lock (gate)
                {
                    if (released) return;
                    ambiguous = true;
                    requestTcs.TrySetResult(null);
                }
                return;
            }

            IncomingDirectRequest incoming = new IncomingDirectRequest(native, info, requestedId);
            bool disposeNow = false;
            bool ambiguousNow = false;
            lock (gate)
            {
                DirectPeerRequestDecision decision = DecidePeerRequest(requestedId, approvedPeerId,
                    pending != null, ambiguous, released);
                OwnerLog("request_decision=" + decision + " pending=" + (pending != null) + " ambiguous=" + ambiguous + " released=" + released);
                if (decision == DirectPeerRequestDecision.Reject)
                {
                    disposeNow = true;
                }
                else if (decision == DirectPeerRequestDecision.Ambiguous)
                {
                    ambiguous = true;
                    disposeNow = true;
                    ambiguousNow = true;
                    requestTcs.TrySetResult(null);
                }
                else if (requestTcs.TrySetResult(incoming))
                {
                    pending = incoming;
                }
                else
                {
                    ambiguous = true;
                    disposeNow = true;
                    ambiguousNow = true;
                }
            }
            if (disposeNow) incoming.Dispose();
            if (ambiguousNow) { /* Fail closed through the waiting request task. */ }
        }

        public void Dispose()
        {
            IncomingDirectRequest pendingRequest;
            lock (gate)
            {
                if (released) return;
                OwnerLog("owner_disposed status=" + status + " pending=" + (pending != null));
                released = true;
                pendingRequest = pending;
                pending = null;
                ambiguous = true;
                advertiseTcs.TrySetCanceled();
                requestTcs.TrySetCanceled();
            }
            try { listener.ConnectionRequested -= listenerHandler; }
            catch (Exception) { }
            try { publisher.Stop(); }
            catch (Exception) { }
            try { publisher.StatusChanged -= publisherHandler; }
            catch (Exception) { }
            if (pendingRequest != null) pendingRequest.Dispose();
        }
    }
}
