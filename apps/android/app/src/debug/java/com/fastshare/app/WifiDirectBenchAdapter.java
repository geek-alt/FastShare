package com.fastshare.app;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.MacAddress;
import android.net.wifi.p2p.WifiP2pConfig;
import android.net.wifi.p2p.WifiP2pDevice;
import android.net.wifi.p2p.WifiP2pGroup;
import android.net.wifi.WifiManager;
import android.net.wifi.p2p.WifiP2pManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;

import com.fastshare.app.WifiDirectContract.Authorization;
import com.fastshare.app.WifiDirectContract.Config;
import com.fastshare.app.WifiDirectContract.Environment;
import com.fastshare.app.WifiDirectContract.GroupFacts;
import com.fastshare.app.WifiDirectContract.MonitoringLease;
import com.fastshare.app.WifiDirectContract.Outcome;
import com.fastshare.app.WifiDirectContract.Role;
import com.fastshare.app.WifiDirectContract.StartResult;

import java.security.SecureRandom;
import java.util.Collection;

/**
 * Debug-only real Android Wi-Fi Direct bench adapter. It is an ordinary
 * in-process class: no manifest component, exported trigger, service,
 * broadcast receiver or auto-activation exists. A future watchdog caller must
 * construct it explicitly, supply a single-use per-role authorization and a
 * fresh monitoring lease, and keep refreshing the lease while active.
 *
 * <p>Roles (documented {@code WifiP2pManager} APIs only):
 * <ul>
 *   <li><b>B1 Android GO</b> - {@code createGroup(channel, config,
 *       ActionListener)} with a {@code WifiP2pConfig.Builder} requesting the
 *       5 GHz group-owner band (never a fixed frequency), non-persistent mode
 *       ({@code enablePersistentMode(false)}), and ephemeral in-memory
 *       {@code DIRECT-xy...} network name + passphrase. No legacy/hotspot API
 *       is used. A declined 5 GHz request fails and is reported, with no
 *       silent band fallback.</li>
 *   <li><b>B2 join selected Windows GO</b> - after a fresh
 *       {@code requestPeers} proves the caller-selected peer address is in the
 *       current peer list, {@code connect(channel, config, ActionListener)}
 *       targets only that peer address ({@code setDeviceAddress}), requests
 *       the 5 GHz band (search restriction only; never forces a frequency or
 *       retunes the peer), is non-persistent, and leaves normal system/peer
 *       consent in place: no {@code setConnectionRequestResult}, no external
 *       approver, and {@code setAuthorizeConnectionFromPeerEnabled(false)}.
 *       It never falls back to legacy Wi-Fi, a hotspot or a saved profile.</li>
 * </ul>
 *
 * <p>When PCC mode is supported (API 36+), both roles select the R1/R2
 * compatible type {@code PCC_MODE_CONNECTION_TYPE_LEGACY_OR_R2}; the
 * legacy-only PCC type is never selected.
 *
 * <p>Preconditions are fail-closed in {@link WifiDirectSessionCore}: explicit
 * authorization, fresh lease, runtime permissions, no pre-existing group or
 * connection, and no active session. Teardown is scoped: {@code removeGroup}
 * runs only after a fresh {@code requestGroupInfo} confirms the current group
 * belongs to this session (B1: local GO + generated ephemeral credentials;
 * B2: selected peer is the group owner, or local GO with the selected peer as
 * a connected client). Unrelated groups/pairings are never removed.
 *
 * <p>Secrets/identifiers are never logged or put in outcomes: the ephemeral
 * network name/passphrase exist only in memory for the session and are
 * cleared at finish; the selected peer address is held only in memory for
 * peer/owner comparisons and never reported.
 *
 * <p>The adapter does not create, discover or request peers itself; B2's
 * selected peer must already be present in the framework peer list. On real
 * devices this class is untested; no ADB, installation or activation is done
 * by the implementer.
 */
public final class WifiDirectBenchAdapter implements AutoCloseable {
    /** Watchdog/tick period on the main looper while a session is active. */
    public static final long TICK_MS = 500L;

    public interface Callback {
        void onFinished(Outcome outcome);
    }

    public interface EvidenceCallback {
        void onEvidence(WifiDirectEvidence evidence);
    }

    private final Context appContext;
    private final Handler mainHandler;
    private final SecureRandom random = new SecureRandom();

    private WifiP2pManager manager;
    private WifiP2pManager.Channel channel;
    private WifiDirectSessionCore channelOwner;

    private volatile WifiDirectSessionCore activeCore;
    private SessionBackend activeBackend;
    private volatile Outcome lastOutcome;

    private final Runnable tickRunnable = new Runnable() {
        @Override
        public void run() {
            WifiDirectSessionCore core = activeCore;
            if (core == null) {
                return;
            }
            core.onTick();
            if (activeCore == core && core.state() != WifiDirectSessionCore.State.DONE) {
                mainHandler.postDelayed(this, TICK_MS);
            }
        }
    };

    public WifiDirectBenchAdapter(Context context) {
        if (context == null) {
            throw new IllegalArgumentException("context_required");
        }
        Context application = context.getApplicationContext();
        this.appContext = application != null ? application : context;
        this.mainHandler = new Handler(Looper.getMainLooper());
    }

    /**
     * Starts one explicitly authorized role. Must be called on the main
     * thread. No framework service/channel is touched before authorization,
     * fresh lease, environment/permission checks and no-pre-existing checks
     * pass in the pure core.
     */
    public StartResult start(Role role, Authorization authorization, MonitoringLease lease,
            String selectedPeerAddress, Callback callback) {
        if (role == null) {
            return StartResult.refused("role_required");
        }
        return start(role == Role.B1_CREATE_TEMPORARY_GO_5GHZ
                ? Config.B1_A_ANDROID_GO_5GHZ : Config.B1_B_JOIN_5GHZ_IF_SUPPORTED,
                authorization, lease, selectedPeerAddress, callback);
    }

    /** v0.6B bridge entry: B1-A/B1-C Android GO, B1-B/B1-D selected-peer join. */
    public StartResult start(Config config, Authorization authorization, MonitoringLease lease,
            String selectedPeerAddress, Callback callback) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            return StartResult.refused("main_thread_required");
        }
        if (config == null) {
            return StartResult.refused("config_required");
        }
        WifiDirectSessionCore existing = activeCore;
        if (existing != null && existing.state() != WifiDirectSessionCore.State.DONE) {
            return StartResult.refused("session_active");
        }
        lastOutcome = null;
        final SessionBackend backend = new SessionBackend(config, selectedPeerAddress);
        final WifiDirectSessionCore core = new WifiDirectSessionCore(backend,
                SystemClock::elapsedRealtime,
                outcome -> handleFinished(backend, outcome, callback));
        backend.core = core;
        activeBackend = backend;
        activeCore = core;
        // The bridge wire uses an empty string for an Android group-owner
        // session; the pure core requires null (no selected client peer).
        String peerForCore = WifiDirectSessionCore.normalizeWirePeer(selectedPeerAddress);
        StartResult result = core.start(config, authorization, lease, peerForCore,
                readEnvironment());
        if (!result.accepted) {
            activeBackend = null;
            activeCore = null;
            backend.clearSecrets();
            return result;
        }
        mainHandler.removeCallbacks(tickRunnable);
        if (activeCore == core && core.state() != WifiDirectSessionCore.State.DONE) {
            mainHandler.postDelayed(tickRunnable, TICK_MS);
        }
        return result;
    }

    /** Requests cancellation/cleanup. Safe from any thread. */
    public boolean cancel(String reason) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            final String safe = reason;
            mainHandler.post(() -> {
                WifiDirectSessionCore core = activeCore;
                if (core != null) {
                    core.cancel(safe);
                }
            });
            return activeCore != null;
        }
        WifiDirectSessionCore core = activeCore;
        return core != null && core.cancel(reason);
    }

    /** True only after the session verified its scoped group (ACTIVE state). */
    public boolean isActive() {
        WifiDirectSessionCore core = activeCore;
        return core != null && core.isActive();
    }

    /** True while an authorized session has not reached its terminal outcome. */
    public boolean isRunning() {
        WifiDirectSessionCore core = activeCore;
        return core != null && core.state() != WifiDirectSessionCore.State.DONE;
    }

    /** Last terminal outcome, or null before one exists. */
    public Outcome outcome() {
        WifiDirectSessionCore core = activeCore;
        if (core != null) {
            Outcome o = core.outcome();
            if (o != null) {
                return o;
            }
        }
        return lastOutcome;
    }

    /**
     * Releases resources. If a session is still active/in cleanup this first
     * requests cancellation and lets the bounded cleanup continue on the main
     * looper (channel closes and secrets clear when the terminal outcome is
     * produced); otherwise it closes immediately. Must be called on the main
     * thread for synchronous release; from another thread it posts.
     */
    @Override
    public void close() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            mainHandler.post(this::close);
            return;
        }
        WifiDirectSessionCore core = activeCore;
        if (core != null && core.state() != WifiDirectSessionCore.State.DONE) {
            core.cancel("adapter_close");
            if (core.state() != WifiDirectSessionCore.State.DONE) {
                mainHandler.removeCallbacks(tickRunnable);
                mainHandler.postDelayed(tickRunnable, TICK_MS);
                return;
            }
        }
        mainHandler.removeCallbacks(tickRunnable);
        closeChannel();
        SessionBackend backend = activeBackend;
        if (backend != null) {
            backend.clearSecrets();
        }
        activeCore = null;
        activeBackend = null;
    }

    /**
     * Reads a private endpoint/interface evidence snapshot for the active
     * session from the framework-supplied group, matching LinkProperties and
     * interface byte counters. Read-only: no network binding, no VPN probe or
     * bypass, no sockets. Returns unknown evidence when not active/available.
     */
    public void requestEvidence(EvidenceCallback callback) {
        if (callback == null) {
            return;
        }
        if (Looper.myLooper() != Looper.getMainLooper()) {
            mainHandler.post(() -> requestEvidence(callback));
            return;
        }
        final WifiDirectSessionCore session = activeCore;
        final SessionBackend backend = activeBackend;
        if (session == null || backend == null || !session.isActive() || manager == null
                || channel == null || Build.VERSION.SDK_INT < 29 || !hasP2pPermission()) {
            callback.onEvidence(WifiDirectEvidence.unknown());
            return;
        }
        try {
            manager.requestGroupInfo(channel, group -> {
                if (activeCore != session || activeBackend != backend || !session.isActive()) {
                    return;
                }
                if (group == null) {
                    callback.onEvidence(WifiDirectEvidence.unknown());
                    return;
                }
                final boolean expectGo = backend.role == Role.B1_CREATE_TEMPORARY_GO_5GHZ;
                final boolean credentialsMatch = expectGo && ephemeralCredentialsMatch(backend, group);
                final boolean ownerMatches = !expectGo && ownerMatchesSelectedPeer(backend, group);
                manager.requestConnectionInfo(channel, info -> {
                    if (activeCore != session || activeBackend != backend || !session.isActive()) {
                        return;
                    }
                    WifiDirectEvidence evidence = WifiDirectEvidenceReader.collect(appContext,
                            group, info, expectGo, credentialsMatch, ownerMatches);
                    callback.onEvidence(evidence == null ? WifiDirectEvidence.unknown() : evidence);
                });
            });
        } catch (SecurityException error) {
            callback.onEvidence(WifiDirectEvidence.unknown());
        } catch (RuntimeException error) {
            callback.onEvidence(WifiDirectEvidence.unknown());
        }
    }

    private void handleFinished(SessionBackend backend, Outcome outcome, Callback callback) {
        if (activeBackend != backend) {
            return;
        }
        activeCore = null;
        activeBackend = null;
        lastOutcome = outcome;
        mainHandler.removeCallbacks(tickRunnable);
        closeChannel();
        backend.clearSecrets();
        if (callback != null) {
            try {
                callback.onFinished(outcome);
            } catch (RuntimeException ignored) {
                // Caller callback failure must not prevent resource release.
            }
        }
    }

    private Environment readEnvironment() {
        int sdk = Build.VERSION.SDK_INT;
        PackageManager pm = appContext.getPackageManager();
        boolean feature = pm != null && pm.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT);
        boolean nearby = false;
        if (sdk >= 33) {
            nearby = appContext.checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
                    == PackageManager.PERMISSION_GRANTED;
        }
        boolean fine = appContext.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
        boolean changeWifi = appContext.checkSelfPermission(Manifest.permission.CHANGE_WIFI_STATE)
                == PackageManager.PERMISSION_GRANTED;
        boolean accessWifi = appContext.checkSelfPermission(Manifest.permission.ACCESS_WIFI_STATE)
                == PackageManager.PERMISSION_GRANTED;
        boolean fiveGhz = false;
        if (accessWifi) {
            try {
                WifiManager wifi = (WifiManager) appContext.getSystemService(Context.WIFI_SERVICE);
                fiveGhz = wifi != null && wifi.is5GHzBandSupported();
            } catch (RuntimeException ignored) {
                fiveGhz = false;
            }
        }
        return new Environment(sdk, feature, nearby, fine, changeWifi, accessWifi, fiveGhz,
                isLocationModeEnabled());
    }

    /**
     * Read-only system Location Mode check. Needed before any join that calls
     * requestPeers; the adapter never changes Location Mode or permissions.
     */
    private boolean isLocationModeEnabled() {
        if (Build.VERSION.SDK_INT < 28) {
            return false;
        }
        try {
            LocationManager location =
                    (LocationManager) appContext.getSystemService(Context.LOCATION_SERVICE);
            return location != null && location.isLocationEnabled();
        } catch (RuntimeException error) {
            return false;
        }
    }

    /** Re-checks the role-appropriate runtime permission before radio calls. */
    private boolean hasP2pPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            return appContext.checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
                    == PackageManager.PERMISSION_GRANTED;
        }
        return appContext.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
    }

    private static String p2pPermissionFailureReason() {
        return Build.VERSION.SDK_INT >= 33
                ? "permission_missing:NEARBY_WIFI_DEVICES"
                : "permission_missing:ACCESS_FINE_LOCATION";
    }

    /** Lazily creates the framework channel only after core prechecks passed. */
    private boolean ensureChannel(WifiDirectSessionCore core) {
        if (channel != null && channelOwner == core) {
            return true;
        }
        if (channel != null) {
            closeChannel();
        }
        if (manager == null) {
            manager = (WifiP2pManager) appContext.getSystemService(Context.WIFI_P2P_SERVICE);
        }
        if (manager == null) {
            return false;
        }
        try {
            WifiP2pManager.Channel created = manager.initialize(appContext,
                    Looper.getMainLooper(), () -> {
                        if (channelOwner == core) {
                            channel = null;
                            channelOwner = null;
                        }
                        core.onBackendUnavailable("channel_disconnected");
                    });
            channel = created;
            channelOwner = created == null ? null : core;
        } catch (RuntimeException error) {
            channel = null;
            channelOwner = null;
        }
        return channel != null;
    }

    private void closeChannel() {
        WifiP2pManager.Channel current = channel;
        channel = null;
        channelOwner = null;
        if (current != null && Build.VERSION.SDK_INT >= 27) {
            try {
                current.close();
            } catch (RuntimeException ignored) {
                // Channel already closed.
            }
        }
    }

    private GroupFacts buildGroupFacts(WifiP2pGroup group) {
        if (group == null) {
            return GroupFacts.absent();
        }
        boolean localIsGroupOwner;
        try {
            localIsGroupOwner = group.isGroupOwner();
        } catch (RuntimeException error) {
            return GroupFacts.absent();
        }
        SessionBackend backend = activeBackend;
        if (backend == null) {
            return GroupFacts.present(localIsGroupOwner, false, false, false);
        }
        boolean credentialsMatch = backend.role == Role.B1_CREATE_TEMPORARY_GO_5GHZ
                && ephemeralCredentialsMatch(backend, group);
        boolean ownerMatchesSelected = backend.role == Role.B2_JOIN_SELECTED_WINDOWS_GO
                && ownerMatchesSelectedPeer(backend, group);
        boolean clientContainsSelected = backend.role == Role.B2_JOIN_SELECTED_WINDOWS_GO
                && connectedClientsContainSelectedPeer(backend, group);
        return GroupFacts.present(localIsGroupOwner, credentialsMatch, ownerMatchesSelected,
                clientContainsSelected);
    }

    private static boolean ephemeralCredentialsMatch(SessionBackend backend, WifiP2pGroup group) {
        if (backend == null || backend.ephemeralSsid == null || group == null) {
            return false;
        }
        try {
            String name = group.getNetworkName();
            String pass = group.getPassphrase();
            return backend.ephemeralSsid.equals(name)
                    && (backend.ephemeralPassphrase == null
                            || pass == null || backend.ephemeralPassphrase.equals(pass));
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static boolean ownerMatchesSelectedPeer(SessionBackend backend, WifiP2pGroup group) {
        if (backend == null || backend.selectedPeerAddress == null || group == null) {
            return false;
        }
        try {
            WifiP2pDevice owner = group.getOwner();
            return owner != null && owner.deviceAddress != null
                    && backend.selectedPeerAddress.equalsIgnoreCase(owner.deviceAddress);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    /** Only devices with status CONNECTED count; ambiguous or missing lists are false. */
    private static boolean connectedClientsContainSelectedPeer(SessionBackend backend,
            WifiP2pGroup group) {
        if (backend == null || backend.selectedPeerAddress == null || group == null) {
            return false;
        }
        try {
            Collection<WifiP2pDevice> clients = group.getClientList();
            if (clients == null) {
                return false;
            }
            for (WifiP2pDevice client : clients) {
                if (client != null && client.status == WifiP2pDevice.CONNECTED
                        && client.deviceAddress != null
                        && backend.selectedPeerAddress.equalsIgnoreCase(client.deviceAddress)) {
                    return true;
                }
            }
            return false;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    /**
     * One backend per accepted session. Holds the ephemeral B1 credentials
     * and B2 selected address in memory only, and clears them when the
     * session finishes.
     */
    private final class SessionBackend implements WifiDirectSessionCore.Backend {
        final Config config;
        final Role role;
        final String selectedPeerAddress;
        WifiDirectSessionCore core;
        String ephemeralSsid;
        String ephemeralPassphrase;

        SessionBackend(Config config, String selectedPeerAddress) {
            this.config = config;
            this.role = config.role;
            this.selectedPeerAddress = selectedPeerAddress;
        }

        void clearSecrets() {
            ephemeralSsid = null;
            ephemeralPassphrase = null;
        }

        @Override
        public void requestGroupFacts() {
            final WifiDirectSessionCore session = core;
            if (!ensureChannel(session)) {
                session.onBackendUnavailable("backend_unavailable");
                return;
            }
            if (!hasP2pPermission()) {
                session.onBackendUnavailable(p2pPermissionFailureReason());
                return;
            }
            try {
                manager.requestGroupInfo(channel, group -> session.onGroupFacts(buildGroupFacts(group)));
            } catch (SecurityException error) {
                session.onBackendUnavailable("permission_denied");
            } catch (RuntimeException error) {
                session.onBackendUnavailable("backend_unavailable");
            }
        }

        @Override
        public void requestConnectionState() {
            final WifiDirectSessionCore session = core;
            if (!ensureChannel(session)) {
                session.onBackendUnavailable("backend_unavailable");
                return;
            }
            if (!hasP2pPermission()) {
                session.onBackendUnavailable(p2pPermissionFailureReason());
                return;
            }
            try {
                manager.requestConnectionInfo(channel,
                        info -> session.onConnectionState(info != null && info.groupFormed));
            } catch (SecurityException error) {
                session.onBackendUnavailable("permission_denied");
            } catch (RuntimeException error) {
                session.onBackendUnavailable("backend_unavailable");
            }
        }

        @Override
        public void requestSelectedPeerPresence(String selectedPeerAddress) {
            final WifiDirectSessionCore session = core;
            // Live gate immediately before requestPeers; no permission/settings change.
            if (!isLocationModeEnabled()) {
                session.onLocationModeUnavailable();
                return;
            }
            if (!ensureChannel(session)) {
                session.onBackendUnavailable("backend_unavailable");
                return;
            }
            final String wanted = selectedPeerAddress;
            if (!hasP2pPermission()) {
                session.onBackendUnavailable(p2pPermissionFailureReason());
                return;
            }
            try {
                manager.requestPeers(channel, peers -> {
                    boolean present = false;
                    if (peers != null && wanted != null) {
                        Collection<WifiP2pDevice> devices = peers.getDeviceList();
                        if (devices != null) {
                            for (WifiP2pDevice device : devices) {
                                if (device != null && device.deviceAddress != null
                                        && wanted.equalsIgnoreCase(device.deviceAddress)) {
                                    present = true;
                                    break;
                                }
                            }
                        }
                    }
                    session.onSelectedPeerPresence(present);
                });
            } catch (SecurityException error) {
                session.onBackendUnavailable("permission_denied");
            } catch (RuntimeException error) {
                session.onBackendUnavailable("backend_unavailable");
            }
        }

        @Override
        public void createTemporaryGo5Ghz() {
            final WifiDirectSessionCore session = core;
            if (Build.VERSION.SDK_INT < 29) {
                session.onBackendUnavailable("unsupported_api_below_29");
                return;
            }
            if (!ensureChannel(session)) {
                session.onBackendUnavailable("backend_unavailable");
                return;
            }
            if (!hasP2pPermission()) {
                session.onBackendUnavailable(p2pPermissionFailureReason());
                return;
            }
            try {
                WifiDirectCredentials.Credentials credentials =
                        WifiDirectCredentials.generate(random);
                ephemeralSsid = credentials.networkName;
                ephemeralPassphrase = credentials.passphrase;
                WifiP2pConfig.Builder builder = new WifiP2pConfig.Builder()
                        .setNetworkName(credentials.networkName)
                        .setPassphrase(credentials.passphrase)
                        .enablePersistentMode(false);
                if (config.requires5GhzBand) {
                    // B1-A requests the 5 GHz band (never a fixed frequency); B1-C leaves auto.
                    builder.setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_5GHZ);
                }
                if (Build.VERSION.SDK_INT >= 36 && manager.isPccModeSupported()) {
                    builder.setPccModeConnectionType(
                            WifiP2pConfig.PCC_MODE_CONNECTION_TYPE_LEGACY_OR_R2);
                }
                WifiP2pConfig config = builder.build();
                manager.createGroup(channel, config, new WifiP2pManager.ActionListener() {
                    @Override
                    public void onSuccess() {
                        session.onCreateGroupResult(true, 0);
                    }

                    @Override
                    public void onFailure(int reason) {
                        session.onCreateGroupResult(false, reason);
                    }
                });
            } catch (SecurityException error) {
                clearSecrets();
                session.onBackendUnavailable("permission_denied");
            } catch (RuntimeException error) {
                clearSecrets();
                session.onCreateGroupResult(false, -1);
            }
        }

        @Override
        public void connectSelectedPeer(String selectedPeerAddress) {
            final WifiDirectSessionCore session = core;
            if (Build.VERSION.SDK_INT < 29) {
                session.onBackendUnavailable("unsupported_api_below_29");
                return;
            }
            if (!ensureChannel(session)) {
                session.onBackendUnavailable("backend_unavailable");
                return;
            }
            if (!hasP2pPermission()) {
                session.onBackendUnavailable(p2pPermissionFailureReason());
                return;
            }
            try {
                MacAddress address = MacAddress.fromString(selectedPeerAddress);
                WifiP2pConfig.Builder builder = new WifiP2pConfig.Builder()
                        .setDeviceAddress(address)
                        .enablePersistentMode(false);
                if (config.requires5GhzBand) {
                    // B1-B restricts the join search to 5 GHz only when support was verified;
                    // B1-D leaves band selection automatic. Never a fixed frequency.
                    builder.setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_5GHZ);
                }
                if (Build.VERSION.SDK_INT >= 36) {
                    // Never bypass normal system/peer consent.
                    builder.setAuthorizeConnectionFromPeerEnabled(false);
                    if (manager.isPccModeSupported()) {
                        builder.setPccModeConnectionType(
                                WifiP2pConfig.PCC_MODE_CONNECTION_TYPE_LEGACY_OR_R2);
                    }
                }
                WifiP2pConfig config = builder.build();
                manager.connect(channel, config, new WifiP2pManager.ActionListener() {
                    @Override
                    public void onSuccess() {
                        session.onConnectResult(true, 0);
                    }

                    @Override
                    public void onFailure(int reason) {
                        session.onConnectResult(false, reason);
                    }
                });
            } catch (SecurityException error) {
                session.onBackendUnavailable("permission_denied");
            } catch (RuntimeException error) {
                session.onConnectResult(false, -1);
            }
        }

        @Override
        public void cancelConnect() {
            final WifiDirectSessionCore session = core;
            if (manager == null || channel == null) {
                session.onCancelConnectResult(false, -1);
                return;
            }
            try {
                manager.cancelConnect(channel, new WifiP2pManager.ActionListener() {
                    @Override
                    public void onSuccess() {
                        session.onCancelConnectResult(true, 0);
                    }

                    @Override
                    public void onFailure(int reason) {
                        session.onCancelConnectResult(false, reason);
                    }
                });
            } catch (RuntimeException error) {
                session.onCancelConnectResult(false, -1);
            }
        }

        @Override
        public void removeGroup() {
            final WifiDirectSessionCore session = core;
            if (manager == null || channel == null) {
                session.onRemoveGroupResult(false, -1);
                return;
            }
            try {
                manager.removeGroup(channel, new WifiP2pManager.ActionListener() {
                    @Override
                    public void onSuccess() {
                        session.onRemoveGroupResult(true, 0);
                    }

                    @Override
                    public void onFailure(int reason) {
                        session.onRemoveGroupResult(false, reason);
                    }
                });
            } catch (RuntimeException error) {
                session.onRemoveGroupResult(false, -1);
            }
        }
    }
}
