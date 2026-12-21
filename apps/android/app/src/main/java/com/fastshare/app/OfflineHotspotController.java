package com.fastshare.app;

import android.Manifest;
import android.annotation.SuppressLint;
import android.annotation.TargetApi;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.wifi.SoftApConfiguration;
import android.net.wifi.WifiManager;
import android.net.wifi.WifiSsid;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.SparseIntArray;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Owns the opt-in Android local-only hotspot ("Offline Wi-Fi", no router)
 * used only when the user explicitly starts it.
 *
 * <p>Uses only public APIs: {@link WifiManager#startLocalOnlyHotspot} on
 * Android 13+ and, for the request-only 5 GHz option, Android 16+
 * {@link WifiManager#startLocalOnlyHotspotWithConfiguration} with a
 * {@link SoftApConfiguration} that asks for {@code BAND_5GHZ -> 0} (OS chooses
 * the channel). It never toggles Wi-Fi, reads location/identifiers, touches
 * tethering, binds the process to a network or changes routes. Only the
 * reservation this controller received is ever closed.
 */
final class OfflineHotspotController {
    enum State {
        IDLE,
        STARTING,
        CHECKING,
        ACTIVE
    }

    interface Listener {
        void onOfflineStateChanged(State state);

        void onOfflineReady(Credentials credentials, String localIp, int prefixLength);

        void onOfflineUnavailable(String title, String guidance);

        void onOfflineInterrupted(String title, String guidance);
    }

    /** In-memory hotspot credentials for the FLAG_SECURE setup dialog only. */
    static final class Credentials {
        final String ssid;
        final String passphrase;
        /** True when the user requested 5 GHz; never a claim about the negotiated band. */
        final boolean requested5Ghz;

        Credentials(String ssid, String passphrase, boolean requested5Ghz) {
            this.ssid = ssid;
            this.passphrase = passphrase;
            this.requested5Ghz = requested5Ghz;
        }
    }

    static final int MIN_ANDROID_SDK = OfflineWifiPolicy.MIN_SUPPORTED_SDK;
    private static final long MONITOR_INTERVAL_MS = 2000L;
    private static final int SUBNET_ATTEMPTS = 6;
    private static final long SUBNET_RETRY_MS = 250L;

    private final Context appContext;
    private final ConnectivityManager connectivity;
    private final WifiManager wifiManager;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService ioExecutor = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "fastshare-hotspot");
        thread.setDaemon(true);
        return thread;
    });
    private volatile Listener listener;
    private final SecureRandom secureRandom = new SecureRandom();

    private volatile State state = State.IDLE;
    private volatile int generation;
    private volatile int sessionId;
    private volatile boolean destroyed;
    private volatile String localIp;
    private volatile int prefixLength = -1;
    private volatile LanSubnet subnet;

    // Main-thread owned session state.
    private WifiManager.LocalOnlyHotspotReservation reservation;
    private Credentials credentials;
    private List<OfflineSubnetDetector.InterfaceV4> preExisting = new ArrayList<>();
    private boolean requested5Ghz;

    private final Runnable monitorRunnable = new Runnable() {
        @Override
        public void run() {
            if (destroyed || state != State.ACTIVE) {
                return;
            }
            OfflineWifiPolicy.Verdict verdict = evaluatePolicy(localIp);
            if (verdict == OfflineWifiPolicy.Verdict.ALLOW) {
                mainHandler.postDelayed(this, MONITOR_INTERVAL_MS);
                return;
            }
            String title;
            String guidance;
            if (verdict == OfflineWifiPolicy.Verdict.WIFI_OFF) {
                title = "Offline Wi-Fi stopped";
                guidance = "Wi-Fi was turned off, so Offline Wi-Fi was closed. Nothing else was changed.";
            } else if (verdict == OfflineWifiPolicy.Verdict.CONNECTED_TO_WIFI) {
                title = "Offline Wi-Fi closed";
                guidance = "This phone connected to a Wi-Fi network, so Offline Wi-Fi was closed to avoid disturbing it. Use regular Wi-Fi mode.";
            } else {
                title = "Offline Wi-Fi closed";
                guidance = "Mobile data, a VPN or another network appeared, so Offline Wi-Fi was closed to avoid disturbing it. Nothing on that network was changed.";
            }
            shutdownState(true);
            if (listener != null) {
                listener.onOfflineStateChanged(State.IDLE);
                listener.onOfflineInterrupted(title, guidance);
            }
        }
    };

    OfflineHotspotController(Context context, Listener listener) {
        Context appContext = context.getApplicationContext();
        this.appContext = appContext;
        this.connectivity = (ConnectivityManager) appContext.getSystemService(Context.CONNECTIVITY_SERVICE);
        this.wifiManager = (WifiManager) appContext.getSystemService(Context.WIFI_SERVICE);
        this.listener = listener;
    }

    State state() {
        return state;
    }

    boolean isSessionBusy() {
        return state != State.IDLE;
    }

    boolean isStarting() {
        return state == State.STARTING || state == State.CHECKING;
    }

    boolean isActive() {
        return state == State.ACTIVE && subnet != null && localIp != null && prefixLength >= 0;
    }

    /** Changes whenever a hotspot session starts, stops or fails; detects stale flows. */
    int sessionId() {
        return sessionId;
    }

    String localIp() {
        return localIp;
    }

    int prefixLength() {
        return prefixLength;
    }

    LanSubnet subnet() {
        return subnet;
    }

    Credentials credentials() {
        return credentials;
    }

    OfflineWifiPolicy.Verdict preflight() {
        return evaluatePolicy(null);
    }

    /**
     * True only on Android 16.1+ (API 36.1, public SoftApConfiguration.Builder
     * setters) with a phone reporting 5 GHz hotspot support (request-only option).
     */
    boolean fiveGhzRequestSupported() {
        if (Build.VERSION.SDK_INT < MIN_ANDROID_SDK || wifiManager == null) {
            return false;
        }
        try {
            int full = 0;
            if (Build.VERSION.SDK_INT >= 36) {
                full = Build.VERSION.SDK_INT_FULL;
            }
            return OfflineHotspotPlan.supports5GhzRequest(Build.VERSION.SDK_INT, full,
                    wifiManager.is5GHzBandSupported());
        } catch (RuntimeException error) {
            return false;
        }
    }

    /** Explicit user start. 5 GHz is request-only and never falls back to Standard automatically. */
    void start(final boolean request5Ghz) {
        if (destroyed || state != State.IDLE) {
            return;
        }
        OfflineWifiPolicy.Verdict verdict = evaluatePolicy(null);
        if (verdict != OfflineWifiPolicy.Verdict.ALLOW) {
            notifyUnavailable("Offline Wi-Fi unavailable", OfflineWifiPolicy.verdictGuidance(verdict));
            return;
        }
        if (request5Ghz && !fiveGhzRequestSupported()) {
            notifyUnavailable("5 GHz request unavailable",
                    "5 GHz Offline Wi-Fi needs Android 16 or newer and a phone that supports 5 GHz hotspots. "
                            + "Tap No router? again and choose Standard. Nothing was started.");
            return;
        }
        final int gen = ++generation;
        sessionId++;
        requested5Ghz = request5Ghz;
        credentials = null;
        localIp = null;
        prefixLength = -1;
        subnet = null;
        preExisting = new ArrayList<>();
        state = State.STARTING;
        if (listener != null) {
            listener.onOfflineStateChanged(State.STARTING);
        }
        ioExecutor.execute(() -> {
            final List<OfflineSubnetDetector.InterfaceV4> before = snapshotIpv4();
            mainHandler.post(() -> {
                if (destroyed || gen != generation || state != State.STARTING) {
                    return;
                }
                if (before == null) {
                    failCurrent("Offline Wi-Fi unavailable",
                            "Couldn't read this phone's network interfaces before starting, so nothing was started. Use regular Wi-Fi or USB.");
                    return;
                }
                preExisting = before;
                OfflineWifiPolicy.Verdict recheck = evaluatePolicy(null);
                if (recheck != OfflineWifiPolicy.Verdict.ALLOW) {
                    failCurrent("Offline Wi-Fi unavailable", OfflineWifiPolicy.verdictGuidance(recheck));
                    return;
                }
                WifiManager.LocalOnlyHotspotCallback callback = callbackFor(gen);
                try {
                    if (request5Ghz) {
                        // Guarded above and rechecked here: API 36+ entry point with
                        // API 36.1+ builder setters; never retries Standard automatically.
                        if (fiveGhzRequestSupported()) {
                            startFiveGhzHotspot(callback);
                        } else {
                            failCurrent("5 GHz request unavailable",
                                    "5 GHz Offline Wi-Fi needs Android 16.1+ and 5 GHz hotspot support. Nothing was started; choose Standard.");
                        }
                    } else {
                        wifiManager.startLocalOnlyHotspot(callback, mainHandler);
                    }
                } catch (SecurityException denied) {
                    failCurrent("Offline Wi-Fi permission needed",
                            "Android denied starting Offline Wi-Fi. Allow Nearby devices / Wi-Fi access for FastShare in Settings, then try again. Nothing was changed.");
                } catch (RuntimeException error) {
                    failCurrent("Couldn't start Offline Wi-Fi",
                            "Android refused to start a local-only hotspot right now. Try Standard, or use regular Wi-Fi or USB.");
                }
            });
        });
    }

    /** User stop / Activity stop: releases only our owned reservation and stops offline transport. */
    void stop() {
        if (destroyed) {
            return;
        }
        boolean wasSession = state != State.IDLE || reservation != null;
        shutdownState(wasSession);
        if (wasSession && listener != null) {
            listener.onOfflineStateChanged(State.IDLE);
        }
    }

    /** Activity destruction: release owned reservation, stop offline transport, no late callbacks. */
    void destroy() {
        if (destroyed) {
            return;
        }
        destroyed = true;
        boolean wasSession = state != State.IDLE || reservation != null;
        shutdownState(wasSession);
        listener = null;
        ioExecutor.shutdownNow();
        mainHandler.removeCallbacksAndMessages(null);
    }

    private void notifyUnavailable(String title, String guidance) {
        if (listener != null) {
            listener.onOfflineUnavailable(title, guidance);
        }
    }

    /** Fails the current session closed (never falls back or retries automatically). */
    private void failCurrent(String title, String guidance) {
        if (destroyed) {
            return;
        }
        boolean wasSession = state != State.IDLE || reservation != null;
        shutdownState(wasSession);
        if (listener != null) {
            listener.onOfflineStateChanged(State.IDLE);
            listener.onOfflineUnavailable(title, guidance);
        }
    }

    private void shutdownState(boolean stopOfflineTransport) {
        generation++;
        sessionId++;
        mainHandler.removeCallbacks(monitorRunnable);
        state = State.IDLE;
        closeOwnedReservation();
        credentials = null;
        localIp = null;
        prefixLength = -1;
        subnet = null;
        preExisting = new ArrayList<>();
        requested5Ghz = false;
        if (stopOfflineTransport) {
            try {
                NativeBridge.stopOffline();
            } catch (Throwable ignored) {
                // Offline transport was not running or the library is unavailable.
            }
        }
    }

    private void closeOwnedReservation() {
        WifiManager.LocalOnlyHotspotReservation owned = reservation;
        reservation = null;
        closeQuietly(owned);
    }

    private static void closeQuietly(WifiManager.LocalOnlyHotspotReservation reservation) {
        if (reservation == null) {
            return;
        }
        try {
            reservation.close();
        } catch (RuntimeException ignored) {
            // Already closed by Android or another lifecycle event.
        }
    }

    private WifiManager.LocalOnlyHotspotCallback callbackFor(final int gen) {
        return new WifiManager.LocalOnlyHotspotCallback() {
            @Override
            public void onStarted(WifiManager.LocalOnlyHotspotReservation started) {
                handleStarted(gen, started);
            }

            @Override
            public void onFailed(int reason) {
                if (destroyed || gen != generation || state != State.STARTING) {
                    return; // stale or late failure for an abandoned attempt
                }
                failCurrent("Couldn't start Offline Wi-Fi", failureGuidance(reason));
            }

            @Override
            public void onStopped() {
                if (destroyed || gen != generation || state == State.IDLE) {
                    return; // our own close or a stale callback
                }
                shutdownState(true);
                if (listener != null) {
                    listener.onOfflineStateChanged(State.IDLE);
                    listener.onOfflineInterrupted("Offline Wi-Fi stopped",
                            "Android stopped the local-only hotspot. Tap No router? to start again, or use regular Wi-Fi or USB.");
                }
            }
        };
    }

    private void handleStarted(final int gen, WifiManager.LocalOnlyHotspotReservation started) {
        if (started == null) {
            return;
        }
        if (destroyed || gen != generation || state != State.STARTING || reservation != null) {
            // Late, stale or duplicate grant: release only this just-received reservation.
            closeQuietly(started);
            return;
        }
        reservation = started;
        Credentials secured = readSecuredCredentials(started);
        if (secured == null) {
            failCurrent("Offline Wi-Fi wasn't secured",
                    "Android didn't provide a WPA2/WPA3 protected hotspot, so it was stopped. Try again, or use regular Wi-Fi or USB.");
            return;
        }
        credentials = secured;
        state = State.CHECKING;
        if (listener != null) {
            listener.onOfflineStateChanged(State.CHECKING);
        }
        detectSubnet(gen, preExisting, 0);
    }

    private static String failureGuidance(int reason) {
        switch (reason) {
            case WifiManager.LocalOnlyHotspotCallback.ERROR_NO_CHANNEL:
                return "No Wi-Fi channel is available for a hotspot right now (this can depend on region or radio state). Try Standard, regular Wi-Fi or USB.";
            case WifiManager.LocalOnlyHotspotCallback.ERROR_INCOMPATIBLE_MODE:
                return "Wi-Fi is in a mode that can't start a hotspot (for example a Wi-Fi connection is active). Use regular Wi-Fi mode, or try Standard.";
            case WifiManager.LocalOnlyHotspotCallback.ERROR_TETHERING_DISALLOWED:
                return "Hotspot use is not allowed on this device (carrier or device policy). Use regular Wi-Fi or USB.";
            case WifiManager.LocalOnlyHotspotCallback.ERROR_GENERIC:
            default:
                return "Android couldn't start the local-only hotspot. Try Standard, or use regular Wi-Fi or USB.";
        }
    }

    @TargetApi(33)
    private Credentials readSecuredCredentials(WifiManager.LocalOnlyHotspotReservation started) {
        try {
            SoftApConfiguration config = started.getSoftApConfiguration();
            if (config == null) {
                return null;
            }
            int security = config.getSecurityType();
            boolean secured = security == SoftApConfiguration.SECURITY_TYPE_WPA2_PSK
                    || security == SoftApConfiguration.SECURITY_TYPE_WPA3_SAE
                    || security == SoftApConfiguration.SECURITY_TYPE_WPA3_SAE_TRANSITION;
            if (!secured) {
                return null;
            }
            String ssid = config.getSsid();
            String passphrase = config.getPassphrase();
            if (!OfflineHotspotPlan.validSsid(ssid) || !OfflineHotspotPlan.validPassphrase(passphrase)) {
                return null;
            }
            return new Credentials(ssid, passphrase, requested5Ghz);
        } catch (RuntimeException error) {
            return null;
        }
    }

    /**
     * Starts the request-only 5 GHz hotspot. `startLocalOnlyHotspotWithConfiguration`
     * is public since API 36 and the SoftApConfiguration.Builder setters used by
     * {@link #build5GhzRequestConfig()} since API 36.1; the only callers check
     * {@link #fiveGhzRequestSupported()} first, so this never runs on older devices.
     */
    @SuppressLint("NewApi")
    private void startFiveGhzHotspot(WifiManager.LocalOnlyHotspotCallback callback) {
        // Explicit runtime permission check (caller requested NEARBY_WIFI_DEVICES on
        // this tap); fails closed with SecurityException handled by the caller.
        if (appContext.checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
                != PackageManager.PERMISSION_GRANTED
                || appContext.checkSelfPermission(Manifest.permission.CHANGE_WIFI_STATE)
                != PackageManager.PERMISSION_GRANTED) {
            throw new SecurityException("Offline Wi-Fi permissions not granted");
        }
        wifiManager.startLocalOnlyHotspotWithConfiguration(build5GhzRequestConfig(),
                command -> mainHandler.post(command), callback);
    }

    /**
     * 5 GHz is only requested (BAND_5GHZ -> 0 lets Android choose the channel;
     * never hardcoded) with an ephemeral random SSID and passphrase. The builder
     * setters are public API 36.1+; callers must check fiveGhzRequestSupported().
     */
    @SuppressLint("NewApi")
    private SoftApConfiguration build5GhzRequestConfig() {
        SparseIntArray channels = new SparseIntArray();
        channels.put(SoftApConfiguration.BAND_5GHZ, 0);
        String ssid = OfflineHotspotPlan.newSsid(secureRandom);
        String passphrase = OfflineHotspotPlan.newPassphrase(secureRandom);
        return new SoftApConfiguration.Builder()
                .setChannels(channels)
                .setWifiSsid(WifiSsid.fromBytes(ssid.getBytes(StandardCharsets.UTF_8)))
                .setPassphrase(passphrase, SoftApConfiguration.SECURITY_TYPE_WPA2_PSK)
                .build();
    }

    private void detectSubnet(final int gen,
                              final List<OfflineSubnetDetector.InterfaceV4> baseline,
                              final int attempt) {
        if (destroyed || gen != generation || state != State.CHECKING) {
            return;
        }
        ioExecutor.execute(() -> {
            final List<OfflineSubnetDetector.InterfaceV4> after = snapshotIpv4();
            final OfflineSubnetDetector.Detection detection = OfflineSubnetDetector.detect(baseline, after);
            mainHandler.post(() -> {
                if (destroyed || gen != generation || state != State.CHECKING) {
                    return;
                }
                if (detection.status == OfflineSubnetDetector.Detection.Status.UNIQUE) {
                    OfflineWifiPolicy.Verdict verdict = evaluatePolicy(detection.localIp);
                    if (verdict != OfflineWifiPolicy.Verdict.ALLOW) {
                        failCurrent("Offline Wi-Fi closed", interruptionGuidance(verdict));
                        return;
                    }
                    localIp = detection.localIp;
                    prefixLength = detection.prefixLength;
                    subnet = detection.subnet;
                    state = State.ACTIVE;
                    if (listener != null) {
                        listener.onOfflineStateChanged(State.ACTIVE);
                        listener.onOfflineReady(credentials, localIp, prefixLength);
                    }
                    mainHandler.removeCallbacks(monitorRunnable);
                    mainHandler.postDelayed(monitorRunnable, MONITOR_INTERVAL_MS);
                    return;
                }
                if (attempt + 1 < SUBNET_ATTEMPTS) {
                    try {
                        Thread.sleep(SUBNET_RETRY_MS);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                    detectSubnet(gen, baseline, attempt + 1);
                    return;
                }
                failCurrent("Couldn't find the Offline Wi-Fi address",
                        "Android didn't expose one unambiguous new private IPv4 network (8..30 prefix) for this hotspot. "
                                + "Nothing was shared and the hotspot was stopped. Use regular Wi-Fi or USB, or try Standard.");
            });
        });
    }

    private static String interruptionGuidance(OfflineWifiPolicy.Verdict verdict) {
        if (verdict == OfflineWifiPolicy.Verdict.WIFI_OFF) {
            return "Wi-Fi was turned off, so Offline Wi-Fi was closed. Nothing else was changed.";
        }
        if (verdict == OfflineWifiPolicy.Verdict.CONNECTED_TO_WIFI) {
            return "This phone connected to a Wi-Fi network, so Offline Wi-Fi was closed to avoid disturbing it. Use regular Wi-Fi mode.";
        }
        return "Mobile data, a VPN or another network appeared, so Offline Wi-Fi was closed to avoid disturbing it. Nothing on that network was changed.";
    }

    /**
     * Conservative policy read from public ConnectivityManager facts only. When
     * {@code ownedHotspotIp} is known, the single local-only network Android may
     * expose for our own hotspot (Wi-Fi transport, no internet, exactly that
     * local IPv4, no cellular/VPN transport) is excluded; any other network
     * refuses.
     */
    private OfflineWifiPolicy.Verdict evaluatePolicy(String ownedHotspotIp) {
        boolean supported = Build.VERSION.SDK_INT >= MIN_ANDROID_SDK
                && wifiManager != null && connectivity != null;
        if (!supported) {
            return OfflineWifiPolicy.Verdict.UNSUPPORTED;
        }
        boolean wifiEnabled;
        try {
            wifiEnabled = wifiManager.isWifiEnabled();
        } catch (RuntimeException error) {
            wifiEnabled = false;
        }
        try {
            Network active = connectivity.getActiveNetwork();
            boolean activePresent = active != null && !isOwnHotspotNetwork(active, ownedHotspotIp);
            List<OfflineWifiPolicy.NetworkFacts> facts = new ArrayList<>();
            Network[] all = connectivity.getAllNetworks();
            if (all != null) {
                for (Network network : all) {
                    if (network == null) {
                        facts.add(null);
                        continue;
                    }
                    if (isOwnHotspotNetwork(network, ownedHotspotIp)) {
                        continue;
                    }
                    NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
                    if (capabilities == null) {
                        facts.add(null);
                        continue;
                    }
                    boolean wifi = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
                    boolean cellular = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
                    boolean vpn = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
                    boolean internet = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
                    boolean other = !(wifi || cellular || vpn);
                    facts.add(new OfflineWifiPolicy.NetworkFacts(wifi, cellular, vpn, internet, other));
                }
            }
            return OfflineWifiPolicy.evaluate(true, wifiEnabled, activePresent, facts);
        } catch (RuntimeException error) {
            return OfflineWifiPolicy.Verdict.OTHER_NETWORK_PRESENT; // fail closed
        }
    }

    private boolean isOwnHotspotNetwork(Network network, String ownedHotspotIp) {
        if (ownedHotspotIp == null || network == null) {
            return false;
        }
        try {
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
            if (capabilities == null
                    || !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    || capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                    || capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    || capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                return false;
            }
            LinkProperties properties = connectivity.getLinkProperties(network);
            if (properties == null) {
                return false;
            }
            for (LinkAddress link : properties.getLinkAddresses()) {
                InetAddress address = link.getAddress();
                if (address instanceof Inet4Address && ownedHotspotIp.equals(address.getHostAddress())) {
                    return true;
                }
            }
        } catch (RuntimeException ignored) {
            // Ambiguous: never treat an unknown network as our own hotspot.
        }
        return false;
    }

    /** Public NetworkInterface IPv4 snapshot; null when enumeration fails (fail closed). */
    private static List<OfflineSubnetDetector.InterfaceV4> snapshotIpv4() {
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            if (interfaces == null) {
                return null;
            }
            List<OfflineSubnetDetector.InterfaceV4> snapshot = new ArrayList<>();
            while (interfaces.hasMoreElements()) {
                NetworkInterface networkInterface = interfaces.nextElement();
                if (networkInterface == null) {
                    continue;
                }
                String name = networkInterface.getName();
                for (InterfaceAddress address : networkInterface.getInterfaceAddresses()) {
                    if (address == null) {
                        continue;
                    }
                    InetAddress inet = address.getAddress();
                    if (inet instanceof Inet4Address) {
                        snapshot.add(new OfflineSubnetDetector.InterfaceV4(
                                name, inet.getHostAddress(), address.getNetworkPrefixLength()));
                    }
                }
            }
            return snapshot;
        } catch (SocketException | RuntimeException error) {
            return null;
        }
    }
}
