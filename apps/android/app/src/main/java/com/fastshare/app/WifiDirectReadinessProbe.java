package com.fastshare.app;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.net.wifi.p2p.WifiP2pManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import java.util.concurrent.atomic.AtomicInteger;

/**
 * Reads only public Android status for the read-only Wi-Fi Direct readiness
 * dialog. No discovery, sockets, settings, permission requests, group
 * formation or identifiers: only feature/service presence, a permission
 * grant bit, transport flags, system Location Mode, bare WifiP2pManager
 * state/group responses and a non-identifying BSSID validity classification.
 *
 * <p>The live probe initializes one temporary WifiP2pManager channel, sends
 * only requestP2pState/requestConnectionInfo/requestGroupInfo, never calls
 * discoverPeers/connect/createGroup/removeGroup, and closes the channel on
 * completion, timeout, channel loss or cancellation. Callbacks carry a token;
 * late or stale callbacks are ignored.
 */
final class WifiDirectReadinessProbe {
    private static final AtomicInteger NEXT_TOKEN = new AtomicInteger();

    private WifiDirectReadinessProbe() {
    }

    interface Completion {
        void onComplete(int generation, WifiDirectReadiness.Facts facts);
    }

    /** Synchronous public snapshot; live P2P fields stay unknown until start() completes. */
    static WifiDirectReadiness.Facts readBase(Context context) {
        if (context == null) {
            throw new IllegalArgumentException("context required");
        }
        int sdkInt = Build.VERSION.SDK_INT;
        PackageManager packageManager = context.getPackageManager();
        boolean p2pFeature = packageManager != null
                && packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT);
        WifiP2pManager p2pManager = (WifiP2pManager) context.getSystemService(
                Context.WIFI_P2P_SERVICE);
        boolean p2pManagerAvailable = p2pManager != null;
        Boolean wifiStationConnected = readWifiStationConnected(context);
        Boolean nearbyGranted = sdkInt >= WifiDirectReadiness.MIN_NEARBY_WIFI_SDK
                ? context.checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
                        == PackageManager.PERMISSION_GRANTED
                : null;
        Boolean locationModeEnabled = readLocationMode(context);
        Boolean vpnActive = readVpnActive(context);
        WifiDirectReadiness.ApVerifiability apVerifiability = readApVerifiability(context);
        return new WifiDirectReadiness.Facts(sdkInt, p2pFeature, p2pManagerAvailable,
                wifiStationConnected, nearbyGranted, locationModeEnabled, vpnActive,
                null, null, null, apVerifiability);
    }

    /**
     * Starts the bounded temporary read-only P2P probe on the main looper.
     * The callback always runs asynchronously on the main thread with the
     * same generation passed in, unless this handle is cancelled first.
     */
    static LiveCheck start(Context context, int generation, Completion completion) {
        if (context == null) {
            throw new IllegalArgumentException("context required");
        }
        if (completion == null) {
            throw new IllegalArgumentException("completion required");
        }
        Context appContext = context.getApplicationContext();
        if (appContext == null) {
            appContext = context;
        }
        LiveCheck check = new LiveCheck(appContext, generation, completion);
        check.begin();
        return check;
    }

    static final class LiveCheck {
        private final Context appContext;
        private final Handler handler;
        private final int generation;
        private final int token;
        private final Completion completion;
        private final WifiDirectReadiness.Facts base;
        private final WifiDirectLiveEvidence evidence;
        private WifiP2pManager manager;
        private WifiP2pManager.Channel channel;
        private boolean cancelled;

        private LiveCheck(Context appContext, int generation, Completion completion) {
            this.appContext = appContext;
            this.generation = generation;
            this.completion = completion;
            this.handler = new Handler(Looper.getMainLooper());
            this.token = NEXT_TOKEN.incrementAndGet();
            this.base = readBase(appContext);
            this.evidence = new WifiDirectLiveEvidence(token, this::closeOwnedResources,
                    live -> {
                        if (cancelled) {
                            return;
                        }
                        WifiDirectReadiness.Facts facts = base.withLive(live);
                        if (Looper.myLooper() == Looper.getMainLooper()) {
                            completion.onComplete(generation, facts);
                        } else {
                            handler.post(() -> {
                                if (!cancelled) {
                                    completion.onComplete(generation, facts);
                                }
                            });
                        }
                    });
        }

        private void begin() {
            handler.postDelayed(this::onTimeout,
                    WifiDirectLiveEvidence.DEFAULT_TIMEOUT_MS);
            if (!canQueryP2p(base)) {
                handler.post(this::finishUnavailable);
                return;
            }
            try {
                manager = (WifiP2pManager) appContext.getSystemService(
                        Context.WIFI_P2P_SERVICE);
                if (manager == null) {
                    handler.post(this::finishUnavailable);
                    return;
                }
                channel = manager.initialize(appContext, Looper.getMainLooper(),
                        this::onChannelDisconnected);
                if (channel == null) {
                    manager = null;
                    handler.post(this::finishUnavailable);
                    return;
                }
                if (!evidence.isActive()) {
                    closeOwnedResources();
                    return;
                }
                handler.post(this::issueRequests);
            } catch (RuntimeException ignored) {
                handler.post(this::finishUnavailable);
            }
        }

        private void onTimeout() {
            evidence.timeout();
        }

        private void onChannelDisconnected() {
            if (!evidence.isActive()) {
                return;
            }
            evidence.onP2pState(token, null);
            evidence.onGroupInfo(token, null);
            evidence.onConnectionInfo(token, null);
        }

        private void finishUnavailable() {
            if (!evidence.isActive()) {
                return;
            }
            evidence.onP2pState(token, null);
            evidence.onGroupInfo(token, null);
            evidence.onConnectionInfo(token, null);
        }

        private void issueRequests() {
            if (!evidence.isActive()) {
                return;
            }
            // Explicit runtime grant check before any read-only P2P request;
            // no permission is ever requested from this diagnostic.
            if (Build.VERSION.SDK_INT < WifiDirectReadiness.MIN_NEARBY_WIFI_SDK
                    || appContext.checkSelfPermission(
                            Manifest.permission.NEARBY_WIFI_DEVICES)
                            != PackageManager.PERMISSION_GRANTED) {
                finishUnavailable();
                return;
            }
            WifiP2pManager p2p = manager;
            WifiP2pManager.Channel current = channel;
            if (p2p == null || current == null) {
                finishUnavailable();
                return;
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                try {
                    p2p.requestP2pState(current,
                            state -> evidence.onP2pState(token, decodeP2pState(state)));
                } catch (SecurityException ignored) {
                    evidence.onP2pState(token, null);
                } catch (RuntimeException ignored) {
                    evidence.onP2pState(token, null);
                }
            } else {
                evidence.onP2pState(token, null);
            }
            try {
                p2p.requestConnectionInfo(current, info -> evidence.onConnectionInfo(token,
                        info == null ? null : Boolean.valueOf(info.groupFormed)));
            } catch (SecurityException ignored) {
                evidence.onConnectionInfo(token, null);
            } catch (RuntimeException ignored) {
                evidence.onConnectionInfo(token, null);
            }
            try {
                // Only null/non-null is observed; no group name, passphrase,
                // owner or client identifier is read.
                p2p.requestGroupInfo(current,
                        group -> evidence.onGroupInfo(token, group != null));
            } catch (SecurityException ignored) {
                evidence.onGroupInfo(token, null);
            } catch (RuntimeException ignored) {
                evidence.onGroupInfo(token, null);
            }
        }

        /** Close the owned channel once; safe to call after completion or cancel. */
        void cancel() {
            cancelled = true;
            evidence.cancel();
            closeOwnedResources();
        }

        private void closeOwnedResources() {
            handler.removeCallbacksAndMessages(null);
            WifiP2pManager.Channel current = channel;
            channel = null;
            manager = null;
            if (current != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
                try {
                    current.close();
                } catch (RuntimeException ignored) {
                    // Channel already closed or framework unavailable.
                }
            }
        }

        private static boolean canQueryP2p(WifiDirectReadiness.Facts facts) {
            return facts.sdkInt >= Build.VERSION_CODES.Q
                    && facts.p2pFeature
                    && facts.p2pManager
                    && Boolean.TRUE.equals(facts.nearbyWifiGranted);
        }

        private static Boolean decodeP2pState(int state) {
            if (state == WifiP2pManager.WIFI_P2P_STATE_ENABLED) {
                return Boolean.TRUE;
            }
            if (state == WifiP2pManager.WIFI_P2P_STATE_DISABLED) {
                return Boolean.FALSE;
            }
            return null;
        }
    }

    /** Any non-VPN network carrying the Wi-Fi transport: a station connection. */
    private static Boolean readWifiStationConnected(Context context) {
        try {
            ConnectivityManager connectivity = (ConnectivityManager) context.getSystemService(
                    Context.CONNECTIVITY_SERVICE);
            if (connectivity == null) {
                return null;
            }
            Network[] networks = connectivity.getAllNetworks();
            if (networks == null) {
                return null;
            }
            for (Network network : networks) {
                NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
                if (capabilities != null
                        && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        && !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    return Boolean.TRUE;
                }
            }
            return Boolean.FALSE;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    /** Active/default network VPN transport flag; read-only and informational. */
    private static Boolean readVpnActive(Context context) {
        try {
            ConnectivityManager connectivity = (ConnectivityManager) context.getSystemService(
                    Context.CONNECTIVITY_SERVICE);
            if (connectivity == null) {
                return null;
            }
            Network active = connectivity.getActiveNetwork();
            if (active == null) {
                return Boolean.FALSE;
            }
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(active);
            if (capabilities == null) {
                return null;
            }
            return capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    /** LocationManager.isLocationEnabled() is public from API 28 (Android 9). */
    private static Boolean readLocationMode(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return null;
        }
        try {
            LocationManager locationManager = (LocationManager) context.getSystemService(
                    Context.LOCATION_SERVICE);
            if (locationManager == null) {
                return null;
            }
            return locationManager.isLocationEnabled();
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    /**
     * Non-identifying AP verifiability: reads public WifiInfo BSSID into memory
     * only long enough to classify it. No raw value is logged, shown, stored in
     * a result or persisted; no location permission is requested.
     */
    private static WifiDirectReadiness.ApVerifiability readApVerifiability(Context context) {
        try {
            Context appContext = context.getApplicationContext();
            if (appContext == null) {
                appContext = context;
            }
            WifiManager wifiManager = (WifiManager) appContext.getSystemService(
                    Context.WIFI_SERVICE);
            if (wifiManager == null) {
                return WifiDirectReadiness.ApVerifiability.UNKNOWN;
            }
            WifiInfo wifiInfo = wifiManager.getConnectionInfo();
            if (wifiInfo == null) {
                return WifiDirectReadiness.ApVerifiability.UNKNOWN;
            }
            return WifiDirectReadiness.classifyBssid(wifiInfo.getBSSID());
        } catch (RuntimeException ignored) {
            return WifiDirectReadiness.ApVerifiability.UNKNOWN;
        }
    }
}
