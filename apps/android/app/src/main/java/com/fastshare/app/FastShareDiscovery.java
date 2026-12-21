package com.fastshare.app;

import android.annotation.SuppressLint;
import android.annotation.TargetApi;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.nsd.DiscoveryRequest;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.PatternMatcher;
import android.os.ext.SdkExtensions;
import android.util.Log;

import java.util.concurrent.Executor;

/**
 * DNS-SD adapter for the FastShare service types.
 *
 * <p>Uses the platform {@link NsdManager}, which is the Android implementation
 * required by specification §18. Service type and TXT keys match the
 * {@code _fastshare._tcp} / {@code _fastshare._udp} definitions used by the
 * desktop CLI.
 */
public final class FastShareDiscovery {
    private static final String TAG = "FastShareDiscovery";
    public static final String SERVICE_TCP = "_fastshare._tcp";
    public static final String SERVICE_UDP = "_fastshare._udp";

    public interface Listener {
        void onPeer(Peer peer);

        void onStatus(String message);

        /**
         * Called when discovery could not start. The default preserves the
         * original status-only behaviour for callers that do not track scans.
         */
        default void onDiscoveryFailed(String message) {
            onStatus(message);
        }
    }

    public static final class Peer {
        public final String name;
        public final String host;
        public final int port;
        public final String transport;
        /**
         * Lowercase 64-hex TXT {@code fp} hint when the advertisement carried a
         * well-formed value, otherwise {@code null}. This is an unauthenticated
         * hint: it may only match a saved full pin to refresh an ephemeral LAN
         * address/port hint and must never create or modify trust.
         */
        public final String fingerprint;

        Peer(String name, String host, int port, String transport, String fingerprint) {
            this.name = name;
            this.host = host;
            this.port = port;
            this.transport = transport;
            this.fingerprint = fingerprint;
        }

        @Override
        public String toString() {
            return name + "  " + host + ":" + port + "  (" + transport + ")";
        }
    }

    private final NsdManager nsdManager;
    private final WifiManager.MulticastLock multicastLock;
    private final ConnectivityManager connectivity;
    private final Executor direct = Runnable::run;

    private NsdManager.RegistrationListener registration;
    private NsdManager.DiscoveryListener discovery;
    private String advertisedName;

    public FastShareDiscovery(Context context) {
        this.nsdManager = (NsdManager) context.getSystemService(Context.NSD_SERVICE);
        this.connectivity = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        WifiManager wifi = (WifiManager) context.getApplicationContext()
                .getSystemService(Context.WIFI_SERVICE);
        this.multicastLock = wifi == null ? null : wifi.createMulticastLock("fastshare");
        if (multicastLock != null) {
            multicastLock.setReferenceCounted(false);
        }
    }

    public synchronized void advertise(String name, int port, String fingerprint, Listener listener) {
        stopAdvertising();
        Network wifi = wifiNetwork();
        if (wifi == null) {
            // Never publish a global advertisement that could leak onto cellular
            // or another transport. Nearby visibility requires standard Wi-Fi.
            throw new IllegalStateException("standard Wi-Fi is not connected");
        }
        NsdServiceInfo info = new NsdServiceInfo();
        info.setServiceName(name);
        info.setServiceType(SERVICE_TCP);
        info.setPort(port);
        info.setAttribute("v", "1");
        info.setAttribute("proto", "1");
        info.setAttribute("label", name);
        if (fingerprint != null && !fingerprint.isEmpty()) {
            info.setAttribute("fp", fingerprint);
        }
        scopeAdvertisementToWifi(info, wifi);
        acquireLock();
        advertisedName = name;
        registration = new NsdManager.RegistrationListener() {
            @Override
            public void onServiceRegistered(NsdServiceInfo registered) {
                advertisedName = registered.getServiceName();
                listener.onStatus("advertising " + advertisedName + "." + SERVICE_TCP + ".local. port=" + port);
            }

            @Override
            public void onRegistrationFailed(NsdServiceInfo failed, int errorCode) {
                registration = null;
                releaseLock();
                listener.onDiscoveryFailed("registration failed: " + errorCode);
            }

            @Override
            public void onServiceUnregistered(NsdServiceInfo unregistered) {
                listener.onStatus("stopped advertising " + unregistered.getServiceName());
            }

            @Override
            public void onUnregistrationFailed(NsdServiceInfo failed, int errorCode) {
                listener.onDiscoveryFailed("unregistration failed: " + errorCode);
            }
        };
        try {
            nsdManager.registerService(info, NsdManager.PROTOCOL_DNS_SD, registration);
        } catch (RuntimeException error) {
            registration = null;
            releaseLock();
            throw error;
        }
    }

    /** On API 33+ bind the advertisement to the active Wi-Fi network only. */
    private static void scopeAdvertisementToWifi(NsdServiceInfo info, Network wifi) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            info.setNetwork(wifi);
        }
    }

    public synchronized void stopAdvertising() {
        if (registration != null) {
            try {
                nsdManager.unregisterService(registration);
            } catch (IllegalArgumentException ignored) {
                // Already unregistered.
            }
            registration = null;
        }
        releaseLock();
    }

    public synchronized void discover(Listener listener) {
        stopDiscovery();
        acquireLock();
        discovery = new NsdManager.DiscoveryListener() {
            @Override
            public void onDiscoveryStarted(String serviceType) {
                listener.onStatus("browsing " + serviceType);
            }

            @Override
            public void onServiceFound(NsdServiceInfo info) {
                listener.onStatus("found " + info.getServiceName());
                resolve(info, listener);
            }

            @Override
            public void onServiceLost(NsdServiceInfo info) {
                listener.onStatus("lost " + info.getServiceName());
            }

            @Override
            public void onDiscoveryStopped(String serviceType) {
                listener.onStatus("stopped browsing " + serviceType);
            }

            @Override
            public void onStartDiscoveryFailed(String serviceType, int errorCode) {
                listener.onDiscoveryFailed("discovery failed: " + errorCode
                        + (errorCode == NsdManager.FAILURE_OPERATION_NOT_RUNNING ? "" : " (check local-network permission)"));
            }

            @Override
            public void onStopDiscoveryFailed(String serviceType, int errorCode) {
                listener.onStatus("stop discovery failed: " + errorCode);
            }
        };
        try {
            Network wifi = wifiNetwork();
            if (Build.VERSION.SDK_INT >= 34 && wifi != null) {
                nsdManager.discoverServices(SERVICE_TCP, NsdManager.PROTOCOL_DNS_SD, wifi, direct, discovery);
            } else {
                nsdManager.discoverServices(SERVICE_TCP, NsdManager.PROTOCOL_DNS_SD, discovery);
            }
        } catch (RuntimeException error) {
            // Do not leave the multicast lock held if registration was refused.
            discovery = null;
            releaseLock();
            throw error;
        }
    }

    private Network wifiNetwork() {
        if (connectivity == null) {
            return null;
        }
        for (Network network : connectivity.getAllNetworks()) {
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
            if (capabilities != null
                    && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                return network;
            }
        }
        return null;
    }

    private void resolve(NsdServiceInfo info, Listener listener) {
        if (Build.VERSION.SDK_INT >= 34) {
            resolveWithCallback(info, listener);
            return;
        }
        NsdManager.ResolveListener resolver = new NsdManager.ResolveListener() {
            @Override
            public void onResolveFailed(NsdServiceInfo failed, int errorCode) {
                listener.onStatus("resolve failed for " + failed.getServiceName() + ": " + errorCode);
            }

            @Override
            public void onServiceResolved(NsdServiceInfo resolved) {
                String host = addressOf(resolved);
                if (host == null) {
                    listener.onStatus("resolved " + resolved.getServiceName()
                            + " without a private Wi-Fi IPv4 address");
                    return;
                }
                listener.onPeer(new Peer(
                        resolved.getServiceName(),
                        host,
                        resolved.getPort(),
                        "tcp",
                        fingerprintOf(resolved)));
            }
        };
        try {
            nsdManager.resolveService(info, resolver);
        } catch (IllegalArgumentException error) {
            Log.w(TAG, "resolveService rejected", error);
            listener.onStatus("resolve rejected: " + error.getMessage());
        }
    }

    @SuppressLint("NewApi")
    @TargetApi(34)
    private void resolveWithCallback(NsdServiceInfo info, Listener listener) {
        listener.onStatus("resolving " + info.getServiceName());
        NsdManager.ServiceInfoCallback callback = new NsdManager.ServiceInfoCallback() {
            @Override
            public void onServiceInfoCallbackRegistrationFailed(int errorCode) {
                listener.onStatus("service info registration failed for "
                        + info.getServiceName() + ": " + errorCode);
            }

            @Override
            public void onServiceUpdated(NsdServiceInfo updated) {
                String host = addressOf(updated);
                if (host == null) {
                    listener.onStatus("service " + updated.getServiceName()
                            + " has no private Wi-Fi IPv4 address yet");
                    return;
                }
                listener.onPeer(new Peer(
                        updated.getServiceName(),
                        host,
                        updated.getPort(),
                        "tcp",
                        fingerprintOf(updated)));
                try {
                    nsdManager.unregisterServiceInfoCallback(this);
                } catch (IllegalArgumentException ignored) {
                    // Already unregistered.
                }
            }

            @Override
            public void onServiceLost() {
                try {
                    nsdManager.unregisterServiceInfoCallback(this);
                } catch (IllegalArgumentException ignored) {
                    // Already unregistered.
                }
                listener.onStatus("service " + info.getServiceName() + " lost");
            }

            @Override
            public void onServiceInfoCallbackUnregistered() {
                // No action.
            }
        };
        try {
            Network wifi = wifiNetwork();
            if (wifi != null && tExtensionAtLeast(12)) {
                DiscoveryRequest.Builder builder = new DiscoveryRequest.Builder(SERVICE_TCP)
                        .setNetwork(wifi);
                if (tExtensionAtLeast(22)) {
                    builder.setServiceNameFilter(new PatternMatcher(
                            info.getServiceName(), PatternMatcher.PATTERN_LITERAL));
                }
                nsdManager.registerServiceInfoCallback(builder.build(), direct, callback);
            } else {
                nsdManager.registerServiceInfoCallback(info, direct, callback);
            }
            listener.onStatus("info callback requested for " + info.getServiceName());
        } catch (IllegalArgumentException error) {
            Log.w(TAG, "registerServiceInfoCallback rejected", error);
            listener.onStatus("service info rejected: " + error.getMessage());
        }
    }

    /** Strict TXT {@code fp} hint; malformed, missing or non-ASCII values are ignored. */
    private static String fingerprintOf(NsdServiceInfo info) {
        if (info == null) {
            return null;
        }
        try {
            java.util.Map<String, byte[]> attributes = info.getAttributes();
            return attributes == null ? null : PeerPin.normalizeTxtFingerprint(attributes.get("fp"));
        } catch (RuntimeException error) {
            return null;
        }
    }

    private static boolean tExtensionAtLeast(int version) {
        return Build.VERSION.SDK_INT >= 33
                && SdkExtensions.getExtensionVersion(Build.VERSION_CODES.TIRAMISU) >= version;
    }

    /**
     * Discovery-only address hint: strictly a numeric private LAN IPv4 address
     * (10/8, 172.16/12, 192.168/16). When the platform resolve returns IPv6
     * alongside IPv4 (or exposes only IPv6 as the primary host), the first
     * private IPv4 candidate is preferred; if none exists the peer is ignored
     * rather than handing an unusable or non-LAN address to the UI.
     */
    private static String addressOf(NsdServiceInfo info) {
        if (info == null) {
            return null;
        }
        java.util.List<String> candidates = new java.util.ArrayList<>();
        try {
            if (info.getHost() != null) {
                candidates.add(info.getHost().getHostAddress());
            }
        } catch (RuntimeException ignored) {
            // Fall through to the address list below.
        }
        if (Build.VERSION.SDK_INT >= 34) {
            try {
                for (java.net.InetAddress address : info.getHostAddresses()) {
                    if (address != null) {
                        candidates.add(address.getHostAddress());
                    }
                }
            } catch (RuntimeException ignored) {
                // Use whatever candidates were collected.
            }
        }
        return LanSubnet.pickPrivateLanIpv4(candidates);
    }

    public synchronized void stopDiscovery() {
        if (discovery != null) {
            try {
                nsdManager.stopServiceDiscovery(discovery);
            } catch (IllegalArgumentException ignored) {
                // Already stopped.
            }
            discovery = null;
        }
        releaseLock();
    }

    private void acquireLock() {
        if (multicastLock != null && !multicastLock.isHeld()) {
            multicastLock.acquire();
        }
    }

    private void releaseLock() {
        if (multicastLock != null && multicastLock.isHeld()
                && registration == null && discovery == null) {
            multicastLock.release();
        }
    }
}
