package com.fastshare.app;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.*;
import android.net.wifi.WifiInfo;
import android.os.*;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Consumer;

/** Foreground observation only. Never requests a route or persists an identifier. */
@android.annotation.TargetApi(31)
final class DirectStationWatch extends ConnectivityManager.NetworkCallback {
    private final Context app;
    private final ConnectivityManager cm;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private Consumer<String> result;
    private Network station, internet;
    private String ap;
    private Set<RouteInfo> routes;
    private boolean vpn;
    private long started, last, tx, rx;
    private int thermal, samples;
    private boolean registered;

    DirectStationWatch(Context context, Consumer<String> result) {
        super(FLAG_INCLUDE_LOCATION_INFO);
        app = context.getApplicationContext();
        cm = app.getSystemService(ConnectivityManager.class);
        this.result = result;
    }

    void start() {
        try {
            cm.registerNetworkCallback(new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), this, handler);
            registered = true;
            handler.postDelayed(() -> { if (station == null) finish("No validated Wi-Fi station."); }, 3500);
        } catch (RuntimeException e) { finish("Wi-Fi monitoring unavailable."); }
    }

    @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
        if (result == null) return;
        try {
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    || !(caps.getTransportInfo() instanceof WifiInfo)) {
                finish("Wi-Fi validation unavailable."); return;
            }
            String id = ((WifiInfo)caps.getTransportInfo()).getBSSID();
            if (WifiDirectReadiness.classifyBssid(id) != WifiDirectReadiness.ApVerifiability.VERIFIABLE) {
                finish("Access point hidden. Check Precise location."); return;
            }
            if (station == null) {
                station = network;
                ap = id;
                started = last = SystemClock.elapsedRealtime();
                sample();
            } else if (!station.equals(network) || !ap.equals(id)) {
                finish("Wi-Fi station changed.");
            }
        } catch (RuntimeException e) { finish("Station information unavailable."); }
    }

    @Override public void onLost(Network n) { finish("Wi-Fi station lost."); }

    private void sample() {
        if (result == null) return;
        long now = SystemClock.elapsedRealtime();
        try {
            if (now - last >= 500) { finish("Monitoring gap."); return; }
            last = now;
            if (app.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED
                    || !app.getSystemService(LocationManager.class).isLocationEnabled()) {
                finish("Precise location unavailable."); return;
            }
            Network active = cm.getActiveNetwork();
            NetworkCapabilities cap = active == null ? null : cm.getNetworkCapabilities(active);
            LinkProperties props = active == null ? null : cm.getLinkProperties(active);
            if (cap == null || props == null || !cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    || !cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    || cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                finish("Default internet path unverified."); return;
            }
            boolean tunnel = cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
            if (!tunnel && !station.equals(active)) { finish("Default network is not this Wi-Fi."); return; }
            Set<RouteInfo> current = new HashSet<>(props.getRoutes());
            if (current.stream().noneMatch(RouteInfo::isDefaultRoute)) { finish("Default route unavailable."); return; }
            long sent = TrafficStats.getMobileTxBytes(), received = TrafficStats.getMobileRxBytes();
            int heat = app.getSystemService(PowerManager.class).getCurrentThermalStatus();
            if (sent < 0 || received < 0 || heat < 0 || heat >= PowerManager.THERMAL_STATUS_MODERATE) {
                finish("Mobile counters or thermal state unsuitable."); return;
            }
            if (samples == 0) {
                internet = active; routes = current; vpn = tunnel;
                tx = sent; rx = received; thermal = heat;
            }
            if (!active.equals(internet) || !routes.equals(current) || vpn != tunnel) {
                finish("Default network, routes or VPN changed."); return;
            }
            if (sent != tx || received != rx) { finish("Mobile traffic changed."); return; }
            if (heat > thermal) { finish("Thermal state increased."); return; }
            if (SystemClock.elapsedRealtime() - now > 100) { finish("Slow network sample."); return; }
            samples++;
            if (now - started >= 6000) {
                finish("Access point visible. Default routes, " + (vpn ? "VPN, " : "")
                        + "mobile counters and thermal state stable for 6 seconds (" + samples + " samples)."
                        + "\n\nThis checks idle conditions only. No direct group or transfer started.");
            } else handler.postDelayed(this::sample, 80);
        } catch (RuntimeException e) { finish("Incomplete network evidence."); }
    }

    void close() {
        result = null;
        handler.removeCallbacksAndMessages(null);
        ap = null; station = null; internet = null; routes = null;
        if (registered) {
            registered = false;
            try { cm.unregisterNetworkCallback(this); } catch (RuntimeException ignored) { }
        }
    }

    private void finish(String message) {
        Consumer<String> listener = result;
        close();
        if (listener != null) listener.accept(message);
    }
}