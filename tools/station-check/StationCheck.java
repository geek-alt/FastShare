package com.fastshare.app;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.wifi.WifiInfo;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.TextView;

/** Foreground test only. No internet permission, discovery, network requests or logging. */
public final class StationCheck extends Activity {
    private final Handler handler = new Handler(Looper.getMainLooper());
    private TextView status;
    private ConnectivityManager manager;
    private ConnectivityManager.NetworkCallback callback;
    private Network station;
    private String baseline;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        status = new TextView(this);
        status.setTextSize(20);
        status.setGravity(android.view.Gravity.CENTER);
        status.setPadding(64,64,64,64);
        setContentView(status);
        manager = getSystemService(ConnectivityManager.class);
        status.setText("FastShare AP check\n\nAndroid requires Precise location to verify the Wi-Fi access point. No GPS request, storage or internet access.");
        if (state == null && !allowed()) {
            requestPermissions(new String[]{Manifest.permission.ACCESS_COARSE_LOCATION,
                    Manifest.permission.ACCESS_FINE_LOCATION}, 1);
        }
    }

    private boolean allowed() {
        return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }

    @Override public void onResume() {
        super.onResume();
        if (!allowed()) {
            status.setText("Precise location unavailable. Check stopped.");
            return;
        }
        status.setText("Checking the validated Wi-Fi connection…");
        callback = new ConnectivityManager.NetworkCallback(
                ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
            @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities caps) {
                if (callback != this) return;
                if (!allowed()) { stop("Permission lost"); return; }
                if (!(caps.getTransportInfo() instanceof WifiInfo)) {
                    stop("No Wi-Fi information"); return;
                }
                WifiInfo wifi = (WifiInfo) caps.getTransportInfo();
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    stop("Unverified station"); return;
                }
                String id = wifi.getBSSID();
                if (WifiDirectReadiness.classifyBssid(id) != WifiDirectReadiness.ApVerifiability.VERIFIABLE) {
                    stop("Access point redacted"); return;
                }
                if (station == null) {
                    station = n;
                    baseline = id;
                    status.setText("Access point visible. Watching for changes…");
                } else if (!station.equals(n) || !baseline.equals(id)) {
                    stop("Station changed");
                }
            }
            @Override public void onLost(Network n) {
                if (callback == this) stop("Station lost");
            }
        };
        try {
            NetworkRequest request = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build();
            manager.registerNetworkCallback(request, callback, handler);
            handler.postDelayed(() -> stop(station != null && allowed()
                    ? "PASS: validated Wi-Fi access point visible. No change reported."
                    : "No verified Wi-Fi connection"), 6000);
        } catch (RuntimeException e) { stop("Callback unavailable"); }
    }

    private void stop(String message) {
        handler.removeCallbacksAndMessages(null);
        ConnectivityManager.NetworkCallback old = callback;
        callback = null;
        station = null;
        baseline = null;
        if (old != null) {
            try { manager.unregisterNetworkCallback(old); }
            catch (RuntimeException ignored) { message = "Registration cleanup uncertain"; }
        }
        status.setText(message);
    }

    @Override public void onPause() {
        stop("Paused");
        super.onPause();
    }
}