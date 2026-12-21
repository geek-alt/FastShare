package com.fastshare.app;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;

/**
 * Read-only public Android metadata for Wi-Fi band status. Reads only the
 * current station frequency from public WifiInfo, Wi-Fi transport presence,
 * hardware band support flags and STA+AP concurrency support on guarded API
 * levels. No scans, permissions, settings, SSID/BSSID/IP, link-speed or
 * hotspot activation are used.
 */
final class WifiBandProbe {
    private WifiBandProbe() {
    }

    static WifiBandStatus.Facts read(Context context) {
        if (context == null) {
            return new WifiBandStatus.Facts(0, null, null, null, null, null);
        }
        Boolean connected = readWifiConnected(context);
        int frequencyMhz = 0;
        Boolean supported24 = null;
        Boolean supported5 = null;
        Boolean supported6 = null;
        Boolean staApSupported = null;
        WifiManager wifi = null;
        try {
            Context app = context.getApplicationContext();
            if (app == null) {
                app = context;
            }
            wifi = (WifiManager) app.getSystemService(Context.WIFI_SERVICE);
        } catch (RuntimeException ignored) {
            wifi = null;
        }
        if (wifi != null) {
            try {
                WifiInfo info = wifi.getConnectionInfo();
                if (info != null) {
                    frequencyMhz = Math.max(0, info.getFrequency());
                }
            } catch (RuntimeException ignored) {
                frequencyMhz = 0;
            }
            supported5 = read5GHzSupported(wifi);
            supported6 = read6GHzSupported(wifi);
            supported24 = read24GHzSupported(wifi);
            staApSupported = readStaApConcurrencySupported(wifi);
        }
        return new WifiBandStatus.Facts(frequencyMhz, connected, supported24,
                supported5, supported6, staApSupported);
    }

    /** Any non-VPN network carrying the Wi-Fi transport; Wi-Fi only, never cellular. */
    private static Boolean readWifiConnected(Context context) {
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

    private static Boolean read5GHzSupported(WifiManager wifi) {
        try {
            return wifi.is5GHzBandSupported();
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static Boolean read24GHzSupported(WifiManager wifi) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return null;
        }
        try {
            return wifi.is24GHzBandSupported();
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static Boolean read6GHzSupported(WifiManager wifi) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return null;
        }
        try {
            return wifi.is6GHzBandSupported();
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static Boolean readStaApConcurrencySupported(WifiManager wifi) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return null;
        }
        try {
            return wifi.isStaApConcurrencySupported();
        } catch (RuntimeException ignored) {
            return null;
        }
    }
}
