package com.fastshare.app;

import android.app.ActivityManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.TrafficStats;
import android.net.wifi.SupplicantState;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.PowerManager;
import android.os.Process;
import android.provider.Settings;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Collection;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Read-only Android preservation facts for the v0.6B.1 monitor collector.
 * Invoked only from the dedicated collector HandlerThread and from framework
 * callbacks registered with that thread's Handler. No permission prompt,
 * settings change, VPN probe/bypass, binding, socket or identifier logging.
 *
 * <p>Baseline values are captured lazily from explicit evidence while the
 * monitor is in service-active baseline mode; once frozen none can change.
 * Missing/redacted evidence is returned as null (unknown), never inferred
 * from mere connectivity:
 * <ul>
 *   <li>Wi-Fi identity/association requires explicit, non-redacted SSID +
 *       BSSID + networkId; a salted in-memory hash is compared for
 *       continuity (raw identifiers are never stored or emitted).</li>
 *   <li>Wi-Fi validation uses a unique TRANSPORT_WIFI+INTERNET capability
 *       with NET_CAPABILITY_VALIDATED; multiple candidates are ambiguous/null.</li>
 *   <li>VPN requires the app-UID default network to explicitly report
 *       TRANSPORT_VPN + INTERNET + VALIDATED and the same Network handle as
 *       baseline; routes require that same default VPN plus a default route.
 *       A VPN is never inferred from Wi-Fi/mobile connectivity.</li>
 *   <li>Thermal status (API 29+) must not exceed baseline; API 26-28 returns
 *       null (unknown, fail-closed). Mobile counters (TrafficStats) must stay
 *       exactly at baseline; unsupported (-1) returns null.</li>
 *   <li>Active requires the debug lab foreground service to be armed and its
 *       dedicated worker heartbeat to be fresh and verified. UI focus/resume
 *       is never used as runtime evidence.</li>
 *   <li>Real foreground telemetry (platform.json only) requires resumed AND
 *       window focus AND exact process importance IMPORTANCE_FOREGROUND. It
 *       is reported as observed and never gates radio/file work.</li>
 * </ul>
 */
final class WifiDirectMonitorCollector {
    private static final Pattern MAC = Pattern.compile("^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$");
    private final Context appContext;
    private final byte[] salt = new byte[16];
    private boolean frozen;
    /** Real visible-UI telemetry callbacks (Activity resumed + window focus). */
    private volatile boolean uiResumed;
    private volatile boolean uiWindowFocused;
    private final WifiDirectLabHeartbeat heartbeat;
    private final WifiDirectBridgeCore.Clock clock;

    private String baselineWifiIdentityHash;
    private Network callbackStation;
    private String callbackHash;
    private java.util.Set<RouteInfo> vpnRoutes;

    synchronized void stationChanged(Network network, NetworkCapabilities cap) {
        callbackHash = null;
        callbackStation = null;
        if (Build.VERSION.SDK_INT < 29) {
            // NetworkCapabilities.getTransportInfo() is API 29+; older
            // platforms fail closed with no callback station identity.
            return;
        }
        if (cap == null || !cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                || cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                || !(cap.getTransportInfo() instanceof WifiInfo)) return;
        WifiInfo info = (WifiInfo) cap.getTransportInfo();
        if (info.getNetworkId() >= 0 && validExplicitSsid(info.getSSID())
                && validExplicitBssid(info.getBSSID())) {
            callbackStation = network;
            callbackHash = identityHash(info.getSSID(), info.getBSSID(), info.getNetworkId());
        }
    }
    private boolean hasVpnBaseline;
    private long baselineVpnHandle;
    private int baselineThermal = -1;
    private long baselineMobileTx = -1L;
    private long baselineMobileRx = -1L;

    WifiDirectMonitorCollector(Context context, WifiDirectLabHeartbeat heartbeat,
            WifiDirectBridgeCore.Clock clock) {
        Context application = context.getApplicationContext();
        this.appContext = application != null ? application : context;
        if (heartbeat == null) {
            throw new IllegalArgumentException("heartbeat_required");
        }
        if (clock == null) {
            throw new IllegalArgumentException("clock_required");
        }
        this.heartbeat = heartbeat;
        this.clock = clock;
        new SecureRandom().nextBytes(salt);
    }

    synchronized void resetBaseline() {
        frozen = false;
        baselineWifiIdentityHash = null;
        callbackHash = null;
        callbackStation = null;
        vpnRoutes = null;
        hasVpnBaseline = false;
        baselineVpnHandle = 0L;
        baselineThermal = -1;
        baselineMobileTx = -1L;
        baselineMobileRx = -1L;
    }

    synchronized void freezeBaseline() {
        frozen = true;
    }

    /**
     * Real visible-UI telemetry callback delivered on the collector
     * HandlerThread. This only feeds platform.json foreground telemetry; it
     * never supplies the runtime active check.
     */
    void setUiVisibility(boolean resumed, boolean windowFocused) {
        this.uiResumed = resumed;
        this.uiWindowFocused = resumed && windowFocused;
    }

    synchronized WifiDirectMonitorEngine.Checks sample() {
        Boolean wifi = null;
        Boolean association = null;
        Boolean vpn = null;
        Boolean routes = null;
        Boolean active = null;
        Boolean thermal = null;
        Boolean mobile = null;
        try {
            Boolean[] wifiAndAssociation = sampleWifiAndAssociation();
            wifi = wifiAndAssociation[0];
            association = wifiAndAssociation[1];
        } catch (RuntimeException ignored) {
            wifi = null;
            association = null;
        }
        try {
            Boolean[] vpnAndRoutes = sampleVpnAndRoutes();
            vpn = vpnAndRoutes[0];
            routes = vpnAndRoutes[1];
        } catch (RuntimeException ignored) {
            vpn = null;
            routes = null;
        }
        try {
            // Runtime evidence: armed service + fresh verified worker
            // heartbeat. The monotonic clock is read inside the heartbeat lock
            // after Wi-Fi/VPN binder work so a concurrent worker beat can never
            // make this sample observe a stale timestamp as active_lost.
            active = heartbeat.isActiveNow(clock);
        } catch (RuntimeException ignored) {
            active = null;
        }
        try {
            PowerManager pm = (PowerManager) appContext
                    .getSystemService(Context.POWER_SERVICE);
            if (Build.VERSION.SDK_INT >= 29 && pm != null) {
                int status = pm.getCurrentThermalStatus();
                if (status >= 0) {
                    if (!frozen && baselineThermal < 0) {
                        baselineThermal = status;
                    }
                    if (baselineThermal >= 0) {
                        thermal = status <= baselineThermal;
                    }
                }
            }
        } catch (RuntimeException ignored) {
            thermal = null;
        }
        try {
            long tx = TrafficStats.getMobileTxBytes();
            long rx = TrafficStats.getMobileRxBytes();
            if (tx >= 0L && rx >= 0L) {
                if (!frozen && (baselineMobileTx < 0L || baselineMobileRx < 0L)) {
                    baselineMobileTx = tx;
                    baselineMobileRx = rx;
                }
                if (baselineMobileTx >= 0L && baselineMobileRx >= 0L) {
                    mobile = tx == baselineMobileTx && rx == baselineMobileRx;
                }
            }
        } catch (RuntimeException ignored) {
            mobile = null;
        }
        return new WifiDirectMonitorEngine.Checks(wifi, vpn, routes, active, thermal, mobile,
                association);
    }

    /**
     * Resumed AND window-focused AND exact foreground process importance.
     * Returns null only when ActivityManager itself cannot be read.
     */
    private int currentImportance() {
        ActivityManager am = (ActivityManager) appContext
                .getSystemService(Context.ACTIVITY_SERVICE);
        if (am == null) {
            return -1;
        }
        ActivityManager.RunningAppProcessInfo info =
                new ActivityManager.RunningAppProcessInfo();
        ActivityManager.getMyMemoryState(info);
        return info.importance;
    }

    /** Real visible-UI foreground telemetry only (never runtime active evidence). */
    private Boolean sampleRealForeground() {
        if (!uiResumed || !uiWindowFocused) {
            return Boolean.FALSE;
        }
        int importance = currentImportance();
        if (importance < 0) {
            return null;
        }
        return importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND;
    }

    /**
     * Cheap real-current platform sample for files/direct-bridge/platform.json.
     * Permission grants, LocationManager mode, Location Settings mode, exact
     * real foreground importance, service active heartbeat evidence and
     * thermal status are read on every call. Any unsupported API or failed
     * reading returns null so the caller invalidates the stale file instead of
     * inventing a value.
     */
    DirectPlatformStatus samplePlatform(int seq, long startMs,
            WifiDirectBridgeCore.Clock clock) {
        if (Build.VERSION.SDK_INT < 29 || clock == null) {
            // getCurrentThermalStatus is API 29+; older devices fail closed.
            return null;
        }
        try {
            int uid = Process.myUid();
            boolean nearby = appContext.checkSelfPermission(
                    "android.permission.NEARBY_WIFI_DEVICES")
                    == PackageManager.PERMISSION_GRANTED;
            boolean localNetwork = appContext.checkSelfPermission(
                    "android.permission.ACCESS_LOCAL_NETWORK")
                    == PackageManager.PERMISSION_GRANTED;
            boolean precise = appContext.checkSelfPermission(
                    "android.permission.ACCESS_FINE_LOCATION")
                    == PackageManager.PERMISSION_GRANTED;
            LocationManager locationManager =
                    appContext.getSystemService(LocationManager.class);
            if (locationManager == null) {
                return null;
            }
            boolean location = locationManager.isLocationEnabled();
            int locationMode = Settings.Secure.getInt(appContext.getContentResolver(),
                    Settings.Secure.LOCATION_MODE, -1);
            Boolean foreground = sampleRealForeground();
            if (foreground == null) {
                return null;
            }
            PowerManager powerManager =
                    appContext.getSystemService(PowerManager.class);
            if (powerManager == null) {
                return null;
            }
            int thermal = powerManager.getCurrentThermalStatus();
            if (thermal < 0) {
                return null;
            }
            long endMs = Math.max(startMs, clock.elapsedRealtimeMs());
            // Fresh-clock liveness: never reuse the stale sample-start or end
            // timestamp, which can predate a concurrent worker beat.
            boolean active = heartbeat.isActiveNow(clock);
            return new DirectPlatformStatus(uid, seq, startMs, endMs, nearby,
                    localNetwork, precise, location, locationMode,
                    foreground.booleanValue(), active, thermal);
        } catch (RuntimeException error) {
            return null;
        }
    }

    private Boolean[] sampleWifiAndAssociation() {
        WifiManager wifiManager = (WifiManager) appContext.getSystemService(Context.WIFI_SERVICE);
        ConnectivityManager cm = (ConnectivityManager) appContext
                .getSystemService(Context.CONNECTIVITY_SERVICE);
        if (wifiManager == null || cm == null) {
            return new Boolean[]{null, null};
        }
        boolean enabled = wifiManager.isWifiEnabled();
        boolean modern = Build.VERSION.SDK_INT >= 31;
        if (modern && (appContext.checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION)
                != android.content.pm.PackageManager.PERMISSION_GRANTED
                || !appContext.getSystemService(android.location.LocationManager.class).isLocationEnabled())) {
            return new Boolean[]{null, null};
        }
        WifiInfo info = modern ? null : wifiManager.getConnectionInfo();
        boolean connected = info != null && info.getSupplicantState() == SupplicantState.COMPLETED
                && info.getNetworkId() >= 0;
        int candidateCount = 0;
        boolean validatedCandidate = false;
        try {
            Network[] networks = cm.getAllNetworks();
            if (networks != null) {
                for (Network network : networks) {
                    if (network == null) {
                        continue;
                    }
                    NetworkCapabilities cap = cm.getNetworkCapabilities(network);
                    if (cap != null && cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                            && cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                            && !cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                            && cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                        if (modern) connected = network.equals(callbackStation) && callbackHash != null;
                        candidateCount++;
                        validatedCandidate = cap.hasCapability(
                                NetworkCapabilities.NET_CAPABILITY_VALIDATED);
                    }
                }
            }
        } catch (RuntimeException error) {
            return new Boolean[]{null, null};
        }
        Boolean wifi;
        if (candidateCount == 1) {
            wifi = enabled && connected && validatedCandidate;
        } else if (candidateCount == 0) {
            wifi = Boolean.FALSE;
        } else {
            wifi = null; // ambiguous Wi-Fi transport candidates
        }

        String identityHash = modern && connected ? callbackHash : null;
        if (!modern && connected && validExplicitSsid(info.getSSID()) && validExplicitBssid(info.getBSSID())) {
            identityHash = identityHash(info.getSSID(), info.getBSSID(), info.getNetworkId());
        }
        if (!frozen && baselineWifiIdentityHash == null && identityHash != null) {
            baselineWifiIdentityHash = identityHash;
        }
        Boolean association;
        if (identityHash == null || baselineWifiIdentityHash == null) {
            association = null;
        } else if (!identityHash.equals(baselineWifiIdentityHash)) {
            association = Boolean.FALSE;
        } else if (wifi == null) {
            association = null;
        } else {
            association = wifi.booleanValue();
        }
        return new Boolean[]{wifi, association};
    }

    private Boolean[] sampleVpnAndRoutes() {
        ConnectivityManager cm = (ConnectivityManager) appContext
                .getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return new Boolean[]{null, null};
        }
        if (cm.getBoundNetworkForProcess() != null
                || appContext.getApplicationInfo().uid != android.os.Process.myUid()) {
            return new Boolean[]{Boolean.FALSE, Boolean.FALSE};
        }
        Network defaultNetwork = cm.getActiveNetwork();
        if (defaultNetwork == null) {
            return new Boolean[]{null, null};
        }
        NetworkCapabilities cap = cm.getNetworkCapabilities(defaultNetwork);
        if (cap == null) {
            return new Boolean[]{null, null};
        }
        boolean hasVpn = cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        boolean validated = cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        boolean internet = cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
        if (!hasVpn) {
            // Mere connectivity is not VPN policy/evidence.
            return new Boolean[]{Boolean.FALSE, Boolean.FALSE};
        }
        long handle = defaultNetwork.getNetworkHandle();
        if (handle <= 0L) {
            return new Boolean[]{null, null};
        }
        if (!frozen && !hasVpnBaseline) {
            hasVpnBaseline = true;
            baselineVpnHandle = handle;
        }
        if (!hasVpnBaseline) {
            return new Boolean[]{null, null};
        }
        Boolean vpn = validated && handle == baselineVpnHandle;
        Boolean routes;
        LinkProperties lp = cm.getLinkProperties(defaultNetwork);
        if (lp == null) {
            routes = null;
        } else if (!validated || !internet || handle != baselineVpnHandle) {
            routes = Boolean.FALSE;
        } else {
            boolean defaultRoute = false;
            Collection<RouteInfo> routeInfos = lp.getRoutes();
            if (routeInfos != null) {
                for (RouteInfo route : routeInfos) {
                    if (route != null && route.isDefaultRoute()) {
                        defaultRoute = true;
                        break;
                    }
                }
            }
            if (defaultRoute && vpnRoutes == null && !frozen) vpnRoutes = new java.util.HashSet<>(routeInfos);
            routes = defaultRoute && vpnRoutes != null && vpnRoutes.equals(new java.util.HashSet<>(routeInfos));
        }
        return new Boolean[]{vpn, routes};
    }

    private static boolean validExplicitSsid(String ssid) {
        if (ssid == null) {
            return false;
        }
        String value = ssid.trim();
        return !value.isEmpty() && !value.equalsIgnoreCase("<unknown ssid>")
                && !value.startsWith("0x") && value.length() <= 32;
    }

    private static boolean validExplicitBssid(String bssid) {
        if (bssid == null || !MAC.matcher(bssid).matches()) {
            return false;
        }
        String lower = bssid.toLowerCase(Locale.US);
        return !lower.equals("02:00:00:00:00:00") && !lower.equals("00:00:00:00:00:00")
                && !lower.equals("ff:ff:ff:ff:ff:ff")
                && WifiDirectReadiness.classifyBssid(bssid) == WifiDirectReadiness.ApVerifiability.VERIFIABLE;
    }

    private String identityHash(String ssid, String bssid, int networkId) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(salt);
            digest.update((byte) 0);
            digest.update(ssid.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(bssid.toLowerCase(Locale.US).getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(Integer.toString(networkId).getBytes(StandardCharsets.US_ASCII));
            byte[] hash = digest.digest();
            StringBuilder hex = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                hex.append(String.format(Locale.US, "%02x", b & 0xff));
            }
            return hex.toString();
        } catch (Exception ignored) {
            return null;
        }
    }
}
