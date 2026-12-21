package com.fastshare.app;

import android.Manifest;
import android.annotation.TargetApi;
import android.app.Activity;
import android.app.ActivityManager;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.net.ConnectivityManager;
import android.net.DnsResolver;
import android.net.IpPrefix;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.TrafficStats;
import android.net.wifi.MloLink;
import android.net.wifi.ScanResult;
import android.net.wifi.SupplicantState;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.net.wifi.p2p.WifiP2pManager;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Debug;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.Process;
import android.os.SystemClock;
import android.text.InputType;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Debug-only wireless concurrency diagnostics for FastShare.
 *
 * <p>Lives only in the debug source set and debug manifest; release builds do
 * not contain it. It preserves the existing STA association and VPN:
 *
 * <ul>
 *   <li>Read-only by default. Passive samples never change Wi-Fi state and
 *       never send network traffic.</li>
 *   <li>No Wi-Fi network changes (no add/enable/disable/save/reconnect/scan),
 *       no Wi-Fi Direct / P2P formation or discovery, no hotspot.</li>
 *   <li>No cellular fallback: active DNS/TCP probes are refused unless the
 *       app default network is plain Wi-Fi without VPN or cellular transport,
 *       and no probe socket is ever bound to a specific network or cellular
 *       interface.</li>
 *   <li>TDLS is requested only by an explicit user button press, only for a
 *       manually supplied IPv4 peer on the same STA subnet whose on-link
 *       Wi-Fi route is visible, only when no VPN is active, and only after
 *       TDLS prerequisites check out. Cleanup uses the same public API for
 *       the same peer. A WifiManager callback is recorded as a framework
 *       request result, never as proof of a TDLS data path.</li>
 *   <li>Network identifiers (BSSID, peer IP, probe host) are replaced with
 *       per-activity salted hashes; SSIDs, MAC addresses, IP addresses,
 *       interface names and DNS servers are never written to the log.</li>
 * </ul>
 */
public final class WirelessConcurrencyDiagActivity extends Activity {
    private static final String TAG = "FastShareWirelessDiag";
    private static final String SCHEMA = "fastshare.wireless_diag.v1";
    private static final String LOCAL_NETWORK_PERMISSION = "android.permission.ACCESS_LOCAL_NETWORK";
    private static final String NEARBY_WIFI_PERMISSION = "android.permission.NEARBY_WIFI_DEVICES";
    private static final String CHANGE_WIFI_STATE_PERMISSION = "android.permission.CHANGE_WIFI_STATE";
    private static final String P2P_CONCURRENCY_UNKNOWN =
            "UNKNOWN(no_public_read_only_api_proves_concurrent_STA_and_P2P_operation;P2P_formation_not_attempted)";
    private static final String TDLS_EVIDENCE_NOTE =
            "WifiManager_callback_reports_framework_request_result_only;not_proof_of_TDLS_data_path";
    private static final String SCOPE_NOTE =
            "app_default_network_only;TCP_sockets_bound_to_verified_wifi_network;never_bound_to_cellular;no_VPN_bypass";

    private static final int REQUEST_LOCAL_NETWORK = 2101;
    private static final int REQUEST_NEARBY_WIFI = 2102;
    private static final int API_29 = 29;
    private static final int API_30 = 30;
    private static final int API_31 = 31;
    private static final int API_33 = 33;
    private static final int API_34 = 34;
    private static final int API_36 = 36;
    private static final int API_37 = 37;

    private static final long DEFAULT_INTERVAL_SECONDS = 5L;
    private static final long MIN_INTERVAL_SECONDS = 1L;
    private static final long MAX_INTERVAL_SECONDS = 300L;
    private static final long ASYNC_TIMEOUT_MS = 3000L;
    private static final int TCP_CONNECT_ATTEMPTS = 3;
    private static final int TCP_CONNECT_TIMEOUT_MS = 3000;
    private static final int DNS_TIMEOUT_MS = 5000;

    private static final int TDLS_ENABLE_REQUESTED = 1;
    private static final int TDLS_ENABLED = 2;
    private static final int TDLS_DISABLE_REQUESTED = 3;
    private static final int TDLS_DISABLE_FAILED = 4;

    private static final Executor DIRECT_EXECUTOR = Runnable::run;
    private static final Function<Boolean, String> BOOLEAN_FORMAT = String::valueOf;
    private static final Function<Integer, String> NON_NEGATIVE_FORMAT =
            value -> value >= 0 ? String.valueOf(value) : "UNKNOWN(value=" + value + ")";
    private static final Function<Integer, String> MAX_TDLS_FORMAT =
            value -> value >= 0 ? String.valueOf(value) : (value == -1 ? "UNKNOWN_MAX(-1)" : "UNKNOWN(value=" + value + ")");

    private ConnectivityManager cm;
    private WifiManager wifi;
    private WifiP2pManager p2p;
    private PowerManager power;
    private ActivityManager am;
    private Handler mainHandler;
    private Executor mainExecutor;
    private final AtomicReference<WifiP2pManager.Channel> p2pChannelRef = new AtomicReference<>();
    private final AtomicBoolean p2pChannelErrorLogged = new AtomicBoolean(false);

    private final ExecutorService controlExec = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "fastshare-wireless-diag-control");
        t.setDaemon(true);
        return t;
    });
    private final ScheduledThreadPoolExecutor samplerExec = new ScheduledThreadPoolExecutor(1, r -> {
        Thread t = new Thread(r, "fastshare-wireless-diag-sampler");
        t.setDaemon(true);
        return t;
    });

    private final String sessionId = "s-" + randomHex(4);
    private final byte[] salt = randomBytes(16);
    private final long activityStartElapsed = SystemClock.elapsedRealtime();
    private final AtomicLong seq = new AtomicLong();
    private final AtomicBoolean uiAlive = new AtomicBoolean(true);
    private DiagLog logger;

    // UI
    private TextView permissionsView;
    private TextView samplingStatusView;
    private TextView probeStatusView;
    private TextView controlStatusView;
    private TextView tdlsStatusView;
    private TextView fileView;
    private EditText intervalInput;
    private EditText hostInput;
    private EditText portInput;
    private EditText peerInput;
    private CheckBox authCheck;
    private Button grantLocalBtn;
    private Button grantNearbyBtn;
    private Button startSamplingBtn;
    private Button stopSamplingBtn;
    private Button sampleNowBtn;
    private Button probeBtn;
    private Button controlStartBtn;
    private Button controlStopBtn;
    private Button tdlsEnableBtn;
    private Button tdlsDisableBtn;

    // Sampling state
    private final Object sampleLock = new Object();
    private boolean sessionOpen;
    private volatile boolean sampling;
    private ScheduledFuture<?> periodicFuture;
    private long samplingIntervalMs = DEFAULT_INTERVAL_SECONDS * 1000L;
    private long sessionStartElapsed = -1L;
    private long sampleCounter;
    private long prevCpuMs = -1L;
    private long prevSampleElapsed = -1L;
    private final ContinuityTracker continuity = new ContinuityTracker();
    private long[] usageBaseline;
    private boolean usageBaselineSet;

    // Capabilities
    private final Object capsLock = new Object();
    private volatile boolean capabilitiesRecorded;

    // TDLS state (owned by the main thread)
    private final AtomicReference<TrackedPeer> trackedRef = new AtomicReference<>();
    private volatile boolean foreground;
    private boolean cleanupWanted;
    private long tdlsOpSeq;

    // Long-lived TCP control
    private final Object controlLock = new Object();
    private TcpControl tcpControl;

    // ------------------------------------------------------------------
    // Lifecycle
    // ------------------------------------------------------------------

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        mainHandler = new Handler(Looper.getMainLooper());
        mainExecutor = command -> mainHandler.post(command);
        cm = service(ConnectivityManager.class);
        wifi = service(WifiManager.class);
        p2p = service(WifiP2pManager.class);
        power = service(PowerManager.class);
        am = service(ActivityManager.class);
        logger = new DiagLog(new File(getFilesDir(), "wireless-diag"), sessionId);
        foreground = true;
        uiAlive.set(true);

        buildUi();
        ensureP2pChannel();

        DiagJson started = event("diag", null, "activity_start");
        started.put("mode", "debug_only_wireless_concurrency_diagnostics");
        started.put("sdk_int", Build.VERSION.SDK_INT);
        started.put("read_only_default", true);
        started.put("wifi_network_changes", "none");
        started.put("p2p_formation", "none");
        started.put("hotspot", "none");
        started.put("cell_fallback", "prevented_probes_refused_unless_default_is_plain_wifi");
        started.put("tdls", "explicit_user_button_only_manual_same_sta_peer_prerequisites_checked_matching_cleanup");
        started.put("logcat_tag", TAG);
        started.put("file", logger.fileName());
        started.put("file_ok", logger.fileOk());
        if (logger.fileError() != null) {
            started.put("file_error", logger.fileError());
        }
        started.put("permissions", snapshotPermissions());
        started.put("identity_redaction", "per_activity_salted_SHA256_first_12_hex;no_SSID_MAC_IP_interface_or_DNS_server_logged");
        logger.write(started);

        updatePermissionsUi();
        controlExec.execute(this::ensureCapabilities);
    }

    @Override
    protected void onResume() {
        super.onResume();
        foreground = true;
        ensureP2pChannel();
        updatePermissionsUi();
    }

    @Override
    protected void onStop() {
        super.onStop();
        foreground = false;
        requestTdlsCleanup("activity_stop");
        stopTcpControl("activity_stop");
        stopSampling("activity_stop");
    }

    @Override
    protected void onDestroy() {
        uiAlive.set(false);
        foreground = false;
        requestTdlsCleanup("activity_destroy");
        stopTcpControl("activity_destroy");
        stopSampling("activity_destroy");
        controlExec.shutdown();
        samplerExec.shutdown();
        if (logger != null) {
            DiagJson stopped = event("diag", null, "activity_destroy");
            stopped.put("file", logger.fileName());
            stopped.put("records", logger.lines());
            stopped.put("file_lines", logger.fileLines());
            logger.write(stopped);
        }
        super.onDestroy();
    }

    private <T> T service(Class<T> type) {
        try {
            return getSystemService(type);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private void ensureP2pChannel() {
        if (p2p == null || p2pChannelRef.get() != null) {
            return;
        }
        try {
            WifiP2pManager.Channel channel = p2p.initialize(this, Looper.getMainLooper(),
                    () -> p2pChannelRef.set(null));
            p2pChannelRef.set(channel);
        } catch (RuntimeException e) {
            p2pChannelRef.set(null);
            if (p2pChannelErrorLogged.compareAndSet(false, true)) {
                DiagJson j = event("capabilities_note", null, "p2p_channel");
                j.put("p2p_channel_initialized", false);
                j.put("p2p_channel_error", errorName(e));
                logger.write(j);
            }
        }
    }

    // ------------------------------------------------------------------
    // UI
    // ------------------------------------------------------------------

    private int dp(int value) {
        return Math.round(getResources().getDisplayMetrics().density * value);
    }

    private TextView addText(LinearLayout parent, String text, float sizeSp, boolean bold) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(sizeSp);
        if (bold) {
            view.setTypeface(Typeface.DEFAULT_BOLD);
        }
        view.setPadding(0, dp(6), 0, dp(2));
        parent.addView(view);
        return view;
    }

    private LinearLayout addRow(LinearLayout parent) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(2), 0, dp(2));
        parent.addView(row);
        return row;
    }

    private Button addButton(LinearLayout row, String text, View.OnClickListener listener) {
        Button button = new Button(this);
        button.setText(text);
        button.setAllCaps(false);
        button.setTextSize(13f);
        button.setPadding(dp(8), 0, dp(8), 0);
        button.setOnClickListener(listener);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(2), 0, dp(2), 0);
        row.addView(button, lp);
        return button;
    }

    private EditText addInput(LinearLayout row, String hint, String initial, int inputType, int widthDp) {
        EditText edit = new EditText(this);
        edit.setHint(hint);
        edit.setText(initial);
        edit.setInputType(inputType);
        edit.setTextSize(13f);
        edit.setSingleLine(true);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                widthDp > 0 ? dp(widthDp) : 0, ViewGroup.LayoutParams.WRAP_CONTENT, widthDp > 0 ? 0f : 1f);
        lp.setMargins(dp(2), 0, dp(2), 0);
        row.addView(edit, lp);
        return edit;
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(14);
        root.setPadding(pad, pad, pad, pad);
        scroll.addView(root);

        addText(root, "FastShare wireless diagnostics (debug only)", 19f, true);
        addText(root,
                "Read-only by default. No Wi-Fi network changes, no P2P formation, no hotspot, no cellular fallback, "
                        + "no VPN bypass. Active DNS/TCP probes and TDLS requests run only when you tap their buttons. "
                        + "TDLS is refused while a VPN is active or when the peer's on-link Wi-Fi route cannot be verified. "
                        + "A WifiManager callback never proves a TDLS data path.",
                12.5f, false);

        addText(root, "1. Permissions (standard OS prompts, explicit controls)", 15f, true);
        permissionsView = addText(root, "", 12.5f, false);
        LinearLayout permRow = addRow(root);
        grantLocalBtn = addButton(permRow, "Grant local network", v -> requestLocalNetworkPermission());
        grantNearbyBtn = addButton(permRow, "Grant nearby Wi-Fi", v -> requestNearbyWifiPermission());

        addText(root, "2. Passive sampling (before / during / after; JSONL file + logcat tag " + TAG + ")", 15f, true);
        LinearLayout sampleOpts = addRow(root);
        addText(sampleOpts, "Interval (s):", 12.5f, false);
        intervalInput = addInput(sampleOpts, "seconds", String.valueOf(DEFAULT_INTERVAL_SECONDS),
                InputType.TYPE_CLASS_NUMBER, 70);
        LinearLayout sampleRow1 = addRow(root);
        startSamplingBtn = addButton(sampleRow1, "Start sampling", v -> startSampling());
        stopSamplingBtn = addButton(sampleRow1, "Stop sampling", v -> stopSampling("button"));
        LinearLayout sampleRow2 = addRow(root);
        sampleNowBtn = addButton(sampleRow2, "Sample now", v -> sampleNow());
        samplingStatusView = addText(root, "Sampling idle.", 12.5f, false);

        addText(root, "3. Active network probe (explicit; app default network only)", 15f, true);
        addText(root,
                "Allowed only when the default network is Wi-Fi with no VPN and no cellular transport. "
                        + "DNS uses DnsResolver on that network without cache lookup; TCP sockets are bound to that Wi-Fi network, "
                        + "open 3 short connections and send no payload. "
                        + "Packet loss is not exposed by public TCP APIs and is reported as UNKNOWN.",
                12.5f, false);
        LinearLayout targetRow = addRow(root);
        hostInput = addInput(targetRow, "host", "example.com", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI, 0);
        portInput = addInput(targetRow, "port", "443", InputType.TYPE_CLASS_NUMBER, 64);
        LinearLayout probeRow = addRow(root);
        probeBtn = addButton(probeRow, "Run DNS + TCP probe", v -> runNetworkProbe());
        LinearLayout controlRow = addRow(root);
        controlStartBtn = addButton(controlRow, "Start long-lived TCP control", v -> startTcpControl());
        controlStopBtn = addButton(controlRow, "Stop long-lived TCP control", v -> stopTcpControl("button"));
        controlStopBtn.setEnabled(false);
        probeStatusView = addText(root, "Probe idle.", 12.5f, false);
        controlStatusView = addText(root, "TCP control idle.", 12.5f, false);

        addText(root, "4. TDLS request and matching cleanup (explicit; manual same-STA peer)", 15f, true);
        addText(root,
                "Enter the IPv4 address of a peer device you control on this same Wi-Fi network. Enabling is refused "
                        + "unless: authorization is checked; no VPN is active; the default network is this Wi-Fi STA; the peer "
                        + "is on a visible on-link Wi-Fi subnet route; Wi-Fi is associated; TDLS is supported, currently "
                        + "available and below its session limit. Cleanup disables the same peer on leaving the screen.",
                12.5f, false);
        LinearLayout peerRow = addRow(root);
        peerInput = addInput(peerRow, "peer IPv4 address (e.g. 192.168.1.50)", "", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI, 0);
        authCheck = new CheckBox(this);
        authCheck.setText("I am authorized to request TDLS with this peer on this network (same-STA peer I control)");
        authCheck.setTextSize(12.5f);
        root.addView(authCheck);
        LinearLayout tdlsRow = addRow(root);
        tdlsEnableBtn = addButton(tdlsRow, "Request TDLS enable", v -> onRequestTdlsClicked());
        tdlsDisableBtn = addButton(tdlsRow, "Disable tracked peer", v -> requestTdlsCleanup("button"));
        tdlsStatusView = addText(root, "TDLS idle. No peer tracked.", 12.5f, false);

        addText(root, "Output", 15f, true);
        fileView = addText(root, "File: " + loggerPath() + "\nLogcat: adb logcat -s " + TAG, 12f, false);
        stopSamplingBtn.setEnabled(false);

        setContentView(scroll);
    }

    private String loggerPath() {
        return logger == null ? "UNKNOWN" : logger.path();
    }

    private void ui(Runnable action) {
        if (!uiAlive.get()) {
            return;
        }
        runOnUiThread(() -> {
            if (uiAlive.get()) {
                action.run();
            }
        });
    }

    private void setSamplingStatus(String text) {
        ui(() -> samplingStatusView.setText(text));
    }

    private void setProbeStatus(String text) {
        ui(() -> probeStatusView.setText(text));
    }

    private void setControlStatus(String text) {
        ui(() -> controlStatusView.setText(text));
    }

    private void setTdlsStatus(String text) {
        ui(() -> tdlsStatusView.setText(text));
    }

    // ------------------------------------------------------------------
    // Permissions
    // ------------------------------------------------------------------

    private void requestLocalNetworkPermission() {
        if (Build.VERSION.SDK_INT < API_37) {
            setSamplingStatus("ACCESS_LOCAL_NETWORK is not required below API 37.");
            return;
        }
        if (checkSelfPermission(LOCAL_NETWORK_PERMISSION) == PackageManager.PERMISSION_GRANTED) {
            updatePermissionsUi();
            return;
        }
        requestPermissions(new String[]{LOCAL_NETWORK_PERMISSION}, REQUEST_LOCAL_NETWORK);
    }

    private void requestNearbyWifiPermission() {
        if (Build.VERSION.SDK_INT < API_33) {
            setSamplingStatus("NEARBY_WIFI_DEVICES is not required below API 33.");
            return;
        }
        if (checkSelfPermission(NEARBY_WIFI_PERMISSION) == PackageManager.PERMISSION_GRANTED) {
            updatePermissionsUi();
            return;
        }
        requestPermissions(new String[]{NEARBY_WIFI_PERMISSION}, REQUEST_NEARBY_WIFI);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        String name;
        if (requestCode == REQUEST_LOCAL_NETWORK) {
            name = "access_local_network";
        } else if (requestCode == REQUEST_NEARBY_WIFI) {
            name = "nearby_wifi_devices";
        } else {
            return;
        }
        boolean granted = grantResults != null && grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED;
        DiagJson j = event("permission", null, "os_dialog_result");
        j.put("permission", name);
        j.put("granted", granted);
        j.put("permissions", snapshotPermissions());
        logger.write(j);
        updatePermissionsUi();
        ensureP2pChannel();
        setTdlsStatus(granted
                ? "Permission granted (" + name + ")."
                : "Permission denied (" + name + "); dependent diagnostics stay disabled/refused.");
    }

    private String permissionState(String permission, int minApi) {
        if (Build.VERSION.SDK_INT < minApi) {
            return "not_required(api_below_" + minApi + ")";
        }
        try {
            return checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED ? "granted" : "denied";
        } catch (RuntimeException e) {
            return "UNKNOWN(" + errorName(e) + ")";
        }
    }

    private DiagJson snapshotPermissions() {
        DiagJson p = new DiagJson();
        p.put("access_local_network", permissionState(LOCAL_NETWORK_PERMISSION, API_37));
        p.put("nearby_wifi_devices", permissionState(NEARBY_WIFI_PERMISSION, API_33));
        p.put("change_wifi_state", permissionState(CHANGE_WIFI_STATE_PERMISSION, 1));
        p.put("access_wifi_state", permissionState(Manifest.permission.ACCESS_WIFI_STATE, 1));
        p.put("access_network_state", permissionState(Manifest.permission.ACCESS_NETWORK_STATE, 1));
        return p;
    }

    private void updatePermissionsUi() {
        if (permissionsView == null) {
            return;
        }
        String text = "ACCESS_LOCAL_NETWORK: " + permissionState(LOCAL_NETWORK_PERMISSION, API_37)
                + "\nNEARBY_WIFI_DEVICES: " + permissionState(NEARBY_WIFI_PERMISSION, API_33)
                + "\nCHANGE_WIFI_STATE: " + permissionState(CHANGE_WIFI_STATE_PERMISSION, 1);
        permissionsView.setText(text);
        if (grantLocalBtn != null) {
            grantLocalBtn.setEnabled(Build.VERSION.SDK_INT >= API_37
                    && checkSelfPermission(LOCAL_NETWORK_PERMISSION) != PackageManager.PERMISSION_GRANTED);
        }
        if (grantNearbyBtn != null) {
            grantNearbyBtn.setEnabled(Build.VERSION.SDK_INT >= API_33
                    && checkSelfPermission(NEARBY_WIFI_PERMISSION) != PackageManager.PERMISSION_GRANTED);
        }
    }

    // ------------------------------------------------------------------
    // Logging helpers
    // ------------------------------------------------------------------

    private DiagJson event(String type, String phase, String trigger) {
        DiagJson j = new DiagJson();
        j.put("schema", SCHEMA);
        j.put("session", sessionId);
        j.put("seq", seq.incrementAndGet());
        j.put("ts_utc", isoUtc(System.currentTimeMillis()));
        j.put("elapsed_ms", SystemClock.elapsedRealtime() - activityStartElapsed);
        j.put("type", type);
        if (phase != null) {
            j.put("phase", phase);
        }
        if (trigger != null) {
            j.put("trigger", trigger);
        }
        return j;
    }

    private String redact(String prefix, String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(salt);
            digest.update((byte) '|');
            digest.update(value.getBytes(StandardCharsets.UTF_8));
            byte[] out = digest.digest();
            StringBuilder sb = new StringBuilder(prefix);
            for (int i = 0; i < 6; i++) {
                sb.append(String.format(Locale.US, "%02x", out[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return prefix + "UNKNOWN(hash_error)";
        }
    }

    private String redactBssid(String bssid) {
        if (bssid == null || "02:00:00:00:00:00".equals(bssid)
                || !bssid.matches("([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")) {
            return "UNKNOWN(redacted_by_platform)";
        }
        return redact("ap-", "bssid|" + bssid.toLowerCase(Locale.US));
    }

    // ------------------------------------------------------------------
    // Capabilities (STA+P2P evidence vs unknown, TDLS telemetry)
    // ------------------------------------------------------------------

    private void ensureCapabilities() {
        if (capabilitiesRecorded) {
            return;
        }
        synchronized (capsLock) {
            if (capabilitiesRecorded) {
                return;
            }
            DiagJson caps = readCapabilities();
            DiagJson j = event("capabilities", null, "activity_start");
            j.put("sdk_int", Build.VERSION.SDK_INT);
            j.put("capabilities", caps);
            logger.write(j);
            capabilitiesRecorded = true;
        }
    }

    private DiagJson readCapabilities() {
        DiagJson c = new DiagJson();
        c.put("wifi_direct_feature", feature(PackageManager.FEATURE_WIFI_DIRECT));
        c.put("wifi_aware_feature", feature(PackageManager.FEATURE_WIFI_AWARE));
        c.put("wifi_manager_present", wifi != null);
        c.put("p2p_service_present", p2p != null);
        if (wifi != null) {
            c.put("wifi_manager_is_p2p_supported", callBoolean(wifi::isP2pSupported));
            readConcurrencyCaps(wifi, c);
            c.put("tdls_supported", callBoolean(wifi::isTdlsSupported));
            if (Build.VERSION.SDK_INT >= API_34) {
                c.put("tdls_operation_currently_available", tdlsCurrentlyAvailable34());
                c.put("tdls_enabled_sessions", tdlsEnabledSessions34());
                c.put("tdls_max_concurrent_sessions", tdlsMaxSessions34());
            } else {
                c.put("tdls_operation_currently_available", "UNKNOWN(api_below_34)");
                c.put("tdls_enabled_sessions", "UNKNOWN(api_below_34)");
                c.put("tdls_max_concurrent_sessions", "UNKNOWN(api_below_34)");
            }
        } else {
            c.put("wifi_manager_is_p2p_supported", "UNKNOWN(no_wifi_service)");
            c.put("sta_ap_concurrency_supported", "UNKNOWN(no_wifi_service)");
            c.put("sta_bridged_ap_concurrency_supported", "UNKNOWN(no_wifi_service)");
            c.put("sta_local_only_concurrency_supported", "UNKNOWN(no_wifi_service)");
            c.put("sta_multi_internet_concurrency_supported", "UNKNOWN(no_wifi_service)");
            c.put("tdls_supported", "UNKNOWN(no_wifi_service)");
            c.put("tdls_operation_currently_available", "UNKNOWN(no_wifi_service)");
            c.put("tdls_enabled_sessions", "UNKNOWN(no_wifi_service)");
            c.put("tdls_max_concurrent_sessions", "UNKNOWN(no_wifi_service)");
        }
        if (p2p != null) {
            if (Build.VERSION.SDK_INT >= API_36) {
                String[] caps = p2pCaps36(p2p);
                c.put("p2p_r2_supported", caps[0]);
                c.put("p2p_pcc_mode_supported", caps[1]);
            } else {
                c.put("p2p_r2_supported", "UNKNOWN(api_below_36)");
                c.put("p2p_pcc_mode_supported", "UNKNOWN(api_below_36)");
            }
            c.put("p2p_current_state", Build.VERSION.SDK_INT >= API_29
                    ? readP2pState29()
                    : "UNKNOWN(api_below_29)");
        } else {
            c.put("p2p_r2_supported", "UNKNOWN(no_p2p_service)");
            c.put("p2p_pcc_mode_supported", "UNKNOWN(no_p2p_service)");
            c.put("p2p_current_state", "UNKNOWN(no_p2p_service)");
        }
        c.put("sta_p2p_concurrency_evidence", P2P_CONCURRENCY_UNKNOWN);
        c.put("sta_p2p_concurrency_interpretation",
                "Feature flags, R2/PCC capability flags and P2P enabled state are capabilities only. "
                        + "No public read-only API reports whether a STA and a P2P group currently operate concurrently. "
                        + "No P2P discovery or group formation was attempted, so runtime STA+P2P concurrency remains UNKNOWN.");
        return c;
    }

    private static void readConcurrencyCaps(WifiManager wifi, DiagJson c) {
        if (Build.VERSION.SDK_INT >= API_30) {
            c.put("sta_ap_concurrency_supported", callBoolean(wifi::isStaApConcurrencySupported));
        } else {
            c.put("sta_ap_concurrency_supported", "UNKNOWN(api_below_30)");
        }
        if (Build.VERSION.SDK_INT >= API_31) {
            c.put("sta_bridged_ap_concurrency_supported", callBoolean(wifi::isStaBridgedApConcurrencySupported));
            c.put("sta_local_only_concurrency_supported", callBoolean(wifi::isStaConcurrencyForLocalOnlyConnectionsSupported));
        } else {
            c.put("sta_bridged_ap_concurrency_supported", "UNKNOWN(api_below_31)");
            c.put("sta_local_only_concurrency_supported", "UNKNOWN(api_below_31)");
        }
        if (Build.VERSION.SDK_INT >= API_33) {
            c.put("sta_multi_internet_concurrency_supported", callBoolean(wifi::isStaConcurrencyForMultiInternetSupported));
        } else {
            c.put("sta_multi_internet_concurrency_supported", "UNKNOWN(api_below_33)");
        }
    }

    @TargetApi(36)
    private static String[] p2pCaps36(WifiP2pManager p2p) {
        return new String[]{callBoolean(p2p::isWiFiDirectR2Supported), callBoolean(p2p::isPccModeSupported)};
    }

    @TargetApi(29)
    private String readP2pState29() {
        WifiP2pManager.Channel channel = p2pChannelRef.get();
        if (channel == null) {
            return "UNKNOWN(no_p2p_channel;permission_or_service_unavailable)";
        }
        CountDownLatch latch = new CountDownLatch(1);
        AtomicInteger state = new AtomicInteger(Integer.MIN_VALUE);
        try {
            p2p.requestP2pState(channel, value -> {
                state.set(value);
                latch.countDown();
            });
            if (!latch.await(ASYNC_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                return "UNKNOWN(timeout)";
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "UNKNOWN(interrupted)";
        } catch (RuntimeException e) {
            return unknown(e);
        }
        int value = state.get();
        if (value == WifiP2pManager.WIFI_P2P_STATE_ENABLED) {
            return "ENABLED";
        }
        if (value == WifiP2pManager.WIFI_P2P_STATE_DISABLED) {
            return "DISABLED";
        }
        return "UNKNOWN(value=" + value + ")";
    }

    @TargetApi(34)
    private String tdlsCurrentlyAvailable34() {
        return awaitAsync(cb -> wifi.isTdlsOperationCurrentlyAvailable(DIRECT_EXECUTOR, cb), BOOLEAN_FORMAT);
    }

    @TargetApi(34)
    private String tdlsEnabledSessions34() {
        return awaitAsync(cb -> wifi.getNumberOfEnabledTdlsSessions(DIRECT_EXECUTOR, cb), NON_NEGATIVE_FORMAT);
    }

    @TargetApi(34)
    private String tdlsMaxSessions34() {
        return awaitAsync(cb -> wifi.getMaxSupportedConcurrentTdlsSessions(DIRECT_EXECUTOR, cb), MAX_TDLS_FORMAT);
    }

    // ------------------------------------------------------------------
    // Sampling: before / during / after
    // ------------------------------------------------------------------

    private void startSampling() {
        long intervalMs = parseIntervalMs();
        synchronized (sampleLock) {
            if (sessionOpen) {
                return;
            }
            sessionOpen = true;
            sampling = true;
            periodicFuture = null;
            samplingIntervalMs = intervalMs;
        }
        ui(() -> {
            startSamplingBtn.setEnabled(false);
            stopSamplingBtn.setEnabled(true);
            samplingStatusView.setText("Starting session...");
        });
        try {
            samplerExec.execute(() -> {
                ensureCapabilities();
                logSessionStart();
                takeSample("before", "start_button");
                synchronized (sampleLock) {
                    if (sampling && sessionOpen) {
                        periodicFuture = samplerExec.scheduleWithFixedDelay(() -> {
                            if (!sampling) {
                                return;
                            }
                            try {
                                takeSample("during", "interval");
                            } catch (Throwable t) {
                                logInternalError("sample_during", t);
                            }
                        }, samplingIntervalMs, samplingIntervalMs, TimeUnit.MILLISECONDS);
                    }
                }
            });
        } catch (RuntimeException e) {
            synchronized (sampleLock) {
                sessionOpen = false;
                sampling = false;
            }
            logInternalError("start_sampling", e);
            ui(() -> {
                startSamplingBtn.setEnabled(true);
                stopSamplingBtn.setEnabled(false);
            });
        }
    }

    private void stopSampling(String trigger) {
        ScheduledFuture<?> future;
        synchronized (sampleLock) {
            if (!sessionOpen) {
                return;
            }
            sessionOpen = false;
            sampling = false;
            future = periodicFuture;
            periodicFuture = null;
        }
        if (future != null) {
            future.cancel(false);
        }
        ui(() -> {
            startSamplingBtn.setEnabled(true);
            stopSamplingBtn.setEnabled(false);
        });
        try {
            samplerExec.execute(() -> {
                try {
                    ensureCapabilities();
                    takeSample("after", trigger);
                    logSessionEnd(trigger);
                } catch (Throwable t) {
                    logInternalError("sample_after", t);
                }
            });
        } catch (RuntimeException e) {
            logInternalError("stop_sampling", e);
        }
    }

    private void sampleNow() {
        try {
            samplerExec.execute(() -> {
                ensureCapabilities();
                boolean inSession;
                synchronized (sampleLock) {
                    inSession = sessionOpen;
                }
                takeSample(inSession ? "during" : "manual", "button");
            });
        } catch (RuntimeException e) {
            logInternalError("sample_now", e);
        }
    }

    private void sampleSoon(String trigger) {
        try {
            samplerExec.execute(() -> {
                boolean inSession;
                synchronized (sampleLock) {
                    inSession = sessionOpen;
                }
                ensureCapabilities();
                takeSample(inSession ? "during" : "manual", trigger);
            });
        } catch (RuntimeException ignored) {
            // Executor already shut down during activity destruction.
        }
    }

    private long parseIntervalMs() {
        try {
            long seconds = Long.parseLong(intervalInput.getText().toString().trim());
            if (seconds < MIN_INTERVAL_SECONDS) {
                seconds = MIN_INTERVAL_SECONDS;
            }
            if (seconds > MAX_INTERVAL_SECONDS) {
                seconds = MAX_INTERVAL_SECONDS;
            }
            return seconds * 1000L;
        } catch (RuntimeException e) {
            return DEFAULT_INTERVAL_SECONDS * 1000L;
        }
    }

    private void logSessionStart() {
        sessionStartElapsed = SystemClock.elapsedRealtime();
        continuity.reset();
        sampleCounter = 0;
        prevCpuMs = -1L;
        prevSampleElapsed = -1L;
        usageBaseline = null;
        usageBaselineSet = false;
        DiagJson j = event("session_start", "before", "start_button");
        j.put("sampling_interval_ms", samplingIntervalMs);
        j.put("permissions", snapshotPermissions());
        j.put("guarantees", "passive_sampling_only_no_network_changes_no_traffic;active_probes_and_tdls_are_separate_explicit_buttons");
        j.put("sta_p2p_concurrency_evidence", P2P_CONCURRENCY_UNKNOWN);
        j.put("file", logger.fileName());
        logger.write(j);
    }

    private void logSessionEnd(String trigger) {
        ContinuitySummary summary = continuity.summary();
        DiagJson j = event("session_end", "after", trigger);
        j.put("samples_in_session", sampleCounter);
        j.put("continuity", summary.json);
        j.put("usage_deltas_since_session_start", usageDeltaJson());
        TrackedPeer tp = trackedRef.get();
        j.put("tdls_tracked_peer_state", tp == null ? "NONE" : tdlsStateName(tp.state));
        j.put("tdls_path_verified", false);
        j.put("records", logger.lines());
        j.put("file_lines", logger.fileLines());
        logger.write(j);
        setSamplingStatus("Session ended (" + trigger + "). " + summary.brief);
    }

    private void takeSample(String phase, String trigger) {
        long nowElapsed = SystemClock.elapsedRealtime();
        long nowCpu = readProcessCpuMs();
        WifiSnap ws = readWifiSnap();
        boolean inSessionPhase = "before".equals(phase) || "during".equals(phase) || "after".equals(phase);
        DiagJson continuityJson;
        if (inSessionPhase) {
            continuityJson = continuity.onSample(ws);
        } else {
            continuityJson = new DiagJson();
            continuityJson.put("tracked", false);
        }
        if ("before".equals(phase)) {
            usageBaseline = readUsageCounters();
            usageBaselineSet = true;
        }
        long sampleNo = ++sampleCounter;
        DiagJson j = event("sample", phase, trigger);
        j.put("sample_seq", sampleNo);
        j.put("session_elapsed_ms", inSessionPhase && sessionStartElapsed >= 0
                ? Math.max(0L, nowElapsed - sessionStartElapsed) : -1L);
        j.put("wifi", ws.json);
        j.put("continuity", continuityJson);
        j.put("network", snapshotNetwork());
        j.put("permissions", snapshotPermissions());
        j.put("tdls", snapshotTdls());
        j.put("sta_p2p_concurrency_evidence", P2P_CONCURRENCY_UNKNOWN);
        j.put("usage", snapshotUsage());
        j.put("thermal", snapshotThermal());
        j.put("cpu", snapshotCpu(nowElapsed, nowCpu));
        j.put("memory", snapshotMemory());
        j.put("tcp_control", snapshotTcpControl(nowElapsed));
        logger.write(j);
        prevCpuMs = nowCpu;
        prevSampleElapsed = nowElapsed;
        final String brief = phase + " #" + sampleNo + " | sta_associated=" + ws.associated + " | " + ws.brief
                + " | file=" + logger.fileName();
        setSamplingStatus("Last sample: " + brief);
    }

    private static final class WifiSnap {
        final DiagJson json;
        final boolean associated;
        final String apId;
        final int frequency;
        final String band;
        final String standard;
        final String brief;

        WifiSnap(DiagJson json, boolean associated, String apId, int frequency, String band, String standard, String brief) {
            this.json = json;
            this.associated = associated;
            this.apId = apId;
            this.frequency = frequency;
            this.band = band;
            this.standard = standard;
            this.brief = brief;
        }
    }

    private WifiSnap readWifiSnap() {
        DiagJson w = new DiagJson();
        boolean enabled = false;
        String state = "UNKNOWN(no_wifi_service)";
        if (wifi != null) {
            try {
                enabled = wifi.isWifiEnabled();
            } catch (RuntimeException e) {
                // Keep false; state below carries the error if any.
            }
            try {
                state = wifiStateName(wifi.getWifiState());
            } catch (RuntimeException e) {
                state = unknown(e);
            }
        }
        w.put("enabled", enabled);
        w.put("state", state);
        WifiInfo info = null;
        String err = null;
        if (wifi != null) {
            try {
                info = wifi.getConnectionInfo();
            } catch (RuntimeException e) {
                err = errorName(e);
            }
        } else {
            err = "no_wifi_service";
        }
        if (info == null) {
            w.put("info", "UNKNOWN(" + (err != null ? err : "null") + ")");
            w.put("associated", "UNKNOWN(no_wifi_info)");
            return new WifiSnap(w, false, "UNKNOWN(no_wifi_info)", -1, "UNKNOWN", "UNKNOWN",
                    "wifi_info=UNKNOWN(" + (err != null ? err : "null") + ")");
        }
        SupplicantState supplicant = null;
        try {
            supplicant = info.getSupplicantState();
        } catch (RuntimeException e) {
            // Reported as UNKNOWN below.
        }
        int networkId = -1;
        try {
            networkId = info.getNetworkId();
        } catch (RuntimeException e) {
            // Treated as not associated below.
        }
        boolean associated = supplicant == SupplicantState.COMPLETED && networkId != -1;
        String apId = "UNKNOWN(not_associated)";
        int frequency = -1;
        String band = "UNKNOWN";
        String standard = "UNKNOWN";
        if (associated) {
            String bssid = null;
            try {
                bssid = info.getBSSID();
            } catch (RuntimeException e) {
                // Redaction helper maps null to UNKNOWN.
            }
            apId = redactBssid(bssid);
            try {
                frequency = info.getFrequency();
            } catch (RuntimeException e) {
                frequency = -1;
            }
            band = bandName(frequency);
            if (Build.VERSION.SDK_INT >= API_30) {
                try {
                    standard = wifiStandardName(info.getWifiStandard());
                } catch (RuntimeException e) {
                    standard = unknown(e);
                }
            } else {
                standard = "UNKNOWN(api_below_30)";
            }
        }
        w.put("associated", associated);
        w.put("supplicant_state", supplicant == null ? "UNKNOWN" : supplicant.name());
        w.put("ap_id", apId);
        if (frequency > 0) {
            w.put("frequency_mhz", frequency);
        } else {
            w.put("frequency_mhz", "UNKNOWN(value=" + frequency + ")");
        }
        w.put("band", band);
        w.put("wifi_standard", standard);
        try {
            w.put("rssi_dbm", info.getRssi());
        } catch (RuntimeException e) {
            w.put("rssi_dbm", unknown(e));
        }
        try {
            w.put("link_speed_mbps", info.getLinkSpeed());
        } catch (RuntimeException e) {
            w.put("link_speed_mbps", unknown(e));
        }
        if (Build.VERSION.SDK_INT >= API_29) {
            addLinkSpeeds29(info, w);
        } else {
            w.put("rx_link_mbps", "UNKNOWN(api_below_29)");
            w.put("tx_link_mbps", "UNKNOWN(api_below_29)");
        }
        if (Build.VERSION.SDK_INT >= API_30) {
            addMaxLinkSpeeds30(info, w);
        } else {
            w.put("max_rx_link_mbps", "UNKNOWN(api_below_30)");
            w.put("max_tx_link_mbps", "UNKNOWN(api_below_30)");
        }
        if (Build.VERSION.SDK_INT >= API_34) {
            addMloLinks34(info, w);
        } else {
            w.put("mlo_associated_links", "UNKNOWN(api_below_34)");
        }
        String brief = "ap_id=" + apId + " freq_mhz=" + frequency + " band=" + band + " standard=" + standard;
        return new WifiSnap(w, associated, apId, frequency, band, standard, brief);
    }

    @TargetApi(29)
    private static void addLinkSpeeds29(WifiInfo info, DiagJson w) {
        try {
            w.put("rx_link_mbps", info.getRxLinkSpeedMbps());
            w.put("tx_link_mbps", info.getTxLinkSpeedMbps());
        } catch (RuntimeException e) {
            w.put("rx_link_mbps", unknown(e));
            w.put("tx_link_mbps", unknown(e));
        }
    }

    @TargetApi(30)
    private static void addMaxLinkSpeeds30(WifiInfo info, DiagJson w) {
        try {
            w.put("max_rx_link_mbps", info.getMaxSupportedRxLinkSpeedMbps());
            w.put("max_tx_link_mbps", info.getMaxSupportedTxLinkSpeedMbps());
        } catch (RuntimeException e) {
            w.put("max_rx_link_mbps", unknown(e));
            w.put("max_tx_link_mbps", unknown(e));
        }
    }

    @TargetApi(34)
    private static void addMloLinks34(WifiInfo info, DiagJson w) {
        try {
            List<MloLink> links = info.getAssociatedMloLinks();
            if (links == null) {
                w.put("mlo_associated_links", "UNKNOWN(null)");
            } else {
                w.put("mlo_associated_links", links.size());
            }
        } catch (RuntimeException e) {
            w.put("mlo_associated_links", unknown(e));
        }
    }

    private DiagJson snapshotTdls() {
        DiagJson t = new DiagJson();
        t.put("service_present", wifi != null);
        if (wifi == null) {
            t.put("supported", "UNKNOWN(no_wifi_service)");
            t.put("operation_currently_available", "UNKNOWN(no_wifi_service)");
            t.put("enabled_sessions", "UNKNOWN(no_wifi_service)");
            t.put("max_concurrent_sessions", "UNKNOWN(no_wifi_service)");
        } else {
            t.put("supported", callBoolean(wifi::isTdlsSupported));
            if (Build.VERSION.SDK_INT >= API_34) {
                t.put("operation_currently_available", tdlsCurrentlyAvailable34());
                t.put("enabled_sessions", tdlsEnabledSessions34());
                t.put("max_concurrent_sessions", tdlsMaxSessions34());
            } else {
                t.put("operation_currently_available", "UNKNOWN(api_below_34)");
                t.put("enabled_sessions", "UNKNOWN(api_below_34)");
                t.put("max_concurrent_sessions", "UNKNOWN(api_below_34)");
            }
        }
        TrackedPeer tp = trackedRef.get();
        t.put("tracked_peer_state", tp == null ? "NONE" : tdlsStateName(tp.state));
        t.put("tracked_peer_id", tp == null ? "NONE" : tp.peerId);
        t.put("path_verified", false);
        t.put("evidence_note", TDLS_EVIDENCE_NOTE);
        return t;
    }

    private DiagJson snapshotCpu(long nowElapsed, long nowCpu) {
        DiagJson c = new DiagJson();
        int cores = Runtime.getRuntime().availableProcessors();
        if (nowCpu >= 0) {
            c.put("process_cpu_ms", nowCpu);
        } else {
            c.put("process_cpu_ms", "UNKNOWN(unsupported)");
        }
        c.put("cores", cores);
        if (prevCpuMs >= 0 && nowCpu >= 0 && prevSampleElapsed > 0 && nowElapsed > prevSampleElapsed) {
            long deltaCpu = nowCpu - prevCpuMs;
            long deltaWall = nowElapsed - prevSampleElapsed;
            c.put("interval_ms", deltaWall);
            c.put("process_cpu_delta_ms", deltaCpu);
            c.put("process_cpu_pct_one_core_equivalent", round2(deltaCpu * 100.0 / deltaWall));
            c.put("process_cpu_pct_of_all_cores", round2(deltaCpu * 100.0 / deltaWall / Math.max(1, cores)));
        } else {
            c.put("interval_ms", "UNKNOWN(no_previous_sample)");
            c.put("process_cpu_delta_ms", "UNKNOWN(no_previous_sample)");
            c.put("process_cpu_pct_one_core_equivalent", "UNKNOWN(no_previous_sample)");
            c.put("process_cpu_pct_of_all_cores", "UNKNOWN(no_previous_sample)");
        }
        c.put("device_cpu_usage", "UNKNOWN(not_exposed_by_public_android_api)");
        return c;
    }

    private DiagJson snapshotThermal() {
        DiagJson t = new DiagJson();
        if (Build.VERSION.SDK_INT >= API_29 && power != null) {
            snapshotThermal29(t);
        } else {
            t.put("status", "UNKNOWN(api_below_29_or_no_power_service)");
        }
        if (Build.VERSION.SDK_INT >= API_30 && power != null) {
            try {
                t.put("headroom_10s", (double) thermalHeadroom30());
            } catch (RuntimeException e) {
                t.put("headroom_10s", unknown(e));
            }
        } else {
            t.put("headroom_10s", "UNKNOWN(api_below_30_or_no_power_service)");
        }
        if (power != null) {
            try {
                t.put("power_save_mode", power.isPowerSaveMode());
            } catch (RuntimeException e) {
                t.put("power_save_mode", unknown(e));
            }
            try {
                t.put("device_idle_mode", power.isDeviceIdleMode());
            } catch (RuntimeException e) {
                t.put("device_idle_mode", unknown(e));
            }
        } else {
            t.put("power_save_mode", "UNKNOWN(no_power_service)");
            t.put("device_idle_mode", "UNKNOWN(no_power_service)");
        }
        return t;
    }

    @TargetApi(29)
    private void snapshotThermal29(DiagJson t) {
        try {
            int status = power.getCurrentThermalStatus();
            t.put("status_code", status);
            t.put("status", thermalName(status));
        } catch (RuntimeException e) {
            t.put("status", unknown(e));
        }
    }

    @TargetApi(30)
    private float thermalHeadroom30() {
        return power.getThermalHeadroom(10);
    }

    private DiagJson snapshotMemory() {
        DiagJson m = new DiagJson();
        if (am != null) {
            try {
                ActivityManager.MemoryInfo mi = new ActivityManager.MemoryInfo();
                am.getMemoryInfo(mi);
                m.put("system_avail_bytes", mi.availMem);
                m.put("system_total_bytes", mi.totalMem);
                m.put("system_low_memory", mi.lowMemory);
                m.put("system_threshold_bytes", mi.threshold);
            } catch (RuntimeException e) {
                m.put("system", unknown(e));
            }
            try {
                Debug.MemoryInfo[] infos = am.getProcessMemoryInfo(new int[]{Process.myPid()});
                if (infos != null && infos.length > 0) {
                    m.put("app_total_pss_kb", infos[0].getTotalPss());
                    m.put("app_private_dirty_kb", infos[0].getTotalPrivateDirty());
                    m.put("app_private_clean_kb", infos[0].getTotalPrivateClean());
                } else {
                    m.put("app_pss", "UNKNOWN(empty_result)");
                }
            } catch (RuntimeException e) {
                m.put("app_pss", unknown(e));
            }
        } else {
            m.put("system", "UNKNOWN(no_activity_service)");
            m.put("app_pss", "UNKNOWN(no_activity_service)");
        }
        Runtime rt = Runtime.getRuntime();
        m.put("app_java_heap_used_bytes", rt.totalMemory() - rt.freeMemory());
        m.put("app_java_heap_total_bytes", rt.totalMemory());
        m.put("app_java_heap_max_bytes", rt.maxMemory());
        return m;
    }

    private static long readProcessCpuMs() {
        try {
            return Process.getElapsedCpuTime();
        } catch (RuntimeException e) {
            return -1L;
        }
    }

    private static final class ContinuitySummary {
        final DiagJson json;
        final String brief;

        ContinuitySummary(DiagJson json, String brief) {
            this.json = json;
            this.brief = brief;
        }
    }

    private static final class ContinuityTracker {
        private boolean initialized;
        private boolean baselineAssociated;
        private String baselineApId = "UNKNOWN";
        private int baselineFrequency = -1;
        private String baselineBand = "UNKNOWN";
        private String baselineStandard = "UNKNOWN";
        private final Set<String> distinctApIds = new LinkedHashSet<>();
        private final Set<Integer> distinctFrequencies = new LinkedHashSet<>();
        private final Set<String> distinctBands = new LinkedHashSet<>();
        private int samples;
        private int associatedSamples;
        private int apOrFrequencyChanges;
        private boolean apIdentityUnknown;
        private boolean apContinuous = true;
        private boolean frequencyContinuous = true;
        private boolean bandContinuous = true;
        private boolean standardContinuous = true;

        void reset() {
            initialized = false;
            baselineAssociated = false;
            baselineApId = "UNKNOWN";
            baselineFrequency = -1;
            baselineBand = "UNKNOWN";
            baselineStandard = "UNKNOWN";
            distinctApIds.clear();
            distinctFrequencies.clear();
            distinctBands.clear();
            samples = 0;
            associatedSamples = 0;
            apOrFrequencyChanges = 0;
            apIdentityUnknown = false;
            apContinuous = true;
            frequencyContinuous = true;
            bandContinuous = true;
            standardContinuous = true;
        }

        private static boolean knownAp(String apId) {
            return apId != null && !apId.startsWith("UNKNOWN");
        }

        DiagJson onSample(WifiSnap ws) {
            samples++;
            if (ws.associated) {
                associatedSamples++;
            }
            DiagJson j = new DiagJson();
            if (!initialized) {
                initialized = true;
                baselineAssociated = ws.associated;
                baselineApId = ws.apId;
                baselineFrequency = ws.frequency;
                baselineBand = ws.band;
                baselineStandard = ws.standard;
                if (ws.associated) {
                    recordDistinct(ws);
                    if (!knownAp(ws.apId)) {
                        apIdentityUnknown = true;
                    }
                }
                j.put("baseline_established", true);
                j.put("same_as_baseline", ws.associated ? "true" : "UNKNOWN(not_associated_at_baseline)");
                j.put("ap_id_changed", "UNKNOWN(baseline_sample)");
                j.put("frequency_changed", "UNKNOWN(baseline_sample)");
                j.put("band_changed", "UNKNOWN(baseline_sample)");
                return j;
            }
            j.put("baseline_established", false);
            boolean associationChanged = baselineAssociated != ws.associated;
            boolean apChanged = false;
            boolean apChangedKnown = false;
            boolean freqChanged = false;
            boolean bandChanged = false;
            boolean standardChanged = false;
            if (baselineAssociated && ws.associated) {
                recordDistinct(ws);
                boolean baseKnown = knownAp(baselineApId);
                boolean curKnown = knownAp(ws.apId);
                if (baseKnown && curKnown) {
                    apChanged = !baselineApId.equals(ws.apId);
                    apChangedKnown = true;
                    if (apChanged) {
                        apContinuous = false;
                    }
                } else {
                    apIdentityUnknown = true;
                    apContinuous = false;
                }
                freqChanged = baselineFrequency != ws.frequency;
                bandChanged = !baselineBand.equals(ws.band);
                standardChanged = !baselineStandard.equals(ws.standard);
                if (freqChanged) {
                    frequencyContinuous = false;
                }
                if (bandChanged) {
                    bandContinuous = false;
                }
                if (standardChanged) {
                    standardContinuous = false;
                }
                if (freqChanged || apChanged) {
                    apOrFrequencyChanges++;
                }
            } else if (associationChanged) {
                apOrFrequencyChanges++;
                apContinuous = false;
                frequencyContinuous = false;
                bandContinuous = false;
                standardContinuous = false;
            }
            boolean bothAssociated = baselineAssociated && ws.associated;
            boolean same = bothAssociated && !freqChanged && !bandChanged && !standardChanged
                    && (!apChangedKnown || !apChanged);
            j.put("same_as_baseline", same);
            if (bothAssociated) {
                if (apChangedKnown) {
                    j.put("ap_id_changed", apChanged);
                } else {
                    j.put("ap_id_changed", "UNKNOWN(ap_id_unavailable)");
                }
                j.put("frequency_changed", freqChanged);
                j.put("band_changed", bandChanged);
                j.put("wifi_standard_changed", standardChanged);
            } else if (associationChanged) {
                j.put("ap_id_changed", "UNKNOWN(association_changed)");
                j.put("frequency_changed", "UNKNOWN(association_changed)");
                j.put("band_changed", "UNKNOWN(association_changed)");
                j.put("wifi_standard_changed", "UNKNOWN(association_changed)");
            } else {
                j.put("ap_id_changed", false);
                j.put("frequency_changed", false);
                j.put("band_changed", false);
                j.put("wifi_standard_changed", false);
            }
            return j;
        }

        private void recordDistinct(WifiSnap ws) {
            if (knownAp(ws.apId)) {
                distinctApIds.add(ws.apId);
            }
            if (ws.frequency > 0) {
                distinctFrequencies.add(ws.frequency);
            }
            if (ws.band != null && !ws.band.startsWith("UNKNOWN")) {
                distinctBands.add(ws.band);
            }
        }

        ContinuitySummary summary() {
            DiagJson j = new DiagJson();
            boolean allAssociated = samples > 0 && associatedSamples == samples;
            boolean associationContinuous = allAssociated && baselineAssociated;
            boolean frequencyCont = samples > 0 && baselineAssociated && frequencyContinuous;
            boolean bandCont = samples > 0 && baselineAssociated && bandContinuous;
            boolean standardCont = samples > 0 && baselineAssociated && standardContinuous;
            String apContinuity = apIdentityUnknown
                    ? "UNKNOWN(ap_id_unavailable_in_one_or_more_samples)"
                    : String.valueOf(samples > 0 && baselineAssociated && apContinuous);
            j.put("samples_counted", samples);
            j.put("sta_associated_samples", associatedSamples);
            j.put("association_continuous", associationContinuous);
            j.put("ap_identity_continuity", apContinuity);
            j.put("frequency_continuous", frequencyCont);
            j.put("band_continuous", bandCont);
            j.put("wifi_standard_continuous", standardCont);
            j.put("distinct_ap_ids_count", distinctApIds.size());
            j.put("distinct_frequencies_count", distinctFrequencies.size());
            j.putInts("distinct_frequencies_mhz", distinctFrequencies);
            j.putStrings("distinct_bands", new ArrayList<>(distinctBands));
            j.put("ap_or_frequency_changes", apOrFrequencyChanges);
            String brief = "association_continuous=" + associationContinuous
                    + ", ap_identity_continuity=" + apContinuity
                    + ", frequency_continuous=" + frequencyCont
                    + ", band_continuous=" + bandCont
                    + ", wifi_standard_continuous=" + standardCont
                    + ", distinct_frequencies=" + distinctFrequencies
                    + ", distinct_bands=" + distinctBands
                    + ", ap_or_frequency_changes=" + apOrFrequencyChanges;
            return new ContinuitySummary(j, brief);
        }
    }

    // ------------------------------------------------------------------
    // Network snapshot: default network, VPN visibility, validated internet
    // ------------------------------------------------------------------

    private static final class NetGate {
        final boolean allowed;
        final String reason;
        final Network network;

        NetGate(boolean allowed, String reason, Network network) {
            this.allowed = allowed;
            this.reason = reason;
            this.network = network;
        }
    }

    private NetGate evaluateGate() {
        Network active;
        NetworkCapabilities caps;
        try {
            active = cm == null ? null : cm.getActiveNetwork();
            caps = active == null ? null : cm.getNetworkCapabilities(active);
        } catch (RuntimeException e) {
            return new NetGate(false, "network_state_error_" + errorName(e), null);
        }
        if (active == null || caps == null) {
            return new NetGate(false, "no_default_network", null);
        }
        boolean wifiTransport = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
        boolean vpnTransport = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        boolean cellTransport = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
        if (vpnTransport) {
            return new NetGate(false, "default_is_vpn_underlying_not_publicly_observable_no_cell_fallback", null);
        }
        if (cellTransport) {
            return new NetGate(false, "default_involves_cellular_no_cell_fallback", null);
        }
        if (!wifiTransport) {
            return new NetGate(false, "default_is_not_wifi", null);
        }
        return new NetGate(true, "ok_default_is_wifi_without_vpn_or_cellular", active);
    }

    private static List<String> transportNames(NetworkCapabilities caps) {
        List<String> list = new ArrayList<>();
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) list.add("WIFI");
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) list.add("CELLULAR");
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) list.add("ETHERNET");
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) list.add("VPN");
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) list.add("BLUETOOTH");
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI_AWARE)) list.add("WIFI_AWARE");
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_LOWPAN)) list.add("LOWPAN");
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_SATELLITE)) list.add("SATELLITE");
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_USB)) list.add("USB");
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_THREAD)) list.add("THREAD");
        if (list.isEmpty()) {
            list.add("NONE");
        }
        return list;
    }

    private DiagJson snapshotNetwork() {
        DiagJson n = new DiagJson();
        Network active = null;
        NetworkCapabilities caps = null;
        String error = null;
        try {
            active = cm == null ? null : cm.getActiveNetwork();
            caps = active == null ? null : cm.getNetworkCapabilities(active);
        } catch (RuntimeException e) {
            error = errorName(e);
        }
        boolean present = active != null && caps != null;
        n.put("present", present);
        if (!present) {
            n.put("error", error != null ? error : "no_default_network");
            n.put("transports", "UNKNOWN(no_default_network)");
            n.put("validated_internet", "UNKNOWN(no_default_network)");
            n.put("vpn_transport", "UNKNOWN(no_default_network)");
            n.put("vpn_active_any", "UNKNOWN(no_default_network)");
            n.put("underlying_vpn", "UNKNOWN(no_default_network)");
            n.put("active_probes_allowed", false);
            n.put("active_probes_reason", "no_default_network");
            return n;
        }
        boolean wifiTransport = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
        boolean vpnTransport = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        boolean cellTransport = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
        boolean internet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
        boolean validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        n.putStrings("transports", transportNames(caps));
        n.put("wifi_transport", wifiTransport);
        n.put("vpn_transport", vpnTransport);
        n.put("cellular_transport", cellTransport);
        n.put("internet", internet);
        n.put("validated", validated);
        n.put("validated_internet", internet && validated);
        n.put("captive_portal", caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL));
        n.put("not_metered", caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED));
        try {
            n.put("metered", cm.isActiveNetworkMetered());
        } catch (RuntimeException e) {
            n.put("metered", unknown(e));
        }
        List<DiagJson> visible = new ArrayList<>();
        boolean vpnAnywhere = vpnTransport;
        try {
            Network[] all = cm.getAllNetworks();
            if (all != null) {
                int slot = 0;
                for (Network net : all) {
                    NetworkCapabilities c = cm.getNetworkCapabilities(net);
                    if (c == null) {
                        continue;
                    }
                    DiagJson v = new DiagJson();
                    v.put("slot", "visible-" + (slot++));
                    v.put("is_default", net.equals(active));
                    v.putStrings("transports", transportNames(c));
                    v.put("internet", c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET));
                    v.put("validated", c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
                    v.put("vpn", c.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
                    if (c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        vpnAnywhere = true;
                    }
                    visible.add(v);
                }
            }
            n.putArray("visible_networks", visible);
        } catch (RuntimeException e) {
            n.put("visible_networks_error", errorName(e));
        }
        n.put("vpn_active_any", vpnAnywhere);
        n.put("underlying_vpn", vpnTransport
                ? "UNKNOWN(public_android_api_exposes_no_VPN_underlying_network_info;see_visible_networks)"
                : "NOT_APPLICABLE(default_is_not_vpn)");
        String reason;
        boolean allowed;
        if (vpnTransport) {
            allowed = false;
            reason = "default_is_vpn_underlying_not_publicly_observable_no_cell_fallback";
        } else if (cellTransport) {
            allowed = false;
            reason = "default_involves_cellular_no_cell_fallback";
        } else if (!wifiTransport) {
            allowed = false;
            reason = "default_is_not_wifi";
        } else {
            allowed = true;
            reason = "ok_default_is_wifi_without_vpn_or_cellular";
        }
        n.put("active_probes_allowed", allowed);
        n.put("active_probes_reason", reason);
        return n;
    }

    // ------------------------------------------------------------------
    // Usage: own-UID counters + device-wide mobile counters
    // ------------------------------------------------------------------

    private static long[] readUsageCounters() {
        int uid = Process.myUid();
        long[] v = new long[6];
        try {
            v[0] = TrafficStats.getUidTxBytes(uid);
            v[1] = TrafficStats.getUidRxBytes(uid);
            v[2] = TrafficStats.getUidTxPackets(uid);
            v[3] = TrafficStats.getUidRxPackets(uid);
        } catch (RuntimeException e) {
            v[0] = -1;
            v[1] = -1;
            v[2] = -1;
            v[3] = -1;
        }
        try {
            v[4] = TrafficStats.getMobileTxBytes();
            v[5] = TrafficStats.getMobileRxBytes();
        } catch (RuntimeException e) {
            v[4] = -1;
            v[5] = -1;
        }
        return v;
    }

    private static void putCounter(DiagJson j, String key, long value) {
        if (value >= 0) {
            j.put(key, value);
        } else {
            j.put(key, "UNKNOWN(unsupported)");
        }
    }

    private static void putDelta(DiagJson j, String key, long after, long before) {
        if (after >= 0 && before >= 0) {
            j.put(key, after - before);
        } else {
            j.put(key, "UNKNOWN(unsupported)");
        }
    }

    private DiagJson snapshotUsage() {
        DiagJson u = new DiagJson();
        long[] cur = readUsageCounters();
        u.put("scope", "own_uid_all_interfaces_network_layer_not_per_socket;device_mobile_counters_are_device_wide_since_boot");
        putCounter(u, "uid_tx_bytes", cur[0]);
        putCounter(u, "uid_rx_bytes", cur[1]);
        putCounter(u, "uid_tx_packets", cur[2]);
        putCounter(u, "uid_rx_packets", cur[3]);
        putCounter(u, "device_mobile_tx_bytes", cur[4]);
        putCounter(u, "device_mobile_rx_bytes", cur[5]);
        boolean base = usageBaselineSet && usageBaseline != null;
        u.put("session_baseline_available", base);
        if (base) {
            putDelta(u, "uid_tx_bytes_delta_since_session", cur[0], usageBaseline[0]);
            putDelta(u, "uid_rx_bytes_delta_since_session", cur[1], usageBaseline[1]);
            putDelta(u, "uid_tx_packets_delta_since_session", cur[2], usageBaseline[2]);
            putDelta(u, "uid_rx_packets_delta_since_session", cur[3], usageBaseline[3]);
            putDelta(u, "device_mobile_tx_bytes_delta_since_session", cur[4], usageBaseline[4]);
            putDelta(u, "device_mobile_rx_bytes_delta_since_session", cur[5], usageBaseline[5]);
        } else {
            u.put("uid_tx_bytes_delta_since_session", "UNKNOWN(no_session_baseline)");
            u.put("uid_rx_bytes_delta_since_session", "UNKNOWN(no_session_baseline)");
            u.put("device_mobile_tx_bytes_delta_since_session", "UNKNOWN(no_session_baseline)");
            u.put("device_mobile_rx_bytes_delta_since_session", "UNKNOWN(no_session_baseline)");
        }
        u.put("mobile_only_app_usage", "UNKNOWN(public_TrafficStats_does_not_split_own_uid_counters_by_transport)");
        return u;
    }

    private DiagJson usageDeltaJson() {
        DiagJson u = new DiagJson();
        if (!usageBaselineSet || usageBaseline == null) {
            u.put("available", false);
            return u;
        }
        long[] cur = readUsageCounters();
        u.put("available", true);
        u.put("scope", "own_uid_all_interfaces;device_mobile_counters_are_device_wide_since_boot");
        putDelta(u, "uid_tx_bytes_delta", cur[0], usageBaseline[0]);
        putDelta(u, "uid_rx_bytes_delta", cur[1], usageBaseline[1]);
        putDelta(u, "uid_tx_packets_delta", cur[2], usageBaseline[2]);
        putDelta(u, "uid_rx_packets_delta", cur[3], usageBaseline[3]);
        putDelta(u, "device_mobile_tx_bytes_delta", cur[4], usageBaseline[4]);
        putDelta(u, "device_mobile_rx_bytes_delta", cur[5], usageBaseline[5]);
        return u;
    }

    // ------------------------------------------------------------------
    // Active network probe: DNS + TCP connect latency (explicit button)
    // ------------------------------------------------------------------

    private static final class DnsResult {
        final boolean ok;
        final double ms;
        final int addressCount;
        final String detail;

        DnsResult(boolean ok, double ms, int addressCount, String detail) {
            this.ok = ok;
            this.ms = ms;
            this.addressCount = addressCount;
            this.detail = detail;
        }
    }

    private void runNetworkProbe() {
        final String host = hostInput.getText().toString().trim();
        final int port = parsePort(portInput.getText().toString().trim());
        probeBtn.setEnabled(false);
        setProbeStatus("Probe running...");
        try {
            controlExec.execute(() -> {
                try {
                    executeNetworkProbe(host, port);
                } catch (Throwable t) {
                    DiagJson j = event("probe", "manual", "user_button");
                    j.put("step", "error");
                    j.put("error", errorName(t));
                    logger.write(j);
                    setProbeStatus("Probe error: " + errorName(t));
                } finally {
                    ui(() -> probeBtn.setEnabled(true));
                }
            });
        } catch (RuntimeException e) {
            ui(() -> probeBtn.setEnabled(true));
            setProbeStatus("Probe not started: " + errorName(e));
        }
    }

    private static int parsePort(String raw) {
        try {
            int port = Integer.parseInt(raw);
            return port >= 1 && port <= 65535 ? port : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static boolean validHostInput(String host) {
        return host != null && !host.isEmpty() && host.length() <= 253
                && host.matches("[A-Za-z0-9._-]+") && !host.startsWith("-") && !host.startsWith(".");
    }

    private void executeNetworkProbe(String host, int port) {
        String hostId = validHostInput(host) ? redact("tgt-", "host|" + host.toLowerCase(Locale.US)) : "INVALID_INPUT";
        DiagJson start = event("probe", "manual", "user_button");
        start.put("step", "start");
        start.put("target_id", hostId);
        if (port > 0) {
            start.put("port", port);
        } else {
            start.put("port", "INVALID");
        }
        start.put("scope", SCOPE_NOTE);
        logger.write(start);

        if (!validHostInput(host) || port <= 0) {
            DiagJson refused = event("probe", "manual", "user_button");
            refused.put("step", "refused");
            refused.put("reason", !validHostInput(host) ? "invalid_host_input" : "invalid_port");
            logger.write(refused);
            setProbeStatus("Probe refused: " + (!validHostInput(host) ? "invalid host" : "invalid port"));
            return;
        }

        NetGate gate = evaluateGate();
        if (!gate.allowed) {
            DiagJson refused = event("probe", "manual", "user_button");
            refused.put("step", "refused");
            refused.put("reason", gate.reason);
            refused.put("scope", SCOPE_NOTE);
            logger.write(refused);
            setProbeStatus("Probe refused: " + gate.reason + ". Nothing was sent.");
            return;
        }

        long[] before = readUsageCounters();
        Network network = gate.network;

        if (Build.VERSION.SDK_INT >= API_29) {
            DnsResult dns = dnsQuery29(network, host);
            DiagJson d = event("probe", "manual", "user_button");
            d.put("step", "dns");
            d.put("target_id", hostId);
            d.put("query_type", "A");
            d.put("flag", "FLAG_NO_CACHE_LOOKUP");
            d.put("scope", "app_default_network_verified_wifi_no_vpn_no_cellular");
            d.put("ok", dns.ok);
            d.put("query_ms", round2(dns.ms));
            d.put("address_count", dns.addressCount);
            d.put("detail", dns.detail);
            logger.write(d);
            setProbeStatus("DNS " + (dns.ok ? "ok" : "failed") + " in " + round2(dns.ms) + " ms (" + dns.addressCount + " addresses)");
        } else {
            DiagJson d = event("probe", "manual", "user_button");
            d.put("step", "dns");
            d.put("ok", "UNKNOWN(api_below_29)");
            logger.write(d);
        }

        double[] times = new double[TCP_CONNECT_ATTEMPTS];
        int successes = 0;
        for (int attempt = 1; attempt <= TCP_CONNECT_ATTEMPTS; attempt++) {
            Socket socket = new Socket();
            long t0 = System.nanoTime();
            boolean ok = false;
            String error = null;
            try {
                network.bindSocket(socket);
                socket.connect(new InetSocketAddress(host, port), TCP_CONNECT_TIMEOUT_MS);
                ok = true;
            } catch (IOException | RuntimeException e) {
                error = errorName(e);
            } finally {
                try {
                    socket.close();
                } catch (IOException ignored) {
                    // Nothing to do.
                }
            }
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            if (ok) {
                times[successes] = ms;
                successes++;
            }
            DiagJson t = event("probe", "manual", "user_button");
            t.put("step", "tcp_connect");
            t.put("attempt", attempt);
            t.put("target_id", hostId);
            t.put("port", port);
            t.put("ok", ok);
            t.put("connect_ms", round2(ms));
            if (error != null) {
                t.put("error", error);
            }
            t.put("payload_sent_bytes", 0);
            t.put("scope", "socket_bound_to_verified_default_wifi_network_no_cell_fallback_no_vpn_bypass");
            logger.write(t);
            if (ok) {
                setProbeStatus("TCP connect " + attempt + "/" + TCP_CONNECT_ATTEMPTS + " ok in " + round2(ms) + " ms");
            } else {
                setProbeStatus("TCP connect " + attempt + "/" + TCP_CONNECT_ATTEMPTS + " failed: " + error);
            }
        }

        double[] sorted = java.util.Arrays.copyOf(times, successes);
        java.util.Arrays.sort(sorted);
        DiagJson summary = event("probe", "manual", "user_button");
        summary.put("step", "summary");
        summary.put("target_id", hostId);
        summary.put("port", port);
        summary.put("attempts", TCP_CONNECT_ATTEMPTS);
        summary.put("successes", successes);
        summary.put("failures", TCP_CONNECT_ATTEMPTS - successes);
        if (successes > 0) {
            summary.put("connect_ms_min", round2(sorted[0]));
            summary.put("connect_ms_median", round2(sorted[successes / 2]));
            summary.put("connect_ms_max", round2(sorted[successes - 1]));
        } else {
            summary.put("connect_ms_min", "UNKNOWN(no_successful_connect)");
            summary.put("connect_ms_median", "UNKNOWN(no_successful_connect)");
            summary.put("connect_ms_max", "UNKNOWN(no_successful_connect)");
        }
        summary.put("latency_metric", "tcp_connect_handshake_only_no_payload_possibly_includes_name_resolution");
        summary.put("loss", "UNKNOWN(no_public_per_socket_tcp_loss_api;connect_failures_are_not_packet_loss)");
        summary.put("scope", SCOPE_NOTE);
        logger.write(summary);

        long[] after = readUsageCounters();
        DiagJson delta = event("probe", "manual", "user_button");
        delta.put("step", "usage_delta");
        delta.put("scope", "own_uid_all_interfaces;device_mobile_counters_are_device_wide_since_boot");
        putDelta(delta, "uid_tx_bytes_delta", after[0], before[0]);
        putDelta(delta, "uid_rx_bytes_delta", after[1], before[1]);
        putDelta(delta, "uid_tx_packets_delta", after[2], before[2]);
        putDelta(delta, "uid_rx_packets_delta", after[3], before[3]);
        putDelta(delta, "device_mobile_tx_bytes_delta", after[4], before[4]);
        putDelta(delta, "device_mobile_rx_bytes_delta", after[5], before[5]);
        logger.write(delta);

        setProbeStatus("Probe done: TCP " + successes + "/" + TCP_CONNECT_ATTEMPTS + " connects, loss UNKNOWN, see JSONL/logcat.");
    }

    @TargetApi(29)
    private DnsResult dnsQuery29(Network network, String host) {
        long t0 = System.nanoTime();
        CountDownLatch latch = new CountDownLatch(1);
        AtomicInteger count = new AtomicInteger(-1);
        AtomicReference<String> detail = new AtomicReference<>("no_callback");
        CancellationSignal cancel = new CancellationSignal();
        try {
            DnsResolver.getInstance().query(network, host, DnsResolver.TYPE_A, DnsResolver.FLAG_NO_CACHE_LOOKUP,
                    DIRECT_EXECUTOR, cancel, new DnsResolver.Callback<List<InetAddress>>() {
                        @Override
                        public void onAnswer(List<InetAddress> answer, int rcode) {
                            count.set(answer == null ? 0 : answer.size());
                            detail.set(rcode == 0 ? "NOERROR" : "rcode_" + rcode);
                            latch.countDown();
                        }

                        @Override
                        public void onError(DnsResolver.DnsException error) {
                            detail.set("dns_error_code_" + (error == null ? "null" : String.valueOf(error.code)));
                            latch.countDown();
                        }
                    });
            if (!latch.await(DNS_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                cancel.cancel();
                detail.set("timeout");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            detail.set("interrupted");
        } catch (RuntimeException e) {
            detail.set("exception_" + errorName(e));
        }
        double ms = (System.nanoTime() - t0) / 1_000_000.0;
        String d = detail.get();
        boolean ok = count.get() >= 0 && "NOERROR".equals(d);
        return new DnsResult(ok, ms, Math.max(count.get(), 0), d == null ? "UNKNOWN" : d);
    }

    // ------------------------------------------------------------------
    // Long-lived TCP control (explicit start/stop; no payload sent)
    // ------------------------------------------------------------------

    private static final class TcpControl {
        final int port;
        final String hostId;
        final long startElapsed;
        volatile Socket socket;
        volatile String state = "CONNECTING";
        volatile double connectMs = -1.0;
        volatile long closedElapsed = -1L;
        volatile long bytesRead;
        volatile String closeDetail = "NONE";

        TcpControl(int port, String hostId, long startElapsed) {
            this.port = port;
            this.hostId = hostId;
            this.startElapsed = startElapsed;
        }
    }

    private void startTcpControl() {
        final String host = hostInput.getText().toString().trim();
        final int port = parsePort(portInput.getText().toString().trim());
        if (!validHostInput(host) || port <= 0) {
            setControlStatus("TCP control not started: " + (!validHostInput(host) ? "invalid host" : "invalid port"));
            return;
        }
        final String hostId = redact("tgt-", "host|" + host.toLowerCase(Locale.US));
        synchronized (controlLock) {
            if (tcpControl != null) {
                setControlStatus("TCP control already tracked; stop it first.");
                return;
            }
        }
        try {
            controlExec.execute(() -> openTcpControl(host, port, hostId));
        } catch (RuntimeException e) {
            setControlStatus("TCP control not started: " + errorName(e));
        }
    }

    private void openTcpControl(String host, int port, String hostId) {
        NetGate gate = evaluateGate();
        if (!gate.allowed) {
            DiagJson j = event("tcp_control", "manual", "user_button");
            j.put("step", "refused");
            j.put("reason", gate.reason);
            logger.write(j);
            setControlStatus("TCP control refused: " + gate.reason + ". Nothing was sent.");
            return;
        }
        long now = SystemClock.elapsedRealtime();
        TcpControl c = new TcpControl(port, hostId, now);
        synchronized (controlLock) {
            if (tcpControl != null) {
                return;
            }
            tcpControl = c;
        }
        DiagJson opening = event("tcp_control", "manual", "user_button");
        opening.put("step", "opening");
        opening.put("target_id", hostId);
        opening.put("port", port);
        opening.put("scope", "socket_bound_to_verified_default_wifi_network_no_cell_fallback_no_vpn_bypass");
        opening.put("payload_sent_bytes", 0);
        logger.write(opening);
        Socket socket = new Socket();
        long t0 = System.nanoTime();
        try {
            gate.network.bindSocket(socket);
            socket.connect(new InetSocketAddress(host, port), TCP_CONNECT_TIMEOUT_MS);
            socket.setSoTimeout(0);
            socket.setTcpNoDelay(true);
        } catch (IOException | RuntimeException e) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Nothing to do.
            }
            c.state = "FAILED";
            c.closeDetail = errorName(e);
            c.closedElapsed = SystemClock.elapsedRealtime();
            synchronized (controlLock) {
                if (tcpControl == c) {
                    tcpControl = null;
                }
            }
            DiagJson failed = event("tcp_control", "manual", "user_button");
            failed.put("step", "open_failed");
            failed.put("target_id", hostId);
            failed.put("port", port);
            failed.put("error", errorName(e));
            logger.write(failed);
            setControlStatus("TCP control failed to open: " + errorName(e));
            return;
        }
        double connectMs = (System.nanoTime() - t0) / 1_000_000.0;
        c.socket = socket;
        c.connectMs = connectMs;
        c.state = "OPEN_ALIVE";
        boolean cancelled;
        synchronized (controlLock) {
            cancelled = tcpControl != c || "CLOSED_BY_LOCAL".equals(c.state);
        }
        if (cancelled) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Nothing to do.
            }
            return;
        }
        DiagJson opened = event("tcp_control", "manual", "user_button");
        opened.put("step", "opened");
        opened.put("ok", true);
        opened.put("target_id", hostId);
        opened.put("port", port);
        opened.put("connect_ms", round2(connectMs));
        opened.put("payload_sent_bytes", 0);
        opened.put("scope", "socket_bound_to_verified_default_wifi_network_at_connect_no_rebind_no_cell_fallback");
        opened.put("note", "no_application_bytes_sent;peer_idle_timeout_or_path_change_may_close_socket");
        logger.write(opened);
        setControlStatus("TCP control open (port " + port + ", connect " + round2(connectMs) + " ms). No payload sent.");
        ui(() -> {
            controlStartBtn.setEnabled(false);
            controlStopBtn.setEnabled(true);
        });
        Thread reader = new Thread(() -> readTcpControl(c, socket), "fastshare-wireless-diag-tcp-control");
        reader.setDaemon(true);
        reader.start();
    }

    private void readTcpControl(TcpControl c, Socket socket) {
        String reason = "EOF";
        long received = 0;
        try {
            InputStream in = socket.getInputStream();
            byte[] buffer = new byte[512];
            while (true) {
                int n = in.read(buffer);
                if (n < 0) {
                    break;
                }
                received += n;
                c.bytesRead = received;
            }
        } catch (IOException | RuntimeException e) {
            reason = errorName(e);
        }
        if ("CLOSED_BY_LOCAL".equals(c.state)) {
            return;
        }
        c.closedElapsed = SystemClock.elapsedRealtime();
        c.state = "EOF".equals(reason) ? "CLOSED_BY_PEER_EOF" : "CLOSED_BY_PEER_" + reason;
        c.closeDetail = reason;
        synchronized (controlLock) {
            if (tcpControl == c) {
                tcpControl = null;
            }
        }
        try {
            socket.close();
        } catch (IOException ignored) {
            // Nothing to do.
        }
        DiagJson j = event("tcp_control", "manual", "peer_or_path");
        j.put("step", "closed_by_peer_or_path");
        j.put("target_id", c.hostId);
        j.put("port", c.port);
        j.put("alive_ms", Math.max(0L, c.closedElapsed - c.startElapsed));
        j.put("reason", reason);
        j.put("bytes_received_discarded", received);
        logger.write(j);
        setControlStatus("TCP control closed remotely after " + Math.max(0L, c.closedElapsed - c.startElapsed)
                + " ms (" + reason + "). Not reconnected.");
        ui(() -> {
            controlStartBtn.setEnabled(true);
            controlStopBtn.setEnabled(false);
        });
    }

    private void stopTcpControl(String trigger) {
        TcpControl c;
        synchronized (controlLock) {
            c = tcpControl;
            tcpControl = null;
        }
        if (c == null) {
            if ("button".equals(trigger)) {
                setControlStatus("TCP control not active.");
            }
            return;
        }
        long now = SystemClock.elapsedRealtime();
        String prior = c.state;
        c.state = "CLOSED_BY_LOCAL";
        c.closedElapsed = now;
        Socket socket = c.socket;
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Nothing to do.
            }
        }
        DiagJson j = event("tcp_control", "manual", trigger);
        j.put("step", "closed_by_local");
        j.put("trigger", trigger);
        j.put("target_id", c.hostId);
        j.put("port", c.port);
        j.put("prior_state", prior);
        j.put("alive_ms", Math.max(0L, now - c.startElapsed));
        j.put("payload_sent_bytes", 0);
        logger.write(j);
        setControlStatus("TCP control closed locally (" + trigger + ").");
        ui(() -> {
            controlStartBtn.setEnabled(true);
            controlStopBtn.setEnabled(false);
        });
    }

    private DiagJson snapshotTcpControl(long nowElapsed) {
        DiagJson t = new DiagJson();
        TcpControl c;
        synchronized (controlLock) {
            c = tcpControl;
        }
        if (c == null) {
            t.put("tracked", false);
            return t;
        }
        t.put("tracked", true);
        t.put("state", c.state);
        t.put("port", c.port);
        if (c.connectMs >= 0) {
            t.put("connect_ms", round2(c.connectMs));
        } else {
            t.put("connect_ms", "UNKNOWN(not_connected)");
        }
        long end = c.closedElapsed > 0 ? c.closedElapsed : nowElapsed;
        t.put("alive_ms", Math.max(0L, end - c.startElapsed));
        t.put("payload_sent_bytes", 0);
        t.put("bytes_received_discarded", c.bytesRead);
        t.put("close_detail", c.closeDetail);
        t.put("scope", "socket_bound_to_verified_default_wifi_network_at_connect_no_rebind");
        return t;
    }

    // ------------------------------------------------------------------
    // TDLS: explicit request for a manually supplied same-STA peer
    // ------------------------------------------------------------------

    private static final class TrackedPeer {
        final InetAddress peer;
        final String peerId;
        volatile int state = TDLS_ENABLE_REQUESTED;
        volatile long enableToken;
        volatile long disableToken;
        volatile boolean enableCallbackReceived;
        volatile boolean disableCallbackReceived;

        TrackedPeer(InetAddress peer, String peerId) {
            this.peer = peer;
            this.peerId = peerId;
        }
    }

    private static final class TdlsCheck {
        final boolean ok;
        final String reason;
        final InetAddress peer;
        final String peerId;
        final String routeEvidence;
        final String enabledSessions;
        final String maxSessions;

        private TdlsCheck(boolean ok, String reason, InetAddress peer, String peerId, String routeEvidence,
                          String enabledSessions, String maxSessions) {
            this.ok = ok;
            this.reason = reason;
            this.peer = peer;
            this.peerId = peerId;
            this.routeEvidence = routeEvidence;
            this.enabledSessions = enabledSessions;
            this.maxSessions = maxSessions;
        }

        static TdlsCheck refuse(String reason) {
            return new TdlsCheck(false, reason, null, "UNVERIFIED", "NONE", "UNKNOWN", "UNKNOWN");
        }

        static TdlsCheck refuse(String reason, String peerId) {
            return new TdlsCheck(false, reason, null, peerId, "NONE", "UNKNOWN", "UNKNOWN");
        }

        static TdlsCheck ok(InetAddress peer, String peerId, String routeEvidence, String enabled, String max) {
            return new TdlsCheck(true, "ok", peer, peerId, routeEvidence, enabled, max);
        }
    }

    private static String tdlsStateName(int state) {
        switch (state) {
            case TDLS_ENABLE_REQUESTED:
                return "ENABLE_REQUESTED_AWAITING_CALLBACK";
            case TDLS_ENABLED:
                return "ENABLED_BY_THIS_ACTIVITY_CALLBACK_TRUE_PATH_UNVERIFIED";
            case TDLS_DISABLE_REQUESTED:
                return "DISABLE_REQUESTED_AWAITING_CALLBACK";
            case TDLS_DISABLE_FAILED:
                return "DISABLE_FAILED_RETRY_NEEDED";
            default:
                return "UNKNOWN_STATE_" + state;
        }
    }

    private void onRequestTdlsClicked() {
        final String rawIp = peerInput.getText().toString().trim();
        final boolean authorized = authCheck.isChecked();
        setTdlsStatus("Checking TDLS prerequisites...");
        try {
            controlExec.execute(() -> {
                final TdlsCheck check = validateTdlsEnable(rawIp, authorized);
                ui(() -> {
                    if (!check.ok) {
                        logTdlsRefused(check.reason, check.peerId);
                        setTdlsStatus("Refused: " + check.reason + ". Nothing was sent to WifiManager.");
                        return;
                    }
                    beginTdlsEnable(check);
                });
            });
        } catch (RuntimeException e) {
            logTdlsRefused("executor_unavailable", "UNVERIFIED");
            setTdlsStatus("Refused: executor unavailable.");
        }
    }

    private void logTdlsRefused(String reason, String peerId) {
        DiagJson j = event("tdls", "manual", "user_button");
        j.put("step", "request_refused");
        j.put("reason", reason);
        j.put("peer_id", peerId);
        j.put("sent_to_wifimanager", false);
        logger.write(j);
    }

    @TargetApi(34)
    private TdlsCheck validateTdlsEnable(String rawIp, boolean authorized) {
        if (!authorized) {
            return TdlsCheck.refuse("authorization_not_confirmed");
        }
        if (Build.VERSION.SDK_INT < API_34) {
            return TdlsCheck.refuse("api_below_34_callback_api_unavailable");
        }
        if (wifi == null || cm == null) {
            return TdlsCheck.refuse("service_unavailable");
        }
        byte[] octets = parseIpv4Literal(rawIp);
        if (octets == null) {
            return TdlsCheck.refuse("peer_ip_must_be_ipv4_literal");
        }
        String canonical = (octets[0] & 0xff) + "." + (octets[1] & 0xff) + "." + (octets[2] & 0xff) + "." + (octets[3] & 0xff);
        String peerId = redact("peer-", "peer|" + canonical);
        if (!isUnicastPeerCandidate(octets)) {
            return TdlsCheck.refuse("peer_ip_not_unicast_host_address", peerId);
        }
        InetAddress peer;
        try {
            peer = InetAddress.getByAddress(octets);
        } catch (UnknownHostException e) {
            return TdlsCheck.refuse("peer_ip_parse_failed", peerId);
        }
        if (Build.VERSION.SDK_INT >= API_37
                && checkSelfPermission(LOCAL_NETWORK_PERMISSION) != PackageManager.PERMISSION_GRANTED) {
            return TdlsCheck.refuse("local_network_permission_not_granted", peerId);
        }
        if (checkSelfPermission(CHANGE_WIFI_STATE_PERMISSION) != PackageManager.PERMISSION_GRANTED) {
            return TdlsCheck.refuse("change_wifi_state_permission_not_granted", peerId);
        }

        Network active;
        NetworkCapabilities activeCaps;
        try {
            active = cm.getActiveNetwork();
            activeCaps = active == null ? null : cm.getNetworkCapabilities(active);
        } catch (RuntimeException e) {
            return TdlsCheck.refuse("network_state_error_" + errorName(e), peerId);
        }
        if (active == null || activeCaps == null) {
            return TdlsCheck.refuse("no_default_network", peerId);
        }
        if (activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            return TdlsCheck.refuse("vpn_bypass_risk_default_network_is_vpn", peerId);
        }
        boolean anyVpn = false;
        try {
            Network[] all = cm.getAllNetworks();
            if (all != null) {
                for (Network net : all) {
                    NetworkCapabilities c = cm.getNetworkCapabilities(net);
                    if (c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        anyVpn = true;
                    }
                }
            }
        } catch (RuntimeException e) {
            return TdlsCheck.refuse("vpn_state_unknown_" + errorName(e), peerId);
        }
        if (anyVpn) {
            return TdlsCheck.refuse("vpn_bypass_risk_vpn_active", peerId);
        }
        if (activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
            return TdlsCheck.refuse("default_network_involves_cellular_no_cell_fallback", peerId);
        }
        if (!activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            return TdlsCheck.refuse("default_network_not_wifi_sta", peerId);
        }

        WifiInfo info;
        try {
            info = wifi.getConnectionInfo();
        } catch (RuntimeException e) {
            return TdlsCheck.refuse("wifi_info_error_" + errorName(e), peerId);
        }
        boolean associated;
        try {
            associated = info != null && info.getSupplicantState() == SupplicantState.COMPLETED;
        } catch (RuntimeException e) {
            return TdlsCheck.refuse("sta_state_error_" + errorName(e), peerId);
        }
        if (!associated) {
            return TdlsCheck.refuse("sta_not_associated", peerId);
        }

        LinkProperties lp;
        try {
            lp = cm.getLinkProperties(active);
        } catch (RuntimeException e) {
            return TdlsCheck.refuse("unseen_route_linkproperties_error_" + errorName(e), peerId);
        }
        if (lp == null) {
            return TdlsCheck.refuse("unseen_route_no_wifi_linkproperties", peerId);
        }
        List<RouteInfo> routes = lp.getRoutes();
        List<LinkAddress> linkAddresses = lp.getLinkAddresses();
        if (routes == null || routes.isEmpty()) {
            return TdlsCheck.refuse("unseen_route_no_routes_visible", peerId);
        }
        if (linkAddresses == null || linkAddresses.isEmpty()) {
            return TdlsCheck.refuse("unseen_route_no_wifi_link_address_visible", peerId);
        }
        boolean peerIsOwnAddress = false;
        int subnetPrefix = -1;
        for (LinkAddress la : linkAddresses) {
            InetAddress address = la.getAddress();
            if (!(address instanceof Inet4Address)) {
                continue;
            }
            if (address.equals(peer)) {
                peerIsOwnAddress = true;
            }
            int prefix = la.getPrefixLength();
            if (prefix > 0 && prefix <= 30 && ipv4PrefixContains(address, prefix, octets)) {
                subnetPrefix = Math.max(subnetPrefix, prefix);
            }
        }
        if (peerIsOwnAddress) {
            return TdlsCheck.refuse("peer_is_this_device_wifi_address", peerId);
        }
        if (subnetPrefix < 0) {
            return TdlsCheck.refuse("peer_not_in_wifi_sta_subnet", peerId);
        }
        int routePrefix = -1;
        for (RouteInfo route : routes) {
            if (route.getType() != RouteInfo.RTN_UNICAST || route.isDefaultRoute()) {
                continue;
            }
            IpPrefix destination = route.getDestination();
            if (destination == null) {
                continue;
            }
            InetAddress destAddress = destination.getAddress();
            if (!(destAddress instanceof Inet4Address)) {
                continue;
            }
            int prefix = destination.getPrefixLength();
            if (prefix <= 0 || prefix > 30) {
                continue;
            }
            if (destination.contains(peer) && ipv4PrefixContains(destAddress, prefix, octets)) {
                routePrefix = Math.max(routePrefix, prefix);
            }
        }
        if (routePrefix < 0) {
            return TdlsCheck.refuse("unseen_route_peer_not_on_wifi_sta_onlink_route", peerId);
        }

        Boolean supported;
        try {
            supported = wifi.isTdlsSupported();
        } catch (RuntimeException e) {
            return TdlsCheck.refuse("tdls_support_unknown_" + errorName(e), peerId);
        }
        if (!Boolean.TRUE.equals(supported)) {
            return TdlsCheck.refuse("tdls_not_supported", peerId);
        }
        String available = tdlsCurrentlyAvailable34();
        if (!"true".equals(available)) {
            return TdlsCheck.refuse("tdls_operation_not_currently_available(" + available + ")", peerId);
        }
        String enabledStr = tdlsEnabledSessions34();
        int enabled = parseIntOrMinus1(enabledStr);
        if (enabled < 0) {
            return TdlsCheck.refuse("tdls_enabled_session_count_unknown(" + enabledStr + ")", peerId);
        }
        String maxStr = tdlsMaxSessions34();
        boolean maxKnown = maxStr.matches("\\d+");
        int max = maxKnown ? parseIntOrMinus1(maxStr) : -1;
        if (maxKnown && enabled >= max) {
            return TdlsCheck.refuse("tdls_max_concurrent_sessions_reached(enabled=" + enabled + ",max=" + max + ")", peerId);
        }
        String routeEvidence = "onlink_ipv4_wifi_route_prefix_" + routePrefix
                + "_same_subnet_prefix_" + subnetPrefix
                + "_no_vpn_default_is_wifi_sta";
        return TdlsCheck.ok(peer, peerId, routeEvidence, enabledStr, maxStr);
    }

    @TargetApi(34)
    private void beginTdlsEnable(TdlsCheck check) {
        if (Build.VERSION.SDK_INT < API_34 || wifi == null) {
            return;
        }
        if (!foreground || !uiAlive.get()) {
            logTdlsRefused("activity_not_foreground", check.peerId);
            setTdlsStatus("Refused: activity is not in the foreground. Nothing was sent.");
            return;
        }
        if (trackedRef.get() != null) {
            logTdlsRefused("previous_tdls_peer_not_cleaned_up", check.peerId);
            setTdlsStatus("Refused: disable the tracked peer first. Nothing was sent.");
            return;
        }
        TrackedPeer tp = new TrackedPeer(check.peer, check.peerId);
        tp.enableToken = ++tdlsOpSeq;
        tp.state = TDLS_ENABLE_REQUESTED;
        cleanupWanted = false;
        trackedRef.set(tp);
        DiagJson j = event("tdls", "manual", "user_button");
        j.put("step", "enable_request");
        j.put("peer_id", check.peerId);
        j.put("authorization", "user_confirmed_authorized_same_sta_peer_on_this_network");
        j.put("route_evidence", check.routeEvidence);
        j.put("vpn_active", false);
        j.put("enabled_sessions_before", check.enabledSessions);
        j.put("max_concurrent_sessions", check.maxSessions);
        j.put("api", "WifiManager.setTdlsEnabled(InetAddress,true,Executor,Consumer)");
        j.put("path_verified", false);
        j.put("evidence_note", TDLS_EVIDENCE_NOTE);
        logger.write(j);
        try {
            wifi.setTdlsEnabled(check.peer, true, mainExecutor, result -> onTdlsEnableCallback(tp, tp.enableToken, result));
            setTdlsStatus("Enable requested for " + check.peerId + "; awaiting framework callback. Callback does not prove a TDLS data path.");
        } catch (RuntimeException e) {
            trackedRef.compareAndSet(tp, null);
            DiagJson err = event("tdls", "manual", "user_button");
            err.put("step", "enable_call_error");
            err.put("peer_id", check.peerId);
            err.put("error", errorName(e));
            logger.write(err);
            setTdlsStatus("Enable call failed: " + errorName(e) + ". No peer tracked.");
        }
    }

    @TargetApi(34)
    private void dispatchTdlsDisable(TrackedPeer tp, String trigger) {
        if (Build.VERSION.SDK_INT < API_34 || wifi == null) {
            return;
        }
        tp.state = TDLS_DISABLE_REQUESTED;
        tp.disableCallbackReceived = false;
        tp.disableToken = ++tdlsOpSeq;
        final long token = tp.disableToken;
        DiagJson j = event("tdls", "manual", trigger);
        j.put("step", "disable_request");
        j.put("peer_id", tp.peerId);
        j.put("trigger", trigger);
        j.put("api", "WifiManager.setTdlsEnabled(InetAddress,false,Executor,Consumer)");
        j.put("path_verified", false);
        j.put("evidence_note", TDLS_EVIDENCE_NOTE);
        logger.write(j);
        try {
            wifi.setTdlsEnabled(tp.peer, false, mainExecutor, result -> onTdlsDisableCallback(tp, token, result));
            setTdlsStatus("Disable requested for " + tp.peerId + " (" + trigger + "); awaiting framework callback.");
        } catch (RuntimeException e) {
            tp.state = TDLS_DISABLE_FAILED;
            DiagJson err = event("tdls", "manual", trigger);
            err.put("step", "disable_call_error");
            err.put("peer_id", tp.peerId);
            err.put("error", errorName(e));
            logger.write(err);
            setTdlsStatus("Disable call failed: " + errorName(e) + ". Tap \"Disable tracked peer\" to retry.");
        }
    }

    private void onTdlsEnableCallback(TrackedPeer tp, long token, Boolean result) {
        if (tp.enableToken != token) {
            return;
        }
        boolean ok = Boolean.TRUE.equals(result);
        tp.enableCallbackReceived = true;
        DiagJson j = event("tdls", "manual", "framework_callback");
        j.put("step", "enable_callback");
        j.put("peer_id", tp.peerId);
        j.put("callback_result", ok);
        j.put("callback_null", result == null);
        j.put("path_verified", false);
        j.put("evidence_note", TDLS_EVIDENCE_NOTE);
        logger.write(j);

        TrackedPeer tracked = trackedRef.get();
        if (tracked != tp) {
            // Cleanup already completed or untracked before this callback arrived.
            if (ok) {
                trackedRef.compareAndSet(null, tp);
                dispatchTdlsDisable(tp, "late_enable_callback_true_cleanup");
            }
            sampleSoon("tdls_enable_callback");
            return;
        }
        if (tp.state == TDLS_ENABLE_REQUESTED) {
            if (!ok) {
                trackedRef.compareAndSet(tp, null);
                setTdlsStatus("Enable callback: false for " + tp.peerId + " (framework rejected; no peer tracked). Path unverified.");
            } else {
                tp.state = TDLS_ENABLED;
                setTdlsStatus("Enable callback: true for " + tp.peerId + " (framework accepted request; path UNVERIFIED).");
                if (cleanupWanted || !foreground) {
                    dispatchTdlsDisable(tp, "cleanup_after_enable_callback");
                }
            }
        } else if (tp.state == TDLS_DISABLE_REQUESTED) {
            if (tp.disableCallbackReceived) {
                if (ok) {
                    // Enable landed after the disable callback: issue a matching disable again.
                    dispatchTdlsDisable(tp, "enable_callback_true_after_disable_callback");
                } else {
                    trackedRef.compareAndSet(tp, null);
                    setTdlsStatus("Enable callback: false after cleanup; no peer tracked.");
                }
            }
            // Otherwise a disable request is in flight and was issued after the enable request.
        } else if (tp.state == TDLS_DISABLE_FAILED) {
            if (ok) {
                setTdlsStatus("Enable callback: true for " + tp.peerId + " but cleanup failed; tap \"Disable tracked peer\" to retry.");
            } else {
                trackedRef.compareAndSet(tp, null);
            }
        }
        sampleSoon("tdls_enable_callback");
    }

    private void onTdlsDisableCallback(TrackedPeer tp, long token, Boolean result) {
        if (tp.disableToken != token) {
            return;
        }
        boolean ok = Boolean.TRUE.equals(result);
        tp.disableCallbackReceived = true;
        DiagJson j = event("tdls", "manual", "framework_callback");
        j.put("step", "disable_callback");
        j.put("peer_id", tp.peerId);
        j.put("callback_result", ok);
        j.put("callback_null", result == null);
        j.put("path_verified", false);
        j.put("evidence_note", TDLS_EVIDENCE_NOTE);
        logger.write(j);

        if (trackedRef.get() != tp) {
            return;
        }
        if (!tp.enableCallbackReceived) {
            if (ok) {
                setTdlsStatus("Disable callback: true for " + tp.peerId + "; waiting for enable callback before untracking.");
            } else {
                tp.state = TDLS_DISABLE_FAILED;
                setTdlsStatus("Disable callback: false for " + tp.peerId + "; tap \"Disable tracked peer\" to retry.");
            }
            return;
        }
        if (ok) {
            trackedRef.compareAndSet(tp, null);
            cleanupWanted = false;
            setTdlsStatus("Cleanup callback: true for " + tp.peerId + " (framework reports teardown; no data-path proof). No peer tracked.");
        } else {
            tp.state = TDLS_DISABLE_FAILED;
            setTdlsStatus("Cleanup callback: false for " + tp.peerId + "; tap \"Disable tracked peer\" to retry.");
        }
        sampleSoon("tdls_disable_callback");
    }

    private void requestTdlsCleanup(String trigger) {
        TrackedPeer tp = trackedRef.get();
        if (tp == null) {
            if ("button".equals(trigger)) {
                DiagJson j = event("tdls", "manual", trigger);
                j.put("step", "cleanup_noop");
                j.put("reason", "no_peer_tracked_by_this_activity");
                logger.write(j);
                setTdlsStatus("No peer tracked by this activity; nothing to disable.");
            }
            return;
        }
        cleanupWanted = true;
        if (tp.state == TDLS_DISABLE_REQUESTED) {
            return;
        }
        if (Build.VERSION.SDK_INT >= API_34) {
            dispatchTdlsDisable(tp, trigger);
        }
    }

    // ------------------------------------------------------------------
    // Static helpers
    // ------------------------------------------------------------------

    private static byte[] parseIpv4Literal(String raw) {
        if (raw == null) {
            return null;
        }
        String[] parts = raw.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3) {
                return null;
            }
            for (int k = 0; k < p.length(); k++) {
                char c = p.charAt(k);
                if (c < '0' || c > '9') {
                    return null;
                }
            }
            if (p.length() > 1 && p.charAt(0) == '0') {
                return null;
            }
            int value = Integer.parseInt(p);
            if (value > 255) {
                return null;
            }
            out[i] = (byte) value;
        }
        return out;
    }

    private static boolean isUnicastPeerCandidate(byte[] o) {
        int a = o[0] & 0xff;
        int b = o[1] & 0xff;
        if (a == 0 || a == 127 || a >= 224) {
            return false; // this-network, loopback, multicast, reserved/broadcast
        }
        if (a == 169 && b == 254) {
            return false; // link-local
        }
        return true;
    }

    private static boolean ipv4PrefixContains(InetAddress network, int prefixLength, byte[] target) {
        byte[] n = network.getAddress();
        if (n.length != 4 || target.length != 4) {
            return false;
        }
        int full = prefixLength / 8;
        int rem = prefixLength % 8;
        for (int i = 0; i < full && i < 4; i++) {
            if (n[i] != target[i]) {
                return false;
            }
        }
        if (rem > 0 && full < 4) {
            int mask = (0xff << (8 - rem)) & 0xff;
            if ((n[full] & mask) != (target[full] & mask)) {
                return false;
            }
        }
        return true;
    }

    private static int parseIntOrMinus1(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static String bandName(int frequencyMhz) {
        if (frequencyMhz >= 2400 && frequencyMhz <= 2500) {
            return "2.4ghz";
        }
        if (frequencyMhz >= 4900 && frequencyMhz <= 5925) {
            return "5ghz";
        }
        if (frequencyMhz > 5925 && frequencyMhz <= 7125) {
            return "6ghz";
        }
        if (frequencyMhz >= 57000 && frequencyMhz <= 71000) {
            return "60ghz";
        }
        return "UNKNOWN(value=" + frequencyMhz + ")";
    }

    private static String wifiStandardName(int standard) {
        switch (standard) {
            case ScanResult.WIFI_STANDARD_LEGACY:
                return "11legacy";
            case ScanResult.WIFI_STANDARD_11N:
                return "11n";
            case ScanResult.WIFI_STANDARD_11AC:
                return "11ac";
            case ScanResult.WIFI_STANDARD_11AX:
                return "11ax";
            case ScanResult.WIFI_STANDARD_11AD:
                return "11ad";
            case ScanResult.WIFI_STANDARD_11BE:
                return "11be";
            default:
                return "UNKNOWN(value=" + standard + ")";
        }
    }

    private static String wifiStateName(int state) {
        switch (state) {
            case WifiManager.WIFI_STATE_DISABLED:
                return "DISABLED";
            case WifiManager.WIFI_STATE_DISABLING:
                return "DISABLING";
            case WifiManager.WIFI_STATE_ENABLED:
                return "ENABLED";
            case WifiManager.WIFI_STATE_ENABLING:
                return "ENABLING";
            case WifiManager.WIFI_STATE_UNKNOWN:
                return "UNKNOWN";
            default:
                return "UNKNOWN(value=" + state + ")";
        }
    }

    private static String thermalName(int status) {
        switch (status) {
            case PowerManager.THERMAL_STATUS_NONE:
                return "NONE";
            case PowerManager.THERMAL_STATUS_LIGHT:
                return "LIGHT";
            case PowerManager.THERMAL_STATUS_MODERATE:
                return "MODERATE";
            case PowerManager.THERMAL_STATUS_SEVERE:
                return "SEVERE";
            case PowerManager.THERMAL_STATUS_CRITICAL:
                return "CRITICAL";
            case PowerManager.THERMAL_STATUS_EMERGENCY:
                return "EMERGENCY";
            case PowerManager.THERMAL_STATUS_SHUTDOWN:
                return "SHUTDOWN";
            default:
                return "UNKNOWN(value=" + status + ")";
        }
    }

    private static String callBoolean(BooleanSupplier call) {
        try {
            return String.valueOf(call.getAsBoolean());
        } catch (RuntimeException e) {
            return unknown(e);
        }
    }

    private String feature(String name) {
        try {
            return String.valueOf(getPackageManager().hasSystemFeature(name));
        } catch (RuntimeException e) {
            return unknown(e);
        }
    }

    private static String unknown(Throwable t) {
        return "UNKNOWN(" + errorName(t) + ")";
    }

    private static String errorName(Throwable t) {
        if (t instanceof SecurityException) {
            return "security_exception";
        }
        if (t instanceof UnsupportedOperationException) {
            return "unsupported";
        }
        if (t instanceof InterruptedException) {
            return "interrupted";
        }
        return t.getClass().getSimpleName();
    }

    private void logInternalError(String where, Throwable t) {
        try {
            DiagJson j = event("internal_error", null, where);
            j.put("error", errorName(t));
            logger.write(j);
        } catch (RuntimeException ignored) {
            // Best effort.
        }
    }

    private static double round2(double value) {
        return Math.round(value * 100.0) / 100.0;
    }

    private interface AsyncQuery<T> {
        void start(Consumer<T> callback);
    }

    private static <T> String awaitAsync(AsyncQuery<T> query, Function<T, String> format) {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<T> result = new AtomicReference<>();
        try {
            query.start(value -> {
                result.set(value);
                latch.countDown();
            });
        } catch (RuntimeException e) {
            return unknown(e);
        }
        try {
            if (!latch.await(ASYNC_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                return "UNKNOWN(timeout)";
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "UNKNOWN(interrupted)";
        }
        T value = result.get();
        return value == null ? "UNKNOWN(null_callback)" : format.apply(value);
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static String randomHex(int byteCount) {
        byte[] bytes = randomBytes(byteCount);
        StringBuilder sb = new StringBuilder(byteCount * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static String isoUtc(long wallMs) {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return fmt.format(new Date(wallMs));
    }

    private static String compactUtc() {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US);
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return fmt.format(new Date());
    }

    // ------------------------------------------------------------------
    // JSON line writer (private file + dedicated logcat tag)
    // ------------------------------------------------------------------

    private static final class DiagLog {
        private static final int LOGCAT_CHUNK = 3500;
        private final File file;
        private final String fileName;
        private final String fileError;
        private String lastFileError;
        private int totalLines;
        private int fileLines;

        DiagLog(File dir, String sessionId) {
            this.fileName = "diag-" + compactUtc() + "-" + sessionId + ".jsonl";
            File created = null;
            String err = null;
            try {
                if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory()) {
                    throw new IOException("mkdirs_failed");
                }
                File f = new File(dir, fileName);
                if (!f.exists() && !f.createNewFile()) {
                    throw new IOException("create_failed");
                }
                created = f;
            } catch (IOException | RuntimeException e) {
                err = e.getClass().getSimpleName();
            }
            this.file = created;
            this.fileError = err;
        }

        synchronized void write(DiagJson json) {
            String line = json.done();
            totalLines++;
            Log.i(TAG, "WXD " + line.substring(0, Math.min(line.length(), LOGCAT_CHUNK)));
            for (int off = LOGCAT_CHUNK; off < line.length(); off += LOGCAT_CHUNK) {
                Log.i(TAG, "WXD# " + line.substring(off, Math.min(line.length(), off + LOGCAT_CHUNK)));
            }
            if (file != null) {
                try (FileOutputStream out = new FileOutputStream(file, true)) {
                    out.write(line.getBytes(StandardCharsets.UTF_8));
                    out.write('\n');
                    fileLines++;
                } catch (IOException | RuntimeException e) {
                    lastFileError = e.getClass().getSimpleName();
                }
            }
        }

        synchronized int lines() {
            return totalLines;
        }

        synchronized int fileLines() {
            return fileLines;
        }

        boolean fileOk() {
            return file != null;
        }

        String fileError() {
            return fileError != null ? fileError : lastFileError;
        }

        String fileName() {
            return fileName;
        }

        String path() {
            return file != null ? file.getAbsolutePath() : "UNKNOWN(file_not_created:" + fileError + ")";
        }
    }
}
