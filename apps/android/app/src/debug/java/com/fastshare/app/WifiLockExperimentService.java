package com.fastshare.app;

import android.app.ActivityManager;
import android.app.KeyguardManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.os.Process;
import android.os.SystemClock;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Debug-only, bounded, lock-only foreground window for the v0.4 Wi-Fi lock
 * experiments (E1-E5).
 *
 * <p>Owns the experiment lifetime: a {@code connectedDevice} foreground
 * service, the Wi-Fi lock selected by the validated request policy
 * (none / low-latency / current), and a PARTIAL CPU wake lock with a hard
 * timeout. It never sends data, never binds the process to a network, never
 * changes Wi-Fi/VPN/route/screen settings, and never calls
 * {@link NativeBridge#send}: the JNI sender has no local-IP route guard, so
 * this diagnostic is intentionally restricted to a fixed-duration lock window
 * around an independently guarded LAN benchmark.
 *
 * <p>Both the start and end {@link RouteGuard} checks open a UDP socket, which
 * Android forbids on the main thread, so they run on one dedicated worker
 * thread and post results back to the main looper. Tokens discard stale
 * callbacks after cancellation or destruction. A start-check refusal never
 * acquires a lock; an end check is bounded by a watchdog that still releases
 * every lock and writes the report.
 *
 * <p>Only the debug source set and debug manifest contain this class.
 */
public final class WifiLockExperimentService extends Service {
    static final String TAG = "FastShareLockExp";
    static final String ACTION_START = "com.fastshare.app.action.LOCK_EXPERIMENT_START";
    static final String ACTION_CANCEL = "com.fastshare.app.action.LOCK_EXPERIMENT_CANCEL";
    static final String EXTRA_CONFIG = "config";
    static final String CHANNEL_ID = "fastshare-lock-experiment";
    static final int NOTIFICATION_ID = 7;
    static final long CPU_TIMEOUT_MARGIN_MS = 5000L;
    static final long END_ROUTE_TIMEOUT_MS = 3000L;

    // In-process state shared with WifiLockExperimentActivity (same process).
    static volatile boolean activityResumed;
    private static volatile boolean runInProgress;
    private static volatile boolean windowDone;
    private static volatile String lastReportPath;
    private static volatile String lastStatus = "idle";
    private static volatile long windowStartElapsedMs = -1L;

    /** True while a route check, running window, or window teardown is active. */
    static boolean isWindowActive() {
        return runInProgress;
    }

    static boolean isWindowDone() {
        return windowDone;
    }

    static String lastReportPath() {
        return lastReportPath;
    }

    static String lastStatus() {
        return lastStatus;
    }

    static long windowStartElapsedMs() {
        return windowStartElapsedMs;
    }

    /** Clears the previous run's completion state before a new window starts. */
    static void resetForNewWindow() {
        if (!runInProgress) {
            windowDone = false;
            lastReportPath = null;
            lastStatus = "idle";
            windowStartElapsedMs = -1L;
        }
    }

    private final Handler handler = new Handler(Looper.getMainLooper());

    private ExecutorService routeExecutor;
    /** Main-thread confined; bumped to invalidate posted or delayed results. */
    private int routeGeneration;
    private boolean startCheckPending;
    private boolean finishing;
    private String finishStatus;
    private String finishReason;

    private WifiManager wifiManager;
    private PowerManager powerManager;
    private KeyguardManager keyguardManager;

    private LockExperimentConfig config;
    private LockExperimentReport.Data data;
    private WifiManager.WifiLock wifiLock;
    private PowerManager.WakeLock cpuLock;
    private boolean foregroundStarted;
    private int samplesTaken;

    private final Runnable sampleTask = new Runnable() {
        @Override
        public void run() {
            if (!windowActive || finishing || config == null || data == null) {
                return;
            }
            // Wall-clock backstop in case the CPU wake lock was refused and the
            // device slept through the uptime-based end deadline.
            if (SystemClock.elapsedRealtime() - data.startElapsedRealtimeMs
                    >= config.durationSeconds * 1000L) {
                finishWindow("completed", null);
                return;
            }
            recordSample();
            handler.postDelayed(this, config.sampleIntervalSeconds * 1000L);
        }
    };

    private final Runnable endTask = new Runnable() {
        @Override
        public void run() {
            finishWindow("completed", null);
        }
    };

    private final Runnable endRouteWatchdog = new Runnable() {
        @Override
        public void run() {
            if (!finishing || !windowActive || config == null) {
                return;
            }
            routeGeneration++;
            finishing = false;
            RouteGuard.Result timeout = new RouteGuard.Result(false, "error",
                    config.expectedLocalIp, config.peerIp, config.peerPort, null, "timeout");
            completeWindow(finishStatus, finishReason, timeout);
        }
    };

    private boolean windowActive;

    @Override
    public void onCreate() {
        super.onCreate();
        wifiManager = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
        powerManager = (PowerManager) getSystemService(POWER_SERVICE);
        keyguardManager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        routeExecutor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "fastshare-lock-exp-route");
            thread.setDaemon(true);
            return thread;
        });
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        // Always satisfy the startForegroundService() contract promptly.
        if (!foregroundStarted) {
            startForegroundNotification("preparing");
        }
        String action = intent == null ? null : intent.getAction();
        if (ACTION_CANCEL.equals(action)) {
            if (windowActive) {
                finishWindow("cancelled", "activity_destroyed");
            } else if (startCheckPending) {
                cancelPendingStart("activity_destroyed");
            } else {
                stopForegroundCompat();
                stopSelf(startId);
            }
            return START_NOT_STICKY;
        }
        if (!ACTION_START.equals(action)) {
            stopForegroundCompat();
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        if (windowActive || startCheckPending) {
            // Duplicate start while a check or window is active: ignore.
            return START_NOT_STICKY;
        }

        File expected = new File(LockExperimentFiles.dir(getFilesDir()), LockExperimentFiles.ACTIVE);
        LockExperimentConfig loaded = null;
        String failure = null;
        try {
            String path = intent.getStringExtra(EXTRA_CONFIG);
            File configFile = new File(path == null ? "" : path);
            if (!expected.getCanonicalPath().equals(configFile.getCanonicalPath())) {
                throw new IllegalArgumentException("bad_config_path");
            }
            loaded = LockExperimentConfig.parse(
                    LockExperimentFiles.readSmallText(configFile, LockExperimentConfig.MAX_CONFIG_BYTES));
        } catch (IllegalArgumentException error) {
            failure = error.getMessage();
        } catch (Throwable error) {
            failure = "config_unreadable:" + error.getClass().getSimpleName();
        }
        expected.delete();
        if (loaded == null) {
            refuseAndStop(failure == null ? "bad_config" : failure);
            return START_NOT_STICKY;
        }
        startWindow(loaded);
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    /**
     * Begins the off-main start route check. No lock or policy override is
     * installed until the worker reports a matching OS-selected source IP.
     */
    private void startWindow(LockExperimentConfig loaded) {
        config = loaded;
        data = newData(loaded);
        samplesTaken = 0;
        windowDone = false;
        lastReportPath = null;
        lastStatus = "route_check";
        windowStartElapsedMs = -1L;
        runInProgress = true;
        startCheckPending = true;
        finishing = false;
        updateNotification(loaded, loaded.durationSeconds);
        final int token = ++routeGeneration;
        Log.i(TAG, "route_check_start experiment=" + loaded.experiment);
        submitRouteCheck(loaded, token, true);
    }

    /** Runs a route check on the dedicated worker and posts its result to main. */
    private void submitRouteCheck(LockExperimentConfig request, int token, boolean start) {
        Runnable task = () -> {
            RouteGuard.Result result;
            try {
                result = RouteGuard.check(request);
            } catch (Throwable error) {
                result = routeFailure(request, error);
            }
            final RouteGuard.Result checked = result;
            handler.post(() -> {
                if (start) {
                    handleStartRouteResult(token, checked);
                } else {
                    handleEndRouteResult(token, checked);
                }
            });
        };
        try {
            routeExecutor.execute(task);
        } catch (RuntimeException rejected) {
            // Fail closed if the worker cannot accept the task.
            RouteGuard.Result result = routeFailure(request, rejected);
            if (start) {
                handleStartRouteResult(token, result);
            } else {
                handleEndRouteResult(token, result);
            }
        }
    }

    private static RouteGuard.Result routeFailure(LockExperimentConfig request, Throwable error) {
        return new RouteGuard.Result(false, "error", request.expectedLocalIp, request.peerIp,
                request.peerPort, null, error.getClass().getSimpleName());
    }

    private void handleStartRouteResult(int token, RouteGuard.Result route) {
        if (!startCheckPending || token != routeGeneration || config == null || data == null) {
            return;
        }
        startCheckPending = false;
        data.routeStart = route;
        if (!route.ok) {
            refuseAndStop("mismatch".equals(route.status) ? "route_mismatch" : "route_check_error");
            return;
        }
        beginWindow(route);
    }

    private void beginWindow(RouteGuard.Result route) {
        LockExperimentConfig loaded = config;
        LockExperimentReport.Data d = data;
        d.routeStart = route;
        samplesTaken = 0;
        windowActive = true;
        finishing = false;
        startCheckPending = false;
        windowDone = false;
        lastReportPath = null;
        lastStatus = "running";
        d.status = "error";
        d.reason = "service_destroyed";
        d.startWallMs = System.currentTimeMillis();
        d.startElapsedRealtimeMs = SystemClock.elapsedRealtime();
        windowStartElapsedMs = d.startElapsedRealtimeMs;
        d.serviceStartedForeground = foregroundStarted;
        WifiLockPolicy.setExperimentOverride(loaded.policy);
        acquireLocks();
        d.start = observe(0L);
        d.samples.add(d.start);
        samplesTaken = 1;
        if (!d.start.activityResumed) {
            d.everBackground = true;
        }
        updateNotification(loaded, loaded.durationSeconds);
        handler.postDelayed(sampleTask, loaded.sampleIntervalSeconds * 1000L);
        handler.postDelayed(endTask, loaded.durationSeconds * 1000L);
        Log.i(TAG, "window_start experiment=" + loaded.experiment
                + " policy=" + loaded.policy.configName()
                + " duration_s=" + loaded.durationSeconds);
    }

    /** Cancels a pending start route check without ever acquiring a lock. */
    private void cancelPendingStart(String reason) {
        if (!startCheckPending) {
            stopForegroundCompat();
            stopSelf();
            return;
        }
        startCheckPending = false;
        routeGeneration++;
        LockExperimentReport.Data d = data;
        WifiLockPolicy.setExperimentOverride(null);
        releaseLocks();
        if (d == null) {
            runInProgress = false;
            stopForegroundCompat();
            stopSelf();
            return;
        }
        d.status = "cancelled";
        d.reason = reason;
        long nowWall = System.currentTimeMillis();
        long nowElapsed = SystemClock.elapsedRealtime();
        if (d.startWallMs <= 0) {
            d.startWallMs = nowWall;
            d.startElapsedRealtimeMs = nowElapsed;
        }
        d.endWallMs = nowWall;
        d.endElapsedRealtimeMs = nowElapsed;
        File report = writeReportAndStop(d);
        Log.i(TAG, "window_cancelled_before_start reason=" + reason
                + " report=" + (report == null ? "write_failed" : report.getName()));
    }

    private LockExperimentReport.Data newData(LockExperimentConfig loaded) {
        LockExperimentReport.Data d = new LockExperimentReport.Data();
        d.experiment = loaded.experiment;
        d.status = "error";
        d.reason = "not_started";
        d.haveConfig = true;
        d.policyName = loaded.policy.configName();
        d.resolvedWifiMode = loaded.policy.resolveMode(Build.VERSION.SDK_INT);
        d.durationS = loaded.durationSeconds;
        d.sampleIntervalS = loaded.sampleIntervalSeconds;
        d.subnetPrefix = loaded.subnetPrefix;
        d.expectedLocalIp = loaded.expectedLocalIp;
        d.peerIp = loaded.peerIp;
        d.peerPort = loaded.peerPort;
        d.peerPinConfigured = true;
        d.fixtureFile = loaded.fixtureFile;
        d.fixtureBytes = loaded.fixtureBytes;
        d.fixtureSha256Verified = loaded.fixtureSha256 == null ? null : Boolean.TRUE;
        d.cpuRequested = true;
        d.cpuTimeoutMs = loaded.durationSeconds * 1000L + CPU_TIMEOUT_MARGIN_MS;
        fillDevice(d);
        return d;
    }

    private static void fillDevice(LockExperimentReport.Data d) {
        d.sdkInt = Build.VERSION.SDK_INT;
        d.model = Build.MODEL == null ? "UNKNOWN" : Build.MODEL;
        d.debuggable = true;
        d.cores = Runtime.getRuntime().availableProcessors();
    }

    private void acquireLocks() {
        LockExperimentReport.Data d = data;
        if (config.policy == WifiLockPolicy.NONE) {
            d.wifiRequested = false;
        } else {
            d.wifiRequested = true;
            try {
                if (wifiManager == null) {
                    d.wifiError = "wifi_service_null";
                } else {
                    wifiLock = wifiManager.createWifiLock(d.resolvedWifiMode,
                            "fastshare-lock-exp:" + config.experiment);
                    wifiLock.setReferenceCounted(false);
                    d.wifiAcquireCalled = true;
                    wifiLock.acquire();
                    d.wifiHeldAtStart = wifiLock.isHeld();
                }
            } catch (Throwable error) {
                d.wifiError = error.getClass().getSimpleName();
                if (wifiLock != null) {
                    try {
                        if (wifiLock.isHeld()) {
                            wifiLock.release();
                        }
                    } catch (RuntimeException ignored) {
                        // Best effort; the platform held no lock we can release.
                    }
                }
                wifiLock = null;
            }
        }
        try {
            if (powerManager == null) {
                d.cpuError = "power_service_null";
            } else {
                cpuLock = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,
                        LockExperimentReport.CPU_WAKE_TAG);
                cpuLock.setReferenceCounted(false);
                d.cpuAcquireCalled = true;
                cpuLock.acquire(d.cpuTimeoutMs);
                d.cpuHeldAtStart = cpuLock.isHeld();
            }
        } catch (Throwable error) {
            d.cpuError = error.getClass().getSimpleName();
            cpuLock = null;
        }
    }

    private void releaseLocks() {
        LockExperimentReport.Data d = data;
        if (d != null) {
            if (wifiLock != null) {
                d.wifiHeldAtEnd = wifiLock.isHeld();
            }
            if (cpuLock != null) {
                d.cpuHeldAtEnd = cpuLock.isHeld();
            }
        }
        WifiLockPolicy.setExperimentOverride(null);
        if (cpuLock != null) {
            PowerManager.WakeLock lock = cpuLock;
            cpuLock = null;
            try {
                if (lock.isHeld()) {
                    lock.release();
                }
            } catch (RuntimeException ignored) {
                // Already released by its timeout or the platform.
            }
            if (d != null) {
                d.cpuReleased = !lock.isHeld();
            }
        }
        if (wifiLock != null) {
            WifiManager.WifiLock lock = wifiLock;
            wifiLock = null;
            try {
                if (lock.isHeld()) {
                    lock.release();
                }
            } catch (RuntimeException ignored) {
                // Best effort.
            }
            if (d != null) {
                d.wifiReleased = !lock.isHeld();
            }
        }
    }

    private void recordSample() {
        if (!windowActive || finishing || config == null || data == null) {
            return;
        }
        int maxSamples = config.durationSeconds / config.sampleIntervalSeconds + 2;
        if (samplesTaken >= maxSamples) {
            return;
        }
        long t = SystemClock.elapsedRealtime() - data.startElapsedRealtimeMs;
        LockExperimentReport.Obs obs = observe(t);
        data.samples.add(obs);
        samplesTaken++;
        if (!obs.activityResumed) {
            data.everBackground = true;
        }
        long remaining = Math.max(0L, config.durationSeconds - t / 1000L);
        updateNotification(config, remaining);
    }

    /**
     * Ends the window, first running the end route check on the worker thread.
     * Locks stay held only until the result arrives or the 3 s watchdog fires;
     * both paths call {@link #completeWindow} exactly once, which releases all
     * power resources and writes the report.
     */
    private void finishWindow(String status, String reason) {
        if (!windowActive || finishing) {
            return;
        }
        finishing = true;
        finishStatus = status;
        finishReason = reason;
        handler.removeCallbacks(sampleTask);
        handler.removeCallbacks(endTask);
        final LockExperimentConfig request = config;
        final int token = ++routeGeneration;
        handler.postDelayed(endRouteWatchdog, END_ROUTE_TIMEOUT_MS);
        submitRouteCheck(request, token, false);
    }

    private void handleEndRouteResult(int token, RouteGuard.Result route) {
        if (!finishing || token != routeGeneration) {
            return;
        }
        handler.removeCallbacks(endRouteWatchdog);
        finishing = false;
        completeWindow(finishStatus, finishReason, route);
    }

    private void completeWindow(String status, String reason, RouteGuard.Result routeEnd) {
        if (!windowActive) {
            return;
        }
        windowActive = false;
        LockExperimentReport.Data d = data;
        long elapsed = SystemClock.elapsedRealtime() - d.startElapsedRealtimeMs;
        d.endWallMs = System.currentTimeMillis();
        d.endElapsedRealtimeMs = d.startElapsedRealtimeMs + elapsed;
        d.status = status;
        d.reason = reason;
        d.routeEnd = routeEnd;
        d.end = observe(elapsed);
        if (!d.end.activityResumed) {
            d.everBackground = true;
        }
        d.samples.add(d.end);
        releaseLocks();
        windowStartElapsedMs = -1L;
        File report = writeReportAndStop(d);
        Log.i(TAG, "window_end status=" + status + (reason == null ? "" : " reason=" + reason)
                + " route_end=" + (routeEnd == null ? "none" : routeEnd.status)
                + " report=" + (report == null ? "write_failed" : report.getName()));
    }

    private void refuseAndStop(String reason) {
        LockExperimentReport.Data d = data;
        if (d == null) {
            d = new LockExperimentReport.Data();
            d.experiment = null;
            d.haveConfig = false;
            fillDevice(d);
        }
        d.status = "refused";
        d.reason = reason;
        long nowWall = System.currentTimeMillis();
        long nowElapsed = SystemClock.elapsedRealtime();
        if (d.startWallMs <= 0) {
            d.startWallMs = nowWall;
            d.startElapsedRealtimeMs = nowElapsed;
        }
        d.endWallMs = nowWall;
        d.endElapsedRealtimeMs = nowElapsed;
        WifiLockPolicy.setExperimentOverride(null);
        File report = writeReportAndStop(d);
        Log.i(TAG, "refused reason=" + reason
                + " report=" + (report == null ? "write_failed" : report.getName()));
    }

    private File writeReportAndStop(LockExperimentReport.Data d) {
        File report = null;
        try {
            report = LockExperimentFiles.writeReport(getFilesDir(), d.experiment,
                    LockExperimentReport.build(d).done());
            lastReportPath = report.getAbsolutePath();
        } catch (IOException error) {
            lastReportPath = null;
            Log.i(TAG, "report_write_failed error=" + error.getClass().getSimpleName());
        }
        lastStatus = d.status;
        runInProgress = false;
        startCheckPending = false;
        finishing = false;
        windowDone = true;
        stopForegroundCompat();
        stopSelf();
        return report;
    }

    private LockExperimentReport.Obs observe(long tMs) {
        LockExperimentReport.Obs obs = new LockExperimentReport.Obs();
        obs.tMs = tMs;
        obs.screenInteractive = powerManager != null && powerManager.isInteractive();
        obs.keyguardLocked = keyguardManager != null && keyguardManager.isKeyguardLocked();
        obs.activityResumed = activityResumed;
        obs.powerSaveMode = powerManager != null && powerManager.isPowerSaveMode();
        obs.deviceIdleMode = powerManager != null && powerManager.isDeviceIdleMode();
        try {
            ActivityManager.RunningAppProcessInfo info = new ActivityManager.RunningAppProcessInfo();
            ActivityManager.getMyMemoryState(info);
            obs.processImportance = info.importance;
        } catch (RuntimeException ignored) {
            obs.processImportance = Integer.MIN_VALUE;
        }
        try {
            obs.processCpuMs = Process.getElapsedCpuTime();
        } catch (RuntimeException ignored) {
            obs.processCpuMs = -1L;
        }
        obs.loadavg1m = readLoadAvg();
        if (Build.VERSION.SDK_INT >= 29 && powerManager != null) {
            try {
                obs.thermalStatus = powerManager.getCurrentThermalStatus();
            } catch (RuntimeException ignored) {
                obs.thermalStatus = Integer.MIN_VALUE;
            }
        }
        if (Build.VERSION.SDK_INT >= 30 && powerManager != null) {
            try {
                obs.thermalHeadroom = powerManager.getThermalHeadroom(10);
            } catch (RuntimeException ignored) {
                obs.thermalHeadroom = Double.NaN;
            }
        }
        readBattery(obs);
        return obs;
    }

    private void readBattery(LockExperimentReport.Obs obs) {
        try {
            IntentFilter filter = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
            Intent battery;
            if (Build.VERSION.SDK_INT >= 33) {
                battery = registerReceiver(null, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                battery = registerReceiver(null, filter);
            }
            if (battery == null) {
                return;
            }
            int level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
            if (level >= 0 && scale > 0) {
                obs.batteryPercent = Math.round(level * 100f / scale);
            }
            int temperature = battery.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Integer.MIN_VALUE);
            if (temperature != Integer.MIN_VALUE) {
                obs.batteryTempC = temperature / 10.0;
            }
            int voltage = battery.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1);
            if (voltage >= 0) {
                obs.batteryVoltageMv = voltage;
            }
            obs.batteryPlugged = pluggedName(battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1));
        } catch (RuntimeException ignored) {
            // Leave the observation fields at their UNKNOWN defaults.
        }
    }

    private static String pluggedName(int plugged) {
        switch (plugged) {
            case 0: return "none";
            case BatteryManager.BATTERY_PLUGGED_AC: return "ac";
            case BatteryManager.BATTERY_PLUGGED_USB: return "usb";
            case BatteryManager.BATTERY_PLUGGED_WIRELESS: return "wireless";
            default: return plugged < 0 ? "UNKNOWN" : "UNKNOWN(" + plugged + ")";
        }
    }

    private static String readLoadAvg() {
        try (BufferedReader reader = new BufferedReader(new FileReader("/proc/loadavg"))) {
            String line = reader.readLine();
            if (line == null) {
                return "UNKNOWN(unavailable)";
            }
            String[] parts = line.trim().split("\\s+");
            return parts.length > 0 ? parts[0] : "UNKNOWN(unavailable)";
        } catch (IOException | RuntimeException error) {
            return "UNKNOWN(unavailable)";
        }
    }

    private void startForegroundNotification(String text) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) {
            NotificationChannel channel = new NotificationChannel(CHANNEL_ID,
                    "FastShare lock experiment", NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("Debug-only Wi-Fi lock experiment window");
            manager.createNotificationChannel(channel);
        }
        Notification notification = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("FastShare lock experiment")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_upload)
                .setOngoing(true)
                .build();
        startForeground(NOTIFICATION_ID, notification);
        foregroundStarted = true;
    }

    private void updateNotification(LockExperimentConfig loaded, long remainingSeconds) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager == null) {
            return;
        }
        String text = String.format(Locale.US, "%s policy=%s remaining=%ds",
                loaded.experiment, loaded.policy.configName(), remainingSeconds);
        Notification notification = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("FastShare lock experiment")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_upload)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .build();
        manager.notify(NOTIFICATION_ID, notification);
    }

    private void stopForegroundCompat() {
        if (foregroundStarted) {
            try {
                stopForeground(STOP_FOREGROUND_REMOVE);
            } catch (RuntimeException ignored) {
                // Service already detached from the foreground state.
            }
            foregroundStarted = false;
        }
    }

    @Override
    public void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        routeGeneration++;
        boolean pendingStart = startCheckPending;
        startCheckPending = false;
        finishing = false;
        WifiLockPolicy.setExperimentOverride(null);
        if (routeExecutor != null) {
            routeExecutor.shutdownNow();
            routeExecutor = null;
        }
        if (windowActive) {
            // Unexpected destruction while a window was running: bounded cleanup.
            windowActive = false;
            LockExperimentReport.Data d = data;
            if (d != null) {
                long elapsed = Math.max(0L,
                        SystemClock.elapsedRealtime() - d.startElapsedRealtimeMs);
                d.endWallMs = System.currentTimeMillis();
                d.endElapsedRealtimeMs = d.startElapsedRealtimeMs + elapsed;
                d.status = "error";
                d.reason = "service_destroyed";
            }
            releaseLocks();
            windowStartElapsedMs = -1L;
            if (d != null) {
                try {
                    File report = LockExperimentFiles.writeReport(getFilesDir(), d.experiment,
                            LockExperimentReport.build(d).done());
                    lastReportPath = report.getAbsolutePath();
                } catch (IOException ignored) {
                    lastReportPath = null;
                }
                lastStatus = "error";
            }
            runInProgress = false;
            windowDone = true;
        } else {
            releaseLocks();
            if (pendingStart && data != null && !windowDone) {
                // Destroyed while the start route check was still pending:
                // no lock or policy override was ever installed.
                LockExperimentReport.Data d = data;
                d.status = "error";
                d.reason = "service_destroyed";
                long nowWall = System.currentTimeMillis();
                long nowElapsed = SystemClock.elapsedRealtime();
                if (d.startWallMs <= 0) {
                    d.startWallMs = nowWall;
                    d.startElapsedRealtimeMs = nowElapsed;
                }
                d.endWallMs = nowWall;
                d.endElapsedRealtimeMs = nowElapsed;
                try {
                    File report = LockExperimentFiles.writeReport(getFilesDir(), d.experiment,
                            LockExperimentReport.build(d).done());
                    lastReportPath = report.getAbsolutePath();
                } catch (IOException ignored) {
                    lastReportPath = null;
                }
                lastStatus = "error";
                windowDone = true;
            }
            runInProgress = false;
        }
        stopForegroundCompat();
        super.onDestroy();
    }
}
