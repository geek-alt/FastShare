package com.fastshare.app;

import android.annotation.SuppressLint;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.PowerManager;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/**
 * v0.6B.1 native debug-only preservation monitor runtime owned by the debug
 * lab foreground service, not by an Activity.
 *
 * <p>One dedicated collector {@link HandlerThread} receives:
 * <ul>
 *   <li>app-UID default-network callbacks ({@code registerDefaultNetworkCallback}),</li>
 *   <li>Wi-Fi transport network callbacks ({@code registerNetworkCallback} with
 *       {@code TRANSPORT_WIFI} and API 31+ {@code FLAG_INCLUDE_LOCATION_INFO})
 *       for identity/validated changes,</li>
 *   <li>thermal status callbacks (API 29+, executor posts to the collector
 *       HandlerThread; API 26-28 thermal sampling is unknown/fail-closed), and</li>
 *   <li>real visible-UI telemetry callbacks forwarded from the Activity via
 *       the service (platform.json foreground only).</li>
 * </ul>
 *
 * <p>Mobile counters, Wi-Fi identity/validation, VPN/routes, thermal and
 * service-active worker-heartbeat evidence are read on that thread at a target
 * interval of 100 ms or less. Runtime checks never use Activity focus/resume;
 * platform.json preserves real foreground telemetry separately.
 *
 * <p>An independent single-thread scheduled guard ({@code GUARD_INTERVAL_MS =
 * 50 ms}) uses the monotonic elapsedRealtime clock, heartbeats, collector
 * liveness, sample age, guard gap, lease deadline and P2P evidence freshness.
 * It never relies on Activity UI ticks for detection; on an armed unsafe
 * latch it immediately dispatches the emergency cancel callback (exactly
 * once) and atomically publishes {@code files/direct-bridge/monitor.json}
 * at most once per 50 ms. Before a session is armed it runs read-only service
 * baseline sampling and never cancels anything.
 *
 * <p>No logging, no identifiers in JSON, no sockets, no permission requests,
 * no policy inference from mere connectivity and no new permissions/components
 * beyond the debug service declaration.
 */
final class WifiDirectPreservationMonitor implements WifiDirectBridgeCore.PreservationMonitor {
    static final long SAMPLE_INTERVAL_MS = 100L;
    static final long GUARD_INTERVAL_MS = 50L;
    static final String COLLECTOR_THREAD_NAME = "WifiDirectMonitorCollector";
    static final String GUARD_THREAD_NAME = "WifiDirectMonitorGuard";

    private final Context appContext;
    private final File filesDir;
    private final WifiDirectBridgeCore.Clock clock;
    private final WifiDirectLabHeartbeat heartbeat;
    private final WifiDirectMonitorEngine engine;
    private final WifiDirectMonitorCollector collector;
    private final Object lifecycleLock = new Object();
    private final Object publishLock = new Object();

    private volatile boolean running;
    private volatile boolean uiResumed;
    private volatile boolean uiWindowFocused;
    private volatile Handler collectorHandler;
    private HandlerThread collectorThread;
    private ScheduledExecutorService guardExecutor;
    private boolean defaultCallbackRegistered;
    private boolean wifiCallbackRegistered;
    private ThermalRegistrar thermalRegistrar;
    private long sampleGeneration;
    private int platformSeq;
    private volatile String lastPublishedJson;
    private volatile String lastPublishedPlatformJson;

    // Bridge safety state read by the guard thread.
    private volatile boolean armedForBridge;
    private volatile long hostDeadlineMs;
    private volatile long establishmentDeadlineMs;
    private volatile boolean p2pRequired;
    private volatile boolean p2pValid;
    private volatile long p2pValidatedAtMs;

    private final ConnectivityManager.NetworkCallback defaultNetworkCallback =
            new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    requestImmediateSample();
                }

                @Override
                public void onCapabilitiesChanged(Network network,
                        NetworkCapabilities capabilities) {
                    requestImmediateSample();
                }

                @Override
                public void onLinkPropertiesChanged(Network network,
                        android.net.LinkProperties linkProperties) {
                    requestImmediateSample();
                }

                @Override
                public void onLost(Network network) {
                    requestImmediateSample();
                }

                @Override
                public void onUnavailable() {
                    requestImmediateSample();
                }
            };

    private volatile ConnectivityManager.NetworkCallback wifiNetworkCallback;

    @android.annotation.TargetApi(31)
    private ConnectivityManager.NetworkCallback stationCallback() {
        return new ConnectivityManager.NetworkCallback(
                ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
            @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities cap) {
                if (wifiNetworkCallback != this) return;
                collector.stationChanged(network, cap);
                requestImmediateSample();
            }
            @Override public void onLost(Network network) {
                if (wifiNetworkCallback != this) return;
                collector.stationChanged(network, null);
                requestImmediateSample();
            }
        };
    }

    private final Runnable sampleRunnable = new Runnable() {
        @Override
        public void run() {
            if (!running) {
                return;
            }
            performSample();
        }
    };

    private final Runnable guardRunnable = new Runnable() {
        @Override
        public void run() {
            if (!running) {
                return;
            }
            long now = clock.elapsedRealtimeMs();
            engine.onGuardTick(now, currentBridgeState());
            publishMonitor(now);
        }
    };

    /** Fail-closed 4-argument form: inactive heartbeat evidence until armed. */
    WifiDirectPreservationMonitor(Context context, File filesDir,
            WifiDirectBridgeCore.Clock clock,
            WifiDirectMonitorEngine.EmergencyCancel emergencyCancel) {
        this(context, filesDir, clock, new WifiDirectLabHeartbeat(), emergencyCancel);
    }

    WifiDirectPreservationMonitor(Context context, File filesDir,
            WifiDirectBridgeCore.Clock clock, WifiDirectLabHeartbeat heartbeat,
            WifiDirectMonitorEngine.EmergencyCancel emergencyCancel) {
        if (heartbeat == null) {
            throw new IllegalArgumentException("heartbeat_required");
        }
        Context application = context.getApplicationContext();
        this.appContext = application != null ? application : context;
        this.filesDir = filesDir;
        this.clock = clock;
        this.heartbeat = heartbeat;
        this.engine = new WifiDirectMonitorEngine(emergencyCancel);
        this.collector = new WifiDirectMonitorCollector(this.appContext, heartbeat, clock);
    }

    /**
     * Starts read-only baseline monitoring threads/callbacks for an active
     * service. It does not make runtime evidence active: only armed service +
     * fresh verified worker heartbeat does that. Safe to call once per service
     * runtime.
     */
    void startServiceMonitoring() {
        synchronized (lifecycleLock) {
            if (running) {
                return;
            }
            startThreadsLocked();
        }
    }

    /**
     * Real visible-UI telemetry forwarded from the Activity through the owning
     * service. Affects platform.json foreground telemetry only; never runtime
     * active checks and never starts/stops monitor threads.
     */
    void setUiVisibility(boolean resumed, boolean windowFocused) {
        boolean nextFocused = resumed && windowFocused;
        boolean changed = uiResumed != resumed || uiWindowFocused != nextFocused;
        uiResumed = resumed;
        uiWindowFocused = nextFocused;
        Handler handler = collectorHandler;
        if (changed && handler != null) {
            handler.post(() -> {
                collector.setUiVisibility(uiResumed, uiWindowFocused);
                requestImmediateSampleLocally();
            });
        }
    }

    /**
     * Stops all monitor threads/callbacks and removes stale monitor.json and
     * platform.json so consumers fail closed immediately on service stop.
     */
    void shutdown() {
        long now = clock.elapsedRealtimeMs();
        synchronized (lifecycleLock) {
            armedForBridge = false;
            p2pRequired = false;
            p2pValid = false;
            p2pValidatedAtMs = 0L;
            establishmentDeadlineMs = 0L;
            hostDeadlineMs = 0L;
            engine.disarmSession(now, WifiDirectMonitorEngine.BridgeState.none());
            stopThreadsLocked();
            uiResumed = false;
            uiWindowFocused = false;
            synchronized (publishLock) {
                lastPublishedJson = null;
                lastPublishedPlatformJson = null;
                WifiDirectBridgeFiles.invalidateMonitor(filesDir);
                WifiDirectBridgeFiles.invalidatePlatform(filesDir);
            }
        }
    }

    /** True only while baseline sampling/guard are fresh and all checks true. */
    boolean isBaselineHealthy(long nowElapsedMs) {
        return engine.isBaselineHealthy(nowElapsedMs);
    }

    /** Read-only latest JSON snapshot (also atomically written to monitor.json). */
    String latestPublishedJson() {
        return lastPublishedJson;
    }

    String latestPublishedPlatformJson() {
        return lastPublishedPlatformJson;
    }

    WifiDirectMonitorEngine.Status latestStatus() {
        return engine.latestStatus();
    }

    // ------------------------------------------------------------ core hooks

    @Override
    public boolean armBeforeStart(long nowElapsedMs, long hostDeadlineMs,
            long establishmentDeadlineMs) {
        synchronized (lifecycleLock) {
            if (!running || engine.isArmed() || !heartbeat.isActiveNow(clock)) {
                return false;
            }
            // Policy is blocked whenever mandatory baseline evidence is missing.
            if (!engine.isBaselineHealthy(nowElapsedMs)) {
                return false;
            }
            // Freeze must prove readable mobile counters at arm; unreadable
            // counters fail closed here before any session/radio is armed.
            if (!collector.freezeBaseline()) {
                return false;
            }
            this.hostDeadlineMs = hostDeadlineMs;
            this.establishmentDeadlineMs = establishmentDeadlineMs;
            p2pRequired = false;
            p2pValid = false;
            p2pValidatedAtMs = 0L;
            armedForBridge = true;
            engine.armSession();
            return true;
        }
    }

    @Override
    public void updateHostDeadline(long hostDeadlineMs) {
        if (!armedForBridge) {
            return;
        }
        this.hostDeadlineMs = hostDeadlineMs;
        long now = clock.elapsedRealtimeMs();
        engine.onBridgeState(now, currentBridgeState());
    }

    @Override
    public void onP2pEvidence(boolean valid, long validatedAtElapsedMs) {
        if (!armedForBridge) {
            return;
        }
        if (valid && validatedAtElapsedMs > 0L) {
            // P2P membership is required only once connected; establishment
            // deadline ends on the first validated connected sample.
            p2pRequired = true;
            p2pValid = true;
            p2pValidatedAtMs = validatedAtElapsedMs;
            establishmentDeadlineMs = 0L;
        } else {
            p2pValid = false;
            p2pValidatedAtMs = 0L;
        }
        long now = clock.elapsedRealtimeMs();
        engine.onBridgeState(now, currentBridgeState());
    }

    @Override
    public void onStopping() {
        if (!armedForBridge) {
            return;
        }
        // Normal teardown keeps watching infrastructure and host heartbeat,
        // but does not require P2P membership while the group is removed.
        p2pRequired = false;
        p2pValid = false;
        p2pValidatedAtMs = 0L;
        establishmentDeadlineMs = 0L;
        long now = clock.elapsedRealtimeMs();
        engine.onBridgeState(now, currentBridgeState());
    }

    @Override
    public void disarmAfterCleanup(long nowElapsedMs) {
        synchronized (lifecycleLock) {
            armedForBridge = false;
            p2pRequired = false;
            p2pValid = false;
            p2pValidatedAtMs = 0L;
            establishmentDeadlineMs = 0L;
            hostDeadlineMs = 0L;
            engine.disarmSession(nowElapsedMs, WifiDirectMonitorEngine.BridgeState.none());
            // The service owns monitor lifetime. Disarming after a terminal
            // cleanup returns to read-only baseline monitoring; it never stops
            // threads based on Activity visibility.
        }
    }

    // ------------------------------------------------------------ internals

    private WifiDirectMonitorEngine.BridgeState currentBridgeState() {
        boolean armed = armedForBridge;
        return new WifiDirectMonitorEngine.BridgeState(armed, hostDeadlineMs,
                establishmentDeadlineMs, armed && p2pRequired, p2pValid, p2pValidatedAtMs);
    }

    private void startThreadsLocked() {
        engine.resetForNewMonitoring();
        collector.resetBaseline();
        sampleGeneration = 0L;
        lastPublishedJson = null;
        lastPublishedPlatformJson = null;
        WifiDirectBridgeFiles.invalidateMonitor(filesDir);
        WifiDirectBridgeFiles.invalidatePlatform(filesDir);
        HandlerThread thread = new HandlerThread(COLLECTOR_THREAD_NAME);
        thread.start();
        collectorThread = thread;
        Handler handler = new Handler(thread.getLooper());
        collectorHandler = handler;
        running = true;
        registerCallbacks(handler);
        ScheduledExecutorService guard = Executors.newSingleThreadScheduledExecutor(
                new ThreadFactory() {
                    @Override
                    public Thread newThread(Runnable runnable) {
                        Thread t = new Thread(runnable, GUARD_THREAD_NAME);
                        t.setDaemon(true);
                        return t;
                    }
                });
        guardExecutor = guard;
        guard.scheduleWithFixedDelay(guardRunnable, 0L, GUARD_INTERVAL_MS, TimeUnit.MILLISECONDS);
        handler.post(() -> {
            collector.setUiVisibility(uiResumed, uiWindowFocused);
            requestImmediateSampleLocally();
        });
    }

    private void stopThreadsLocked() {
        running = false;
        lastPublishedPlatformJson = null;
        WifiDirectBridgeFiles.invalidatePlatform(filesDir);
        unregisterCallbacks();
        Handler handler = collectorHandler;
        HandlerThread thread = collectorThread;
        collectorHandler = null;
        collectorThread = null;
        if (handler != null) {
            handler.removeCallbacksAndMessages(null);
        }
        if (thread != null) {
            thread.quitSafely();
        }
        ScheduledExecutorService guard = guardExecutor;
        guardExecutor = null;
        if (guard != null) {
            guard.shutdownNow();
        }
    }

    private void registerCallbacks(Handler handler) {
        ConnectivityManager cm = (ConnectivityManager) appContext
                .getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm != null) {
            try {
                cm.registerDefaultNetworkCallback(defaultNetworkCallback, handler);
                defaultCallbackRegistered = true;
            } catch (RuntimeException ignored) {
                defaultCallbackRegistered = false;
            }
            try {
                NetworkRequest wifiRequest = new NetworkRequest.Builder()
                        .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        .build();
                wifiNetworkCallback = Build.VERSION.SDK_INT >= 31 ? stationCallback()
                        : new ConnectivityManager.NetworkCallback();
                cm.registerNetworkCallback(wifiRequest, wifiNetworkCallback, handler);
                wifiCallbackRegistered = true;
            } catch (RuntimeException ignored) {
                wifiCallbackRegistered = false;
            }
        }
        if (Build.VERSION.SDK_INT >= 29) {
            try {
                thermalRegistrar = new ThermalRegistrar(this, handler);
                thermalRegistrar.register();
            } catch (RuntimeException ignored) {
                thermalRegistrar = null;
            }
        }
    }

    private void unregisterCallbacks() {
        ConnectivityManager cm = (ConnectivityManager) appContext
                .getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm != null) {
            if (defaultCallbackRegistered) {
                try {
                    cm.unregisterNetworkCallback(defaultNetworkCallback);
                } catch (RuntimeException ignored) {
                    // Already unregistered.
                }
            }
            if (wifiCallbackRegistered) {
                try {
                    cm.unregisterNetworkCallback(wifiNetworkCallback);
                } catch (RuntimeException ignored) {
                    // Already unregistered.
                }
            }
        }
        defaultCallbackRegistered = false;
        wifiCallbackRegistered = false;
        wifiNetworkCallback = null;
        ThermalRegistrar thermal = thermalRegistrar;
        thermalRegistrar = null;
        if (thermal != null) {
            try {
                thermal.unregister();
            } catch (RuntimeException ignored) {
                // Already unregistered.
            }
        }
    }

    /** Framework callbacks already execute on the collector HandlerThread. */
    private void requestImmediateSample() {
        if (!running) {
            return;
        }
        Handler handler = collectorHandler;
        if (handler != null) {
            handler.removeCallbacks(sampleRunnable);
            handler.post(sampleRunnable);
        }
    }

    /** Must be called on the collector HandlerThread. */
    private void requestImmediateSampleLocally() {
        if (!running) {
            return;
        }
        Handler handler = collectorHandler;
        if (handler != null) {
            handler.removeCallbacks(sampleRunnable);
            handler.post(sampleRunnable);
        }
    }

    private void performSample() {
        if (!running) {
            return;
        }
        long start = clock.elapsedRealtimeMs();
        int seq = platformSeq == Integer.MAX_VALUE ? 1 : platformSeq + 1;
        platformSeq = seq;
        engine.onCollectorHeartbeat(start);
        WifiDirectMonitorEngine.Checks checks;
        try {
            checks = collector.sample();
        } catch (RuntimeException error) {
            checks = WifiDirectMonitorEngine.Checks.unknown();
        }
        DirectPlatformStatus platform = null;
        try {
            platform = collector.samplePlatform(seq, start, clock);
        } catch (RuntimeException error) {
            platform = null;
        }
        long end = clock.elapsedRealtimeMs();
        publishPlatform(platform);
        long generation = ++sampleGeneration;
        engine.onSample(clock, generation, start, Math.max(0L, end - start), checks,
                currentBridgeState());
        Handler handler = collectorHandler;
        if (running && handler != null) {
            long elapsed = Math.max(0L, clock.elapsedRealtimeMs() - start);
            long delay = Math.max(0L, SAMPLE_INTERVAL_MS - elapsed);
            handler.postDelayed(sampleRunnable, delay);
        }
    }

    /**
     * Publishes platform.json on every sample. A failed collection or write
     * removes the file so readers cannot consume a stale snapshot.
     */
    private void publishPlatform(DirectPlatformStatus status) {
        synchronized (publishLock) {
            if (!running) {
                return; // service stop/shutdown won the race: never publish stale evidence
            }
            if (status == null) {
                lastPublishedPlatformJson = null;
                WifiDirectBridgeFiles.invalidatePlatform(filesDir);
                return;
            }
            try {
                String json = status.toJson();
                WifiDirectBridgeFiles.writePlatform(filesDir, json);
                lastPublishedPlatformJson = json;
            } catch (IOException | RuntimeException error) {
                lastPublishedPlatformJson = null;
                WifiDirectBridgeFiles.invalidatePlatform(filesDir);
            }
        }
    }

    private void publishMonitor(long now) {
        synchronized (publishLock) {
            if (!running) {
                return; // stopped monitor never rewrites a snapshot after shutdown
            }
            String json = engine.pollPublishJson(now);
            if (json == null) {
                return;
            }
            try {
                WifiDirectBridgeFiles.writeMonitor(filesDir, json);
                lastPublishedJson = json;
            } catch (IOException ignored) {
                // Remove any older snapshot so consumers fail closed immediately.
                lastPublishedJson = null;
                WifiDirectBridgeFiles.invalidateMonitor(filesDir);
            }
        }
    }

    /** API 29+ thermal status callbacks on the collector HandlerThread. */
    @SuppressLint("NewApi")
    private static final class ThermalRegistrar {
        private final WifiDirectPreservationMonitor monitor;
        private final Handler threadHandler;
        private PowerManager powerManager;
        private PowerManager.OnThermalStatusChangedListener listener;

        ThermalRegistrar(WifiDirectPreservationMonitor monitor, Handler threadHandler) {
            this.monitor = monitor;
            this.threadHandler = threadHandler;
        }

        void register() {
            PowerManager pm = (PowerManager) monitor.appContext
                    .getSystemService(Context.POWER_SERVICE);
            if (pm == null) {
                return;
            }
            Executor executor = command -> {
                if (monitor.running) {
                    threadHandler.post(command);
                }
            };
            PowerManager.OnThermalStatusChangedListener statusListener = status -> {
                if (monitor.running) {
                    monitor.requestImmediateSample();
                }
            };
            pm.addThermalStatusListener(executor, statusListener);
            powerManager = pm;
            listener = statusListener;
        }

        void unregister() {
            if (powerManager != null && listener != null) {
                powerManager.removeThermalStatusListener(listener);
            }
            powerManager = null;
            listener = null;
        }
    }
}
