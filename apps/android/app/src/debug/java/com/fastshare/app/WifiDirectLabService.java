package com.fastshare.app;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.ContentResolver;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.database.Cursor;
import android.location.LocationManager;
import android.net.Uri;
import android.os.Binder;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.OpenableColumns;
import android.provider.Settings;

import com.fastshare.app.WifiDirectContract.Config;
import com.fastshare.app.WifiDirectContract.MonitoringLease;
import com.fastshare.app.WifiDirectContract.Outcome;
import com.fastshare.app.WifiDirectContract.StartResult;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Debug-only background-capable Direct lab foreground service.
 *
 * <p>The user explicitly starts and stops this service from the visible
 * {@link WifiDirectBridgeActivity}. It is never exported, has no exported
 * broadcast/intent trigger and ignores null/unknown restart intents. The
 * service owns the radio adapter, bridge core, preservation monitor and
 * direct-file worker/state across Activity pause/background/rebind. Activity
 * focus is never runtime evidence; only the service's armed, fresh verified
 * worker heartbeat is.
 *
 * <p>Android foreground location rules: access-point identity uses
 * {@code FLAG_INCLUDE_LOCATION_INFO} with the existing precise while-in-use
 * permission. To keep that evidence available while the app is in the
 * background the debug manifest declares {@code connectedDevice|location}
 * and the debug-only {@code FOREGROUND_SERVICE_LOCATION} permission.
 * {@code startForeground} includes the location type only after the visible
 * Activity button passes the existing precise-location/Location-enabled/
 * notifications-enabled gate. No GPS fixes are requested, no background
 * location permission is declared, no permission prompt is shown or granted
 * automatically and no production component is modified.
 *
 * <p>The ongoing visible notification has a Stop action; Activity also has an
 * explicit Stop control. Stop/cancel, task removal, destruction, permission
 * loss, worker stall or Activity-reported service loss all mark active
 * evidence false and cancel the core/file workers fail-closed.
 */
public final class WifiDirectLabService extends Service {
    static final String ACTION_START = "com.fastshare.app.action.DIRECT_LAB_START";
    static final String ACTION_STOP = "com.fastshare.app.action.DIRECT_LAB_STOP";
    static final String CHANNEL_ID = "fastshare-direct-lab";
    static final int NOTIFICATION_ID = 8;
    static final long TICK_MS = 100L;
    static final long WORKER_TICK_MS = 50L;
    static final long STOP_CLEANUP_TIMEOUT_MS = WifiDirectBridgeCore.STARTING_OR_CLEANUP_STOP_TIMEOUT_MS + 1000L;

    /** Process-local explanation for the last refused/failed start or stop. */
    static volatile String lastStartFailure;
    static volatile String lastStopReason;

    final class LocalBinder extends Binder {
        WifiDirectLabService getService() {
            return WifiDirectLabService.this;
        }
    }

    private final LocalBinder binder = new LocalBinder();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final WifiDirectLabHeartbeat heartbeat = new WifiDirectLabHeartbeat();
    private final WifiDirectLabStartGate startGate = new WifiDirectLabStartGate(heartbeat);
    private final WifiDirectLabRuntime runtime = new WifiDirectLabRuntime();

    private volatile WifiDirectBenchAdapter adapter;
    private volatile WifiDirectBridgeCore core;
    private volatile WifiDirectPreservationMonitor monitor;
    private volatile ScheduledExecutorService directIo;
    private volatile DirectFileBridge directFiles;

    private volatile boolean labRunning;
    private volatile boolean stopping;
    private volatile boolean foregroundStarted;
    private volatile boolean ticking;
    private volatile boolean uiResumed;
    private volatile boolean uiWindowFocused;
    private long stopStartedMs;
    private String lastNotificationText;

    private volatile DirectFileSelection.Selection stagedSelection;
    private volatile String selectionMessage = "No local send file selected (generated fixture mode).";
    private volatile String saveMessage = "";
    private volatile boolean stagingSelection;
    private volatile boolean savingReceived;
    /** In-memory manual discovery/selection state for B1-D Windows GO. */
    private final WifiDirectPeerSelection peerSelection = new WifiDirectPeerSelection();
    private long discoveryCounter;
    private long discoveryStartedMs;

    private final Runnable tickRunnable = new Runnable() {
        @Override
        public void run() {
            if (!ticking) {
                return;
            }
            long now = SystemClock.elapsedRealtime();
            if (stopping) {
                WifiDirectBridgeCore c = core;
                if (c != null) {
                    try {
                        c.onTick();
                    } catch (RuntimeException ignored) {
                        // Bounded cleanup continues on the next service tick.
                    }
                    publishCoreIfDirty();
                }
                if (idleForStop() || now - stopStartedMs >= STOP_CLEANUP_TIMEOUT_MS) {
                    finishStop();
                    return;
                }
                updateNotificationIfChanged();
                main.postDelayed(this, TICK_MS);
                return;
            }
            if (!labRunning) {
                ticking = false;
                return;
            }
            if (heartbeat.isOverdueNow(SystemClock::elapsedRealtime)) {
                stopLab("heartbeat_lost");
                return;
            }
            // Remote bridge commands are served only while active service
            // evidence (armed + fresh verified worker heartbeat) is true.
            // Clock is read inside the heartbeat lock to avoid stale-timestamp
            // false negatives when the worker beats concurrently.
            if (heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
                WifiDirectBridgeCore c = core;
                if (c != null) {
                    try {
                        c.onTick();
                    } catch (RuntimeException ignored) {
                        // Guard/monitor emergency cancellation remains authoritative.
                    }
                }
                consumePendingRequest();
                publishCoreIfDirty();
                syncPeerSelectionWithCore();
                expireStalePeerDiscovery(now);
            }
            updateNotificationIfChanged();
            main.postDelayed(this, TICK_MS);
        }
    };

    // ------------------------------------------------------------------ lifecycle

    static String startBlocker(android.content.Context context) {
        if (context == null) {
            return "context_unavailable";
        }
        boolean precise;
        boolean locationEnabled;
        boolean notifications;
        try {
            precise = context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                    == PackageManager.PERMISSION_GRANTED;
        } catch (RuntimeException error) {
            precise = false;
        }
        try {
            if (Build.VERSION.SDK_INT >= 28) {
                LocationManager manager = context.getSystemService(LocationManager.class);
                locationEnabled = manager != null && manager.isLocationEnabled();
            } else {
                locationEnabled = Settings.Secure.getInt(context.getContentResolver(),
                        Settings.Secure.LOCATION_MODE, Settings.Secure.LOCATION_MODE_OFF)
                        != Settings.Secure.LOCATION_MODE_OFF;
            }
        } catch (RuntimeException error) {
            locationEnabled = false;
        }
        try {
            NotificationManager manager = context.getSystemService(NotificationManager.class);
            notifications = manager != null && manager.areNotificationsEnabled();
            if (notifications && Build.VERSION.SDK_INT >= 33) {
                notifications = context.checkSelfPermission(
                        Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
            }
        } catch (RuntimeException error) {
            notifications = false;
        }
        String base = WifiDirectLabPolicy.startBlocker(precise, locationEnabled, notifications);
        if (base != null) {
            return base;
        }
        try {
            ensureChannel(context);
            NotificationManager channelManager =
                    context.getSystemService(NotificationManager.class);
            NotificationChannel labChannel = channelManager == null ? null
                    : channelManager.getNotificationChannel(CHANNEL_ID);
            String channelBlocker = WifiDirectLabPolicy.notificationChannelBlocker(
                    labChannel != null,
                    labChannel == null ? NotificationManager.IMPORTANCE_NONE
                            : labChannel.getImportance());
            if (channelBlocker != null) {
                return channelBlocker;
            }
        } catch (RuntimeException error) {
            return WifiDirectLabPolicy.BLOCKER_NOTIFICATION_CHANNEL_BLOCKED;
        }
        boolean nearbyOk = true;
        boolean localNetworkOk = true;
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                nearbyOk = context.checkSelfPermission(
                        Manifest.permission.NEARBY_WIFI_DEVICES)
                        == PackageManager.PERMISSION_GRANTED;
            }
            if (Build.VERSION.SDK_INT >= 37) {
                localNetworkOk = context.checkSelfPermission(
                        "android.permission.ACCESS_LOCAL_NETWORK")
                        == PackageManager.PERMISSION_GRANTED;
            }
        } catch (RuntimeException error) {
            nearbyOk = false;
            localNetworkOk = false;
        }
        return WifiDirectLabPolicy.runtimePermissionBlocker(nearbyOk, localNetworkOk);
    }

    @Override
    public void onCreate() {
        super.onCreate();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopLab("user_stop");
            return START_NOT_STICKY;
        }
        if (!ACTION_START.equals(action)) {
            lastStartFailure = "explicit_start_required";
            stopLab("invalid_start");
            return START_NOT_STICKY;
        }
        if (labRunning) {
            return START_NOT_STICKY;
        }
        if (foregroundStarted || stopping) {
            lastStartFailure = "stop_in_progress";
            return START_NOT_STICKY;
        }
        String blocker = startBlocker(getApplicationContext());
        if (blocker != null) {
            lastStartFailure = blocker;
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        lastStartFailure = null;
        lastStopReason = null;
        try {
            startForegroundCompat();
        } catch (RuntimeException error) {
            // Includes SecurityException/missing while-in-use location grant,
            // invalid foreground-service type and background-start refusal.
            lastStartFailure = "foreground_start_refused";
            heartbeat.deactivate();
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        try {
            initRuntime();
            long now = SystemClock.elapsedRealtime();
            heartbeat.arm(now);
            startGate.arm(now);
            labRunning = true;
            startWorker();
            if (monitor == null) {
                throw new IllegalStateException("monitor_missing");
            }
            // Monitor threads/guard start only after the worker signals its
            // first verified heartbeat from the worker thread (see below).
            ticking = true;
            main.removeCallbacks(tickRunnable);
            main.post(tickRunnable);
            updateNotificationIfChanged();
        } catch (RuntimeException error) {
            lastStartFailure = "runtime_start_failed";
            labRunning = false;
            teardownRuntime(true);
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        stopLab("task_removed");
        super.onTaskRemoved(rootIntent);
    }

    @Override
    public void onDestroy() {
        heartbeat.deactivate();
        if (labRunning || foregroundStarted || stopping || core != null || monitor != null
                || directFiles != null || adapter != null) {
            WifiDirectBridgeCore c = core;
            if (c != null) {
                try {
                    c.onServiceInactive();
                } catch (RuntimeException ignored) {
                    // Teardown still releases owned resources below.
                }
            }
            teardownRuntime(true);
        }
        super.onDestroy();
    }

    private void initRuntime() {
        final File filesDir = getFilesDir();
        try {
            WifiDirectBridgeFiles.ensureDir(filesDir);
        } catch (IOException ignored) {
            // Status/monitor writes fail closed if the directory cannot be made.
        }
        // A fresh service runtime never inherits a pending local selection or
        // stale file reply from an earlier service/process instance. Rebinding
        // the Activity while this service stays alive keeps service-owned state.
        stagedSelection = null;
        stagingSelection = false;
        savingReceived = false;
        selectionMessage = "No local send file selected (generated fixture mode).";
        saveMessage = "";
        peerSelection.reset();
        discoveryStartedMs = 0L;
        // Fresh-runtime cleanup and generation activation happen under the
        // runtime lock before any worker or callback for this runtime starts.
        final long runtimeToken = runtime.begin(() -> {
            try {
                DirectFileSelection.invalidate(filesDir);
                WifiDirectBridgeFiles.clearStaleFileReply(filesDir);
                // Do not expose a previous runtime's monitor/platform snapshot
                // while this runtime is still waiting for its first verified beat.
                WifiDirectBridgeFiles.invalidateMonitor(filesDir);
                WifiDirectBridgeFiles.invalidatePlatform(filesDir);
            } catch (RuntimeException ignored) {
                // Private cleanup uses quiet deletes; next guarded write stays fail-closed.
            }
        });
        adapter = new WifiDirectBenchAdapter(getApplicationContext());
        monitor = new WifiDirectPreservationMonitor(getApplicationContext(), filesDir,
                SystemClock::elapsedRealtime, heartbeat,
                reason -> onPreservationEmergency(runtimeToken, reason));
        monitor.setUiVisibility(uiResumed, uiWindowFocused);
        core = new WifiDirectBridgeCore(new AdapterRadio(), SystemClock::elapsedRealtime,
                monitor,
                ignored -> heartbeat.isActiveNow(SystemClock::elapsedRealtime),
                (sid, peer) -> peerSelection.matchesCore(sid, peer));
        directIo = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "WifiDirectFileBridge");
            thread.setDaemon(true);
            return thread;
        });
        directFiles = new DirectFileBridge(filesDir, this::sampleBridgeForFile,
                this::sampleMonitorForFile, SystemClock::elapsedRealtime,
                command -> NativeBridge.directCommand(command));
        ticking = true;
    }

    private void startWorker() {
        ScheduledExecutorService worker = directIo;
        final long token = runtime.activeToken();
        if (worker == null || token == 0L) {
            throw new IllegalStateException("worker_missing");
        }
        worker.scheduleWithFixedDelay(
                () -> runtime.executeIfCurrent(
                        token, () -> runDirectFileTick(token)),
                0L, WORKER_TICK_MS, TimeUnit.MILLISECONDS);
    }

    private void stopLab(String reason) {
        if (!labRunning && !foregroundStarted && !stopping) {
            stopSelf();
            return;
        }
        if (stopping) {
            return;
        }
        stopping = true;
        lastStopReason = reason == null ? "stopped" : reason;
        stopStartedMs = SystemClock.elapsedRealtime();
        heartbeat.deactivate();
        peerSelection.abortDiscovery("Background lab stopping.");
        ticking = true;
        WifiDirectBridgeCore c = core;
        if (c != null) {
            try {
                c.onServiceInactive();
            } catch (RuntimeException ignored) {
                // Fail-closed file/radio cancellation continues below.
            }
            publishCoreIfDirty();
        }
        enqueueFileAction(bridge -> {
            bridge.cancelForSafety("paused");
            bridge.publishIfDirty();
        });
        updateNotificationIfChanged();
        if (idleForStop()) {
            finishStop();
            return;
        }
        main.removeCallbacks(tickRunnable);
        main.post(tickRunnable);
    }

    private boolean idleForStop() {
        WifiDirectBridgeCore c = core;
        if (c != null) {
            String state = c.state();
            if (state != null && !WifiDirectBridgeProtocol.STATE_STOPPED.equals(state)
                    && !WifiDirectBridgeProtocol.STATE_ERROR.equals(state)) {
                return false;
            }
        }
        WifiDirectBenchAdapter a = adapter;
        if (a != null && a.isRunning()) {
            return false;
        }
        DirectFileBridge bridge = directFiles;
        if (bridge != null && bridge.hasLiveSession()) {
            return false;
        }
        return true;
    }

    private void finishStop() {
        teardownRuntime(true);
        stopSelf();
    }

    /** Idempotent teardown on the main thread. Never claims cleanup success. */
    private void teardownRuntime(boolean removeNotification) {
        startGate.disarm();
        // Retire this generation first. end() drains any already-running gated
        // file task, then invalidates private artifacts while no newer runtime
        // can begin. Queued tasks from this generation become no-ops afterward.
        final File filesDir = getFilesDir();
        runtime.end(() -> {
            try {
                DirectFileSelection.invalidate(filesDir);
            } catch (RuntimeException ignored) {
                // Private cleanup uses quiet deletes; fresh start clears again.
            }
        });
        ticking = false;
        main.removeCallbacks(tickRunnable);
        heartbeat.deactivate();
        WifiDirectBridgeCore c = core;
        core = null;
        if (c != null) {
            try {
                c.onServiceInactive();
            } catch (RuntimeException ignored) {
                // Best-effort bounded core cancellation.
            }
        }
        ScheduledExecutorService worker = directIo;
        directIo = null;
        DirectFileBridge bridge = directFiles;
        directFiles = null;
        if (worker != null) {
            final DirectFileBridge finalBridge = bridge;
            if (finalBridge != null) {
                try {
                    // Native safety cancellation only: never publish old-runtime
                    // status/selection files after a newer generation may start.
                    worker.execute(() -> {
                        try {
                            finalBridge.cancelForSafety("paused");
                        } catch (Throwable ignored) {
                            // Worker teardown is bounded; no fake success.
                        }
                    });
                } catch (RejectedExecutionException ignored) {
                    // Worker already stopped.
                }
            }
            worker.shutdown();
        }
        WifiDirectPreservationMonitor m = monitor;
        monitor = null;
        if (m != null) {
            try {
                m.shutdown();
            } catch (RuntimeException ignored) {
                // Monitor files are invalidated by shutdown where possible.
            }
        }
        WifiDirectBenchAdapter a = adapter;
        adapter = null;
        if (a != null) {
            try {
                a.close();
            } catch (RuntimeException ignored) {
                // Adapter channel release is best effort on forced teardown.
            }
        }
        stagedSelection = null;
        stagingSelection = false;
        savingReceived = false;
        selectionMessage = "No local send file selected (generated fixture mode).";
        saveMessage = "";
        peerSelection.reset();
        discoveryStartedMs = 0L;
        labRunning = false;
        stopping = false;
        boolean hadForeground = foregroundStarted;
        foregroundStarted = false;
        lastNotificationText = null;
        if (removeNotification && hadForeground) {
            try {
                stopForeground(STOP_FOREGROUND_REMOVE);
            } catch (RuntimeException ignored) {
                // Already detached from foreground state.
            }
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) {
                try {
                    nm.cancel(NOTIFICATION_ID);
                } catch (RuntimeException ignored) {
                    // Notification already removed.
                }
            }
        }
    }

    // ------------------------------------------------------------------ notification

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, WifiDirectBridgeActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent content = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Intent stop = new Intent(this, WifiDirectLabService.class).setAction(ACTION_STOP);
        PendingIntent stopIntent = PendingIntent.getService(this, 1, stop,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_upload)
                .setContentTitle("FastShare Direct lab running")
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setContentIntent(content)
                .addAction(0, "Stop lab", stopIntent)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .build();
    }

    static void ensureChannel(android.content.Context context) {
        if (context == null) {
            return;
        }
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager != null) {
            NotificationChannel channel = new NotificationChannel(CHANNEL_ID,
                    "FastShare Direct lab", NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("Ongoing debug lab with Stop action");
            channel.setShowBadge(false);
            manager.createNotificationChannel(channel);
        }
    }

    private void startForegroundCompat() {
        ensureChannel(this);
        Notification notification = buildNotification(
                "Running with verified worker heartbeat. Stop to cancel everything.");
        if (Build.VERSION.SDK_INT >= 29) {
            int types = ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
                    | ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION;
            startForeground(NOTIFICATION_ID, notification, types);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
        foregroundStarted = true;
        lastNotificationText = null;
    }

    private String notificationText() {
        if (stopping) {
            return "Stopping: cancelling radio/file sessions and verifying cleanup. Stop is active.";
        }
        if (!heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
            return "Starting: waiting for the verified worker heartbeat. Tap Stop to cancel.";
        }
        return "Running: bridge, monitor and file workers active. Tap Stop to cancel.";
    }

    private void updateNotificationIfChanged() {
        if (!foregroundStarted) {
            return;
        }
        String text = notificationText();
        if (text.equals(lastNotificationText)) {
            return;
        }
        lastNotificationText = text;
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) {
            try {
                manager.notify(NOTIFICATION_ID, buildNotification(text));
            } catch (RuntimeException ignored) {
                // Notification update failure never grants validity.
            }
        }
    }

    // ------------------------------------------------------------------ worker / monitor / core wiring

    private void runDirectFileTick(long runtimeToken) {
        DirectFileBridge bridge = directFiles;
        if (bridge == null) {
            return;
        }
        if (!labRunning || stopping) {
            try {
                bridge.tick(false, "paused");
            } catch (Throwable ignored) {
                // Terminal teardown.
            }
            return;
        }
        String blocker = startBlocker(getApplicationContext());
        if (blocker != null) {
            heartbeat.deactivate();
            final String code = blocker;
            main.post(() -> onWorkerEvidenceLost(code));
        } else {
            // Capture the beat timestamp at actual arrival (after the binder
            // permission checks) so a delayed first beat cannot pass the
            // heartbeat deadline using an earlier pre-check timestamp.
            long now = SystemClock.elapsedRealtime();
            if (startGate.onWorkerHeartbeat(now)) {
                // This is a real verified worker beat, never a synthetic one. Post
                // monitor startup to the main thread so collector/guard see active
                // evidence and cannot latch active_lost before the first beat.
                main.post(() -> onFirstWorkerHeartbeat(runtimeToken));
            }
        }
        boolean active = heartbeat.isActiveNow(SystemClock::elapsedRealtime);
        try {
            bridge.tick(active, "paused");
        } catch (Throwable error) {
            try {
                bridge.cancelForSafety("guard_lost");
                bridge.publishIfDirty();
            } catch (Throwable ignored) {
                // Next tick/stop cancels again or service teardown runs.
            }
        }
    }

    private void onFirstWorkerHeartbeat(long runtimeToken) {
        if (!runtime.isActive(runtimeToken) || !labRunning || stopping) {
            return;
        }
        if (!startGate.monitorStartPermitted(SystemClock::elapsedRealtime)) {
            // Stale/missing worker beat: never start a monitor on stale proof.
            stopLab("start_heartbeat_unavailable");
            return;
        }
        WifiDirectPreservationMonitor m = monitor;
        if (m == null) {
            return;
        }
        try {
            m.startServiceMonitoring();
        } catch (RuntimeException error) {
            stopLab("monitor_start_failed");
            return;
        }
        updateNotificationIfChanged();
    }

    private void onWorkerEvidenceLost(String blocker) {
        if (!labRunning || stopping) {
            return;
        }
        lastStopReason = blocker == null ? "permissions_lost" : blocker;
        stopLab(lastStopReason);
    }

    private void onPreservationEmergency(long runtimeToken, String reason) {
        if (!runtime.isActive(runtimeToken)) {
            return; // stale callback from an older service runtime
        }
        WifiDirectBridgeCore c = core;
        if (c != null) {
            try {
                c.onPreservationUnsafe(reason);
            } catch (RuntimeException ignored) {
                // Emergency latching below still applies to the file worker.
            }
        }
        enqueueFileAction(bridge -> {
            bridge.cancelForSafety("guard_lost");
            bridge.publishIfDirty();
        });
        main.post(() -> {
            if (!runtime.isActive(runtimeToken)) {
                return;
            }
            publishCoreIfDirty();
            updateNotificationIfChanged();
        });
    }

    private void consumePendingRequest() {
        try {
            String json = WifiDirectBridgeFiles.consumeRequest(getFilesDir(),
                    WifiDirectBridgeProtocol.MAX_REQUEST_CHARS);
            if (json != null) {
                WifiDirectBridgeCore c = core;
                if (c != null) {
                    c.handleRequestJson(json);
                }
            }
        } catch (IOException ignored) {
            // Claimed request is dropped; host retries with a fresh command/seq.
        }
    }

    private void publishCoreIfDirty() {
        WifiDirectBridgeCore c = core;
        if (c == null || !c.isDirty() || c.statusJson() == null) {
            return;
        }
        try {
            WifiDirectBridgeFiles.writeStatus(getFilesDir(), c.statusJson());
            c.consumeDirty();
        } catch (IOException ignored) {
            // Keep dirty; next tick retries atomic write.
        }
    }

    private DirectFileBridge.BridgeSample sampleBridgeForFile(long nowElapsedMs) {
        WifiDirectBridgeCore c = core;
        if (c == null) {
            return new DirectFileBridge.BridgeSample(null, false, null, null, false);
        }
        synchronized (c) {
            WifiDirectEvidence value = c.evidence();
            return new DirectFileBridge.BridgeSample(c.sessionId(),
                    c.directFileBridgeAlive(nowElapsedMs),
                    value == null ? null : value.localIp,
                    value == null ? null : value.peerIp,
                    value != null && Boolean.TRUE.equals(value.groupMember));
        }
    }

    private DirectFileBridge.MonitorSample sampleMonitorForFile(long nowElapsedMs) {
        WifiDirectPreservationMonitor m = monitor;
        if (m == null) {
            return new DirectFileBridge.MonitorSample(0L, 0L, 0L, false);
        }
        WifiDirectMonitorEngine.Status status = m.latestStatus();
        if (status == null) {
            return new DirectFileBridge.MonitorSample(0L, 0L, 0L, false);
        }
        return new DirectFileBridge.MonitorSample(status.seq, status.sampledMs,
                status.elapsedMs, status.healthy);
    }

    private void enqueueFileAction(java.util.function.Consumer<DirectFileBridge> action) {
        final DirectFileBridge bridge = directFiles;
        final ScheduledExecutorService worker = directIo;
        final long token = runtime.activeToken();
        if (bridge == null || worker == null || worker.isShutdown() || token == 0L) {
            return;
        }
        try {
            worker.execute(() -> runtime.executeIfCurrent(token, () -> {
                try {
                    action.accept(bridge);
                    bridge.publishIfDirty();
                } catch (Throwable error) {
                    // Still holding this exact runtime generation inside
                    // executeIfCurrent: failure cleanup cannot touch newer state.
                    try {
                        bridge.cancelForSafety("guard_lost");
                        bridge.publishIfDirty();
                    } catch (Throwable ignored) {
                        // Fail closed; worker/service teardown covers cancellation.
                    }
                }
            }));
        } catch (RejectedExecutionException ignored) {
            // Worker already stopped during teardown.
        }
    }

    private boolean canActOnFile(boolean uiVisible) {
        return uiVisible && labRunning && !stopping
                && heartbeat.isActiveNow(SystemClock::elapsedRealtime);
    }

    // ------------------------------------------------------------------ binder-facing UI/state API

    boolean isLabRunning() {
        return labRunning;
    }

    boolean isStopping() {
        return stopping;
    }

    boolean isServiceEvidenceActive() {
        return heartbeat.isActiveNow(SystemClock::elapsedRealtime);
    }

    /** Explicit visible-UI stop request; cancels radio/file work fail-closed. */
    boolean requestStop(boolean uiVisible) {
        if (!uiVisible) {
            return false;
        }
        if (!labRunning && !foregroundStarted && !stopping) {
            return false;
        }
        stopLab("user_stop");
        return true;
    }

    void setSelectionMessage(String note) {
        selectionMessage = note == null ? "" : note;
    }

    void setSaveMessage(String note) {
        saveMessage = note == null ? "" : note;
    }

    /** Visible-UI gate before launching ACTION_OPEN_DOCUMENT. */
    boolean canLaunchSendPicker(boolean uiVisible) {
        if (!uiVisible) {
            return false;
        }
        if (!labRunning || stopping || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
            selectionMessage = "Start the background lab first; selection unavailable.";
            return false;
        }
        if (stagingSelection || savingReceived) {
            return false;
        }
        if (!radioIdleForLocalPicker()) {
            selectionMessage = "Radio session is active or tearing down; wait for verified "
                    + "radio shutdown before choosing a file.";
            return false;
        }
        if (hasLiveFileSession()) {
            selectionMessage = "Wait for the current file session before choosing a file.";
            return false;
        }
        return true;
    }

    long heartbeatLastBeatMs() {
        return heartbeat.lastBeatMs();
    }

    boolean hasCoreSession() {
        WifiDirectBridgeCore c = core;
        return c != null && c.hasSession();
    }

    String coreSessionId() {
        WifiDirectBridgeCore c = core;
        return c == null ? null : c.sessionId();
    }

    String coreState() {
        WifiDirectBridgeCore c = core;
        return c == null ? null : c.state();
    }

    String coreReason() {
        WifiDirectBridgeCore c = core;
        return c == null ? null : c.reason();
    }

    String coreConfigCode() {
        WifiDirectBridgeCore c = core;
        if (c == null) {
            return null;
        }
        Config config = c.config();
        return config == null ? null : config.code;
    }

    boolean coreApproved() {
        WifiDirectBridgeCore c = core;
        return c != null && c.isApproved();
    }

    boolean coreCleanupVerified() {
        WifiDirectBridgeCore c = core;
        return c != null && c.cleanupVerified();
    }

    String corePeerForUi() {
        WifiDirectBridgeCore c = core;
        return c == null ? null : c.peerForUi();
    }

    WifiDirectEvidence coreEvidence() {
        WifiDirectBridgeCore c = core;
        return c == null ? WifiDirectEvidence.unknown() : c.evidence();
    }

    boolean coreCanApprove(boolean uiVisible) {
        WifiDirectBridgeCore c = core;
        if (c == null || !uiVisible || !labRunning || stopping || peerSelection.isDiscoveryActive()
                || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
            return false;
        }
        syncPeerSelectionWithCore();
        if (!c.canApprove(uiVisible)) {
            return false;
        }
        Config config = c.config();
        if (config != null && config.isJoin()
                && !WifiDirectPeerSelection.approvalAllowed(config, c.sessionId(),
                        c.peerForUi(), peerSelection)) {
            return false;
        }
        return true;
    }

    boolean coreCanDeny(boolean uiVisible) {
        WifiDirectBridgeCore c = core;
        return c != null && uiVisible && labRunning && !stopping
                && heartbeat.isActiveNow(SystemClock::elapsedRealtime)
                && c.canDeny(uiVisible);
    }

    boolean approveSession(boolean uiVisible) {
        WifiDirectBridgeCore c = core;
        if (c == null || !uiVisible || !labRunning || stopping || peerSelection.isDiscoveryActive()
                || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
            return false;
        }
        syncPeerSelectionWithCore();
        Config config = c.config();
        if (config != null && config.isJoin()
                && !WifiDirectPeerSelection.approvalAllowed(config, c.sessionId(),
                        c.peerForUi(), peerSelection)) {
            // Join configurations (B1-B/B1-D) require a visible manual tap on
            // a discovered peer whose P2P address matches the supervisor's
            // manually entered Windows GO MAC for this exact session.
            peerSelection.setApprovalMessage(peerSelection.hasSelection()
                    ? "Approval locked: the selected discovered peer does not match this "
                    + "session's requested Windows GO P2P MAC. Select the matching peer."
                    : "Approval locked: find the Windows GO, then select its discovered "
                    + "peer entry below. It must match the requested P2P MAC.");
            return false;
        }
        peerSelection.setApprovalMessage("");
        boolean changed = c.approve(uiVisible);
        if (changed) {
            publishCoreIfDirty();
        }
        return changed;
    }

    // ------------------------------------------------------------------ manual peer discovery / selection

    /** Syncs selection with the current core session so stale selections never carry over. */
    private void syncPeerSelectionWithCore() {
        WifiDirectBridgeCore c = core;
        String sessionId = null;
        if (c != null) {
            String state = c.state();
            boolean terminal = WifiDirectBridgeProtocol.STATE_STOPPED.equals(state)
                    || WifiDirectBridgeProtocol.STATE_ERROR.equals(state);
            if (!terminal) {
                sessionId = c.sessionId();
            }
        }
        peerSelection.syncSession(sessionId);
    }

    /** True when peer discovery may safely run without overlapping radio work. */
    boolean discoveryAllowed() {
        if (!labRunning || stopping
                || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
            return false;
        }
        WifiDirectBenchAdapter a = adapter;
        if (a != null && a.isRunning()) {
            return false;
        }
        WifiDirectBridgeCore c = core;
        if (c == null || !c.hasSession()) {
            return true;
        }
        Config config = c.config();
        String state = c.state();
        if (config != null && config.isJoin()
                && WifiDirectBridgeProtocol.STATE_PENDING.equals(state)) {
            return true;
        }
        return WifiDirectBridgeProtocol.radioIdleForLocalPicker(state,
                c.cleanupVerified(), false);
    }

    /** True while a radio group/connection is active or tearing down. */
    boolean radioBusy() {
        WifiDirectBenchAdapter a = adapter;
        if (a != null && a.isRunning()) {
            return true;
        }
        WifiDirectBridgeCore c = core;
        if (c == null) {
            return false;
        }
        String state = c.state();
        return WifiDirectBridgeProtocol.STATE_STARTING.equals(state)
                || WifiDirectBridgeProtocol.STATE_CONNECTED.equals(state)
                || WifiDirectBridgeProtocol.STATE_STOPPING.equals(state);
    }

    /** Starts a fresh bounded discovery run from the visible UI; returns id or 0. */
    synchronized long beginPeerDiscovery() {
        if (!discoveryAllowed()) {
            return 0L;
        }
        long now = SystemClock.elapsedRealtime();
        WifiDirectPreservationMonitor m = monitor;
        if (m == null || !m.isBaselineHealthy(now)) {
            return 0L;
        }
        expireStalePeerDiscovery(now);
        if (peerSelection.isDiscoveryActive()) {
            return 0L;
        }
        discoveryCounter = discoveryCounter == Long.MAX_VALUE ? 1L : discoveryCounter + 1L;
        peerSelection.beginDiscovery(discoveryCounter);
        discoveryStartedMs = now;
        return discoveryCounter;
    }

    /** A lost Activity callback cannot leave discovery marked active forever. */
    private void expireStalePeerDiscovery(long now) {
        if (peerSelection.isDiscoveryActive() && discoveryStartedMs > 0L
                && now - discoveryStartedMs > 25_000L) {
            peerSelection.endDiscovery(peerSelection.discoveryId(),
                    "Discovery timed out; stop unverified.", false);
        }
    }

    void updatePeerDiscoveryLocalAddress(long id, String address) {
        peerSelection.updateLocalAddress(id, address);
    }

    void updatePeerDiscoveryPeers(long id, List<WifiDirectPeerSelection.DiscoveredPeer> peers) {
        peerSelection.updatePeers(id, peers);
    }

    void endPeerDiscovery(long id, String message, boolean stopped) {
        peerSelection.endDiscovery(id, message, stopped);
    }

    long currentPeerDiscoveryId() {
        return peerSelection.discoveryId();
    }

    boolean peerDiscoveryActive() {
        return peerSelection.isDiscoveryActive();
    }

    String localP2pAddress() {
        return peerSelection.localAddress();
    }

    List<WifiDirectPeerSelection.DiscoveredPeer> discoveredPeers() {
        return peerSelection.peers();
    }

    String selectedPeerAddress() {
        return peerSelection.selectedAddress();
    }

    String selectedPeerName() {
        return peerSelection.selectedName();
    }

    boolean peerSelectionMatchesCore() {
        WifiDirectBridgeCore c = core;
        syncPeerSelectionWithCore();
        return c != null && WifiDirectPeerSelection.approvalAllowed(c.config(),
                c.sessionId(), c.peerForUi(), peerSelection);
    }

    String peerDiscoveryMessage() {
        return peerSelection.discoveryMessage();
    }

    String peerApprovalMessage() {
        return peerSelection.approvalMessage();
    }

    /** Visible manual tap on one discovered peer; binds it to the pending join session. */
    synchronized boolean selectDiscoveredPeer(long id, String address, boolean uiVisible) {
        if (!uiVisible || !labRunning || stopping
                || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
            return false;
        }
        WifiDirectBridgeCore c = core;
        if (c == null || c.sessionId() == null || c.config() == null
                || !c.config().isJoin()
                || !WifiDirectBridgeProtocol.STATE_PENDING.equals(c.state())) {
            peerSelection.setApprovalMessage(
                    "Selection unavailable: wait for a pending Windows GO (join) session.");
            return false;
        }
        syncPeerSelectionWithCore();
        boolean selected = peerSelection.select(id, address, uiVisible, c.sessionId(), true);
        if (!selected) {
            peerSelection.setApprovalMessage(
                    "Selection rejected: choose one currently discovered peer entry.");
            return false;
        }
        peerSelection.setApprovalMessage("");
        return true;
    }

    /** Visible clear of the manual selection; approval re-locks for join sessions. */
    synchronized boolean clearDiscoveredPeerSelection(boolean uiVisible) {
        if (!uiVisible || !labRunning || stopping
                || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
            return false;
        }
        return peerSelection.clearSelection(uiVisible);
    }

    boolean denySession(boolean uiVisible) {
        WifiDirectBridgeCore c = core;
        if (c == null || !uiVisible || !labRunning || stopping
                || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
            return false;
        }
        boolean changed = c.deny(uiVisible);
        if (changed) {
            publishCoreIfDirty();
        }
        return changed;
    }

    boolean adapterRunning() {
        WifiDirectBenchAdapter a = adapter;
        return a != null && a.isRunning();
    }

    WifiDirectMonitorEngine.Status monitorStatus() {
        WifiDirectPreservationMonitor m = monitor;
        return m == null ? null : m.latestStatus();
    }

    boolean monitorBaselineHealthy(long nowElapsedMs) {
        WifiDirectPreservationMonitor m = monitor;
        return m != null && m.isBaselineHealthy(nowElapsedMs);
    }

    String monitorPublishedJson() {
        WifiDirectPreservationMonitor m = monitor;
        return m == null ? null : m.latestPublishedJson();
    }

    String platformPublishedJson() {
        WifiDirectPreservationMonitor m = monitor;
        return m == null ? null : m.latestPublishedPlatformJson();
    }

    boolean radioIdleForLocalPicker() {
        WifiDirectBridgeCore c = core;
        if (c == null) {
            return false;
        }
        String state = c.state();
        boolean cleanupVerified = c.cleanupVerified();
        WifiDirectBenchAdapter a = adapter;
        return WifiDirectBridgeProtocol.radioIdleForLocalPicker(state, cleanupVerified,
                a != null && a.isRunning());
    }

    DirectFileBridge.Snapshot fileSnapshot() {
        DirectFileBridge bridge = directFiles;
        DirectFileBridge.Snapshot snap = bridge == null
                ? DirectFileBridge.Snapshot.idle() : bridge.snapshot();
        if (snap.selected && snap.send && snap.session != null) {
            stagedSelection = null;
            if (!stagingSelection && selectionMessage.startsWith("Staged local send file")) {
                selectionMessage = "Local send selection consumed once by the current session.";
            }
        }
        return snap;
    }

    boolean hasLiveFileSession() {
        DirectFileBridge bridge = directFiles;
        return bridge != null && bridge.hasLiveSession();
    }

    DirectFileSelection.Selection stagedSelection() {
        return stagedSelection;
    }

    String selectionMessage() {
        return selectionMessage;
    }

    boolean stagingSelection() {
        return stagingSelection;
    }

    String saveMessage() {
        return saveMessage;
    }

    boolean savingReceived() {
        return savingReceived;
    }

    boolean approvePendingFile(boolean uiVisible) {
        if (!canActOnFile(uiVisible)) {
            return false;
        }
        enqueueFileAction(bridge -> bridge.approvePending(uiVisible));
        return true;
    }

    boolean denyPendingFile(boolean uiVisible) {
        if (!canActOnFile(uiVisible)) {
            return false;
        }
        enqueueFileAction(bridge -> bridge.denyPending(uiVisible));
        return true;
    }

    boolean acceptOffer(boolean uiVisible) {
        if (!canActOnFile(uiVisible)) {
            return false;
        }
        enqueueFileAction(bridge -> bridge.acceptOffer(uiVisible));
        return true;
    }

    boolean declineOffer(boolean uiVisible) {
        if (!canActOnFile(uiVisible)) {
            return false;
        }
        enqueueFileAction(bridge -> bridge.declineOffer(uiVisible));
        return true;
    }

    boolean cancelFileByLocalUser(boolean uiVisible) {
        if (!uiVisible || !labRunning || stopping) {
            return false;
        }
        enqueueFileAction(DirectFileBridge::cancelByLocalUser);
        return true;
    }

    void setUiVisibility(boolean resumed, boolean windowFocused) {
        uiResumed = resumed;
        uiWindowFocused = resumed && windowFocused;
        WifiDirectPreservationMonitor m = monitor;
        if (m != null) {
            m.setUiVisibility(uiResumed, uiWindowFocused);
        }
    }

    /** Resets local send selection from an explicit visible button click. */
    boolean clearSendSelection(boolean uiVisible) {
        if (!canActOnFile(uiVisible)) {
            return false;
        }
        DirectFileBridge bridge = directFiles;
        if (bridge == null || bridge.hasLiveSession()) {
            selectionMessage = "Wait for the current file session before clearing the selection.";
            return false;
        }
        if (!radioIdleForLocalPicker()) {
            selectionMessage = "Radio session is active or tearing down; wait for verified "
                    + "radio shutdown before clearing the selection.";
            return false;
        }
        enqueueFileAction(ignored -> {
            if (!labRunning || stopping || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
                DirectFileSelection.invalidate(getFilesDir());
                stagedSelection = null;
                return;
            }
            DirectFileSelection.invalidate(getFilesDir());
            stagedSelection = null;
            selectionMessage = "Cleared local send selection (generated fixture mode).";
        });
        return true;
    }

    /**
     * Stages a document returned by the system ACTION_OPEN_DOCUMENT picker
     * (launched only from a genuine visible UI action). The content URI is
     * read on the service's dedicated file worker; no remote request supplies
     * a URI or path.
     */
    boolean stageSelectedFile(final Uri uri, final String displayName) {
        if (uri == null || !"content".equals(uri.getScheme())) {
            selectionMessage = "Selection rejected (content URI required); nothing staged.";
            return false;
        }
        if (!labRunning || stopping || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
            selectionMessage = "Lab service active evidence is not current; selection discarded.";
            return false;
        }
        if (stagingSelection || savingReceived) {
            return false;
        }
        DirectFileBridge bridge = directFiles;
        if (bridge == null || bridge.hasLiveSession()) {
            selectionMessage = "Wait for the current file session before choosing a file.";
            return false;
        }
        if (!radioIdleForLocalPicker()) {
            selectionMessage = "Radio session is active or tearing down; wait for verified "
                    + "radio shutdown before choosing a file.";
            return false;
        }
        final ContentResolver resolver = getContentResolver();
        stagingSelection = true;
        selectionMessage = "Staging selected document privately (bounded copy + SHA-256)…";
        enqueueFileAction(ignored -> {
            if (!labRunning || stopping || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
                DirectFileSelection.invalidate(getFilesDir());
                stagedSelection = null;
                stagingSelection = false;
                selectionMessage = "Lab service is not active; selection discarded.";
                return;
            }
            DirectFileSelection.Selection staged = null;
            String note;
            try {
                String name = displayName != null ? displayName : uri.getLastPathSegment();
                try (InputStream in = resolver.openInputStream(uri)) {
                    if (in == null) {
                        throw new IOException("unreadable_file");
                    }
                    staged = DirectFileSelection.stage(getFilesDir(), name, in);
                }
                note = "Staged local send file; waits for a matching selected trial request.";
            } catch (Throwable error) {
                DirectFileSelection.invalidate(getFilesDir());
                staged = null;
                note = "Selection rejected (" + safeCode(error == null ? null : error.getMessage(),
                        "unreadable_file") + "); nothing staged.";
            }
            if (!labRunning || stopping || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
                DirectFileSelection.invalidate(getFilesDir());
                stagedSelection = null;
                selectionMessage = "Lab service is not active; selection discarded.";
                stagingSelection = false;
                return;
            }
            stagedSelection = staged;
            selectionMessage = note;
            stagingSelection = false;
        });
        return true;
    }

    /**
     * Verifies and exports a received selected file to the user-chosen
     * ACTION_CREATE_DOCUMENT URI. Caller (Activity) only launches the picker
     * after the host's verified close plus verified radio shutdown; this method
     * revalidates the same state on the owning worker.
     */
    boolean saveReceivedCopy(final Uri target, final String session, final String name,
            final String sha256, final long bytes, final String receipt) {
        if (target == null || !"content".equals(target.getScheme())) {
            saveMessage = "Save unavailable: no document destination; no copy written.";
            return false;
        }
        if (!labRunning || stopping || savingReceived || stagingSelection
                || !heartbeat.isActiveNow(SystemClock::elapsedRealtime)) {
            return false;
        }
        if (!radioIdleForLocalPicker()) {
            saveMessage = "File closed. Save unlocks only after the radio session has shut "
                    + "down and cleanup is verified.";
            return false;
        }
        DirectFileBridge bridge = directFiles;
        DirectFileBridge.Snapshot current = bridge == null ? null : bridge.snapshot();
        if (current == null || !DirectFileBridge.PHASE_CLOSED.equals(current.phase)
                || current.session == null || !current.session.equals(session)
                || !current.verified || current.send || !current.selected
                || current.fileName == null || current.receipt == null
                || current.bytes != bytes || !current.fileName.equals(name)
                || current.sha256 == null || !current.sha256.equals(sha256)
                || !current.sha256.equals(current.expectedSha256)) {
            saveMessage = "Save cancelled: file close or verified radio shutdown is no "
                    + "longer current.";
            return false;
        }
        final ContentResolver resolver = getContentResolver();
        savingReceived = true;
        saveMessage = "Saving verified copy…";
        enqueueFileAction(fileBridge -> {
            DirectFileBridge.Snapshot latest = fileBridge.snapshot();
            boolean stillCurrent = labRunning && !stopping
                    && heartbeat.isActiveNow(SystemClock::elapsedRealtime)
                    && radioIdleForLocalPicker()
                    && latest != null && DirectFileBridge.PHASE_CLOSED.equals(latest.phase)
                    && session != null && session.equals(latest.session)
                    && latest.verified && !latest.send && latest.selected
                    && latest.fileName != null && latest.fileName.equals(name)
                    && latest.receipt != null && latest.bytes == bytes
                    && latest.sha256 != null && latest.sha256.equals(sha256)
                    && sha256.equals(latest.expectedSha256);
            if (!stillCurrent) {
                savingReceived = false;
                saveMessage = "Save cancelled: file close or verified radio shutdown is no longer current.";
                return;
            }
            String note;
            try {
                DirectFileTestFiles.verifyReceived(getFilesDir(), session, bytes, sha256,
                        name, receipt);
                try (OutputStream out = resolver.openOutputStream(target, "wt")) {
                    if (out == null) {
                        throw new IOException("target_unavailable");
                    }
                    DirectFileTestFiles.saveVerifiedReceived(getFilesDir(), session, bytes,
                            sha256, name, receipt, out);
                }
                note = "Saved verified copy of " + name + " (" + bytes
                        + " bytes). Private receipt retained.";
            } catch (Throwable error) {
                note = "Save failed (" + safeCode(error == null ? null : error.getMessage(),
                        "save_failed") + "); no copy confirmed.";
            }
            savingReceived = false;
            saveMessage = note;
        });
        return true;
    }

    private static String safeCode(String value, String fallback) {
        if (value != null && value.matches("[a-z0-9_.-]{1,64}")) {
            return value;
        }
        return fallback;
    }

    /** Queries provider display name only after the local picker returned a URI. */
    String queryDisplayName(Uri uri) {
        if (uri == null) {
            return null;
        }
        String name = null;
        try (Cursor cursor = getContentResolver().query(uri,
                new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (index >= 0 && !cursor.isNull(index)) {
                    name = cursor.getString(index);
                }
            }
        } catch (RuntimeException ignored) {
            // Fall through to URI segment; same strict name rules apply.
        }
        if (name == null) {
            name = uri.getLastPathSegment();
        }
        return name;
    }

    /** Thin in-process facade over the real debug Wi-Fi Direct adapter. */
    private final class AdapterRadio implements WifiDirectBridgeCore.Radio {
        @Override
        public StartResult start(Config config, WifiDirectContract.Authorization authorization,
                MonitoringLease lease, String peer, WifiDirectBridgeCore.OutcomeCallback callback) {
            WifiDirectBenchAdapter a = adapter;
            if (a == null) {
                return StartResult.refused("adapter_unavailable");
            }
            return a.start(config, authorization, lease, peer,
                    outcome -> callback.onFinished(outcome));
        }

        @Override
        public void refreshLease(MonitoringLease lease, long nowElapsedMs, long ttlMs) {
            try {
                lease.refresh(nowElapsedMs, ttlMs);
            } catch (RuntimeException ignored) {
                // Core monotonic deadline remains authoritative.
            }
        }

        @Override
        public void cancel(String reason) {
            WifiDirectBenchAdapter a = adapter;
            if (a != null) {
                a.cancel(reason);
            }
        }

        @Override
        public boolean isActive() {
            WifiDirectBenchAdapter a = adapter;
            return a != null && a.isActive();
        }

        @Override
        public Outcome currentOutcome() {
            WifiDirectBenchAdapter a = adapter;
            return a == null ? null : a.outcome();
        }

        @Override
        public void requestEvidence(String session, long generation, long requestedAtMs,
                WifiDirectBridgeCore.EvidenceCallback callback) {
            WifiDirectBenchAdapter a = adapter;
            if (a == null) {
                callback.onEvidence(session, generation, requestedAtMs,
                        WifiDirectEvidence.unknown());
                return;
            }
            a.requestEvidence(evidence -> callback.onEvidence(session, generation,
                    requestedAtMs, evidence));
        }
    }
}
