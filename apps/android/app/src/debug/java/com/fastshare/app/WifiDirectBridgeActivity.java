package com.fastshare.app;

import android.app.Activity;
import android.app.ActivityManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import com.fastshare.app.WifiDirectContract.Config;

import java.util.Locale;

/**
 * Debug-only UI/binding for the v0.6B Wi-Fi Direct background lab.
 *
 * <p>Explicitly launched (.WifiDirectBridgeActivity); never reads intent
 * extras to authorize. This Activity no longer owns the radio adapter, bridge
 * core, preservation monitor, file worker or session state. Those are owned
 * by the user-started {@link WifiDirectLabService} (debug-only
 * connectedDevice|location foreground service with an ongoing visible
 * notification and Stop action) and survive Activity pause/background/rebind.
 *
 * <p>Explicit radio approval/deny, file send confirmation/denial, offer
 * accept/decline, cancel and local document pickers are enabled and accepted
 * only for genuine visible UI actions: resumed AND window-focused AND exact
 * foreground process importance AND not destroyed, passed as an explicit
 * boolean that nothing remote can supply. No permission is requested or
 * granted here.
 *
 * <p>Activity lifecycle only updates UI and real foreground telemetry
 * (monitor platform.json foreground). Pausing this screen does not stop or
 * cancel the service-owned session; stopping the service (notification action
 * or visible Stop button), worker heartbeat loss, permission loss or monitor
 * emergency does, fail-closed.
 */
public final class WifiDirectBridgeActivity extends Activity {
    private static final long TICK_MS = 100L;
    private static final int REQUEST_SELECT_SEND_FILE = 4101;
    private static final int REQUEST_SAVE_RECEIVED_FILE = 4102;
    private static final int REQUEST_NEARBY_WIFI_PERMISSION = 4103;

    private final Handler main = new Handler(Looper.getMainLooper());
    private WifiDirectLabService lab;
    private boolean bound;
    private boolean boundRequested;
    private TextView titleView;
    private TextView instructionsView;
    private TextView statusView;
    private Button startLabButton;
    private Button stopLabButton;
    private Button approveButton;
    private Button denyButton;
    private volatile boolean resumed;
    private volatile boolean windowFocused;
    private volatile boolean destroyed;
    private DirectVisibility visibility;
    private DirectVisibility peerDiscovery;
    private long peerDiscoveryId;
    private TextView discoveryStatusView;
    private Button permissionButton;
    private Button discoverPeersButton;
    private Button clearPeerSelectionButton;
    private LinearLayout discoveredPeersContainer;
    private String lastPeerListSignature = "";
    private TextView fileStatusView;
    private ProgressBar fileProgressView;
    private Button fileConfirmButton;
    private Button fileDenyButton;
    private Button offerAcceptButton;
    private Button offerDeclineButton;
    private Button cancelFileButton;
    private TextView selectionView;
    private Button selectFileButton;
    private Button clearSelectionButton;
    private Button saveReceivedButton;
    private TextView saveStatusView;
    private String pendingSaveSession;
    private String pendingSaveName;
    private String pendingSaveSha256;
    private String pendingSaveReceipt;
    private long pendingSaveBytes;
    private String localMessage = "";
    private boolean ticking;

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder service) {
            if (destroyed) {
                return;
            }
            if (!(service instanceof WifiDirectLabService.LocalBinder)) {
                return;
            }
            lab = ((WifiDirectLabService.LocalBinder) service).getService();
            bound = true;
            syncUiVisibility();
            startUiTicker();
            updateUi();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            bound = false;
            lab = null;
            updateUiSafely();
        }
    };

    /** UI-only refresh ticker. It never ticks the core/worker/monitor. */
    private final Runnable tickRunnable = new Runnable() {
        @Override
        public void run() {
            if (!ticking || destroyed) {
                return;
            }
            syncUiVisibility();
            WifiDirectLabService service = lab;
            if (peerDiscovery != null && (!bound || service == null
                    || !service.isLabRunning() || service.isStopping()
                    || service.radioBusy() || !service.discoveryAllowed())) {
                // Stop radio discovery as soon as the lab stops, the radio
                // becomes busy, or the preservation baseline is not healthy.
                peerDiscovery.stop();
            }
            updateUi();
            main.postDelayed(this, TICK_MS);
        }
    };

    private void startUiTicker() {
        if (destroyed) {
            return;
        }
        ticking = true;
        main.removeCallbacks(tickRunnable);
        main.post(tickRunnable);
    }

    private void stopUiTicker() {
        ticking = false;
        main.removeCallbacks(tickRunnable);
    }

    private int currentImportance() {
        try {
            ActivityManager manager = getSystemService(ActivityManager.class);
            if (manager == null) {
                return -1;
            }
            ActivityManager.RunningAppProcessInfo info =
                    new ActivityManager.RunningAppProcessInfo();
            ActivityManager.getMyMemoryState(info);
            return info.importance;
        } catch (RuntimeException error) {
            return -1;
        }
    }

    /**
     * Genuine visible UI action gate. Uses real Activity lifecycle/focus fields
     * and live window/process foreground state; service active evidence is
     * separate and never makes this true.
     */
    private boolean isUiVisibleNow() {
        boolean focused = windowFocused && hasWindowFocus();
        return WifiDirectLabPolicy.genuineUiVisible(resumed, focused, destroyed,
                currentImportance());
    }

    /** Real foreground telemetry forwarded to the service monitor (platform.json only). */
    private void syncUiVisibility() {
        WifiDirectLabService service = lab;
        if (service != null && bound) {
            boolean alive = resumed && !destroyed;
            service.setUiVisibility(alive, alive && windowFocused && hasWindowFocus());
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        if (!boundRequested) {
            try {
                boundRequested = bindService(
                        new Intent(this, WifiDirectLabService.class), connection,
                        Context.BIND_AUTO_CREATE);
            } catch (RuntimeException error) {
                boundRequested = false;
            }
        }
    }

    @Override
    protected void onStop() {
        // Keep the local binding through stop/picker returns so a returned
        // selection/save result is delivered to the same service-owned worker.
        // The started foreground service owns all work; pause/stop never cancels it.
        syncUiVisibility(false, false);
        stopUiTicker();
        super.onStop();
    }

    private void syncUiVisibility(boolean active, boolean focused) {
        WifiDirectLabService service = lab;
        if (service != null && bound) {
            service.setUiVisibility(active && !destroyed, active && focused && !destroyed);
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();
        updateUi();
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = Math.round(16 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        titleView = new TextView(this);
        titleView.setTextSize(20f);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setText(format("Wi-Fi Direct background lab (debug)"));
        root.addView(titleView);

        instructionsView = new TextView(this);
        instructionsView.setTextSize(14f);
        instructionsView.setPadding(0, pad / 2, 0, pad / 2);
        instructionsView.setText(format(
                "Tap Start background lab below every time you want a lab run. It starts a "
                        + "debug foreground service (connected devices + location types) with an "
                        + "ongoing visible notification and Stop action. Before starting, enable "
                        + "in Android Settings yourself: Precise location while using the app, "
                        + "Location, and Notifications for this debug lab, including the "
                        + "FastShare Direct lab channel. The app never grants "
                        + "permissions, never asks for background location and never requests "
                        + "GPS fixes. The service owns the radio bridge, preservation monitor, "
                        + "file worker and selection state while this screen pauses, goes to the "
                        + "background or rebinds. Local approvals, offer acceptance and document "
                        + "pickers work only from genuine visible UI actions. The Nearby devices "
                        + "permission is requested only when you tap its visible button, through "
                        + "the normal Android prompt; the app never grants it silently and never "
                        + "changes Location or other settings. For a Windows GO (B1-D) request, "
                        + "find the Windows PC in the peer list. Enter its P2P address on the "
                        + "PC, then select the discovered Windows PC entry that matches the "
                        + "requested P2P MAC before local approval. Stop the lab from "
                        + "the notification or the Stop button to cancel everything fail-closed. "
                        + "No intent extras are accepted; the host writes private "
                        + "files/direct-bridge/request.json via adb run-as."));
        root.addView(instructionsView);

        startLabButton = new Button(this);
        startLabButton.setText(format("Start background lab (foreground service)"));
        startLabButton.setOnClickListener(v -> requestStartLab());
        root.addView(startLabButton);

        stopLabButton = new Button(this);
        stopLabButton.setText(format("Stop background lab and cancel sessions"));
        stopLabButton.setOnClickListener(v -> requestStopLab());
        root.addView(stopLabButton);

        statusView = new TextView(this);
        statusView.setTextSize(13f);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setPadding(0, pad / 2, 0, pad / 2);
        statusView.setText(format("Background lab: stopped."));
        root.addView(statusView);

        approveButton = new Button(this);
        approveButton.setText(format("Approve this radio session locally"));
        approveButton.setOnClickListener(v -> {
            boolean visible = isUiVisibleNow();
            if (!visible) {
                return;
            }
            WifiDirectLabService service = lab;
            boolean approved = service != null && service.approveSession(visible);
            if (approved) {
                // Stop discovery before the host starts group formation; the
                // approved session itself stays owned by the background service.
                stopPeerDiscovery("");
            }
            updateUi();
        });
        root.addView(approveButton);

        denyButton = new Button(this);
        denyButton.setText(format("Deny / cancel pending radio session"));
        denyButton.setOnClickListener(v -> {
            boolean visible = isUiVisibleNow();
            if (!visible) {
                return;
            }
            WifiDirectLabService service = lab;
            if (service != null) {
                service.denySession(visible);
            }
            updateUi();
        });
        root.addView(denyButton);

        discoveryStatusView = new TextView(this);
        discoveryStatusView.setTextSize(13f);
        discoveryStatusView.setTypeface(Typeface.MONOSPACE);
        discoveryStatusView.setPadding(0, pad / 2, 0, pad / 4);
        discoveryStatusView.setText(format("B1-D Windows GO manual selection: service not bound."));
        root.addView(discoveryStatusView);

        permissionButton = new Button(this);
        permissionButton.setText(format("Allow Nearby devices permission (system prompt)"));
        permissionButton.setOnClickListener(v -> requestNearbyPermission());
        root.addView(permissionButton);

        discoverPeersButton = new Button(this);
        discoverPeersButton.setText(format("Find Windows GO peers · 18 seconds"));
        discoverPeersButton.setOnClickListener(v -> togglePeerDiscovery());
        root.addView(discoverPeersButton);

        clearPeerSelectionButton = new Button(this);
        clearPeerSelectionButton.setText(format("Clear selected discovered peer"));
        clearPeerSelectionButton.setOnClickListener(v -> clearSelectedPeer());
        root.addView(clearPeerSelectionButton);

        discoveredPeersContainer = new LinearLayout(this);
        discoveredPeersContainer.setOrientation(LinearLayout.VERTICAL);
        root.addView(discoveredPeersContainer);

        fileStatusView = new TextView(this);
        fileStatusView.setTextSize(13f);
        fileStatusView.setTypeface(Typeface.MONOSPACE);
        fileStatusView.setPadding(0, pad / 2, 0, pad / 4);
        fileStatusView.setText(format("Direct file test: idle."));
        root.addView(fileStatusView);

        fileProgressView = new ProgressBar(this, null,
                android.R.attr.progressBarStyleHorizontal);
        fileProgressView.setMax(1);
        fileProgressView.setProgress(0);
        root.addView(fileProgressView);

        selectionView = new TextView(this);
        selectionView.setTextSize(13f);
        selectionView.setTypeface(Typeface.MONOSPACE);
        selectionView.setPadding(0, pad / 2, 0, pad / 4);
        selectionView.setText(format("Local send selection: none (generated fixture mode)."));
        root.addView(selectionView);

        selectFileButton = new Button(this);
        selectFileButton.setText(format("Select single file to send (system picker)"));
        selectFileButton.setOnClickListener(v -> chooseSendFile());
        root.addView(selectFileButton);

        clearSelectionButton = new Button(this);
        clearSelectionButton.setText(format("Clear local send selection"));
        clearSelectionButton.setOnClickListener(v -> clearSendSelection());
        root.addView(clearSelectionButton);

        fileConfirmButton = new Button(this);
        fileConfirmButton.setText(format("Confirm local file send"));
        fileConfirmButton.setOnClickListener(v -> {
            boolean visible = isUiVisibleNow();
            if (!visible) {
                return;
            }
            WifiDirectLabService service = lab;
            if (service != null) {
                service.approvePendingFile(visible);
            }
            updateUi();
        });
        root.addView(fileConfirmButton);

        fileDenyButton = new Button(this);
        fileDenyButton.setText(format("Deny local file send"));
        fileDenyButton.setOnClickListener(v -> {
            boolean visible = isUiVisibleNow();
            if (!visible) {
                return;
            }
            WifiDirectLabService service = lab;
            if (service != null) {
                service.denyPendingFile(visible);
            }
            updateUi();
        });
        root.addView(fileDenyButton);

        offerAcceptButton = new Button(this);
        offerAcceptButton.setText(format("Accept this offered test file locally"));
        offerAcceptButton.setOnClickListener(v -> {
            boolean visible = isUiVisibleNow();
            if (!visible) {
                return;
            }
            WifiDirectLabService service = lab;
            if (service != null) {
                service.acceptOffer(visible);
            }
            updateUi();
        });
        root.addView(offerAcceptButton);

        offerDeclineButton = new Button(this);
        offerDeclineButton.setText(format("Decline this offered test file locally"));
        offerDeclineButton.setOnClickListener(v -> {
            boolean visible = isUiVisibleNow();
            if (!visible) {
                return;
            }
            WifiDirectLabService service = lab;
            if (service != null) {
                service.declineOffer(visible);
            }
            updateUi();
        });
        root.addView(offerDeclineButton);

        cancelFileButton = new Button(this);
        cancelFileButton.setText(format("Cancel direct file test"));
        cancelFileButton.setOnClickListener(v -> {
            boolean visible = isUiVisibleNow();
            if (!visible) {
                return;
            }
            WifiDirectLabService service = lab;
            if (service != null) {
                service.cancelFileByLocalUser(visible);
            }
            updateUi();
        });
        root.addView(cancelFileButton);

        saveStatusView = new TextView(this);
        saveStatusView.setTextSize(13f);
        saveStatusView.setTypeface(Typeface.MONOSPACE);
        saveStatusView.setPadding(0, pad / 2, 0, pad / 4);
        saveStatusView.setVisibility(ViewGroup.GONE);
        root.addView(saveStatusView);

        saveReceivedButton = new Button(this);
        saveReceivedButton.setText(format("Save verified received copy…"));
        saveReceivedButton.setVisibility(ViewGroup.GONE);
        saveReceivedButton.setOnClickListener(v -> requestSaveReceivedCopy());
        root.addView(saveReceivedButton);
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            Button scan = new Button(this);
            scan.setText("Check Direct visibility · 18 seconds");
            TextView detail = new TextView(this);
            detail.setText("Nearby devices may see this phone. No connection or file transfer.");
            scan.setOnClickListener(v -> {
                if (visibility != null) { visibility.stop(); return; }
                if (peerDiscovery != null) { detail.setText("Stop the Windows GO peer discovery first."); return; }
                if (!scanSafe()) { detail.setText("Wait for healthy checks with the background lab running and this screen visible."); return; }
                scan.setText("Stop discovery");
                detail.setText("Checking nearby Wi-Fi Direct visibility…");
                visibility = new DirectVisibility(this, this::scanSafe, message -> {
                    visibility = null;
                    detail.setText(message);
                    scan.setText("Check Direct visibility · 18 seconds");
                });
                visibility.start(this);
            });
            root.addView(scan);
            root.addView(detail);
        }

        ScrollView scroll = new ScrollView(this);
        scroll.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        setContentView(scroll);
    }

    private static String format(String text) {
        return String.format(Locale.US, "%s", text);
    }

    private void requestStartLab() {
        boolean visible = isUiVisibleNow();
        if (!visible) {
            return;
        }
        WifiDirectLabService service = lab;
        if (service != null && (service.isLabRunning() || service.isStopping())) {
            return;
        }
        String blocker = WifiDirectLabService.startBlocker(this);
        if (blocker != null) {
            localMessage = WifiDirectLabPolicy.explanation(blocker);
            updateUi();
            return;
        }
        try {
            Intent intent = new Intent(this, WifiDirectLabService.class)
                    .setAction(WifiDirectLabService.ACTION_START);
            startForegroundService(intent);
            localMessage = "Starting background lab: waiting for foreground service and verified worker heartbeat…";
        } catch (RuntimeException error) {
            localMessage = "Background lab could not start (foreground start refused). Keep this screen visible, enable existing Precise location, Location and Notifications, then try again.";
        }
        updateUi();
    }

    private void requestStopLab() {
        boolean visible = isUiVisibleNow();
        if (!visible) {
            return;
        }
        WifiDirectLabService service = lab;
        if (service != null) {
            service.requestStop(visible);
            localMessage = "";
        }
        updateUi();
    }

    /** Visible-only normal Android permission prompt; never auto-granted. */
    private void requestNearbyPermission() {
        boolean visible = isUiVisibleNow();
        if (!visible) {
            return;
        }
        if (DirectVisibility.hasP2pPermission(this)) {
            localMessage = "Nearby devices permission is already granted.";
            updateUi();
            return;
        }
        try {
            requestPermissions(new String[]{DirectVisibility.requiredP2pPermission()},
                    REQUEST_NEARBY_WIFI_PERMISSION);
            localMessage = "Android is showing the normal permission prompt. Grant it only "
                    + "through that dialog; the app never grants it silently.";
        } catch (RuntimeException error) {
            localMessage = "Permission prompt unavailable. Grant it yourself in Android Settings.";
        }
        updateUi();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions,
            int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQUEST_NEARBY_WIFI_PERMISSION) {
            localMessage = DirectVisibility.hasP2pPermission(this)
                    ? "Nearby devices permission granted. Run peer discovery when the background lab is running."
                    : "Nearby devices permission not granted. Discovery stays blocked; grant it yourself in Android Settings or tap the permission button again.";
            updateUiSafely();
        }
    }

    private boolean discoverySafe() {
        WifiDirectLabService service = lab;
        if (service == null || !bound || !service.isLabRunning() || service.isStopping()
                || !isUiVisibleNow() || !service.isServiceEvidenceActive()
                || !service.discoveryAllowed()) {
            return false;
        }
        WifiDirectMonitorEngine.Status status = service.monitorStatus();
        if (status == null) {
            return false;
        }
        long age = SystemClock.elapsedRealtime() - status.sampledMs;
        return status.healthy && age >= 0 && age < 500L;
    }

    private void togglePeerDiscovery() {
        boolean visible = isUiVisibleNow();
        if (!visible) {
            return;
        }
        if (peerDiscovery != null) {
            stopPeerDiscovery("Stopping peer discovery\u2026");
            updateUi();
            return;
        }
        WifiDirectLabService service = lab;
        if (!bound || service == null || !service.isLabRunning() || service.isStopping()) {
            localMessage = "Start the background lab first; peer discovery runs only while its verified service evidence is active.";
            updateUi();
            return;
        }
        if (android.os.Build.VERSION.SDK_INT < 29) {
            localMessage = "The Wi-Fi Direct bridge adapter requires Android 10 or newer.";
            updateUi();
            return;
        }
        if (!DirectVisibility.hasP2pPermission(this)) {
            localMessage = "Nearby devices permission is not granted. Tap the permission button above to show the normal Android prompt.";
            updateUi();
            return;
        }
        if (!DirectVisibility.locationModeEnabled(this)) {
            localMessage = "Location is turned off. Turn Location on yourself so Android can list Wi-Fi Direct peers; the app never changes settings.";
            updateUi();
            return;
        }
        if (!discoverySafe()) {
            localMessage = "Peer discovery is unavailable while a radio session is active or preservation checks are not fresh and healthy.";
            updateUi();
            return;
        }
        if (visibility != null) {
            localMessage = "Wait for the visibility check to finish first.";
            updateUi();
            return;
        }
        final long id = service.beginPeerDiscovery();
        if (id == 0L) {
            localMessage = "Peer discovery could not start: wait for a fresh healthy preservation sample with no active radio session.";
            updateUi();
            return;
        }
        localMessage = "";
        peerDiscoveryId = id;
        DirectVisibility.PeerListener listener = new DirectVisibility.PeerListener() {
            @Override
            public void onLocalAddress(String address) {
                WifiDirectLabService current = lab;
                if (current != null && bound && peerDiscoveryId == id) {
                    current.updatePeerDiscoveryLocalAddress(id, address);
                }
                updateUiSafely();
            }

            @Override
            public void onPeers(java.util.List<WifiDirectPeerSelection.DiscoveredPeer> peers) {
                WifiDirectLabService current = lab;
                if (current != null && bound && peerDiscoveryId == id) {
                    current.updatePeerDiscoveryPeers(id, peers);
                }
                updateUiSafely();
            }

            @Override
            public void onFinished(String message, boolean stopped) {
                WifiDirectLabService current = lab;
                service.endPeerDiscovery(id, message, stopped);
                if (peerDiscoveryId == id) {
                    peerDiscovery = null;
                    peerDiscoveryId = 0L;
                }
                if (current == null || !bound) {
                    localMessage = message == null ? "" : message;
                }
                updateUiSafely();
            }
        };
        DirectVisibility discovery = new DirectVisibility(this, this::discoverySafe, listener);
        peerDiscovery = discovery;
        discovery.start(this);
        updateUi();
    }

    private void stopPeerDiscovery(String note) {
        DirectVisibility discovery = peerDiscovery;
        if (discovery == null) {
            return;
        }
        if (note != null && !note.isEmpty()) {
            localMessage = note;
        }
        discovery.stop();
    }

    private void clearSelectedPeer() {
        boolean visible = isUiVisibleNow();
        if (!visible) {
            return;
        }
        WifiDirectLabService service = lab;
        if (service != null) {
            boolean cleared = service.clearDiscoveredPeerSelection(visible);
            localMessage = cleared ? "" : "The selected discovered peer was not cleared.";
        }
        updateUi();
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        windowFocused = hasWindowFocus();
        syncUiVisibility();
        startUiTicker();
        updateUi();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        windowFocused = hasFocus && resumed && !destroyed;
        syncUiVisibility();
        if (!destroyed) {
            updateUi();
        }
    }

    @Override
    protected void onPause() {
        resumed = false;
        windowFocused = false;
        if (visibility != null) {
            visibility.stop();
        }
        if (peerDiscovery != null) {
            // Stop only radio discovery; the service-owned approved session,
            // preservation monitor and file worker continue in background.
            WifiDirectLabService service = lab;
            peerDiscovery.stop();
        }
        syncUiVisibility(false, false);
        stopUiTicker();
        super.onPause();
        // No service/core/worker cancellation here: the started foreground
        // service keeps owning the lab across Activity background/rebind.
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        resumed = false;
        windowFocused = false;
        if (visibility != null) {
            visibility.stop();
            visibility = null;
        }
        if (peerDiscovery != null) {
            WifiDirectLabService service = lab;
            peerDiscovery.stop();
            peerDiscovery = null;
        }
        peerDiscoveryId = 0L;
        syncUiVisibility(false, false);
        stopUiTicker();
        if (boundRequested) {
            try {
                unbindService(connection);
            } catch (RuntimeException ignored) {
                // Already unbound.
            }
            boundRequested = false;
        }
        bound = false;
        lab = null;
        super.onDestroy();
        // Service, monitor, radio and file worker state are NOT torn down with
        // the Activity. Rebind reads service-owned snapshots; explicit service
        // stop/death/heartbeat/permission loss fails closed independently.
    }

    private void clearPendingSave() {
        pendingSaveSession = null;
        pendingSaveName = null;
        pendingSaveSha256 = null;
        pendingSaveReceipt = null;
        pendingSaveBytes = 0;
    }

    private void chooseSendFile() {
        boolean visible = isUiVisibleNow();
        if (!visible) {
            return;
        }
        WifiDirectLabService service = lab;
        if (service == null || !service.canLaunchSendPicker(visible)) {
            updateUi();
            return;
        }
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            startActivityForResult(intent, REQUEST_SELECT_SEND_FILE);
            service.setSelectionMessage("Choose one document in the system picker…");
            localMessage = "";
        } catch (RuntimeException error) {
            service.setSelectionMessage("No document picker available; nothing staged.");
        }
        updateUi();
    }

    private void clearSendSelection() {
        boolean visible = isUiVisibleNow();
        if (!visible) {
            return;
        }
        WifiDirectLabService service = lab;
        if (service != null) {
            service.clearSendSelection(visible);
        }
        updateUi();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        WifiDirectLabService service = lab;
        if (requestCode == REQUEST_SELECT_SEND_FILE) {
            Uri uri = data == null ? null : data.getData();
            if (resultCode != RESULT_OK || uri == null) {
                String note = resultCode == RESULT_CANCELED
                        ? "File selection cancelled; nothing staged."
                        : "File selection returned no document; nothing staged.";
                if (service != null) {
                    service.setSelectionMessage(note);
                } else {
                    localMessage = note;
                }
                updateUiSafely();
                return;
            }
            if (!"content".equals(uri.getScheme())) {
                if (service != null) {
                    service.setSelectionMessage("Selection rejected (content URI required); nothing staged.");
                } else {
                    localMessage = "Selection rejected (content URI required); nothing staged.";
                }
                updateUiSafely();
                return;
            }
            if (service == null || !service.isLabRunning() || service.isStopping()) {
                localMessage = "Lab service is not active; selection discarded.";
                updateUiSafely();
                return;
            }
            String displayName = service.queryDisplayName(uri);
            service.stageSelectedFile(uri, displayName);
            updateUiSafely();
            return;
        }
        if (requestCode == REQUEST_SAVE_RECEIVED_FILE) {
            Uri target = data == null ? null : data.getData();
            String session = pendingSaveSession;
            String name = pendingSaveName;
            String sha256 = pendingSaveSha256;
            String receipt = pendingSaveReceipt;
            long bytes = pendingSaveBytes;
            clearPendingSave();
            if (resultCode != RESULT_OK || target == null
                    || !"content".equals(target.getScheme())) {
                if (service != null) {
                    service.setSaveMessage("Save cancelled; no copy written.");
                } else {
                    localMessage = "Save cancelled; no copy written.";
                }
                updateUiSafely();
                return;
            }
            if (service == null || session == null || name == null || sha256 == null
                    || receipt == null || bytes < 1) {
                if (service != null) {
                    service.setSaveMessage("Save unavailable: verified receipt is no longer current.");
                } else {
                    localMessage = "Save unavailable: verified receipt is no longer current.";
                }
                updateUiSafely();
                return;
            }
            service.saveReceivedCopy(target, session, name, sha256, bytes, receipt);
            updateUiSafely();
        }
    }

    private void updateUiSafely() {
        if (!destroyed) {
            updateUi();
        }
    }

    private void requestSaveReceivedCopy() {
        boolean visible = isUiVisibleNow();
        if (!visible) {
            return;
        }
        WifiDirectLabService service = lab;
        if (service == null || service.savingReceived() || service.stagingSelection()
                || !service.isLabRunning() || service.isStopping() || !service.isServiceEvidenceActive()) {
            return;
        }
        DirectFileBridge.Snapshot file = service.fileSnapshot();
        boolean verifiedReceive = file.verified && !file.send && file.selected
                && file.session != null && file.fileName != null
                && DirectFileProtocol.isSelectedName(file.fileName)
                && file.receipt != null && file.bytes > 0
                && file.sha256 != null && file.sha256.equals(file.expectedSha256);
        if (!verifiedReceive) {
            service.setSaveMessage("Save unavailable: no verified selected receipt is current.");
            updateUi();
            return;
        }
        if (!DirectFileBridge.PHASE_CLOSED.equals(file.phase)) {
            service.setSaveMessage("Verified private copy retained. Save unlocks only after the successful file close.");
            updateUi();
            return;
        }
        if (!service.radioIdleForLocalPicker()) {
            service.setSaveMessage("File closed. Save unlocks only after the radio session has shut down and cleanup is verified.");
            updateUi();
            return;
        }
        pendingSaveSession = file.session;
        pendingSaveName = file.fileName;
        pendingSaveSha256 = file.sha256;
        pendingSaveReceipt = file.receipt;
        pendingSaveBytes = file.bytes;
        service.setSaveMessage("");
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/octet-stream");
        intent.putExtra(Intent.EXTRA_TITLE, file.fileName);
        intent.addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        try {
            startActivityForResult(intent, REQUEST_SAVE_RECEIVED_FILE);
            service.setSaveMessage("Choose where to save the verified received copy…");
            localMessage = "";
        } catch (RuntimeException error) {
            clearPendingSave();
            service.setSaveMessage("Save unavailable: no document picker.");
        }
        updateUi();
    }

    private boolean scanSafe() {
        WifiDirectLabService service = lab;
        if (service == null || !service.isLabRunning() || service.isStopping()
                || !isUiVisibleNow() || !service.isServiceEvidenceActive()) {
            return false;
        }
        WifiDirectMonitorEngine.Status s = service.monitorStatus();
        if (s == null) {
            return false;
        }
        long age = SystemClock.elapsedRealtime() - s.sampledMs;
        return !service.hasCoreSession() && !service.adapterRunning()
                && s.healthy && age >= 0 && age < 500L;
    }

    private void appendMonitorUi(StringBuilder out, WifiDirectLabService service) {
        if (service == null) {
            return;
        }
        WifiDirectMonitorEngine.Status ms = service.monitorStatus();
        if (ms == null) {
            out.append(format("preservation: unavailable (service not monitoring)\n"));
            return;
        }
        out.append(format("preservation: healthy=" + ms.healthy + " reason=" + ms.reason
                + " seq=" + ms.seq + " sampled_ms=" + ms.sampledMs
                + " elapsed_ms=" + ms.elapsedMs + "\n"));
        WifiDirectMonitorEngine.Checks c = ms.checks;
        out.append(format("preservation checks: wifi=" + c.wifi + " vpn=" + c.vpn
                + " routes=" + c.routes + " active=" + c.active
                + " thermal=" + c.thermal + " mobile=" + c.mobile
                + " association=" + c.association + "\n"));
        long lastBeat = service.heartbeatLastBeatMs();
        long now = SystemClock.elapsedRealtime();
        String age = lastBeat < 0L ? "none" : (now - lastBeat) + "ms";
        out.append(format("service evidence: active=" + service.isServiceEvidenceActive()
                + " worker_heartbeat_age=" + age + "\n"));
    }

    private void updateUi() {
        if (statusView == null) {
            return;
        }
        boolean visible = isUiVisibleNow();
        WifiDirectLabService service = lab;
        boolean activeService = bound && service != null && service.isLabRunning();
        boolean stopping = bound && service != null && service.isStopping();
        StringBuilder out = new StringBuilder();
        if (!bound || service == null) {
            out.append(format("Background lab: service not bound yet (not running). "
                    + "Start it from this visible screen.\n"));
            if (!localMessage.isEmpty()) {
                out.append(format(localMessage + "\n"));
            }
        } else if (stopping) {
            String reason = WifiDirectLabService.lastStopReason;
            out.append(format("Background lab: stopping/cancelling"
                    + (reason == null ? "" : " (" + reason + ")") + "…\n"));
            if (activeService || service.hasCoreSession()) {
                out.append(format("session: " + service.coreSessionId() + "\n"));
                out.append(format("state: " + service.coreState() + " reason=" + service.coreReason() + "\n"));
                out.append(format("cleanup_verified: " + service.coreCleanupVerified() + "\n"));
            }
            appendMonitorUi(out, service);
        } else if (activeService) {
            if (localMessage.startsWith("Starting")) {
                localMessage = "";
            }
            if (!service.isServiceEvidenceActive()) {
                out.append(format("Background lab: running; waiting for verified worker heartbeat.\n"));
            } else {
                out.append(format("Background lab: running with fresh verified worker heartbeat.\n"));
            }
            boolean uiVisible = visible;
            out.append(format("visible UI actions: " + (uiVisible ? "genuine visible UI" : "hidden/background (approvals & pickers blocked)") + "\n"));
            if (!service.hasCoreSession()) {
                out.append(format("No session prepared. Waiting for files/direct-bridge/request.json.\n"));
            } else {
                Config config = null;
                String code = service.coreConfigCode();
                config = code == null ? null : Config.fromCode(code);
                out.append(format("session: " + service.coreSessionId() + "\n"));
                out.append(format("config: " + (config == null ? "-" : config.code) + "\n"));
                out.append(format("state: " + service.coreState() + "\n"));
                out.append(format("reason: " + service.coreReason() + "\n"));
                out.append(format("local approval: "
                        + (service.coreApproved() ? "approved" : "not approved") + "\n"));
                out.append(format("cleanup_verified: " + service.coreCleanupVerified() + "\n"));
                if (config != null && config.isJoin()) {
                    out.append(format("selected peer MAC: " + service.corePeerForUi() + "\n"));
                } else {
                    out.append(format("role: Android group owner (ephemeral credentials)\n"));
                }
                WifiDirectEvidence ev = service.coreEvidence();
                out.append(format("evidence local_ip=" + String.valueOf(ev.localIp)
                        + " peer_ip=" + String.valueOf(ev.peerIp)
                        + " ifindex=" + String.valueOf(ev.interfaceIndex) + "\n"));
                out.append(format("evidence tx_bytes=" + String.valueOf(ev.txBytes)
                        + " rx_bytes=" + String.valueOf(ev.rxBytes)
                        + " freq_mhz=" + String.valueOf(ev.frequencyMhz)
                        + " width_mhz=" + String.valueOf(ev.widthMhz) + "\n"));
            }
            appendMonitorUi(out, service);
            if (!localMessage.isEmpty()) {
                out.append(format(localMessage + "\n"));
            }
        } else {
            String blocker = WifiDirectLabService.startBlocker(this);
            String failure = WifiDirectLabService.lastStartFailure;
            out.append(format("Background lab: stopped (no workers running).\n"));
            if (failure != null && "foreground_start_refused".equals(failure)) {
                out.append(format("Start refused: Android refused the foreground service start. "
                        + "Keep this screen visible, enable existing Precise location, Location "
                        + "and Notifications, then try again.\n"));
            } else if (failure != null && !"context_unavailable".equals(failure)) {
                String explanation = "explicit_start_required".equals(failure)
                        || "invalid_start".equals(failure)
                        ? "The background lab starts only from the visible Start button."
                        : WifiDirectLabPolicy.explanation(failure);
                out.append(format("Start refused: " + explanation + "\n"));
            } else if (blocker != null) {
                out.append(format("Cannot start yet: " + WifiDirectLabPolicy.explanation(blocker) + "\n"));
            } else {
                out.append(format("Ready to start: existing precise location, Location and notifications are enabled.\n"));
            }
            if (!localMessage.isEmpty() && !localMessage.startsWith("Starting")) {
                out.append(format(localMessage + "\n"));
            }
            String lastStop = WifiDirectLabService.lastStopReason;
            if (lastStop != null) {
                out.append(format("last stop reason: " + lastStop + "\n"));
                if (WifiDirectLabPolicy.BLOCKER_PRECISE_LOCATION.equals(lastStop)
                        || WifiDirectLabPolicy.BLOCKER_LOCATION_DISABLED.equals(lastStop)
                        || WifiDirectLabPolicy.BLOCKER_NOTIFICATIONS_DISABLED.equals(lastStop)
                        || WifiDirectLabPolicy.BLOCKER_NOTIFICATION_CHANNEL_BLOCKED.equals(lastStop)
                        || WifiDirectLabPolicy.BLOCKER_NEARBY_NOT_GRANTED.equals(lastStop)
                        || WifiDirectLabPolicy.BLOCKER_LOCAL_NETWORK_NOT_GRANTED.equals(lastStop)) {
                    out.append(format(WifiDirectLabPolicy.explanation(lastStop) + "\n"));
                }
            }
            appendMonitorUi(out, service);
        }
        statusView.setText(out.toString());

        boolean canStart = visible && !activeService && !stopping;
        startLabButton.setEnabled(canStart);
        startLabButton.setAlpha(canStart ? 1f : 0.5f);
        boolean canStop = visible && bound && service != null && activeService && !stopping;
        stopLabButton.setEnabled(canStop);
        stopLabButton.setAlpha(canStop ? 1f : 0.5f);

        boolean canApprove = bound && service != null && service.coreCanApprove(visible);
        boolean canDeny = bound && service != null && service.coreCanDeny(visible);
        approveButton.setEnabled(canApprove);
        denyButton.setEnabled(canDeny);
        approveButton.setAlpha(canApprove ? 1f : 0.5f);
        denyButton.setAlpha(canDeny ? 1f : 0.5f);

        updatePeerDiscoveryUi(service, visible);
        updateDirectFileUi(service, visible);
    }

    private void updatePeerDiscoveryUi(WifiDirectLabService service, boolean visible) {
        if (discoveryStatusView == null) {
            return;
        }
        if (service == null || !bound) {
            discoveryStatusView.setText(format(
                    "B1-D Windows GO manual selection: unavailable (service not bound)."));
            permissionButton.setVisibility(ViewGroup.GONE);
            discoverPeersButton.setText(format("Find Windows GO peers · 18 seconds"));
            discoverPeersButton.setEnabled(false);
            discoverPeersButton.setAlpha(0.5f);
            clearPeerSelectionButton.setEnabled(false);
            clearPeerSelectionButton.setAlpha(0.5f);
            discoveredPeersContainer.removeAllViews();
            lastPeerListSignature = "";
            return;
        }
        boolean running = service.isLabRunning() && !service.isStopping()
                && service.isServiceEvidenceActive();
        boolean permission = DirectVisibility.hasP2pPermission(this);
        boolean location = DirectVisibility.locationModeEnabled(this);
        Config config = null;
        String code = service.coreConfigCode();
        config = code == null ? null : Config.fromCode(code);
        String state = service.coreState();
        boolean join = config != null && config.isJoin();
        boolean pendingJoin = join && WifiDirectBridgeProtocol.STATE_PENDING.equals(state);
        boolean discoveryRunning = peerDiscovery != null;
        boolean match = join && service.peerSelectionMatchesCore();
        StringBuilder out = new StringBuilder();
        out.append(format("B1-D Windows GO manual selection (discovery never connects by itself)\n"));
        out.append(format("permission " + DirectVisibility.requiredP2pPermission() + ": "
                + (permission ? "granted" : "NOT granted") + "\n"));
        out.append(format("Location Mode: " + (location ? "on"
                : "OFF (turn it on yourself; the app never changes settings)") + "\n"));
        String local = service.localP2pAddress();
        out.append(format("Phone P2P address (diagnostic only): "
                + (local != null ? local : "not read yet/unavailable") + "\n"));
        if (join) {
            String requested = service.corePeerForUi();
            out.append(format("requested Windows GO P2P MAC (from supervisor): "
                    + (requested == null ? "-" : requested) + "\n"));
            String selectedAddress = service.selectedPeerAddress();
            String selectedName = service.selectedPeerName();
            if (selectedAddress != null) {
                out.append(format("selected discovered peer: "
                        + displayText(selectedName == null || selectedName.isEmpty()
                                ? "Unnamed peer" : selectedName, 64)
                        + " · " + selectedAddress + "\n"));
            } else {
                out.append(format("selected discovered peer: none\n"));
            }
            if (!pendingJoin) {
                out.append(format("selection verification: "
                        + (match ? "matched (approval already recorded for this session)"
                                : "waiting for a pending join session") + "\n"));
            } else if (selectedAddress == null) {
                out.append(format("selection verification: NO SELECTION - approval locked\n"));
            } else if (match) {
                out.append(format("selection verification: MATCH - approval unlocked\n"));
            } else {
                out.append(format("selection verification: MISMATCH - approval locked; "
                        + "select the discovered peer whose P2P address equals the requested MAC\n"));
            }
        } else if (config != null) {
            out.append(format("config " + config.code + " (Android GO) needs no peer selection; "
                    + "local approval is unchanged.\n"));
        } else {
            out.append(format("Find the Windows PC and enter its address on the PC. "
                    + "Select that peer here when the session request arrives.\n"));
        }
        out.append(format("discovery: " + (discoveryRunning || service.peerDiscoveryActive()
                ? "active (stops on pause/stop/timeout; never connects)" : "idle") + "\n"));
        if (!service.peerDiscoveryMessage().isEmpty()) {
            out.append(format(displayText(service.peerDiscoveryMessage(), 240) + "\n"));
        }
        if (!service.peerApprovalMessage().isEmpty()) {
            out.append(format(displayText(service.peerApprovalMessage(), 240) + "\n"));
        }
        if (!localMessage.isEmpty()) {
            out.append(format(displayText(localMessage, 240) + "\n"));
        }
        java.util.List<WifiDirectPeerSelection.DiscoveredPeer> peers = service.discoveredPeers();
        out.append(format("discovered peers (" + peers.size() + "): "
                + (peers.isEmpty() ? "none yet" : pendingJoin ? "tap a peer to select it" : "selection opens with a join request") + "\n"));
        discoveryStatusView.setText(out.toString());

        boolean showPermission = !permission;
        permissionButton.setVisibility(showPermission ? ViewGroup.VISIBLE : ViewGroup.GONE);
        permissionButton.setEnabled(visible && showPermission);
        permissionButton.setAlpha(visible && showPermission ? 1f : 0.5f);
        permissionButton.setText(format(android.os.Build.VERSION.SDK_INT >= 33
                ? "Allow Nearby devices permission (system prompt)"
                : "Allow Location permission for Wi-Fi Direct (system prompt)"));

        boolean canToggle = visible && (discoveryRunning
                || (running && android.os.Build.VERSION.SDK_INT >= 29
                        && service.discoveryAllowed() && permission && location));
        discoverPeersButton.setEnabled(canToggle);
        discoverPeersButton.setAlpha(canToggle ? 1f : 0.5f);
        discoverPeersButton.setText(discoveryRunning
                ? format("Stop peer discovery") : format("Find Windows GO peers · 18 seconds"));

        boolean canClear = visible && running && service.selectedPeerAddress() != null;
        clearPeerSelectionButton.setEnabled(canClear);
        clearPeerSelectionButton.setAlpha(canClear ? 1f : 0.5f);

        if (approveButton != null) {
            if (join && pendingJoin) {
                approveButton.setText(discoveryRunning ? "Stop discovery before approval" : match
                        ? format("Approve this radio session locally (matched peer verified)")
                        : format("Approve locked: select matching discovered peer first"));
            } else {
                approveButton.setText(format("Approve this radio session locally"));
            }
        }

        StringBuilder signature = new StringBuilder();
        signature.append(service.currentPeerDiscoveryId()).append('|')
                .append(service.selectedPeerAddress() == null ? "" : service.selectedPeerAddress())
                .append('|').append(visible ? '1' : '0')
                .append('|').append(running ? '1' : '0')
                .append('|').append(pendingJoin ? '1' : '0')
                .append('|').append(discoveryRunning ? '1' : '0');
        for (WifiDirectPeerSelection.DiscoveredPeer peer : peers) {
            signature.append('|').append(peer.address == null ? "-" : peer.address)
                    .append(':').append(peer.name).append(':').append(peer.status);
        }
        String nextSignature = signature.toString();
        if (nextSignature.equals(lastPeerListSignature)) {
            return;
        }
        lastPeerListSignature = nextSignature;
        discoveredPeersContainer.removeAllViews();
        int shown = 0;
        final long displayedDiscoveryId = service.currentPeerDiscoveryId();
        for (final WifiDirectPeerSelection.DiscoveredPeer peer : peers) {
            if (shown >= 32) {
                break;
            }
            Button button = new Button(this);
            boolean selectable = peer.selectable();
            boolean selected = selectable
                    && peer.address.equals(service.selectedPeerAddress());
            String label = (selected ? "Selected: " : "Select ")
                    + displayText(peer.displayName(), 40)
                    + " · " + (selectable ? peer.address : "P2P address unavailable")
                    + " · " + displayText(peer.status, 24);
            button.setText(format(label));
            boolean enabled = visible && running && pendingJoin && selectable;
            button.setEnabled(enabled);
            button.setAlpha(enabled ? 1f : 0.5f);
            button.setOnClickListener(v -> {
                boolean visibleNow = isUiVisibleNow();
                if (!visibleNow) {
                    return;
                }
                WifiDirectLabService current = lab;
                if (current == null || !bound) {
                    return;
                }
                boolean ok = current.selectDiscoveredPeer(
                        displayedDiscoveryId, peer.address, visibleNow);
                if (ok) {
                    localMessage = "";
                }
                updateUi();
            });
            discoveredPeersContainer.addView(button);
            shown++;
        }
        if (peers.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText(format("No discovered peers yet. Start discovery with Location on and "
                    + "Nearby devices granted; the Windows GO must be discoverable to appear."));
            discoveredPeersContainer.addView(empty);
        }
    }

    private void updateDirectFileUi(WifiDirectLabService service, boolean visible) {
        if (fileStatusView == null) {
            return;
        }
        if (service == null) {
            fileStatusView.setText(format("Direct file test: unavailable (service not bound)."));
            selectionView.setText(format("Local send selection: none (generated fixture mode)."));
            setFileButtons(false, false, false, false, false, false, false);
            saveStatusView.setVisibility(ViewGroup.GONE);
            saveReceivedButton.setVisibility(ViewGroup.GONE);
            return;
        }
        DirectFileBridge.Snapshot file = service.fileSnapshot();
        boolean serviceActive = bound && service.isLabRunning() && !service.isStopping()
                && service.isServiceEvidenceActive();
        boolean ui = visible && serviceActive;
        StringBuilder out = new StringBuilder();
        out.append(format("direct file test: " + file.phase + "\n"));
        out.append(format("result: " + displayText(file.result, 400) + "\n"));
        if (file.session != null) {
            out.append(format("file session: " + file.session + " seq=" + file.seq + "\n"));
        }
        if (file.selected && file.fileName != null) {
            out.append(format("selected file: name=" + displayText(file.fileName, 200)
                    + " size=" + file.bytes + " bytes\n"));
            out.append(format("selected sha256: " + file.expectedSha256 + "\n"));
            out.append(format("direction: " + (file.send
                    ? "send selected private snapshot" : "receive selected single file")
                    + " bytes=" + file.bytes + "\n"));
        } else if (file.bytes > 0) {
            out.append(format("direction: " + (file.send ? "send generated test fixture" : "receive one test file")
                    + " bytes=" + file.bytes + "\n"));
        }
        if (file.phase.equals(DirectFileBridge.PHASE_OPENED)) {
            out.append(format("Pairing PIN is the open result above; retain only until start.\n"));
        }
        if (file.phase.equals(DirectFileBridge.PHASE_SEND_PENDING)) {
            if (file.selected && file.fileName != null) {
                out.append(format("LOCAL CONFIRMATION REQUIRED: review the selected file name, "
                        + "size and SHA-256, then tap the send consent button below.\n"));
            } else {
                out.append(format("LOCAL CONFIRMATION REQUIRED: tap the send button below to generate the fixture and send.\n"));
            }
        }
        if (file.offerName != null) {
            out.append(format("offered name: " + displayText(file.offerName, 200) + "\n"));
        }
        if (file.progressTotal > 0) {
            out.append(format("progress: " + file.progressDone + " / " + file.progressTotal + " bytes\n"));
        }
        if (file.sha256 != null) {
            out.append(format("verified sha256: " + file.sha256 + "\n"));
        }
        if (file.receipt != null) {
            out.append(format("receipt:\n" + displayText(file.receipt, 4000) + "\n"));
        }
        if (file.verified && file.verifiedResult != null) {
            out.append(format("verified completion: yes (bytes + SHA-256 re-read; retained after close)\n"));
            out.append(format("verified result: " + displayText(file.verifiedResult, 400) + "\n"));
            if (file.session != null) {
                out.append(format("private test folder: direct-files/" + file.session
                        + (file.send ? "/selected-snapshot (receipts in /receipts)"
                        : "/received (receipts in /received/receipts)") + "\n"));
            }
            if (!file.send) {
                if (file.timingPayloadMbps != null && file.timingVerifiedMbps != null) {
                    out.append(format("Short test. Sustained speed remains unmeasured.\n"));
                    out.append(format("  payload (approval to durable write): "
                            + file.timingPayloadMbps + " MB/s over " + file.timingPayloadNs + " ns\n"));
                    out.append(format("  verified rate (approval to verification): "
                            + file.timingVerifiedMbps + " MB/s over " + file.timingVerifiedNs + " ns\n"));
                } else {
                    out.append(format("receiver timing unavailable on this native build; verified result unchanged. "
                            + "Short test only.\n"));
                }
            }
        }
        if (file.phase.equals(DirectFileBridge.PHASE_OFFER_WAITING)) {
            out.append(format("No file has been accepted. Tap Accept or Decline locally.\n"));
        }
        fileStatusView.setText(out.toString());

        StringBuilder selection = new StringBuilder();
        DirectFileSelection.Selection staged = service.stagedSelection();
        String selectionMessage = service.selectionMessage();
        if (service.stagingSelection()) {
            selection.append(selectionMessage).append("\n");
        } else if (file.selected && file.fileName != null) {
            selection.append(file.send
                    ? "Local selected send file (session contract; consumed once):\n"
                    : "Selected receive contract (verified private copy; optional save):\n");
            selection.append("name: ").append(displayText(file.fileName, 200)).append("\n");
            selection.append("size: ").append(file.bytes).append(" bytes\n");
            selection.append("sha256: ").append(file.expectedSha256).append("\n");
        } else if (staged != null) {
            selection.append("Staged local send file (waits for matching selected request):\n");
            selection.append("name: ").append(displayText(staged.name, 200)).append("\n");
            selection.append("size: ").append(staged.bytes).append(" bytes\n");
            selection.append("sha256: ").append(staged.sha256).append("\n");
            selection.append("Generated fixture requests are rejected until consumed or cleared.\n");
        } else {
            selection.append(selectionMessage).append("\n");
        }
        boolean radioIdle = service.radioIdleForLocalPicker();
        if (!service.isLabRunning() || service.isStopping()) {
            selection.append("radio: background lab service is not active\n");
        } else {
            selection.append("radio: ").append(radioIdle
                    ? "idle or shut down with verified cleanup\n"
                    : "active or tearing down (pickers blocked)\n");
        }
        selectionView.setText(selection.toString());

        boolean live = service.hasLiveFileSession();
        boolean canSelect = ui && radioIdle && !live && !service.stagingSelection()
                && !service.savingReceived();
        boolean canConfirm = ui && file.phase.equals(DirectFileBridge.PHASE_SEND_PENDING);
        boolean canOffer = ui && file.phase.equals(DirectFileBridge.PHASE_OFFER_WAITING);
        boolean canCancel = ui && (file.phase.equals(DirectFileBridge.PHASE_OPENED)
                || canConfirm || file.phase.equals(DirectFileBridge.PHASE_STARTING)
                || file.phase.equals(DirectFileBridge.PHASE_LISTENING)
                || file.phase.equals(DirectFileBridge.PHASE_TRANSFERRING)
                || file.phase.equals(DirectFileBridge.PHASE_OFFER_WAITING));
        boolean verifiedSelectedReceive = file.verified && !file.send && file.selected
                && file.session != null && file.fileName != null && file.receipt != null
                && file.sha256 != null && file.sha256.equals(file.expectedSha256);
        boolean fileClosed = DirectFileBridge.PHASE_CLOSED.equals(file.phase);
        boolean canSave = ui && verifiedSelectedReceive && fileClosed && radioIdle
                && !service.savingReceived() && !service.stagingSelection();
        setFileButtons(canSelect, canConfirm, canOffer, canCancel, canSave,
                verifiedSelectedReceive, ui);
        if (file.phase.equals(DirectFileBridge.PHASE_SEND_PENDING)) {
            if (file.selected && file.fileName != null) {
                fileConfirmButton.setText(format("Confirm locally: SEND selected "
                        + displayText(file.fileName, 80)));
            } else {
                fileConfirmButton.setText(format("Confirm locally: SEND generated test fixture"));
            }
        } else {
            fileConfirmButton.setText(format("Confirm local file send"));
        }
        if (canOffer) {
            offerAcceptButton.setText(file.selected && file.fileName != null
                    ? format("Accept offered " + displayText(file.fileName, 80) + " locally")
                    : format("Accept this offered test file locally"));
        }
        if (file.progressTotal > 0L) {
            fileProgressView.setMax((int) Math.min(Integer.MAX_VALUE, file.progressTotal));
            fileProgressView.setProgress((int) Math.min(file.progressTotal, file.progressDone));
            fileProgressView.setVisibility(ViewGroup.VISIBLE);
        } else {
            fileProgressView.setMax(1);
            fileProgressView.setProgress(0);
            fileProgressView.setVisibility(ViewGroup.INVISIBLE);
        }

        saveReceivedButton.setVisibility(verifiedSelectedReceive
                ? ViewGroup.VISIBLE : ViewGroup.GONE);
        saveReceivedButton.setEnabled(canSave);
        saveReceivedButton.setAlpha(canSave ? 1f : 0.5f);
        saveReceivedButton.setText(service.savingReceived()
                ? format("Saving verified copy…")
                : format("Save verified received copy (system picker)"));
        saveStatusView.setVisibility(verifiedSelectedReceive
                ? ViewGroup.VISIBLE : ViewGroup.GONE);
        if (verifiedSelectedReceive) {
            String saveMessage = service.saveMessage();
            String note;
            if (!fileClosed) {
                note = "Verified private copy retained. Save unlocks only after the host's successful file close.";
            } else if (!radioIdle) {
                note = "File closed. Save unlocks only after radio shutdown and verified cleanup.";
            } else if (!saveMessage.isEmpty()) {
                note = saveMessage;
            } else {
                note = "File closed and radio shutdown verified. Saving is optional and local.";
            }
            saveStatusView.setText(format(note));
        }
    }

    private void setFileButtons(boolean canSelect, boolean canConfirm, boolean canOffer,
            boolean canCancel, boolean canSave, boolean verifiedSelectedReceive, boolean ui) {
        selectFileButton.setEnabled(canSelect);
        selectFileButton.setAlpha(canSelect ? 1f : 0.5f);
        clearSelectionButton.setEnabled(canSelect);
        clearSelectionButton.setAlpha(canSelect ? 1f : 0.5f);
        fileConfirmButton.setEnabled(canConfirm);
        fileConfirmButton.setAlpha(canConfirm ? 1f : 0.5f);
        fileDenyButton.setEnabled(canConfirm);
        fileDenyButton.setAlpha(canConfirm ? 1f : 0.5f);
        offerAcceptButton.setVisibility(canOffer ? ViewGroup.VISIBLE : ViewGroup.GONE);
        offerDeclineButton.setVisibility(canOffer ? ViewGroup.VISIBLE : ViewGroup.GONE);
        offerAcceptButton.setEnabled(canOffer);
        offerDeclineButton.setEnabled(canOffer);
        cancelFileButton.setEnabled(canCancel);
        cancelFileButton.setAlpha(canCancel ? 1f : 0.5f);
        saveReceivedButton.setVisibility(verifiedSelectedReceive
                ? ViewGroup.VISIBLE : ViewGroup.GONE);
    }

    private static String displayText(String value, int maxChars) {
        if (value == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(Math.min(value.length(), maxChars));
        for (int i = 0; i < value.length() && out.length() < maxChars; i++) {
            char c = value.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t') {
                out.append(c == '\t' ? ' ' : c);
            } else if (c < 0x20 || c == 0x7f) {
                out.append(' ');
            } else {
                out.append(c);
            }
        }
        if (value.length() > maxChars) {
            out.append("…");
        }
        return out.toString();
    }
}
