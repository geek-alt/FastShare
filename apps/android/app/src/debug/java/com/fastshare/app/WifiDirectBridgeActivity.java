package com.fastshare.app;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import com.fastshare.app.WifiDirectContract.Authorization;
import com.fastshare.app.WifiDirectContract.Config;
import com.fastshare.app.WifiDirectContract.MonitoringLease;
import com.fastshare.app.WifiDirectContract.Outcome;
import com.fastshare.app.WifiDirectContract.StartResult;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Debug-only foreground bridge UI for the v0.6B Wi-Fi Direct protocol.
 *
 * <p>Explicitly launched (.WifiDirectBridgeActivity); never reads intent
 * extras to authorize. It opens the local approval UI and only reads the
 * app-private inbox {@code files/direct-bridge/request.json} while resumed,
 * atomically consuming one request per poll. It writes
 * {@code files/direct-bridge/status.json} atomically. No exported automatic
 * activation, no service, no broadcast receiver and no logs.
 *
 * <p>Approval is explicit on-screen per session/config/peer and is required
 * before start. Every deadline is local monotonic elapsedRealtime; leaving
 * the activity (onPause) aborts the session and triggers cleanup.
 *
 * <p>The debug direct-file test is integrated through a separate background
 * worker: it atomically consumes {@code files/direct-bridge/file-request.json},
 * calls {@link NativeBridge#directCommand(String)} and atomically publishes
 * {@code files/direct-bridge/file-status.json}. File send/receive setup and
 * offer acceptance each require their own explicit on-screen local button;
 * remote requests can never accept an offer. Pausing, losing group ownership,
 * the monitor guard or the core heartbeat cancels the native file session.
 * Only one generated test fixture and one private receive folder are used;
 * normal paired data is never touched and no TLS is handled in Java.
 */
public final class WifiDirectBridgeActivity extends Activity {
    private static final long TICK_MS = 100L;
    private static final long DIRECT_FILE_TICK_MS = 50L;
    private static final int REQUEST_SELECT_SEND_FILE = 4101;
    private static final int REQUEST_SAVE_RECEIVED_FILE = 4102;

    private final Handler main = new Handler(Looper.getMainLooper());
    private WifiDirectBridgeCore core;
    private WifiDirectBenchAdapter adapter;
    private WifiDirectPreservationMonitor monitor;
    private TextView titleView;
    private TextView instructionsView;
    private TextView statusView;
    private Button approveButton;
    private Button denyButton;
    private volatile boolean resumed;
    private volatile boolean destroyed;
    private DirectVisibility visibility;
    private volatile ScheduledExecutorService directIo;
    private volatile DirectFileBridge directFiles;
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
    private volatile DirectFileSelection.Selection stagedSelection;
    private volatile String selectionMessage = "No local send file selected (generated fixture mode).";
    private volatile String saveMessage = "";
    private volatile boolean stagingSelection;
    private volatile boolean savingReceived;
    private String pendingSaveSession;
    private String pendingSaveName;
    private String pendingSaveSha256;
    private String pendingSaveReceipt;
    private int pendingSaveBytes;
    private boolean scanSafe() {
        WifiDirectMonitorEngine.Status s = monitor.latestStatus();
        long age = SystemClock.elapsedRealtime() - s.sampledMs;
        return resumed && !destroyed && !core.hasSession() && !adapter.isRunning()
                && s.healthy && age >= 0 && age < 500;
    }

    /**
     * Radio state exactly as the resumed UI observes it from WifiDirectBridgeCore
     * (state + verified cleanup) and the debug adapter's running session. Both
     * file pickers pause this Activity, so they are only allowed while the
     * radio is idle or terminally shut down with verified cleanup.
     */
    private boolean radioIdleForLocalPicker() {
        if (core == null) {
            return false;
        }
        String state = core.state();
        boolean cleanupVerified = core.cleanupVerified();
        boolean adapterRunning = adapter != null && adapter.isRunning();
        return WifiDirectBridgeProtocol.radioIdleForLocalPicker(state, cleanupVerified,
                adapterRunning);
    }

    private boolean ticking;
    private android.os.FileObserver requestObserver;

    // DirectUsbMailbox publishes by atomic rename. Wake the existing UI-thread
    // path without waiting for the next tick; polling still handles missed events.
    private void watchRadioRequests() {
        if (android.os.Build.VERSION.SDK_INT < 29 || requestObserver != null) return;
        requestObserver = new android.os.FileObserver(
                WifiDirectBridgeFiles.dir(getFilesDir()), android.os.FileObserver.MOVED_TO) {
            @Override
            public void onEvent(int event, String path) {
                if (!WifiDirectBridgeFiles.REQUEST.equals(path)) return;
                main.post(() -> {
                    if (requestObserver != this || !resumed || destroyed || visibility != null) return;
                    core.onTick();
                    consumePendingRequest();
                    publishIfDirty();
                    updateUi();
                });
            }
        };
        requestObserver.startWatching();
    }

    private final Runnable tickRunnable = new Runnable() {
        @Override
        public void run() {
            if (!ticking) {
                return;
            }
            core.onTick();
            if (resumed && !destroyed && monitor != null) {
                // Query the real window-focus state on the UI thread every
                // tick in addition to the focus callback; the monitor dedupes
                // unchanged values. This covers ordering/callback gaps.
                monitor.onWindowFocus(hasWindowFocus() && resumed && !destroyed);
            }
            if (resumed && visibility == null) {
                consumePendingRequest();
            }
            publishIfDirty();
            if (!destroyed) {
                updateUi();
            }
            boolean keepTicking = resumed || core.state() != null
                    && WifiDirectBridgeProtocol.STATE_STOPPING.equals(core.state())
                    || (adapter != null && adapter.isRunning());
            if (keepTicking) {
                main.postDelayed(this, TICK_MS);
            } else if (destroyed && monitor != null) {
                monitor.shutdown();
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        adapter = new WifiDirectBenchAdapter(getApplicationContext());
        try {
            WifiDirectBridgeFiles.ensureDir(getFilesDir());
        } catch (IOException ignored) {
            // Directory is retried on status/monitor write; no activation depends on it.
        }
        monitor = new WifiDirectPreservationMonitor(getApplicationContext(), getFilesDir(),
                SystemClock::elapsedRealtime, this::onPreservationEmergency);
        core = new WifiDirectBridgeCore(new AdapterRadio(),
                SystemClock::elapsedRealtime, monitor);
        directIo = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "WifiDirectFileBridge");
            thread.setDaemon(true);
            return thread;
        });
        directFiles = new DirectFileBridge(getFilesDir(), this::sampleBridgeForFile,
                this::sampleMonitorForFile, SystemClock::elapsedRealtime,
                command -> NativeBridge.directCommand(command));
        try {
            directIo.execute(() -> {
                // A fresh Activity instance (restart) never inherits a pending
                // local selection or a stale reply from an earlier instance.
                DirectFileSelection.invalidate(getFilesDir());
                directFiles.clearStaleReply();
            });
            directIo.scheduleWithFixedDelay(this::runDirectFileTick, 0L,
                    DIRECT_FILE_TICK_MS, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException ignored) {
            // Activity is already tearing down.
        }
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
        String title = format("Wi-Fi Direct bridge (debug)");
        titleView.setText(title);
        root.addView(titleView);

        instructionsView = new TextView(this);
        instructionsView.setTextSize(14f);
        instructionsView.setPadding(0, pad / 2, 0, pad / 2);
        String instructions = format(
                "Foreground-only local approval. No intent extras are accepted. "
                        + "The host writes files/direct-bridge/request.json via adb run-as. "
                        + "Approve only the exact session/config/peer shown below. "
                        + "Leaving this screen aborts the session and triggers cleanup. "
                        + "The direct-file test uses only file-request.json/file-status.json, "
                        + "selection.json, one generated fixture or a locally selected private "
                        + "single-file snapshot, the private receive folder, and separate "
                        + "on-screen select/send/receive/offer/save buttons. No remote request "
                        + "chooses a path; normal paired files are never used.");
        instructionsView.setText(instructions);
        root.addView(instructionsView);

        statusView = new TextView(this);
        statusView.setTextSize(13f);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setPadding(0, pad / 2, 0, pad / 2);
        statusView.setText(format("No session prepared."));
        root.addView(statusView);

        approveButton = new Button(this);
        approveButton.setText(format("Approve this session locally"));
        approveButton.setOnClickListener(v -> {
            if (core.approve()) {
                publishIfDirty();
            }
            updateUi();
        });
        root.addView(approveButton);

        denyButton = new Button(this);
        denyButton.setText(format("Deny / cancel pending session"));
        denyButton.setOnClickListener(v -> {
            if (core.deny()) {
                publishIfDirty();
            }
            updateUi();
        });
        root.addView(denyButton);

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
        fileConfirmButton.setOnClickListener(v -> executeDirectAction(() -> {
            DirectFileBridge bridge = directFiles;
            if (bridge != null) {
                bridge.approvePending(resumed && !destroyed);
            }
        }));
        root.addView(fileConfirmButton);

        fileDenyButton = new Button(this);
        fileDenyButton.setText(format("Deny local file send"));
        fileDenyButton.setOnClickListener(v -> executeDirectAction(() -> {
            DirectFileBridge bridge = directFiles;
            if (bridge != null) {
                bridge.denyPending(resumed && !destroyed);
            }
        }));
        root.addView(fileDenyButton);

        offerAcceptButton = new Button(this);
        offerAcceptButton.setText(format("Accept this offered test file locally"));
        offerAcceptButton.setOnClickListener(v -> executeDirectAction(() -> {
            DirectFileBridge bridge = directFiles;
            if (bridge != null) {
                bridge.acceptOffer(resumed && !destroyed);
            }
        }));
        root.addView(offerAcceptButton);

        offerDeclineButton = new Button(this);
        offerDeclineButton.setText(format("Decline this offered test file locally"));
        offerDeclineButton.setOnClickListener(v -> executeDirectAction(() -> {
            DirectFileBridge bridge = directFiles;
            if (bridge != null) {
                bridge.declineOffer(resumed && !destroyed);
            }
        }));
        root.addView(offerDeclineButton);

        cancelFileButton = new Button(this);
        cancelFileButton.setText(format("Cancel direct file test"));
        cancelFileButton.setOnClickListener(v -> executeDirectAction(() -> {
            DirectFileBridge bridge = directFiles;
            if (bridge != null) {
                bridge.cancelByLocalUser();
            }
        }));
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
                if (!scanSafe()) { detail.setText("Wait for healthy network checks."); return; }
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

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        monitor.onForeground(true);
        core.onResume();
        ticking = true;
        watchRadioRequests();
        main.removeCallbacks(tickRunnable);
        main.post(tickRunnable);
        updateUi();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (monitor != null) {
            monitor.onWindowFocus(hasFocus && resumed && !destroyed);
        }
    }

    @Override
    protected void onPause() {
        resumed = false;
        if (requestObserver != null) {
            requestObserver.stopWatching();
            requestObserver = null;
        }
        if (visibility != null) visibility.stop();
        core.onPause();
        monitor.onForeground(false);
        enqueueSafetyCancel("paused");
        publishIfDirty();
        updateUi();
        super.onPause();
        // Cleanup/stopping may still need bounded ticks; keep the runnable if
        // the adapter is finishing, otherwise stop polling while paused.
        if (!(core.state() != null
                && WifiDirectBridgeProtocol.STATE_STOPPING.equals(core.state()))
                && !adapter.isRunning()) {
            ticking = false;
            main.removeCallbacks(tickRunnable);
        }
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        resumed = false;
        enqueueDestroyCleanup();
        if (directIo != null) {
            directIo.shutdown();
        }
        if (adapter != null) {
            adapter.close();
        }
        boolean cleanupPending = (core.state() != null
                && WifiDirectBridgeProtocol.STATE_STOPPING.equals(core.state()))
                || (adapter != null && adapter.isRunning());
        if (cleanupPending) {
            // Bounded adapter cleanup still needs ticks to publish its terminal
            // status; monitoring stays armed until the terminal outcome disarms it.
            ticking = true;
            main.removeCallbacks(tickRunnable);
            main.post(tickRunnable);
        } else {
            ticking = false;
            main.removeCallbacks(tickRunnable);
            if (monitor != null) {
                monitor.shutdown();
            }
            publishIfDirty();
        }
        super.onDestroy();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_SELECT_SEND_FILE) {
            Uri uri = data == null ? null : data.getData();
            if (resultCode != RESULT_OK || uri == null) {
                selectionMessage = resultCode == RESULT_CANCELED
                        ? "File selection cancelled; nothing staged."
                        : "File selection returned no document; nothing staged.";
                updateUiSafely();
                return;
            }
            if (!"content".equals(uri.getScheme())) {
                selectionMessage = "Selection rejected (content URI required); nothing staged.";
                updateUiSafely();
                return;
            }
            stageSelectedFile(uri);
            return;
        }
        if (requestCode == REQUEST_SAVE_RECEIVED_FILE) {
            Uri target = data == null ? null : data.getData();
            String session = pendingSaveSession;
            String name = pendingSaveName;
            String sha256 = pendingSaveSha256;
            String receipt = pendingSaveReceipt;
            int bytes = pendingSaveBytes;
            clearPendingSave();
            if (resultCode != RESULT_OK || target == null
                    || !"content".equals(target.getScheme())) {
                saveMessage = "Save cancelled; no copy written.";
                updateUiSafely();
                return;
            }
            if (session == null || name == null || sha256 == null || receipt == null
                    || bytes < 1) {
                saveMessage = "Save unavailable: verified receipt is no longer current.";
                updateUiSafely();
                return;
            }
            DirectFileBridge bridge = directFiles;
            DirectFileBridge.Snapshot current = bridge == null ? null : bridge.snapshot();
            if (current == null || !DirectFileBridge.PHASE_CLOSED.equals(current.phase)
                    || current.session == null || !current.session.equals(session)
                    || !current.verified || current.send || !radioIdleForLocalPicker()) {
                saveMessage = "Save cancelled: file close or verified radio shutdown is no "
                        + "longer current.";
                updateUiSafely();
                return;
            }
            saveReceivedCopy(target, session, name, sha256, bytes, receipt);
        }
    }

    private void updateUiSafely() {
        if (!destroyed) {
            updateUi();
        }
    }

    private void chooseSendFile() {
        if (stagingSelection || savingReceived || destroyed) {
            return;
        }
        if (!radioIdleForLocalPicker()) {
            selectionMessage = "Radio session is active or tearing down; wait for verified "
                    + "radio shutdown before choosing a file.";
            updateUi();
            return;
        }
        DirectFileBridge bridge = directFiles;
        if (bridge != null && bridge.hasLiveSession()) {
            selectionMessage = "Wait for the current file session before choosing a file.";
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
            selectionMessage = "Choose one document in the system picker…";
            updateUi();
        } catch (RuntimeException error) {
            selectionMessage = "No document picker available; nothing staged.";
            updateUi();
        }
    }

    private void clearSendSelection() {
        if (stagingSelection || savingReceived || destroyed) {
            return;
        }
        if (!radioIdleForLocalPicker()) {
            selectionMessage = "Radio session is active or tearing down; wait for verified "
                    + "radio shutdown before clearing the selection.";
            updateUi();
            return;
        }
        DirectFileBridge bridge = directFiles;
        if (bridge != null && bridge.hasLiveSession()) {
            selectionMessage = "Wait for the current file session before clearing the selection.";
            updateUi();
            return;
        }
        final ScheduledExecutorService worker = directIo;
        if (worker == null || worker.isShutdown()) {
            return;
        }
        try {
            worker.execute(() -> {
                DirectFileSelection.invalidate(getFilesDir());
                stagedSelection = null;
                selectionMessage = "Cleared local send selection (generated fixture mode).";
                main.post(this::updateUiSafely);
            });
        } catch (RejectedExecutionException ignored) {
            // Activity is already tearing down.
        }
    }

    /** Queries the provider display name; strict portable validation happens in stage(). */
    private String queryDisplayName(Uri uri) {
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
            // Fall through to the URI segment; the same strict name rules apply.
        }
        if (name == null) {
            name = uri.getLastPathSegment();
        }
        return name;
    }

    /**
     * Copies the picked document into the private bounded snapshot on the
     * direct-file worker. The content URI is read only after the local user
     * picked it; no remote request can supply a URI or path.
     */
    private void stageSelectedFile(final Uri uri) {
        final ScheduledExecutorService worker = directIo;
        if (worker == null || worker.isShutdown() || destroyed) {
            return;
        }
        if (!radioIdleForLocalPicker()) {
            selectionMessage = "Selection rejected: radio session is active or tearing down; "
                    + "nothing staged.";
            updateUiSafely();
            return;
        }
        stagingSelection = true;
        selectionMessage = "Staging selected document privately (bounded copy + SHA-256)…";
        updateUi();
        try {
            worker.execute(() -> {
                DirectFileSelection.Selection staged = null;
                String note;
                try {
                    String displayName = queryDisplayName(uri);
                    try (InputStream in = getContentResolver().openInputStream(uri)) {
                        if (in == null) {
                            throw new IOException("unreadable_file");
                        }
                        staged = DirectFileSelection.stage(getFilesDir(), displayName, in);
                    }
                    note = "Staged local send file; waits for a matching selected trial request.";
                } catch (Throwable error) {
                    DirectFileSelection.invalidate(getFilesDir());
                    staged = null;
                    note = "Selection rejected (" + safeSelectionReason(error)
                            + "); nothing staged.";
                }
                stagedSelection = staged;
                selectionMessage = note;
                stagingSelection = false;
                main.post(this::updateUiSafely);
            });
        } catch (RejectedExecutionException error) {
            stagingSelection = false;
            selectionMessage = "Selection failed: direct-file worker unavailable.";
            updateUi();
        }
    }

    private static String safeSelectionReason(Throwable error) {
        String message = error == null ? null : error.getMessage();
        if (message != null && message.matches("[a-z0-9_.-]{1,64}")) {
            return message;
        }
        return "unreadable_file";
    }

    private void clearPendingSave() {
        pendingSaveSession = null;
        pendingSaveName = null;
        pendingSaveSha256 = null;
        pendingSaveReceipt = null;
        pendingSaveBytes = 0;
    }

    /**
     * Opens ACTION_CREATE_DOCUMENT only for a selected receive whose private
     * payload and signed receipt were already independently verified, whose
     * file session reached a successful close (reply ok), and only after the
     * radio session has shut down with verified cleanup. ACTION_CREATE_DOCUMENT
     * pauses this Activity, so launching it earlier would abort the radio. The
     * destination URI is chosen solely by the local user in the picker.
     */
    private void requestSaveReceivedCopy() {
        if (savingReceived || stagingSelection || destroyed || directFiles == null) {
            return;
        }
        DirectFileBridge.Snapshot file = directFiles.snapshot();
        boolean verifiedReceive = file.verified && !file.send && file.selected
                && file.session != null && file.fileName != null
                && DirectFileProtocol.isSelectedName(file.fileName)
                && file.receipt != null && file.bytes > 0
                && file.sha256 != null && file.sha256.equals(file.expectedSha256);
        if (!verifiedReceive) {
            saveMessage = "Save unavailable: no verified selected receipt is current.";
            updateUi();
            return;
        }
        if (!DirectFileBridge.PHASE_CLOSED.equals(file.phase)) {
            saveMessage = "Verified private copy retained. Save unlocks only after the "
                    + "successful file close.";
            updateUi();
            return;
        }
        if (!radioIdleForLocalPicker()) {
            saveMessage = "File closed. Save unlocks only after the radio session has shut "
                    + "down and cleanup is verified.";
            updateUi();
            return;
        }
        saveMessage = "";
        pendingSaveSession = file.session;
        pendingSaveName = file.fileName;
        pendingSaveSha256 = file.sha256;
        pendingSaveReceipt = file.receipt;
        pendingSaveBytes = file.bytes;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/octet-stream");
        intent.putExtra(Intent.EXTRA_TITLE, file.fileName);
        intent.addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        try {
            startActivityForResult(intent, REQUEST_SAVE_RECEIVED_FILE);
            saveMessage = "Choose where to save the verified received copy…";
            updateUi();
        } catch (RuntimeException error) {
            clearPendingSave();
            saveMessage = "Save unavailable: no document picker.";
            updateUi();
        }
    }

    private void saveReceivedCopy(final Uri target, final String session, final String name,
            final String sha256, final int bytes, final String receipt) {
        final ScheduledExecutorService worker = directIo;
        if (worker == null || worker.isShutdown()) {
            return;
        }
        savingReceived = true;
        saveMessage = "Saving verified copy…";
        updateUi();
        try {
            worker.execute(() -> {
                String note;
                try {
                    // Re-verify the private payload and exact receipt before
                    // opening the picker destination, then hash while copying.
                    DirectFileTestFiles.verifyReceived(getFilesDir(), session, bytes, sha256,
                            name, receipt);
                    try (OutputStream out = getContentResolver().openOutputStream(target, "wt")) {
                        if (out == null) {
                            throw new IOException("target_unavailable");
                        }
                        DirectFileTestFiles.saveVerifiedReceived(getFilesDir(), session, bytes,
                                sha256, name, receipt, out);
                    }
                    note = "Saved verified copy of " + name + " (" + bytes
                            + " bytes). Private receipt retained.";
                } catch (Throwable error) {
                    note = "Save failed (" + safeSelectionReason(error)
                            + "); no copy confirmed.";
                }
                savingReceived = false;
                saveMessage = note;
                main.post(this::updateUiSafely);
            });
        } catch (RejectedExecutionException error) {
            savingReceived = false;
            saveMessage = "Save failed: direct-file worker unavailable.";
            updateUi();
        }
    }

    private void consumePendingRequest() {
        try {
            String json = WifiDirectBridgeFiles.consumeRequest(getFilesDir(),
                    WifiDirectBridgeProtocol.MAX_REQUEST_CHARS);
            if (json != null) {
                core.handleRequestJson(json);
            }
        } catch (IOException ignored) {
            // Claimed request is dropped; host retries with a fresh command/seq.
        }
    }

    private void publishIfDirty() {
        if (!core.isDirty() || core.statusJson() == null) {
            return;
        }
        try {
            WifiDirectBridgeFiles.writeStatus(getFilesDir(), core.statusJson());
            core.consumeDirty();
        } catch (IOException ignored) {
            // Keep dirty; next tick retries the atomic write.
        }
    }

    /**
     * Called from the independent monitor guard/collector thread on an armed
     * unsafe latch. State transition + adapter cancel dispatch run immediately
     * (adapter.cancel posts its own main-looper work); UI/status publication is
     * posted asynchronously and is never part of detection.
     */
    private void onPreservationEmergency(String reason) {
        if (core != null) {
            core.onPreservationUnsafe(reason);
        }
        enqueueSafetyCancel("guard_lost");
        main.post(() -> {
            publishIfDirty();
            updateUi();
        });
    }

    private void appendMonitorUi(StringBuilder out) {
        if (monitor == null) {
            return;
        }
        WifiDirectMonitorEngine.Status ms = monitor.latestStatus();
        out.append(format("preservation: healthy=" + ms.healthy + " reason=" + ms.reason
                + " seq=" + ms.seq + " sampled_ms=" + ms.sampledMs
                + " elapsed_ms=" + ms.elapsedMs + "\n"));
        WifiDirectMonitorEngine.Checks c = ms.checks;
        out.append(format("preservation checks: wifi=" + c.wifi + " vpn=" + c.vpn
                + " routes=" + c.routes + " foreground=" + c.foreground
                + " thermal=" + c.thermal + " mobile=" + c.mobile
                + " association=" + c.association + "\n"));
    }

    private void updateUi() {
        if (statusView == null) {
            return;
        }
        StringBuilder out = new StringBuilder();
        if (!core.hasSession()) {
            out.append(format("No session prepared. Waiting for files/direct-bridge/request.json.\n"));
            appendMonitorUi(out);
        } else {
            Config config = core.config();
            out.append(format("session: " + core.sessionId() + "\n"));
            out.append(format("config: " + (config == null ? "-" : config.code) + "\n"));
            out.append(format("state: " + core.state() + "\n"));
            out.append(format("reason: " + core.reason() + "\n"));
            out.append(format("local approval: "
                    + (core.isApproved() ? "approved" : "not approved") + "\n"));
            out.append(format("cleanup_verified: " + core.cleanupVerified() + "\n"));
            if (config != null && config.isJoin()) {
                out.append(format("selected peer MAC: " + core.peerForUi() + "\n"));
            } else {
                out.append(format("role: Android group owner (ephemeral credentials)\n"));
            }
            WifiDirectEvidence ev = core.evidence();
            out.append(format("evidence local_ip=" + String.valueOf(ev.localIp)
                    + " peer_ip=" + String.valueOf(ev.peerIp)
                    + " ifindex=" + String.valueOf(ev.interfaceIndex) + "\n"));
            out.append(format("evidence tx_bytes=" + String.valueOf(ev.txBytes)
                    + " rx_bytes=" + String.valueOf(ev.rxBytes)
                    + " freq_mhz=" + String.valueOf(ev.frequencyMhz)
                    + " width_mhz=" + String.valueOf(ev.widthMhz) + "\n"));
            appendMonitorUi(out);
        }
        statusView.setText(out.toString());
        updateDirectFileUi();
        boolean canApprove = core.canApprove();
        boolean canDeny = core.canDeny();
        approveButton.setEnabled(canApprove);
        denyButton.setEnabled(canDeny);
        approveButton.setAlpha(canApprove ? 1f : 0.5f);
        denyButton.setAlpha(canDeny ? 1f : 0.5f);
    }

    // ------------------------------------------------------------------ direct-file worker/UI

    private DirectFileBridge.BridgeSample sampleBridgeForFile(long nowElapsedMs) {
        synchronized (core) {
            WifiDirectEvidence value = core.evidence();
            return new DirectFileBridge.BridgeSample(core.sessionId(),
                    core.directFileBridgeAlive(nowElapsedMs),
                    value == null ? null : value.localIp,
                    value == null ? null : value.peerIp,
                    value != null && Boolean.TRUE.equals(value.groupMember));
        }
    }

    private DirectFileBridge.MonitorSample sampleMonitorForFile(long nowElapsedMs) {
        WifiDirectMonitorEngine.Status status = monitor.latestStatus();
        return new DirectFileBridge.MonitorSample(status.seq, status.sampledMs,
                status.elapsedMs, status.healthy);
    }

    /** Runs only on the dedicated file worker; never on the UI thread. */
    private void runDirectFileTick() {
        DirectFileBridge bridge = directFiles;
        if (bridge == null) {
            return;
        }
        try {
            bridge.tick(resumed && !destroyed);
        } catch (Throwable error) {
            try {
                bridge.cancelForSafety("internal_error");
                bridge.publishIfDirty();
            } catch (Throwable ignored) {
                // Fail closed; the next Activity pause/destroy retries cancellation.
            }
        }
    }

    private void executeDirectAction(Runnable action) {
        ScheduledExecutorService worker = directIo;
        if (worker == null || worker.isShutdown()) {
            return;
        }
        try {
            worker.execute(() -> {
                DirectFileBridge bridge = directFiles;
                if (bridge == null) {
                    return;
                }
                try {
                    action.run();
                    bridge.tick(resumed && !destroyed);
                } catch (Throwable error) {
                    try {
                        bridge.cancelForSafety("internal_error");
                        bridge.publishIfDirty();
                    } catch (Throwable ignored) {
                        // Fail closed below via pause/destroy safety cancellation.
                    }
                }
            });
        } catch (RejectedExecutionException ignored) {
            // Activity is already destroyed; safety cancel is no longer useful.
        }
    }

    private void enqueueSafetyCancel(String reason) {
        final DirectFileBridge bridge = directFiles;
        final ScheduledExecutorService worker = directIo;
        if (bridge == null || worker == null || worker.isShutdown()) {
            return;
        }
        try {
            worker.execute(() -> {
                try {
                    bridge.cancelForSafety(reason);
                    bridge.publishIfDirty();
                } catch (Throwable ignored) {
                    // Best effort; pause/destroy already revoked local ability to act.
                }
            });
        } catch (RejectedExecutionException ignored) {
            // Worker already stopped during teardown.
        }
    }

    private void enqueueDestroyCleanup() {
        final DirectFileBridge bridge = directFiles;
        final ScheduledExecutorService worker = directIo;
        if (bridge == null || worker == null || worker.isShutdown()) {
            return;
        }
        try {
            worker.execute(() -> {
                try {
                    bridge.releaseAfterDestroy();
                    bridge.publishIfDirty();
                } catch (Throwable ignored) {
                    // Best effort during teardown; local state is already aborted.
                } finally {
                    // Leaving this Activity instance invalidates any staged
                    // local send selection; a restart must pick again.
                    DirectFileSelection.invalidate(getFilesDir());
                }
            });
        } catch (RejectedExecutionException ignored) {
            // Worker already stopped during teardown.
        }
    }

    private void updateDirectFileUi() {
        if (fileStatusView == null || directFiles == null) {
            return;
        }
        DirectFileBridge.Snapshot file = directFiles.snapshot();
        if (file.selected && file.send && file.session != null) {
            // A selected send session has consumed the staged local selection.
            stagedSelection = null;
            if (!stagingSelection && selectionMessage.startsWith("Staged local send file")) {
                selectionMessage = "Local send selection consumed once by the current session.";
            }
        }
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
        if (stagingSelection) {
            selection.append(selectionMessage).append("\n");
        } else if (file.selected && file.fileName != null) {
            selection.append(file.send
                    ? "Local selected send file (session contract; consumed once):\n"
                    : "Selected receive contract (verified private copy; optional save):\n");
            selection.append("name: ").append(displayText(file.fileName, 200)).append("\n");
            selection.append("size: ").append(file.bytes).append(" bytes\n");
            selection.append("sha256: ").append(file.expectedSha256).append("\n");
        } else if (stagedSelection != null) {
            DirectFileSelection.Selection staged = stagedSelection;
            selection.append("Staged local send file (waits for matching selected request):\n");
            selection.append("name: ").append(displayText(staged.name, 200)).append("\n");
            selection.append("size: ").append(staged.bytes).append(" bytes\n");
            selection.append("sha256: ").append(staged.sha256).append("\n");
            selection.append("Generated fixture requests are rejected until consumed or cleared.\n");
        } else {
            selection.append(selectionMessage).append("\n");
        }
        boolean radioIdle = radioIdleForLocalPicker();
        selection.append("radio: ").append(radioIdle
                ? "idle or shut down with verified cleanup\n"
                : "active or tearing down (pickers blocked)\n");
        selectionView.setText(selection.toString());

        boolean ui = resumed && !destroyed;
        boolean live = directFiles.hasLiveSession();
        boolean canSelect = ui && !live && radioIdle && !stagingSelection && !savingReceived;
        selectFileButton.setEnabled(canSelect);
        selectFileButton.setAlpha(canSelect ? 1f : 0.5f);
        clearSelectionButton.setEnabled(canSelect);
        clearSelectionButton.setAlpha(canSelect ? 1f : 0.5f);

        boolean canConfirm = ui && file.phase.equals(DirectFileBridge.PHASE_SEND_PENDING);
        fileConfirmButton.setEnabled(canConfirm);
        fileConfirmButton.setAlpha(canConfirm ? 1f : 0.5f);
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
        fileDenyButton.setEnabled(canConfirm);
        fileDenyButton.setAlpha(canConfirm ? 1f : 0.5f);

        boolean canOffer = ui && file.phase.equals(DirectFileBridge.PHASE_OFFER_WAITING);
        offerAcceptButton.setVisibility(canOffer ? ViewGroup.VISIBLE : ViewGroup.GONE);
        offerDeclineButton.setVisibility(canOffer ? ViewGroup.VISIBLE : ViewGroup.GONE);
        offerAcceptButton.setEnabled(canOffer);
        offerDeclineButton.setEnabled(canOffer);
        if (canOffer) {
            offerAcceptButton.setText(file.selected && file.fileName != null
                    ? format("Accept offered " + displayText(file.fileName, 80) + " locally")
                    : format("Accept this offered test file locally"));
        }

        boolean canCancel = ui && (file.phase.equals(DirectFileBridge.PHASE_OPENED)
                || canConfirm || file.phase.equals(DirectFileBridge.PHASE_STARTING)
                || file.phase.equals(DirectFileBridge.PHASE_LISTENING)
                || file.phase.equals(DirectFileBridge.PHASE_TRANSFERRING)
                || file.phase.equals(DirectFileBridge.PHASE_OFFER_WAITING));
        cancelFileButton.setEnabled(canCancel);
        cancelFileButton.setAlpha(canCancel ? 1f : 0.5f);

        if (file.progressTotal > 0L) {
            fileProgressView.setMax((int) Math.min(Integer.MAX_VALUE, file.progressTotal));
            fileProgressView.setProgress((int) Math.min(file.progressTotal, file.progressDone));
            fileProgressView.setVisibility(ViewGroup.VISIBLE);
        } else {
            fileProgressView.setMax(1);
            fileProgressView.setProgress(0);
            fileProgressView.setVisibility(ViewGroup.INVISIBLE);
        }

        boolean verifiedSelectedReceive = file.verified && !file.send && file.selected
                && file.session != null && file.fileName != null && file.receipt != null
                && file.sha256 != null && file.sha256.equals(file.expectedSha256);
        boolean fileClosed = DirectFileBridge.PHASE_CLOSED.equals(file.phase);
        boolean canSave = ui && verifiedSelectedReceive && fileClosed && radioIdle
                && !savingReceived && !stagingSelection;
        saveReceivedButton.setVisibility(verifiedSelectedReceive
                ? ViewGroup.VISIBLE : ViewGroup.GONE);
        saveReceivedButton.setEnabled(canSave);
        saveReceivedButton.setAlpha(canSave ? 1f : 0.5f);
        saveReceivedButton.setText(savingReceived
                ? format("Saving verified copy…")
                : format("Save verified received copy (system picker)"));
        saveStatusView.setVisibility(verifiedSelectedReceive
                ? ViewGroup.VISIBLE : ViewGroup.GONE);
        if (verifiedSelectedReceive) {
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

    /** Thin in-process facade over the real debug Wi-Fi Direct adapter. */
    private final class AdapterRadio implements WifiDirectBridgeCore.Radio {
        @Override
        public StartResult start(Config config, Authorization authorization,
                MonitoringLease lease, String peer, WifiDirectBridgeCore.OutcomeCallback callback) {
            return adapter.start(config, authorization, lease, peer,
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
            adapter.cancel(reason);
        }

        @Override
        public boolean isActive() {
            return adapter.isActive();
        }

        @Override
        public Outcome currentOutcome() {
            return adapter.outcome();
        }

        @Override
        public void requestEvidence(String session, long generation, long requestedAtMs,
                WifiDirectBridgeCore.EvidenceCallback callback) {
            adapter.requestEvidence(evidence -> callback.onEvidence(session, generation,
                    requestedAtMs, evidence));
        }
    }
}
