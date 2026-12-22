package com.fastshare.app;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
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
    private boolean scanSafe() {
        WifiDirectMonitorEngine.Status s = monitor.latestStatus();
        long age = SystemClock.elapsedRealtime() - s.sampledMs;
        return resumed && !destroyed && !core.hasSession() && !adapter.isRunning()
                && s.healthy && age >= 0 && age < 500;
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
            directIo.execute(() -> directFiles.clearStaleReply());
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
                        + "one generated fixture or private receive folder, and separate "
                        + "on-screen send/receive and offer buttons. Normal files are never used.");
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
        StringBuilder out = new StringBuilder();
        out.append(format("direct file test: " + file.phase + "\n"));
        out.append(format("result: " + displayText(file.result, 400) + "\n"));
        if (file.session != null) {
            out.append(format("file session: " + file.session + " seq=" + file.seq + "\n"));
        }
        if (file.bytes > 0) {
            out.append(format("direction: " + (file.send ? "send generated test fixture" : "receive one test file")
                    + " bytes=" + file.bytes + "\n"));
        }
        if (file.phase.equals(DirectFileBridge.PHASE_OPENED)) {
            out.append(format("Pairing PIN is the open result above; retain only until start.\n"));
        }
        if (file.phase.equals(DirectFileBridge.PHASE_SEND_PENDING)) {
            out.append(format("LOCAL CONFIRMATION REQUIRED: tap the send button below to generate the fixture and send.\n"));
        }
        if (file.offerName != null) {
            out.append(format("offered name: " + displayText(file.offerName, 200) + "\n"));
        }
        if (file.progressTotal > 0) {
            out.append(format("progress: " + file.progressDone + " / " + file.progressTotal + " bytes\n"));
        }
        if (file.sha256 != null) {
            out.append(format("sha256: " + file.sha256 + "\n"));
        }
        if (file.receipt != null) {
            out.append(format("receipt:\n" + displayText(file.receipt, 4000) + "\n"));
        }
        if (file.verified && file.verifiedResult != null) {
            out.append(format("verified completion: yes (bytes + SHA-256 re-read; retained after close)\n"));
            out.append(format("verified result: " + displayText(file.verifiedResult, 400) + "\n"));
            if (file.session != null) {
                out.append(format("private test folder: direct-files/" + file.session
                        + (file.send ? "/direct-test.bin (receipts in /receipts)"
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

        boolean ui = resumed && !destroyed;
        boolean canConfirm = ui && file.phase.equals(DirectFileBridge.PHASE_SEND_PENDING);
        fileConfirmButton.setEnabled(canConfirm);
        fileConfirmButton.setAlpha(canConfirm ? 1f : 0.5f);
        if (file.phase.equals(DirectFileBridge.PHASE_SEND_PENDING)) {
            fileConfirmButton.setText(format("Confirm locally: SEND generated test fixture"));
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
