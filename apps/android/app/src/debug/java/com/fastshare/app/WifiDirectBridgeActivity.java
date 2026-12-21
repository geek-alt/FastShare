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
import android.widget.ScrollView;
import android.widget.TextView;

import com.fastshare.app.WifiDirectContract.Authorization;
import com.fastshare.app.WifiDirectContract.Config;
import com.fastshare.app.WifiDirectContract.MonitoringLease;
import com.fastshare.app.WifiDirectContract.Outcome;
import com.fastshare.app.WifiDirectContract.StartResult;

import java.io.IOException;
import java.util.Locale;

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
 * the activity (onPause) aborts the session and triggers cleanup. There is no
 * TLS or payload handling here.
 */
public final class WifiDirectBridgeActivity extends Activity {
    private static final long TICK_MS = 100L;

    private final Handler main = new Handler(Looper.getMainLooper());
    private WifiDirectBridgeCore core;
    private WifiDirectBenchAdapter adapter;
    private WifiDirectPreservationMonitor monitor;
    private TextView titleView;
    private TextView instructionsView;
    private TextView statusView;
    private Button approveButton;
    private Button denyButton;
    private boolean resumed;
    private DirectVisibility visibility;
    private boolean scanSafe() {
        WifiDirectMonitorEngine.Status s = monitor.latestStatus();
        long age = SystemClock.elapsedRealtime() - s.sampledMs;
        return resumed && !destroyed && !core.hasSession() && !adapter.isRunning()
                && s.healthy && age >= 0 && age < 500;
    }
    private boolean ticking;
    private boolean destroyed;

    private final Runnable tickRunnable = new Runnable() {
        @Override
        public void run() {
            if (!ticking) {
                return;
            }
            core.onTick();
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
                        + "No TLS or payload is performed by this activity.");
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
        main.removeCallbacks(tickRunnable);
        main.post(tickRunnable);
        updateUi();
    }

    @Override
    protected void onPause() {
        resumed = false;
        if (visibility != null) visibility.stop();
        core.onPause();
        monitor.onForeground(false);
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
        boolean canApprove = core.canApprove();
        boolean canDeny = core.canDeny();
        approveButton.setEnabled(canApprove);
        denyButton.setEnabled(canDeny);
        approveButton.setAlpha(canApprove ? 1f : 0.5f);
        denyButton.setAlpha(canDeny ? 1f : 0.5f);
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
