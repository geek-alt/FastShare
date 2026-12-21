package com.fastshare.app;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;
import android.view.ViewGroup;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.IOException;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Debug-only explicit activity that consumes a one-time app-private request
 * (written with {@code adb shell run-as com.fastshare.app ...}) and starts the
 * bounded, lock-only {@link WifiLockExperimentService} window.
 *
 * <p>Activation requires all of: a debuggable app, an explicit launch of this
 * component, and a valid {@code files/lock-experiment/request.properties}.
 * The request is claimed by atomic rename and deleted, so it can be used
 * once. Intent extras are never read. Configuration errors, fixture errors and
 * route mismatches produce a refusal report in the app-private reports
 * directory and start no locks.
 */
public final class WifiLockExperimentActivity extends Activity {
    private static final String TAG = WifiLockExperimentService.TAG;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "fastshare-lock-exp-verify");
        thread.setDaemon(true);
        return thread;
    });

    private TextView textView;
    private File activeFile;
    private LockExperimentConfig config;
    private String configError;
    private String fixtureError;
    private boolean fixtureChecked;
    private boolean claimed;
    private boolean started;
    private boolean gone;
    private boolean resumed;
    private long startedElapsedMs = -1L;

    private final Runnable poll = new Runnable() {
        @Override
        public void run() {
            if (gone) {
                return;
            }
            render();
            if (WifiLockExperimentService.isWindowDone()) {
                finish();
                return;
            }
            if (config != null && startedElapsedMs > 0
                    && SystemClock.elapsedRealtime() - startedElapsedMs
                    > (config.durationSeconds + 30L) * 1000L) {
                show("Timed out waiting for the experiment service. Check logcat tag FastShareLockExp and the private reports directory.");
                finish();
                return;
            }
            main.postDelayed(this, 250L);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        textView = new TextView(this);
        int pad = Math.round(16 * getResources().getDisplayMetrics().density);
        textView.setPadding(pad, pad, pad, pad);
        textView.setTypeface(Typeface.MONOSPACE);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(textView, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        setContentView(scroll);
        render();

        if (!isDebuggable()) {
            Log.i(TAG, "refused reason=not_debuggable");
            finish();
            return;
        }
        Intent intent = getIntent();
        ComponentName explicit = intent == null ? null : intent.getComponent();
        if (explicit == null || !getPackageName().equals(explicit.getPackageName())
                || !WifiLockExperimentActivity.class.getName().equals(explicit.getClassName())) {
            refuse("implicit_or_wrong_component", null);
            return;
        }
        File lockDir = LockExperimentFiles.dir(getFilesDir());
        File request = new File(lockDir, LockExperimentFiles.REQUEST);
        activeFile = new File(lockDir, LockExperimentFiles.ACTIVE);
        if (WifiLockExperimentService.isWindowActive()) {
            refuse("window_already_active", null);
            return;
        }
        // A leftover claim from a process that died mid-launch is stale: the
        // in-memory window state above proves no window is running now.
        if (activeFile.exists()) {
            activeFile.delete();
        }
        if (!request.isFile()) {
            Log.i(TAG, "no_request file=" + request.getName());
            show("No pending experiment request.\n\nWrite files/lock-experiment/request.properties via adb run-as, then launch this activity again.");
            finish();
            return;
        }
        if (!request.renameTo(activeFile)) {
            refuse("claim_failed", null);
            return;
        }
        claimed = true;

        LockExperimentConfig parsed = null;
        try {
            parsed = LockExperimentConfig.parse(
                    LockExperimentFiles.readSmallText(activeFile, LockExperimentConfig.MAX_CONFIG_BYTES));
        } catch (IllegalArgumentException error) {
            configError = error.getMessage() == null ? "bad_config" : error.getMessage();
        } catch (IOException error) {
            configError = "config_unreadable:" + error.getMessage();
        }
        if (parsed == null) {
            refuse(configError == null ? "bad_config" : configError, null);
            return;
        }
        config = parsed;
        final LockExperimentConfig toVerify = parsed;
        io.execute(() -> {
            final String failure = LockExperimentFiles.verifyFixture(getFilesDir(), toVerify);
            main.post(() -> {
                if (gone) {
                    return;
                }
                fixtureError = failure;
                fixtureChecked = true;
                if (failure != null) {
                    refuse(failure, config);
                } else {
                    render();
                    maybeStart();
                }
            });
        });
        render();
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        WifiLockExperimentService.activityResumed = true;
        maybeStart();
    }

    @Override
    protected void onPause() {
        resumed = false;
        WifiLockExperimentService.activityResumed = false;
        super.onPause();
    }

    private void maybeStart() {
        if (started || gone || config == null || !fixtureChecked || fixtureError != null || !resumed) {
            return;
        }
        started = true;
        startedElapsedMs = SystemClock.elapsedRealtime();
        WifiLockExperimentService.resetForNewWindow();
        Intent service = new Intent(this, WifiLockExperimentService.class)
                .setAction(WifiLockExperimentService.ACTION_START)
                .putExtra(WifiLockExperimentService.EXTRA_CONFIG, activeFile.getAbsolutePath());
        try {
            startForegroundService(service);
        } catch (RuntimeException error) {
            started = false;
            refuse("service_start_failed:" + error.getClass().getSimpleName(), config);
            return;
        }
        main.postDelayed(poll, 250L);
        render();
    }

    private void refuse(String reason, LockExperimentConfig cfg) {
        claimed = false;
        if (activeFile != null) {
            activeFile.delete();
        }
        LockExperimentReport.Data d = new LockExperimentReport.Data();
        d.status = "refused";
        d.reason = reason;
        d.experiment = cfg == null ? null : cfg.experiment;
        d.haveConfig = cfg != null;
        if (cfg != null) {
            d.policyName = cfg.policy.configName();
            d.resolvedWifiMode = cfg.policy.resolveMode(Build.VERSION.SDK_INT);
            d.durationS = cfg.durationSeconds;
            d.sampleIntervalS = cfg.sampleIntervalSeconds;
            d.subnetPrefix = cfg.subnetPrefix;
            d.expectedLocalIp = cfg.expectedLocalIp;
            d.peerIp = cfg.peerIp;
            d.peerPort = cfg.peerPort;
            d.peerPinConfigured = true;
            d.fixtureFile = cfg.fixtureFile;
            d.fixtureBytes = cfg.fixtureBytes;
            if (cfg.fixtureSha256 != null) {
                d.fixtureSha256Verified = reason != null && reason.startsWith("fixture_")
                        ? Boolean.FALSE : Boolean.TRUE;
            }
        }
        long nowWall = System.currentTimeMillis();
        long nowElapsed = SystemClock.elapsedRealtime();
        d.startWallMs = nowWall;
        d.endWallMs = nowWall;
        d.startElapsedRealtimeMs = nowElapsed;
        d.endElapsedRealtimeMs = nowElapsed;
        d.sdkInt = Build.VERSION.SDK_INT;
        d.model = Build.MODEL == null ? "UNKNOWN" : Build.MODEL;
        d.debuggable = true;
        d.cores = Runtime.getRuntime().availableProcessors();
        String reportName = "write_failed";
        try {
            File report = LockExperimentFiles.writeReport(getFilesDir(), d.experiment,
                    LockExperimentReport.build(d).done());
            reportName = report.getName();
        } catch (IOException error) {
            reportName = "write_failed:" + error.getClass().getSimpleName();
        }
        Log.i(TAG, "refused reason=" + reason + " report=" + reportName);
        show(String.format(Locale.US, "Refused: %s\nreport: %s", reason, reportName));
        finish();
    }

    private void render() {
        if (textView == null) {
            return;
        }
        StringBuilder out = new StringBuilder("FastShare Wi-Fi lock experiment (debug)\n\n");
        out.append("mode: lock-only (this window sends no data)\n");
        if (config != null) {
            out.append(String.format(Locale.US, "experiment: %s\n", config.experiment));
            out.append(String.format(Locale.US, "policy: %s (%s)\n", config.policy.configName(),
                    WifiLockPolicy.modeName(config.policy.resolveMode(Build.VERSION.SDK_INT))));
            out.append(String.format(Locale.US, "duration: %d s fixed; sample interval: %d s\n",
                    config.durationSeconds, config.sampleIntervalSeconds));
        }
        if (configError != null) {
            out.append("config error: ").append(configError).append('\n');
        }
        if (fixtureError != null) {
            out.append("fixture error: ").append(fixtureError).append('\n');
        } else if (config != null && !fixtureChecked) {
            out.append("fixture: verifying staged file\n");
        } else if (config != null) {
            out.append("fixture: validated (never sent by this window)\n");
        }
        if (started) {
            out.append(String.format(Locale.US, "status: %s\n", WifiLockExperimentService.lastStatus()));
            long startElapsed = WifiLockExperimentService.windowStartElapsedMs();
            if (WifiLockExperimentService.isWindowActive() && startElapsed > 0 && config != null) {
                long elapsedMs = SystemClock.elapsedRealtime() - startElapsed;
                long remaining = Math.max(0L, config.durationSeconds - elapsedMs / 1000L);
                out.append(String.format(Locale.US, "remaining: %d s\n", remaining));
            }
            if (WifiLockExperimentService.isWindowDone()) {
                String path = WifiLockExperimentService.lastReportPath();
                out.append(String.format(Locale.US, "report: %s\n",
                        path == null ? "write_failed" : new File(path).getName()));
            }
        }
        textView.setText(out.toString());
    }

    private void show(String message) {
        if (textView != null) {
            textView.setText(message);
        }
    }

    private boolean isDebuggable() {
        return (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
    }

    @Override
    protected void onDestroy() {
        gone = true;
        main.removeCallbacksAndMessages(null);
        if (claimed && started && !WifiLockExperimentService.isWindowDone()) {
            try {
                startService(new Intent(this, WifiLockExperimentService.class)
                        .setAction(WifiLockExperimentService.ACTION_CANCEL));
            } catch (RuntimeException ignored) {
                // The window is also bounded by its fixed duration and CPU wake lock timeout.
            }
        } else if (claimed && !started && activeFile != null) {
            activeFile.delete();
        }
        WifiLockExperimentService.activityResumed = false;
        io.shutdownNow();
        super.onDestroy();
    }
}
