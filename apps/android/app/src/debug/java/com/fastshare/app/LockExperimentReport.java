package com.fastshare.app;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Builds the JSON report of one debug Wi-Fi lock experiment window.
 * Pure Java (uses the debug-only {@link DiagJson} builder) so JVM tests can
 * strict-parse exactly the JSON the device writes.
 */
final class LockExperimentReport {
    static final String SCHEMA = "fastshare.wifi_lock_experiment.report.v1";
    static final String MODE_LOCK_ONLY = "lock-only";
    static final String EFFECTIVE_WIFI_LOCK_UNKNOWN =
            "UNKNOWN(no_public_API_reports_radio_or_power_effectiveness)";
    static final String EFFECTIVE_WIFI_LOCK_NONE = "NOT_APPLICABLE(policy_none)";
    static final String EFFECTIVE_NOT_RUN = "NOT_APPLICABLE(no_window_run)";
    static final String CPU_WAKE_TAG = "fastshare:lock-experiment";
    static final String LIMITATION_NO_JNI_ROUTE_GUARD = "jni_ftx_send_lacks_local_ip_route_guard";
    static final List<String> LIMITATIONS = Collections.unmodifiableList(Arrays.asList(
            LIMITATION_NO_JNI_ROUTE_GUARD,
            "lock_only_window_does_not_send_fixture_or_any_data",
            "wifi_lock_effectiveness_unknown_requires_independent_evidence",
            "run_independent_guarded_lan_benchmark_during_window"));

    /** One observation point (start, end, or periodic sample). */
    static final class Obs {
        long tMs;
        boolean screenInteractive;
        boolean keyguardLocked;
        boolean activityResumed;
        boolean powerSaveMode;
        boolean deviceIdleMode;
        int processImportance = Integer.MIN_VALUE;
        long processCpuMs = -1L;
        String loadavg1m = "UNKNOWN(unavailable)";
        int thermalStatus = Integer.MIN_VALUE;
        double thermalHeadroom = Double.NaN;
        int batteryPercent = -1;
        double batteryTempC = Double.NaN;
        int batteryVoltageMv = -1;
        String batteryPlugged = "UNKNOWN";
    }

    /** All inputs of one report. Fields keep their defaults for refusal reports. */
    static final class Data {
        String experiment;
        String status = "refused";
        String reason;
        boolean haveConfig;
        String policyName;
        int resolvedWifiMode = WifiLockPolicy.MODE_NONE;
        int durationS = -1;
        int sampleIntervalS = -1;
        int subnetPrefix = -1;
        String expectedLocalIp;
        String peerIp;
        int peerPort = -1;
        boolean peerPinConfigured;
        String fixtureFile;
        long fixtureBytes = -1L;
        /** {@code null} when no fixture SHA-256 was configured. */
        Boolean fixtureSha256Verified;

        long startWallMs = -1L;
        long endWallMs = -1L;
        long startElapsedRealtimeMs = -1L;
        long endElapsedRealtimeMs = -1L;

        RouteGuard.Result routeStart;
        RouteGuard.Result routeEnd;

        boolean wifiRequested;
        boolean wifiAcquireCalled;
        boolean wifiHeldAtStart;
        boolean wifiHeldAtEnd;
        boolean wifiReleased;
        String wifiError;

        boolean cpuRequested;
        boolean cpuAcquireCalled;
        boolean cpuHeldAtStart;
        boolean cpuHeldAtEnd;
        boolean cpuReleased;
        long cpuTimeoutMs = -1L;
        String cpuError;

        boolean serviceStartedForeground;
        boolean everBackground;

        Obs start;
        Obs end;
        List<Obs> samples = new ArrayList<>();
        int cores = -1;
        int sdkInt = -1;
        String model;
        boolean debuggable;
    }

    private LockExperimentReport() {
    }

    static DiagJson build(Data d) {
        DiagJson j = new DiagJson();
        j.put("schema", SCHEMA);
        j.put("experiment", d.experiment);
        j.put("mode", MODE_LOCK_ONLY);
        j.put("status", d.status);
        j.put("reason", d.reason);
        j.putStrings("limitations", LIMITATIONS);
        j.put("send_performed", false);
        j.put("jni_guarded_route", false);
        j.put("times", times(d));
        j.put("config", config(d));
        j.put("route_check", routeCheck(d));
        j.put("wifi_lock", wifiLock(d));
        j.put("cpu_wake_lock", cpuWakeLock(d));
        j.put("foreground", foreground(d));
        j.put("screen", screen(d));
        j.put("cpu", cpu(d));
        j.put("thermal", thermal(d));
        j.put("battery", battery(d));
        j.putArray("samples", samples(d));
        DiagJson device = new DiagJson();
        device.put("android_sdk_int", d.sdkInt);
        device.put("model", d.model);
        device.put("debuggable", d.debuggable);
        j.put("device", device);
        return j;
    }

    private static DiagJson times(Data d) {
        boolean hasStart = d.startWallMs > 0;
        boolean hasEnd = d.endWallMs > 0;
        long wallElapsed = hasStart && hasEnd && d.endWallMs >= d.startWallMs
                ? d.endWallMs - d.startWallMs : -1L;
        boolean hasStartElapsed = d.startElapsedRealtimeMs >= 0 && d.endElapsedRealtimeMs >= 0;
        long elapsed = hasStartElapsed && d.endElapsedRealtimeMs >= d.startElapsedRealtimeMs
                ? d.endElapsedRealtimeMs - d.startElapsedRealtimeMs : -1L;
        DiagJson t = new DiagJson();
        t.put("started_utc", hasStart ? isoUtc(d.startWallMs) : null);
        t.put("ended_utc", hasEnd ? isoUtc(d.endWallMs) : null);
        t.put("start_wall_ms", d.startWallMs);
        t.put("end_wall_ms", d.endWallMs);
        t.put("wall_elapsed_ms", wallElapsed);
        t.put("start_elapsed_realtime_ms", d.startElapsedRealtimeMs);
        t.put("end_elapsed_realtime_ms", d.endElapsedRealtimeMs);
        t.put("elapsed_realtime_ms", elapsed);
        t.put("requested_duration_s", d.durationS);
        t.put("actual_duration_s", elapsed >= 0 ? round(elapsed / 1000.0, 3) : -1.0);
        return t;
    }

    private static DiagJson config(Data d) {
        DiagJson c = new DiagJson();
        c.put("experiment", d.experiment);
        c.put("policy_requested", d.policyName);
        c.put("resolved_wifi_mode", d.haveConfig ? WifiLockPolicy.modeName(d.resolvedWifiMode) : null);
        c.put("resolved_wifi_mode_id", d.haveConfig ? d.resolvedWifiMode : -1);
        c.put("duration_s", d.durationS);
        c.put("sample_interval_s", d.sampleIntervalS);
        c.put("subnet_prefix", d.subnetPrefix);
        c.put("expected_local_ip", d.expectedLocalIp);
        c.put("peer_ip", d.peerIp);
        c.put("peer_port", d.peerPort);
        c.put("peer_pin_configured", d.peerPinConfigured);
        DiagJson fixture = new DiagJson();
        fixture.put("file", d.fixtureFile);
        fixture.put("bytes", d.fixtureBytes);
        if (d.fixtureSha256Verified == null) {
            fixture.put("sha256_verified", (String) null);
        } else {
            fixture.put("sha256_verified", d.fixtureSha256Verified.booleanValue());
        }
        c.put("fixture", fixture);
        return c;
    }

    private static DiagJson routeCheck(Data d) {
        DiagJson r = new DiagJson();
        r.put("method", RouteGuard.METHOD);
        r.put("start", route(d.routeStart));
        r.put("end", route(d.routeEnd));
        return r;
    }

    private static DiagJson route(RouteGuard.Result result) {
        DiagJson r = new DiagJson();
        if (result == null) {
            r.put("status", "not_run");
            r.put("ok", false);
            r.put("expected_local_ip", (String) null);
            r.put("selected_local_ip", (String) null);
            r.put("peer_ip", (String) null);
            r.put("peer_port", -1);
            r.put("error", (String) null);
            return r;
        }
        r.put("status", result.status);
        r.put("ok", result.ok);
        r.put("expected_local_ip", result.expectedLocalIp);
        r.put("selected_local_ip", result.selectedLocalIp);
        r.put("peer_ip", result.peerIp);
        r.put("peer_port", result.peerPort);
        r.put("error", result.error);
        return r;
    }

    private static DiagJson wifiLock(Data d) {
        DiagJson w = new DiagJson();
        w.put("policy", d.policyName);
        w.put("requested", d.wifiRequested);
        w.put("mode", d.haveConfig ? WifiLockPolicy.modeName(d.resolvedWifiMode) : null);
        w.put("mode_id", d.haveConfig ? d.resolvedWifiMode : -1);
        w.put("acquire_called", d.wifiAcquireCalled);
        w.put("held_at_start", d.wifiHeldAtStart);
        w.put("held_at_end", d.wifiHeldAtEnd);
        w.put("released", d.wifiReleased);
        String effective;
        if (!d.haveConfig) {
            effective = EFFECTIVE_NOT_RUN;
        } else if ("none".equals(d.policyName)) {
            effective = EFFECTIVE_WIFI_LOCK_NONE;
        } else if (!d.wifiAcquireCalled) {
            effective = "NOT_ACQUIRED";
        } else {
            effective = EFFECTIVE_WIFI_LOCK_UNKNOWN;
        }
        w.put("effective", effective);
        w.put("error", d.wifiError);
        return w;
    }

    private static DiagJson cpuWakeLock(Data d) {
        DiagJson c = new DiagJson();
        c.put("requested", d.cpuRequested);
        c.put("tag", CPU_WAKE_TAG);
        c.put("partial", true);
        c.put("timeout_ms", d.cpuTimeoutMs);
        c.put("acquire_called", d.cpuAcquireCalled);
        c.put("held_at_start", d.cpuHeldAtStart);
        c.put("held_at_end", d.cpuHeldAtEnd);
        c.put("released", d.cpuReleased);
        String effective;
        if (!d.cpuAcquireCalled) {
            effective = "NOT_ACQUIRED";
        } else if (d.cpuHeldAtStart) {
            effective = "HELD_REPORTED_BY_isHeld";
        } else {
            effective = "NOT_HELD_REPORTED_BY_isHeld";
        }
        c.put("effective", effective);
        c.put("error", d.cpuError);
        return c;
    }

    private static DiagJson foreground(Data d) {
        DiagJson f = new DiagJson();
        f.put("service_started_foreground", d.serviceStartedForeground);
        f.put("activity_resumed_at_start", d.start != null && d.start.activityResumed);
        f.put("activity_resumed_at_end", d.end != null && d.end.activityResumed);
        f.put("ever_background", d.everBackground);
        f.put("process_importance_at_start", importance(d.start));
        f.put("process_importance_name_at_start", importanceNameOrUnknown(d.start));
        f.put("process_importance_at_end", importance(d.end));
        f.put("process_importance_name_at_end", importanceNameOrUnknown(d.end));
        return f;
    }

    private static DiagJson screen(Data d) {
        DiagJson s = new DiagJson();
        s.put("interactive_at_start", d.start != null && d.start.screenInteractive);
        s.put("interactive_at_end", d.end != null && d.end.screenInteractive);
        s.put("keyguard_locked_at_start", d.start != null && d.start.keyguardLocked);
        s.put("keyguard_locked_at_end", d.end != null && d.end.keyguardLocked);
        s.put("power_save_mode_at_start", d.start != null && d.start.powerSaveMode);
        s.put("power_save_mode_at_end", d.end != null && d.end.powerSaveMode);
        s.put("device_idle_at_start", d.start != null && d.start.deviceIdleMode);
        s.put("device_idle_at_end", d.end != null && d.end.deviceIdleMode);
        return s;
    }

    private static DiagJson cpu(Data d) {
        long startCpu = d.start != null ? d.start.processCpuMs : -1L;
        long endCpu = d.end != null ? d.end.processCpuMs : -1L;
        long delta = startCpu >= 0 && endCpu >= startCpu ? endCpu - startCpu : -1L;
        long wall = d.startWallMs > 0 && d.endWallMs >= d.startWallMs
                ? d.endWallMs - d.startWallMs : -1L;
        DiagJson c = new DiagJson();
        c.put("process_cpu_ms_at_start", startCpu);
        c.put("process_cpu_ms_at_end", endCpu);
        c.put("process_cpu_ms_delta", delta);
        c.put("process_cpu_pct_of_one_core", delta >= 0 && wall > 0 ? round(delta * 100.0 / wall, 2) : -1.0);
        c.put("cores", d.cores);
        c.put("loadavg_1m_at_start", d.start != null ? d.start.loadavg1m : null);
        c.put("loadavg_1m_at_end", d.end != null ? d.end.loadavg1m : null);
        return c;
    }

    private static DiagJson thermal(Data d) {
        DiagJson t = new DiagJson();
        t.put("status_at_start", thermalStatus(d.start));
        t.put("status_name_at_start", thermalNameOrUnknown(d.start));
        t.put("status_at_end", thermalStatus(d.end));
        t.put("status_name_at_end", thermalNameOrUnknown(d.end));
        putDouble(t, "headroom_10s_at_start", d.start != null ? d.start.thermalHeadroom : Double.NaN);
        putDouble(t, "headroom_10s_at_end", d.end != null ? d.end.thermalHeadroom : Double.NaN);
        return t;
    }

    private static DiagJson battery(Data d) {
        DiagJson b = new DiagJson();
        b.put("percent_at_start", d.start != null ? d.start.batteryPercent : -1);
        b.put("percent_at_end", d.end != null ? d.end.batteryPercent : -1);
        putDouble(b, "temp_c_at_start", d.start != null ? d.start.batteryTempC : Double.NaN);
        putDouble(b, "temp_c_at_end", d.end != null ? d.end.batteryTempC : Double.NaN);
        b.put("voltage_mv_at_start", d.start != null ? d.start.batteryVoltageMv : -1);
        b.put("voltage_mv_at_end", d.end != null ? d.end.batteryVoltageMv : -1);
        b.put("plugged_at_start", d.start != null ? d.start.batteryPlugged : "UNKNOWN");
        b.put("plugged_at_end", d.end != null ? d.end.batteryPlugged : "UNKNOWN");
        return b;
    }

    private static List<DiagJson> samples(Data d) {
        List<DiagJson> items = new ArrayList<>();
        for (Obs o : d.samples) {
            DiagJson s = new DiagJson();
            s.put("t_ms", o.tMs);
            s.put("screen_interactive", o.screenInteractive);
            s.put("keyguard_locked", o.keyguardLocked);
            s.put("activity_resumed", o.activityResumed);
            s.put("process_importance", importance(o));
            s.put("process_cpu_ms", o.processCpuMs);
            s.put("thermal_status", thermalStatus(o));
            s.put("thermal_status_name", thermalNameOrUnknown(o));
            s.put("battery_percent", o.batteryPercent);
            if (Double.isNaN(o.batteryTempC) || Double.isInfinite(o.batteryTempC)) {
                s.put("battery_temp_c", "UNKNOWN");
            } else {
                s.put("battery_temp_c", round(o.batteryTempC, 2));
            }
            items.add(s);
        }
        return items;
    }

    private static int thermalStatus(Obs o) {
        return o == null || o.thermalStatus == Integer.MIN_VALUE ? -1 : o.thermalStatus;
    }

    private static String thermalNameOrUnknown(Obs o) {
        int status = thermalStatus(o);
        return status < 0 ? "UNKNOWN" : thermalName(status);
    }

    private static int importance(Obs o) {
        return o == null || o.processImportance == Integer.MIN_VALUE ? -1 : o.processImportance;
    }

    private static String importanceNameOrUnknown(Obs o) {
        int value = importance(o);
        return value < 0 ? "UNKNOWN" : importanceName(value);
    }

    static String thermalName(int status) {
        switch (status) {
            case 0: return "NONE";
            case 1: return "LIGHT";
            case 2: return "MODERATE";
            case 3: return "SEVERE";
            case 4: return "CRITICAL";
            case 5: return "EMERGENCY";
            case 6: return "SHUTDOWN";
            default: return "UNKNOWN(" + status + ")";
        }
    }

    static String importanceName(int importance) {
        switch (importance) {
            case 100: return "FOREGROUND";
            case 125: return "FOREGROUND_SERVICE";
            case 130: return "PERCEPTIBLE_PRE_26";
            case 200: return "VISIBLE";
            case 230: return "PERCEPTIBLE";
            case 300: return "SERVICE";
            case 325: return "TOP_SLEEPING";
            case 350: return "CANT_SAVE_STATE";
            case 400: return "CACHED";
            case 500: return "EMPTY";
            case 1000: return "GONE";
            default: return "UNKNOWN(" + importance + ")";
        }
    }

    private static void putDouble(DiagJson j, String key, double value) {
        if (Double.isNaN(value) || Double.isInfinite(value)) {
            j.put(key, "UNKNOWN");
        } else {
            j.put(key, round(value, 2));
        }
    }

    private static double round(double value, int digits) {
        double scale = Math.pow(10.0, digits);
        return Math.round(value * scale) / scale;
    }

    private static String isoUtc(long wallMs) {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date(wallMs));
    }
}
