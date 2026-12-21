package com.fastshare.app;

import java.util.concurrent.atomic.AtomicReference;

/**
 * Wi-Fi lock policy for the production transfer path and debug-only lock
 * experiments.
 *
 * <p>The default, and the only value a release build can reach, is
 * {@link #CURRENT}: the behavior {@code MainActivity} has always used
 * (low-latency lock on API 29+, high-performance lock below that). A debug
 * experiment may install an in-memory override for the duration of its fixed
 * window; the override is never persisted and is cleared when the window ends
 * or the process dies.
 */
public enum WifiLockPolicy {
    NONE("none"),
    LOW_LATENCY("low-latency"),
    CURRENT("current");

    /** Lock tag used by the production transfer path. */
    public static final String TAG = "fastshare-transfer";
    /** Not a WifiManager mode: no lock is requested. */
    public static final int MODE_NONE = 0;
    /** WifiManager.WIFI_MODE_FULL. */
    public static final int MODE_FULL = 1;
    /** WifiManager.WIFI_MODE_FULL_HIGH_PERF. */
    public static final int MODE_FULL_HIGH_PERF = 3;
    /** WifiManager.WIFI_MODE_FULL_LOW_LATENCY. */
    public static final int MODE_FULL_LOW_LATENCY = 4;

    private static final AtomicReference<WifiLockPolicy> EXPERIMENT_OVERRIDE =
            new AtomicReference<>();

    private final String configName;

    WifiLockPolicy(String configName) {
        this.configName = configName;
    }

    /** Lower-case name used by debug experiment configs and reports. */
    public String configName() {
        return configName;
    }

    /** Strict parser for debug experiment policy names. */
    public static WifiLockPolicy parseConfig(String value) {
        if (value != null) {
            for (WifiLockPolicy policy : values()) {
                if (policy.configName.equals(value)) {
                    return policy;
                }
            }
        }
        throw new IllegalArgumentException("bad_policy");
    }

    /**
     * Resolves the WifiManager lock mode for this policy.
     *
     * <p>CURRENT and LOW_LATENCY both use WIFI_MODE_FULL_LOW_LATENCY on API 29+
     * (the production default). Below API 29 the low-latency mode does not
     * exist, so both resolve to WIFI_MODE_FULL_HIGH_PERF exactly as the
     * production code always did. NONE resolves to {@link #MODE_NONE}.
     */
    public int resolveMode(int sdkInt) {
        if (this == NONE) {
            return MODE_NONE;
        }
        return sdkInt >= 29 ? MODE_FULL_LOW_LATENCY : MODE_FULL_HIGH_PERF;
    }

    public static String modeName(int mode) {
        switch (mode) {
            case MODE_NONE:
                return "NONE";
            case MODE_FULL:
                return "WIFI_MODE_FULL";
            case MODE_FULL_HIGH_PERF:
                return "WIFI_MODE_FULL_HIGH_PERF";
            case MODE_FULL_LOW_LATENCY:
                return "WIFI_MODE_FULL_LOW_LATENCY";
            default:
                return "UNKNOWN(" + mode + ")";
        }
    }

    /** Policy the production transfer path should use right now. */
    public static WifiLockPolicy active() {
        WifiLockPolicy override = EXPERIMENT_OVERRIDE.get();
        return override == null ? CURRENT : override;
    }

    /**
     * Debug experiments only: install or clear ({@code null}) the in-memory
     * override. Release builds contain no caller, so production always sees
     * {@link #CURRENT}.
     */
    static void setExperimentOverride(WifiLockPolicy policy) {
        EXPERIMENT_OVERRIDE.set(policy);
    }

    static WifiLockPolicy experimentOverride() {
        return EXPERIMENT_OVERRIDE.get();
    }
}
