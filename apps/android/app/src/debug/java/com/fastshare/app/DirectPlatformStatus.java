package com.fastshare.app;

/**
 * Pure-Java payload for the debug-only files/direct-bridge/platform.json
 * snapshot. Every value is supplied from a real current reading by
 * {@link WifiDirectMonitorCollector}; nothing is inferred, cached or mocked.
 *
 * <p>The JSON object has exactly these keys, in order: version, uid, seq,
 * start_ms, end_ms, nearby, local_network, precise, location, location_mode,
 * foreground, active, thermal. It contains no SSID, BSSID, IP, session or
 * identifier.
 *
 * <p>{@code active} is service runtime evidence: the debug lab foreground
 * service was started and its dedicated worker heartbeat is fresh and
 * verified. {@code foreground} is real visible-UI telemetry (Activity
 * resumed AND window-focused AND exact foreground process importance); it is
 * never made true by the service and never gates runtime work.
 */
final class DirectPlatformStatus {
    static final int VERSION = 1;

    final int uid;
    final int seq;
    final long startMs;
    final long endMs;
    final boolean nearby;
    final boolean localNetwork;
    final boolean precise;
    final boolean location;
    final int locationMode;
    final boolean foreground;
    final boolean active;
    final int thermal;

    DirectPlatformStatus(int uid, int seq, long startMs, long endMs, boolean nearby,
            boolean localNetwork, boolean precise, boolean location, int locationMode,
            boolean foreground, boolean active, int thermal) {
        if (uid < 0 || seq <= 0 || startMs < 0L || endMs < startMs
                || locationMode < -1 || thermal < 0) {
            throw new IllegalArgumentException("invalid_platform_status");
        }
        this.uid = uid;
        this.seq = seq;
        this.startMs = startMs;
        this.endMs = endMs;
        this.nearby = nearby;
        this.localNetwork = localNetwork;
        this.precise = precise;
        this.location = location;
        this.locationMode = locationMode;
        this.active = active;
        this.foreground = foreground;
        this.thermal = thermal;
    }

    String toJson() {
        DiagJson j = new DiagJson();
        j.put("version", VERSION);
        j.put("uid", uid);
        j.put("seq", seq);
        j.put("start_ms", startMs);
        j.put("end_ms", endMs);
        j.put("nearby", nearby);
        j.put("local_network", localNetwork);
        j.put("precise", precise);
        j.put("location", location);
        j.put("location_mode", locationMode);
        j.put("foreground", foreground);
        j.put("active", active);
        j.put("thermal", thermal);
        return j.done();
    }
}
