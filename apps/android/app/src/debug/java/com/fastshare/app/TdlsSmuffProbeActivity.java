package com.fastshare.app;

import android.annotation.TargetApi;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.net.TrafficStats;
import android.net.wifi.WifiManager;
import android.net.wifi.aware.AwareResources;
import android.net.wifi.aware.Characteristics;
import android.net.wifi.aware.WifiAwareManager;
import android.net.wifi.p2p.WifiP2pManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;
import android.util.Log;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Debug-only, read-only feasibility probe for stock Android TDLS/SMUFF telemetry.
 *
 * <p>Contributed only by the debug source set. It never calls TDLS enable or
 * disable APIs, never starts Wi-Fi Direct or Wi-Fi Aware discovery, never uses
 * external networks, and never logs identifiers such as SSIDs, MAC addresses,
 * IP addresses, device serials or UIDs. Its only network traffic is one TCP
 * stream over 127.0.0.1.
 */
public final class TdlsSmuffProbeActivity extends Activity {
    private static final String TAG = "FastShareProbe";
    private static final long ASYNC_TIMEOUT_MS = 3000L;
    private static final Executor DIRECT_EXECUTOR = Runnable::run;
    private static final int API_31 = 31;
    private static final int API_33 = 33;
    private static final int API_34 = 34;
    private static final int API_36 = 36;

    private static final String[] AWARE_RESOURCE_KEYS = {
            "aware.available_data_paths",
            "aware.available_publish_sessions",
            "aware.available_subscribe_sessions",
    };
    private static final String[] AWARE_MAX_KEYS = {
            "aware.max_data_interfaces",
            "aware.max_data_paths",
            "aware.max_publish_sessions",
            "aware.max_subscribe_sessions",
    };
    private static final String[] AWARE_KEYS = {
            "aware.available",
            "aware.device_attached",
            "aware.available_data_paths",
            "aware.available_publish_sessions",
            "aware.available_subscribe_sessions",
            "aware.max_data_interfaces",
            "aware.max_data_paths",
            "aware.max_publish_sessions",
            "aware.max_subscribe_sessions",
    };

    private static final Function<Boolean, String> BOOLEAN_FORMAT = String::valueOf;
    private static final Function<Integer, String> NON_NEGATIVE_FORMAT =
            value -> value >= 0 ? String.valueOf(value) : "UNKNOWN(value=" + value + ")";

    private static final boolean NATIVE_LOADED;
    private static final String NATIVE_LOAD_ERROR;

    static {
        boolean loaded = false;
        String error = null;
        try {
            System.loadLibrary("fastshare_tdls_probe");
            loaded = true;
        } catch (UnsatisfiedLinkError | SecurityException e) {
            error = errorName(e);
        }
        NATIVE_LOADED = loaded;
        NATIVE_LOAD_ERROR = error;
    }

    private static native String nativeProbe();

    private interface AsyncQuery<T> {
        void start(Consumer<T> callback);
    }

    private static final class UidStats {
        final long txBytes;
        final long rxBytes;
        final long txPackets;
        final long rxPackets;
        final String error;

        UidStats(long txBytes, long rxBytes, long txPackets, long rxPackets, String error) {
            this.txBytes = txBytes;
            this.rxBytes = rxBytes;
            this.txPackets = txPackets;
            this.rxPackets = rxPackets;
            this.error = error;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Thread worker = new Thread(this::runProbe, "fastshare-tdls-smuff-probe");
        worker.setDaemon(true);
        worker.start();
    }

    private void runProbe() {
        try {
            log("probe.sdk_int", Build.VERSION.SDK_INT);
            log("probe.mode", "read_only_debug_only");
            log("probe.tdls_mutations", "none");
            log("probe.external_network_access", "none");
            log("probe.identity_fields_logged", "none");

            probeTdls();
            probeDirect();
            probeAware();
            probeLoopbackAndTrafficStats();
            boolean nativeRan = probeNative();
            if (!nativeRan) {
                log("java_sdk.so_meminfo.availability",
                        "UNAVAILABLE_UNTESTED(not_exposed_by_documented_android_public_api;not_attempted)");
                log("java_sdk.rtm_getqdisc.availability",
                        "UNAVAILABLE_UNTESTED(not_exposed_by_documented_android_public_api;not_attempted)");
            }
            log("java_sdk.smuff.kernel_queue_depth", "UNAVAILABLE(no_documented_public_android_api)");
            log("java_sdk.smuff.app_visible_telemetry",
                    "PARTIAL(socket_buffers,inputstream_available,own_uid_trafficstats;not_per_socket_queue_depth)");
        } catch (Throwable t) {
            log("probe.fatal", errorName(t));
        } finally {
            log("probe.complete", true);
            runOnUiThread(this::finish);
        }
    }

    private void probeTdls() {
        WifiManager wifi = service(WifiManager.class, "tdls.service_error");
        if (wifi == null) {
            logAll("UNKNOWN(no_wifi_service)", "tdls.supported",
                    "tdls.operation_currently_available", "tdls.enabled_sessions",
                    "tdls.max_concurrent_sessions");
            return;
        }

        log("tdls.supported", callBoolean(wifi::isTdlsSupported));
        if (Build.VERSION.SDK_INT < API_34) {
            logAll("UNKNOWN(api_below_34)", "tdls.operation_currently_available",
                    "tdls.enabled_sessions", "tdls.max_concurrent_sessions");
            return;
        }
        probeTdlsApi34(wifi);
    }

    @TargetApi(API_34)
    private void probeTdlsApi34(WifiManager wifi) {
        log("tdls.operation_currently_available", awaitAsync(
                callback -> wifi.isTdlsOperationCurrentlyAvailable(DIRECT_EXECUTOR, callback),
                BOOLEAN_FORMAT));
        log("tdls.enabled_sessions", awaitAsync(
                callback -> wifi.getNumberOfEnabledTdlsSessions(DIRECT_EXECUTOR, callback),
                NON_NEGATIVE_FORMAT));
        log("tdls.max_concurrent_sessions", awaitAsync(
                callback -> wifi.getMaxSupportedConcurrentTdlsSessions(DIRECT_EXECUTOR, callback),
                NON_NEGATIVE_FORMAT));
    }

    private void probeDirect() {
        log("direct.feature_wifi_direct", feature(PackageManager.FEATURE_WIFI_DIRECT));
        WifiP2pManager p2p = service(WifiP2pManager.class, "direct.service_error");
        log("direct.service_present", p2p != null);

        String r2 = "UNKNOWN(no_p2p_service)";
        String pcc = r2;
        if (p2p != null) {
            if (Build.VERSION.SDK_INT < API_36) {
                r2 = "UNKNOWN(api_below_36)";
                pcc = r2;
            } else {
                String[] caps = directCapsApi36(p2p);
                r2 = caps[0];
                pcc = caps[1];
            }
        }
        log("direct.r2_supported", r2);
        log("direct.pcc_supported", pcc);
        log("direct.current_state",
                "UNKNOWN(not_probed;no_side_effect_free_public_query_without_channel_or_broadcast)");
    }

    @TargetApi(API_36)
    private static String[] directCapsApi36(WifiP2pManager p2p) {
        return new String[]{
                callBoolean(p2p::isWiFiDirectR2Supported),
                callBoolean(p2p::isPccModeSupported),
        };
    }

    private void probeAware() {
        log("aware.feature_wifi_aware", feature(PackageManager.FEATURE_WIFI_AWARE));
        WifiAwareManager aware = service(WifiAwareManager.class, "aware.service_error");
        log("aware.service_present", aware != null);
        if (aware == null) {
            logAll("UNKNOWN(no_aware_service)", AWARE_KEYS);
            return;
        }
        log("aware.available", callBoolean(aware::isAvailable));

        Characteristics characteristics = null;
        try {
            characteristics = aware.getCharacteristics();
        } catch (RuntimeException e) {
            log("aware.characteristics_error", errorName(e));
        }
        if (characteristics == null) {
            logAll("UNKNOWN(no_characteristics)", AWARE_MAX_KEYS);
        } else if (Build.VERSION.SDK_INT < API_33) {
            logAll("UNKNOWN(api_below_33)", AWARE_MAX_KEYS);
        } else {
            probeAwareCharacteristicsApi33(characteristics);
        }

        if (Build.VERSION.SDK_INT < API_31) {
            log("aware.device_attached", "UNKNOWN(api_below_31)");
            logAll("UNKNOWN(api_below_31)", AWARE_RESOURCE_KEYS);
        } else {
            probeAwareApi31(aware);
        }
    }

    @TargetApi(API_33)
    private void probeAwareCharacteristicsApi33(Characteristics characteristics) {
        try {
            log("aware.max_data_interfaces", characteristics.getNumberOfSupportedDataInterfaces());
            log("aware.max_data_paths", characteristics.getNumberOfSupportedDataPaths());
            log("aware.max_publish_sessions", characteristics.getNumberOfSupportedPublishSessions());
            log("aware.max_subscribe_sessions", characteristics.getNumberOfSupportedSubscribeSessions());
        } catch (RuntimeException e) {
            logAll(unknown(e), AWARE_MAX_KEYS);
        }
    }

    @TargetApi(API_31)
    private void probeAwareApi31(WifiAwareManager aware) {
        log("aware.device_attached", callBoolean(aware::isDeviceAttached));
        try {
            AwareResources resources = aware.getAvailableAwareResources();
            if (resources == null) {
                logAll("UNKNOWN(no_resources)", AWARE_RESOURCE_KEYS);
            } else {
                log("aware.available_data_paths", resources.getAvailableDataPathsCount());
                log("aware.available_publish_sessions", resources.getAvailablePublishSessionsCount());
                log("aware.available_subscribe_sessions", resources.getAvailableSubscribeSessionsCount());
            }
        } catch (RuntimeException e) {
            logAll(unknown(e), AWARE_RESOURCE_KEYS);
        }
    }

    private void probeLoopbackAndTrafficStats() {
        UidStats before = readUidStats();
        final int payloadBytes = 64 * 1024;
        final int ioTimeoutMs = 4000;
        final AtomicInteger serverRead = new AtomicInteger(-1);
        final AtomicInteger serverAvailable = new AtomicInteger(-1);
        final AtomicInteger serverRcvBuf = new AtomicInteger(-1);
        final AtomicInteger serverSndBuf = new AtomicInteger(-1);
        final AtomicInteger clientSent = new AtomicInteger(-1);
        final AtomicInteger clientSndBuf = new AtomicInteger(-1);
        final AtomicInteger clientRcvBuf = new AtomicInteger(-1);
        final AtomicReference<String> serverError = new AtomicReference<>();
        final AtomicReference<String> clientError = new AtomicReference<>();
        ServerSocket server = null;
        Thread serverThread = null;
        boolean ok = false;

        try {
            final InetAddress loopback = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
            server = new ServerSocket();
            server.bind(new InetSocketAddress(loopback, 0), 1);
            server.setSoTimeout(ioTimeoutMs);
            final ServerSocket boundServer = server;
            final CountDownLatch writeDone = new CountDownLatch(1);
            final byte[] payload = new byte[payloadBytes];
            for (int i = 0; i < payloadBytes; i++) {
                payload[i] = (byte) (i * 31 + 7);
            }

            serverThread = new Thread(() -> {
                try (Socket accepted = boundServer.accept()) {
                    accepted.setSoTimeout(ioTimeoutMs);
                    serverRcvBuf.set(accepted.getReceiveBufferSize());
                    serverSndBuf.set(accepted.getSendBufferSize());
                    InputStream in = accepted.getInputStream();
                    writeDone.await(500, TimeUnit.MILLISECONDS);
                    serverAvailable.set(in.available());
                    byte[] buffer = new byte[8192];
                    int total = 0;
                    while (total < payloadBytes) {
                        int n = in.read(buffer, 0, Math.min(buffer.length, payloadBytes - total));
                        if (n < 0) {
                            break;
                        }
                        total += n;
                    }
                    serverRead.set(total);
                } catch (Throwable t) {
                    serverError.set(errorName(t));
                }
            }, "fastshare-probe-loopback-server");
            serverThread.setDaemon(true);
            serverThread.start();

            try (Socket client = new Socket()) {
                client.connect(new InetSocketAddress(loopback, boundServer.getLocalPort()), ioTimeoutMs);
                client.setSoTimeout(ioTimeoutMs);
                client.setTcpNoDelay(true);
                clientSndBuf.set(client.getSendBufferSize());
                clientRcvBuf.set(client.getReceiveBufferSize());
                final OutputStream out = client.getOutputStream();
                Thread writer = new Thread(() -> {
                    try {
                        out.write(payload);
                        out.flush();
                        clientSent.set(payloadBytes);
                    } catch (Throwable t) {
                        clientError.set(errorName(t));
                    } finally {
                        writeDone.countDown();
                    }
                }, "fastshare-probe-loopback-client");
                writer.setDaemon(true);
                writer.start();
                writer.join(ioTimeoutMs);
                if (writer.isAlive()) {
                    clientError.compareAndSet(null, "timeout");
                }
            }
            serverThread.join(ioTimeoutMs);
            if (serverThread.isAlive()) {
                serverError.compareAndSet(null, "timeout");
            }
            ok = serverError.get() == null && clientError.get() == null
                    && clientSent.get() == payloadBytes && serverRead.get() == payloadBytes;
        } catch (Throwable t) {
            clientError.compareAndSet(null, errorName(t));
        } finally {
            if (server != null) {
                try {
                    server.close();
                } catch (Exception ignored) {
                    // Best-effort cleanup of the loopback listener.
                }
            }
            if (serverThread != null) {
                try {
                    serverThread.join(1000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }

        UidStats after = readUidStats();

        log("loopback.tcp.payload_bytes", payloadBytes);
        log("loopback.tcp.ok", ok);
        log("loopback.tcp.client_sent_bytes", countOrUnknown(clientSent.get(), clientError.get()));
        log("loopback.tcp.server_received_bytes", countOrUnknown(serverRead.get(), serverError.get()));
        log("loopback.tcp.server_available_before_read_bytes",
                countOrUnknown(serverAvailable.get(), serverError.get()));
        log("loopback.tcp.client_sndbuf_bytes", countOrUnknown(clientSndBuf.get(), clientError.get()));
        log("loopback.tcp.client_rcvbuf_bytes", countOrUnknown(clientRcvBuf.get(), clientError.get()));
        log("loopback.tcp.server_rcvbuf_bytes", countOrUnknown(serverRcvBuf.get(), serverError.get()));
        log("loopback.tcp.server_sndbuf_bytes", countOrUnknown(serverSndBuf.get(), serverError.get()));
        if (clientError.get() != null) {
            log("loopback.tcp.client_error", clientError.get());
        }
        if (serverError.get() != null) {
            log("loopback.tcp.server_error", serverError.get());
        }
        logTrafficStats(before, after);
    }

    private boolean probeNative() {
        log("native.library_loaded", NATIVE_LOADED);
        if (!NATIVE_LOADED) {
            log("native.status", "SKIPPED("
                    + (NATIVE_LOAD_ERROR != null ? NATIVE_LOAD_ERROR : "not_loaded") + ")");
            return false;
        }
        try {
            String output = nativeProbe();
            if (output == null || output.isEmpty()) {
                log("native.status", "EMPTY");
                return false;
            }
            for (String line : output.split("\\n")) {
                if (!line.isEmpty()) {
                    Log.i(TAG, line);
                }
            }
            log("native.status", "completed");
            return true;
        } catch (Throwable t) {
            log("native.status", "UNKNOWN(" + errorName(t) + ")");
            return false;
        }
    }

    private static UidStats readUidStats() {
        try {
            int uid = Process.myUid();
            return new UidStats(
                    TrafficStats.getUidTxBytes(uid),
                    TrafficStats.getUidRxBytes(uid),
                    TrafficStats.getUidTxPackets(uid),
                    TrafficStats.getUidRxPackets(uid),
                    null);
        } catch (RuntimeException e) {
            return new UidStats(-1, -1, -1, -1, errorName(e));
        }
    }

    private static void logTrafficStats(UidStats before, UidStats after) {
        log("trafficstats.scope", "own_uid_network_layer_all_interfaces_not_socket_queue");
        logStat("trafficstats.uid_tx_bytes", before.txBytes, after.txBytes, before.error, after.error);
        logStat("trafficstats.uid_rx_bytes", before.rxBytes, after.rxBytes, before.error, after.error);
        logStat("trafficstats.uid_tx_packets", before.txPackets, after.txPackets, before.error, after.error);
        logStat("trafficstats.uid_rx_packets", before.rxPackets, after.rxPackets, before.error, after.error);
        log("trafficstats.per_socket_or_tag_byte_counter",
                "UNAVAILABLE(no_documented_public_read_api)");
        log("trafficstats.uid_tcp_transport_counters",
                "UNAVAILABLE(getUidTcpRxBytes_and_getUidTcpTxBytes_deprecated_always_UNSUPPORTED_since_API_18)");
    }

    private static void logStat(String key, long before, long after, String beforeError, String afterError) {
        log(key + "_before", statValue(before, beforeError));
        log(key + "_after", statValue(after, afterError));
        log(key + "_delta", deltaValue(before, after, beforeError, afterError));
    }

    private static String statValue(long value, String error) {
        if (error != null) {
            return "UNKNOWN(" + error + ")";
        }
        return value >= 0 ? String.valueOf(value) : "UNKNOWN(unsupported)";
    }

    private static String deltaValue(long before, long after, String beforeError, String afterError) {
        if (beforeError != null) {
            return "UNKNOWN(" + beforeError + ")";
        }
        if (afterError != null) {
            return "UNKNOWN(" + afterError + ")";
        }
        if (before < 0 || after < 0) {
            return "UNKNOWN(unsupported)";
        }
        return String.valueOf(after - before);
    }

    private static String countOrUnknown(int value, String error) {
        if (value >= 0) {
            return String.valueOf(value);
        }
        return error != null ? "UNKNOWN(" + error + ")" : "UNKNOWN(not_observed)";
    }

    private static <T> String awaitAsync(AsyncQuery<T> query, Function<T, String> format) {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<T> result = new AtomicReference<>();
        try {
            query.start(value -> {
                result.set(value);
                latch.countDown();
            });
        } catch (RuntimeException e) {
            return unknown(e);
        }
        try {
            if (!latch.await(ASYNC_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                return "UNKNOWN(timeout)";
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "UNKNOWN(interrupted)";
        }
        T value = result.get();
        return value == null ? "UNKNOWN(null_callback)" : format.apply(value);
    }

    private <T> T service(Class<T> type, String errorKey) {
        try {
            return getSystemService(type);
        } catch (RuntimeException e) {
            log(errorKey, errorName(e));
            return null;
        }
    }

    private String feature(String name) {
        try {
            return String.valueOf(getPackageManager().hasSystemFeature(name));
        } catch (RuntimeException e) {
            return unknown(e);
        }
    }

    private static String callBoolean(BooleanSupplier call) {
        try {
            return String.valueOf(call.getAsBoolean());
        } catch (RuntimeException e) {
            return unknown(e);
        }
    }

    private static String unknown(Throwable t) {
        return "UNKNOWN(" + errorName(t) + ")";
    }

    private static String errorName(Throwable t) {
        if (t instanceof SecurityException) {
            return "security_exception";
        }
        if (t instanceof UnsupportedOperationException) {
            return "unsupported";
        }
        if (t instanceof InterruptedException) {
            return "interrupted";
        }
        return t.getClass().getSimpleName();
    }

    private static void logAll(String value, String... keys) {
        for (String key : keys) {
            log(key, value);
        }
    }

    private static void log(String key, Object value) {
        Log.i(TAG, key + "=" + value);
    }
}
