package com.fastshare.app;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure-Java parser and validator for the one-time debug Wi-Fi lock experiment
 * request (app-private {@code files/lock-experiment/request.properties}).
 *
 * <p>Deliberately free of Android imports so JVM unit tests exercise the same
 * validation the device runs. No value from a config is ever echoed in an
 * error code; errors are short, stable identifiers suitable for a refusal
 * report.
 */
final class LockExperimentConfig {
    static final String SCHEMA = "fastshare.wifi_lock_experiment.request.v1";
    static final int MAX_CONFIG_BYTES = 4096;
    static final int MAX_LINE_CHARS = 256;
    static final int MAX_LINES = 24;
    static final int MIN_DURATION_S = 5;
    static final int MAX_DURATION_S = 300;
    static final int DEFAULT_SAMPLE_INTERVAL_S = 5;
    static final int MIN_SAMPLE_INTERVAL_S = 1;
    static final int MAX_SAMPLE_INTERVAL_S = 60;
    static final int DEFAULT_SUBNET_PREFIX = 24;
    static final int MIN_SUBNET_PREFIX = 8;
    static final int MAX_SUBNET_PREFIX = 30;
    static final int MIN_PEER_PORT = 1024;
    static final int MAX_PEER_PORT = 65535;
    static final long MAX_FIXTURE_BYTES = 4L * 1024L * 1024L * 1024L;
    static final String FIXTURE_NAME_PATTERN = "[A-Za-z0-9][A-Za-z0-9._-]{0,63}";

    private static final String[] REQUIRED_KEYS = {
            "schema", "experiment", "policy", "duration_s", "expected_local_ip",
            "peer_ip", "peer_port", "peer_fingerprint", "fixture_file", "fixture_bytes"
    };
    private static final Set<String> ALLOWED_KEYS = new HashSet<>(Arrays.asList(
            "schema", "experiment", "policy", "duration_s", "sample_interval_s",
            "expected_local_ip", "peer_ip", "peer_port", "subnet_prefix",
            "peer_fingerprint", "fixture_file", "fixture_bytes", "fixture_sha256"));

    final String experiment;
    final WifiLockPolicy policy;
    final int durationSeconds;
    final int sampleIntervalSeconds;
    final String expectedLocalIp;
    final String peerIp;
    final int peerPort;
    final int subnetPrefix;
    /** Normalized 64-hex pin. Never logged or written to a report. */
    final String peerFingerprint;
    final String fixtureFile;
    final long fixtureBytes;
    /** Normalized 64-hex SHA-256 of the staged fixture, or {@code null}. */
    final String fixtureSha256;

    private LockExperimentConfig(String experiment, WifiLockPolicy policy, int durationSeconds,
            int sampleIntervalSeconds, String expectedLocalIp, String peerIp, int peerPort,
            int subnetPrefix, String peerFingerprint, String fixtureFile, long fixtureBytes,
            String fixtureSha256) {
        this.experiment = experiment;
        this.policy = policy;
        this.durationSeconds = durationSeconds;
        this.sampleIntervalSeconds = sampleIntervalSeconds;
        this.expectedLocalIp = expectedLocalIp;
        this.peerIp = peerIp;
        this.peerPort = peerPort;
        this.subnetPrefix = subnetPrefix;
        this.peerFingerprint = peerFingerprint;
        this.fixtureFile = fixtureFile;
        this.fixtureBytes = fixtureBytes;
        this.fixtureSha256 = fixtureSha256;
    }

    /**
     * Parses a strict {@code key=value} request.
     *
     * @throws IllegalArgumentException with a short error code on any violation
     */
    static LockExperimentConfig parse(String text) {
        Map<String, String> map = parseStrictMap(text);
        for (String key : REQUIRED_KEYS) {
            if (!map.containsKey(key)) {
                throw new IllegalArgumentException("missing:" + key);
            }
        }
        if (!SCHEMA.equals(map.get("schema"))) {
            throw new IllegalArgumentException("bad_schema");
        }
        String experiment = map.get("experiment");
        if (!experiment.matches("E[1-5]")) {
            throw new IllegalArgumentException("bad_experiment");
        }
        WifiLockPolicy policy = WifiLockPolicy.parseConfig(map.get("policy"));
        int duration = intInRange(map.get("duration_s"), MIN_DURATION_S, MAX_DURATION_S, "bad_duration");
        int sampleInterval = map.containsKey("sample_interval_s")
                ? intInRange(map.get("sample_interval_s"), MIN_SAMPLE_INTERVAL_S,
                        MAX_SAMPLE_INTERVAL_S, "bad_sample_interval")
                : DEFAULT_SAMPLE_INTERVAL_S;
        int prefix = map.containsKey("subnet_prefix")
                ? intInRange(map.get("subnet_prefix"), MIN_SUBNET_PREFIX, MAX_SUBNET_PREFIX,
                        "bad_subnet_prefix")
                : DEFAULT_SUBNET_PREFIX;

        String expectedIp = map.get("expected_local_ip");
        byte[] expected = parseIpv4(expectedIp);
        if (expected == null) {
            throw new IllegalArgumentException("bad_expected_local_ip");
        }
        if (!isPrivateOrLinkLocal(expected)) {
            throw new IllegalArgumentException("expected_local_ip_not_local");
        }
        if (!isUsableHost(expected, prefix)) {
            throw new IllegalArgumentException("expected_local_ip_not_usable_host");
        }
        String peerIp = map.get("peer_ip");
        byte[] peer = parseIpv4(peerIp);
        if (peer == null) {
            throw new IllegalArgumentException("bad_peer_ip");
        }
        if (!isPrivateOrLinkLocal(peer)) {
            throw new IllegalArgumentException("peer_ip_not_local");
        }
        if (Arrays.equals(peer, expected)) {
            throw new IllegalArgumentException("peer_ip_equals_local");
        }
        if (!sameSubnet(peer, expected, prefix)) {
            throw new IllegalArgumentException("peer_ip_outside_subnet");
        }
        if (!isUsableHost(peer, prefix)) {
            throw new IllegalArgumentException("peer_ip_not_usable_host");
        }

        int port = intInRange(map.get("peer_port"), MIN_PEER_PORT, MAX_PEER_PORT, "bad_peer_port");
        String pin = hex64(map.get("peer_fingerprint"), "bad_peer_fingerprint");
        String fixtureFile = map.get("fixture_file");
        if (!fixtureFile.matches(FIXTURE_NAME_PATTERN)) {
            throw new IllegalArgumentException("bad_fixture_file");
        }
        long fixtureBytes = longInRange(map.get("fixture_bytes"), 1L, MAX_FIXTURE_BYTES,
                "bad_fixture_bytes");
        String fixtureSha = map.containsKey("fixture_sha256")
                ? hex64(map.get("fixture_sha256"), "bad_fixture_sha256")
                : null;

        return new LockExperimentConfig(experiment, policy, duration, sampleInterval, expectedIp,
                peerIp, port, prefix, pin, fixtureFile, fixtureBytes, fixtureSha);
    }

    private static Map<String, String> parseStrictMap(String text) {
        if (text == null) {
            throw new IllegalArgumentException("config_empty");
        }
        if (text.getBytes(StandardCharsets.UTF_8).length > MAX_CONFIG_BYTES) {
            throw new IllegalArgumentException("config_too_large");
        }
        Map<String, String> map = new LinkedHashMap<>();
        String[] rawLines = text.split("\n", -1);
        if (rawLines.length > MAX_LINES + 1) {
            throw new IllegalArgumentException("config_too_many_lines");
        }
        int lineNumber = 0;
        for (String raw : rawLines) {
            lineNumber++;
            String line = raw.endsWith("\r") ? raw.substring(0, raw.length() - 1) : raw;
            if (line.indexOf('\r') >= 0) {
                throw new IllegalArgumentException("bad_line:" + lineNumber);
            }
            if (line.length() > MAX_LINE_CHARS) {
                throw new IllegalArgumentException("line_too_long:" + lineNumber);
            }
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            int equals = line.indexOf('=');
            if (equals <= 0) {
                throw new IllegalArgumentException("bad_line:" + lineNumber);
            }
            String key = line.substring(0, equals);
            String value = line.substring(equals + 1);
            if (!key.matches("[a-z][a-z0-9_]{0,31}")) {
                throw new IllegalArgumentException("bad_key_line:" + lineNumber);
            }
            if (!value.matches("[A-Za-z0-9._-]{1,128}")) {
                throw new IllegalArgumentException("bad_value_line:" + lineNumber);
            }
            if (!ALLOWED_KEYS.contains(key)) {
                throw new IllegalArgumentException("unknown_key:" + key);
            }
            if (map.put(key, value) != null) {
                throw new IllegalArgumentException("duplicate_key:" + key);
            }
        }
        if (map.isEmpty()) {
            throw new IllegalArgumentException("config_empty");
        }
        return map;
    }

    private static int intInRange(String value, int min, int max, String code) {
        int parsed;
        try {
            parsed = Integer.parseInt(value);
        } catch (NumberFormatException error) {
            throw new IllegalArgumentException(code);
        }
        if (parsed < min || parsed > max) {
            throw new IllegalArgumentException(code);
        }
        return parsed;
    }

    private static long longInRange(String value, long min, long max, String code) {
        long parsed;
        try {
            parsed = Long.parseLong(value);
        } catch (NumberFormatException error) {
            throw new IllegalArgumentException(code);
        }
        if (parsed < min || parsed > max) {
            throw new IllegalArgumentException(code);
        }
        return parsed;
    }

    private static String hex64(String value, String code) {
        if (value == null || value.length() != 64) {
            throw new IllegalArgumentException(code);
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.digit(value.charAt(i), 16) < 0) {
                throw new IllegalArgumentException(code);
            }
        }
        return value.toLowerCase(Locale.US);
    }

    /** Strict dotted-decimal IPv4 (no hostnames, no leading zeros). */
    static byte[] parseIpv4(String value) {
        if (value == null) {
            return null;
        }
        String[] parts = value.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.length() > 3) {
                return null;
            }
            for (int j = 0; j < part.length(); j++) {
                char c = part.charAt(j);
                if (c < '0' || c > '9') {
                    return null;
                }
            }
            if (part.length() > 1 && part.charAt(0) == '0') {
                return null;
            }
            int octet = Integer.parseInt(part);
            if (octet > 255) {
                return null;
            }
            out[i] = (byte) octet;
        }
        return out;
    }

    static String formatIpv4(byte[] address) {
        if (address == null || address.length != 4) {
            return null;
        }
        return (address[0] & 0xff) + "." + (address[1] & 0xff) + "."
                + (address[2] & 0xff) + "." + (address[3] & 0xff);
    }

    /** RFC 1918 private or IPv4 link-local; loopback, multicast and public ranges are refused. */
    static boolean isPrivateOrLinkLocal(byte[] address) {
        int a = address[0] & 0xff;
        int b = address[1] & 0xff;
        return a == 10
                || (a == 172 && b >= 16 && b <= 31)
                || (a == 192 && b == 168)
                || (a == 169 && b == 254);
    }

    static boolean sameSubnet(byte[] first, byte[] second, int prefix) {
        int mask = -1 << (32 - prefix);
        return (toInt(first) & mask) == (toInt(second) & mask);
    }

    static boolean isUsableHost(byte[] address, int prefix) {
        int mask = -1 << (32 - prefix);
        int value = toInt(address);
        int network = value & mask;
        int broadcast = network | ~mask;
        return value != network && value != broadcast;
    }

    private static int toInt(byte[] address) {
        return ((address[0] & 0xff) << 24) | ((address[1] & 0xff) << 16)
                | ((address[2] & 0xff) << 8) | (address[3] & 0xff);
    }
}
