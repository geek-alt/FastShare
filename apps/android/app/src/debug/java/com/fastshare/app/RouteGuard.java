package com.fastshare.app;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;

/**
 * Route guard for the debug lock experiment.
 *
 * <p>Uses an ordinary, unbound-to-network {@link DatagramSocket}: connecting it
 * to the approved numeric peer lets the OS pick the source address from the
 * app's current default route. No packet is sent and no VPN, network or
 * process binding is touched. If the OS-selected source does not equal the
 * expected local IP, the experiment refuses to start.
 */
final class RouteGuard {
    static final String METHOD = "DatagramSocket_connect_local_source";

    static final class Result {
        final boolean ok;
        final String status;
        final String expectedLocalIp;
        final String peerIp;
        final int peerPort;
        final String selectedLocalIp;
        final String error;

        Result(boolean ok, String status, String expectedLocalIp, String peerIp, int peerPort,
                String selectedLocalIp, String error) {
            this.ok = ok;
            this.status = status;
            this.expectedLocalIp = expectedLocalIp;
            this.peerIp = peerIp;
            this.peerPort = peerPort;
            this.selectedLocalIp = selectedLocalIp;
            this.error = error;
        }
    }

    private RouteGuard() {
    }

    static Result check(LockExperimentConfig config) {
        return check(config.peerIp, config.peerPort, config.expectedLocalIp);
    }

    /** Package-visible for JVM tests; inputs are numeric IPv4 literals only. */
    static Result check(String peerIp, int peerPort, String expectedLocalIp) {
        byte[] peer = LockExperimentConfig.parseIpv4(peerIp);
        byte[] expected = LockExperimentConfig.parseIpv4(expectedLocalIp);
        if (peer == null || expected == null || peerPort < 1 || peerPort > 65535) {
            return new Result(false, "invalid_input", expectedLocalIp, peerIp, peerPort, null, null);
        }
        try (DatagramSocket socket = new DatagramSocket()) {
            // InetAddress.getByAddress never performs a DNS lookup.
            socket.connect(new InetSocketAddress(InetAddress.getByAddress(peer), peerPort));
            InetAddress local = socket.getLocalAddress();
            byte[] actual = local == null ? null : local.getAddress();
            String selected = actual != null && actual.length == 4
                    ? LockExperimentConfig.formatIpv4(actual) : null;
            boolean match = actual != null && Arrays.equals(expected, actual);
            return new Result(match, match ? "ok" : "mismatch", expectedLocalIp, peerIp,
                    peerPort, selected, null);
        } catch (IOException | RuntimeException error) {
            return new Result(false, "error", expectedLocalIp, peerIp, peerPort, null,
                    error.getClass().getSimpleName());
        }
    }
}
