package com.fastshare.app;

/**
 * Pure rules for the regular app's native Wi-Fi Direct send path.
 *
 * <p>Android hosts the P2P group and connects to the joined Windows PC's
 * pinned offline TLS receiver on port 45000. The PC may still be starting its
 * TCP listener just after it joined and sent its UDP readiness hint, so a TCP
 * connect failure before any TLS/authentication or transfer progress may be
 * retried for a short bounded time. Retrying stops immediately once the
 * native engine reports authentication, any preparation or payload progress,
 * a stop request, or a failure that is not a pre-TLS connect failure. There
 * is never a retry after TLS started, after an offer was sent, or after an
 * approval/transfer began, and never any fallback to LAN or USB.
 */
final class DirectSendPolicy {
    /** Bounded wait for the Windows receiver's listener after the peer is verified. */
    static final long LISTENER_STARTUP_BUDGET_MS = 20000L;
    /** Delay between bounded pre-TLS connect attempts. */
    static final long RETRY_DELAY_MS = 250L;
    private static final String CONNECT_FAILURE_PREFIX = "cannot connect offline to ";

    private DirectSendPolicy() {
    }

    static boolean isSuccess(String result) {
        if (result == null) return false;
        String[] lines = result.split("\n", -1);
        return lines.length > 0 && "OK".equals(lines[0].trim());
    }

    private static String errorDetail(String result) {
        if (result == null) return "";
        String[] lines = result.split("\n", -1);
        if (lines.length == 0 || !"ERR".equals(lines[0].trim())) return "";
        StringBuilder detail = new StringBuilder();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i] == null ? "" : lines[i].trim();
            if (line.isEmpty()) continue;
            if (detail.length() > 0) detail.append(" | ");
            detail.append(line);
        }
        return detail.toString();
    }

    /**
     * True only for the native sender's TCP connect failure, emitted before
     * any TLS handshake, manifest or offer exists. Bind/create failures,
     * TLS errors, stop requests and transfer errors never match.
     */
    static boolean isPreTlsConnectFailure(String result) {
        return errorDetail(result).startsWith(CONNECT_FAILURE_PREFIX);
    }

    /**
     * Retry only a pre-TLS connect failure while nothing authenticated, hashed
     * or transferred yet, the sender is not stopped and the bounded budget
     * has not elapsed. Any other native result or state fails closed at once.
     */
    static boolean shouldRetryConnect(String result, boolean authenticated, long progressBytes,
            long preparedBytes, boolean stopped, long nowMs, long deadlineMs) {
        if (stopped || nowMs >= deadlineMs) return false;
        if (authenticated || progressBytes > 0L || preparedBytes > 0L) return false;
        return isPreTlsConnectFailure(result);
    }
}
