package com.fastshare.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline rules for the bounded pre-TLS listener startup retry in Direct send. */
public class DirectSendPolicyTest {
    private static final String REFUSED =
            "ERR\ncannot connect offline to 192.168.49.20:45000: Connection refused (os error 10061)";
    private static final String TIMED_OUT =
            "ERR\ncannot connect offline to 192.168.49.20:45000: connection timed out";
    private static final String OK =
            "OK\nreceipt X25519MLKEM768 " + "ab".repeat(32) + " " + "cd".repeat(32) + "\nfile -> file (1 bytes, saved)\n";

    @Test public void successRequiresOkFirstLine() {
        assertTrue(DirectSendPolicy.isSuccess(OK));
        assertTrue(DirectSendPolicy.isSuccess("OK"));
        assertTrue(DirectSendPolicy.isSuccess("OK\nfile -> file (1 bytes, saved)"));
        assertFalse(DirectSendPolicy.isSuccess(REFUSED));
        assertFalse(DirectSendPolicy.isSuccess("ERR\nOK"));
        assertFalse(DirectSendPolicy.isSuccess(""));
        assertFalse(DirectSendPolicy.isSuccess(null));
    }

    @Test public void onlyTheNativeConnectFailureIsRetrySafeBeforeTls() {
        assertTrue(DirectSendPolicy.isPreTlsConnectFailure(REFUSED));
        assertTrue(DirectSendPolicy.isPreTlsConnectFailure(TIMED_OUT));
        // Everything that could happen after TCP connect/TLS/offer is never retry-safe.
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure("ERR\nTLS connect: certificate pin mismatch"));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure("ERR\nTLS connect: unexpected eof"));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure("ERR\nbinding offline source 192.168.49.1: Address already in use"));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure("ERR\ncreating offline socket: permission denied"));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure("ERR\ninvalid offline local address"));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure("ERR\noffline transfer stopped"));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure("ERR\nreceiver rejected the file"));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure("ERR\nsend error: stream closed"));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure("ERR\nreceipt failed"));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure(OK));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure("OK\ncannot connect offline to x:1: y"));
        assertFalse(DirectSendPolicy.isPreTlsConnectFailure(null));
    }

    @Test public void retryRequiresCleanPreTlsStateHealthySenderAndUnexpiredBudget() {
        long now = 1000L;
        long deadline = now + DirectSendPolicy.LISTENER_STARTUP_BUDGET_MS;
        assertTrue(DirectSendPolicy.shouldRetryConnect(REFUSED, false, 0L, 0L, false, now, deadline));
        assertTrue(DirectSendPolicy.shouldRetryConnect(TIMED_OUT, false, 0L, 0L, false, deadline - 1L, deadline));
        // Bounded budget: at/after the deadline never retries.
        assertFalse(DirectSendPolicy.shouldRetryConnect(REFUSED, false, 0L, 0L, false, deadline, deadline));
        assertFalse(DirectSendPolicy.shouldRetryConnect(REFUSED, false, 0L, 0L, false, deadline + 1L, deadline));
        // No retry after TLS authenticated, hashing/preparation began, or any payload progress.
        assertFalse(DirectSendPolicy.shouldRetryConnect(REFUSED, true, 0L, 0L, false, now, deadline));
        assertFalse(DirectSendPolicy.shouldRetryConnect(REFUSED, false, 1L, 0L, false, now, deadline));
        assertFalse(DirectSendPolicy.shouldRetryConnect(REFUSED, false, 0L, 1L, false, now, deadline));
        // Never retry a stopped sender or any non-connect failure.
        assertFalse(DirectSendPolicy.shouldRetryConnect(REFUSED, false, 0L, 0L, true, now, deadline));
        assertFalse(DirectSendPolicy.shouldRetryConnect("ERR\nTLS connect: handshake failed", false, 0L, 0L, false, now, deadline));
        assertFalse(DirectSendPolicy.shouldRetryConnect("ERR\noffline transfer stopped", false, 0L, 0L, false, now, deadline));
        assertFalse(DirectSendPolicy.shouldRetryConnect(null, false, 0L, 0L, false, now, deadline));
        assertFalse(DirectSendPolicy.shouldRetryConnect(OK, false, 0L, 0L, false, now, deadline));
    }

    @Test public void listenerStartupBudgetAndDelayStayShortAndBounded() {
        assertTrue(DirectSendPolicy.LISTENER_STARTUP_BUDGET_MS > 0L);
        assertTrue(DirectSendPolicy.LISTENER_STARTUP_BUDGET_MS <= 30000L);
        assertTrue(DirectSendPolicy.RETRY_DELAY_MS > 0L);
        assertTrue(DirectSendPolicy.RETRY_DELAY_MS <= 1000L);
    }
}
