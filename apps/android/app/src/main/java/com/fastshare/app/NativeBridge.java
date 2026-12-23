package com.fastshare.app;

/**
 * JNI bridge into the shared Rust FTX engine.
 *
 * <p>Every method is blocking and must be called off the UI thread except
 * {@link #identity(String)}, {@link #progress()}, and {@link #preparation()},
 * which are cheap. Results are plain text: a first line of {@code OK} or
 * {@code ERR}, followed by one detail line per item.
 */
public final class NativeBridge {
    static {
        System.loadLibrary("ftx_jni");
    }

    interface DocumentOpener {
        /** Returns a newly detached descriptor owned exclusively by the caller. */
        int detachReadFd(int index) throws java.io.IOException;
    }

    private NativeBridge() {
    }

    /** Confirmation callback for {@link #joinInvitation} and {@link #hostInvitation}; called on the calling worker thread. */
    public interface PairConfirmation {
        /** Return true to accept the 10-character pairing SAS, false to abort. */
        boolean confirm(String sas);
    }

    /** Invitation display callback for {@link #hostInvitation}; called on the calling worker thread. */
    public interface InvitationReady {
        /** Show the bounded {@code ftx://pair} QR invitation URI. */
        void show(String uri);
    }

    /**
     * Offer approval callback for {@link #receiveApproved} and
     * {@link #receiveOffline}; invoked on the
     * calling worker thread after the offer is validated and before any file
     * is accepted. Return true to accept the transfer, false to decline.
     */
    public interface OfferConfirmation {
        boolean confirm(String firstName, long count, long totalBytes);

        /**
         * Called on the receiver worker thread once after the first of two
         * explicitly opted-in Direct files is saved with its mandatory signed
         * receipt, before the same TLS stream waits for the second file.
         * Implementations must synchronously reset progress and offer/approval
         * state for a fresh independent approval and return true only when that
         * state is ready. Returning false fails closed and leaves the first
         * verified file saved with explicit partial completion.
         */
        default boolean firstTransferComplete(String proofFileName) {
            return false;
        }
    }

    /** Generate the local identity if needed and return its SPKI fingerprint (hex). */
    public static native String identity(String identityDir);
    // Read on the transfer worker only: state belongs to this JNI thread.
    static native String authenticatedPin();
    static native String authenticatedAddress();
    static native void beginDirectTransfer(boolean osBuffers, boolean timing);
    /**
     * Arm or clear the receiver worker thread's separate single-use Direct
     * two-file opt-in. It is consumed only by {@link #receiveOffline} when
     * pinned offer consent for one sender is present; all other transfers and
     * the one-file default ignore it. Call with false in a finally block.
     */
    static native void beginDirectTwoFiles(boolean enabled);
    static native String endDirectTiming();
    static native String signedReceipt();

    /**
     * Poll byte progress of the current regular FTX send or receive.
     *
     * @return a two-element array {@code [done, total]}, or {@code [0, 0]} when
     *         no transfer progress is available. Never blocks on I/O.
     */
    public static native long[] progress();

    /**
     * Poll connection and sender pre-hash preparation state for the current
     * regular FTX send or receive.
     *
     * @return a three-element array {@code [authenticated, hashedBytes,
     *         totalBytes]}, where {@code authenticated} is 1 immediately after
     *         a successful pinned TLS connect/accept and 0 otherwise. While the
     *         sender hashes files before transfer, {@code hashedBytes} advances
     *         toward {@code totalBytes}. Returns {@code [0, 0, 0]} when no
     *         preparation state is available. Never blocks on I/O.
     */
    public static native long[] preparation();

    /** Send files to {@code host:port} over TLS 1.3 with the pinned peer fingerprint. */
    public static String send(
            String host,
            int port,
            String peerFingerprint,
            String identityDir,
            String journal,
            String[] files) {
        return sendSelection(host, port, peerFingerprint, identityDir, journal, files, null);
    }

    static native String sendSelection(
            String host,
            int port,
            String peerFingerprint,
            String identityDir,
            String journal,
            String[] files, DocumentOpener documents);

    /** Accept one sender on {@code port}, writing files under {@code outDir}. */
    public static native String receive(
            int port,
            String outDir,
            String identityDir,
            String journal,
            String peerFingerprint);

    /**
     * USB-mode receiver: identical to {@link #receive} (same TLS pin check and
     * {@link #stopReceiver()} semantics), but binds only to {@code 127.0.0.1}.
     * Wildcard binding is not possible in this mode.
     */
    public static native String receiveUsb(
            int port,
            String outDir,
            String identityDir,
            String journal,
            String peerFingerprint);

    /**
     * Authenticated receive with explicit offer approval.
     *
     * <p>Uses the same pinned TLS receive, receiver stop flag and progress as
     * {@link #receive}/{@link #receiveUsb}. When {@code usb} is true the
     * listener binds only to {@code 127.0.0.1}; otherwise it binds the LAN
     * wildcard like {@link #receive}. {@code callback.confirm(firstName, count,
     * totalBytes)} is invoked once after offer validation and before any file
     * is accepted. A null callback, callback exception, decline, or
     * cancellation aborts the transfer with no files accepted.
     */
    public static native String receiveApproved(
            int port,
            String outDir,
            String identityDir,
            String journal,
            String peerFingerprint,
            boolean usb,
            OfferConfirmation callback);

    /**
     * Join an inviter from a bounded {@code ftx://pair} invitation over pinned
     * TLS 1.3. Only numeric private LAN IPv4 or loopback hosts are accepted.
     *
     * <p>{@code callback.confirm(sas)} is invoked synchronously on the calling
     * worker thread and must block until the user accepts or declines.
     *
     * @return {@code "OK\n" + <64 lowercase hex peer SPKI> + "\n" + <host>} on
     *         success, or {@code "ERR\n" + <fixed safe error text>} otherwise.
     *         Persist trust only after an {@code OK} result.
     */
    public static native String joinInvitation(
            String uri,
            String identityDir,
            String deviceName,
            PairConfirmation callback);

    /**
     * Host a QR pairing invitation on the local private Wi-Fi address.
     *
     * <p>{@code localIp} must be a strict numeric RFC1918 IPv4 host address and
     * {@code prefix} a value in 8..30; the listener binds only that concrete
     * address (never a wildcard), rejects non-private, off-subnet, network,
     * broadcast, self, and loopback guests, and requires a valid same-subnet
     * guest before pairing TLS. Desktop JVM test hosts additionally allow
     * {@code 127.0.0.1} with prefix 8 only. {@code timeoutSeconds} is a hard
     * deadline (1..300) covering the bounded accept loop, TLS handshake and
     * pairing I/O.
     *
     * <p>{@code ready.show(uri)} is invoked once on the calling worker thread
     * before waiting for the guest. {@code confirmation.confirm(sas)} is
     * invoked on the calling worker thread for mutual SAS approval.
     * {@link #cancelHostInvitation()} can be called from another thread to
     * cancel this invitation only. Display names must be non-empty single-line
     * text up to 128 bytes without control characters.
     *
     * @return {@code "OK\n" + <64 lowercase hex peer pin> + "\n" + <numeric
     *         remote IP> + "\n" + <single-line authenticated peer display name>}
     *         only after mutual confirmation, or {@code "ERR\n" + <fixed
     *         nonsecret error>}. Persist trust only after an {@code OK} result.
     */
    public static native String hostInvitation(
            String localIp,
            int prefix,
            String identityDir,
            String displayName,
            int timeoutSeconds,
            InvitationReady ready,
            PairConfirmation confirmation);

    /** Cancel a running {@link #hostInvitation} accept loop, TLS handshake, or pairing I/O. */
    public static native void cancelHostInvitation();

    /**
     * Join an inviter over an explicit offline hotspot subnet.
     *
     * <p>{@code localIp} and {@code prefixLength} (8..30) define a strict
     * numeric RFC1918 local subnet. The parsed {@code ftx://pair} invitation
     * host must be a same-subnet RFC1918 host (never loopback, self, network,
     * broadcast or off-subnet). The TCP client binds {@code localIp} explicitly
     * as its source, connects only to the numeric invitation host with the same
     * bounded pairing timeout, verifies local and peer endpoints before TLS,
     * and registers the socket in the offline scope until pairing finishes.
     * {@link #stopOffline()} cancels it and stopped joins fail closed.
     *
     * @return the same format as {@link #joinInvitation}: {@code "OK\n" + <64
     *         lowercase hex peer SPKI> + "\n" + <host>} or {@code "ERR\n" +
     *         <fixed safe error text>}.
     */
    public static native String joinInvitationOffline(
            String localIp,
            int prefixLength,
            String uri,
            String identityDir,
            String deviceName,
            PairConfirmation callback);

    /**
     * Offline-only send for an explicit Android hotspot.
     *
     * <p>Both {@code localIp} and {@code host} must be strict numeric RFC1918
     * IPv4 addresses in the same subnet defined by {@code prefixLength}
     * (8..30); network, broadcast, unspecified, self, invalid-prefix,
     * off-subnet and non-numeric values are rejected. The client binds its
     * exact source address to {@code localIp} via socket2 and connects only to
     * {@code host:port}; there is no DNS, address fallback, route change or
     * VPN exemption. Uses the same pinned mutual TLS, progress, preparation,
     * handshake/idle timeouts and journal as {@link #send}.
     */
    public static String sendOffline(
            String localIp,
            int prefixLength,
            String host,
            int port,
            String peerFingerprint,
            String identityDir,
            String journal,
            String[] files) {
        return sendOfflineSelection(localIp, prefixLength, host, port, peerFingerprint, identityDir, journal, files, null);
    }

    static native String sendOfflineSelection(
            String localIp,
            int prefixLength,
            String host,
            int port,
            String peerFingerprint,
            String identityDir,
            String journal,
            String[] files, DocumentOpener documents);

    /**
     * Offline-only receive for an explicit Android hotspot, with mandatory
     * offer approval.
     *
     * <p>Validates {@code localIp}/{@code prefixLength} as strict numeric
     * RFC1918 same-subnet IPv4, listens explicitly on {@code localIp:port}
     * only, and verifies accepted local and peer endpoints are same-subnet
     * RFC1918 non-network/non-broadcast/non-self addresses. Uses the same
     * pinned mutual TLS, progress, timeouts, journal and
     * {@link OfferConfirmation} fail-closed semantics as
     * {@link #receiveApproved}.
     */
    public static native String receiveOffline(
            String localIp,
            int prefixLength,
            int port,
            String outDir,
            String identityDir,
            String journal,
            String peerFingerprint,
            OfferConfirmation callback);

    /** Cancel the active offline send/receive socket and receive loop only. */
    public static native void stopOffline();

    /**
     * Execute one bounded diagnostic direct-file command in the shared Rust
     * engine. Commands and replies are space-separated ASCII with lowercase
     * hex for binary fields. This call is blocking and must run off the UI
     * thread; the Java side owns approval, guards, paths and verification.
     */
    public static native String directCommand(String command);

    /** Run one Experiment A/B/C receiver (raw, tls, journal, or full). */
    public static native String bench(
            String mode,
            int port,
            String outDir,
            String identityDir,
            String journal,
            String peerFingerprint);

    /** Ask a running {@link #receive}, {@link #receiveUsb}, or {@link #bench} call to stop before the next accept. */
    public static native void stopReceiver();
}
