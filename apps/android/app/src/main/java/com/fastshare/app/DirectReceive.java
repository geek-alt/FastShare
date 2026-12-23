package com.fastshare.app;

import android.annotation.SuppressLint;
import android.content.Context;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.MacAddress;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.TrafficStats;
import android.net.wifi.p2p.WifiP2pDevice;
import android.net.wifi.p2p.WifiP2pDeviceList;
import android.net.wifi.p2p.WifiP2pGroup;
import android.net.wifi.p2p.WifiP2pConfig;
import android.net.wifi.p2p.WifiP2pInfo;
import android.net.wifi.p2p.WifiP2pManager;
import android.os.Build;
import android.os.HandlerThread;
import android.os.SystemClock;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Single user-approved Wi-Fi Direct session for a regular receive or send worker.
 * Simple mode (regular app Direct): the phone is always group owner, with no
 * diagnostic options; simpleOwner receives one normal manifest, simpleSender
 * sends to the joined saved Windows PC using the API 35 client IP or, only in
 * send mode, the PC's untrusted UDP readiness endpoint hint. Diagnostic client
 * mode: the phone joins one explicitly user-selected Windows group owner. No
 * hotspot, route change, saved P2P identity or forced network binding is used.
 */
@SuppressLint("MissingPermission")
final class DirectReceive implements AutoCloseable {
    static final int PORT = 45000;
    /** Same numeric port as Windows DirectSend.Port; the TCP listener and UDP hint port match. */
    static final int READINESS_HINT_PORT = PORT;
    /** Exact ASCII bytes Windows repeats to the Android group owner after its TCP listener is bound. */
    static final byte[] READINESS_HINT =
            "FTX-DIRECT-READY/1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    /** Bounded wait for the joined Windows client's verified address before an Android Direct send. */
    static final long SEND_PEER_TIMEOUT_MS = 60000L;
    /** Normal simple mode accepts one manifest up to the native engine's manifest entry limit. */
    static final int MAX_SIMPLE_MANIFEST_FILES = 10000;
    static final long FILE_LIMIT = 100_000_000_000L;
    static final int CLIENT_GROUP_NONE = 0;
    static final int CLIENT_GROUP_LEAVE = 1;
    static final int CLIENT_GROUP_REFUSE = 2;
    // Windows needs ~18 s to enumerate and show the phone picker before its
    // group-owner advertising starts, so the Windows client chooser stays open
    // long enough for that dialog to be confirmed first.
    private static final long PEER_SELECTION_WINDOW_MS = 60000L;
    // A Windows Wi-Fi Direct GO can surface the incoming request tens of
    // seconds after the join is accepted; keep waiting while setup is alive.
    private static final long CLIENT_JOIN_TIMEOUT_MS = 90000L;
    private static final long PEER_POLL_MS = 500L;
    // A Windows peer record may initially be cached without its group-owner
    // flag. Wait for the current record to advertise isGroupOwner()==true
    // before connect(), so Android is not invited to revive its old owner group.
    static final long OWNER_ADVERTISE_TIMEOUT_MS = 20000L;
    // Diagnostic Android-owner diagnostic target frequency; change here only.
    static final int DIAGNOSTIC_OWNER_FREQUENCY_MHZ = 5745;
    static final String ROLE_REVERSAL_REASON =
            "This phone became the group owner instead of joining the selected Windows PC. No file received.";
    static final String CLEANUP_UNVERIFIED_REASON =
            "Group cleanup unverified. Check Wi-Fi Direct settings.";

    /** UI bridge for the diagnostic Windows group-owner join. It never selects a peer itself. */
    interface OwnerChooser {
        void onStatus(String message);
        void onPeers(List<DirectPeer> peers);
        /** Canonical P2P address explicitly confirmed by the user, or null while undecided. */
        String selectedOwner();
        boolean cancelled();
        void close();
    }

    static final class DirectPeer {
        final String name;
        final String address;
        final String status;
        // Current WifiP2pDevice.isGroupOwner() record, kept out of the visible
        // chooser label so existing automation labels stay unchanged.
        final boolean groupOwner;
        final String label;

        DirectPeer(String name, String address, String status, boolean groupOwner) {
            this.name = name;
            this.address = address;
            this.status = status;
            this.groupOwner = groupOwner;
            this.label = name + "  ·  " + address + "  —  " + status;
        }
    }

    private final Context app;
    private final AtomicBoolean stopped = new AtomicBoolean();
    private final HandlerThread callbacks = new HandlerThread("FastShare-P2P");
    private WifiP2pManager manager;
    private WifiP2pManager.Channel channel;
    private ConnectivityManager connectivity;
    private Network original, station;
    private String defaultPath, wifiPath, groupKey;
    private long mobileRx, mobileTx, started;
    private volatile long extraRx, extraTx;
    static boolean countersValid(long initial, long current) {
        return initial >= 0 && current >= initial;
    }

    String mobileWarning() {
        return extraRx == 0 && extraTx == 0 ? null
                : "Phone-wide mobile activity: " + extraRx + " bytes received, " + extraTx + " sent.";
    }
    private boolean created;
    private volatile boolean closing;
    private volatile String failure;
    private volatile long lastGood;
    private Thread monitor;
    String address;
    int prefix;

    private final boolean fiveOnly;
    private String requestedName;
    int frequency;

    private final boolean sameChannel;
    private final boolean diagnosticOwnerFrequency;
    final boolean timing, osBuffers;
    /** Explicit opt-in: two consecutive independently approved FTX files on one pinned stream. */
    final boolean twoFiles;
    private int requestedFrequency;

    private final boolean joinWindows;
    private final OwnerChooser chooser;
    private String selectedOwner;
    private boolean connectRequested;
    private Boolean loggedWindowsOwner;
    private Boolean loggedLocalOwner;

    /** Simple regular-app Direct mode: phone hosts the group with no diagnostic options. */
    private final boolean simpleMode;
    /** Simple Android Direct SEND: also listens for the untrusted Windows UDP readiness hint. */
    private final boolean sendMode;
    private volatile DatagramSocket hintSocket;
    private volatile String hintPeer;
    private volatile boolean peerFromHint;
    private int memberSamples;

    DirectReceive(Context context) { this(context, false, false, false, false); }

    DirectReceive(Context context, boolean fiveOnly, boolean sameChannel, boolean timing, boolean osBuffers) {
        this(context, fiveOnly, sameChannel, timing, osBuffers, null);
    }

    DirectReceive(Context context, boolean fiveOnly, boolean sameChannel, boolean timing, boolean osBuffers,
            OwnerChooser chooser) {
        this(context, fiveOnly, sameChannel, timing, osBuffers, false, chooser);
    }

    DirectReceive(Context context, boolean fiveOnly, boolean sameChannel, boolean timing, boolean osBuffers,
            boolean diagnosticOwnerFrequency, OwnerChooser chooser) {
        this(context, fiveOnly, sameChannel, timing, osBuffers, diagnosticOwnerFrequency, chooser, false);
    }

    DirectReceive(Context context, boolean fiveOnly, boolean sameChannel, boolean timing, boolean osBuffers,
            boolean diagnosticOwnerFrequency, OwnerChooser chooser, boolean twoFiles) {
        this(context, fiveOnly, sameChannel, timing, osBuffers, diagnosticOwnerFrequency, chooser, twoFiles,
                false, false);
    }

    private DirectReceive(Context context, boolean fiveOnly, boolean sameChannel, boolean timing, boolean osBuffers,
            boolean diagnosticOwnerFrequency, OwnerChooser chooser, boolean twoFiles, boolean sendMode,
            boolean simpleMode) {
        this.osBuffers = !timing || osBuffers;
        this.joinWindows = chooser != null;
        this.simpleMode = simpleMode && !this.joinWindows;
        this.sendMode = sendMode && this.simpleMode;
        this.sameChannel = !this.joinWindows && !this.simpleMode && fiveOnly && sameChannel;
        this.diagnosticOwnerFrequency = !this.simpleMode && diagnosticOwnerSelected(
                fiveOnly, this.sameChannel, this.joinWindows, diagnosticOwnerFrequency);
        this.timing = timing;
        this.twoFiles = !this.simpleMode && twoFiles;
        app = context.getApplicationContext();
        this.fiveOnly = !this.simpleMode && fiveOnly;
        this.chooser = chooser;
    }

    /** Regular-app Direct receive: phone hosts P2P, accepts one normal manifest with explicit Accept. */
    static DirectReceive simpleOwner(Context context) {
        return new DirectReceive(context, false, false, false, false, false, null, false, false, true);
    }

    /** Regular-app Direct send: phone hosts P2P, waits for one joined Windows PC, then sends. */
    static DirectReceive simpleSender(Context context) {
        return new DirectReceive(context, false, false, false, false, false, null, false, true, true);
    }

    boolean isSimpleMode() { return simpleMode; }
    boolean isSendMode() { return sendMode; }
    boolean peerFromHint() { return peerFromHint; }

    static boolean diagnosticOwnerSelected(boolean fiveOnly, boolean sameChannel,
            boolean joinWindows, boolean diagnostic) {
        return !joinWindows && fiveOnly && !sameChannel && diagnostic;
    }

    static String diagnosticOwnerFrequencyLabel() {
        return "Diagnostic: host Direct at " + DIAGNOSTIC_OWNER_FREQUENCY_MHZ + " MHz";
    }

    static boolean ownerChannelAvailable(java.util.List<Integer> ownerChannels, int frequency) {
        return ownerChannels != null && frequency > 0 && ownerChannels.contains(frequency);
    }

    static boolean matchesRequestedFrequency(boolean exactRequested, int requestedFrequency, int actualFrequency) {
        return !exactRequested || (requestedFrequency > 0 && requestedFrequency == actualFrequency);
    }

    boolean isWindowsClient() { return joinWindows; }

    static boolean locationModeEnabled(Context context) {
        if (Build.VERSION.SDK_INT < 28) return false;
        try {
            LocationManager location = context.getSystemService(LocationManager.class);
            return location != null && location.isLocationEnabled();
        } catch (RuntimeException unavailable) {
            return false;
        }
    }

    /** Strict six-octet unicast P2P address, normalized to lowercase. Locally administered bits are allowed. */
    static String normalizeP2pAddress(String value) {
        if (value == null) return null;
        String[] parts = value.split(":", -1);
        if (parts.length != 6) return null;
        StringBuilder normalized = new StringBuilder(17);
        boolean allZero = true;
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (part.length() != 2) return null;
            int high = Character.digit(part.charAt(0), 16);
            int low = Character.digit(part.charAt(1), 16);
            if (high < 0 || low < 0) return null;
            int octet = (high << 4) | low;
            if (i == 0 && (octet & 1) != 0) return null; // multicast is never a P2P peer address
            if (octet != 0) allZero = false;
            if (i > 0) normalized.append(':');
            normalized.append(Character.forDigit(high, 16)).append(Character.forDigit(low, 16));
        }
        return allZero ? null : normalized.toString();
    }

    static long parseIpv4(String value) {
        if (value == null) return -1;
        String[] parts = value.split("\\.", -1);
        if (parts.length != 4) return -1;
        long result = 0;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return -1;
            if (part.length() > 1 && part.charAt(0) == '0') return -1;
            int octet = 0;
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') return -1;
                octet = octet * 10 + (c - '0');
            }
            if (octet > 255) return -1;
            result = (result << 8) | octet;
        }
        return result;
    }

    static boolean isPrivateLanV4(long address) {
        if (address < 0 || address > 0xffffffffL) return false;
        long first = (address >>> 24) & 255;
        long second = (address >>> 16) & 255;
        return first == 10 || (first == 172 && second >= 16 && second <= 31)
                || (first == 192 && second == 168);
    }

    /** Mirrors the JNI offline subnet guard for a phone client and the selected Windows owner. */
    static boolean clientPairValid(String localAddress, String ownerAddress, int prefixLength) {
        if (prefixLength < 8 || prefixLength > 30) return false;
        long local = parseIpv4(localAddress);
        long owner = parseIpv4(ownerAddress);
        if (local < 0 || owner < 0 || local == owner) return false;
        if (!isPrivateLanV4(local) || !isPrivateLanV4(owner)) return false;
        long mask = (0xffffffffL << (32 - prefixLength)) & 0xffffffffL;
        long network = local & mask;
        long broadcast = network | (~mask & 0xffffffffL);
        if (local == network || local == broadcast || owner == network || owner == broadcast) return false;
        return (owner & mask) == network;
    }

    /**
     * Exact readiness hint payload and source validation. The hint is untrusted
     * endpoint information only: the payload must be exactly FTX-DIRECT-READY/1
     * and the source must be a valid host on the owner's private same-subnet
     * Direct subnet (never the local, network, broadcast or off-subnet address).
     * It never authenticates or approves anything.
     */
    static boolean validReadinessHint(byte[] data, int offset, int length, String source,
            String localAddress, int prefixLength) {
        if (data == null || offset < 0 || length != READINESS_HINT.length
                || offset + length > data.length) return false;
        for (int i = 0; i < length; i++) {
            if (data[offset + i] != READINESS_HINT[i]) return false;
        }
        if (source == null) return false;
        return clientPairValid(source, localAddress, prefixLength);
    }

    /**
     * Resolves the owner's peer address. The OS-reported client IP always wins
     * when present; the untrusted hint is used only when the OS omits the IP
     * AND one stable joined P2P member is already established. If both exist
     * and disagree, the session fails closed.
     */
    static String resolveOwnerPeerAddress(String osReported, String hint, boolean stableJoinedMember)
            throws IOException {
        if (osReported != null && hint != null && !osReported.equals(hint)) {
            throw new IOException("The joined PC's reported address disagrees with its untrusted Wi-Fi Direct readiness hint. No file sent.");
        }
        if (osReported != null) return osReported;
        return stableJoinedMember ? hint : null;
    }

    static boolean clientGroupMatches(boolean groupFormed, boolean localIsOwner,
            String groupOwnerAddress, String selectedOwnerAddress) {
        String selected = normalizeP2pAddress(selectedOwnerAddress);
        String owner = normalizeP2pAddress(groupOwnerAddress);
        return groupFormed && !localIsOwner && selected != null && selected.equals(owner);
    }

    /** Teardown scope for the joined client. Never authorizes removing an unowned or changed group. */
    static int clientCleanupAction(boolean groupPresent, boolean localIsOwner,
            String groupOwnerAddress, String selectedOwnerAddress, String currentKey, String expectedKey) {
        if (!groupPresent) return CLIENT_GROUP_NONE;
        if (localIsOwner) return CLIENT_GROUP_REFUSE;
        String selected = normalizeP2pAddress(selectedOwnerAddress);
        String owner = normalizeP2pAddress(groupOwnerAddress);
        if (selected == null || !selected.equals(owner)) return CLIENT_GROUP_REFUSE;
        if (expectedKey != null && !expectedKey.equals(currentKey)) return CLIENT_GROUP_REFUSE;
        return CLIENT_GROUP_LEAVE;
    }

    static boolean routeSourceMatches(String localAddress, String sourceAddress) {
        return localAddress != null && localAddress.equals(sourceAddress);
    }

    static boolean authenticatedPeerMatches(String expectedPeer, String authenticatedAddress) {
        return expectedPeer != null && expectedPeer.equals(authenticatedAddress);
    }

    static boolean isFiveGHz(int mhz) { return mhz > 4900 && mhz < 5900; }

    static boolean accepts(long files, long bytes, boolean joined) {
        return joined && files == 1 && bytes > 0 && bytes <= FILE_LIMIT;
    }

    /**
     * Simple-mode Direct receive accepts one normal FTX manifest with one or
     * more files (bounded by the engine's 10,000-entry manifest limit) inside
     * the same 100 GB total limit. This is the ordinary single-manifest path;
     * the advanced two-file reuse option still uses one file per transfer.
     */
    static boolean acceptsManifest(long files, long bytes, boolean joined) {
        return joined && files >= 1 && files <= MAX_SIMPLE_MANIFEST_FILES
                && bytes > 0 && bytes <= FILE_LIMIT;
    }

    private static void require(boolean value, String reason) throws IOException {
        if (!value) throw new IOException(reason);
    }

    private String path(Network network, boolean wifi) throws IOException {
        NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
        LinkProperties link = connectivity.getLinkProperties(network);
        require(caps != null && link != null && link.getInterfaceName() != null
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                && !caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                && (!wifi || (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))), "Wi-Fi or VPN unavailable");
        boolean vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        boolean hasDefault = false;
        VpnRouteCoverage coverage = new VpnRouteCoverage();
        ArrayList<String> routes = new ArrayList<>();
        for (android.net.RouteInfo route : link.getRoutes()) {
            hasDefault |= route.isDefaultRoute();
            if (!vpn && !route.isDefaultRoute()) continue;
            // Keep the entire VPN policy stable, including IPv6 and exceptions.
            routes.add(route.toString());
            android.net.IpPrefix destination = route.getDestination();
            if (vpn && destination.getAddress() instanceof Inet4Address) {
                require(Build.VERSION.SDK_INT >= 33 && route.getType() == android.net.RouteInfo.RTN_UNICAST,
                        "VPN IPv4 route type unavailable or unsupported");
                long base = 0;
                for (byte b : destination.getAddress().getAddress()) base = (base << 8) | (b & 255);
                coverage.add(base, destination.getPrefixLength());
            }
        }
        require(vpn ? coverage.complete() : hasDefault,
                vpn ? "Incomplete VPN internet routes" : "Default Wi-Fi route unavailable");
        Collections.sort(routes);
        return link.getInterfaceName() + ":" + vpn + routes;
    }

    @SuppressWarnings("deprecation")
    private void baseline() throws IOException {
        connectivity = app.getSystemService(ConnectivityManager.class);
        require(connectivity != null, "Network service unavailable");
        original = connectivity.getActiveNetwork();
        require(original != null, "No active internet connection");
        defaultPath = path(original, false);
        for (Network candidate : connectivity.getAllNetworks()) {
            NetworkCapabilities caps = connectivity.getNetworkCapabilities(candidate);
            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                require(station == null, "Ambiguous Wi-Fi connection");
                station = candidate;
            }
        }
        require(station != null, "No validated Wi-Fi connection");
        wifiPath = path(station, true);
        mobileRx = TrafficStats.getMobileRxBytes();
        mobileTx = TrafficStats.getMobileTxBytes();
        require(mobileRx >= 0 && mobileTx >= 0, "Mobile counters unavailable");
    }

    private void guard() throws IOException {
        require(!stopped.get() && !closing, "Wi-Fi Direct stopped");
        require(SystemClock.elapsedRealtime() - started < 3600000L, "Wi-Fi Direct session expired");
        require(original.equals(connectivity.getActiveNetwork()) && defaultPath.equals(path(original, false))
                && wifiPath.equals(path(station, true)), "Wi-Fi or VPN route changed");
        long rx = TrafficStats.getMobileRxBytes(), tx = TrafficStats.getMobileTxBytes();
        require(countersValid(mobileRx + extraRx, rx) && countersValid(mobileTx + extraTx, tx),
                rx < 0 || tx < 0 ? "Mobile counters unavailable" : "Mobile counters moved backwards");
        if (rx - mobileRx != extraRx || tx - mobileTx != extraTx) {
            extraRx = rx - mobileRx;
            extraTx = tx - mobileTx;
            android.util.Log.w("FastShare", mobileWarning());
        }
    }

    private WifiP2pGroup group() throws Exception {
        CompletableFuture<WifiP2pGroup> result = new CompletableFuture<>();
        manager.requestGroupInfo(channel, result::complete);
        return result.get(1500, TimeUnit.MILLISECONDS);
    }

    private WifiP2pInfo info() throws Exception {
        CompletableFuture<WifiP2pInfo> result = new CompletableFuture<>();
        manager.requestConnectionInfo(channel, result::complete);
        return result.get(1500, TimeUnit.MILLISECONDS);
    }

    private static String key(WifiP2pGroup group) {
        return group.getInterface() + ":" + group.getNetworkName();
    }

    static String widthLabel(int code) {
        switch (code) {
            case android.net.wifi.ScanResult.CHANNEL_WIDTH_20MHZ: return "20";
            case android.net.wifi.ScanResult.CHANNEL_WIDTH_40MHZ: return "40";
            case android.net.wifi.ScanResult.CHANNEL_WIDTH_80MHZ: return "80";
            case android.net.wifi.ScanResult.CHANNEL_WIDTH_160MHZ: return "160";
            case android.net.wifi.ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ: return "80+80";
            case android.net.wifi.ScanResult.CHANNEL_WIDTH_320MHZ: return "320";
            default: return "unknown";
        }
    }

    private ArrayList<Integer> ownerChannels;

    private void inspectChannels() {
        if ((!timing && !sameChannel && !diagnosticOwnerFrequency) || Build.VERSION.SDK_INT < 34) return;
        android.net.wifi.WifiManager wifi = app.getSystemService(android.net.wifi.WifiManager.class);
        // WifiManager.getUsableChannels documents 6 = 5 GHz including DFS, 8 = 6 GHz.
        // WifiScanner constants aren't exported in the public SDK.
        for (int band : new int[]{6, 8}) {
            if (!timing && band != 6) continue;
            String name = band == 6 ? "5GHz" : "6GHz";
            try {
                ArrayList<Integer> available = new ArrayList<>();
                for (android.net.wifi.WifiAvailableChannel c : wifi.getUsableChannels(
                        band, android.net.wifi.WifiAvailableChannel.OP_MODE_WIFI_DIRECT_GO))
                    available.add(c.getFrequencyMhz());
                Collections.sort(available);
                if (band == 6) ownerChannels = available;
                if (timing) android.util.Log.i("FastShareTiming", "stationMHz=" + stationFrequency()
                        + " owner" + name + "=" + available);
            } catch (RuntimeException unavailable) {
                if (timing) android.util.Log.i("FastShareTiming", "owner" + name + " unavailable: "
                        + unavailable.getClass().getSimpleName());
            }
        }
    }

    private String lastRadio;
    private void logRadio(android.net.wifi.p2p.WifiP2pDevice client, WifiP2pGroup group) {
        if (!timing || Build.VERSION.SDK_INT < 37) return;
        String snapshot;
        try {
            android.net.wifi.p2p.WifiP2pConnectionInfo info = client.getWifiP2pConnectionInfo();
            snapshot = "directMHz=" + group.getFrequency() + " stationMHz=" + stationFrequency();
            if (info == null) snapshot += " clientInfo=unavailable";
            else snapshot += " standard=" + info.getWifiStandard()
                    + " widthMHz=" + widthLabel(info.getChannelWidth())
                    + " txNss=" + info.getTxNss() + " rxNss=" + info.getRxNss();
        } catch (RuntimeException unavailable) {
            snapshot = "clientInfo unavailable: " + unavailable.getClass().getSimpleName();
        }
        if (!snapshot.equals(lastRadio)) android.util.Log.i("FastShareTiming", snapshot);
        lastRadio = snapshot;
    }

    private int stationFrequency() {
        NetworkCapabilities caps = connectivity.getNetworkCapabilities(station);
        if (Build.VERSION.SDK_INT < 29 || caps == null ||
                !(caps.getTransportInfo() instanceof android.net.wifi.WifiInfo)) return 0;
        return ((android.net.wifi.WifiInfo) caps.getTransportInfo()).getFrequency();
    }

    private void groupAction(boolean create) throws Exception {
        CompletableFuture<Integer> result = new CompletableFuture<>();
        WifiP2pManager.ActionListener callback = new WifiP2pManager.ActionListener() {
            @Override public void onSuccess() { result.complete(-1); }
            @Override public void onFailure(int reason) { result.complete(reason); }
        };
        if (!create) manager.removeGroup(channel, callback);
        else if (!fiveOnly) manager.createGroup(channel, callback);
        else if (Build.VERSION.SDK_INT >= 35) {
            WifiDirectCredentials.Credentials credentials =
                    WifiDirectCredentials.generate(new java.security.SecureRandom());
            requestedName = credentials.networkName;
            WifiP2pConfig.Builder builder = new WifiP2pConfig.Builder()
                    .setNetworkName(requestedName)
                    .setPassphrase(credentials.passphrase)
                    .enablePersistentMode(false);
            if (sameChannel || diagnosticOwnerFrequency) {
                requestedFrequency = sameChannel ? stationFrequency() : DIAGNOSTIC_OWNER_FREQUENCY_MHZ;
                require(isFiveGHz(requestedFrequency), sameChannel
                        ? "Current 5 GHz Wi-Fi channel unavailable"
                        : "Diagnostic frequency must be 5 GHz");
                require(ownerChannelAvailable(ownerChannels, requestedFrequency),
                        "Android cannot host Wi-Fi Direct on " + requestedFrequency + " MHz now. "
                                + (diagnosticOwnerFrequency
                                    ? "Uncheck the diagnostic frequency option to use automatic 5 GHz channel selection."
                                    : "Uncheck the current channel option to try another 5 GHz channel."));
                builder.setGroupOperatingFrequency(requestedFrequency);
            } else builder.setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_5GHZ);
            if (Build.VERSION.SDK_INT >= 36 && manager.isPccModeSupported()) {
                builder.setPccModeConnectionType(WifiP2pConfig.PCC_MODE_CONNECTION_TYPE_LEGACY_OR_R2);
            }
            manager.createGroup(channel, builder.build(), callback);
        } else throw new IOException("5 GHz Direct unavailable");
        int reason = result.get(8, TimeUnit.SECONDS);
        require(reason == -1, "Wi-Fi Direct " + (create ? "creation" + (requestedFrequency > 0 ? " at " + requestedFrequency + " MHz" : "") : "cleanup") + " failed (" + reason + ")");
    }

    void removeEmptyOwnerGroup() throws Exception {
        callbacks.start();
        try {
            manager = app.getSystemService(WifiP2pManager.class);
            require(manager != null, "Wi-Fi Direct unavailable");
            channel = manager.initialize(app, callbacks.getLooper(), null);
            require(channel != null, "Wi-Fi Direct unavailable");
            WifiP2pGroup first = group();
            WifiP2pInfo state = info();
            WifiP2pGroup current = group();
            require(first != null && current != null && state != null && state.groupFormed
                    && state.isGroupOwner && first.isGroupOwner() && current.isGroupOwner()
                    && first.getClientList().isEmpty() && current.getClientList().isEmpty()
                    && key(first).equals(key(current)), "No stable empty owner group to remove");
            groupAction(false);
            for (int i = 0; i < 20 && group() != null; i++) Thread.sleep(100);
            require(group() == null, "Group removal not verified");
        } finally {
            close();
        }
    }
    void open() throws Exception {
        require(Build.VERSION.SDK_INT >= 35, "Wi-Fi Direct requires Android 15 or later");
        started = SystemClock.elapsedRealtime();
        baseline();
        callbacks.start();
        manager = app.getSystemService(WifiP2pManager.class);
        require(manager != null, "Wi-Fi Direct unavailable");
        channel = manager.initialize(app, callbacks.getLooper(), () -> { if (!closing) abort("Wi-Fi Direct channel lost"); });
        require(channel != null, "Wi-Fi Direct unavailable");
        WifiP2pInfo prior = info();
        require(prior != null && !prior.groupFormed && group() == null, "An existing Direct group is active");
        if (joinWindows) {
            guard();
            try {
                openAsWindowsClient();
            } catch (Exception error) {
                chooser.close();
                stopDiscoveryQuietly();
                throw error;
            }
            return;
        }
        inspectChannels();
        guard();
        groupAction(true);
        created = true;
        while (SystemClock.elapsedRealtime() - started < 20000L) {
            guard();
            WifiP2pGroup g = group();
            if (g != null && g.isGroupOwner() && groupKey == null) groupKey = key(g);
            WifiP2pInfo state = info();
            if (g != null && g.isGroupOwner() && state != null && state.groupFormed && state.isGroupOwner
                    && state.groupOwnerAddress instanceof Inet4Address && state.groupOwnerAddress.isSiteLocalAddress()) {
                require(key(g).equals(groupKey), "Direct group changed during startup");
                frequency = Build.VERSION.SDK_INT >= 29 ? g.getFrequency() : 0;
                if (fiveOnly) {
                    require(requestedName.equals(g.getNetworkName()), "Unexpected Wi-Fi Direct group");
                    if (frequency == 0) { Thread.sleep(150); continue; }
                    require(matchesRequestedFrequency(sameChannel || diagnosticOwnerFrequency,
                                    requestedFrequency, frequency),
                            diagnosticOwnerFrequency
                                    ? "Android hosted Wi-Fi Direct at " + frequency
                                        + " MHz instead of the requested " + requestedFrequency + " MHz. No file received."
                                    : "Direct channel mismatch");
                    require(isFiveGHz(frequency), "5 GHz required; received " + frequency + " MHz");
                }
                NetworkInterface nic = NetworkInterface.getByName(g.getInterface());
                if (nic != null && nic.isUp() && !nic.isLoopback()) {
                    for (InterfaceAddress binding : nic.getInterfaceAddresses()) {
                        if (!state.groupOwnerAddress.equals(binding.getAddress())) continue;
                        interfaceIndex = nic.getIndex();
                        require(interfaceIndex > 0, "Invalid Direct interface");
                        prefix = binding.getNetworkPrefixLength();
                        require(prefix >= 8 && prefix <= 30, "Invalid Direct subnet");
                        address = binding.getAddress().getHostAddress();
                        guard();
                        if (sendMode) openReadinessListener();
                        lastGood = SystemClock.elapsedRealtime();
                        monitor = new Thread(this::watch, "FastShare-Direct-watch");
                        monitor.start();
                        return;
                    }
                }
            }
            Thread.sleep(150);
        }
        throw new IOException("No Wi-Fi Direct owner address");
    }

    private void openAsWindowsClient() throws Exception {
        require(chooser != null, "Windows PC chooser unavailable. No file received.");
        chooser.onStatus("Checking original Wi-Fi, VPN and routes before scanning for the Windows PC...");
        guard();
        require(locationModeEnabled(app),
                "Location Mode is off. Wi-Fi Direct discovery needs Location Mode enabled. FastShare will not change it.");
        chooser.onStatus("Looking for the Windows PC advertising Wi-Fi Direct. Start advertising on Windows first, then select that exact PC below.");
        discoverPeersOrFail();

        // Baseline was captured before discovery. Publish an empty list immediately so
        // the picker is visible while the first peer query completes.
        chooser.onPeers(new ArrayList<>());
        List<DirectPeer> lastPeers = new ArrayList<>();
        String lastSignature = peerSignature(lastPeers);
        long deadline = SystemClock.elapsedRealtime() + PEER_SELECTION_WINDOW_MS;
        while (SystemClock.elapsedRealtime() < deadline) {
            guard();
            List<DirectPeer> found = requestPeersOrNull();
            if (found != null) {
                String signature = peerSignature(found);
                if (!signature.equals(lastSignature)) {
                    lastPeers = found;
                    lastSignature = signature;
                    chooser.onPeers(new ArrayList<>(found));
                    chooser.onStatus(found.isEmpty()
                            ? "No Windows PC discovered yet. Start native Wi-Fi Direct group-owner advertising on the PC and keep it on."
                            : "Found " + found.size() + " nearby Wi-Fi Direct peer" + (found.size() == 1 ? "" : "s")
                                + ". Select the exact Windows PC in the dialog; nothing is chosen automatically.");
                }
            }
            String picked = normalizeP2pAddress(chooser.selectedOwner());
            if (picked != null) {
                boolean present = false;
                for (DirectPeer candidate : lastPeers) {
                    if (candidate.address.equals(picked)) { present = true; break; }
                }
                require(present, "The selected Windows PC is no longer in the discovered peer list. No file received.");
                selectedOwner = picked;
                chooser.onStatus("Selected the Windows PC from the list. Confirming it is still nearby...");
                break;
            }
            if (chooser.cancelled() || stopped.get() || closing)
                throw new IOException("Windows PC selection cancelled. No file received.");
            long left = deadline - SystemClock.elapsedRealtime();
            if (left > 0L) Thread.sleep(Math.min(PEER_POLL_MS, left));
        }
        if (selectedOwner == null) {
            chooser.close();
            stopDiscoveryQuietly();
            throw new IOException("No Windows PC selected within 60 seconds. Start advertising on the Windows PC first, then try Receive via Wi-Fi Direct again.");
        }

        // Only the selected exact P2P address may be used; no name, first-peer
        // or saved-address fallback exists. Discovery stays active until connect()
        // is accepted: Android clears the peer list on STOP_DISCOVERY, causing
        // WifiP2pService to drop the connect. A cached Windows record may not yet
        // advertise itself as group owner, so wait for the current record to say so.
        chooser.onStatus("Waiting for the selected Windows PC to advertise itself as Wi-Fi Direct group owner...");
        awaitSelectedOwnerAdvertisement();
        chooser.onStatus("Joining the selected Windows PC as Wi-Fi Direct client. Confirm any system prompt on the phone...");
        joinSelectedOwner();
    }

    private void awaitSelectedOwnerAdvertisement() throws Exception {
        long deadline = SystemClock.elapsedRealtime() + OWNER_ADVERTISE_TIMEOUT_MS;
        while (true) {
            guard();
            requireSelectionActive();
            if (SystemClock.elapsedRealtime() >= deadline) break;
            List<DirectPeer> current = requestPeersOrNull();
            guard();
            requireSelectionActive();
            Boolean ownerFlag = selectedPeerOwnerFlag(current, selectedOwner);
            if (ownerFlag != null) {
                logWindowsOwnerAdvertisement(ownerFlag.booleanValue());
                if (ownerFlag.booleanValue()) return;
            }
            long left = deadline - SystemClock.elapsedRealtime();
            if (left <= 0L) break;
            Thread.sleep(Math.min(PEER_POLL_MS, left));
        }
        throw new IOException(ownerAdvertisementTimeoutMessage());
    }

    private void requireSelectionActive() throws IOException {
        if (chooser.cancelled() || stopped.get() || closing)
            throw new IOException("Windows PC selection cancelled. No file received.");
    }

    /** Current peer record for the exact selected address only; never a name or list-order fallback. */
    static DirectPeer selectedPeer(List<DirectPeer> peers, String selectedAddress) {
        if (peers == null || selectedAddress == null) return null;
        for (DirectPeer candidate : peers) {
            if (candidate != null && selectedAddress.equals(candidate.address)) return candidate;
        }
        return null;
    }

    /** True/false isGroupOwner() only for the selected current record; null when that record is absent. */
    static Boolean selectedPeerOwnerFlag(List<DirectPeer> peers, String selectedAddress) {
        DirectPeer selected = selectedPeer(peers, selectedAddress);
        return selected == null ? null : Boolean.valueOf(selected.groupOwner);
    }

    static boolean selectedPeerAdvertisesOwner(List<DirectPeer> peers, String selectedAddress) {
        return Boolean.TRUE.equals(selectedPeerOwnerFlag(peers, selectedAddress));
    }

    static String ownerAdvertisementTimeoutMessage() {
        return "The selected Windows PC did not advertise itself as the Wi-Fi Direct group owner within 20 seconds. "
                + "On the Windows PC, start or restart native Wi-Fi Direct group-owner advertising "
                + "(not a hotspot or pairing prompt), keep it running, then select that exact PC again. No file received.";
    }

    /** Returns the new boolean role only when it changed from the previously logged one. */
    static Boolean changedRole(Boolean previous, boolean current) {
        return previous != null && previous.booleanValue() == current ? null : Boolean.valueOf(current);
    }

    static String appendFailure(String failure, String message) {
        if (message == null || message.isEmpty()) return failure;
        if (failure == null || failure.isEmpty()) return message;
        if (failure.endsWith(".") || failure.endsWith("?") || failure.endsWith("!"))
            return failure + " " + message;
        return failure + ". " + message;
    }

    private void logWindowsOwnerAdvertisement(boolean groupOwner) {
        Boolean change = changedRole(loggedWindowsOwner, groupOwner);
        if (change == null) return;
        loggedWindowsOwner = change;
        android.util.Log.i("FastShare", "Windows peer isGroupOwner=" + change);
    }

    private void logLocalGroupOwner(boolean groupOwner) {
        Boolean change = changedRole(loggedLocalOwner, groupOwner);
        if (change == null) return;
        loggedLocalOwner = change;
        android.util.Log.i("FastShare", "Phone isGroupOwner=" + change);
    }

    private void discoverPeersOrFail() throws Exception {
        CompletableFuture<Integer> result = new CompletableFuture<>();
        manager.discoverPeers(channel, new WifiP2pManager.ActionListener() {
            @Override public void onSuccess() { result.complete(-1); }
            @Override public void onFailure(int reason) { result.complete(reason); }
        });
        int reason;
        try {
            reason = result.get(5, TimeUnit.SECONDS);
        } catch (TimeoutException timeout) {
            throw new IOException("Wi-Fi Direct discovery did not start. No file received.");
        }
        require(reason == -1, "Wi-Fi Direct peer discovery failed (" + reason
                + "). Check that Wi-Fi Direct and Location Mode are enabled.");
    }

    private void stopDiscoveryQuietly() {
        if (manager == null || channel == null) return;
        try {
            manager.stopPeerDiscovery(channel, new WifiP2pManager.ActionListener() {
                @Override public void onSuccess() { }
                @Override public void onFailure(int reason) { }
            });
        } catch (RuntimeException ignored) { }
    }

    private List<DirectPeer> requestPeersOrNull() throws Exception {
        CompletableFuture<WifiP2pDeviceList> result = new CompletableFuture<>();
        manager.requestPeers(channel, result::complete);
        try {
            return mapPeers(result.get(1500, TimeUnit.MILLISECONDS));
        } catch (TimeoutException unavailable) {
            return null;
        }
    }

    private static List<DirectPeer> mapPeers(WifiP2pDeviceList list) {
        List<DirectPeer> peers = new ArrayList<>();
        if (list == null) return peers;
        java.util.Collection<WifiP2pDevice> devices = list.getDeviceList();
        if (devices == null) return peers;
        for (WifiP2pDevice device : devices) {
            if (device == null) continue;
            String address = normalizeP2pAddress(device.deviceAddress);
            if (address == null) continue;
            peers.add(new DirectPeer(displayPeerName(device.deviceName), address,
                    peerStatusLabel(device.status), device.isGroupOwner()));
        }
        Collections.sort(peers, new Comparator<DirectPeer>() {
            @Override public int compare(DirectPeer left, DirectPeer right) {
                int byAddress = left.address.compareTo(right.address);
                return byAddress != 0 ? byAddress : left.name.compareTo(right.name);
            }
        });
        List<DirectPeer> unique = new ArrayList<>();
        String previous = null;
        for (DirectPeer peer : peers) {
            if (peer.address.equals(previous)) continue;
            unique.add(peer);
            previous = peer.address;
        }
        return unique;
    }

    private static String peerSignature(List<DirectPeer> peers) {
        StringBuilder signature = new StringBuilder();
        for (DirectPeer peer : peers) {
            signature.append(peer.address).append('|').append(peer.name).append('|').append(peer.status).append('\n');
        }
        return signature.toString();
    }

    private static String displayPeerName(String raw) {
        if (raw == null) return "Unnamed Windows PC";
        StringBuilder clean = new StringBuilder();
        for (int i = 0; i < raw.length() && clean.length() < 64; i++) {
            char c = raw.charAt(i);
            if (!Character.isISOControl(c)) clean.append(c);
        }
        String trimmed = clean.toString().trim();
        return trimmed.isEmpty() ? "Unnamed Windows PC" : trimmed;
    }

    private static String peerStatusLabel(int status) {
        switch (status) {
            case WifiP2pDevice.CONNECTED: return "connected";
            case WifiP2pDevice.INVITED: return "invited";
            case WifiP2pDevice.FAILED: return "failed";
            case WifiP2pDevice.AVAILABLE: return "available";
            case WifiP2pDevice.UNAVAILABLE: return "unavailable";
            default: return "status " + status;
        }
    }

    private void joinSelectedOwner() throws Exception {
        if (Build.VERSION.SDK_INT < 35) throw new IOException("Wi-Fi Direct client join requires Android 15 or later");
        require(selectedOwner != null, "Windows PC not selected. No file received.");
        MacAddress peerAddress;
        try {
            peerAddress = MacAddress.fromString(selectedOwner);
        } catch (IllegalArgumentException invalid) {
            throw new IOException("Invalid selected Windows Wi-Fi Direct address. No file received.");
        }
        WifiP2pConfig.Builder builder = new WifiP2pConfig.Builder()
                .setDeviceAddress(peerAddress)
                .enablePersistentMode(false);
        // Joining a group: 5 GHz is only a scan restriction. The Windows GO chooses
        // the channel; this option never claims the router/station channel.
        if (fiveOnly) builder.setGroupOperatingBand(WifiP2pConfig.GROUP_OWNER_BAND_5GHZ);
        if (Build.VERSION.SDK_INT >= 36) {
            // Normal system/peer consent stays in place; never authorize on the peer's behalf.
            builder.setAuthorizeConnectionFromPeerEnabled(false);
            if (manager.isPccModeSupported()) {
                builder.setPccModeConnectionType(WifiP2pConfig.PCC_MODE_CONNECTION_TYPE_LEGACY_OR_R2);
            }
        }
        WifiP2pConfig config = builder.build();
        // Joining the selected Windows group owner as a client: the phone must
        // never negotiate itself into the group-owner role.
        config.groupOwnerIntent = WifiP2pConfig.GROUP_OWNER_INTENT_MIN;
        CompletableFuture<Integer> result = new CompletableFuture<>();
        connectRequested = true;
        manager.connect(channel, config, new WifiP2pManager.ActionListener() {
            @Override public void onSuccess() { result.complete(-1); }
            @Override public void onFailure(int reason) { result.complete(reason); }
        });
        int reason = result.get(8, TimeUnit.SECONDS);
        require(reason == -1, "Wi-Fi Direct join request failed (" + reason + "). No file received.");
        chooser.onStatus("Join request accepted. Waiting for the selected Windows PC to assign the phone's Direct address...");
        awaitJoinedWindowsGroup();
    }

    private void awaitJoinedWindowsGroup() throws Exception {
        long deadline = SystemClock.elapsedRealtime() + CLIENT_JOIN_TIMEOUT_MS;
        while (SystemClock.elapsedRealtime() < deadline) {
            guard();
            WifiP2pGroup g = group();
            WifiP2pInfo state = info();
            boolean localOwner = (g != null && g.isGroupOwner()) || (state != null && state.isGroupOwner);
            logLocalGroupOwner(localOwner);
            if (localOwner) throw roleReversal();
            if (g != null && state != null && state.groupFormed && !state.isGroupOwner) {
                String ownerIp = state.groupOwnerAddress instanceof Inet4Address
                        ? state.groupOwnerAddress.getHostAddress() : null;
                require(ownerIp != null, "Windows Direct group owner IPv4 address unavailable. No file received.");
                require(clientGroupMatches(true, g.isGroupOwner(), deviceAddress(g.getOwner()), selectedOwner),
                        "The joined Wi-Fi Direct group owner is not the selected Windows PC. No file received.");
                String currentKey = key(g);
                if (groupKey == null) groupKey = currentKey; // remembered for scoped cleanup even if later checks fail
                require(groupKey.equals(currentKey), "Direct group changed during setup. No file received.");
                frequency = Build.VERSION.SDK_INT >= 29 ? g.getFrequency() : 0;
                if (fiveOnly) {
                    if (frequency == 0) { Thread.sleep(150); continue; }
                    require(isFiveGHz(frequency), "5 GHz required; connected at " + frequency + " MHz.");
                }
                String reportedOwnerIp = ownerReportedIp(g.getOwner());
                require(reportedOwnerIp == null || reportedOwnerIp.equals(ownerIp),
                        "Windows Direct owner address disagrees with the connection info. No file received.");
                NetworkInterface nic = NetworkInterface.getByName(g.getInterface());
                if (nic == null || !nic.isUp() || nic.isLoopback()) { Thread.sleep(150); continue; }
                ClientBinding binding = findClientBinding(nic, ownerIp);
                if (binding == null) { Thread.sleep(150); continue; } // DHCP/address assignment may lag group formation
                ensureClientRoute(ownerIp, binding.address);
                guard();
                interfaceIndex = binding.index;
                prefix = binding.prefix;
                address = binding.address;
                peer = ownerIp;
                lastGood = SystemClock.elapsedRealtime();
                monitor = new Thread(this::watchClient, "FastShare-Direct-watch");
                monitor.start();
                return;
            }
            Thread.sleep(150);
        }
        throw new IOException("Timed out waiting for the selected Windows PC's Direct group and client address. No file received.");
    }

    private static final class ClientBinding {
        final int index;
        final String address;
        final int prefix;
        ClientBinding(int index, String address, int prefix) {
            this.index = index;
            this.address = address;
            this.prefix = prefix;
        }
    }

    private static ClientBinding findClientBinding(NetworkInterface nic, String ownerIp) throws IOException {
        ClientBinding found = null;
        for (InterfaceAddress binding : nic.getInterfaceAddresses()) {
            if (!(binding.getAddress() instanceof Inet4Address)) continue;
            String candidate = binding.getAddress().getHostAddress();
            int candidatePrefix = binding.getNetworkPrefixLength();
            if (!clientPairValid(candidate, ownerIp, candidatePrefix)) continue;
            if (found != null && (!found.address.equals(candidate) || found.prefix != candidatePrefix))
                throw new IOException("Ambiguous Wi-Fi Direct client address on the group interface. No file received.");
            if (found == null) found = new ClientBinding(nic.getIndex(), candidate, candidatePrefix);
        }
        return found;
    }

    private static String deviceAddress(WifiP2pDevice device) {
        return device == null ? null : normalizeP2pAddress(device.deviceAddress);
    }

    private static String ownerReportedIp(WifiP2pDevice owner) {
        if (owner == null || Build.VERSION.SDK_INT < 35) return null;
        try {
            java.net.InetAddress reported = owner.getIpAddress();
            return reported instanceof Inet4Address ? reported.getHostAddress() : null;
        } catch (RuntimeException unavailable) {
            return null;
        }
    }

    private void ensureClientRoute(String ownerIp, String localAddress) throws IOException {
        long ownerBits = parseIpv4(ownerIp);
        if (ownerBits < 0) throw new IOException("Windows Direct owner IPv4 address unavailable. No file received.");
        byte[] ownerOctets = new byte[] {
                (byte) (ownerBits >>> 24), (byte) (ownerBits >>> 16),
                (byte) (ownerBits >>> 8), (byte) ownerBits
        };
        java.net.InetAddress owner = java.net.InetAddress.getByAddress(ownerOctets);
        if (!(owner instanceof Inet4Address)) throw new IOException("Windows Direct owner IPv4 address unavailable. No file received.");
        // UDP connect asks the OS for its preferred source; no datagram is sent.
        try (java.net.DatagramSocket route = new java.net.DatagramSocket()) {
            route.connect(owner, PORT);
            String source = route.getLocalAddress().getHostAddress();
            if (!routeSourceMatches(localAddress, source)) {
                LinkProperties link = connectivity.getLinkProperties(original);
                NetworkCapabilities caps = connectivity.getNetworkCapabilities(original);
                boolean vpn = link != null && caps != null
                        && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        && link.getLinkAddresses().stream().anyMatch(a -> source.equals(a.getAddress().getHostAddress()));
                throw new IOException(vpn
                        ? "Android selected the VPN for the Windows PC instead of Wi-Fi Direct. No file received."
                        : "Android did not select the Wi-Fi Direct client address for the Windows PC. No file received.");
            }
        }
    }

    private void watchClient() {
        try {
            while (!closing && !stopped.get()) {
                guard();
                WifiP2pGroup g = group();
                WifiP2pInfo state = info();
                boolean localOwner = (g != null && g.isGroupOwner()) || (state != null && state.isGroupOwner);
                logLocalGroupOwner(localOwner);
                if (localOwner) throw roleReversal();
                require(g != null && !g.isGroupOwner() && groupKey != null && groupKey.equals(key(g)),
                        "Direct client group changed or lost");
                require(state != null && state.groupFormed && !state.isGroupOwner,
                        "Direct client connection lost");
                require(clientGroupMatches(state.groupFormed, g.isGroupOwner(), deviceAddress(g.getOwner()), selectedOwner),
                        "Selected Windows group owner changed");
                String ownerIp = state.groupOwnerAddress instanceof Inet4Address
                        ? state.groupOwnerAddress.getHostAddress() : null;
                require(ownerIp != null && ownerIp.equals(peer), "Windows Direct owner address changed");
                String reportedOwnerIp = ownerReportedIp(g.getOwner());
                require(reportedOwnerIp == null || reportedOwnerIp.equals(ownerIp), "Windows Direct owner address disagrees with the group");
                if (fiveOnly) require(Build.VERSION.SDK_INT >= 29 && isFiveGHz(g.getFrequency()),
                        "5 GHz Direct band lost");
                NetworkInterface nic = NetworkInterface.getByName(g.getInterface());
                require(nic != null && nic.getIndex() == interfaceIndex && nic.isUp() && !nic.isLoopback()
                        && nic.getInterfaceAddresses().stream().anyMatch(a ->
                            address.equals(a.getAddress().getHostAddress()) && prefix == a.getNetworkPrefixLength()),
                        "Direct client address changed");
                ensureClientRoute(ownerIp, address);
                if (!joined) android.util.Log.i("FastShare", "Direct Windows owner, client address and OS route verified");
                joined = true;
                lastGood = SystemClock.elapsedRealtime();
                Thread.sleep(200);
            }
        } catch (Exception e) {
            if (!closing) abort(e instanceof IOException ? e.getMessage() : "Direct client monitoring stopped");
        }
    }

    private volatile boolean joined;
    private volatile String peer;
    private volatile String authenticatedAddress;
    private String member;

    static boolean samePeer(String reported, String authenticated) {
        return authenticated != null && !authenticated.isEmpty()
                && (reported == null || reported.equals(authenticated));
    }
    private String clientKey;
    private int interfaceIndex;

    /** Unforced OS route check plus pinned-identity bookkeeping for the one joined owner peer. */
    @android.annotation.TargetApi(35)
    private boolean verifyOwnerPeer(android.net.wifi.p2p.WifiP2pDevice client, String candidate,
            boolean fromHint) throws IOException {
        require(!address.equals(candidate), "Invalid Direct peer");
        String identity = client.deviceAddress + ":" + candidate;
        require(clientKey == null || identity.equals(clientKey), "Direct peer replaced");
        InetAddress target;
        try {
            target = android.net.InetAddresses.parseNumericAddress(candidate);
        } catch (RuntimeException invalid) {
            throw new IOException("Invalid Direct peer");
        }
        if (!(target instanceof Inet4Address)) throw new IOException("Invalid Direct peer");
        // UDP connect asks the OS for its preferred source; no datagram is sent.
        try (DatagramSocket route = new DatagramSocket()) {
            route.connect(target, PORT);
            InetAddress source = route.getLocalAddress();
            if (!address.equals(source.getHostAddress())) {
                LinkProperties link = connectivity.getLinkProperties(original);
                NetworkCapabilities caps = connectivity.getNetworkCapabilities(original);
                boolean vpn = link != null && caps != null
                        && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        && link.getLinkAddresses().stream().anyMatch(a -> source.equals(a.getAddress()));
                throw new IOException(vpn
                        ? "Android selected the VPN for the PC instead of Wi-Fi Direct. No file sent."
                        : "Android did not select the Wi-Fi Direct address for the PC. No file sent.");
            }
        }
        clientKey = identity;
        peer = candidate;
        peerFromHint = fromHint;
        return true;
    }

    /** Any concrete OS-reported client IPv4, or null when the driver omits it. */
    @android.annotation.TargetApi(35)
    private static String reportedPeerAddress(android.net.wifi.p2p.WifiP2pDevice client) {
        try {
            InetAddress reported = client.getIpAddress();
            if (reported instanceof Inet4Address && !reported.isAnyLocalAddress()
                    && !reported.isLoopbackAddress()) {
                return reported.getHostAddress();
            }
        } catch (RuntimeException unavailable) {
            // Treated as omitted; the untrusted readiness hint may still be used.
        }
        return null;
    }

    /**
     * Android Direct SEND only. Binds UDP 45000 on the owner's Direct address
     * as soon as the group owner address exists, so the Windows receiver's
     * repeated FTX-DIRECT-READY/1 datagrams are queued until one stable P2P
     * member is visible. A bind failure only disables the hint fallback; the
     * API 35 getIpAddress() path stays operational.
     */
    private void openReadinessListener() {
        if (!sendMode || address == null || prefix < 8) return;
        try {
            DatagramSocket socket = new DatagramSocket(null);
            socket.setReuseAddress(false);
            socket.bind(new InetSocketAddress(InetAddress.getByName(address), READINESS_HINT_PORT));
            hintSocket = socket;
        } catch (Exception unavailable) {
            hintSocket = null;
            android.util.Log.w("FastShare", "Direct readiness hint listener unavailable: "
                    + unavailable.getClass().getSimpleName());
        }
    }

    private void closeReadinessSocket() {
        DatagramSocket socket = hintSocket;
        hintSocket = null;
        if (socket != null) {
            try { socket.close(); } catch (RuntimeException ignored) { }
        }
    }

    /**
     * Drains queued datagrams without blocking. Only the exact payload from a
     * valid same-subnet private host is recorded, and conflicting sources fail
     * closed. The recorded address stays an untrusted endpoint hint: no TLS,
     * approval or authenticated socket state is derived from it.
     */
    private String pollReadinessHint() throws IOException {
        DatagramSocket socket = hintSocket;
        if (!sendMode || socket == null) return hintPeer;
        byte[] buffer = new byte[64];
        while (true) {
            DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            try {
                socket.setSoTimeout(1);
                socket.receive(packet);
            } catch (SocketTimeoutException none) {
                break;
            } catch (IOException unavailable) {
                if (closing || stopped.get() || socket.isClosed()) break;
                throw unavailable;
            }
            String source = packet.getAddress() instanceof Inet4Address
                    ? packet.getAddress().getHostAddress() : null;
            if (!validReadinessHint(packet.getData(), packet.getOffset(), packet.getLength(),
                    source, address, prefix)) {
                continue;
            }
            if (hintPeer == null) hintPeer = source;
            else if (!hintPeer.equals(source)) {
                throw new IOException("Conflicting Wi-Fi Direct readiness hints. No file sent.");
            }
        }
        return hintPeer;
    }

    private void watch() {
        try {
            while (!closing && !stopped.get()) {
                guard();
                WifiP2pGroup g = group();
                require(g != null && g.isGroupOwner() && groupKey.equals(key(g)), "Direct group changed");
                if (fiveOnly) require(Build.VERSION.SDK_INT >= 29 && isFiveGHz(g.getFrequency()),
                        "5 GHz Direct band lost");
                if (sameChannel) require(Build.VERSION.SDK_INT >= 29 && g.getFrequency() == requestedFrequency
                        && stationFrequency() == requestedFrequency, "Wi-Fi channel changed");
                if (diagnosticOwnerFrequency) require(Build.VERSION.SDK_INT >= 29
                        && matchesRequestedFrequency(true, requestedFrequency, g.getFrequency()),
                        "Wi-Fi Direct left the requested " + requestedFrequency + " MHz channel");
                int clients = g.getClientList().size();
                require(clients <= 1 && (member == null || clients == 1), "Direct peer changed");
                require(clients == 1 || SystemClock.elapsedRealtime() - started < 120000, "No PC joined in two minutes");
                NetworkInterface nic = NetworkInterface.getByName(g.getInterface());
                require(nic != null && nic.getIndex() == interfaceIndex && nic.isUp() && nic.getInterfaceAddresses().stream().anyMatch(a ->
                        address.equals(a.getAddress().getHostAddress()) && prefix == a.getNetworkPrefixLength()),
                        "Direct address changed");
                boolean ready = false;
                if (clients == 1 && Build.VERSION.SDK_INT >= 35) {
                    android.net.wifi.p2p.WifiP2pDevice client = g.getClientList().iterator().next();
                    // getClientList is the owner's connected membership list.
                    // Some drivers omit the DHCP IP or discovery status here.
                    require(client.deviceAddress != null && !client.deviceAddress.isEmpty()
                            && (member == null || member.equals(client.deviceAddress)), "Direct member changed");
                    if (!client.deviceAddress.equals(member)) {
                        member = client.deviceAddress;
                        memberSamples = 1;
                    } else if (memberSamples < Integer.MAX_VALUE) {
                        memberSamples++;
                    }
                    logRadio(client, g);
                    if (sendMode) {
                        // Simple Direct SEND: the API 35 client IP is preferred.
                        // When the driver omits it, the PC's exact UDP readiness
                        // hint is only an untrusted endpoint hint, accepted with
                        // one stable joined P2P member, a valid same-subnet host
                        // source, agreement with any OS-reported IP and the same
                        // unforced OS route check. Pinned TLS to the saved key and
                        // the PC's explicit approval still decide trust.
                        String hint = pollReadinessHint();
                        String osAddress = reportedPeerAddress(client);
                        boolean stableMember = member != null && memberSamples >= 2;
                        String chosen = resolveOwnerPeerAddress(osAddress, hint, stableMember);
                        if (chosen != null) {
                            require(clientPairValid(chosen, address, prefix), "Invalid Direct peer");
                            ready = verifyOwnerPeer(client, chosen, osAddress == null);
                        }
                    } else {
                        InetAddress ip = client.getIpAddress();
                        String socketIp = authenticatedAddress;
                        if (socketIp != null) {
                            require(samePeer(ip == null ? null : ip.getHostAddress(), socketIp),
                                    "Direct member and authenticated socket disagree");
                            // JNI supplies only a numeric RFC1918 IPv4 on the bound
                            // owner's subnet after mutual TLS with the selected PC.
                            if (ip == null) ip = android.net.InetAddresses.parseNumericAddress(socketIp);
                        }
                        if (ip instanceof Inet4Address && ip.isSiteLocalAddress()) {
                            require(!address.equals(ip.getHostAddress()) && client.deviceAddress != null,
                                    "Invalid Direct peer");
                            ready = verifyOwnerPeer(client, ip.getHostAddress(), false);
                        }
                    }
                }
                require(ready || !joined, "Direct peer address lost");
                require(ready || SystemClock.elapsedRealtime() - started < 120000, "No verified PC address");
                if (ready && !joined) android.util.Log.i("FastShare", sendMode
                        ? (peerFromHint
                                ? "Direct joined PC endpoint accepted from untrusted readiness hint; OS route verified"
                                : "Direct joined PC and OS route verified")
                        : "Direct peer and OS route verified");
                joined = ready;
                lastGood = SystemClock.elapsedRealtime();
                Thread.sleep(200);
            }
        } catch (Exception e) {
            if (!closing) abort(e instanceof IOException ? e.getMessage() : "Direct monitoring stopped");
        }
    }

    /** Current verified send peer only while the owner evidence is fresh and healthy. */
    String verifiedPeerForSend() {
        String current = peer;
        return sendMode && joined && current != null && !stopped.get() && !closing && failure == null
                && SystemClock.elapsedRealtime() - lastGood < 1000L ? current : null;
    }

    /**
     * Bounded wait for the verified IP of the single joined Windows client.
     * Returns null on timeout, stop, failure or group loss; the caller must
     * fail closed and never fall back to LAN or an unverified address.
     */
    String awaitVerifiedPeer(long timeoutMs) throws InterruptedException {
        long until = SystemClock.elapsedRealtime() + Math.max(0L, timeoutMs);
        while (!closing && !stopped.get() && failure == null) {
            String current = verifiedPeerForSend();
            if (current != null) return current;
            long left = until - SystemClock.elapsedRealtime();
            if (left <= 0L) return null;
            Thread.sleep(Math.min(100L, left));
        }
        return null;
    }

    boolean canAccept(long files, long bytes) {
        // DHCP and the client list may lag the TLS callback. Wait only on
        // the receive worker, never accept until current evidence matches.
        authenticatedAddress = NativeBridge.authenticatedAddress();
        if (authenticatedAddress == null || authenticatedAddress.isEmpty()) return false;
        long until = SystemClock.elapsedRealtime() + 2500;
        while (!joined && !stopped.get() && !closing && SystemClock.elapsedRealtime() < until) {
            try { Thread.sleep(50); }
            catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        boolean withinLimits = simpleMode
                ? acceptsManifest(files, bytes, true) : accepts(files, bytes, true);
        String reason = stopped.get() || closing ? "receiver stopped"
                : !joined ? "no verified Direct client address"
                : SystemClock.elapsedRealtime() - lastGood >= 500 ? "stale group evidence"
                : !withinLimits ? "file count or size outside limits"
                : !authenticatedPeerMatches(peer, NativeBridge.authenticatedAddress()) ? "socket peer does not match group" : null;
        if (reason != null) android.util.Log.w("FastShare", "Direct offer blocked: " + reason);
        return reason == null;
    }

    boolean stopped() { return stopped.get(); }
    String failure() { return failure; }

    private IOException roleReversal() {
        if (failure == null || !failure.contains(ROLE_REVERSAL_REASON))
            failure = appendFailure(ROLE_REVERSAL_REASON, failure);
        return new IOException(ROLE_REVERSAL_REASON);
    }

    void abort(String reason) {
        if (chooser != null) chooser.close();
        closeReadinessSocket();
        if (stopped.compareAndSet(false, true)) {
            if (failure == null || !failure.contains(ROLE_REVERSAL_REASON)) failure = reason;
            NativeBridge.stopOffline();
            // The JNI listener resets its stop flag on entry. Cover cancellation
            // racing that reset until this worker reaches close().
            if (monitor != null) {
                new Thread(() -> {
                    while (!closing) {
                        NativeBridge.stopOffline();
                        try { Thread.sleep(100); } catch (InterruptedException done) { return; }
                    }
                }, "FastShare-Direct-stop").start();
            }
        }
    }

    @Override public void close() {
        // A worker interrupted by Activity teardown must still be able to run
        // the bounded ownership checks and group removal below.
        boolean wasInterrupted = Thread.interrupted();
        closing = true;
        if (chooser != null) chooser.close();
        closeReadinessSocket();
        if (monitor != null) monitor.interrupt();
        try {
            if (joinWindows) {
                // Allow the Windows sender to finish processing the final TLS receipt.
                if (joined && !stopped.get()) Thread.sleep(500);
                cleanupWindowsClient();
            } else if (created) {
                // Allow the sender to finish processing the final TLS receipt.
                if (joined && !stopped.get()) Thread.sleep(500);
                WifiP2pGroup current = group();
                if (groupKey == null) {
                    for (int i = 0; i < 20 && current == null; i++) {
                        Thread.sleep(100);
                        current = group();
                    }
                    if (current != null && current.isGroupOwner() && current.getClientList().isEmpty())
                        groupKey = key(current);
                }
                if (current != null) {
                    require(groupKey != null && current.isGroupOwner() && groupKey.equals(key(current))
                                    && (!fiveOnly || requestedName.equals(current.getNetworkName())),
                            "Cannot confirm ownership");
                    groupAction(false);
                    for (int i = 0; i < 12 && group() != null; i++) Thread.sleep(100);
                    require(group() == null, "Group still present");
                }
            }
        } catch (Exception error) {
            failure = appendFailure(failure, CLEANUP_UNVERIFIED_REASON);
        } finally {
            if (channel != null && Build.VERSION.SDK_INT >= 27) channel.close();
            callbacks.quitSafely();
            if (wasInterrupted) Thread.currentThread().interrupt();
        }
    }

    private void cleanupWindowsClient() throws Exception {
        if (!connectRequested && groupKey == null) return;
        if (connectRequested && groupKey == null) {
            try {
                CompletableFuture<Integer> cancel = new CompletableFuture<>();
                manager.cancelConnect(channel, new WifiP2pManager.ActionListener() {
                    @Override public void onSuccess() { cancel.complete(-1); }
                    @Override public void onFailure(int reason) { cancel.complete(reason); }
                });
                cancel.get(1500, TimeUnit.MILLISECONDS);
            } catch (Exception ignored) { }
        }
        WifiP2pGroup current = group();
        if (current == null) return;
        if (current.isGroupOwner()) throw roleReversal();
        int action = clientCleanupAction(true, current.isGroupOwner(), deviceAddress(current.getOwner()),
                selectedOwner, key(current), groupKey);
        require(action == CLIENT_GROUP_LEAVE, "Cannot confirm joined Windows group ownership");
        groupAction(false);
        for (int i = 0; i < 12 && group() != null; i++) Thread.sleep(100);
        require(group() == null, "Group still present");
    }
}