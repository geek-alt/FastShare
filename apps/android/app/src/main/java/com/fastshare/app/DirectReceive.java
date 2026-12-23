package com.fastshare.app;

import android.annotation.SuppressLint;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.TrafficStats;
import android.net.wifi.p2p.WifiP2pGroup;
import android.net.wifi.p2p.WifiP2pConfig;
import android.net.wifi.p2p.WifiP2pInfo;
import android.net.wifi.p2p.WifiP2pManager;
import android.os.Build;
import android.os.HandlerThread;
import android.os.SystemClock;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Single user-approved group, owned by a regular receive worker. No hotspot or network binding. */
@SuppressLint("MissingPermission")
final class DirectReceive implements AutoCloseable {
    static final int PORT = 45000;
    static final long FILE_LIMIT = 100_000_000_000L;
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
    final boolean timing, osBuffers;
    private int requestedFrequency;

    DirectReceive(Context context) { this(context, false, false, false, false); }

    DirectReceive(Context context, boolean fiveOnly, boolean sameChannel, boolean timing, boolean osBuffers) {
        this.osBuffers = !timing || osBuffers;
        this.sameChannel = fiveOnly && sameChannel;
        this.timing = timing;
        app = context.getApplicationContext();
        this.fiveOnly = fiveOnly;
    }

    static boolean isFiveGHz(int mhz) { return mhz > 4900 && mhz < 5900; }

    static boolean accepts(long files, long bytes, boolean joined) {
        return joined && files == 1 && bytes > 0 && bytes <= FILE_LIMIT;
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
        if ((!timing && !sameChannel) || Build.VERSION.SDK_INT < 34) return;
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
            if (sameChannel) {
                requestedFrequency = stationFrequency();
                require(isFiveGHz(requestedFrequency), "Current 5 GHz Wi-Fi channel unavailable");
                require(ownerChannels == null || ownerChannels.contains(requestedFrequency),
                        "Android cannot host Wi-Fi Direct on " + requestedFrequency
                                + " MHz now. Uncheck the current channel option to try another 5 GHz channel.");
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
                    require(!sameChannel || frequency == requestedFrequency, "Direct channel mismatch");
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
                    member = client.deviceAddress;
                    logRadio(client, g);
                    java.net.InetAddress ip = client.getIpAddress();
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
                        String identity = client.deviceAddress + ":" + ip.getHostAddress();
                        require(clientKey == null || identity.equals(clientKey), "Direct peer replaced");
                        // UDP connect asks the OS for its preferred source; no datagram is sent.
                        try (java.net.DatagramSocket route = new java.net.DatagramSocket()) {
                            route.connect(ip, PORT);
                            java.net.InetAddress source = route.getLocalAddress();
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
                        peer = ip.getHostAddress();
                        ready = true;
                    }
                }
                require(ready || !joined, "Direct peer address lost");
                require(ready || SystemClock.elapsedRealtime() - started < 120000, "No verified PC address");
                if (ready && !joined) android.util.Log.i("FastShare", "Direct peer and OS route verified");
                joined = ready;
                lastGood = SystemClock.elapsedRealtime();
                Thread.sleep(200);
            }
        } catch (Exception e) {
            if (!closing) abort(e instanceof IOException ? e.getMessage() : "Direct monitoring stopped");
        }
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
        String reason = stopped.get() || closing ? "receiver stopped"
                : !joined ? "no verified Direct client address"
                : SystemClock.elapsedRealtime() - lastGood >= 500 ? "stale group evidence"
                : !accepts(files, bytes, true) ? "file count or size outside limits"
                : peer == null || !peer.equals(NativeBridge.authenticatedAddress()) ? "socket peer does not match group" : null;
        if (reason != null) android.util.Log.w("FastShare", "Direct offer blocked: " + reason);
        return reason == null;
    }

    boolean stopped() { return stopped.get(); }
    String failure() { return failure; }

    void abort(String reason) {
        if (stopped.compareAndSet(false, true)) {
            failure = reason;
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
        closing = true;
        if (monitor != null) monitor.interrupt();
        try {
            if (created) {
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
            failure = (failure == null ? "" : failure + ". ") + "Group cleanup unverified. Check Wi-Fi Direct settings.";
        } finally {
            if (channel != null && Build.VERSION.SDK_INT >= 27) channel.close();
            callbacks.quitSafely();
        }
    }
}