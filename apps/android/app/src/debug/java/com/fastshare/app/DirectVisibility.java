package com.fastshare.app;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.wifi.p2p.WifiP2pDevice;
import android.net.wifi.p2p.WifiP2pManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Opt-in debug discovery only. Never selects a peer, connects or edits a group.
 *
 * <p>Two modes share the same guarded {@code WifiP2pManager} lifecycle:
 * <ul>
 *   <li>Legacy visibility check: counts peers and reports a short message.</li>
 *   <li>Peer discovery for manual B1-D selection: reports this phone's own P2P
 *       address (API 29+ {@code requestDeviceInfo}) for diagnostics and the
 *       framework-discovered peer list (name, P2P address, status). It never
 *       connects, never picks a peer and never starts a group. The visible UI
 *       must still have the user tap one discovered peer and the bridge still
 *       requires it to match the supervisor-supplied Windows GO MAC.</li>
 * </ul>
 *
 * <p>Discovery requires the normal runtime permission (Nearby Wi-Fi Devices on
 * API 33+, fine location below) and system Location Mode for
 * {@code discoverPeers}/{@code requestPeers}. This class never changes
 * permissions or settings. Discovery stops on timeout, unsafe gate, pause or
 * explicit stop; stop success is reported only by the framework callback.
 */
@android.annotation.TargetApi(33)
final class DirectVisibility {
    /** Discovery callback for the manual Windows GO selection UI. */
    interface PeerListener {
        /** This phone's usable P2P address, or null when unavailable. */
        void onLocalAddress(String address);

        /** Latest framework-discovered peers; may be empty. */
        void onPeers(List<WifiDirectPeerSelection.DiscoveredPeer> peers);

        /** Terminal message; called exactly once after start(). */
        void onFinished(String message, boolean stopped);
    }

    private final Handler timer = new Handler(Looper.getMainLooper());
    private final BooleanSupplier safe;
    private final Consumer<String> result;
    private final PeerListener listener;
    private final boolean peerMode;
    private final Context appContext;
    private final WifiP2pManager manager;
    private WifiP2pManager.Channel channel;
    private boolean starting, owned, stopping, done, stopConfirmed;
    private long deadline;
    private int count = -1;
    private String localAddress;
    private boolean localAddressReported;
    private boolean locationLost;
    private String lastPeersKey;

    /** Legacy 18-second visibility check; no peer selection or connection. */
    DirectVisibility(Context context, BooleanSupplier safe, Consumer<String> result) {
        this(context, safe, result, null);
    }

    /** Discovery with local P2P address + discovered peer snapshots. */
    DirectVisibility(Context context, BooleanSupplier safe, PeerListener listener) {
        this(context, safe, null, listener);
        if (listener == null) {
            throw new IllegalArgumentException("listener_required");
        }
    }

    private DirectVisibility(Context context, BooleanSupplier safe, Consumer<String> result,
            PeerListener listener) {
        this.safe = safe;
        this.result = result;
        this.listener = listener;
        this.peerMode = listener != null;
        Context application = context.getApplicationContext();
        this.appContext = application != null ? application : context;
        manager = appContext.getSystemService(WifiP2pManager.class);
    }

    /** Permission that Wi-Fi Direct discovery/peer lookup needs on this API. */
    static String requiredP2pPermission() {
        return Build.VERSION.SDK_INT >= 33
                ? Manifest.permission.NEARBY_WIFI_DEVICES
                : Manifest.permission.ACCESS_FINE_LOCATION;
    }

    static boolean hasP2pPermission(Context context) {
        if (context == null) {
            return false;
        }
        try {
            return context.checkSelfPermission(requiredP2pPermission())
                    == PackageManager.PERMISSION_GRANTED;
        } catch (RuntimeException error) {
            return false;
        }
    }

    /** Read-only system Location Mode check; never changes settings. */
    static boolean locationModeEnabled(Context context) {
        if (context == null || Build.VERSION.SDK_INT < 28) {
            return false;
        }
        try {
            LocationManager location =
                    (LocationManager) context.getSystemService(Context.LOCATION_SERVICE);
            return location != null && location.isLocationEnabled();
        } catch (RuntimeException error) {
            return false;
        }
    }

    void start(Context context) {
        deadline = SystemClock.elapsedRealtime() + 3000;
        try {
            if (!safe.getAsBoolean()) { finish("Network checks not ready"); return; }
            if (!hasP2pPermission()) {
                finish("Nearby devices permission not granted; discovery not started");
                return;
            }
            if (peerMode && !locationModeEnabled(appContext)) {
                finish("Location is turned off; Wi-Fi Direct peer discovery needs Location Mode. No settings were changed.");
                return;
            }
            channel = manager.initialize(context, timer.getLooper(), () -> finish("Channel lost; verify discovery stopped"));
            if (channel == null) { finish("No Direct channel"); return; }
            if (peerMode) {
                requestLocalAddress();
            }
            timer.post(this::guard);
            manager.requestDiscoveryState(channel, state -> {
                if (done || stopping) return;
                if (state != WifiP2pManager.WIFI_P2P_DISCOVERY_STOPPED) {
                    finish("Existing or unknown discovery; left unchanged"); return;
                }
                if (!hasP2pPermission()) {
                    finish("Nearby devices permission not granted");
                    return;
                }
                if (peerMode && !locationModeEnabled(appContext)) {
                    finish("Location is turned off; discovery not started");
                    return;
                }
                try {
                    manager.requestGroupInfo(channel, group -> {
                        if (done || stopping) return;
                        if (group != null || !safe.getAsBoolean()) { finish("Group or network check blocked discovery"); return; }
                        discover();
                    });
                } catch (SecurityException e) { finish("Nearby devices permission denied"); }
                catch (RuntimeException e) { finish("Cannot verify group"); }
            });
        } catch (RuntimeException e) { finish("Cannot verify discovery state"); }
    }

    /**
     * Reads this phone's own P2P address for diagnostics.
     * Best effort and non-blocking: discovery still proceeds if the address is
     * unavailable or redacted; unknown is reported as null, never invented.
     */
    private void requestLocalAddress() {
        if (Build.VERSION.SDK_INT < 29) {
            reportLocalAddress(null);
            return;
        }
        if (!hasP2pPermission()) {
            reportLocalAddress(null);
            return;
        }
        try {
            manager.requestDeviceInfo(channel, device -> {
                if (done || stopping) return;
                String address = null;
                if (device != null) {
                    address = WifiDirectPeerSelection.normalizeAddress(device.deviceAddress);
                }
                reportLocalAddress(address);
            });
        } catch (SecurityException e) {
            reportLocalAddress(null);
        } catch (RuntimeException e) {
            reportLocalAddress(null);
        }
    }

    private void reportLocalAddress(String address) {
        if (localAddressReported || done) {
            return;
        }
        localAddressReported = true;
        localAddress = WifiDirectPeerSelection.normalizeAddress(address);
        if (listener != null) {
            try {
                listener.onLocalAddress(localAddress);
            } catch (RuntimeException ignored) {
                // UI callback failure must not break discovery cleanup.
            }
        }
    }

    private void discover() {
        if (!hasP2pPermission()) {
            starting = false;
            finish("Nearby devices permission not granted");
            return;
        }
        if (peerMode && !locationModeEnabled(appContext)) {
            starting = false;
            finish("Location is turned off; discovery not started");
            return;
        }
        starting = true;
        try {
            manager.discoverPeers(channel, new WifiP2pManager.ActionListener() {
                public void onFailure(int reason) { finish("Discovery refused by Android: " + reason); }
                public void onSuccess() {
                    if (done) return;
                    starting = false;
                    owned = true;
                    if (stopping || !safe.getAsBoolean()) { stopping = false; stop(); return; }
                    deadline = SystemClock.elapsedRealtime() + 18000;
                    readCount();
                }
            });
        } catch (SecurityException e) {
            starting = false;
            finish("Nearby devices permission denied");
        } catch (RuntimeException e) {
            starting = false;
            finish("Discovery unavailable");
        }
    }

    private void readCount() {
        if (done || stopping) return;
        if (!hasP2pPermission()) {
            finish("Nearby devices permission lost; discovery stop unverified");
            return;
        }
        try {
            manager.requestPeers(channel, list -> {
                if (done || stopping) return;
                if (list == null) { stop(); return; }
                Collection<WifiP2pDevice> devices = list.getDeviceList();
                int size = devices == null ? 0 : devices.size();
                count = Math.max(count, size);
                if (peerMode) {
                    deliverPeers(devices);
                }
                timer.postDelayed(this::readCount, 750);
            });
        } catch (SecurityException e) {
            finish("Nearby devices permission lost; discovery stop unverified");
        } catch (RuntimeException e) {
            stop();
        }
    }

    private void deliverPeers(Collection<WifiP2pDevice> devices) {
        if (listener == null) {
            return;
        }
        List<WifiDirectPeerSelection.DiscoveredPeer> peers = new ArrayList<>();
        StringBuilder key = new StringBuilder();
        if (devices != null) {
            for (WifiP2pDevice device : devices) {
                if (device == null) {
                    continue;
                }
                WifiDirectPeerSelection.DiscoveredPeer peer =
                        new WifiDirectPeerSelection.DiscoveredPeer(
                                device.deviceAddress, device.deviceName, statusLabel(device.status));
                peers.add(peer);
                key.append(peer.address == null ? "-" : peer.address).append('|')
                        .append(peer.name).append('|').append(peer.status).append(';');
                if (peers.size() >= WifiDirectPeerSelection.MAX_PEERS) {
                    break;
                }
            }
        }
        String snapshotKey = key.toString();
        if (snapshotKey.equals(lastPeersKey)) {
            return;
        }
        lastPeersKey = snapshotKey;
        try {
            listener.onPeers(peers);
        } catch (RuntimeException ignored) {
            // UI callback failure must not break discovery cleanup.
        }
    }

    private static String statusLabel(int status) {
        switch (status) {
            case WifiP2pDevice.AVAILABLE:
                return "available";
            case WifiP2pDevice.INVITED:
                return "invited";
            case WifiP2pDevice.FAILED:
                return "failed";
            case WifiP2pDevice.CONNECTED:
                return "connected";
            default:
                return "status " + status;
        }
    }

    private void guard() {
        if (done || stopping) return;
        if (!safe.getAsBoolean() || SystemClock.elapsedRealtime() >= deadline) { stop(); return; }
        if (peerMode && !locationModeEnabled(appContext)) {
            locationLost = true;
            stop();
            return;
        }
        timer.postDelayed(this::guard, 80);
    }

    void stop() {
        if (done || stopping) return;
        stopping = true;
        timer.removeCallbacksAndMessages(null);
        timer.postDelayed(() -> finish("Discovery stop unverified"), 2000);
        if (starting) return;
        if (!owned) { finish("Discovery not started"); return; }
        owned = false;
        try {
            manager.stopPeerDiscovery(channel, new WifiP2pManager.ActionListener() {
                public void onFailure(int reason) { finish("Discovery stop unverified: " + reason); }
                public void onSuccess() {
                    stopConfirmed = true;
                    if (locationLost) {
                        finish("Location was turned off; discovery stopped. No connection made.");
                    } else if (peerMode) {
                        finish("Discovery stopped. Discovered " + (count < 0 ? "unknown" : count)
                                + " peer(s). No connection made.");
                    } else {
                        finish("Discovery stopped. Peak peer count: " + (count < 0 ? "unknown" : count)
                                + ". No connection made.");
                    }
                }
            });
        } catch (SecurityException e) {
            finish("Nearby devices permission lost; discovery stop unverified");
        } catch (RuntimeException e) {
            finish("Discovery stop unverified");
        }
    }

    private boolean hasP2pPermission() {
        return hasP2pPermission(appContext);
    }

    private void finish(String message) {
        if (done) return;
        done = true;
        timer.removeCallbacksAndMessages(null);
        if (peerMode && !localAddressReported) {
            localAddressReported = true;
            if (listener != null) {
                try {
                    listener.onLocalAddress(localAddress);
                } catch (RuntimeException ignored) {
                    // UI callback failure must not prevent cleanup reporting.
                }
            }
        }
        try { if (channel != null) channel.close(); }
        catch (RuntimeException e) { stopConfirmed = false; message = "Channel cleanup unverified"; }
        channel = null;
        if (peerMode) {
            if (listener != null) {
                try {
                    listener.onFinished(message, stopConfirmed);
                } catch (RuntimeException ignored) {
                    // UI callback failure must not prevent cleanup reporting.
                }
            }
        } else if (result != null) {
            result.accept(message);
        }
    }
}
