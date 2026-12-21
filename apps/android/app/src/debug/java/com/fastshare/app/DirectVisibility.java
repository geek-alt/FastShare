package com.fastshare.app;

import android.content.Context;
import android.net.wifi.p2p.WifiP2pManager;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/** Opt-in diagnostic only. Never selects a peer, connects or edits a group. */
@android.annotation.TargetApi(33)
final class DirectVisibility {
    private final Handler timer = new Handler(Looper.getMainLooper());
    private final BooleanSupplier safe;
    private final Consumer<String> result;
    private final WifiP2pManager manager;
    private WifiP2pManager.Channel channel;
    private boolean starting, owned, stopping, done;
    private long deadline;
    private int count = -1;

    DirectVisibility(Context context, BooleanSupplier safe, Consumer<String> result) {
        this.safe = safe;
        this.result = result;
        manager = context.getSystemService(WifiP2pManager.class);
    }

    void start(Context context) {
        deadline = SystemClock.elapsedRealtime() + 3000;
        try {
            if (!safe.getAsBoolean()) { finish("Network checks not ready"); return; }
            channel = manager.initialize(context, timer.getLooper(), () -> finish("Channel lost; verify discovery stopped"));
            if (channel == null) { finish("No Direct channel"); return; }
            timer.post(this::guard);
            manager.requestDiscoveryState(channel, state -> {
                if (done || stopping) return;
                if (state != WifiP2pManager.WIFI_P2P_DISCOVERY_STOPPED) {
                    finish("Existing or unknown discovery; left unchanged"); return;
                }
                try {
                    manager.requestGroupInfo(channel, group -> {
                        if (done || stopping) return;
                        if (group != null || !safe.getAsBoolean()) { finish("Group or network check blocked discovery"); return; }
                        discover();
                    });
                } catch (RuntimeException e) { finish("Cannot verify group"); }
            });
        } catch (RuntimeException e) { finish("Cannot verify discovery state"); }
    }

    private void discover() {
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
        } catch (RuntimeException e) { finish("Discovery unavailable"); }
    }

    private void readCount() {
        if (done || stopping) return;
        try {
            manager.requestPeers(channel, list -> {
                if (done || stopping) return;
                if (list == null) { stop(); return; }
                count = Math.max(count, list.getDeviceList().size());
                timer.postDelayed(this::readCount, 750);
            });
        } catch (RuntimeException e) { stop(); }
    }

    private void guard() {
        if (done || stopping) return;
        if (!safe.getAsBoolean() || SystemClock.elapsedRealtime() >= deadline) { stop(); return; }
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
                    finish("Discovery stopped. Peak peer count: " + (count < 0 ? "unknown" : count)
                            + ". No connection made.");
                }
            });
        } catch (RuntimeException e) { finish("Discovery stop unverified"); }
    }

    private void finish(String message) {
        if (done) return;
        done = true;
        timer.removeCallbacksAndMessages(null);
        try { if (channel != null) channel.close(); }
        catch (RuntimeException e) { message = "Channel cleanup unverified"; }
        channel = null;
        result.accept(message);
    }
}