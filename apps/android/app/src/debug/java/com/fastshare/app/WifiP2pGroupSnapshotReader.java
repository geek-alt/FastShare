package com.fastshare.app;

import android.net.wifi.p2p.WifiP2pConnectionInfo;
import android.net.wifi.p2p.WifiP2pDevice;
import android.net.wifi.p2p.WifiP2pGroup;
import android.os.Build;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Debug-only adapter that reads an <em>already supplied</em> API 37
 * {@link WifiP2pGroup} into the whitelisted numeric snapshot consumed by
 * {@link P2pGroupSnapshotDecoder}.
 *
 * <p>This class never creates or initializes a {@code WifiP2pManager}, never
 * starts discovery/group formation/connection, never requests group info from
 * the framework, opens no socket and changes no radio or network setting. It
 * only calls getters on the object handed to {@link #capture(WifiP2pGroup)}:
 * <ul>
 *   <li>{@code getFrequency()}, {@code isGroupOwner()}</li>
 *   <li>local client: {@code getWifiP2pGroupClientConnectionInfo()}</li>
 *   <li>local group owner: for each connected client device
 *       ({@code status == WifiP2pDevice.CONNECTED}) in {@code getClientList()},
 *       that specific peer's {@code getWifiP2pConnectionInfo()}</li>
 *   <li>on the returned {@code WifiP2pConnectionInfo}: only
 *       {@code getChannelWidth()}, {@code getTxNss()}, {@code getRxNss()},
 *       {@code getWifiStandard()}</li>
 * </ul>
 *
 * <p>Privacy: no addresses, names, SSID/network name, passphrase, interface,
 * BSSID, IP address, network id or {@code toString()} output is read or
 * stored. A peer is represented only by its ordinal among connected peers.
 * API 37 members are called only when {@code Build.VERSION.SDK_INT >= 37};
 * older builds and getter exceptions yield an unavailable reason instead of
 * guessed values.
 */
public final class WifiP2pGroupSnapshotReader {
    private WifiP2pGroupSnapshotReader() {
    }

    /** Reads the supplied group object; returns an unavailable snapshot for null. */
    public static P2pGroupSnapshotDecoder.GroupSnapshot capture(WifiP2pGroup group) {
        if (group == null) {
            return P2pGroupSnapshotDecoder.GroupSnapshot.unavailable("null_group");
        }
        final boolean groupOwner;
        int frequencyMhz;
        String frequencyUnavailableReason = null;
        try {
            groupOwner = group.isGroupOwner();
        } catch (RuntimeException error) {
            return P2pGroupSnapshotDecoder.GroupSnapshot.unavailable(
                    "group_getters_failed:" + error.getClass().getSimpleName());
        }
        // getFrequency() was added in API 29; below that the value is unavailable.
        if (Build.VERSION.SDK_INT >= 29) {
            try {
                frequencyMhz = group.getFrequency();
            } catch (RuntimeException error) {
                frequencyMhz = 0;
                frequencyUnavailableReason =
                        "getFrequency_failed:" + error.getClass().getSimpleName();
            }
        } else {
            frequencyMhz = 0;
            frequencyUnavailableReason = "api_below_29";
        }

        List<P2pGroupSnapshotDecoder.PeerLink> peerLinks = new ArrayList<>();
        P2pGroupSnapshotDecoder.ConnectionInfo clientInfo = null;
        int connectedPeerCount = 0;
        int connectedPeersWithoutInfo = 0;
        String connectionInfoUnavailableReason = null;

        if (Build.VERSION.SDK_INT >= 37) {
            try {
                if (groupOwner) {
                    int slot = 0;
                    Collection<WifiP2pDevice> clients = group.getClientList();
                    if (clients != null) {
                        for (WifiP2pDevice peer : clients) {
                            if (peer == null || peer.status != WifiP2pDevice.CONNECTED) {
                                continue;
                            }
                            int peerSlot = slot++;
                            connectedPeerCount++;
                            WifiP2pConnectionInfo info = peer.getWifiP2pConnectionInfo();
                            if (info == null) {
                                connectedPeersWithoutInfo++;
                            } else {
                                peerLinks.add(new P2pGroupSnapshotDecoder.PeerLink(peerSlot,
                                        new P2pGroupSnapshotDecoder.ConnectionInfo(
                                                info.getChannelWidth(), info.getTxNss(),
                                                info.getRxNss(), info.getWifiStandard())));
                            }
                        }
                    }
                } else {
                    WifiP2pConnectionInfo info = group.getWifiP2pGroupClientConnectionInfo();
                    if (info != null) {
                        clientInfo = new P2pGroupSnapshotDecoder.ConnectionInfo(
                                info.getChannelWidth(), info.getTxNss(),
                                info.getRxNss(), info.getWifiStandard());
                    }
                }
            } catch (RuntimeException error) {
                // Fail closed: do not keep a partial read from an exception path.
                peerLinks.clear();
                connectedPeerCount = 0;
                connectedPeersWithoutInfo = 0;
                clientInfo = null;
                connectionInfoUnavailableReason =
                        "api37_getters_failed:" + error.getClass().getSimpleName();
            }
        } else {
            connectionInfoUnavailableReason = "api_below_37";
        }

        if (frequencyUnavailableReason != null) {
            return P2pGroupSnapshotDecoder.GroupSnapshot.ofWithFrequencyUnavailable(
                    frequencyUnavailableReason, frequencyMhz, groupOwner, clientInfo, peerLinks,
                    connectedPeerCount, connectedPeersWithoutInfo,
                    connectionInfoUnavailableReason);
        }
        return P2pGroupSnapshotDecoder.GroupSnapshot.of(frequencyMhz, groupOwner, clientInfo,
                peerLinks, connectedPeerCount, connectedPeersWithoutInfo,
                connectionInfoUnavailableReason);
    }
}
