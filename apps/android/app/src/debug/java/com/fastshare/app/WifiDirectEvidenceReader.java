package com.fastshare.app;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.TrafficStats;
import android.net.wifi.p2p.WifiP2pDevice;
import android.net.wifi.p2p.WifiP2pGroup;
import android.net.wifi.p2p.WifiP2pInfo;
import android.os.Build;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Read-only evidence collection from an already supplied WifiP2pGroup /
 * WifiP2pInfo plus LinkProperties and per-interface byte counters.
 *
 * <p>No first-choice selection: all connected clients, all matching
 * LinkProperties and all IPv4 candidates are gathered and passed to the pure
 * validator, which rejects/unknowns ambiguity. No VPN bypass, binding, socket,
 * settings, SSID, MAC, interface name or log is produced.
 */
final class WifiDirectEvidenceReader {
    private WifiDirectEvidenceReader() {
    }

    static WifiDirectEvidence collect(Context context, WifiP2pGroup group, WifiP2pInfo info,
            boolean expectAndroidGo, boolean credentialsMatch, boolean ownerMatchesSelectedPeer) {
        if (context == null || group == null) {
            return WifiDirectEvidence.unknown();
        }
        try {
            P2pGroupSnapshotDecoder.GroupSnapshot snapshot =
                    WifiP2pGroupSnapshotReader.capture(group);
            boolean localIsGroupOwner = group.isGroupOwner();

            boolean groupFormed = info != null && info.groupFormed;
            Boolean infoIsGroupOwner = info == null ? null : Boolean.valueOf(info.isGroupOwner);
            String groupOwnerIp = info != null && info.groupOwnerAddress != null
                    ? info.groupOwnerAddress.getHostAddress() : null;

            int connectedClientCount = 0;
            List<String> connectedClientIps = new ArrayList<>();
            try {
                Collection<WifiP2pDevice> clients = group.getClientList();
                if (clients != null) {
                    for (WifiP2pDevice client : clients) {
                        if (client == null || client.status != WifiP2pDevice.CONNECTED) {
                            continue;
                        }
                        connectedClientCount++;
                        if (Build.VERSION.SDK_INT >= 35) {
                            InetAddress address = client.getIpAddress();
                            if (address != null) {
                                String host = address.getHostAddress();
                                if (host != null && !host.trim().isEmpty()) {
                                    connectedClientIps.add(host.trim());
                                }
                            }
                        }
                    }
                }
            } catch (RuntimeException error) {
                connectedClientCount = -1;
                connectedClientIps.clear();
            }

            boolean ownerIpConflict = false;
            if (!expectAndroidGo && Build.VERSION.SDK_INT >= 35 && info != null) {
                try {
                    WifiP2pDevice owner = group.getOwner();
                    InetAddress ownerAddress = owner == null ? null : owner.getIpAddress();
                    InetAddress groupOwnerAddress = info.groupOwnerAddress;
                    if (ownerAddress != null && groupOwnerAddress != null
                            && !ownerAddress.equals(groupOwnerAddress)) {
                        ownerIpConflict = true;
                    }
                } catch (RuntimeException ignored) {
                    ownerIpConflict = false;
                }
            }

            String interfaceName = null;
            try {
                interfaceName = group.getInterface();
            } catch (RuntimeException ignored) {
                interfaceName = null;
            }
            int matchedLinkProperties = 0;
            List<String> localIpv4Candidates = new ArrayList<>();
            Integer interfaceIndex = null;
            Long txBytes = null;
            Long rxBytes = null;
            if (interfaceName != null && !interfaceName.isEmpty()) {
                try {
                    ConnectivityManager cm = (ConnectivityManager) context
                            .getSystemService(Context.CONNECTIVITY_SERVICE);
                    if (cm != null) {
                        Network[] networks = cm.getAllNetworks();
                        if (networks != null) {
                            for (Network network : networks) {
                                if (network == null) {
                                    continue;
                                }
                                LinkProperties lp = cm.getLinkProperties(network);
                                if (lp == null || !interfaceName.equals(lp.getInterfaceName())) {
                                    continue;
                                }
                                matchedLinkProperties++;
                                collectIpv4(lp, localIpv4Candidates);
                            }
                        }
                    }
                } catch (RuntimeException ignored) {
                    matchedLinkProperties = 0;
                    localIpv4Candidates.clear();
                }
                if (matchedLinkProperties == 1) {
                    try {
                        NetworkInterface networkInterface =
                                NetworkInterface.getByName(interfaceName);
                        if (networkInterface != null) {
                            int index = networkInterface.getIndex();
                            if (index > 0) {
                                interfaceIndex = index;
                            }
                        }
                    } catch (SocketException | RuntimeException ignored) {
                        interfaceIndex = null;
                    }
                    // Per-interface traffic counters are public from API 31.
                    if (Build.VERSION.SDK_INT >= 31) {
                        try {
                            long tx = TrafficStats.getTxBytes(interfaceName);
                            long rx = TrafficStats.getRxBytes(interfaceName);
                            if (tx >= 0L) {
                                txBytes = tx;
                            }
                            if (rx >= 0L) {
                                rxBytes = rx;
                            }
                        } catch (RuntimeException ignored) {
                            txBytes = null;
                            rxBytes = null;
                        }
                    }
                }
            }

            WifiDirectEvidence.Facts facts = new WifiDirectEvidence.Facts(
                    snapshot, expectAndroidGo, localIsGroupOwner, credentialsMatch,
                    ownerMatchesSelectedPeer, groupFormed, infoIsGroupOwner, groupOwnerIp,
                    ownerIpConflict, connectedClientCount, connectedClientIps,
                    matchedLinkProperties, localIpv4Candidates, interfaceIndex, txBytes, rxBytes);
            return WifiDirectEvidence.from(facts);
        } catch (RuntimeException error) {
            return WifiDirectEvidence.unknown();
        }
    }

    private static void collectIpv4(LinkProperties lp, List<String> out) {
        try {
            Collection<LinkAddress> addresses = lp.getLinkAddresses();
            if (addresses == null) {
                return;
            }
            for (LinkAddress linkAddress : addresses) {
                if (linkAddress == null) {
                    continue;
                }
                InetAddress address = linkAddress.getAddress();
                if (address instanceof Inet4Address && !address.isLoopbackAddress()
                        && !address.isAnyLocalAddress()) {
                    String host = address.getHostAddress();
                    if (host != null && !host.trim().isEmpty()) {
                        out.add(host.trim());
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // Missing/ambiguous link addresses stay unknown.
        }
    }
}
