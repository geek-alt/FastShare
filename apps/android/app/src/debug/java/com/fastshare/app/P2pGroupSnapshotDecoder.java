package com.fastshare.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Debug-only, offline decoder for an already supplied API 37
 * {@code WifiP2pGroup} snapshot. Pure Java (no Android calls at decode time)
 * so JVM unit tests exercise the exact mapper used on device.
 *
 * <p>Confirmed Android SDK 37 semantics (from the API 37 reference/AOSP):
 * <ul>
 *   <li>{@code WifiP2pGroup.getFrequency()} returns the group operating
 *       frequency in MHz; the no-arg object default is 0. Non-positive values
 *       are reported unavailable and no width/band/rate is guessed.</li>
 *   <li>{@code WifiP2pGroup.isGroupOwner()} reports the local device role.</li>
 *   <li>{@code WifiP2pGroup.getWifiP2pGroupClientConnectionInfo()} returns
 *       this device's connection info when it is a client, and null for a
 *       group owner.</li>
 *   <li>{@code WifiP2pDevice.getWifiP2pConnectionInfo()} returns the connected
 *       client device's connection info when the device is part of the group.
 *       A local group owner therefore reads each connected client device from
 *       {@code WifiP2pGroup.getClientList()}.</li>
 *   <li>{@code WifiP2pConnectionInfo.getChannelWidth()} returns
 *       {@code ScanResult.CHANNEL_WIDTH_*}: 20MHz=0, 40MHz=1, 80MHz=2,
 *       160MHz=3, 80+80MHz=4, 320MHz=5. Code 3 and code 4 stay distinct.</li>
 *   <li>{@code getTxNss()/getRxNss()} return the maximum transmit/receive
 *       spatial streams: 0 is {@code UNSPECIFIED} (unavailable), 1..4 are
 *       observed maxima; other values are reported unknown.</li>
 *   <li>{@code getWifiStandard()} returns {@code ScanResult.WIFI_STANDARD_*}:
 *       UNKNOWN=0, LEGACY=1, 11N=4, 11AC=5, 11AX=6, 11AD=7, 11BE=8.</li>
 * </ul>
 *
 * <p>Privacy: snapshots carry only these numeric caps plus the local role;
 * device addresses/names, SSID/network name, passphrase, interface, BSSID,
 * IP addresses, network ids and owner/client identities are never read,
 * stored or emitted. Nothing is requested from the platform: these are
 * observed framework-reported values, not requested or negotiated settings
 * and not throughput guarantees. Data rates are never inferred.
 */
public final class P2pGroupSnapshotDecoder {
    public static final String SCHEMA = "fastshare.p2p_group_observation.v1";

    // ScanResult.CHANNEL_WIDTH_* on API 37.
    public static final int WIDTH_20MHZ = 0;
    public static final int WIDTH_40MHZ = 1;
    public static final int WIDTH_80MHZ = 2;
    public static final int WIDTH_160MHZ = 3;
    public static final int WIDTH_80MHZ_PLUS_MHZ = 4;
    public static final int WIDTH_320MHZ = 5;

    // ScanResult.WIFI_STANDARD_* on API 37.
    public static final int STANDARD_UNKNOWN = 0;
    public static final int STANDARD_LEGACY = 1;
    public static final int STANDARD_11N = 4;
    public static final int STANDARD_11AC = 5;
    public static final int STANDARD_11AX = 6;
    public static final int STANDARD_11AD = 7;
    public static final int STANDARD_11BE = 8;

    /** WifiP2pConnectionInfo.UNSPECIFIED on API 37. */
    public static final int NSS_UNSPECIFIED = 0;
    /** Documented upper bound of getTxNss()/getRxNss(). */
    public static final int NSS_MAX_STREAMS = 4;

    private static final String SOURCE_CLIENT =
            "WifiP2pGroup.getWifiP2pGroupClientConnectionInfo";
    private static final String SOURCE_PEER = "WifiP2pDevice.getWifiP2pConnectionInfo";
    private static final String NOT_INFERRED = "NOT_INFERRED";

    private P2pGroupSnapshotDecoder() {
    }

    /** Raw numeric getter values from one API 37 WifiP2pConnectionInfo. */
    public static final class ConnectionInfo {
        public final int channelWidth;
        public final int txNss;
        public final int rxNss;
        public final int wifiStandard;

        public ConnectionInfo(int channelWidth, int txNss, int rxNss, int wifiStandard) {
            this.channelWidth = channelWidth;
            this.txNss = txNss;
            this.rxNss = rxNss;
            this.wifiStandard = wifiStandard;
        }
    }

    /**
     * Observed info for one connected client peer of a local group owner.
     * {@code peerSlot} is only the 0-based ordinal among connected peers in
     * the supplied snapshot; it is never a device address or name.
     */
    public static final class PeerLink {
        public final int peerSlot;
        public final ConnectionInfo connectionInfo;

        public PeerLink(int peerSlot, ConnectionInfo connectionInfo) {
            this.peerSlot = peerSlot;
            this.connectionInfo = connectionInfo;
        }
    }

    /** Whitelisted snapshot of an already supplied WifiP2pGroup. */
    public static final class GroupSnapshot {
        public final boolean available;
        public final String unavailableReason;
        public final int frequencyMhz;
        /** Non-null when frequency could not be read at all (API below 29 or getter failure). */
        public final String frequencyUnavailableReason;
        public final boolean groupOwner;
        /** From getWifiP2pGroupClientConnectionInfo() when local role is client. */
        public final ConnectionInfo clientConnectionInfo;
        /** From getWifiP2pConnectionInfo() on connected client peers when local role is GO. */
        public final List<PeerLink> peerLinks;
        public final int connectedPeerCount;
        public final int connectedPeersWithoutInfo;
        /** Non-null when the API 37 connection-info read could not run. */
        public final String connectionInfoUnavailableReason;

        private GroupSnapshot(boolean available, String unavailableReason, int frequencyMhz,
                String frequencyUnavailableReason, boolean groupOwner,
                ConnectionInfo clientConnectionInfo, List<PeerLink> peerLinks,
                int connectedPeerCount, int connectedPeersWithoutInfo,
                String connectionInfoUnavailableReason) {
            this.available = available;
            this.unavailableReason = unavailableReason;
            this.frequencyMhz = frequencyMhz;
            this.frequencyUnavailableReason = frequencyUnavailableReason;
            this.groupOwner = groupOwner;
            this.clientConnectionInfo = clientConnectionInfo;
            this.peerLinks = peerLinks;
            this.connectedPeerCount = connectedPeerCount;
            this.connectedPeersWithoutInfo = connectedPeersWithoutInfo;
            this.connectionInfoUnavailableReason = connectionInfoUnavailableReason;
        }

        public static GroupSnapshot unavailable(String reason) {
            return new GroupSnapshot(false, reason == null ? "snapshot_not_supplied" : reason,
                    0, null, false, null, Collections.emptyList(), 0, 0, null);
        }

        public static GroupSnapshot of(int frequencyMhz, boolean groupOwner,
                ConnectionInfo clientConnectionInfo, List<PeerLink> peerLinks,
                int connectedPeerCount, int connectedPeersWithoutInfo,
                String connectionInfoUnavailableReason) {
            return ofWithFrequencyUnavailable(null, frequencyMhz, groupOwner, clientConnectionInfo,
                    peerLinks, connectedPeerCount, connectedPeersWithoutInfo,
                    connectionInfoUnavailableReason);
        }

        /** Frequency could not be read (for example API below 29); role/info may still be observed. */
        public static GroupSnapshot ofWithFrequencyUnavailable(String frequencyUnavailableReason,
                int frequencyMhz, boolean groupOwner, ConnectionInfo clientConnectionInfo,
                List<PeerLink> peerLinks, int connectedPeerCount, int connectedPeersWithoutInfo,
                String connectionInfoUnavailableReason) {
            List<PeerLink> copy = peerLinks == null
                    ? Collections.emptyList()
                    : Collections.unmodifiableList(new ArrayList<>(peerLinks));
            return new GroupSnapshot(true, null, frequencyMhz,
                    frequencyUnavailableReason == null ? null : frequencyUnavailableReason,
                    groupOwner, clientConnectionInfo, copy, Math.max(0, connectedPeerCount),
                    Math.max(0, connectedPeersWithoutInfo), connectionInfoUnavailableReason);
        }
    }

    /** Decodes a supplied snapshot to one privacy-safe JSON string. Never touches Android APIs. */
    public static String decodeToJson(GroupSnapshot snapshot) {
        return buildJson(snapshot).done();
    }

    static DiagJson buildJson(GroupSnapshot snapshot) {
        DiagJson root = new DiagJson();
        root.put("schema", SCHEMA);
        root.put("api", 37);
        root.put("debug_only", true);
        root.put("decoder_action", "decode_supplied_snapshot_only");
        root.put("radio_requests_made", false);
        root.put("source", "supplied_wifi_p2p_group_snapshot");
        root.put("semantics", semantics());
        root.put("requested", requested());
        root.put("observed", observed(snapshot));
        root.put("not_inferred", notInferred());
        return root;
    }

    private static DiagJson semantics() {
        DiagJson s = new DiagJson();
        s.put("channel_width_enum",
                "ScanResult.CHANNEL_WIDTH_*: 20MHz=0,40MHz=1,80MHz=2,160MHz=3,80+80MHz=4,320MHz=5");
        s.put("max_nss",
                "WifiP2pConnectionInfo.getTxNss/getRxNss: 0=UNSPECIFIED/unavailable,1..4=max spatial streams");
        s.put("wifi_standard_enum",
                "ScanResult.WIFI_STANDARD_*: UNKNOWN=0,LEGACY=1,11N=4,11AC=5,11AX=6,11AD=7,11BE=8");
        s.put("unspecified_zero",
                "WifiP2pConnectionInfo.UNSPECIFIED=0; getChannelWidth 0 is documented as CHANNEL_WIDTH_20MHZ, getWifiStandard 0 as WIFI_STANDARD_UNKNOWN, NSS 0 as UNSPECIFIED/unavailable");
        s.put("source_apis",
                "API 37: WifiP2pGroup.getFrequency/isGroupOwner/getWifiP2pGroupClientConnectionInfo/getClientList; WifiP2pDevice.getWifiP2pConnectionInfo");
        return s;
    }

    private static DiagJson requested() {
        DiagJson r = new DiagJson();
        r.put("status", "NOT_AVAILABLE_IN_SNAPSHOT");
        r.put("fields", (String) null);
        r.put("reason",
                "WifiP2pGroup/WifiP2pConnectionInfo contain observed framework values only; no requested PHY, width, NSS, standard or rate fields exist and this decoder makes no requests");
        return r;
    }

    private static DiagJson notInferred() {
        DiagJson n = new DiagJson();
        n.put("status", NOT_INFERRED);
        n.put("data_rate", (String) null);
        n.put("width_from_frequency", (String) null);
        n.put("reason",
                "No rate or width is derived from frequency, standard or NSS; missing connection info and UNSPECIFIED values stay unavailable");
        return n;
    }

    private static DiagJson observed(GroupSnapshot snapshot) {
        DiagJson o = new DiagJson();
        if (snapshot == null || !snapshot.available) {
            String reason = snapshot == null ? "snapshot_not_supplied" : snapshot.unavailableReason;
            o.put("snapshot_available", false);
            o.put("group_frequency", frequencyUnavailable(reason));
            o.put("group_role", "unavailable");
            o.put("group_role_source", "WifiP2pGroup.isGroupOwner");
            o.put("client_connection_info", unavailableInfo(
                    "snapshot_unavailable:" + reason, SOURCE_CLIENT));
            o.put("group_owner_peer_connection_infos", unavailablePeers(reason));
            return o;
        }
        o.put("snapshot_available", true);
        o.put("group_frequency", snapshot.frequencyUnavailableReason != null
                ? frequencyUnavailable(snapshot.frequencyUnavailableReason)
                : frequency(snapshot.frequencyMhz));
        o.put("group_role", snapshot.groupOwner ? "group_owner" : "client");
        o.put("group_role_source", "WifiP2pGroup.isGroupOwner");
        if (snapshot.groupOwner) {
            o.put("client_connection_info", notApplicable(
                    "local_device_is_group_owner_api_returns_null", SOURCE_CLIENT));
            o.put("group_owner_peer_connection_infos", groupOwnerPeers(snapshot));
        } else {
            o.put("client_connection_info", clientConnectionInfo(snapshot));
            o.put("group_owner_peer_connection_infos", notApplicable(
                    "local_device_is_client", SOURCE_PEER));
        }
        return o;
    }

    private static DiagJson frequency(int rawMhz) {
        DiagJson f = new DiagJson();
        if (rawMhz > 0) {
            f.put("status", "observed");
            f.put("mhz", rawMhz);
        } else {
            f.put("status", "unavailable");
            f.put("raw", rawMhz);
            f.put("reason", "non_positive_frequency");
        }
        return f;
    }

    private static DiagJson frequencyUnavailable(String reason) {
        DiagJson f = new DiagJson();
        f.put("status", "unavailable");
        f.put("reason", reason);
        return f;
    }

    private static DiagJson clientConnectionInfo(GroupSnapshot snapshot) {
        if (snapshot.connectionInfoUnavailableReason != null) {
            return unavailableInfo(snapshot.connectionInfoUnavailableReason, SOURCE_CLIENT);
        }
        if (snapshot.clientConnectionInfo == null) {
            return unavailableInfo("null_from_framework_or_not_updated", SOURCE_CLIENT);
        }
        DiagJson c = connectionInfo(snapshot.clientConnectionInfo);
        c.put("source", SOURCE_CLIENT);
        return c;
    }

    private static DiagJson groupOwnerPeers(GroupSnapshot snapshot) {
        DiagJson g = new DiagJson();
        g.put("method", SOURCE_PEER);
        g.put("selection",
                "connected_client_peers_in_WifiP2pGroup.getClientList_status_CONNECTED");
        g.put("connected_peer_count", snapshot.connectedPeerCount);
        g.put("connected_peers_without_info", snapshot.connectedPeersWithoutInfo);
        List<DiagJson> peers = new ArrayList<>();
        for (PeerLink link : snapshot.peerLinks) {
            if (link == null) {
                continue;
            }
            DiagJson p = new DiagJson();
            p.put("peer_slot", link.peerSlot);
            if (link.connectionInfo == null) {
                p.put("connection_info", unavailableInfo("null_peer_connection_info", SOURCE_PEER));
            } else {
                DiagJson info = connectionInfo(link.connectionInfo);
                info.put("source", SOURCE_PEER);
                p.put("connection_info", info);
            }
            peers.add(p);
        }
        g.putArray("peers", peers);
        if (snapshot.connectionInfoUnavailableReason != null) {
            g.put("status", "unavailable");
            g.put("reason", snapshot.connectionInfoUnavailableReason);
        } else if (peers.isEmpty()) {
            g.put("status", "unavailable");
            g.put("reason", snapshot.connectedPeerCount == 0
                    ? "no_connected_peer_with_connection_info"
                    : "connected_peers_reported_null_connection_info");
        } else if (snapshot.connectedPeersWithoutInfo > 0) {
            g.put("status", "partial");
        } else {
            g.put("status", "observed");
        }
        return g;
    }

    private static DiagJson connectionInfo(ConnectionInfo info) {
        DiagJson c = new DiagJson();
        c.put("status", "observed");
        c.put("source_kind", "observed_framework_report_not_requested");
        c.put("channel_width", width(info.channelWidth));
        c.put("max_tx_nss", nss(info.txNss));
        c.put("max_rx_nss", nss(info.rxNss));
        c.put("wifi_standard", standard(info.wifiStandard));
        c.put("rates", NOT_INFERRED);
        return c;
    }

    private static DiagJson width(int raw) {
        DiagJson w = new DiagJson();
        w.put("raw", raw);
        switch (raw) {
            case WIDTH_20MHZ:
                w.put("status", "observed");
                w.put("enum", "CHANNEL_WIDTH_20MHZ");
                w.put("label", "20MHz");
                break;
            case WIDTH_40MHZ:
                w.put("status", "observed");
                w.put("enum", "CHANNEL_WIDTH_40MHZ");
                w.put("label", "40MHz");
                break;
            case WIDTH_80MHZ:
                w.put("status", "observed");
                w.put("enum", "CHANNEL_WIDTH_80MHZ");
                w.put("label", "80MHz");
                break;
            case WIDTH_160MHZ:
                w.put("status", "observed");
                w.put("enum", "CHANNEL_WIDTH_160MHZ");
                w.put("label", "160MHz");
                break;
            case WIDTH_80MHZ_PLUS_MHZ:
                w.put("status", "observed");
                w.put("enum", "CHANNEL_WIDTH_80MHZ_PLUS_MHZ");
                w.put("label", "80+80MHz");
                break;
            case WIDTH_320MHZ:
                w.put("status", "observed");
                w.put("enum", "CHANNEL_WIDTH_320MHZ");
                w.put("label", "320MHz");
                break;
            default:
                w.put("status", "unknown");
                w.put("enum", "UNKNOWN");
                w.put("label", "UNKNOWN(raw=" + raw + ")");
                w.put("reason", "unrecognized_channel_width_raw");
                break;
        }
        return w;
    }

    private static DiagJson nss(int raw) {
        DiagJson n = new DiagJson();
        n.put("raw", raw);
        if (raw == NSS_UNSPECIFIED) {
            n.put("status", "unavailable");
            n.put("reason", "UNSPECIFIED");
        } else if (raw >= 1 && raw <= NSS_MAX_STREAMS) {
            n.put("status", "observed");
            n.put("max_streams", raw);
        } else {
            n.put("status", "unknown");
            n.put("reason", "OUT_OF_RANGE_1_TO_4");
        }
        return n;
    }

    private static DiagJson standard(int raw) {
        DiagJson s = new DiagJson();
        s.put("raw", raw);
        switch (raw) {
            case STANDARD_UNKNOWN:
                s.put("status", "unknown");
                s.put("enum", "WIFI_STANDARD_UNKNOWN");
                s.put("label", "unknown");
                break;
            case STANDARD_LEGACY:
                s.put("status", "observed");
                s.put("enum", "WIFI_STANDARD_LEGACY");
                s.put("label", "legacy");
                break;
            case STANDARD_11N:
                s.put("status", "observed");
                s.put("enum", "WIFI_STANDARD_11N");
                s.put("label", "11n");
                break;
            case STANDARD_11AC:
                s.put("status", "observed");
                s.put("enum", "WIFI_STANDARD_11AC");
                s.put("label", "11ac");
                break;
            case STANDARD_11AX:
                s.put("status", "observed");
                s.put("enum", "WIFI_STANDARD_11AX");
                s.put("label", "11ax");
                break;
            case STANDARD_11AD:
                s.put("status", "observed");
                s.put("enum", "WIFI_STANDARD_11AD");
                s.put("label", "11ad");
                break;
            case STANDARD_11BE:
                s.put("status", "observed");
                s.put("enum", "WIFI_STANDARD_11BE");
                s.put("label", "11be");
                break;
            default:
                s.put("status", "unknown");
                s.put("enum", "UNKNOWN");
                s.put("label", "UNKNOWN(raw=" + raw + ")");
                s.put("reason", "unrecognized_wifi_standard_raw");
                break;
        }
        return s;
    }

    private static DiagJson notApplicable(String reason, String source) {
        DiagJson n = new DiagJson();
        n.put("status", "NOT_APPLICABLE");
        n.put("source", source);
        n.put("reason", reason);
        return n;
    }

    private static DiagJson unavailableInfo(String reason, String source) {
        DiagJson u = new DiagJson();
        u.put("status", "unavailable");
        u.put("source", source);
        u.put("reason", reason);
        return u;
    }

    private static DiagJson unavailablePeers(String reason) {
        DiagJson g = new DiagJson();
        g.put("status", "unavailable");
        g.put("method", SOURCE_PEER);
        g.put("selection",
                "connected_client_peers_in_WifiP2pGroup.getClientList_status_CONNECTED");
        g.put("connected_peer_count", 0);
        g.put("connected_peers_without_info", 0);
        g.putArray("peers", Collections.emptyList());
        g.put("reason", reason);
        return g;
    }
}
