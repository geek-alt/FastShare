package com.fastshare.app;

import java.util.ArrayList;
import java.util.List;

/**
 * Privacy-safe private evidence snapshot included in the bridge status reply.
 * Exactly ten keys are emitted; unknown values are JSON null. No SSID, MAC,
 * interface name, logs or inferred rates.
 *
 * <p>Evidence is only populated when the supplied active group is validated
 * as belonging to this session:
 * <ul>
 *   <li>Android GO: local group owner, ephemeral credentials match, group
 *       formed with consistent GO role, exactly one connected client and one
 *       attributable peer IP endpoint.</li>
 *   <li>Join: local client, group owner equals the selected GO peer, group
 *       formed with consistent client role, one group-owner IP endpoint and no
 *       conflict with the owner device IP when available.</li>
 * </ul>
 * Ambiguous groups, peers, interfaces or IPv4 candidates yield null (or the
 * whole evidence object unknown), never a first-choice pick.
 *
 * <p>{@code group_member=true} means only that the framework-supplied current
 * group snapshot was validated as this session's group with a single
 * attributable endpoint. It is distinct from authenticated payload exchange,
 * reachability, or proof that traffic used a direct path.
 */
final class WifiDirectEvidence {
    final String localIp;
    final String peerIp;
    final Integer interfaceIndex;
    final Long txBytes;
    final Long rxBytes;
    final Integer frequencyMhz;
    final Integer widthMhz;
    final Double txMbps;
    final Double rxMbps;
    final Boolean groupMember;

    /** Raw, unselected facts gathered read-only from the supplied group/LinkProperties. */
    static final class Facts {
        final P2pGroupSnapshotDecoder.GroupSnapshot snapshot;
        final boolean expectAndroidGo;
        final boolean localIsGroupOwner;
        final boolean credentialsMatch;
        final boolean ownerMatchesSelectedPeer;
        final boolean groupFormed;
        final Boolean infoIsGroupOwner;
        final String groupOwnerIp;
        final boolean ownerIpConflict;
        final int connectedClientCount;
        final List<String> connectedClientIps;
        final int matchedLinkProperties;
        final List<String> localIpv4Candidates;
        final Integer interfaceIndex;
        final Long txBytes;
        final Long rxBytes;

        Facts(P2pGroupSnapshotDecoder.GroupSnapshot snapshot, boolean expectAndroidGo,
                boolean localIsGroupOwner, boolean credentialsMatch,
                boolean ownerMatchesSelectedPeer, boolean groupFormed, Boolean infoIsGroupOwner,
                String groupOwnerIp, boolean ownerIpConflict, int connectedClientCount,
                List<String> connectedClientIps, int matchedLinkProperties,
                List<String> localIpv4Candidates, Integer interfaceIndex, Long txBytes,
                Long rxBytes) {
            this.snapshot = snapshot;
            this.expectAndroidGo = expectAndroidGo;
            this.localIsGroupOwner = localIsGroupOwner;
            this.credentialsMatch = credentialsMatch;
            this.ownerMatchesSelectedPeer = ownerMatchesSelectedPeer;
            this.groupFormed = groupFormed;
            this.infoIsGroupOwner = infoIsGroupOwner;
            this.groupOwnerIp = groupOwnerIp;
            this.ownerIpConflict = ownerIpConflict;
            this.connectedClientCount = connectedClientCount;
            this.connectedClientIps = connectedClientIps == null
                    ? new ArrayList<>() : new ArrayList<>(connectedClientIps);
            this.matchedLinkProperties = matchedLinkProperties;
            this.localIpv4Candidates = localIpv4Candidates == null
                    ? new ArrayList<>() : new ArrayList<>(localIpv4Candidates);
            this.interfaceIndex = interfaceIndex;
            this.txBytes = txBytes;
            this.rxBytes = rxBytes;
        }
    }

    WifiDirectEvidence(String localIp, String peerIp, Integer interfaceIndex, Long txBytes,
            Long rxBytes, Integer frequencyMhz, Integer widthMhz, Double txMbps, Double rxMbps,
            Boolean groupMember) {
        this.localIp = safeText(localIp);
        this.peerIp = safeText(peerIp);
        this.interfaceIndex = interfaceIndex != null && interfaceIndex >= 0 ? interfaceIndex : null;
        this.txBytes = txBytes != null && txBytes >= 0L ? txBytes : null;
        this.rxBytes = rxBytes != null && rxBytes >= 0L ? rxBytes : null;
        this.frequencyMhz = frequencyMhz != null && frequencyMhz > 0 ? frequencyMhz : null;
        this.widthMhz = widthMhz;
        this.txMbps = txMbps;
        this.rxMbps = rxMbps;
        this.groupMember = groupMember;
    }

    static WifiDirectEvidence unknown() {
        return new WifiDirectEvidence(null, null, null, null, null, null, null, null, null, null);
    }

    /**
     * Validates session membership/role/endpoint and returns evidence, or
     * unknown when anything is missing, inconsistent or ambiguous.
     */
    static WifiDirectEvidence from(Facts facts) {
        if (facts == null) {
            return unknown();
        }
        P2pGroupSnapshotDecoder.GroupSnapshot snapshot = facts.snapshot;
        if (snapshot == null || !snapshot.available
                || snapshot.groupOwner != facts.localIsGroupOwner) {
            return unknown();
        }

        String validatedPeerIp;
        if (facts.expectAndroidGo) {
            boolean valid = facts.localIsGroupOwner
                    && facts.credentialsMatch
                    && facts.groupFormed
                    && Boolean.TRUE.equals(facts.infoIsGroupOwner)
                    && facts.connectedClientCount == 1
                    && facts.connectedClientIps.size() == 1
                    && nonEmptyText(facts.connectedClientIps.get(0));
            if (!valid) {
                return unknown();
            }
            validatedPeerIp = facts.connectedClientIps.get(0);
        } else {
            boolean valid = !facts.localIsGroupOwner
                    && facts.ownerMatchesSelectedPeer
                    && facts.groupFormed
                    && Boolean.FALSE.equals(facts.infoIsGroupOwner)
                    && nonEmptyText(facts.groupOwnerIp)
                    && !facts.ownerIpConflict;
            if (!valid) {
                return unknown();
            }
            validatedPeerIp = facts.groupOwnerIp;
        }

        Integer frequency = null;
        if (snapshot.frequencyUnavailableReason == null && snapshot.frequencyMhz > 0) {
            frequency = snapshot.frequencyMhz;
        }
        P2pGroupSnapshotDecoder.ConnectionInfo radioInfo = null;
        if (facts.expectAndroidGo) {
            List<P2pGroupSnapshotDecoder.PeerLink> links = snapshot.peerLinks;
            if (links != null && links.size() == 1 && links.get(0) != null) {
                radioInfo = links.get(0).connectionInfo;
            }
        } else {
            radioInfo = snapshot.clientConnectionInfo;
        }
        Integer width = radioInfo == null ? null : widthMhz(radioInfo.channelWidth);

        // Link/interface evidence only from a single unambiguous LinkProperties match.
        String localIp = null;
        Integer ifaceIndex = null;
        Long tx = null;
        Long rx = null;
        if (facts.matchedLinkProperties == 1) {
            if (facts.localIpv4Candidates.size() == 1) {
                localIp = safeText(facts.localIpv4Candidates.get(0));
            }
            ifaceIndex = facts.interfaceIndex;
            tx = facts.txBytes;
            rx = facts.rxBytes;
        }
        // tx_mbps/rx_mbps are not exposed by public P2P APIs; never inferred.
        return new WifiDirectEvidence(localIp, validatedPeerIp, ifaceIndex, tx, rx,
                frequency, width, null, null, Boolean.TRUE);
    }

    private static Integer widthMhz(int channelWidth) {
        switch (channelWidth) {
            case P2pGroupSnapshotDecoder.WIDTH_20MHZ:
                return 20;
            case P2pGroupSnapshotDecoder.WIDTH_40MHZ:
                return 40;
            case P2pGroupSnapshotDecoder.WIDTH_80MHZ:
                return 80;
            case P2pGroupSnapshotDecoder.WIDTH_160MHZ:
                return 160;
            case P2pGroupSnapshotDecoder.WIDTH_80MHZ_PLUS_MHZ:
                // 80+80 MHz is not contiguous 160 MHz; numeric width_mhz stays unknown.
                return null;
            case P2pGroupSnapshotDecoder.WIDTH_320MHZ:
                return 320;
            default:
                return null;
        }
    }

    private static String safeText(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty() || trimmed.length() > 64) {
            return null;
        }
        return trimmed;
    }

    private static boolean nonEmptyText(String value) {
        return safeText(value) != null;
    }

    String toJson() {
        return toDiagJson().done();
    }

    DiagJson toDiagJson() {
        DiagJson j = new DiagJson();
        j.put("local_ip", localIp);
        j.put("peer_ip", peerIp);
        putInt(j, "interface_index", interfaceIndex);
        putLong(j, "tx_bytes", txBytes);
        putLong(j, "rx_bytes", rxBytes);
        putInt(j, "frequency_mhz", frequencyMhz);
        putInt(j, "width_mhz", widthMhz);
        putDouble(j, "tx_mbps", txMbps);
        putDouble(j, "rx_mbps", rxMbps);
        if (groupMember == null) {
            j.put("group_member", (String) null);
        } else {
            j.put("group_member", groupMember.booleanValue());
        }
        return j;
    }

    private static void putInt(DiagJson j, String key, Integer value) {
        if (value == null) {
            j.put(key, (String) null);
        } else {
            j.put(key, value.intValue());
        }
    }

    private static void putLong(DiagJson j, String key, Long value) {
        if (value == null) {
            j.put(key, (String) null);
        } else {
            j.put(key, value.longValue());
        }
    }

    private static void putDouble(DiagJson j, String key, Double value) {
        if (value == null) {
            j.put(key, (String) null);
        } else {
            j.put(key, value.doubleValue());
        }
    }
}
