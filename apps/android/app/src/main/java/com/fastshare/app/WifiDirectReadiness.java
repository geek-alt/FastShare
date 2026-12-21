package com.fastshare.app;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Pure evaluation for FastShare's read-only Wi-Fi Direct readiness check.
 *
 * <p>Inputs are only Android public status bits gathered by
 * {@link WifiDirectReadinessProbe}: SDK level, Wi-Fi Direct feature/system
 * service presence, a Wi-Fi station transport flag, Nearby Wi-Fi Devices
 * permission grant state, system Location Mode, an active VPN transport flag,
 * live read-only WifiP2pManager state/group responses, and a non-identifying
 * classification of whether public WifiInfo exposes a valid non-redacted
 * BSSID. No raw BSSID, addresses, peer identifiers or credentials are stored
 * in this model or shown in the dialog.
 *
 * <p>The check is diagnostic only. It never authorizes starting Wi-Fi Direct:
 * Windows AP identity and preservation checks on both peers must be verified
 * first, direct transfer remains unavailable, and public checks never prove
 * that station Wi-Fi and Wi-Fi Direct can operate at the same time or that
 * internet access stays intact.
 */
final class WifiDirectReadiness {
    static final int MIN_NEARBY_WIFI_SDK = 33;
    static final String DIALOG_TITLE = "Wi-Fi Direct check";
    static final String CHECKING_MESSAGE =
            "Checking current Wi-Fi Direct state (read-only)…\n\n"
                    + "No discovery, connection, permission request, setting change or group formation is made.";

    enum State {
        OK,
        BLOCKED,
        UNKNOWN,
        INFO,
        UNAVAILABLE
    }

    /** Non-identifying result of validating a public WifiInfo BSSID. */
    enum ApVerifiability {
        VERIFIABLE,
        UNKNOWN
    }

    enum GroupPresence {
        PRESENT,
        ABSENT,
        UNKNOWN
    }

    /** Distinguishes static prerequisites, live P2P state and AP evidence. */
    enum EvidenceLevel {
        NOT_READY,
        AP_IDENTITY_UNVERIFIED,
        PUBLIC_CHECKS_CLEAR
    }

    static final String KEY_P2P_SUPPORT = "p2p_support";
    static final String KEY_WIFI_STATION = "wifi_station";
    static final String KEY_NEARBY_PERMISSION = "nearby_wifi_permission";
    static final String KEY_LOCATION_MODE = "location_mode";
    static final String KEY_VPN = "vpn";
    static final String KEY_P2P_ENABLED = "p2p_enabled";
    static final String KEY_GROUP_PRESENT = "group_present";
    static final String KEY_AP_IDENTITY = "ap_identity";
    static final String KEY_DIRECT_TRANSFER = "direct_transfer";

    /** Live WifiP2pManager responses; null means unknown/unavailable. */
    static final class LiveEvidence {
        final Boolean p2pEnabled;
        final Boolean groupInfoPresent;
        final Boolean connectionGroupFormed;

        LiveEvidence(Boolean p2pEnabled, Boolean groupInfoPresent,
                     Boolean connectionGroupFormed) {
            this.p2pEnabled = p2pEnabled;
            this.groupInfoPresent = groupInfoPresent;
            this.connectionGroupFormed = connectionGroupFormed;
        }
    }

    /** Public Android status only: no names, addresses, raw BSSID or keys. */
    static final class Facts {
        final int sdkInt;
        final boolean p2pFeature;
        final boolean p2pManager;
        final Boolean wifiStationConnected;
        final Boolean nearbyWifiGranted;
        final Boolean locationModeEnabled;
        final Boolean vpnActive;
        final Boolean p2pEnabled;
        final Boolean groupInfoPresent;
        final Boolean connectionGroupFormed;
        final ApVerifiability apVerifiability;

        /** Static/public snapshot with live P2P responses and AP evidence unknown. */
        Facts(int sdkInt, boolean p2pFeature, boolean p2pManager,
              Boolean wifiStationConnected, Boolean nearbyWifiGranted,
              Boolean locationModeEnabled, Boolean vpnActive) {
            this(sdkInt, p2pFeature, p2pManager, wifiStationConnected, nearbyWifiGranted,
                    locationModeEnabled, vpnActive, null, null, null, ApVerifiability.UNKNOWN);
        }

        Facts(int sdkInt, boolean p2pFeature, boolean p2pManager,
              Boolean wifiStationConnected, Boolean nearbyWifiGranted,
              Boolean locationModeEnabled, Boolean vpnActive,
              Boolean p2pEnabled, Boolean groupInfoPresent,
              Boolean connectionGroupFormed, ApVerifiability apVerifiability) {
            this.sdkInt = sdkInt;
            this.p2pFeature = p2pFeature;
            this.p2pManager = p2pManager;
            this.wifiStationConnected = wifiStationConnected;
            this.nearbyWifiGranted = nearbyWifiGranted;
            this.locationModeEnabled = locationModeEnabled;
            this.vpnActive = vpnActive;
            this.p2pEnabled = p2pEnabled;
            this.groupInfoPresent = groupInfoPresent;
            this.connectionGroupFormed = connectionGroupFormed;
            this.apVerifiability = apVerifiability == null
                    ? ApVerifiability.UNKNOWN : apVerifiability;
        }

        Facts withLive(LiveEvidence live) {
            LiveEvidence evidence = live == null
                    ? new LiveEvidence(null, null, null) : live;
            return new Facts(sdkInt, p2pFeature, p2pManager, wifiStationConnected,
                    nearbyWifiGranted, locationModeEnabled, vpnActive,
                    evidence.p2pEnabled, evidence.groupInfoPresent,
                    evidence.connectionGroupFormed, apVerifiability);
        }
    }

    static final class Check {
        final String key;
        final String label;
        final String status;
        final State state;
        final boolean blocking;

        Check(String key, String label, String status, State state, boolean blocking) {
            this.key = key;
            this.label = label;
            this.status = status;
            this.state = state;
            this.blocking = blocking;
        }
    }

    static final class Result {
        final List<Check> checks;
        final String dialogTitle;
        final boolean prerequisitesMet;
        final boolean liveP2pReady;
        final GroupPresence groupPresence;
        final ApVerifiability apVerifiability;
        final EvidenceLevel evidenceLevel;
        final boolean directTransferAvailable;
        final String summary;
        final String dialogMessage;

        Result(List<Check> checks, boolean prerequisitesMet, boolean liveP2pReady,
               GroupPresence groupPresence, ApVerifiability apVerifiability,
               EvidenceLevel evidenceLevel, String summary, String dialogMessage) {
            this.checks = Collections.unmodifiableList(new ArrayList<>(checks));
            this.dialogTitle = DIALOG_TITLE;
            this.prerequisitesMet = prerequisitesMet;
            this.liveP2pReady = liveP2pReady;
            this.groupPresence = groupPresence;
            this.apVerifiability = apVerifiability;
            this.evidenceLevel = evidenceLevel;
            this.directTransferAvailable = false;
            this.summary = summary;
            this.dialogMessage = dialogMessage;
        }

        Check check(String key) {
            for (Check check : checks) {
                if (check.key.equals(key)) {
                    return check;
                }
            }
            return null;
        }
    }

    private WifiDirectReadiness() {
    }

    /**
     * Reduces a public WifiInfo BSSID string to a non-identifying validity
     * classification. The raw value is never returned, stored or printed.
     * Missing, redacted (including Android's 02:00:00:00:00:00 placeholder),
     * malformed, multicast, all-zero and broadcast values are unknown.
     */
    static ApVerifiability classifyBssid(String bssid) {
        if (bssid == null) {
            return ApVerifiability.UNKNOWN;
        }
        String value = bssid.trim();
        if (value.length() != 17) {
            return ApVerifiability.UNKNOWN;
        }
        int[] octets = new int[6];
        for (int index = 0; index < 6; index++) {
            int offset = index * 3;
            if (offset + 1 >= value.length()) {
                return ApVerifiability.UNKNOWN;
            }
            int high = Character.digit(value.charAt(offset), 16);
            int low = Character.digit(value.charAt(offset + 1), 16);
            if (high < 0 || low < 0) {
                return ApVerifiability.UNKNOWN;
            }
            if (index < 5 && value.charAt(offset + 2) != ':') {
                return ApVerifiability.UNKNOWN;
            }
            octets[index] = (high << 4) | low;
        }
        boolean allZero = true;
        boolean broadcast = true;
        for (int octet : octets) {
            if (octet != 0) {
                allZero = false;
            }
            if (octet != 0xFF) {
                broadcast = false;
            }
        }
        boolean androidRedactedPlaceholder = octets[0] == 0x02
                && octets[1] == 0 && octets[2] == 0 && octets[3] == 0
                && octets[4] == 0 && octets[5] == 0;
        boolean multicast = (octets[0] & 0x01) != 0;
        if (allZero || broadcast || androidRedactedPlaceholder || multicast) {
            return ApVerifiability.UNKNOWN;
        }
        return ApVerifiability.VERIFIABLE;
    }

    /**
     * Combines requestGroupInfo (null/non-null group) and requestConnectionInfo
     * (WifiP2pInfo.groupFormed) without reading any peer identifier. Missing
     * or conflicting evidence is unknown; a lone positive report is present;
     * absent requires both APIs to report no group.
     */
    static GroupPresence resolveGroupPresence(Boolean groupInfoPresent,
                                              Boolean connectionGroupFormed) {
        if (groupInfoPresent == null && connectionGroupFormed == null) {
            return GroupPresence.UNKNOWN;
        }
        if (groupInfoPresent != null && connectionGroupFormed != null) {
            if (groupInfoPresent.equals(connectionGroupFormed)) {
                return groupInfoPresent ? GroupPresence.PRESENT : GroupPresence.ABSENT;
            }
            return GroupPresence.UNKNOWN;
        }
        Boolean known = groupInfoPresent != null ? groupInfoPresent : connectionGroupFormed;
        return Boolean.TRUE.equals(known) ? GroupPresence.PRESENT : GroupPresence.UNKNOWN;
    }

    /**
     * Evaluates the public status snapshot. Unknown or missing required
     * evidence fails closed; VPN presence is informational and never blocks
     * or satisfies the check. Direct transfer is always unavailable.
     */
    static Result evaluate(Facts facts) {
        if (facts == null) {
            throw new IllegalArgumentException("facts required");
        }
        GroupPresence groupPresence = resolveGroupPresence(
                facts.groupInfoPresent, facts.connectionGroupFormed);
        List<Check> checks = new ArrayList<>(9);
        checks.add(p2pSupport(facts));
        checks.add(wifiStation(facts));
        checks.add(nearbyPermission(facts));
        checks.add(locationMode(facts));
        checks.add(p2pEnabledState(facts));
        checks.add(groupPresenceState(groupPresence));
        checks.add(apIdentityState(facts.apVerifiability));
        checks.add(vpn(facts));
        checks.add(directTransfer());

        boolean requiredMet = true;
        for (Check check : checks) {
            if (check.blocking && check.state != State.OK) {
                requiredMet = false;
                break;
            }
        }
        boolean liveP2pReady = Boolean.TRUE.equals(facts.p2pEnabled)
                && groupPresence == GroupPresence.ABSENT;
        EvidenceLevel evidenceLevel;
        if (!requiredMet || !liveP2pReady) {
            evidenceLevel = EvidenceLevel.NOT_READY;
        } else if (facts.apVerifiability != ApVerifiability.VERIFIABLE) {
            evidenceLevel = EvidenceLevel.AP_IDENTITY_UNVERIFIED;
        } else {
            evidenceLevel = EvidenceLevel.PUBLIC_CHECKS_CLEAR;
        }
        String summary = summaryFor(requiredMet, evidenceLevel);
        return new Result(checks, requiredMet, liveP2pReady, groupPresence,
                facts.apVerifiability, evidenceLevel, summary,
                dialogMessage(checks, summary));
    }

    private static String summaryFor(boolean prerequisitesMet, EvidenceLevel level) {
        if (!prerequisitesMet) {
            return "Not ready yet — one or more required items above need attention.";
        }
        if (level == EvidenceLevel.AP_IDENTITY_UNVERIFIED) {
            return "Basic public prerequisites look met and Android reports Wi-Fi Direct enabled with no group, but the current Wi-Fi access point can't be verified from public WifiInfo.";
        }
        if (level == EvidenceLevel.PUBLIC_CHECKS_CLEAR) {
            return "Basic public prerequisites and live Wi-Fi Direct state look clear — not a connection test and not a guarantee of simultaneous Wi-Fi and Wi-Fi Direct operation or unchanged internet access.";
        }
        return "Basic public prerequisites look met, but Android's live Wi-Fi Direct state is not clear (see above).";
    }

    private static Check p2pSupport(Facts facts) {
        if (facts.p2pFeature && facts.p2pManager) {
            return new Check(KEY_P2P_SUPPORT, "Wi-Fi Direct support",
                    "Available — hardware feature and system service present",
                    State.OK, true);
        }
        String status;
        if (!facts.p2pFeature && !facts.p2pManager) {
            status = "Unavailable — hardware feature not reported and system service missing";
        } else if (!facts.p2pFeature) {
            status = "Unavailable — hardware feature not reported";
        } else {
            status = "Unavailable — system service missing";
        }
        return new Check(KEY_P2P_SUPPORT, "Wi-Fi Direct support", status,
                State.BLOCKED, true);
    }

    private static Check wifiStation(Facts facts) {
        if (facts.wifiStationConnected == null) {
            return new Check(KEY_WIFI_STATION, "Wi-Fi station connection",
                    "Unknown — couldn't read Wi-Fi connection state", State.UNKNOWN, true);
        }
        if (facts.wifiStationConnected) {
            return new Check(KEY_WIFI_STATION, "Wi-Fi station connection",
                    "Connected", State.OK, true);
        }
        return new Check(KEY_WIFI_STATION, "Wi-Fi station connection",
                "Not connected — connect to Wi-Fi first", State.BLOCKED, true);
    }

    private static Check nearbyPermission(Facts facts) {
        if (facts.sdkInt < MIN_NEARBY_WIFI_SDK) {
            return new Check(KEY_NEARBY_PERMISSION, "Nearby Wi-Fi Devices permission",
                    "Unavailable — needs Android 13+", State.BLOCKED, true);
        }
        if (facts.nearbyWifiGranted == null) {
            return new Check(KEY_NEARBY_PERMISSION, "Nearby Wi-Fi Devices permission",
                    "Unknown — couldn't read permission status", State.UNKNOWN, true);
        }
        if (facts.nearbyWifiGranted) {
            return new Check(KEY_NEARBY_PERMISSION, "Nearby Wi-Fi Devices permission",
                    "Granted", State.OK, true);
        }
        return new Check(KEY_NEARBY_PERMISSION, "Nearby Wi-Fi Devices permission",
                "Not granted — this read-only check won't request it",
                State.BLOCKED, true);
    }

    private static Check locationMode(Facts facts) {
        if (facts.locationModeEnabled == null) {
            return new Check(KEY_LOCATION_MODE, "Location Mode (peer discovery)",
                    "Unknown — couldn't read system Location Mode", State.UNKNOWN, true);
        }
        if (facts.locationModeEnabled) {
            return new Check(KEY_LOCATION_MODE, "Location Mode (peer discovery)",
                    "On", State.OK, true);
        }
        return new Check(KEY_LOCATION_MODE, "Location Mode (peer discovery)",
                "Off — Wi-Fi Direct discovery requires Location Mode", State.BLOCKED, true);
    }

    private static Check p2pEnabledState(Facts facts) {
        if (facts.p2pEnabled == null) {
            return new Check(KEY_P2P_ENABLED, "Current Wi-Fi Direct state",
                    "Unknown — Android did not report it", State.UNKNOWN, false);
        }
        if (facts.p2pEnabled) {
            return new Check(KEY_P2P_ENABLED, "Current Wi-Fi Direct state",
                    "Enabled", State.OK, false);
        }
        return new Check(KEY_P2P_ENABLED, "Current Wi-Fi Direct state",
                "Disabled", State.BLOCKED, false);
    }

    private static Check groupPresenceState(GroupPresence presence) {
        if (presence == GroupPresence.PRESENT) {
            return new Check(KEY_GROUP_PRESENT, "Wi-Fi Direct group",
                    "Present — an existing group was reported; nothing was changed",
                    State.INFO, false);
        }
        if (presence == GroupPresence.ABSENT) {
            return new Check(KEY_GROUP_PRESENT, "Wi-Fi Direct group",
                    "None reported", State.OK, false);
        }
        return new Check(KEY_GROUP_PRESENT, "Wi-Fi Direct group",
                "Unknown — responses were missing or inconsistent", State.UNKNOWN, false);
    }

    private static Check apIdentityState(ApVerifiability verifiability) {
        if (verifiability == ApVerifiability.VERIFIABLE) {
            return new Check(KEY_AP_IDENTITY, "Current Wi-Fi access point verifiability",
                    "Verifiable — public WifiInfo returned a valid non-redacted BSSID (not shown or stored)",
                    State.OK, false);
        }
        return new Check(KEY_AP_IDENTITY, "Current Wi-Fi access point verifiability",
                "Unknown — public WifiInfo BSSID is redacted or unavailable",
                State.UNKNOWN, false);
    }

    private static Check vpn(Facts facts) {
        String status;
        if (facts.vpnActive == null) {
            status = "Unknown — informational only";
        } else if (facts.vpnActive) {
            status = "Active — informational only; not changed or bypassed";
        } else {
            status = "Not detected — informational only";
        }
        return new Check(KEY_VPN, "Active VPN (informational)", status, State.INFO, false);
    }

    private static Check directTransfer() {
        return new Check(KEY_DIRECT_TRANSFER, "Direct transfer",
                "Unavailable — Windows AP identity and preservation checks on both peers are not yet verified",
                State.UNAVAILABLE, false);
    }

    private static String dialogMessage(List<Check> checks, String summary) {
        StringBuilder out = new StringBuilder();
        out.append("Read-only check of Android public status. Nothing was discovered, connected, requested or changed.\n\n")
                .append(summary);
        for (Check check : checks) {
            out.append("\n• ").append(check.label).append(": ").append(check.status);
        }
        out.append("\n\nDirect transfer unavailable — FastShare cannot start Wi-Fi Direct yet: Windows AP identity and preservation checks on both peers must be verified first. ")
                .append("Wi-Fi Direct aims to share directly while keeping your internet on; it is separate from \"No router?\" (Offline Wi-Fi), which uses a local-only hotspot.")
                .append("\n\nThis check does not prove that Wi-Fi and Wi-Fi Direct can run at the same time or that internet access stays on (active VPN is informational only). ")
                .append("The WifiInfo BSSID is only validated, never shown or stored; no peer identifiers are shown.")
                .append("\n\nFor sharing now, use normal Wi-Fi (LAN) or USB.");
        return out.toString();
    }
}
