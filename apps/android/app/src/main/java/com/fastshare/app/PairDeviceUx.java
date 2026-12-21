package com.fastshare.app;

/** Pure labels and friendly how-to copy for Android-to-Android/PC pairing UX. */
final class PairDeviceUx {
    static final String PAIR_DEVICE_LABEL = "Pair device";
    static final String PAIR_PC_LABEL = "Pair PC";
    static final String SHEET_TITLE = "Pair device";
    static final String SHEET_HOW_TO =
            "Use the same Wi-Fi on both devices. Scan the other device's QR code, show your own QR code for another Android to scan, or enter an invitation.";
    static final String SCAN_QR_LABEL = "Scan QR code";
    static final String SCAN_QR_DESCRIPTION =
            "Scan a pairing QR code from a PC or another Android";
    static final String SHOW_QR_LABEL = "Show my QR code";
    static final String SHOW_QR_DESCRIPTION =
            "Show my QR code for another Android on this Wi-Fi";
    static final String ENTER_INVITATION_LABEL = "Enter invitation";
    static final String ENTER_INVITATION_DESCRIPTION =
            "Enter a pairing invitation manually without using the camera";
    static final String CANCEL_LABEL = "Cancel";
    static final String HOST_QR_TITLE = "Show my QR code";
    static final String HOST_QR_HELP =
            "On the other Android, tap Pair device → Scan QR code. Keep both screens open until you confirm the matching code.";
    static final String HOST_QR_WAITING = "Waiting for the other Android to scan…";
    static final String HOST_QR_PREPARING = "Preparing a one-time QR code…";
    static final String HOST_QR_SECURE_NOTE =
            "One-time code for this Wi-Fi only · Screenshot blocked";
    static final String HOST_SUCCESS_LABEL = "Paired";

    private PairDeviceUx() {
    }

    static String pairActionLabel(boolean normalWifi) {
        return normalWifi ? PAIR_DEVICE_LABEL : PAIR_PC_LABEL;
    }

    static String peerWord(boolean pcSpecific) {
        return pcSpecific ? "PC" : "other device";
    }

    static String scanStatus(boolean pcSpecific) {
        return pcSpecific
                ? "Scan the pairing QR code shown in FastShare on your PC."
                : "Scan the QR code shown in FastShare on the other device.";
    }
}
