package com.fastshare.app;

/**
 * Pure Wi-Fi band status for the compact top status chip and its small
 * details dialog. Distinguishes the current WifiInfo frequency/band from the
 * device's hardware support and STA+AP capability; unknown is never treated as
 * unsupported or supported. No SSID, BSSID, address, speed or automatic switch
 * behavior is part of this model.
 */
final class WifiBandStatus {
    enum Band {
        UNKNOWN,
        GHZ_2_4,
        GHZ_5,
        GHZ_6
    }

    static final class Facts {
        final int frequencyMhz;
        final Boolean connected;
        final Boolean supported24;
        final Boolean supported5;
        final Boolean supported6;
        final Boolean staApSupported;
        final Band activeBand;

        Facts(int frequencyMhz, Boolean connected, Boolean supported24,
              Boolean supported5, Boolean supported6, Boolean staApSupported) {
            this.frequencyMhz = Math.max(0, frequencyMhz);
            this.connected = connected;
            this.supported24 = supported24;
            this.supported5 = supported5;
            this.supported6 = supported6;
            this.staApSupported = staApSupported;
            this.activeBand = Boolean.FALSE.equals(connected)
                    ? Band.UNKNOWN : bandFromFrequencyMhz(this.frequencyMhz);
        }
    }

    private WifiBandStatus() {
    }

    static Band bandFromFrequencyMhz(int frequencyMhz) {
        if (frequencyMhz >= 2400 && frequencyMhz <= 2500) {
            return Band.GHZ_2_4;
        }
        if (frequencyMhz >= 4900 && frequencyMhz < 5925) {
            return Band.GHZ_5;
        }
        if (frequencyMhz >= 5925 && frequencyMhz <= 7125) {
            return Band.GHZ_6;
        }
        return Band.UNKNOWN;
    }

    static String label(Band band) {
        if (band == null) {
            return "Unknown";
        }
        switch (band) {
            case GHZ_2_4:
                return "2.4 GHz";
            case GHZ_5:
                return "5 GHz";
            case GHZ_6:
                return "6 GHz";
            case UNKNOWN:
            default:
                return "Unknown";
        }
    }

    /** True only when all three band APIs explicitly report 2.4 supported and 5/6 unsupported. */
    static boolean isPositively24Only(Facts facts) {
        return facts != null
                && Boolean.TRUE.equals(facts.supported24)
                && Boolean.FALSE.equals(facts.supported5)
                && Boolean.FALSE.equals(facts.supported6);
    }

    /** Warning only for an active 2.4 GHz connection or positively 2.4-only hardware. */
    static boolean showsWarning(Facts facts) {
        if (facts == null) {
            return false;
        }
        if (facts.activeBand == Band.GHZ_2_4) {
            return true;
        }
        return facts.activeBand == Band.UNKNOWN && isPositively24Only(facts);
    }

    static String chipText(Facts facts) {
        if (facts == null) {
            return "Wi-Fi · Band unknown";
        }
        if (showsWarning(facts)) {
            return "2.4 GHz · Slower Wi-Fi";
        }
        if (facts.activeBand != Band.UNKNOWN) {
            return "Wi-Fi · " + label(facts.activeBand);
        }
        if (Boolean.FALSE.equals(facts.connected)) {
            return "Wi-Fi · Not connected";
        }
        return "Wi-Fi · Band unknown";
    }

    static String accessibilityLabel(Facts facts) {
        if (facts == null) {
            return "Wi-Fi band unknown. Tap for Wi-Fi band and capability details.";
        }
        if (facts.activeBand == Band.GHZ_2_4) {
            return "Warning: connected to 2.4 GHz Wi-Fi — slower Wi-Fi. Tap for Wi-Fi band and capability details.";
        }
        if (facts.activeBand == Band.UNKNOWN && isPositively24Only(facts)) {
            return "Warning: this phone supports 2.4 GHz Wi-Fi only — slower Wi-Fi. Tap for Wi-Fi band and capability details.";
        }
        if (facts.activeBand != Band.UNKNOWN) {
            return "Wi-Fi band: " + label(facts.activeBand)
                    + ". Tap for Wi-Fi band and capability details.";
        }
        if (Boolean.FALSE.equals(facts.connected)) {
            return "Wi-Fi not connected. Tap for Wi-Fi band and capability details.";
        }
        return "Wi-Fi band unknown. Tap for Wi-Fi band and capability details.";
    }

    static String detailsMessage(Facts facts) {
        StringBuilder out = new StringBuilder();
        out.append("Current connection\n");
        if (facts == null) {
            out.append("• Band: Unknown (status unavailable)\n");
        } else if (Boolean.FALSE.equals(facts.connected)) {
            out.append("• Band: Not connected\n");
        } else if (facts.frequencyMhz > 0 && facts.activeBand != Band.UNKNOWN) {
            out.append("• Band: ").append(label(facts.activeBand)).append("\n");
            out.append("• Frequency: ").append(facts.frequencyMhz).append(" MHz\n");
        } else if (facts.frequencyMhz > 0) {
            out.append("• Band: Unknown\n");
            out.append("• Frequency: ").append(facts.frequencyMhz).append(" MHz (unrecognized band)\n");
        } else {
            out.append("• Band: Unknown (frequency unavailable)\n");
        }
        out.append("\nPhone Wi-Fi capabilities (not current connection)\n");
        out.append("• 2.4 GHz: ").append(formatSupport(facts == null ? null : facts.supported24)).append("\n");
        out.append("• 5 GHz: ").append(formatSupport(facts == null ? null : facts.supported5)).append("\n");
        out.append("• 6 GHz: ").append(formatSupport(facts == null ? null : facts.supported6)).append("\n");
        out.append("• Wi-Fi + hotspot: ")
                .append(formatSupport(facts == null ? null : facts.staApSupported)).append("\n");
        out.append("\nGuidance\n");
        out.append("Use 6 GHz when both this phone and the PC support it and the signal is strong; otherwise use 5 GHz.\n");
        if (facts != null && facts.activeBand == Band.GHZ_2_4) {
            out.append("You're on 2.4 GHz now — if your Wi-Fi supports 5 or 6 GHz, move this phone and the PC to that band.\n");
        }
        out.append("Hardware and band information only: this is not a measured speed test, and FastShare won't switch Wi-Fi automatically.");
        return out.toString();
    }

    static String formatSupport(Boolean value) {
        if (value == null) {
            return "Unknown on this Android version";
        }
        return value ? "Supported" : "Not supported";
    }
}
