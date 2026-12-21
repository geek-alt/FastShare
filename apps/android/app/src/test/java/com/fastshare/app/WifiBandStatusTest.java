package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Pure tests for Wi-Fi band status, warning rules, unknown handling and guidance. */
public class WifiBandStatusTest {
    private static WifiBandStatus.Facts facts(int frequencyMhz, Boolean connected,
                                              Boolean s24, Boolean s5, Boolean s6,
                                              Boolean staAp) {
        return new WifiBandStatus.Facts(frequencyMhz, connected, s24, s5, s6, staAp);
    }

    @Test
    public void frequencyClassificationCovers2Point4FiveSixAndUnknown() {
        assertEquals(WifiBandStatus.Band.GHZ_2_4, WifiBandStatus.bandFromFrequencyMhz(2400));
        assertEquals(WifiBandStatus.Band.GHZ_2_4, WifiBandStatus.bandFromFrequencyMhz(2437));
        assertEquals(WifiBandStatus.Band.GHZ_2_4, WifiBandStatus.bandFromFrequencyMhz(2500));
        assertEquals(WifiBandStatus.Band.GHZ_5, WifiBandStatus.bandFromFrequencyMhz(4900));
        assertEquals(WifiBandStatus.Band.GHZ_5, WifiBandStatus.bandFromFrequencyMhz(5180));
        assertEquals(WifiBandStatus.Band.GHZ_5, WifiBandStatus.bandFromFrequencyMhz(5895));
        assertEquals(WifiBandStatus.Band.GHZ_6, WifiBandStatus.bandFromFrequencyMhz(5925));
        assertEquals(WifiBandStatus.Band.GHZ_6, WifiBandStatus.bandFromFrequencyMhz(6425));
        assertEquals(WifiBandStatus.Band.GHZ_6, WifiBandStatus.bandFromFrequencyMhz(7125));
        assertEquals(WifiBandStatus.Band.UNKNOWN, WifiBandStatus.bandFromFrequencyMhz(0));
        assertEquals(WifiBandStatus.Band.UNKNOWN, WifiBandStatus.bandFromFrequencyMhz(2399));
        assertEquals(WifiBandStatus.Band.UNKNOWN, WifiBandStatus.bandFromFrequencyMhz(7126));
        assertEquals(WifiBandStatus.Band.UNKNOWN, WifiBandStatus.bandFromFrequencyMhz(-5));
    }

    @Test
    public void currentBandChipShowsExactCompactLabelsWithoutWarningForFiveOrSix() {
        WifiBandStatus.Facts five = facts(5180, true, true, true, true, true);
        assertEquals("Wi-Fi · 5 GHz", WifiBandStatus.chipText(five));
        assertFalse(WifiBandStatus.showsWarning(five));
        assertTrue(WifiBandStatus.accessibilityLabel(five).contains("Wi-Fi band: 5 GHz"));

        WifiBandStatus.Facts six = facts(6425, true, true, true, true, true);
        assertEquals("Wi-Fi · 6 GHz", WifiBandStatus.chipText(six));
        assertFalse(WifiBandStatus.showsWarning(six));
    }

    @Test
    public void active2Point4ShowsWarningEvenWhenDeviceSupportsOtherBands() {
        WifiBandStatus.Facts active24 = facts(2437, true, true, true, true, true);
        assertTrue(WifiBandStatus.showsWarning(active24));
        assertEquals("2.4 GHz · Slower Wi-Fi", WifiBandStatus.chipText(active24));
        String desc = WifiBandStatus.accessibilityLabel(active24);
        assertTrue(desc.startsWith("Warning:"));
        assertTrue(desc.contains("2.4 GHz"));
    }

    @Test
    public void positively24OnlyWarnsButUnknownHardwareNeverDoes() {
        WifiBandStatus.Facts only24 = facts(0, false, true, false, false, false);
        assertTrue(WifiBandStatus.isPositively24Only(only24));
        assertTrue(WifiBandStatus.showsWarning(only24));
        assertEquals("2.4 GHz · Slower Wi-Fi", WifiBandStatus.chipText(only24));
        assertTrue(WifiBandStatus.accessibilityLabel(only24).contains("2.4 GHz Wi-Fi only"));

        // Unknown 6 GHz support (older Android) means we cannot call it 2.4-only.
        WifiBandStatus.Facts unknown6 = facts(0, false, true, false, null, false);
        assertFalse(WifiBandStatus.isPositively24Only(unknown6));
        assertFalse(WifiBandStatus.showsWarning(unknown6));
        assertEquals("Wi-Fi · Not connected", WifiBandStatus.chipText(unknown6));

        // Unknown 2.4 support also fails closed as unknown, never a warning.
        WifiBandStatus.Facts unknown24 = facts(0, true, null, false, false, false);
        assertFalse(WifiBandStatus.showsWarning(unknown24));
        assertEquals("Wi-Fi · Band unknown", WifiBandStatus.chipText(unknown24));
        assertTrue(WifiBandStatus.accessibilityLabel(unknown24).startsWith("Wi-Fi band unknown"));

        // A known non-2.4 active band is never downgraded by contradictory flags.
        WifiBandStatus.Facts active5 = facts(5180, true, true, false, false, false);
        assertFalse(WifiBandStatus.showsWarning(active5));
        assertEquals("Wi-Fi · 5 GHz", WifiBandStatus.chipText(active5));
    }

    @Test
    public void disconnectedIgnoresStaleFrequencyAndShowsNotConnected() {
        WifiBandStatus.Facts disconnected = facts(5180, false, true, true, true, true);
        assertEquals(WifiBandStatus.Band.UNKNOWN, disconnected.activeBand);
        assertEquals("Wi-Fi · Not connected", WifiBandStatus.chipText(disconnected));
        assertFalse(WifiBandStatus.showsWarning(disconnected));
        assertTrue(WifiBandStatus.accessibilityLabel(disconnected).startsWith("Wi-Fi not connected"));
    }

    @Test
    public void detailsDialogSeparatesCurrentFromHardwareAndGuidesSixThenFive() {
        WifiBandStatus.Facts facts = facts(5180, true, true, true, true, true);
        String message = WifiBandStatus.detailsMessage(facts);
        assertTrue(message.contains("Current connection"));
        assertTrue(message.contains("Band: 5 GHz"));
        assertTrue(message.contains("Frequency: 5180 MHz"));
        assertTrue(message.contains("Phone Wi-Fi capabilities (not current connection)"));
        assertTrue(message.contains("• 2.4 GHz: Supported"));
        assertTrue(message.contains("• 5 GHz: Supported"));
        assertTrue(message.contains("• 6 GHz: Supported"));
        assertTrue(message.contains("• Wi-Fi + hotspot: Supported"));
        assertTrue(message.contains(
                "Use 6 GHz when both this phone and the PC support it and the signal is strong; otherwise use 5 GHz."));
        assertTrue(message.contains("not a measured speed test"));
        assertTrue(message.contains("won't switch Wi-Fi automatically"));
        assertFalse(message.contains("You're on 2.4 GHz now"));
        assertFalse(message.toLowerCase().contains("mbps"));
    }

    @Test
    public void detailsReportUnknownsHonestlyAndWarnOnActive2Point4() {
        WifiBandStatus.Facts facts = facts(2437, true, null, true, null, null);
        String message = WifiBandStatus.detailsMessage(facts);
        assertTrue(message.contains("Band: 2.4 GHz"));
        assertTrue(message.contains("Frequency: 2437 MHz"));
        assertTrue(message.contains("• 2.4 GHz: Unknown on this Android version"));
        assertTrue(message.contains("• 5 GHz: Supported"));
        assertTrue(message.contains("• 6 GHz: Unknown on this Android version"));
        assertTrue(message.contains("• Wi-Fi + hotspot: Unknown on this Android version"));
        assertTrue(message.contains("You're on 2.4 GHz now"));
        assertTrue(message.contains("otherwise use 5 GHz"));

        String noFreq = WifiBandStatus.detailsMessage(facts(0, true, true, true, true, false));
        assertTrue(noFreq.contains("Band: Unknown (frequency unavailable)"));
        assertTrue(noFreq.contains("• Wi-Fi + hotspot: Not supported"));

        String notConnected = WifiBandStatus.detailsMessage(facts(0, false, true, true, true, true));
        assertTrue(notConnected.contains("Band: Not connected"));
        String nullFacts = WifiBandStatus.detailsMessage(null);
        assertTrue(nullFacts.contains("Unknown on this Android version"));
        assertTrue(nullFacts.contains("won't switch Wi-Fi automatically"));
    }
}
