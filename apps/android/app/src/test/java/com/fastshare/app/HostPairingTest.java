package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.Collections;

import org.junit.Test;

/** Pure offline tests for Android-to-Android host pairing output, expiry, QR and UX. */
public class HostPairingTest {
    private static final String PIN =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    public void hostResultAcceptsOnlyTheExactMutualConfirmSuccessShape() {
        HostInvitationSupport.Result ok = HostInvitationSupport.parse(
                "OK\n" + PIN.toUpperCase(java.util.Locale.US)
                        + "\n192.168.1.42\nPixel 9\n");
        assertTrue(ok.ok);
        assertEquals(PIN, ok.pin);
        assertEquals("192.168.1.42", ok.host);
        assertEquals("Pixel 9", ok.displayName);
        assertNull(ok.error);
        assertEquals("192.168.1.42:9440", HostInvitationSupport.savedAddress(ok.host));

        assertTrue(HostInvitationSupport.parse(
                "OK\n" + PIN + "\n10.0.0.9\nGalaxy S25\r\n\r\n").ok);
    }

    @Test
    public void hostResultRejectsMalformedOrPreexistingTrustShapes() {
        String[] bad = {
                null, "", "OK", "OK\n" + PIN, "OK\n" + PIN + "\n192.168.1.2",
                "OK\n" + PIN + "\n192.168.1.2\n",
                "OK\n" + PIN + "\n192.168.1.2\nname\nextra",
                "OK\n" + PIN + "\nnot-an-ip\nPhone",
                "OK\n" + PIN.substring(1) + "\n192.168.1.2\nPhone",
                "OK\n" + PIN + "\n192.168.1.2/24\nPhone",
                "OK\n" + PIN + "\n192.168.1.2\n   ",
                "OK\n" + PIN + "\n192.168.1.2\nline1\nline2",
                "ok\n" + PIN + "\n192.168.1.2\nPhone",
                "ERR\ninvitation expired\nPhone"
        };
        for (String output : bad) {
            HostInvitationSupport.Result result = HostInvitationSupport.parse(output);
            assertFalse("must reject: " + output, result.ok);
            assertNull(result.pin);
            assertNull(result.host);
            assertNull(result.displayName);
            assertNotNull(result.error);
            assertFalse(result.error.isEmpty());
        }
    }

    @Test
    public void hostErrorsAreFixedBoundedAndGuidanceUsesGenericDeviceWords() {
        HostInvitationSupport.Result err = HostInvitationSupport.parse(
                "ERR\nconnection failed");
        assertFalse(err.ok);
        assertEquals("connection failed", err.error);
        String guidance = HostInvitationSupport.guidanceForError(err.error);
        HostInvitationSupport.Result multiline = HostInvitationSupport.parse(
                "ERR\nconnection failed\nexpired invitation");
        assertEquals("connection failed | expired invitation", multiline.error);
        assertTrue(guidance.contains("other device"));
        assertFalse(guidance.contains("your PC"));

        StringBuilder huge = new StringBuilder("ERR\n");
        for (int i = 0; i < 500; i++) {
            huge.append('x');
        }
        HostInvitationSupport.Result capped = HostInvitationSupport.parse(huge.toString());
        assertEquals(HostInvitationSupport.MAX_ERROR_CHARS, capped.error.length());
        assertTrue(HostInvitationSupport.guidanceForError("pairing timed out")
                .contains("same Wi-Fi"));
        assertTrue(HostInvitationSupport.guidanceForError("invitation expired")
                .contains("fresh QR code"));
        assertTrue(HostInvitationSupport.guidanceForError("pairing declined")
                .contains("nothing was saved"));
        assertTrue(HostInvitationSupport.guidanceForError("pairing rejected")
                .contains("other device declined"));
        assertTrue(HostInvitationSupport.guidanceForError("invalid device name")
                .contains("Details"));
        assertTrue(PairingResult.guidanceForError("connection failed", false)
                .contains("the other device"));
        assertTrue(PairingResult.guidanceForError("connection failed", true)
                .contains("your PC"));
        String route = "Network policy blocks this local connection. Pair on a Wi-Fi network that allows local devices.";
        assertEquals(route, HostInvitationSupport.guidanceForError("local network route unavailable"));
        assertEquals(route, PairingResult.guidanceForError("local network route unavailable"));
        assertEquals(route, PairingResult.guidanceForError("local network route unavailable", false));
    }

    @Test
    public void hostInvitationIsBoundedToNinetySecondsAndCountsDown() {
        assertEquals(90, HostInvitationSupport.TIMEOUT_SECONDS);
        assertTrue(HostInvitationSupport.TIMEOUT_SECONDS >= 1
                && HostInvitationSupport.TIMEOUT_SECONDS <= 300);
        assertEquals(90_000L, HostInvitationSupport.TIMEOUT_SECONDS * 1000L);
        assertEquals("Expires in 1:30", HostInvitationSupport.countdownLabel(90_000L));
        assertEquals("Expires in 1:29", HostInvitationSupport.countdownLabel(88_500L));
        assertEquals("Expires in 0:06", HostInvitationSupport.countdownLabel(5_500L));
        assertEquals("Expires in 0:00", HostInvitationSupport.countdownLabel(0L));
        assertEquals("Expires in 0:00", HostInvitationSupport.countdownLabel(-10L));
        assertFalse(HostInvitationSupport.expired(1L));
        assertTrue(HostInvitationSupport.expired(0L));
        assertTrue(HostInvitationSupport.expired(-1L));
    }

    @Test
    public void hostAddressMustBeOneConcretePrivateWifiIpv4WithoutVpn() {
        HostNetworkSelector.Address valid = new HostNetworkSelector.Address("192.168.1.20", 24);
        HostNetworkSelector.Selection ok = HostNetworkSelector.select(
                Collections.singletonList(valid), 1);
        assertTrue(ok.ok());
        assertEquals("192.168.1.20", ok.address.localIp);
        assertEquals(24, ok.address.prefixLength);
        assertNull(ok.guidance);

        // A separate active VPN no longer blocks UI hosting; native route check decides.
        assertTrue(HostNetworkSelector.select(Collections.singletonList(valid), 1).ok());
        assertFalse(HostNetworkSelector.select(Collections.singletonList(valid), 0).ok());
        assertFalse(HostNetworkSelector.select(Collections.singletonList(valid), 2).ok());
        assertFalse(HostNetworkSelector.select(null, 1).ok());
        assertFalse(HostNetworkSelector.select(Collections.emptyList(), 1).ok());
        assertFalse(HostNetworkSelector.select(Arrays.asList(valid,
                new HostNetworkSelector.Address("192.168.1.21", 24)), 1).ok());
        String[] badIps = {"8.8.8.8", "127.0.0.1", "169.254.1.2", "192.168.1.0",
                "192.168.1.255", "fe80::1", "192.168.1.20/24", ""};
        for (String ip : badIps) {
            assertFalse("must reject host " + ip, HostNetworkSelector.select(
                    Collections.singletonList(new HostNetworkSelector.Address(ip, 24)),
                    1).ok());
        }
        assertFalse(HostNetworkSelector.select(Collections.singletonList(
                new HostNetworkSelector.Address("192.168.1.20", 7)), 1).ok());
        assertFalse(HostNetworkSelector.select(Collections.singletonList(
                new HostNetworkSelector.Address("192.168.1.20", 31)), 1).ok());
        assertTrue(HostNetworkSelector.select(Collections.singletonList(
                new HostNetworkSelector.Address("10.2.3.4", 8)), 1).ok());
        assertTrue(HostNetworkSelector.select(Collections.singletonList(
                new HostNetworkSelector.Address("172.16.9.8", 16)), 1).ok());
    }

    @Test
    public void pairDeviceUxDistinguishesNormalWifiFromPcSpecificContexts() {
        assertEquals("Pair device", PairDeviceUx.pairActionLabel(true));
        assertEquals("Pair PC", PairDeviceUx.pairActionLabel(false));
        assertEquals("Pair device", PairDeviceUx.SHEET_TITLE);
        assertEquals("Scan QR code", PairDeviceUx.SCAN_QR_LABEL);
        assertEquals("Show my QR code", PairDeviceUx.SHOW_QR_LABEL);
        assertEquals("Enter invitation", PairDeviceUx.ENTER_INVITATION_LABEL);
        assertTrue(PairDeviceUx.SHEET_HOW_TO.contains("same Wi-Fi"));
        assertTrue(PairDeviceUx.SHEET_HOW_TO.contains("another Android"));
        assertTrue(PairDeviceUx.SHEET_HOW_TO.contains("enter an invitation"));
        assertTrue(PairDeviceUx.SCAN_QR_DESCRIPTION.contains("PC or another Android"));
        assertTrue(PairDeviceUx.SHOW_QR_DESCRIPTION.contains("another Android"));
        assertTrue(PairDeviceUx.HOST_QR_HELP.contains("Pair device"));
        assertTrue(PairDeviceUx.HOST_QR_HELP.contains("other Android"));
        assertTrue(PairDeviceUx.SCAN_QR_DESCRIPTION.contains("another Android"));
        assertTrue(PairDeviceUx.scanStatus(false).contains("other device"));
        assertTrue(PairDeviceUx.scanStatus(true).contains("your PC"));
        assertEquals("other device", PairDeviceUx.peerWord(false));
        assertEquals("PC", PairDeviceUx.peerWord(true));
    }

    @Test
    public void hostQrUsesZxingIntegerModulesWithQuietZoneBlackAndWhite() {
        String uri = "ftx://pair?v=1&h=192.168.1.20&p=9440&s=AAAAAAAAAAAAAAAAAAAAAA&n=BBBBBBBBBBBBBBBBBBBBBB&f=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC&e=2000000000&name=Test";
        PairQrCode code = PairQrCode.encode(uri);
        assertTrue(code.size > 29);
        // Four-module quiet zone around the symbol.
        for (int i = 0; i < PairQrCode.QUIET_ZONE_MODULES; i++) {
            for (int j = 0; j < code.size; j++) {
                assertFalse(code.isDark(i, j));
                assertFalse(code.isDark(j, i));
                assertFalse(code.isDark(code.size - 1 - i, j));
                assertFalse(code.isDark(j, code.size - 1 - i));
            }
        }
        int dark = 0;
        for (int y = 0; y < code.size; y++) {
            for (int x = 0; x < code.size; x++) {
                if (code.isDark(x, y)) {
                    dark++;
                }
            }
        }
        assertTrue(dark > 0);
        assertFalse(code.isDark(-1, 0));
        assertFalse(code.isDark(0, code.size));
        int module = PairQrCode.integerModuleSize(220, code.size);
        assertTrue(module >= 1);
        assertTrue(module * code.size <= 220);
        assertEquals(0, PairQrCode.integerModuleSize(0, code.size));
        assertEquals(0, PairQrCode.integerModuleSize(220, 0));
    }
}
