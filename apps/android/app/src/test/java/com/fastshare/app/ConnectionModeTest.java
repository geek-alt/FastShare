package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline invariants for the explicit LAN vs USB transport switch. */
public class ConnectionModeTest {
    @Test
    public void usbModeIsLoopbackOnlyAndNeverUsesLanFeatures() {
        assertEquals("127.0.0.1", ConnectionMode.USB_HOST);
        assertEquals(9440, ConnectionMode.USB_PORT);
        assertEquals("127.0.0.1:9440", ConnectionMode.usbAddress());
        assertTrue(ConnectionMode.isUsb(ConnectionMode.USB));
        assertFalse(ConnectionMode.isUsb(ConnectionMode.LAN));
        assertFalse(ConnectionMode.allowsLanDiscovery(ConnectionMode.USB));
        assertFalse(ConnectionMode.allowsLanAdvertising(ConnectionMode.USB));
        assertFalse(ConnectionMode.usesWifiLock(ConnectionMode.USB));
        assertFalse(ConnectionMode.requiresLocalNetworkPermission(ConnectionMode.USB));
        assertFalse(ConnectionMode.allowsPairing(ConnectionMode.USB));
        assertEquals(9440, ConnectionMode.USB_PORT);
    }

    @Test
    public void lanModeKeepsItsExistingCapabilities() {
        assertTrue(ConnectionMode.allowsLanDiscovery(ConnectionMode.LAN));
        assertTrue(ConnectionMode.allowsLanAdvertising(ConnectionMode.LAN));
        assertTrue(ConnectionMode.usesWifiLock(ConnectionMode.LAN));
        assertTrue(ConnectionMode.requiresLocalNetworkPermission(ConnectionMode.LAN));
        assertTrue(ConnectionMode.allowsPairing(ConnectionMode.LAN));
    }

    @Test
    public void guiLanReceiveAdvertisesOnlyWhenVisibleNearbyIsOn() {
        // Regular GUI receive, Wi-Fi: default off means no _fastshare._tcp registration.
        assertFalse(ConnectionMode.shouldAdvertise(ConnectionMode.LAN, true, false));
        assertTrue(ConnectionMode.shouldAdvertise(ConnectionMode.LAN, true, true));
        // Legacy ADB harness receive keeps advertising as before.
        assertTrue(ConnectionMode.shouldAdvertise(ConnectionMode.LAN, false, false));
        assertTrue(ConnectionMode.shouldAdvertise(ConnectionMode.LAN, false, true));
        // USB never advertises, regardless of the switch or entry path.
        assertFalse(ConnectionMode.shouldAdvertise(ConnectionMode.USB, true, false));
        assertFalse(ConnectionMode.shouldAdvertise(ConnectionMode.USB, true, true));
        assertFalse(ConnectionMode.shouldAdvertise(ConnectionMode.USB, false, true));
    }

    @Test
    public void validatesModeIdsAndLabels() {
        assertTrue(ConnectionMode.isValid(ConnectionMode.LAN));
        assertTrue(ConnectionMode.isValid(ConnectionMode.USB));
        assertFalse(ConnectionMode.isValid(-1));
        assertFalse(ConnectionMode.isValid(2));
        assertEquals("Wi-Fi", ConnectionMode.label(ConnectionMode.LAN));
        assertEquals("USB", ConnectionMode.label(ConnectionMode.USB));
    }
}
