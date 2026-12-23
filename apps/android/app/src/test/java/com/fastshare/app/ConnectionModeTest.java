package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline invariants for the explicit LAN vs USB vs Direct transport switch. */
public class ConnectionModeTest {
    @Test
    public void usbModeIsLoopbackOnlyAndNeverUsesLanFeatures() {
        assertEquals("127.0.0.1", ConnectionMode.USB_HOST);
        assertEquals(9440, ConnectionMode.USB_PORT);
        assertEquals("127.0.0.1:9440", ConnectionMode.usbAddress());
        assertTrue(ConnectionMode.isUsb(ConnectionMode.USB));
        assertFalse(ConnectionMode.isUsb(ConnectionMode.LAN));
        assertFalse(ConnectionMode.isUsb(ConnectionMode.DIRECT));
        assertFalse(ConnectionMode.isDirect(ConnectionMode.USB));
        assertFalse(ConnectionMode.isLan(ConnectionMode.USB));
        assertFalse(ConnectionMode.allowsLanDiscovery(ConnectionMode.USB));
        assertFalse(ConnectionMode.allowsLanAdvertising(ConnectionMode.USB));
        assertFalse(ConnectionMode.usesWifiLock(ConnectionMode.USB));
        assertFalse(ConnectionMode.requiresLocalNetworkPermission(ConnectionMode.USB));
        assertFalse(ConnectionMode.allowsPairing(ConnectionMode.USB));
        assertFalse(ConnectionMode.allowsManualEndpoint(ConnectionMode.USB));
        assertEquals(9440, ConnectionMode.USB_PORT);
    }

    @Test
    public void lanModeKeepsItsExistingCapabilities() {
        assertTrue(ConnectionMode.isLan(ConnectionMode.LAN));
        assertTrue(ConnectionMode.allowsLanDiscovery(ConnectionMode.LAN));
        assertTrue(ConnectionMode.allowsLanAdvertising(ConnectionMode.LAN));
        assertTrue(ConnectionMode.usesWifiLock(ConnectionMode.LAN));
        assertTrue(ConnectionMode.requiresLocalNetworkPermission(ConnectionMode.LAN));
        assertTrue(ConnectionMode.allowsPairing(ConnectionMode.LAN));
        assertTrue(ConnectionMode.allowsManualEndpoint(ConnectionMode.LAN));
    }

    @Test
    public void directModeIsFirstClassAndNeverFallsBackToLanOrManualEntry() {
        assertTrue(ConnectionMode.isDirect(ConnectionMode.DIRECT));
        assertFalse(ConnectionMode.isDirect(ConnectionMode.LAN));
        assertFalse(ConnectionMode.isLan(ConnectionMode.DIRECT));
        assertFalse("Direct never browses the LAN", ConnectionMode.allowsLanDiscovery(ConnectionMode.DIRECT));
        assertFalse("Direct never advertises over the LAN", ConnectionMode.allowsLanAdvertising(ConnectionMode.DIRECT));
        assertTrue("Direct keeps the Wi-Fi radio lock like LAN receive", ConnectionMode.usesWifiLock(ConnectionMode.DIRECT));
        assertTrue("Direct is a local-network action on Android 17", ConnectionMode.requiresLocalNetworkPermission(ConnectionMode.DIRECT));
        assertFalse("QR pairing stays a LAN action", ConnectionMode.allowsPairing(ConnectionMode.DIRECT));
        assertFalse("Direct never asks for a typed IP or port", ConnectionMode.allowsManualEndpoint(ConnectionMode.DIRECT));
        assertFalse(ConnectionMode.shouldAdvertise(ConnectionMode.DIRECT, true, true));
        assertFalse(ConnectionMode.shouldAdvertise(ConnectionMode.DIRECT, false, true));
        assertEquals("Wi-Fi Direct", ConnectionMode.label(ConnectionMode.DIRECT));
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
        assertTrue(ConnectionMode.isValid(ConnectionMode.DIRECT));
        assertFalse(ConnectionMode.isValid(-1));
        assertFalse(ConnectionMode.isValid(3));
        assertEquals("Wi-Fi", ConnectionMode.label(ConnectionMode.LAN));
        assertEquals("USB", ConnectionMode.label(ConnectionMode.USB));
        assertEquals("Wi-Fi Direct", ConnectionMode.label(ConnectionMode.DIRECT));
    }
}
