package com.fastshare.app;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Pure-JVM tests for pre-session baseline tracking and frozen-session
 * preservation. A healthy background change before session start must
 * re-anchor from valid current evidence; any change after the session starts
 * must still fail closed.
 */
public final class WifiDirectMonitorBaselinesTest {
    private static Boolean[] vpn(WifiDirectMonitorBaselines b, boolean hasVpn, long handle,
            boolean validated, boolean internet, boolean linkProperties,
            boolean defaultRoute, List<String> routes) {
        return b.vpnAndRoutes(hasVpn, handle, validated, internet, linkProperties,
                defaultRoute, routes);
    }

    @Test public void preSessionDriftReanchorsThenFrozenChangesFailClosed() {
        WifiDirectMonitorBaselines b = new WifiDirectMonitorBaselines();
        assertFalse(b.isFrozen());

        // Ordinary background changes before session start re-anchor and stay healthy.
        assertEquals(Boolean.TRUE, b.wifiAssociation("wifi-a", Boolean.TRUE));
        assertEquals(Boolean.TRUE, b.wifiAssociation("wifi-b", Boolean.TRUE));
        assertEquals(Boolean.TRUE, b.mobile(100L, 200L));
        assertEquals(Boolean.TRUE, b.mobile(105L, 220L));
        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.TRUE},
                vpn(b, true, 1L, true, true, true, true, Arrays.asList("route-a")));
        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.TRUE},
                vpn(b, true, 1L, true, true, true, true, Arrays.asList("route-b")));
        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.TRUE},
                vpn(b, true, 2L, true, true, true, true, Arrays.asList("route-c")));
        assertEquals(Boolean.TRUE, b.thermal(3));

        // Session start freezes the current mobile counters.
        assertTrue(b.freeze(160L, 260L));
        assertTrue(b.isFrozen());
        assertTrue(b.frozenCountersReadable());
        assertEquals(Boolean.TRUE, b.mobile(160L, 260L));
        assertEquals(Boolean.FALSE, b.mobile(161L, 260L));
        assertEquals(Boolean.FALSE, b.mobile(160L, 261L));
        assertNull(b.mobile(-1L, 260L));

        assertEquals(Boolean.TRUE, b.wifiAssociation("wifi-b", Boolean.TRUE));
        assertEquals(Boolean.FALSE, b.wifiAssociation("wifi-c", Boolean.TRUE));
        assertEquals(Boolean.FALSE, b.wifiAssociation("wifi-b", Boolean.FALSE));
        assertNull(b.wifiAssociation("wifi-b", null));
        assertNull(b.wifiAssociation(null, Boolean.TRUE));

        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.TRUE},
                vpn(b, true, 2L, true, true, true, true, Arrays.asList("route-c")));
        assertArrayEquals(new Boolean[]{Boolean.FALSE, Boolean.FALSE},
                vpn(b, true, 3L, true, true, true, true, Arrays.asList("route-c")));
        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.FALSE},
                vpn(b, true, 2L, true, true, true, true, Arrays.asList("route-d")));

        assertEquals(Boolean.TRUE, b.thermal(3));
        assertEquals(Boolean.FALSE, b.thermal(4));
    }

    @Test public void invalidOrUnknownEvidenceNeverReanchorsBeforeSession() {
        WifiDirectMonitorBaselines b = new WifiDirectMonitorBaselines();
        assertEquals(Boolean.TRUE, b.wifiAssociation("wifi-a", Boolean.TRUE));
        assertEquals(Boolean.FALSE, b.wifiAssociation("wifi-b", Boolean.FALSE));
        assertNull(b.wifiAssociation("wifi-a", null));
        assertEquals(Boolean.TRUE, b.wifiAssociation("wifi-a", Boolean.TRUE));
        assertEquals(Boolean.FALSE, b.wifiAssociation("wifi-b", null));
        // Only a valid current wifi=true sample may re-anchor a new identity.
        assertEquals(Boolean.TRUE, b.wifiAssociation("wifi-b", Boolean.TRUE));

        List<String> routeA = Collections.singletonList("route-a");
        List<String> routeB = Collections.singletonList("route-b");
        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.TRUE},
                vpn(b, true, 1L, true, true, true, true, routeA));
        // Invalid validation on a different handle cannot re-anchor.
        assertArrayEquals(new Boolean[]{Boolean.FALSE, Boolean.FALSE},
                vpn(b, true, 9L, false, true, true, true, routeB));
        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.TRUE},
                vpn(b, true, 1L, true, true, true, true, routeA));
        // Missing link properties/routes fails closed without re-anchoring.
        assertArrayEquals(new Boolean[]{Boolean.TRUE, null},
                vpn(b, true, 1L, true, true, false, true, routeA));
        assertArrayEquals(new Boolean[]{Boolean.TRUE, null},
                vpn(b, true, 1L, true, true, true, true, null));
        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.TRUE},
                vpn(b, true, 1L, true, true, true, true, routeA));
        // A new handle without a default route cannot re-anchor; existing baseline stays.
        assertArrayEquals(new Boolean[]{Boolean.FALSE, Boolean.FALSE},
                vpn(b, true, 2L, true, true, true, false, routeB));
        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.TRUE},
                vpn(b, true, 1L, true, true, true, true, routeA));
        // Non-VPN and invalid handle report fail-closed without changing baseline.
        assertArrayEquals(new Boolean[]{Boolean.FALSE, Boolean.FALSE},
                vpn(b, false, 2L, true, true, true, true, routeB));
        assertArrayEquals(new Boolean[]{null, null},
                vpn(b, true, 0L, true, true, true, true, routeA));
    }

    @Test public void frozenBaselineSnapshotsCountersAndDetectsAllChanges() {
        WifiDirectMonitorBaselines b = new WifiDirectMonitorBaselines();
        assertEquals(Boolean.TRUE, b.mobile(100L, 100L));
        // Counters read at session start become the frozen baseline.
        b.freeze(150L, 175L);
        assertEquals(Boolean.TRUE, b.mobile(150L, 175L));
        assertEquals(Boolean.FALSE, b.mobile(149L, 175L));
        assertEquals(Boolean.FALSE, b.mobile(150L, 174L));
        assertNull(b.mobile(-1L, 175L));
        assertNull(b.mobile(150L, -1L));

        // Freeze is idempotent and cannot re-anchor an already-frozen baseline.
        assertTrue(b.freeze(200L, 200L));
        assertTrue(b.frozenCountersReadable());
        assertEquals(Boolean.TRUE, b.mobile(150L, 175L));
        assertEquals(Boolean.FALSE, b.mobile(200L, 200L));
    }

    @Test public void unreadableCountersAtFreezePoisonFrozenBaseline() {
        WifiDirectMonitorBaselines b = new WifiDirectMonitorBaselines();
        assertEquals(Boolean.TRUE, b.mobile(100L, 100L));
        assertFalse("unreadable counters must report failure at freeze", b.freeze(-1L, 200L));
        assertFalse(b.frozenCountersReadable());
        assertNull(b.mobile(100L, 100L));
        assertNull(b.mobile(200L, 200L));
        assertNull("unreadable pre-freeze counters cannot become healthy",
                new WifiDirectMonitorBaselines().mobile(-1L, 5L));
        assertEquals(Boolean.TRUE, new WifiDirectMonitorBaselines().mobile(5L, 10L));
    }

    @Test public void resetClearsFrozenBaselinesAndAllowReanchor() {
        WifiDirectMonitorBaselines b = new WifiDirectMonitorBaselines();
        assertEquals(Boolean.TRUE, b.wifiAssociation("wifi-a", Boolean.TRUE));
        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.TRUE},
                vpn(b, true, 1L, true, true, true, true,
                        Collections.singletonList("route-a")));
        assertEquals(Boolean.TRUE, b.mobile(10L, 20L));
        assertEquals(Boolean.TRUE, b.thermal(2));
        assertTrue(b.freeze(10L, 20L));
        assertFalse(b.thermal(3));
        assertNull(b.thermal(-1));

        b.reset();
        assertFalse(b.isFrozen());
        assertEquals(Boolean.TRUE, b.wifiAssociation("wifi-new", Boolean.TRUE));
        assertArrayEquals(new Boolean[]{Boolean.TRUE, Boolean.TRUE},
                vpn(b, true, 7L, true, true, true, true,
                        Collections.singletonList("route-new")));
        assertEquals(Boolean.TRUE, b.mobile(50L, 60L));
        assertEquals(Boolean.TRUE, b.thermal(1));
        assertEquals(Boolean.FALSE, b.thermal(2));
    }

    @Test public void thermalBaselineCannotBeCapturedAfterFreeze() {
        WifiDirectMonitorBaselines b = new WifiDirectMonitorBaselines();
        b.freeze(0L, 0L);
        assertNull(b.thermal(1));
        assertNull(b.thermal(0));
    }
}
