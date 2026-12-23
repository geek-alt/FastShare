package com.fastshare.app;
import org.junit.Test;
import static org.junit.Assert.*;

public class DirectReceiveTest {
    @Test public void radioWidthsPreserveSplitAndUnknownValues() {
        assertEquals("20", DirectReceive.widthLabel(0));
        assertEquals("80", DirectReceive.widthLabel(2));
        assertEquals("160", DirectReceive.widthLabel(3));
        assertEquals("80+80", DirectReceive.widthLabel(4));
        assertEquals("320", DirectReceive.widthLabel(5));
        assertEquals("unknown", DirectReceive.widthLabel(-1));
    }

    @Test public void fiveGHzRequiresActualBandEvidence() {
        for (int mhz : new int[]{0, 2412, 2484, 4900, 5900, 5955, 6115})
            assertFalse(DirectReceive.isFiveGHz(mhz));
        for (int mhz : new int[]{5180, 5240, 5600, 5745, 5825})
            assertTrue(DirectReceive.isFiveGHz(mhz));
    }

    @Test public void vpnCoverageAllowsLocalExclusionsOnly() {
        VpnRouteCoverage routes = new VpnRouteCoverage();
        assertFalse(routes.complete());
        routes.add(0, 1);
        routes.add(0, 5);
        assertFalse(routes.complete());
        routes.add(0x80000000L, 1);
        assertTrue(routes.complete());

        VpnRouteCoverage full = new VpnRouteCoverage();
        full.add(0, 0);
        assertTrue(full.complete());
        for (long missing : new long[]{0xc0a83106L, 0x08080808L, 0xd0000001L}) {
            VpnRouteCoverage split = new VpnRouteCoverage();
            // The siblings on the path to one address cover all other IPv4 addresses.
            for (int bit = 31; bit >= 0; --bit) {
                long sibling = ((missing >> bit) ^ 1L) << bit;
                split.add(sibling, 32 - bit);
            }
            assertEquals(missing == 0xc0a83106L, split.complete());
        }
    }
    @Test public void mobileIncreasesAreDiagnosticButResetsFailClosed() {
        assertTrue(DirectReceive.countersValid(100, 404));
        assertTrue(DirectReceive.countersValid(404, 404));
        assertFalse(DirectReceive.countersValid(404, 403));
        assertFalse(DirectReceive.countersValid(-1, 0));
        assertFalse(DirectReceive.countersValid(404, -1));
    }

    @Test public void directClientMustMatchAuthenticatedSocketWhenReported() {
        assertTrue(DirectReceive.samePeer("192.168.49.6", "192.168.49.6"));
        assertTrue(DirectReceive.samePeer(null, "192.168.49.6"));
        assertFalse(DirectReceive.samePeer("192.168.49.8", "192.168.49.6"));
        assertFalse(DirectReceive.samePeer(null, null));
        assertFalse(DirectReceive.samePeer(null, ""));
    }

    @Test public void acceptsOnlyJoinedSingleFileInRange() {
        assertFalse(DirectReceive.accepts(1, 123, false));
        assertFalse(DirectReceive.accepts(2, 123, true));
        assertFalse(DirectReceive.accepts(1, 0, true));
        for (long size : new long[]{100000000L,500000000L,1000000000L,5000000000L,10000000000L,100000000000L})
            assertTrue(DirectReceive.accepts(1, size, true));
        assertFalse(DirectReceive.accepts(1, 100000000001L, true));
    }

    @Test public void simpleManifestAcceptsBoundedMultiFileSingleOfferOnlyWhenJoined() {
        assertFalse(DirectReceive.acceptsManifest(1, 123, false));
        assertTrue(DirectReceive.acceptsManifest(1, 123, true));
        assertTrue(DirectReceive.acceptsManifest(2, 123, true));
        assertTrue(DirectReceive.acceptsManifest(250, 100000000000L, true));
        assertTrue(DirectReceive.acceptsManifest(DirectReceive.MAX_SIMPLE_MANIFEST_FILES, 1, true));
        assertFalse(DirectReceive.acceptsManifest(0, 123, true));
        assertFalse(DirectReceive.acceptsManifest(-1, 123, true));
        assertFalse(DirectReceive.acceptsManifest(DirectReceive.MAX_SIMPLE_MANIFEST_FILES + 1, 123, true));
        assertFalse(DirectReceive.acceptsManifest(2, 0, true));
        assertFalse(DirectReceive.acceptsManifest(2, DirectReceive.FILE_LIMIT + 1, true));
        // The advanced single-file / two-transfer contract keeps one file per transfer.
        assertTrue(DirectReceive.accepts(1, 123, true));
        assertFalse(DirectReceive.accepts(2, 123, true));
    }

    @Test public void readinessHintIsExactAsciiAndSamePrivateSubnetHostOnly() {
        byte[] hint = "FTX-DIRECT-READY/1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        assertEquals(18, hint.length);
        assertEquals(18, DirectReceive.READINESS_HINT.length);
        assertArrayEquals(hint, DirectReceive.READINESS_HINT);
        assertEquals(45000, DirectReceive.PORT);
        assertEquals(DirectReceive.PORT, DirectReceive.READINESS_HINT_PORT);
        assertTrue(DirectReceive.validReadinessHint(hint, 0, hint.length, "192.168.49.20", "192.168.49.1", 24));

        // Offset/length are honored without reading outside the datagram payload.
        byte[] padded = new byte[hint.length + 6];
        System.arraycopy(hint, 0, padded, 3, hint.length);
        assertTrue(DirectReceive.validReadinessHint(padded, 3, hint.length, "192.168.49.20", "192.168.49.1", 24));
        assertFalse(DirectReceive.validReadinessHint(padded, 3, hint.length - 1, "192.168.49.20", "192.168.49.1", 24));

        // Wrong / trailing / near-miss payloads are never accepted.
        byte[] newline = "FTX-DIRECT-READY/1\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] version2 = "FTX-DIRECT-READY/2".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] lower = "ftx-direct-ready/1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] empty = new byte[0];
        assertFalse(DirectReceive.validReadinessHint(newline, 0, newline.length, "192.168.49.20", "192.168.49.1", 24));
        assertFalse(DirectReceive.validReadinessHint(version2, 0, version2.length, "192.168.49.20", "192.168.49.1", 24));
        assertFalse(DirectReceive.validReadinessHint(lower, 0, lower.length, "192.168.49.20", "192.168.49.1", 24));
        assertFalse(DirectReceive.validReadinessHint(empty, 0, 0, "192.168.49.20", "192.168.49.1", 24));
        assertFalse(DirectReceive.validReadinessHint(null, 0, hint.length, "192.168.49.20", "192.168.49.1", 24));
        assertFalse(DirectReceive.validReadinessHint(hint, -1, hint.length, "192.168.49.20", "192.168.49.1", 24));
        assertFalse(DirectReceive.validReadinessHint(hint, 0, hint.length + 1, "192.168.49.20", "192.168.49.1", 24));

        // Source must be a valid host on the owner's private same-subnet Direct subnet.
        assertFalse("local owner address is not a peer", DirectReceive.validReadinessHint(hint, 0, hint.length, "192.168.49.1", "192.168.49.1", 24));
        assertFalse("network address", DirectReceive.validReadinessHint(hint, 0, hint.length, "192.168.49.0", "192.168.49.1", 24));
        assertFalse("broadcast address", DirectReceive.validReadinessHint(hint, 0, hint.length, "192.168.49.255", "192.168.49.1", 24));
        assertFalse("off-subnet host", DirectReceive.validReadinessHint(hint, 0, hint.length, "192.168.50.20", "192.168.49.1", 24));
        assertFalse("public address", DirectReceive.validReadinessHint(hint, 0, hint.length, "8.8.8.8", "192.168.49.1", 24));
        assertFalse("non-private 172 range", DirectReceive.validReadinessHint(hint, 0, hint.length, "172.15.1.20", "192.168.49.1", 24));
        assertFalse("missing source", DirectReceive.validReadinessHint(hint, 0, hint.length, null, "192.168.49.1", 24));
        assertFalse("invalid prefix", DirectReceive.validReadinessHint(hint, 0, hint.length, "192.168.49.20", "192.168.49.1", 31));
        assertFalse("leading zero not canonical", DirectReceive.validReadinessHint(hint, 0, hint.length, "192.168.49.020", "192.168.49.1", 24));
        assertTrue("other private subnet layout", DirectReceive.validReadinessHint(hint, 0, hint.length, "10.1.2.9", "10.1.2.1", 8));
    }

    @Test public void ownerPeerPrefersOsIpUsesHintOnlyWhenOmittedAndStableAndFailsOnConflict() throws Exception {
        assertEquals("192.168.49.20",
                DirectReceive.resolveOwnerPeerAddress("192.168.49.20", null, false));
        assertEquals("192.168.49.20",
                DirectReceive.resolveOwnerPeerAddress("192.168.49.20", null, true));
        assertEquals("192.168.49.20",
                DirectReceive.resolveOwnerPeerAddress("192.168.49.20", "192.168.49.20", false));
        assertEquals("192.168.49.20",
                DirectReceive.resolveOwnerPeerAddress(null, "192.168.49.20", true));
        assertNull("hint waits for one stable joined member",
                DirectReceive.resolveOwnerPeerAddress(null, "192.168.49.20", false));
        assertNull(DirectReceive.resolveOwnerPeerAddress(null, null, true));
        assertNull(DirectReceive.resolveOwnerPeerAddress(null, null, false));

        try {
            DirectReceive.resolveOwnerPeerAddress("192.168.49.20", "192.168.49.21", true);
            fail("conflicting OS address and readiness hint must fail closed");
        } catch (java.io.IOException expected) {
            assertTrue(expected.getMessage().contains("disagrees"));
            assertTrue(expected.getMessage().endsWith("No file sent."));
        }
        try {
            DirectReceive.resolveOwnerPeerAddress("192.168.49.20", "192.168.49.21", false);
            fail("conflict fails closed even before a hint could be trusted");
        } catch (java.io.IOException expected) {
            assertTrue(expected.getMessage().contains("disagrees"));
        }
    }

    @Test public void diagnosticOwnerFrequencyIsFixedAndLabelMatchesConstant() {
        assertEquals(5745, DirectReceive.DIAGNOSTIC_OWNER_FREQUENCY_MHZ);
        assertTrue(DirectReceive.isFiveGHz(DirectReceive.DIAGNOSTIC_OWNER_FREQUENCY_MHZ));
        assertEquals("Diagnostic: host Direct at 5745 MHz", DirectReceive.diagnosticOwnerFrequencyLabel());
    }

    @Test public void diagnosticOwnerOptionRequiresFiveGhzOwnerAndExcludesAlternatives() {
        assertTrue(DirectReceive.diagnosticOwnerSelected(true, false, false, true));
        assertFalse(DirectReceive.diagnosticOwnerSelected(false, false, false, true)); // fiveOnly required
        assertFalse(DirectReceive.diagnosticOwnerSelected(true, false, false, false)); // default off
        assertFalse(DirectReceive.diagnosticOwnerSelected(true, true, false, true)); // same as current channel
        assertFalse(DirectReceive.diagnosticOwnerSelected(true, false, true, true)); // Windows client join
        assertFalse(DirectReceive.diagnosticOwnerSelected(true, true, true, true));
    }

    @Test public void diagnosticOwnerFrequencyMustBeListedByOwnerChannels() {
        assertTrue(DirectReceive.ownerChannelAvailable(java.util.Arrays.asList(5180, 5745, 5825), 5745));
        assertFalse(DirectReceive.ownerChannelAvailable(java.util.Arrays.asList(5180, 5825), 5745));
        assertFalse(DirectReceive.ownerChannelAvailable(java.util.Arrays.asList(5745), 5180));
        assertFalse(DirectReceive.ownerChannelAvailable(java.util.Arrays.asList(5745), 0));
        assertFalse(DirectReceive.ownerChannelAvailable(null, 5745));
        assertFalse(DirectReceive.ownerChannelAvailable(java.util.Collections.<Integer>emptyList(), 5745));
    }

    @Test public void diagnosticOwnerVerifiesActualFrequencyNotInfrastructure() {
        assertTrue(DirectReceive.matchesRequestedFrequency(false, 0, 2412));
        assertTrue(DirectReceive.matchesRequestedFrequency(true, 5745, 5745));
        assertFalse(DirectReceive.matchesRequestedFrequency(true, 5745, 5180));
        assertFalse(DirectReceive.matchesRequestedFrequency(true, 5745, 0));
        assertFalse(DirectReceive.matchesRequestedFrequency(true, 0, 5745));
    }
}
