package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Offline tests: advertisements are only ephemeral hints; full saved-pin match only. */
public class NearbyPeersTest {
    private static final String PIN_A =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String PIN_B =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final Set<String> KNOWN = new HashSet<>(Arrays.asList(PIN_A, PIN_B));
    private static final LanSubnet HOME = LanSubnet.from("192.168.1.50", 24);

    @Test
    public void fullPinMatchUpdatesOnlyTheEphemeralHint() {
        NearbyPeers nearby = new NearbyPeers();
        String matched = nearby.observe("Work PC", "192.168.1.20", 9440, PIN_A, KNOWN, HOME, 1000L);
        assertEquals(PIN_A, matched);
        NearbyPeers.Hint hint = nearby.hintFor(PIN_A, 1000L);
        assertNotNull(hint);
        assertEquals("192.168.1.20", hint.host);
        assertEquals(9440, hint.port);
        assertTrue(nearby.hasFreshHint(PIN_A, 1000L));
        assertTrue(nearby.unknowns(1000L, KNOWN).isEmpty());
        assertNull(nearby.hintFor(PIN_B, 1000L));

        // Uppercase TXT fp and a newer address replace the hint; the saved pin
        // itself is never modified by observe().
        assertEquals(PIN_A, nearby.observe("Work PC renamed on LAN", "192.168.1.21", 9450,
                PIN_A.toUpperCase(Locale.ROOT), KNOWN, HOME, 5000L));
        NearbyPeers.Hint moved = nearby.hintFor(PIN_A, 5000L);
        assertEquals("192.168.1.21", moved.host);
        assertEquals(9450, moved.port);
        assertEquals(5000L, moved.seenAtMs);
    }

    @Test
    public void hintExpiresAfterTtlAndThenFallsBack() {
        NearbyPeers nearby = new NearbyPeers();
        nearby.observe("Work PC", "192.168.1.20", 9440, PIN_A, KNOWN, HOME, 1000L);
        assertNotNull(nearby.hintFor(PIN_A, 1000L + NearbyPeers.HINT_TTL_MS));
        assertNull(nearby.hintFor(PIN_A, 1000L + NearbyPeers.HINT_TTL_MS + 1L));
        // Expired hints are pruned and a new sighting starts fresh.
        assertNull(nearby.hintFor(PIN_A, 200_000L));
        nearby.observe("Work PC", "192.168.1.21", 9441, PIN_A, KNOWN, HOME, 200_000L);
        assertEquals("192.168.1.21", nearby.hintFor(PIN_A, 200_000L).host);
    }

    @Test
    public void missingOrInvalidFingerprintNeverMatchesEvenWithTheSameName() {
        NearbyPeers nearby = new NearbyPeers();
        assertNull(nearby.observe("Work PC", "192.168.1.30", 9440, null, KNOWN, HOME, 1000L));
        assertNull(nearby.observe("Work PC", "192.168.1.31", 9440, "", KNOWN, HOME, 1001L));
        assertNull(nearby.observe("Work PC", "192.168.1.32", 9440, PIN_A.substring(1), KNOWN, HOME, 1002L));
        assertNull(nearby.observe("Work PC", "192.168.1.33", 9440, PIN_A + "0", KNOWN, HOME, 1003L));
        assertNull(nearby.observe("Work PC", "192.168.1.34", 9440, PIN_A.replace('a', 'g'), KNOWN, HOME, 1004L));
        // A partial/prefix fingerprint is never a match.
        assertNull(nearby.observe("Work PC", "192.168.1.35", 9440, PIN_A.substring(0, 32), KNOWN, HOME, 1005L));
        assertNull(nearby.hintFor(PIN_A, 1005L));
        List<NearbyPeers.Unknown> unknowns = nearby.unknowns(1005L, KNOWN);
        assertEquals(6, unknowns.size());
        for (NearbyPeers.Unknown unknown : unknowns) {
            assertEquals("Work PC", unknown.name);
            assertTrue(unknown.pin.isEmpty());
        }
    }

    @Test
    public void unknownFingerprintsAreRecordedOnceAndDroppedWhenLaterSaved() {
        NearbyPeers nearby = new NearbyPeers();
        String unknownPin =
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        assertNull(nearby.observe("Studio PC", "192.168.1.40", 9440, unknownPin, KNOWN, HOME, 1000L));
        assertNull(nearby.observe("Studio PC", "192.168.1.41", 9450, unknownPin, KNOWN, HOME, 1500L));
        List<NearbyPeers.Unknown> unknowns = nearby.unknowns(1500L, KNOWN);
        assertEquals(1, unknowns.size());
        assertEquals("Studio PC", unknowns.get(0).name);
        assertEquals(9450, unknowns.get(0).port);
        assertEquals(unknownPin, unknowns.get(0).pin);

        // Once the PC is paired (pin added to the known set), the unknown entry
        // disappears and never becomes a trust entry by itself.
        Set<String> afterPairing = new HashSet<>(KNOWN);
        afterPairing.add(unknownPin);
        assertTrue(nearby.unknowns(1600L, afterPairing).isEmpty());
        assertNull("pairing does not fabricate an address hint", nearby.hintFor(unknownPin, 1600L));
    }

    @Test
    public void adWithoutFingerprintDedupesByEndpointAndExpires() {
        NearbyPeers nearby = new NearbyPeers();
        assertNull(nearby.observe("Mystery PC", "192.168.1.50", 9440, null, KNOWN, HOME, 1000L));
        assertNull(nearby.observe("Mystery PC", "192.168.1.50", 9440, null, KNOWN, HOME, 1500L));
        assertEquals(1, nearby.unknowns(1500L, KNOWN).size());
        assertNull(nearby.observe("Mystery PC", "192.168.1.50", 9450, null, KNOWN, HOME, 1600L));
        assertEquals(2, nearby.unknowns(1600L, KNOWN).size());

        // Expired unknowns disappear.
        assertTrue(nearby.unknowns(1600L + NearbyPeers.HINT_TTL_MS + 1L, KNOWN).isEmpty());
    }

    @Test
    public void unknownListIsBoundedAndKeepsTheMostRecentEntries() {
        NearbyPeers nearby = new NearbyPeers();
        for (int i = 0; i < NearbyPeers.MAX_UNKNOWN + 3; i++) {
            assertNull(nearby.observe("PC " + i, "192.168.1." + (60 + i), 9440, null, KNOWN, HOME, 1000L + i));
        }
        List<NearbyPeers.Unknown> unknowns = nearby.unknowns(2000L, KNOWN);
        assertEquals(NearbyPeers.MAX_UNKNOWN, unknowns.size());
        assertEquals("PC 3", unknowns.get(0).name);
        assertEquals("PC 8", unknowns.get(unknowns.size() - 1).name);
    }

    @Test
    public void invalidEndpointNeverCreatesAHintButStillDropsMatchingUnknown() {
        NearbyPeers nearby = new NearbyPeers();
        String unknownPin =
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        nearby.observe("New PC", "192.168.1.70", 9440, unknownPin, KNOWN, HOME, 1000L);
        assertEquals(1, nearby.unknowns(1000L, KNOWN).size());

        Set<String> known = new HashSet<>(KNOWN);
        known.add(unknownPin);
        // Bad host/port: no hint stored, but no stale unknown entry remains either.
        assertEquals(unknownPin, nearby.observe("New PC", "bad host", 9440, unknownPin, known, HOME, 2000L));
        assertNull(nearby.hintFor(unknownPin, 2000L));
        assertEquals(unknownPin, nearby.observe("New PC", "192.168.1.70", 0, unknownPin, known, HOME, 2100L));
        assertNull(nearby.hintFor(unknownPin, 2100L));
        // A still-fresh hint from the earlier valid sighting is kept until TTL when
        // an invalid repeat arrives; once expired it is never refreshed by bad data.
        assertEquals(unknownPin, nearby.observe("New PC", "192.168.1.70", 9440, unknownPin, known, HOME, 2200L));
        assertEquals(9440, nearby.hintFor(unknownPin, 2200L).port);

        nearby.clear();
        assertNull(nearby.hintFor(unknownPin, 2200L));
    }

    @Test
    public void discoveryHintsRequireStrictPrivateIpv4InsideCurrentWifiSubnet() {
        NearbyPeers nearby = new NearbyPeers();
        // Saved pin from another subnet: never becomes a hint.
        assertEquals(PIN_A, nearby.observe("Work PC", "192.168.2.20", 9440, PIN_A, KNOWN, HOME, 1000L));
        assertNull(nearby.hintFor(PIN_A, 1000L));
        // Public, loopback, link-local, CGNAT, IPv6 or mapped IPv6 are ignored.
        for (String bad : new String[]{"8.8.8.8", "127.0.0.1", "169.254.1.5", "100.64.0.5",
                "fe80::1", "::ffff:192.168.1.20", "0.0.0.0", "224.0.0.1"}) {
            assertEquals(PIN_A, nearby.observe("Work PC", bad, 9440, PIN_A, KNOWN, HOME, 1100L));
            assertNull("must ignore " + bad, nearby.hintFor(PIN_A, 1100L));
        }
        // Unknown advertisements with unusable endpoints are ignored entirely.
        assertNull(nearby.observe("Bad PC", "8.8.8.8", 9440, null, KNOWN, HOME, 1200L));
        assertNull(nearby.observe("Bad PC", "192.168.2.30", 9440, null, KNOWN, HOME, 1201L));
        assertNull(nearby.observe("Bad PC", "fe80::1", 9440, null, KNOWN, HOME, 1202L));
        assertTrue(nearby.unknowns(1300L, KNOWN).isEmpty());
        // A valid private IPv4 on the current subnet is accepted.
        assertEquals(PIN_A, nearby.observe("Work PC", "192.168.1.20", 9440, PIN_A, KNOWN, HOME, 2000L));
        assertEquals(9440, nearby.hintFor(PIN_A, 2000L).port);
        assertNull(nearby.observe("Good Unknown", "192.168.1.31", 9440, null, KNOWN, HOME, 2100L));
        assertEquals(1, nearby.unknowns(2100L, KNOWN).size());
        // Without a known local subnet, strict private LAN IPv4 validation still applies.
        assertEquals(PIN_B, nearby.observe("Office PC", "10.0.0.7", 9450, PIN_B, KNOWN, null, 2200L));
        assertEquals("10.0.0.7", nearby.hintFor(PIN_B, 2200L).host);
        assertEquals(PIN_B, nearby.observe("Office PC", "8.8.4.4", 9450, PIN_B, KNOWN, null, 2300L));
        assertEquals("10.0.0.7", nearby.hintFor(PIN_B, 2300L).host);
    }

    @Test
    public void expiryDelayDrivesOneShotBadgeRefresh() {
        NearbyPeers nearby = new NearbyPeers();
        assertEquals(-1L, nearby.nextExpiryDelayMs(1000L));
        nearby.observe("Work PC", "192.168.1.20", 9440, PIN_A, KNOWN, HOME, 1000L);
        assertEquals(NearbyPeers.HINT_TTL_MS + 1L, nearby.nextExpiryDelayMs(1000L));
        assertEquals(1L, nearby.nextExpiryDelayMs(1000L + NearbyPeers.HINT_TTL_MS));
        assertEquals(0L, nearby.nextExpiryDelayMs(1000L + NearbyPeers.HINT_TTL_MS + 1L));

        // An unknown sighting earlier drives the refresh, and expiry clears it.
        nearby.observe("Nearby PC", "192.168.1.33", 9440, null, KNOWN, HOME, 500L);
        assertEquals(500L + NearbyPeers.HINT_TTL_MS + 1L - 1200L, nearby.nextExpiryDelayMs(1200L));
        // After the later expiry both entries are stale and nothing more is scheduled.
        long afterAll = 1000L + NearbyPeers.HINT_TTL_MS + 2L;
        assertNull(nearby.hintFor(PIN_A, afterAll));
        assertTrue(nearby.unknowns(afterAll, KNOWN).isEmpty());
        assertEquals(-1L, nearby.nextExpiryDelayMs(afterAll));
        nearby.clear();
        assertEquals(-1L, nearby.nextExpiryDelayMs(afterAll));
    }

    @Test
    public void cardLabelsAreFactualAndNeverClaimAvailability() {
        assertEquals("Saved", NearbyPeers.savedCardLabel(false, false));
        assertEquals("Seen nearby", NearbyPeers.savedCardLabel(true, false));
        assertEquals("Saved · Selected", NearbyPeers.savedCardLabel(false, true));
        assertEquals("Seen nearby · Selected", NearbyPeers.savedCardLabel(true, true));
        assertEquals("Seen nearby · Not paired", NearbyPeers.UNKNOWN_CARD_LABEL);
        for (String label : new String[]{NearbyPeers.savedCardLabel(false, false),
                NearbyPeers.savedCardLabel(true, false), NearbyPeers.UNKNOWN_CARD_LABEL}) {
            String lower = label.toLowerCase(Locale.ROOT);
            assertFalse(lower.contains("available"));
            assertFalse(lower.contains("online"));
            assertFalse(lower.contains("offline"));
        }
    }

    @Test
    public void nullKnownSetOrMalformedInputNeverMatches() {
        NearbyPeers nearby = new NearbyPeers();
        String unsavedPin =
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        assertNull(nearby.observe(null, "192.168.1.90", 9440, unsavedPin, null, HOME, 1000L));
        assertEquals("Nearby device", nearby.unknowns(1000L, KNOWN).get(0).name);
        assertFalse(nearby.hasFreshHint(unsavedPin, 1000L));
        assertNull(nearby.hintFor(null, 1000L));
        assertNull(nearby.hintFor("not-a-pin", 1000L));
        // Null host/name with an unusable endpoint is ignored rather than shown.
        assertNull(nearby.observe(null, null, 9440, unsavedPin, KNOWN, HOME, 1000L));
    }
}
