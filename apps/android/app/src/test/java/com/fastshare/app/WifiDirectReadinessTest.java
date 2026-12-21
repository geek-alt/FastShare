package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.util.Locale;

import org.junit.Test;

/** Pure offline tests for the read-only Wi-Fi Direct readiness check. */
public class WifiDirectReadinessTest {
    private static final int API = 36;

    private static WifiDirectReadiness.Facts facts(
            boolean feature, boolean manager, Boolean wifi, Boolean nearby,
            Boolean location, Boolean vpn, Boolean p2pEnabled,
            Boolean groupInfo, Boolean connectionGroup,
            WifiDirectReadiness.ApVerifiability ap) {
        return new WifiDirectReadiness.Facts(API, feature, manager, wifi, nearby,
                location, vpn, p2pEnabled, groupInfo, connectionGroup, ap);
    }

    private static WifiDirectReadiness.Facts clearEvidence() {
        return facts(true, true, Boolean.TRUE, Boolean.TRUE, Boolean.TRUE, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE,
                WifiDirectReadiness.ApVerifiability.VERIFIABLE);
    }

    private static WifiDirectReadiness.Facts liveOnly(
            Boolean p2pEnabled, Boolean groupInfo, Boolean connectionGroup,
            WifiDirectReadiness.ApVerifiability ap) {
        return facts(true, true, Boolean.TRUE, Boolean.TRUE, Boolean.TRUE, Boolean.FALSE,
                p2pEnabled, groupInfo, connectionGroup, ap);
    }

    private static WifiDirectReadiness.Result evaluate(WifiDirectReadiness.Facts facts) {
        return WifiDirectReadiness.evaluate(facts);
    }

    @Test
    public void advancedDialogTitleAndCheckingCopyAreStable() {
        assertEquals("Wi-Fi Direct check", WifiDirectReadiness.DIALOG_TITLE);
        WifiDirectReadiness.Result result = evaluate(clearEvidence());
        assertEquals("Wi-Fi Direct check", result.dialogTitle);
        assertEquals(WifiDirectReadiness.DIALOG_TITLE, result.dialogTitle);
        assertTrue(WifiDirectReadiness.CHECKING_MESSAGE.contains("Checking current Wi-Fi Direct state"));
        assertTrue(WifiDirectReadiness.CHECKING_MESSAGE.contains("read-only"));
    }

    @Test
    public void readyEvidenceStillReportsDirectTransferUnavailable() {
        WifiDirectReadiness.Result result = evaluate(clearEvidence());
        assertEquals(9, result.checks.size());
        assertTrue(result.prerequisitesMet);
        assertTrue(result.liveP2pReady);
        assertEquals(WifiDirectReadiness.EvidenceLevel.PUBLIC_CHECKS_CLEAR, result.evidenceLevel);
        assertFalse(result.directTransferAvailable);
        assertEquals(WifiDirectReadiness.ApVerifiability.VERIFIABLE, result.apVerifiability);

        assertEquals(WifiDirectReadiness.State.OK,
                result.check(WifiDirectReadiness.KEY_P2P_SUPPORT).state);
        assertEquals(WifiDirectReadiness.State.OK,
                result.check(WifiDirectReadiness.KEY_WIFI_STATION).state);
        assertEquals(WifiDirectReadiness.State.OK,
                result.check(WifiDirectReadiness.KEY_NEARBY_PERMISSION).state);
        assertEquals(WifiDirectReadiness.State.OK,
                result.check(WifiDirectReadiness.KEY_LOCATION_MODE).state);
        assertTrue(result.check(WifiDirectReadiness.KEY_P2P_SUPPORT).blocking);

        WifiDirectReadiness.Check p2p = result.check(WifiDirectReadiness.KEY_P2P_ENABLED);
        assertEquals(WifiDirectReadiness.State.OK, p2p.state);
        assertEquals("Enabled", p2p.status);
        assertFalse(p2p.blocking);

        WifiDirectReadiness.Check group = result.check(WifiDirectReadiness.KEY_GROUP_PRESENT);
        assertEquals(WifiDirectReadiness.State.OK, group.state);
        assertEquals("None reported", group.status);
        assertFalse(group.blocking);

        WifiDirectReadiness.Check ap = result.check(WifiDirectReadiness.KEY_AP_IDENTITY);
        assertEquals(WifiDirectReadiness.State.OK, ap.state);
        assertTrue(ap.status.contains("Verifiable"));
        assertTrue(ap.status.contains("not shown or stored"));

        WifiDirectReadiness.Check vpn = result.check(WifiDirectReadiness.KEY_VPN);
        assertEquals(WifiDirectReadiness.State.INFO, vpn.state);
        assertFalse(vpn.blocking);
        assertTrue(vpn.status.contains("Not detected"));

        WifiDirectReadiness.Check direct = result.check(WifiDirectReadiness.KEY_DIRECT_TRANSFER);
        assertEquals(WifiDirectReadiness.State.UNAVAILABLE, direct.state);
        assertEquals("Direct transfer", direct.label);
        assertTrue(direct.status.contains("Unavailable"));
        assertTrue(direct.status.contains("Windows AP identity"));
        assertFalse(direct.blocking);

        assertTrue(result.summary.contains("Basic public prerequisites and live Wi-Fi Direct state look clear"));
        assertTrue(result.summary.contains("not a guarantee"));

        String message = result.dialogMessage;
        assertTrue(message.contains("Read-only check"));
        assertTrue(message.contains("Nothing was discovered, connected, requested or changed"));
        assertTrue(message.contains("Direct transfer unavailable"));
        assertTrue(message.contains("cannot start Wi-Fi Direct yet"));
        assertTrue(message.contains("Windows AP identity"));
        assertTrue(message.contains("preservation checks on both peers"));
        assertTrue(message.contains("keeping your internet on"));
        assertTrue(message.contains("separate from \"No router?\" (Offline Wi-Fi)"));
        assertTrue(message.contains("local-only hotspot"));
        assertTrue(message.contains("does not prove"));
        assertTrue(message.contains("at the same time"));
        assertTrue(message.contains("internet access stays on"));
        assertTrue(message.contains("normal Wi-Fi (LAN) or USB"));
        assertTrue(message.contains("only validated, never shown or stored"));
        assertTrue(message.contains("Current Wi-Fi Direct state: Enabled"));
        assertTrue(message.contains("Wi-Fi Direct group: None reported"));
        assertTrue(message.contains("Direct transfer: Unavailable"));
    }

    @Test
    public void groupPresenceNeedsCompleteConsistentEvidence() {
        assertEquals(WifiDirectReadiness.GroupPresence.PRESENT,
                WifiDirectReadiness.resolveGroupPresence(Boolean.TRUE, Boolean.TRUE));
        assertEquals(WifiDirectReadiness.GroupPresence.ABSENT,
                WifiDirectReadiness.resolveGroupPresence(Boolean.FALSE, Boolean.FALSE));
        assertEquals(WifiDirectReadiness.GroupPresence.PRESENT,
                WifiDirectReadiness.resolveGroupPresence(Boolean.TRUE, null));
        assertEquals(WifiDirectReadiness.GroupPresence.PRESENT,
                WifiDirectReadiness.resolveGroupPresence(null, Boolean.TRUE));
        assertEquals(WifiDirectReadiness.GroupPresence.UNKNOWN,
                WifiDirectReadiness.resolveGroupPresence(Boolean.FALSE, null));
        assertEquals(WifiDirectReadiness.GroupPresence.UNKNOWN,
                WifiDirectReadiness.resolveGroupPresence(null, Boolean.FALSE));
        assertEquals(WifiDirectReadiness.GroupPresence.UNKNOWN,
                WifiDirectReadiness.resolveGroupPresence(null, null));
        assertEquals(WifiDirectReadiness.GroupPresence.UNKNOWN,
                WifiDirectReadiness.resolveGroupPresence(Boolean.TRUE, Boolean.FALSE));
        assertEquals(WifiDirectReadiness.GroupPresence.UNKNOWN,
                WifiDirectReadiness.resolveGroupPresence(Boolean.FALSE, Boolean.TRUE));

        WifiDirectReadiness.Result conflict = evaluate(liveOnly(Boolean.TRUE, Boolean.TRUE,
                Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertTrue(conflict.prerequisitesMet);
        assertFalse(conflict.liveP2pReady);
        assertEquals(WifiDirectReadiness.GroupPresence.UNKNOWN, conflict.groupPresence);
        assertEquals(WifiDirectReadiness.EvidenceLevel.NOT_READY, conflict.evidenceLevel);
        WifiDirectReadiness.Check group = conflict.check(WifiDirectReadiness.KEY_GROUP_PRESENT);
        assertEquals(WifiDirectReadiness.State.UNKNOWN, group.state);
        assertTrue(group.status.contains("Unknown"));
        assertTrue(conflict.summary.contains("live Wi-Fi Direct state is not clear"));
    }

    @Test
    public void liveP2pDisabledUnknownOrGroupPresentIsNotReadyEvidence() {
        WifiDirectReadiness.Result disabled = evaluate(liveOnly(Boolean.FALSE, Boolean.FALSE,
                Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertTrue(disabled.prerequisitesMet);
        assertFalse(disabled.liveP2pReady);
        assertEquals(WifiDirectReadiness.EvidenceLevel.NOT_READY, disabled.evidenceLevel);
        WifiDirectReadiness.Check disabledCheck = disabled.check(WifiDirectReadiness.KEY_P2P_ENABLED);
        assertEquals(WifiDirectReadiness.State.BLOCKED, disabledCheck.state);
        assertEquals("Disabled", disabledCheck.status);
        assertFalse(disabledCheck.blocking);
        assertTrue(disabled.summary.contains("live Wi-Fi Direct state is not clear"));

        WifiDirectReadiness.Result unknown = evaluate(liveOnly(null, Boolean.FALSE,
                Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertTrue(unknown.prerequisitesMet);
        assertFalse(unknown.liveP2pReady);
        assertEquals(WifiDirectReadiness.EvidenceLevel.NOT_READY, unknown.evidenceLevel);
        WifiDirectReadiness.Check unknownCheck = unknown.check(WifiDirectReadiness.KEY_P2P_ENABLED);
        assertEquals(WifiDirectReadiness.State.UNKNOWN, unknownCheck.state);
        assertTrue(unknownCheck.status.contains("Unknown"));

        WifiDirectReadiness.Result existingGroup = evaluate(liveOnly(Boolean.TRUE, Boolean.TRUE,
                Boolean.TRUE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertTrue(existingGroup.prerequisitesMet);
        assertFalse(existingGroup.liveP2pReady);
        assertEquals(WifiDirectReadiness.GroupPresence.PRESENT, existingGroup.groupPresence);
        assertEquals(WifiDirectReadiness.EvidenceLevel.NOT_READY, existingGroup.evidenceLevel);
        WifiDirectReadiness.Check group = existingGroup.check(WifiDirectReadiness.KEY_GROUP_PRESENT);
        assertEquals(WifiDirectReadiness.State.INFO, group.state);
        assertTrue(group.status.contains("Present"));
        assertTrue(existingGroup.summary.contains("live Wi-Fi Direct state is not clear"));
    }

    @Test
    public void bssidClassificationIsNonIdentifyingAndRejectsRedaction() {
        assertEquals(WifiDirectReadiness.ApVerifiability.VERIFIABLE,
                WifiDirectReadiness.classifyBssid("A4:2B:8C:11:22:33"));
        assertEquals(WifiDirectReadiness.ApVerifiability.VERIFIABLE,
                WifiDirectReadiness.classifyBssid("a4:2b:8c:11:22:33"));
        String[] rejected = new String[]{
                null, "", "02:00:00:00:00:00", "00:00:00:00:00:00",
                "FF:FF:FF:FF:FF:FF", "01:00:5E:00:00:01",
                "A4:2B:8C:11:22", "A4:2B:8C:11:22:33:44",
                "A4-2B-8C-11-22-33", "GG:2B:8C:11:22:33", "<unknown>"
        };
        for (String value : rejected) {
            assertEquals("value=" + value, WifiDirectReadiness.ApVerifiability.UNKNOWN,
                    WifiDirectReadiness.classifyBssid(value));
        }
    }

    @Test
    public void redactedApIdentityIsUnknownEvidenceButNotStoredInDialog() {
        WifiDirectReadiness.Result redacted = evaluate(liveOnly(Boolean.TRUE, Boolean.FALSE,
                Boolean.FALSE, WifiDirectReadiness.ApVerifiability.UNKNOWN));
        assertTrue(redacted.prerequisitesMet);
        assertTrue(redacted.liveP2pReady);
        assertEquals(WifiDirectReadiness.EvidenceLevel.AP_IDENTITY_UNVERIFIED, redacted.evidenceLevel);
        assertFalse(redacted.directTransferAvailable);
        WifiDirectReadiness.Check ap = redacted.check(WifiDirectReadiness.KEY_AP_IDENTITY);
        assertEquals(WifiDirectReadiness.State.UNKNOWN, ap.state);
        assertTrue(ap.status.contains("Unknown"));
        assertTrue(ap.status.contains("redacted"));
        assertTrue(redacted.summary.contains("can't be verified from public WifiInfo"));
        assertTrue(redacted.dialogMessage.contains("Direct transfer unavailable"));

        WifiDirectReadiness.Result verifiable = evaluate(clearEvidence());
        assertFalse(verifiable.dialogMessage.contains("A4:2B"));
        assertFalse(verifiable.dialogMessage.contains("11:22:33"));
        assertFalse(verifiable.summary.contains("A4:2B"));
    }

    @Test
    public void staticPrerequisitesBlockAndUnknownFailsClosed() {
        WifiDirectReadiness.Result noFeature = evaluate(facts(false, true,
                Boolean.TRUE, Boolean.TRUE, Boolean.TRUE, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertFalse(noFeature.prerequisitesMet);
        assertEquals(WifiDirectReadiness.EvidenceLevel.NOT_READY, noFeature.evidenceLevel);
        assertEquals(WifiDirectReadiness.State.BLOCKED,
                noFeature.check(WifiDirectReadiness.KEY_P2P_SUPPORT).state);
        assertTrue(noFeature.summary.contains("Not ready yet"));

        WifiDirectReadiness.Result noManager = evaluate(facts(true, false,
                Boolean.TRUE, Boolean.TRUE, Boolean.TRUE, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertFalse(noManager.prerequisitesMet);
        assertTrue(noManager.check(WifiDirectReadiness.KEY_P2P_SUPPORT).status.contains("service"));

        WifiDirectReadiness.Result noWifi = evaluate(facts(true, true,
                Boolean.FALSE, Boolean.TRUE, Boolean.TRUE, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertFalse(noWifi.prerequisitesMet);
        assertEquals(WifiDirectReadiness.State.BLOCKED,
                noWifi.check(WifiDirectReadiness.KEY_WIFI_STATION).state);

        WifiDirectReadiness.Result unknownWifi = evaluate(facts(true, true,
                null, Boolean.TRUE, Boolean.TRUE, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertFalse(unknownWifi.prerequisitesMet);
        assertEquals(WifiDirectReadiness.State.UNKNOWN,
                unknownWifi.check(WifiDirectReadiness.KEY_WIFI_STATION).state);

        WifiDirectReadiness.Result locationOff = evaluate(facts(true, true,
                Boolean.TRUE, Boolean.TRUE, Boolean.FALSE, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertFalse(locationOff.prerequisitesMet);
        assertEquals(WifiDirectReadiness.State.BLOCKED,
                locationOff.check(WifiDirectReadiness.KEY_LOCATION_MODE).state);

        WifiDirectReadiness.Result locationUnknown = evaluate(facts(true, true,
                Boolean.TRUE, Boolean.TRUE, null, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertFalse(locationUnknown.prerequisitesMet);
        assertEquals(WifiDirectReadiness.State.UNKNOWN,
                locationUnknown.check(WifiDirectReadiness.KEY_LOCATION_MODE).state);

        // Static-only snapshot has live P2P fields unknown: prerequisites can pass,
        // but evidence is still not clear.
        WifiDirectReadiness.Result staticOnly = evaluate(facts(true, true,
                Boolean.TRUE, Boolean.TRUE, Boolean.TRUE, Boolean.FALSE,
                null, null, null, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertTrue(staticOnly.prerequisitesMet);
        assertFalse(staticOnly.liveP2pReady);
        assertEquals(WifiDirectReadiness.EvidenceLevel.NOT_READY, staticOnly.evidenceLevel);
        assertTrue(staticOnly.summary.contains("live Wi-Fi Direct state is not clear"));
    }

    @Test
    public void nearbyPermissionRulesAndBoundary() {
        WifiDirectReadiness.Result denied = evaluate(facts(true, true,
                Boolean.TRUE, Boolean.FALSE, Boolean.TRUE, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertFalse(denied.prerequisitesMet);
        WifiDirectReadiness.Check deniedCheck = denied.check(WifiDirectReadiness.KEY_NEARBY_PERMISSION);
        assertEquals(WifiDirectReadiness.State.BLOCKED, deniedCheck.state);
        assertTrue(deniedCheck.status.contains("Not granted"));
        assertTrue(deniedCheck.status.contains("won't request"));

        WifiDirectReadiness.Result unknown = evaluate(facts(true, true,
                Boolean.TRUE, null, Boolean.TRUE, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        assertFalse(unknown.prerequisitesMet);
        assertEquals(WifiDirectReadiness.State.UNKNOWN,
                unknown.check(WifiDirectReadiness.KEY_NEARBY_PERMISSION).state);

        WifiDirectReadiness.Facts oldAndroid = new WifiDirectReadiness.Facts(32,
                true, true, Boolean.TRUE, Boolean.TRUE, Boolean.TRUE, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE);
        WifiDirectReadiness.Result old = evaluate(oldAndroid);
        assertFalse(old.prerequisitesMet);
        WifiDirectReadiness.Check nearby = old.check(WifiDirectReadiness.KEY_NEARBY_PERMISSION);
        assertEquals(WifiDirectReadiness.State.BLOCKED, nearby.state);
        assertTrue(nearby.status.contains("Android 13"));

        WifiDirectReadiness.Facts boundary = new WifiDirectReadiness.Facts(33,
                true, true, Boolean.TRUE, Boolean.TRUE, Boolean.TRUE, Boolean.FALSE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE, WifiDirectReadiness.ApVerifiability.VERIFIABLE);
        WifiDirectReadiness.Result at33 = evaluate(boundary);
        assertTrue(at33.prerequisitesMet);
        assertEquals(WifiDirectReadiness.EvidenceLevel.PUBLIC_CHECKS_CLEAR, at33.evidenceLevel);
    }

    @Test
    public void vpnIsInformationalOnly() {
        for (Boolean vpn : new Boolean[]{Boolean.TRUE, Boolean.FALSE, null}) {
            WifiDirectReadiness.Result result = evaluate(facts(true, true,
                    Boolean.TRUE, Boolean.TRUE, Boolean.TRUE, vpn,
                    Boolean.TRUE, Boolean.FALSE, Boolean.FALSE,
                    WifiDirectReadiness.ApVerifiability.VERIFIABLE));
            assertTrue("vpn must not block prerequisites: " + vpn, result.prerequisitesMet);
            assertEquals("vpn must not block clear evidence: " + vpn,
                    WifiDirectReadiness.EvidenceLevel.PUBLIC_CHECKS_CLEAR, result.evidenceLevel);
            WifiDirectReadiness.Check check = result.check(WifiDirectReadiness.KEY_VPN);
            assertNotNull(check);
            assertEquals(WifiDirectReadiness.State.INFO, check.state);
            assertFalse(check.blocking);
            assertTrue(check.status.toLowerCase(Locale.ROOT).contains("informational"));
            assertTrue(result.dialogMessage.contains("Active VPN (informational):"));
        }
        WifiDirectReadiness.Result active = evaluate(facts(true, true,
                Boolean.TRUE, Boolean.TRUE, Boolean.TRUE, Boolean.TRUE,
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE,
                WifiDirectReadiness.ApVerifiability.VERIFIABLE));
        WifiDirectReadiness.Check vpn = active.check(WifiDirectReadiness.KEY_VPN);
        assertTrue(vpn.status.contains("Active"));
        assertTrue(vpn.status.contains("not changed or bypassed"));
    }

    @Test
    public void groupPresenceAndApEvidenceSurviveWithLiveMerge() {
        WifiDirectReadiness.Facts base = new WifiDirectReadiness.Facts(36,
                true, true, Boolean.TRUE, Boolean.TRUE, Boolean.TRUE, Boolean.FALSE,
                null, null, null, WifiDirectReadiness.ApVerifiability.VERIFIABLE);
        WifiDirectReadiness.Facts merged = base.withLive(new WifiDirectReadiness.LiveEvidence(
                Boolean.TRUE, Boolean.FALSE, Boolean.FALSE));
        assertEquals(WifiDirectReadiness.ApVerifiability.VERIFIABLE, merged.apVerifiability);
        WifiDirectReadiness.Result result = evaluate(merged);
        assertEquals(WifiDirectReadiness.EvidenceLevel.PUBLIC_CHECKS_CLEAR, result.evidenceLevel);
        assertTrue(result.liveP2pReady);
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsNullFacts() {
        WifiDirectReadiness.evaluate(null);
    }
}
