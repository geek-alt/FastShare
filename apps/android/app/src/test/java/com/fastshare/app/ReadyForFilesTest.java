package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline tests for the bounded foreground Ready for files receive policy. */
public class ReadyForFilesTest {
    private static final String MIDDLE_DOT = "\u00b7";

    @Test
    public void idleLabelIsExactAndHelpersAreCompactAndExplainForegroundApproval() {
        assertEquals("Ready for files " + MIDDLE_DOT + " 10 min", ReadyForFiles.IDLE_LABEL);
        assertEquals("Ready for files \u00b7 10 min", ReadyForFiles.IDLE_LABEL);
        assertEquals("Stop", ReadyForFiles.STOP_LABEL);
        assertEquals(ReadyForFiles.WINDOW_MS, NearbyPolicy.RECEIVE_NEARBY_BUDGET_MS);
        assertEquals(10L * 60L * 1000L, ReadyForFiles.WINDOW_MS);

        // One concise helper shared by idle and active states so the panel stays
        // compact and never repeats two different instructions.
        assertEquals("Keep FastShare open. Approve each offer from saved devices.",
                ReadyForFiles.IDLE_HELPER);
        assertEquals(ReadyForFiles.IDLE_HELPER, ReadyForFiles.ACTIVE_HELPER);
        for (String helper : new String[] {ReadyForFiles.IDLE_HELPER, ReadyForFiles.ACTIVE_HELPER}) {
            assertTrue(helper, helper.length() <= 64);
            assertTrue(helper, helper.contains("Keep FastShare open"));
            assertTrue(helper, helper.contains("Approve each offer from saved devices"));
            assertFalse(helper, helper.toLowerCase().contains("anyone"));
            assertFalse(helper, helper.toLowerCase().contains("auto-accept"));
        }
        assertTrue(ReadyForFiles.IDLE_DESCRIPTION.contains("saved devices"));
        assertTrue(ReadyForFiles.IDLE_DESCRIPTION.contains("Approve each offer"));
        assertTrue(ReadyForFiles.IDLE_DESCRIPTION.contains("Keep FastShare open"));
    }

    @Test
    public void idleEligibilityNeedsForegroundLanIdleAndSavedPeers() {
        assertTrue(ReadyForFiles.eligible(true, true, false, true, false));
        assertFalse("background is never eligible",
                ReadyForFiles.eligible(false, true, false, true, false));
        assertFalse("USB/non-LAN is never eligible",
                ReadyForFiles.eligible(true, false, false, true, false));
        assertFalse("Offline Wi-Fi is never eligible",
                ReadyForFiles.eligible(true, true, true, true, false));
        assertFalse("no saved peer means no ready button",
                ReadyForFiles.eligible(true, true, false, false, false));
        assertFalse("busy send/receive/save/pair/scan is not idle",
                ReadyForFiles.eligible(true, true, false, true, true));
    }

    @Test
    public void windowIsAbsoluteTenMinutesAndRearmNeverExtendsIt() {
        ReadyForFiles.Session session = new ReadyForFiles.Session();
        assertFalse(session.isArmed());
        assertFalse(session.inWindow(0L));
        assertEquals(0L, session.deadlineMs());
        assertEquals(0L, session.remainingMs(0L));
        assertEquals(ReadyForFiles.Action.NONE,
                ReadyForFiles.afterAttempt(session, ReadyForFiles.DeliveryOutcome.VERIFIED, 1L));

        final long armedAt = 1_000L;
        final long originalDeadline = armedAt + ReadyForFiles.WINDOW_MS;
        session.arm(armedAt);
        assertTrue(session.isArmed());
        assertEquals(originalDeadline, session.deadlineMs());
        assertTrue(session.inWindow(armedAt));
        assertTrue(session.inWindow(originalDeadline - 1L));
        assertFalse(session.inWindow(originalDeadline));
        assertEquals(ReadyForFiles.WINDOW_MS, session.remainingMs(armedAt));

        // Repeated verified deliveries inside the window rearm the same session but
        // never move the absolute deadline or add time.
        long[] deliveryTimes = {2_000L, 60_000L, 300_000L, originalDeadline - 1L};
        for (long deliveryAt : deliveryTimes) {
            assertTrue(session.canRearm(deliveryAt));
            assertEquals(ReadyForFiles.Action.REARM,
                    ReadyForFiles.afterAttempt(session, ReadyForFiles.DeliveryOutcome.VERIFIED, deliveryAt));
            assertEquals(originalDeadline, session.deadlineMs());
            assertEquals(originalDeadline - deliveryAt, session.remainingMs(deliveryAt));
        }
        assertTrue(session.remainingMs(originalDeadline - 1L) < ReadyForFiles.WINDOW_MS);

        // At and after the original deadline a verified delivery cannot rearm.
        assertFalse(session.canRearm(originalDeadline));
        assertEquals(ReadyForFiles.Action.DISARM,
                ReadyForFiles.afterAttempt(session, ReadyForFiles.DeliveryOutcome.VERIFIED, originalDeadline));
        assertEquals(ReadyForFiles.Action.DISARM,
                ReadyForFiles.afterAttempt(session, ReadyForFiles.DeliveryOutcome.VERIFIED, originalDeadline + 5_000L));
        assertEquals(0L, session.remainingMs(originalDeadline + 1L));
    }

    @Test
    public void armingAnActiveSessionNeverExtendsOrReplacesDeadline() {
        ReadyForFiles.Session session = new ReadyForFiles.Session();
        session.arm(1_000L);
        long deadline = session.deadlineMs();
        session.arm(400_000L);
        assertEquals(deadline, session.deadlineMs());
        assertTrue(session.inWindow(deadline - 1L));
        assertFalse(session.inWindow(deadline));
        assertEquals(ReadyForFiles.Action.DISARM,
                ReadyForFiles.afterAttempt(session, ReadyForFiles.DeliveryOutcome.VERIFIED, deadline));
    }

    @Test
    public void onlyVerifiedDeliveryInsideWindowRearmsAndEverythingElseDisarms() {
        ReadyForFiles.DeliveryOutcome[] ending = {
                ReadyForFiles.DeliveryOutcome.DECLINED,
                ReadyForFiles.DeliveryOutcome.FAILED,
                ReadyForFiles.DeliveryOutcome.STOPPED
        };
        for (ReadyForFiles.DeliveryOutcome outcome : ending) {
            ReadyForFiles.Session session = new ReadyForFiles.Session();
            session.arm(1_000L);
            assertEquals(outcome.name(), ReadyForFiles.Action.DISARM,
                    ReadyForFiles.afterAttempt(session, outcome, 5_000L));
            // The caller disarms; nothing can rearm until the user starts a fresh opt-in.
            session.disarm();
            assertFalse(session.isArmed());
            assertEquals(0L, session.deadlineMs());
            assertEquals(ReadyForFiles.Action.NONE,
                    ReadyForFiles.afterAttempt(session, ReadyForFiles.DeliveryOutcome.VERIFIED, 6_000L));
        }
        ReadyForFiles.Session expired = new ReadyForFiles.Session();
        expired.arm(0L);
        assertEquals(ReadyForFiles.Action.DISARM, ReadyForFiles.afterAttempt(expired,
                ReadyForFiles.DeliveryOutcome.VERIFIED, ReadyForFiles.WINDOW_MS));
        assertEquals(ReadyForFiles.Action.REARM, ReadyForFiles.afterAttempt(expired,
                ReadyForFiles.DeliveryOutcome.VERIFIED, ReadyForFiles.WINDOW_MS - 1L));
    }

    @Test
    public void deadlineDisarmsIdleReceiverButLeavesAnActiveTransferRunning() {
        ReadyForFiles.Session session = new ReadyForFiles.Session();
        session.arm(0L);
        assertEquals(ReadyForFiles.Action.NONE,
                ReadyForFiles.onDeadline(session, ReadyForFiles.WINDOW_MS - 1L, false));
        assertEquals(ReadyForFiles.Action.NONE,
                ReadyForFiles.onDeadline(session, ReadyForFiles.WINDOW_MS - 1L, true));
        assertEquals(ReadyForFiles.Action.DISARM_KEEP_TRANSFER,
                ReadyForFiles.onDeadline(session, ReadyForFiles.WINDOW_MS, true));
        assertEquals(ReadyForFiles.Action.DISARM_KEEP_TRANSFER,
                ReadyForFiles.onDeadline(session, ReadyForFiles.WINDOW_MS + 5L, true));
        assertEquals(ReadyForFiles.Action.DISARM,
                ReadyForFiles.onDeadline(session, ReadyForFiles.WINDOW_MS, false));
        // The deadline handler disarms; after that a finished transfer cannot rearm.
        session.disarm();
        assertEquals(ReadyForFiles.Action.NONE,
                ReadyForFiles.onDeadline(session, ReadyForFiles.WINDOW_MS + 5L, true));
        assertEquals(ReadyForFiles.Action.NONE, ReadyForFiles.afterAttempt(session,
                ReadyForFiles.DeliveryOutcome.VERIFIED, ReadyForFiles.WINDOW_MS - 1L));
    }

    @Test
    public void networkChangeRequiresSameWifiFingerprint() {
        String wifi = "101:192.168.1.24/24";
        assertFalse(ReadyForFiles.networkChanged(wifi, wifi));
        assertTrue(ReadyForFiles.networkChanged(wifi, "102:192.168.1.24/24"));
        assertTrue(ReadyForFiles.networkChanged(wifi, "101:192.168.1.24/16"));
        assertTrue(ReadyForFiles.networkChanged(wifi, ""));
        assertTrue(ReadyForFiles.networkChanged("", wifi));
        assertTrue(ReadyForFiles.networkChanged(null, wifi));
    }

    @Test
    public void remainingTimeFormattingIsCeiledBoundedAndReadable() {
        assertEquals("10:00", ReadyForFiles.formatRemaining(ReadyForFiles.WINDOW_MS));
        assertEquals("10:00", ReadyForFiles.formatRemaining(599_001L));
        assertEquals("9:59", ReadyForFiles.formatRemaining(599_000L));
        assertEquals("9:42", ReadyForFiles.formatRemaining(582_000L));
        assertEquals("1:00", ReadyForFiles.formatRemaining(60_000L));
        assertEquals("0:01", ReadyForFiles.formatRemaining(1L));
        assertEquals("0:00", ReadyForFiles.formatRemaining(0L));
        assertEquals("0:00", ReadyForFiles.formatRemaining(-500L));

        assertEquals("Ready for files " + MIDDLE_DOT + " 10:00 left",
                ReadyForFiles.activeStatus(ReadyForFiles.WINDOW_MS));
        assertEquals("Ready for files \u00b7 9:42 left", ReadyForFiles.activeStatus(582_000L));
        assertEquals("0 s remaining", ReadyForFiles.remainingPhrase(0L));
        assertEquals("1 min remaining", ReadyForFiles.remainingPhrase(60_000L));
        assertEquals("9 min 42 s remaining", ReadyForFiles.remainingPhrase(582_000L));
    }
}
