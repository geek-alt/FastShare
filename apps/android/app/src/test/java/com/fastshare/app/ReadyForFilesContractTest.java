package com.fastshare.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** Offline source/contract checks for the wired one-tap Ready for files receive. */
public final class ReadyForFilesContractTest {
    private static File appDir() {
        File dir = new File(System.getProperty("user.dir", "."));
        for (int i = 0; i < 5 && dir != null; i++) {
            if (new File(dir, "src/main/java/com/fastshare/app/MainActivity.java").isFile()) {
                return dir;
            }
            dir = dir.getParentFile();
        }
        throw new IllegalStateException("app module directory not found");
    }

    private static String readMain() throws Exception {
        return new String(Files.readAllBytes(
                new File(appDir(), "src/main/java/com/fastshare/app/MainActivity.java").toPath()),
                StandardCharsets.UTF_8);
    }

    private static boolean has(String source, String needle) {
        return source.contains(needle);
    }

    @Test
    public void readyPanelIsProminentBeforeChooserAndUsesExactPolicyText() throws Exception {
        String main = readMain();
        int ready = main.indexOf("addContentSection(content, buildReadyPanel());");
        int chooser = main.indexOf("addContentSection(content, buildChooserCard());");
        assertTrue("ready panel must exist", ready > 0);
        assertTrue("ready panel must be placed before the file chooser", chooser > ready);
        assertTrue(main.contains("readyButton = FastShareUi.primaryButton(this, ReadyForFiles.IDLE_LABEL);"));
        assertTrue(main.contains("ReadyForFiles.IDLE_HELPER"));
        assertTrue(main.contains("ReadyForFiles.ACTIVE_HELPER"));
        assertTrue(main.contains("ReadyForFiles.STOP_LABEL"));
        assertTrue("active state shows remaining time", main.contains("ReadyForFiles.activeStatus(remaining)"));
        assertFalse("the old hidden quickListen button was replaced", main.contains("quickListen"));
        assertTrue("Receive via Wi-Fi Direct remains wired", main.contains("reviewDirectReceive()"));
    }

    @Test
    public void oneTapUsesExistingPermissionAnyTrustedFlowAndNoAutoStart() throws Exception {
        String main = readMain();
        assertTrue(main.contains("requestLocalNetworkFor(PERMISSION_ANY_TRUSTED, null, null, null);"));
        assertTrue(main.contains("case PERMISSION_ANY_TRUSTED:"));
        assertTrue(main.contains("startReadyForFilesSession();"));
        assertTrue(main.contains("startReceivingInternal(true, true, null, keepPriorVerified, false);"));
        assertTrue("permission result must still be gated on foreground/eligibility",
                main.contains("boolean readyAllowed = allowed && readyPendingStart && readyActivityStarted"));
        assertTrue("native pinned receiveApproved with per-offer confirmation is preserved",
                main.contains("NativeBridge.receiveApproved(receivePort, outDir.getAbsolutePath(),"));
        assertTrue("ready does not auto-start on launch",
                !main.contains("startReadyForFilesSession();\n        loadIdentity"));
    }

    @Test
    public void rearmKeepsOriginalWindowResultsAndReceiptExport() throws Exception {
        String main = readMain();
        assertTrue(main.contains("if (readySession.isArmed()) {"));
        assertTrue(main.contains("rearmReadyAfterVerifiedDelivery();"));
        assertTrue(main.contains("startReceivingInternal(true, true, null, true, true);"));
        assertTrue("rearm requires original window gating", main.contains("readySession.canRearm(now)"));
        assertTrue("rearm keeps previous results", main.contains("if (!keepReceivedResults) {"));
        assertTrue("keep prior verified result across declined/failed attempts",
                main.contains("boolean keepPriorVerified = activeReceivePreservesResults && receivedHasVerifiedResult;"));
        assertTrue("ready deadline is never reset on rearm",
                main.contains("nearbyDeadlineMs = readySession.deadlineMs();"));
        assertTrue("signed receipt stays exportable from the received card",
                main.contains("\"Export signed receipt…\""));
        assertTrue(main.contains("launchReceiptExport(receivedReceiptProof)"));
        assertTrue("verified delivery updates persistent receipt proof",
                main.contains("receivedReceiptProof = safeProofFileName(currentProof);"));
        assertTrue("export remains allowed while ready is listening",
                main.contains("return readySession.isArmed() && listeningToTrusted"));
    }

    @Test
    public void explicitStopBackgroundExpiryModeNetworkAndTeardownDisarm() throws Exception {
        String main = readMain();
        assertTrue(main.contains("private final Runnable nearbyVisibilityTimeout = () -> {"));
        assertTrue(main.contains("if (readySession.isArmed()) {"));
        assertTrue(main.contains("onReadyDeadlineReached();"));
        assertTrue("expiry must not interrupt an authenticated transfer",
                main.contains("&& (offerDialogActive || NativeBridge.preparation()[0] != 0);"));
        assertTrue(main.contains("boolean transferActive = trustedReceiver && !stoppingReceive"));
        assertTrue("onStop disarms ready mode", main.contains("stopReadyForFiles(false);"));
        assertTrue("onStop marks activity background",
                main.contains("readyActivityStarted = false;"));
        assertTrue("network callback enforces fingerprint guard",
                main.contains("enforceReadyNetworkGuard();"));
        assertTrue("Wi-Fi link changes are observed",
                main.contains("public void onLinkPropertiesChanged(Network network,"));
        assertTrue("mode switch disarms", main.contains("boolean pendingReadyPermission = readyPendingStart"));
        assertTrue("teardown disarms and removes timers",
                main.contains("mainHandler.removeCallbacks(readyTickRunnable);"));
        assertTrue(main.contains("readySession.disarm();"));
        assertFalse("no background service is added for ready mode",
                main.contains("startService(new Intent(this, ReadyService"));
    }
}
