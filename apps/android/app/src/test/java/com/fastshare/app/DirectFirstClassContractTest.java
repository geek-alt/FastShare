package com.fastshare.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import org.junit.Test;

/** Offline source/contract checks for first-class native Wi-Fi Direct on Android. */
public final class DirectFirstClassContractTest {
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

    private static String mainSource() throws Exception {
        return read("src/main/java/com/fastshare/app/MainActivity.java");
    }

    private static String read(String relative) throws Exception {
        return new String(Files.readAllBytes(new File(appDir(), relative).toPath()),
                StandardCharsets.UTF_8);
    }

    private static String between(String source, String start, String end) {
        int from = source.indexOf(start);
        assertTrue("missing start: " + start, from >= 0);
        int to = source.indexOf(end, from + start.length());
        assertTrue("missing end: " + end + " after " + start, to > from);
        return source.substring(from, to);
    }

    private static void assertAbsent(String label, String region, String... needles) {
        for (String needle : needles) {
            assertFalse(label + " must not contain: " + needle, region.contains(needle));
        }
    }

    @Test public void directChipSitsBesideWifiAndUsbAndSwitchesTransport() throws Exception {
        String main = mainSource();
        String row = between(main, "private ViewGroup buildConnectionRow()", "// Compact Wi-Fi band status");
        assertTrue(row.contains("directChip = FastShareUi.connectionChip(this, \"Wi-Fi Direct\");"));
        assertTrue(row.contains("stack.addView(bandSlot,"));
        assertTrue(row.contains("chip.setSingleLine(false);"));
        assertTrue(row.contains("new Glyphs.DirectGlyph(this)"));
        assertTrue(row.contains("directChip.setOnClickListener(v -> setConnectionMode(ConnectionMode.DIRECT, true));"));
        assertTrue(row.contains("row.addView(wifiChip,"));
        assertTrue(row.contains("row.addView(usbChip, usbLp);"));
        assertTrue(row.contains("row.addView(directChip, directLp);"));

        String chips = between(main, "private void syncConnectionChips()", "private Set<String> knownPinSet()");
        assertTrue(chips.contains("boolean direct = connectionMode == ConnectionMode.DIRECT;"));
        assertTrue(chips.contains("directChip.setSelected(direct);"));
        assertTrue(chips.contains("directChip.setEnabled(enabled);"));
        assertTrue(chips.contains("\"Wi-Fi Direct connection, selected\""));
        assertTrue(chips.contains("\"Wi-Fi Direct connection, not selected. Switch to Direct.\""));

        String footer = between(main, "private void updateFooterAction()", "private void onFooterAction()");
        assertTrue("Direct send uses the explicit named Send button",
                footer.contains("footerActionButton.setText(direct ? \"Send\" : \"Review & send\");"));
        assertTrue(footer.contains("footerActionButton.setContentDescription(direct\n                    ? \"Send over Wi-Fi Direct\" : \"Review and send selected file\");"));
        assertTrue(footer.contains("footerActionButton.setContentDescription(\"Start receiving over Wi-Fi Direct\");"));

        String onFooter = between(main, "private void onFooterAction()", "// Mode, chooser, paste and My key interactions");
        assertTrue(onFooter.contains("if (connectionMode == ConnectionMode.DIRECT) {\n                directSendNow();"));
        assertTrue(onFooter.contains("} else if (connectionMode == ConnectionMode.DIRECT) {\n            startSimpleDirectReceive();"));

        String connUi = between(main, "private void applyConnectionModeUi(boolean restoreLanText)", "private void syncConnectionChips()");
        assertTrue(connUi.contains("addressField.setText(\"\");"));
        assertTrue(connUi.contains("receivePortGroup.setVisibility(usb || direct ? View.GONE : View.VISIBLE);"));
        String refresh = between(main, "private void refreshDeviceUi()", "/** True when a saved pin has a fresh hint");
        assertTrue("Direct never shows a manually entered receiver address",
                refresh.contains("int visibility = (send && !savedSelected && !direct) ? View.VISIBLE : View.GONE;"));
        assertTrue("Direct never shows manual key entry",
                refresh.contains("int visibility = (savedSelected || direct) ? View.GONE : View.VISIBLE;"));
    }

    @Test public void directSendUsesOwnerLifecycleVerifiedPeerAndNoLanFallback() throws Exception {
        String main = mainSource();
        String directSendNow = between(main, "private void directSendNow()", "private void beginDirectSend(");
        assertTrue(directSendNow.contains("if (currentMode != MODE_SEND || connectionMode != ConnectionMode.DIRECT) {"));
        assertTrue(directSendNow.contains("pendingDirectSend = new PendingDirectSend(source, peer.pin, peer.name);"));
        assertTrue(directSendNow.contains("requestDirectPermissionsIfNeeded(REQUEST_DIRECT_SIMPLE_SEND)"));
        assertTrue(directSendNow.contains("beginDirectSend(pending);"));
        assertAbsent("Direct send must not open a review/wizard", directSendNow,
                "AlertDialog", "showSavedPeerReviewDialog(", "reviewAndConfirm(", "new Dialog(");

        String begin = between(main, "private void beginDirectSend(", "private String runDirectSend(");
        assertTrue(begin.contains("TrustedPeers.Peer updated = trustedPeers.touch(selectedPeer.pin, \"\", System.currentTimeMillis());"));
        assertTrue(begin.contains("startRegularTransferProgress(false, false, peer.name + \" over Wi-Fi Direct\");"));
        assertTrue(begin.contains("String result = runDirectSend(source, peer.pin, peer.name);"));
        assertAbsent("Direct send never persists a LAN endpoint", begin,
                "target.host", "target.port", "sendSelection(");

        String run = between(main, "private String runDirectSend(", "private String sendDirectWithListenerRetry(");
        assertTrue("Android hosts the group through the DirectReceive owner lifecycle",
                run.contains("final DirectReceive direct = DirectReceive.simpleSender(this);"));
        assertTrue(run.contains("direct.open();"));
        assertTrue(run.contains("final String remote = direct.awaitVerifiedPeer(DirectReceive.SEND_PEER_TIMEOUT_MS);"));
        assertTrue(run.contains("direct.failure()"));
        assertTrue(run.contains("sendDirectWithListenerRetry(direct, remote, pin, source, files);"));
        assertTrue("Direct send must clean up its owned group on every path",
                run.contains("finally {") && run.contains("direct.close();"));
        assertTrue(run.contains("releaseCpuLock();") && run.contains("releaseWifiLock();") && run.contains("stopGuard();"));
        assertAbsent("Direct send has no LAN/USB/manual fallback", run,
                "sendSelection(", "sendOffline(", "receiveApproved(", "receiveOffline(", "ConnectionMode.LAN",
                "offlineHotspot", "addressField", "PeerAddress", "runNativeTransfer(");

        String retry = between(main, "private String sendDirectWithListenerRetry(", "private void startSimpleDirectReceive()");
        assertTrue("Listener startup retry connects with the verified remote IP on Windows DirectSend.Port",
                retry.contains("String result = NativeBridge.sendOfflineSelection(direct.address, direct.prefix, remote,\n                    DirectReceive.PORT, pin, identityDir, journalPath, files, source.documents);"));
        assertTrue(retry.contains("if (!remote.equals(direct.verifiedPeerForSend())) {"));
        assertTrue(retry.contains("DirectSendPolicy.LISTENER_STARTUP_BUDGET_MS"));
        assertTrue(retry.contains("DirectSendPolicy.shouldRetryConnect(result, authenticated, progressBytes,"));
        assertAbsent("Direct send never falls back or retries outside the bounded pre-TLS policy", retry,
                "sendSelection(", "NativeBridge.send(", "sendOffline(", "receiveApproved(", "ConnectionMode.LAN",
                "offlineHotspot", "addressField", "PeerAddress");
    }

    @Test public void directReceiveIsSimpleOwnerWithExplicitAcceptAndOldDialogStaysReachable() throws Exception {
        String main = mainSource();
        String simple = between(main, "private void startSimpleDirectReceive()", "private void beginSimpleDirectReceive(");
        assertTrue(simple.contains("if (currentMode != MODE_RECEIVE || connectionMode != ConnectionMode.DIRECT) {"));
        assertTrue(simple.contains("REQUEST_DIRECT_SIMPLE_RECEIVE"));
        assertAbsent("Simple Direct receive shows no diagnostic dialog or options", simple,
                "AlertDialog", "new Dialog(", "twoFiles", "joinWindows", "fiveOnly", "sameChannel",
                "diagnosticOwnerFrequency", "timing", "osBuffers");

        String begin = between(main, "private void beginSimpleDirectReceive(", "private void reviewDirectReceive()");
        assertTrue("Simple Direct receive uses the single-manifest owner receiver",
                begin.contains("startReceivingInternal(true, false, DirectReceive.simpleOwner(this));"));
        assertAbsent("Simple Direct receive never uses the advanced two-file or diagnostic paths", begin,
                "beginDirectTwoFiles(direct.twoFiles)", "joinWindows", "twoFiles", "WindowsOwnerChooser",
                "AlertDialog", "receiveApproved(");

        String review = between(main, "private void reviewDirectReceive()", "static String directReceiveDialogMessage(");
        assertTrue("Old advanced dialog remains for diagnostics / two-file reuse",
                review.contains("twoFiles.setText(\"Receive two files on one connection\");"));
        assertTrue(review.contains("joinWindows.setText(\"Diagnostic: join a Windows PC acting as Wi-Fi Direct group owner\");"));
        assertTrue(review.contains("DirectReceive.diagnosticOwnerFrequencyLabel()"));
        assertTrue(review.contains("(connectionMode != ConnectionMode.LAN && connectionMode != ConnectionMode.DIRECT)"));
        assertTrue("Direct options button is separate from the LAN Receive via Wi-Fi Direct button",
                main.contains("directOptionsButton.setOnClickListener(v -> reviewDirectReceive());"));
        assertTrue(main.contains("directReceiveButton.setOnClickListener(v -> reviewDirectReceive());"));
        assertTrue(main.contains("int visibility = direct && !send && !receiving && Build.VERSION.SDK_INT >= 35"));

        String start = between(main, "private void startReceivingInternal(boolean requireApproval, boolean anyTrusted, DirectReceive direct,", "/** Standard-Wi-Fi advertisement failed");
        assertTrue("Direct requires explicit approval and a saved peer",
                start.contains("if (direct != null && (!requireApproval || anyTrusted\n                || (connectionMode != ConnectionMode.LAN && connectionMode != ConnectionMode.DIRECT)\n                || isOfflineActive() || selectedPeer == null)) return;"));
        assertTrue(start.contains("output = NativeBridge.receiveOffline(direct.address, direct.prefix, receivePort,"));
        assertTrue(start.contains("return direct.canAccept(count, bytes)"));
        assertTrue(start.contains("&& requestOfferConfirmation(offerGen, senderPin, firstName, count, bytes)"));
        assertTrue(start.contains("&& direct.canAccept(count, bytes);"));
        assertTrue(start.contains("if (direct != null) direct.close();"));
        assertTrue("Stop and teardown cancel the offline/Direct socket", main.contains("NativeBridge.stopOffline();"));
        assertTrue("Direct branch binds the exact Direct address via receiveOffline, never the LAN wildcard receiver",
                start.indexOf("NativeBridge.receiveOffline(direct.address, direct.prefix, receivePort,")
                        < start.indexOf("} else if (offline) {\n                        // Offline Wi-Fi host receive"));

        String perms = between(main, "public void onRequestPermissionsResult(", "// Share intake and local preparation");
        assertTrue(perms.contains("if (requestCode == REQUEST_DIRECT_SIMPLE_SEND) {"));
        assertTrue(perms.contains("beginDirectSend(pending);"));
        assertTrue(perms.contains("if (requestCode == REQUEST_DIRECT_SIMPLE_RECEIVE) {"));
        assertTrue(perms.contains("beginSimpleDirectReceive(pin);"));

        assertTrue(main.contains("directSender.abort(\"Sender closed\");"));
        assertTrue(main.contains("NativeBridge.stopOffline();\n        stopGuard();"));
    }

    @Test public void directReceiveAddsReadinessHintOnlyToSendModeAndKeepsReceiveAuthPath() throws Exception {
        String direct = read("src/main/java/com/fastshare/app/DirectReceive.java");
        assertTrue(direct.contains("static DirectReceive simpleOwner(Context context)"));
        assertTrue(direct.contains("static DirectReceive simpleSender(Context context)"));
        assertTrue(direct.contains("static final int READINESS_HINT_PORT = PORT;"));
        assertTrue(direct.contains("\"FTX-DIRECT-READY/1\".getBytes(java.nio.charset.StandardCharsets.US_ASCII)"));
        assertTrue(direct.contains("static final long SEND_PEER_TIMEOUT_MS = 60000L;"));

        int readiness = direct.indexOf("if (sendMode) openReadinessListener();");
        int watchStart = direct.indexOf("monitor = new Thread(this::watch, \"FastShare-Direct-watch\");");
        assertTrue("UDP hint socket is bound when the owner address exists, before watch starts",
                readiness > 0 && watchStart > readiness);

        String open = between(direct, "private void openReadinessListener()", "private void watch()");
        assertTrue(open.contains("DatagramSocket socket = new DatagramSocket(null);"));
        assertTrue(open.contains("socket.bind(new InetSocketAddress(InetAddress.getByName(address), READINESS_HINT_PORT));"));
        assertTrue(open.contains("if (!sendMode || address == null || prefix < 8) return;"));
        assertTrue(open.contains("hintSocket = socket;"));

        String watch = between(direct, "private void watch()", "String verifiedPeerForSend()");
        String sendBranch = between(watch, "if (sendMode) {", "} else {\n                        InetAddress ip = client.getIpAddress();");
        assertTrue(sendBranch.contains("String hint = pollReadinessHint();"));
        assertTrue(sendBranch.contains("String osAddress = reportedPeerAddress(client);"));
        assertTrue(sendBranch.contains("boolean stableMember = member != null && memberSamples >= 2;"));
        assertTrue(sendBranch.contains("String chosen = resolveOwnerPeerAddress(osAddress, hint, stableMember);"));
        assertTrue(sendBranch.contains("require(clientPairValid(chosen, address, prefix), \"Invalid Direct peer\");"));
        assertTrue(sendBranch.contains("ready = verifyOwnerPeer(client, chosen, osAddress == null);"));
        assertAbsent("The hint path must never use authenticatedAddress or claim authentication", sendBranch,
                "authenticatedAddress", "NativeBridge", "samePeer(", "AUTH_PIN");

        String receiveBranch = between(watch, "} else {\n                        InetAddress ip = client.getIpAddress();", "require(ready || !joined, \"Direct peer address lost\");");
        assertTrue("Receive keeps the OS client IP / authenticated socket fallback and never reads the hint",
                receiveBranch.contains("String socketIp = authenticatedAddress;"));
        assertTrue(receiveBranch.contains("if (ip == null) ip = android.net.InetAddresses.parseNumericAddress(socketIp);"));
        assertTrue(receiveBranch.contains("ready = verifyOwnerPeer(client, ip.getHostAddress(), false);"));
        assertAbsent("Receive mode never uses the send-only hint", receiveBranch,
                "hint", "pollReadinessHint", "resolveOwnerPeerAddress", "hintPeer", "peerFromHint");
        assertTrue(direct.contains("if (!sendMode || socket == null) return hintPeer;"));
        assertTrue(direct.contains("boolean peerFromHint() { return peerFromHint; }"));
        assertTrue(direct.contains("validReadinessHint(packet.getData(), packet.getOffset(), packet.getLength(),\n                    source, address, prefix)"));
        assertTrue(direct.contains("throw new IOException(\"Conflicting Wi-Fi Direct readiness hints. No file sent.\");"));

        String abort = between(direct, "void abort(String reason) {", "@Override public void close()");
        assertTrue(abort.contains("closeReadinessSocket();"));
        String close = between(direct, "@Override public void close() {", "private void cleanupWindowsClient()");
        assertTrue(close.contains("closeReadinessSocket();"));

        String canAccept = between(direct, "boolean canAccept(long files, long bytes) {", "boolean stopped()");
        assertTrue("Simple mode accepts one bounded normal multi-file manifest",
                canAccept.contains("boolean withinLimits = simpleMode\n                ? acceptsManifest(files, bytes, true) : accepts(files, bytes, true);"));
        assertAbsent("Offer acceptance never uses the untrusted hint", canAccept, "hint", "peerFromHint");
        assertTrue(canAccept.contains("!authenticatedPeerMatches(peer, NativeBridge.authenticatedAddress())"));
        String verify = between(direct, "private boolean verifyOwnerPeer(", "private static String reportedPeerAddress(");
        assertTrue("Unforced OS route check covers OS-reported and hint-derived peers",
                verify.contains("route.connect(target, PORT);"));
        assertTrue(verify.contains("if (!address.equals(source.getHostAddress())) {"));
        assertTrue(verify.contains("\"Android selected the VPN for the PC instead of Wi-Fi Direct. No file sent.\""));
        assertTrue(verify.contains("clientKey = identity;\n        peer = candidate;\n        peerFromHint = fromHint;"));
    }
}
