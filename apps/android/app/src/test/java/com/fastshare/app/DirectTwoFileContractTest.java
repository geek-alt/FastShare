package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** Offline source/contract checks for opt-in two-file Direct receive. */
public final class DirectTwoFileContractTest {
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

    private static File repoFile(String relativePath) {
        File dir = appDir();
        for (int i = 0; i < 5 && dir != null; i++) {
            File candidate = new File(dir, relativePath);
            if (candidate.isFile()) return candidate;
            dir = dir.getParentFile();
        }
        throw new IllegalStateException("repository file not found: " + relativePath);
    }

    private static String read(File file) throws Exception {
        return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
    }

    @Test public void directDialogAddsExactUncheckedCheckboxAboveTimingAndKeepsExistingControls()
            throws Exception {
        String main = read(new File(appDir(), "src/main/java/com/fastshare/app/MainActivity.java"));
        String direct = read(new File(appDir(), "src/main/java/com/fastshare/app/DirectReceive.java"));

        assertTrue(main.contains("twoFiles.setText(\"Receive two files on one connection\");"));
        assertTrue(main.contains("twoFiles.setChecked(false);"));
        assertTrue(main.contains("twoFiles.setMinHeight(dp(48));"));
        int twoFilesAdd = main.indexOf("options.addView(twoFiles);");
        int timingAdd = main.indexOf("options.addView(timing);");
        int osBuffersAdd = main.indexOf("options.addView(osBuffers);");
        assertTrue("new option must be above timing options",
                twoFilesAdd > 0 && timingAdd > twoFilesAdd && osBuffersAdd > timingAdd);
        assertTrue("options area must fit six visible rows and seven with system buffers",
                main.contains("Math.min(7 * 48"));

        // Existing visible labels and controls stay intact for automation.
        for (String label : new String[] {
                "Require 5 GHz for this transfer",
                "Require current 5 GHz Wi-Fi channel",
                "Diagnostic: join a Windows PC acting as Wi-Fi Direct group owner",
                "Log local transfer timings",
                "Use system TCP buffers for this test"
        }) {
            assertTrue("missing existing label: " + label, main.contains(label));
        }
        assertTrue(main.contains("directFrequency.setText(DirectReceive.diagnosticOwnerFrequencyLabel());"));
        assertTrue(direct.contains("DIAGNOSTIC_OWNER_FREQUENCY_MHZ = 5745"));
        assertTrue(direct.contains("\"Diagnostic: host Direct at \" + DIAGNOSTIC_OWNER_FREQUENCY_MHZ + \" MHz\""));
        assertTrue(main.contains("port = DirectReceive.PORT;"));
    }

    @Test public void optInUsesSeparateThreadLocalSingleUseJniFlag() throws Exception {
        String bridge = read(new File(appDir(), "src/main/java/com/fastshare/app/NativeBridge.java"));
        String main = read(new File(appDir(), "src/main/java/com/fastshare/app/MainActivity.java"));
        String rust = read(repoFile("crates/ftx-jni/src/lib.rs"));

        assertTrue(bridge.contains("static native void beginDirectTwoFiles(boolean enabled);"));
        assertTrue(bridge.contains("default boolean firstTransferComplete(String proofFileName)"));
        assertTrue(main.contains("NativeBridge.beginDirectTwoFiles(direct.twoFiles);"));
        assertTrue(main.contains("NativeBridge.beginDirectTwoFiles(false);"));
        assertTrue(rust.contains("static DIRECT_TWO_FILES: std::cell::Cell<bool>"));
        assertTrue(rust.contains("Java_com_fastshare_app_NativeBridge_beginDirectTwoFiles"));
        assertTrue(rust.contains("fn take_direct_two_files_flag() -> bool"));
        int offline = rust.indexOf("pub extern \"system\" fn Java_com_fastshare_app_NativeBridge_receiveOffline");
        int consume = rust.indexOf("let two_files_armed = take_direct_two_files_flag();", offline);
        int validate = rust.indexOf("validate_direct_two_file_opt_in(two_files_armed, true, &peer_fingerprint)", offline);
        assertTrue("flag consumed at receiveOffline entry", consume > offline);
        assertTrue("flag requires pinned offer consent and one pinned sender", validate > consume);
    }

    @Test public void secondFileRequiresFreshApprovalReceiptTimeoutResetAndPartialMessage()
            throws Exception {
        String main = read(new File(appDir(), "src/main/java/com/fastshare/app/MainActivity.java"));
        String rust = read(repoFile("crates/ftx-jni/src/lib.rs"));

        assertTrue(main.contains("resetDirectForSecondFile(offerGen, firstProof)"));
        assertTrue(main.contains("offerActive = true;"));
        assertTrue(main.contains("offerCancelled = false;"));
        assertTrue(main.contains("offerResolved = false;"));
        assertTrue(main.contains("progressTracker.reset();"));
        assertTrue(main.contains("showPartialCompletion(detail);"));
        assertTrue(main.contains("Log.i(\"FastShareTiming\", \"direct_reuse=1 partial=\""));

        assertTrue(rust.contains("set_tls_io_timeouts(stream, TRANSFER_IDLE_TIMEOUT)"));
        assertTrue(rust.contains("reset_transfer_progress();"));
        assertTrue(rust.contains("if !on_first_receipt(&first_proof_name)"));
        assertTrue(rust.contains("Partial completion: the first file was saved with its signed receipt"));
        assertTrue(rust.contains("firstTransferComplete"));
        assertTrue(rust.contains("direct_reuse=1 partial={} first_proof={} second_proof={}"));
    }

    @Test public void partialCompletionHelperAndSafeProofNames() {
        assertTrue(MainActivity.isPartialCompletionResult("Partial completion: first saved"));
        assertTrue(MainActivity.isPartialCompletionResult("  Partial completion: first saved"));
        assertFalse(MainActivity.isPartialCompletionResult("receive error: refused"));
        assertFalse(MainActivity.isPartialCompletionResult(""));
        assertFalse(MainActivity.isPartialCompletionResult(null));

        String proof = "ab".repeat(32) + ".fsreceipt";
        assertEquals(proof, MainActivity.safeProofFileName(proof));
        assertNull(MainActivity.safeProofFileName(null));
        assertNull(MainActivity.safeProofFileName("../" + proof));
        assertNull(MainActivity.safeProofFileName("C:\\secret\\" + proof));
        assertNull(MainActivity.safeProofFileName("AB".repeat(32) + ".fsreceipt"));
        assertNull(MainActivity.safeProofFileName(proof + "\n"));
        assertNotNull(MainActivity.safeProofFileName("01".repeat(32) + ".fsreceipt"));
    }
}
