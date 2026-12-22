package com.fastshare.app;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;

public final class DirectFileSelectionTest {
    private static final String SESSION = "0123456789abcdef0123456789abcdef";

    @Rule public TemporaryFolder temporary = new TemporaryFolder();

    private static String sha256(byte[] value) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(value);
        StringBuilder out = new StringBuilder(64);
        for (byte b : hash) {
            out.append(Character.forDigit((b >>> 4) & 0xf, 16));
            out.append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }

    private static DirectFileSelection.Selection stage(File filesDir, String name, byte[] bytes)
            throws IOException {
        return DirectFileSelection.stage(filesDir, name, new ByteArrayInputStream(bytes));
    }

    private static void writeSavedReceipt(File receiveDir, String receipt) throws Exception {
        File receipts = new File(receiveDir, "receipts");
        assertTrue(receipts.mkdirs());
        byte[] bytes = receipt.getBytes(StandardCharsets.UTF_8);
        Files.write(new File(receipts, sha256(bytes) + ".fsreceipt").toPath(), bytes);
    }

    @Test public void stagePublishesExactJsonWithoutPathsAndConsumesOnce() throws Exception {
        File filesDir = temporary.newFolder();
        byte[] bytes = "selected payload for the debug lab".getBytes(StandardCharsets.UTF_8);
        String name = "Quarterly Report v2.txt";
        DirectFileSelection.Selection selection = stage(filesDir, name, bytes);

        assertEquals(1, selection.version);
        assertEquals(name, selection.name);
        assertEquals(bytes.length, selection.bytes);
        assertEquals(DirectFileProtocol.utf8Hex(name), selection.nameHex);
        assertEquals(sha256(bytes), selection.sha256);

        File selectionFile = DirectFileSelection.selectionFile(filesDir);
        assertTrue(selectionFile.isFile());
        String json = new String(Files.readAllBytes(selectionFile.toPath()),
                StandardCharsets.UTF_8);
        String expected = "{\"version\":1,\"bytes\":" + bytes.length
                + ",\"name_hex\":\"" + DirectFileProtocol.utf8Hex(name)
                + "\",\"sha256\":\"" + selection.sha256 + "\"}";
        assertEquals("selection.json must be exact", expected, json);
        assertFalse("no filesystem path may be published", json.contains(filesDir.getAbsolutePath()));
        assertFalse(json.contains("direct-files"));
        assertFalse(json.contains("snapshot"));
        assertFalse(json.contains("path"));

        File snapshot = DirectFileTestFiles.stagedSnapshot(filesDir);
        assertArrayEquals(bytes, Files.readAllBytes(snapshot.toPath()));
        assertTrue(DirectFileSelection.hasLocalSelection(filesDir));
        assertEquals(selectionJson(selection), json);

        DirectFileSelection.Selection consumed = DirectFileSelection.consume(filesDir);
        assertNotNull(consumed);
        assertEquals(selection.bytes, consumed.bytes);
        assertEquals(selection.nameHex, consumed.nameHex);
        assertEquals(selection.sha256, consumed.sha256);
        assertEquals(name, consumed.name);
        assertFalse("claim/read must remove selection.json", selectionFile.exists());
        assertNull("a second consume is empty", DirectFileSelection.consume(filesDir));

        DirectFileSelection.invalidate(filesDir);
        assertFalse(DirectFileSelection.hasLocalSelection(filesDir));
        assertFalse(snapshot.exists());
        assertFalse(selectionFile.exists());
    }

    private static String selectionJson(DirectFileSelection.Selection selection) {
        return DirectFileSelection.selectionJson(selection);
    }

    @Test public void leftoverClaimIsDiscardedWithoutReplay() throws Exception {
        File filesDir = temporary.newFolder();
        byte[] bytes = "claim once".getBytes(StandardCharsets.UTF_8);
        stage(filesDir, "claim.txt", bytes);
        File selection = DirectFileSelection.selectionFile(filesDir);
        File claimed = DirectFileSelection.claimedFile(filesDir);
        assertTrue(selection.renameTo(claimed));
        assertNull(DirectFileSelection.consume(filesDir));
        assertFalse("leftover claim is deleted, never replayed", claimed.exists());
        assertFalse(selection.exists());
        assertNull(DirectFileSelection.consume(filesDir));
    }

    @Test public void consumeForSendBindsPrivateSnapshotAndCannotBeReused() throws Exception {
        File filesDir = temporary.newFolder();
        byte[] bytes = "bind me".getBytes(StandardCharsets.UTF_8);
        String name = "bind me.bin";
        DirectFileSelection.Selection staged = stage(filesDir, name, bytes);

        DirectFileSelection.Selection consumed = DirectFileSelection.consumeForSend(filesDir,
                SESSION, bytes.length, staged.nameHex, staged.sha256);
        assertEquals(staged.sha256, consumed.sha256);
        assertFalse("staged snapshot is moved into the session workspace",
                DirectFileTestFiles.stagedSnapshot(filesDir).exists());
        File bound = DirectFileTestFiles.selectedSnapshot(filesDir, SESSION);
        assertTrue(bound.isFile());
        assertArrayEquals(bytes, Files.readAllBytes(bound.toPath()));
        assertFalse(DirectFileSelection.hasLocalSelection(filesDir));
        assertFalse(DirectFileSelection.selectionFile(filesDir).exists());
        DirectFileTestFiles.VerifiedFixture verified = DirectFileTestFiles.verifySelectedSend(
                filesDir, SESSION, bytes.length, staged.sha256, name);
        assertEquals(name, verified.name);
        assertEquals(staged.sha256, verified.sha256);

        try {
            DirectFileSelection.consumeForSend(filesDir, SESSION, bytes.length,
                    staged.nameHex, staged.sha256);
            fail("selection is single-use");
        } catch (IOException expected) {
            assertEquals("selection_missing", expected.getMessage());
        }
        DirectFileTestFiles.deleteSelectedSnapshot(filesDir, SESSION);
        assertFalse(bound.exists());
    }

    @Test public void consumeForSendRejectsMismatchedOrTamperedSelectionAndKeepsNothingBound()
            throws Exception {
        File filesDir = temporary.newFolder();
        byte[] bytes = "matching bytes".getBytes(StandardCharsets.UTF_8);
        DirectFileSelection.Selection staged = stage(filesDir, "match.bin", bytes);
        String otherSha = sha256("other".getBytes(StandardCharsets.UTF_8));
        try {
            DirectFileSelection.consumeForSend(filesDir, SESSION, bytes.length,
                    staged.nameHex, otherSha);
            fail("sha mismatch");
        } catch (IOException expected) {
            assertEquals("selection_mismatch", expected.getMessage());
        }
        assertFalse(DirectFileSelection.selectionFile(filesDir).exists());
        assertFalse(DirectFileTestFiles.selectedSnapshot(filesDir, SESSION).exists());

        DirectFileSelection.invalidate(filesDir);
        stage(filesDir, "match.bin", bytes);
        // Tamper with the private staged snapshot while keeping metadata intact.
        Files.write(DirectFileTestFiles.stagedSnapshot(filesDir).toPath(),
                "tampered bytes!".getBytes(StandardCharsets.UTF_8));
        try {
            DirectFileSelection.consumeForSend(filesDir, SESSION, bytes.length,
                    staged.nameHex, staged.sha256);
            fail("tampered snapshot");
        } catch (IOException expected) {
            assertEquals("size_mismatch", expected.getMessage());
        }
        assertFalse(DirectFileSelection.selectionFile(filesDir).exists());
        assertFalse(DirectFileTestFiles.selectedSnapshot(filesDir, SESSION).exists());
    }

    @Test public void rejectsNonPortableNamesAndFixtureName() throws Exception {
        File filesDir = temporary.newFolder();
        String[] bad = {
                null, "", " leading", "trailing ", "trailing.", "a/b.txt", "a\\b.txt",
                "caf\u00e9.txt", "-start", ".hidden", "_x", "CON", "con.txt", "PRN.log",
                "AUX", "NUL.txt", "COM1", "com9.bin", "LPT1.log", "lpt9", "CON .txt",
                "direct-test.bin", "DiReCt-TeSt.BiN", "DIRECT-TEST.BIN",
                repeat('a', 121)
        };
        for (String name : bad) {
            try {
                stage(filesDir, name, new byte[]{1});
                fail("must reject name: " + name);
            } catch (IOException expected) {
                assertEquals("invalid_name", expected.getMessage());
            }
            assertFalse(DirectFileSelection.hasLocalSelection(filesDir));
        }
        String[] good = {
                "a", "0", "A b-c_d.e", "COM0.txt", "direct-test.bin.txt",
                repeat('a', 120), "Report 2026-12-22 final.pdf"
        };
        for (String name : good) {
            DirectFileSelection.invalidate(filesDir);
            DirectFileSelection.Selection selection = stage(filesDir, name, new byte[]{7});
            assertEquals(name, selection.name);
            assertTrue(DirectFileSelection.hasLocalSelection(filesDir));
        }
    }

    private static String repeat(char c, int count) {
        StringBuilder out = new StringBuilder(count);
        for (int i = 0; i < count; i++) {
            out.append(c);
        }
        return out.toString();
    }

    @Test public void stagingIsBoundedToExistingSizeCapAndRejectsEmptyFiles() throws Exception {
        File filesDir = temporary.newFolder();
        try {
            stage(filesDir, "empty.bin", new byte[0]);
            fail("empty");
        } catch (IOException expected) {
            assertEquals("empty_file", expected.getMessage());
        }
        assertFalse(DirectFileSelection.hasLocalSelection(filesDir));

        final long over = DirectFileProtocol.MAX_BYTES + 1L;
        try {
            DirectFileSelection.stage(filesDir, "over.bin", new ZeroStream(over), DirectFileProtocol.MAX_BYTES);
            fail("over cap");
        } catch (IOException expected) {
            assertEquals("file_too_large", expected.getMessage());
        }
        assertFalse(DirectFileSelection.hasLocalSelection(filesDir));
        assertFalse(DirectFileTestFiles.stagedSnapshot(filesDir).exists());
        assertFalse(DirectFileSelection.selectionFile(filesDir).exists());

        DirectFileSelection.Selection atCap = DirectFileSelection.stage(filesDir, "cap.bin",
                new ZeroStream(DirectFileProtocol.MAX_BYTES), DirectFileProtocol.MAX_BYTES);
        assertEquals(DirectFileProtocol.MAX_BYTES, atCap.bytes);
        assertEquals(DirectFileProtocol.MAX_BYTES,
                DirectFileTestFiles.stagedSnapshot(filesDir).length());
        DirectFileSelection.invalidate(filesDir);
        assertFalse(DirectFileSelection.hasLocalSelection(filesDir));
    }

    private static final class ZeroStream extends InputStream {
        private long remaining;

        ZeroStream(long remaining) {
            this.remaining = remaining;
        }

        @Override public int read() {
            if (remaining <= 0L) {
                return -1;
            }
            remaining--;
            return 0;
        }

        @Override public int read(byte[] buffer, int offset, int length) {
            if (remaining <= 0L) {
                return -1;
            }
            int count = (int) Math.min(length, remaining);
            for (int i = 0; i < count; i++) {
                buffer[offset + i] = 0;
            }
            remaining -= count;
            return count;
        }
    }

    @Test public void selectionJsonParserIsStrict() throws Exception {
        byte[] bytes = "parse".getBytes(StandardCharsets.UTF_8);
        String hash = sha256(bytes);
        String nameHex = DirectFileProtocol.utf8Hex("parse me.txt");
        String good = "{\"version\":1,\"bytes\":5,\"name_hex\":\"" + nameHex
                + "\",\"sha256\":\"" + hash + "\"}";
        DirectFileSelection.Selection parsed = DirectFileSelection.parseSelectionJson(good);
        assertNotNull(parsed);
        assertEquals(5, parsed.bytes);
        assertEquals("parse me.txt", parsed.name);
        assertEquals(nameHex, parsed.nameHex);
        assertEquals(hash, parsed.sha256);

        String[] bad = {
                null, "", "{}", good.replace("}", ",\"path\":\"/x\"}"),
                good.replace("\"version\":1", "\"version\":2"),
                good.replace("\"version\":1", "\"version\":0"),
                good.replace("\"bytes\":5", "\"bytes\":0"),
                good.replace("\"bytes\":5", "\"bytes\":100000000001"),
                good.replace("\"bytes\":5", "\"bytes\":\"5\""),
                good.replace("\"version\":1", "\"version\":\"1\""),
                good.replace(hash, hash.toUpperCase()),
                good.replace(hash, hash.substring(1)),
                good.replace(nameHex, nameHex.toUpperCase()),
                good.replace(nameHex, DirectFileProtocol.utf8Hex("direct-test.bin")),
                good.replace(nameHex, DirectFileProtocol.utf8Hex("CON.txt")),
                good.replace(nameHex, DirectFileProtocol.utf8Hex("trail.")),
                good.replace("\"sha256\":\"" + hash + "\"", "\"sha256\":5"),
                good.replace("}", ",\"sha256\":\"" + hash + "\"}"),
                good.replace("}", "}x"), good.replace("{", "[")
        };
        for (String json : bad) {
            assertNull("must reject: " + json, DirectFileSelection.parseSelectionJson(json));
        }
    }

    @Test public void saveVerifiedReceivedRequiresReceiptAndCopiesExactBytes() throws Exception {
        File filesDir = temporary.newFolder();
        String name = "Photo 1.jpg";
        byte[] bytes = "hello selected receiver".getBytes(StandardCharsets.UTF_8);
        String hash = sha256(bytes);
        String receipt = "signed-receipt|selected";
        File receiveDir = new File(new File(DirectFileTestFiles.root(filesDir), SESSION),
                DirectFileTestFiles.RECEIVE_NAME);
        assertTrue(receiveDir.mkdirs());
        File payload = new File(receiveDir, name);
        Files.write(payload.toPath(), bytes);
        String nameHex = DirectFileProtocol.utf8Hex(name);

        // An existing receipts folder without the exact receipt must fail before writing.
        File receipts = new File(receiveDir, "receipts");
        assertTrue(receipts.mkdirs());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            DirectFileTestFiles.saveVerifiedReceived(filesDir, SESSION, bytes.length, hash,
                    name, receipt, out);
            fail("receipt file missing");
        } catch (IOException expected) {
            assertEquals("receipt_file_missing", expected.getMessage());
        }
        assertEquals(0, out.size());

        byte[] receiptBytes = receipt.getBytes(StandardCharsets.UTF_8);
        Files.write(new File(receipts, sha256(receiptBytes) + ".fsreceipt").toPath(),
                receiptBytes);
        out = new ByteArrayOutputStream();
        DirectFileTestFiles.VerifiedFixture verified = DirectFileTestFiles.saveVerifiedReceived(
                filesDir, SESSION, bytes.length, hash, name, receipt, out);
        assertEquals(name, verified.name);
        assertEquals(hash, verified.sha256);
        assertArrayEquals(bytes, out.toByteArray());
        assertNotNull(DirectFileTestFiles.verifyReceived(filesDir, SESSION, bytes.length, hash,
                name, receipt));
        // The selected name is part of verification.
        try {
            DirectFileTestFiles.verifyReceived(filesDir, SESSION, bytes.length, hash,
                    "Other name.jpg", receipt);
            fail("wrong payload name");
        } catch (IOException expected) {
            assertEquals("unexpected_name", expected.getMessage());
        }
        // Tampered payload fails verification and never gets copied.
        Files.write(payload.toPath(), "tampered selected receiver".getBytes(StandardCharsets.UTF_8));
        out = new ByteArrayOutputStream();
        try {
            DirectFileTestFiles.saveVerifiedReceived(filesDir, SESSION, bytes.length, hash,
                    name, receipt, out);
            fail("payload tampered");
        } catch (IOException expected) {
            assertEquals("size_mismatch", expected.getMessage());
        }
        assertEquals(0, out.size());
    }
}
