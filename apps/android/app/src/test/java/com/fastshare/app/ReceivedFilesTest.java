package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Assume;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Offline JVM tests for the "Save a copy" file-selection policy. These tests
 * use only java.* and JUnit: no Android framework, JNI, network, discovery or
 * device is involved.
 */
public class ReceivedFilesTest {
    @Rule
    public final TemporaryFolder temporary = new TemporaryFolder();

    private static String line(String senderPath, String committedPath, long size, String state) {
        return senderPath + " -> " + committedPath + " (" + size + " bytes, " + state + ")\n";
    }

    private static File writeFile(File root, String relative, byte[] data) throws IOException {
        File target = new File(root, relative.replace('/', File.separatorChar));
        File parent = target.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new IOException("could not create " + parent);
        }
        Files.write(target.toPath(), data);
        return target;
    }

    private static ReceivedFiles.Entry entry(String sender, String committed, long size, boolean skipped) {
        return new ReceivedFiles.Entry(sender, committed, size, skipped);
    }

    private static void assertExportRejected(File root, ReceivedFiles.Entry entry, String messagePart) {
        ReceivedFiles.UnsafeFileException error = assertThrows(
                ReceivedFiles.UnsafeFileException.class,
                () -> ReceivedFiles.verifyForExport(root, entry));
        assertNotNull(error.getMessage());
        assertTrue("expected message to contain '" + messagePart + "' but was: " + error.getMessage(),
                error.getMessage().contains(messagePart));
    }

    private static void createSymlinkOrSkip(Path link, Path target) {
        try {
            Files.createSymbolicLink(link, target);
        } catch (UnsupportedOperationException | IOException | SecurityException error) {
            Assume.assumeNoException("Symbolic links are unavailable on this filesystem", error);
        }
    }

    @Test
    public void parsesRealRustOutcomeAndResolvesVerifiedSavedFile() throws Exception {
        File root = temporary.newFolder("received");
        byte[] data = "hello verified receive".getBytes(StandardCharsets.UTF_8);
        File committed = writeFile(root, "report (final).txt", data);
        String result = "OK\n" + line("report (final).txt", "report (final).txt", data.length, "saved");

        List<ReceivedFiles.Entry> entries = ReceivedFiles.parseReceiveResult(result);
        assertEquals(1, entries.size());
        ReceivedFiles.Entry parsed = entries.get(0);
        assertEquals("report (final).txt", parsed.senderPath);
        assertEquals("report (final).txt", parsed.committedPath);
        assertEquals(data.length, parsed.size);
        assertFalse(parsed.skipped);

        ReceivedFiles.ExportFile export = ReceivedFiles.verifyForExport(root, parsed);
        assertEquals("report (final).txt", export.displayName);
        assertEquals("report (final).txt", export.committedPath);
        assertEquals(data.length, export.size);
        assertEquals(committed.getCanonicalFile(), export.file.getCanonicalFile());
        assertEquals(root.getCanonicalFile(), export.receiveRoot.getCanonicalFile());
    }

    @Test
    public void acceptsCollisionRenameNestedPathAndMultipleSavedEntries() throws Exception {
        File root = temporary.newFolder("received-multi");
        byte[] first = "first".getBytes(StandardCharsets.UTF_8);
        byte[] second = "second photo".getBytes(StandardCharsets.UTF_8);
        File renamed = writeFile(root, "albums/trip (1).jpg", first);
        File nested = writeFile(root, "docs/子 folder/café.txt", second);
        String result = "OK\n"
                + line("albums/trip.jpg", "albums/trip (1).jpg", first.length, "saved")
                + line("docs/子 folder/café.txt", "docs/子 folder/café.txt", second.length, "saved");

        List<ReceivedFiles.Entry> entries = ReceivedFiles.parseReceiveResult(result);
        assertEquals(2, entries.size());
        ReceivedFiles.ExportFile exportRenamed = ReceivedFiles.verifyForExport(root, entries.get(0));
        assertEquals("trip (1).jpg", exportRenamed.displayName);
        assertEquals("albums/trip (1).jpg", exportRenamed.committedPath);
        assertEquals(renamed.getCanonicalFile(), exportRenamed.file.getCanonicalFile());

        ReceivedFiles.ExportFile exportNested = ReceivedFiles.verifyForExport(root, entries.get(1));
        assertEquals("café.txt", exportNested.displayName);
        assertEquals("docs/子 folder/café.txt", exportNested.committedPath);
        assertEquals(nested.getCanonicalFile(), exportNested.file.getCanonicalFile());
    }

    @Test
    public void acceptsSuccessfulResultWithNoFileLines() throws Exception {
        assertTrue(ReceivedFiles.parseReceiveResult("OK\n").isEmpty());
        assertTrue(ReceivedFiles.parseReceiveResult("OK").isEmpty());
    }

    @Test
    public void acceptsZeroByteSavedFile() throws Exception {
        File root = temporary.newFolder("received-empty-file");
        writeFile(root, "empty.bin", new byte[0]);
        List<ReceivedFiles.Entry> entries = ReceivedFiles.parseReceiveResult(
                "OK\n" + line("empty.bin", "empty.bin", 0, "saved"));
        ReceivedFiles.ExportFile export = ReceivedFiles.verifyForExport(root, entries.get(0));
        assertEquals(0, export.size);
        assertEquals(0, export.file.length());
    }

    @Test
    public void parsesSkippedEntryButNeverOffersItForExport() throws Exception {
        File root = temporary.newFolder("received-skipped");
        byte[] data = "already here".getBytes(StandardCharsets.UTF_8);
        writeFile(root, "existing.txt", data);
        String result = "OK\n" + line("existing.txt", "existing.txt", data.length, "skipped");
        List<ReceivedFiles.Entry> entries = ReceivedFiles.parseReceiveResult(result);
        assertEquals(1, entries.size());
        assertTrue(entries.get(0).skipped);
        assertExportRejected(root, entries.get(0), "skipped");
    }

    @Test
    public void rejectsMalformedAndNonSuccessNativeResults() {
        String[] badResults = {
                null,
                "",
                "ERR\nreceiver stopped",
                "ERR\nsend error",
                "ok\nfile.txt -> file.txt (1 bytes, saved)\n",
                "OK\n\nfile.txt -> file.txt (1 bytes, saved)\n",
                "OK\nfile.txt -> file.txt (1 bytes, saved)\nextra\n",
                "OK\nfile.txt -> file.txt (1 bytes, saved)\n\n",
                "OK\r\nfile.txt -> file.txt (1 bytes, saved)\r\n",
                "OK\nfile.txt -> file.txt (1 bytes)\n",
                "OK\nfile.txt -> file.txt (1 bytes, ok)\n",
                "OK\nfile.txt -> file.txt (0x10 bytes, saved)\n",
                "OK\nfile.txt -> file.txt (-1 bytes, saved)\n",
                "OK\nfile.txt -> file.txt (99999999999999999999999999 bytes, saved)\n",
                "OK\nfile.txt file.txt (1 bytes, saved)\n",
                "OK\nfile.txt -> file.txt (1 bytes, saved) trailing\n",
                "OK\nfile.txt -> file.txt (1 bytes, saved) "
        };
        for (String bad : badResults) {
            assertThrows("should reject: " + String.valueOf(bad),
                    ReceivedFiles.InvalidResultException.class,
                    () -> ReceivedFiles.parseReceiveResult(bad));
        }
    }

    @Test
    public void rejectsUnsafeCommittedAndSenderPaths() {
        String[] unsafePaths = {
                "../identity/identity.key.der",
                "photos/../../ftx.sqlite",
                "../../etc/passwd",
                "/data/user/0/com.fastshare.app/files/identity/identity.key.der",
                "\\server\\share\\secret.txt",
                "photos\\..\\ftx.sqlite",
                "C:/Windows/System32/config/SAM",
                "a//b.txt",
                "./a.txt",
                "a/./b.txt",
                ".",
                "..",
                "bad" + (char) 0 + "name.txt",
                "bad\tname.txt",
                "bad\nname.txt",
                "bad" + (char) 0x202E + "name.txt",
                "bad:name.txt",
                "bad<name.txt",
                "bad>name.txt",
                "bad?name.txt",
                "bad*name.txt",
                "bad|name.txt",
                "trailing.",
                "folder /file.txt",
                "folder./file.txt"
        };
        byte[] data = "x".getBytes(StandardCharsets.UTF_8);
        for (String unsafe : unsafePaths) {
            final String badCommitted = "OK\n" + line("safe.txt", unsafe, data.length, "saved");
            assertThrows("committed path should be rejected: " + unsafe,
                    ReceivedFiles.InvalidResultException.class,
                    () -> ReceivedFiles.parseReceiveResult(badCommitted));
            final String badSender = "OK\n" + line(unsafe, "safe.txt", data.length, "saved");
            assertThrows("sender path should be rejected: " + unsafe,
                    ReceivedFiles.InvalidResultException.class,
                    () -> ReceivedFiles.parseReceiveResult(badSender));
        }
    }

    @Test
    public void rejectsOverlongAndTooDeepPaths() {
        byte[] data = "x".getBytes(StandardCharsets.UTF_8);
        String longSegment = "a".repeat(256) + ".txt";
        final String longSegmentResult = "OK\n" + line(longSegment, longSegment, data.length, "saved");
        assertThrows(ReceivedFiles.InvalidResultException.class,
                () -> ReceivedFiles.parseReceiveResult(longSegmentResult));

        List<String> deep = new ArrayList<>();
        for (int i = 0; i < 33; i++) {
            deep.add("d");
        }
        deep.add("file.txt");
        String deepPath = String.join("/", deep);
        final String deepResult = "OK\n" + line(deepPath, deepPath, data.length, "saved");
        assertThrows(ReceivedFiles.InvalidResultException.class,
                () -> ReceivedFiles.parseReceiveResult(deepResult));

        List<String> longPathParts = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            longPathParts.add("p".repeat(200));
        }
        String longPath = String.join("/", longPathParts);
        final String longPathResult = "OK\n" + line(longPath, longPath, data.length, "saved");
        assertThrows(ReceivedFiles.InvalidResultException.class,
                () -> ReceivedFiles.parseReceiveResult(longPathResult));
    }

    @Test
    public void rejectsInternalJournalIdentityAndPartialNames() throws Exception {
        String[] forbidden = {
                "ftx.sqlite",
                "FTX.SQLITE",
                "ftx.sqlite-wal",
                "ftx.sqlite-shm",
                "ftx.sqlite-journal",
                "identity.key.der",
                "identity.cert.der",
                ".ftx-part-0123abcd",
                "nested/.ftx-part-ff",
                ".ftx-partial-any",
                "nested/Identity.Key.DER"
        };
        for (String name : forbidden) {
            final String result = "OK\n" + line("safe.txt", name, 1, "saved");
            assertThrows("should reject internal artifact: " + name,
                    ReceivedFiles.InvalidResultException.class,
                    () -> ReceivedFiles.parseReceiveResult(result));
        }
        // Even a manually constructed Entry is rechecked by verifyForExport.
        File root = temporary.newFolder("received-internal");
        for (String name : forbidden) {
            File target = writeFile(root, name.replace("./", ""), "secret".getBytes(StandardCharsets.UTF_8));
            final ReceivedFiles.Entry manual = entry("safe.txt", name, target.length(), false);
            assertExportRejected(root, manual, "internal journal, identity or partial artifact");
        }
    }

    @Test
    public void rejectsDuplicateCommittedPaths() {
        String result = "OK\n"
                + line("a.txt", "same.txt", 1, "saved")
                + line("b.txt", "same.txt", 1, "saved");
        assertThrows(ReceivedFiles.InvalidResultException.class,
                () -> ReceivedFiles.parseReceiveResult(result));

        String duplicateLine = "OK\n"
                + line("a.txt", "same.txt", 1, "saved")
                + line("a.txt", "same.txt", 1, "saved");
        assertThrows(ReceivedFiles.InvalidResultException.class,
                () -> ReceivedFiles.parseReceiveResult(duplicateLine));
    }

    @Test
    public void rejectsTraversalAbsolutePathsMissingAndMismatchedFiles() throws Exception {
        File workspace = temporary.newFolder("workspace-traversal");
        File root = new File(workspace, "received");
        assertTrue(root.mkdirs());
        File identityDir = new File(workspace, "identity");
        assertTrue(identityDir.mkdirs());
        byte[] secret = "PRIVATE KEY BYTES".getBytes(StandardCharsets.UTF_8);
        File privateKey = writeFile(identityDir, "identity.key.der", secret);
        File journal = writeFile(workspace, "ftx.sqlite", "journal".getBytes(StandardCharsets.UTF_8));

        assertExportRejected(root, entry("safe.txt", "../identity/identity.key.der", secret.length, false), "traversal");
        assertExportRejected(root, entry("safe.txt", "../ftx.sqlite", journal.length(), false), "traversal");
        assertExportRejected(root, entry("safe.txt", "/etc/passwd", secret.length, false), "relative");
        assertThrows(ReceivedFiles.UnsafeFileException.class,
                () -> ReceivedFiles.verifyForExport(root, entry("safe.txt", privateKey.getAbsolutePath(), secret.length, false)));
        assertThrows(ReceivedFiles.UnsafeFileException.class,
                () -> ReceivedFiles.verifyForExport(root, entry("safe.txt", privateKey.toPath().toString(), secret.length, false)));
        assertExportRejected(root, entry("missing.txt", "missing.txt", 1, false), "missing");

        byte[] data = "abc".getBytes(StandardCharsets.UTF_8);
        writeFile(root, "size.txt", data);
        assertExportRejected(root, entry("size.txt", "size.txt", data.length + 1, false), "size does not match");
        assertExportRejected(root, entry("size.txt", "size.txt", data.length - 1, false), "size does not match");

        // A directory named like the result entry is never a regular file.
        File folder = new File(root, "folder");
        assertTrue(folder.mkdirs());
        assertExportRejected(root, entry("folder", "folder", 0, false), "not a regular file");

        // Missing or non-directory roots fail closed.
        assertExportRejected(new File(workspace, "absent"), entry("size.txt", "size.txt", data.length, false), "receive folder is missing");
        assertExportRejected(journal, entry("size.txt", "size.txt", data.length, false), "receive folder is missing");
    }

    @Test
    public void rejectsNullInputsAndEntryWithTraversal() throws Exception {
        File root = temporary.newFolder("received-null");
        assertExportRejected(null, entry("a.txt", "a.txt", 0, false), "receive folder is unavailable");
        assertExportRejected(root, null, "no received file was specified");
    }

    @Test
    public void onlyListedFilesAreOfferedAndUnlistedFilesAreIgnored() throws Exception {
        File root = temporary.newFolder("received-unlisted");
        byte[] wanted = "wanted".getBytes(StandardCharsets.UTF_8);
        writeFile(root, "wanted.bin", wanted);
        writeFile(root, "unlisted-private-key-looking.bin", "PRIVATE".getBytes(StandardCharsets.UTF_8));
        writeFile(root, "ftx.sqlite", "journal".getBytes(StandardCharsets.UTF_8));
        writeFile(root, ".ftx-part-deadbeef", "partial".getBytes(StandardCharsets.UTF_8));
        String result = "OK\n" + line("wanted.bin", "wanted.bin", wanted.length, "saved");

        List<ReceivedFiles.Entry> entries = ReceivedFiles.parseReceiveResult(result);
        assertEquals(1, entries.size());
        ReceivedFiles.ExportFile export = ReceivedFiles.verifyForExport(root, entries.get(0));
        assertEquals("wanted.bin", export.displayName);
        assertEquals(wanted.length, export.size);
        // The unlisted files exist in the folder, but selection never scans the folder.
        assertTrue(new File(root, "ftx.sqlite").isFile());
        assertTrue(new File(root, ".ftx-part-deadbeef").isFile());
        assertThrows(ReceivedFiles.InvalidResultException.class,
                () -> ReceivedFiles.parseReceiveResult("OK\n" + line("ftx.sqlite", "ftx.sqlite", 7, "saved")));
        assertThrows(ReceivedFiles.InvalidResultException.class,
                () -> ReceivedFiles.parseReceiveResult("OK\n" + line(".ftx-part-deadbeef", ".ftx-part-deadbeef", 7, "saved")));
    }

    @Test
    public void rejectsSymlinkToOutsideFileOrPrivateKey() throws Exception {
        File workspace = temporary.newFolder("workspace-symlink-file");
        File root = new File(workspace, "received");
        assertTrue(root.mkdirs());
        File outside = new File(workspace, "identity");
        assertTrue(outside.mkdirs());
        byte[] secret = "PRIVATE KEY BYTES".getBytes(StandardCharsets.UTF_8);
        File privateKey = writeFile(outside, "identity.key.der", secret);
        Path link = new File(root, "looks-safe.bin").toPath();
        createSymlinkOrSkip(link, privateKey.toPath());

        assertEquals(secret.length, Files.size(link));
        assertExportRejected(root, entry("looks-safe.bin", "looks-safe.bin", secret.length, false), "symbolic link");
    }

    @Test
    public void rejectsSymlinkedDirectoryComponent() throws Exception {
        File workspace = temporary.newFolder("workspace-symlink-dir");
        File root = new File(workspace, "received");
        assertTrue(root.mkdirs());
        File outside = new File(workspace, "outside");
        assertTrue(outside.mkdirs());
        byte[] data = "outside file".getBytes(StandardCharsets.UTF_8);
        writeFile(outside, "photo.jpg", data);
        Path linkDir = new File(root, "linked").toPath();
        createSymlinkOrSkip(linkDir, outside.toPath());

        assertExportRejected(root, entry("linked/photo.jpg", "linked/photo.jpg", data.length, false), "symbolic link");
    }

    @Test
    public void rejectsSymlinkedReceiveRoot() throws Exception {
        File workspace = temporary.newFolder("workspace-symlink-root");
        File realRoot = new File(workspace, "real-received");
        assertTrue(realRoot.mkdirs());
        byte[] data = "file".getBytes(StandardCharsets.UTF_8);
        writeFile(realRoot, "note.txt", data);
        File linkRoot = new File(workspace, "received-link");
        createSymlinkOrSkip(linkRoot.toPath(), realRoot.toPath());

        assertExportRejected(linkRoot, entry("note.txt", "note.txt", data.length, false), "receive folder is a symbolic link");
    }
}
