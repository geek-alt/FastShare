package com.fastshare.app;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Map;

/**
 * Local-only selected single-file staging for the debug direct-file lab.
 *
 * <p>The user picks one document with ACTION_OPEN_DOCUMENT. Its bytes are
 * copied off the UI thread into a bounded private snapshot
 * ({@code files/direct-files/selection/snapshot.bin}) while the original
 * basename, size and SHA-256 are validated. Only then is
 * {@code files/direct-bridge/selection.json} published atomically with the
 * exact keys {@code version, bytes, name_hex, sha256} and no path. A selected
 * trial consumes that metadata at most once by claiming it by atomic rename;
 * the private snapshot is then moved into the session workspace.
 *
 * <p>Pure Java so every rule is exercised by offline JVM tests.
 */
final class DirectFileSelection {
    static final int VERSION = 1;
    static final int MAX_SELECTION_JSON_CHARS = 1024;
    private static final String STAGED_NAME = "snapshot.bin";
    private static final String STAGED_TMP = "snapshot.tmp";
    private static final int CHUNK = 8192;

    private DirectFileSelection() {
    }

    static final class Selection {
        final int version;
        final long bytes;
        final String name;
        final String nameHex;
        final String sha256;

        Selection(int version, long bytes, String name, String nameHex, String sha256) {
            this.version = version;
            this.bytes = bytes;
            this.name = name;
            this.nameHex = nameHex;
            this.sha256 = sha256;
        }
    }

    static File selectionFile(File filesDir) {
        return new File(WifiDirectBridgeFiles.dir(filesDir), WifiDirectBridgeFiles.SELECTION);
    }

    static File claimedFile(File filesDir) {
        return new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.SELECTION_CLAIMED);
    }

    /** Exact selection.json text: version, bytes, name_hex, sha256; never a path. */
    static String selectionJson(Selection selection) {
        DiagJson json = new DiagJson();
        json.put("version", VERSION);
        json.put("bytes", selection.bytes);
        json.put("name_hex", selection.nameHex);
        json.put("sha256", selection.sha256);
        return json.done();
    }

    /** Strict parser for the exact four-key selection object; any deviation is null. */
    static Selection parseSelectionJson(String text) {
        if (text == null || text.isEmpty() || text.length() > MAX_SELECTION_JSON_CHARS) {
            return null;
        }
        Map<String, Object> map = DirectFileProtocol.parseFlatObject(text);
        if (map == null || map.size() != 4
                || !map.containsKey("version") || !map.containsKey("bytes")
                || !map.containsKey("name_hex") || !map.containsKey("sha256")) {
            return null;
        }
        Long version = DirectFileProtocol.asLong(map.get("version"));
        Long bytes = DirectFileProtocol.asLong(map.get("bytes"));
        String nameHex = DirectFileProtocol.asString(map.get("name_hex"));
        String sha256 = DirectFileProtocol.asString(map.get("sha256"));
        if (version == null || version.longValue() != VERSION
                || bytes == null || bytes.longValue() < 1L
                || bytes.longValue() > DirectFileProtocol.MAX_FILE_BYTES
                || nameHex == null || sha256 == null
                || !DirectFileProtocol.isLowerHex64(sha256)) {
            return null;
        }
        String name = DirectFileProtocol.decodeSelectedNameHex(nameHex);
        if (name == null) {
            return null;
        }
        return new Selection(VERSION, bytes.longValue(), name, nameHex, sha256);
    }

    /**
     * True while local selection artifacts exist. Generated-fixture requests
     * are rejected in this state so a local selection can never be silently
     * downgraded to direct-test.bin.
     */
    static boolean hasLocalSelection(File filesDir) {
        if (filesDir == null) {
            return false;
        }
        Path selection = selectionFile(filesDir).toPath();
        if (Files.exists(selection, LinkOption.NOFOLLOW_LINKS)) {
            return true;
        }
        Path snapshot = DirectFileTestFiles.stagedSnapshot(filesDir).toPath();
        return Files.exists(snapshot, LinkOption.NOFOLLOW_LINKS);
    }

    /**
     * Copies a picked document into the private bounded snapshot and then
     * atomically publishes selection.json. Rejects non-portable names, empty
     * files and anything over the existing 100 GB per-file limit. The caller
     * closes {@code in}; this method never closes it.
     */
    static Selection stage(File filesDir, String displayName, InputStream in)
            throws IOException {
        return stage(filesDir, displayName, in, DirectFileProtocol.MAX_FILE_BYTES);
    }

    static Selection stage(File filesDir, String displayName, InputStream in, long limit)
            throws IOException {
        if (limit <= 0 || limit > DirectFileProtocol.MAX_FILE_BYTES) {
            throw new IOException("invalid_limit");
        }
        if (filesDir == null) {
            throw new IOException("files_dir_required");
        }
        if (in == null) {
            throw new IOException("unreadable_file");
        }
        if (!DirectFileProtocol.isSelectedName(displayName)) {
            throw new IOException("invalid_name");
        }
        DirectFileTestFiles.ensurePrivateDirectory(
                DirectFileTestFiles.root(filesDir).toPath());
        DirectFileTestFiles.ensurePrivateDirectory(
                DirectFileTestFiles.selectionStagingDir(filesDir).toPath());
        Path staging = DirectFileTestFiles.selectionStagingDir(filesDir).toPath();
        Path temp = staging.resolve(STAGED_TMP);
        Path snapshot = staging.resolve(STAGED_NAME);
        Path selection = selectionFile(filesDir).toPath();
        Path claimed = claimedFile(filesDir).toPath();

        // Drop previous metadata first: a crash or failure never leaves an old
        // selection pointing at different bytes.
        deleteQuietly(selection);
        deleteQuietly(claimed);
        deleteQuietly(new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.SELECTION_TMP).toPath());
        if (Files.isSymbolicLink(temp)) {
            throw new IOException("unsafe_selection_snapshot");
        }
        if (Files.exists(temp, LinkOption.NOFOLLOW_LINKS)) {
            if (!Files.isRegularFile(temp, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("unsafe_selection_snapshot");
            }
            Files.delete(temp);
        }
        rejectUnsafeSnapshot(snapshot);

        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("sha256_unavailable");
        }
        long total = 0;
        boolean staged = false;
        try {
            try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(temp,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE))) {
                byte[] buffer = new byte[CHUNK];
                int read;
                while ((read = in.read(buffer)) > 0) {
                    total += read;
                    if (total > limit) {
                        throw new IOException("file_too_large");
                    }
                    digest.update(buffer, 0, read);
                    out.write(buffer, 0, read);
                }
                out.flush();
            }
            try (FileChannel channel = FileChannel.open(temp, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            if (total < 1) {
                throw new IOException("empty_file");
            }
            rejectUnsafeSnapshot(snapshot);
            try {
                Files.move(temp, snapshot, StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException error) {
                Files.move(temp, snapshot, StandardCopyOption.REPLACE_EXISTING);
            }
            if (Files.isSymbolicLink(snapshot)
                    || !Files.isRegularFile(snapshot, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("unsafe_selection_snapshot");
            }
            Selection selectionValue = new Selection(VERSION, total, displayName,
                    DirectFileProtocol.utf8Hex(displayName), hex(digest.digest()));
            WifiDirectBridgeFiles.writeSelection(filesDir, selectionJson(selectionValue));
            staged = true;
            return selectionValue;
        } finally {
            deleteQuietly(temp);
            if (!staged) {
                deleteQuietly(snapshot);
                deleteQuietly(selection);
            }
        }
    }

    /**
     * Atomically claims selection.json once (rename to selection.claimed),
     * reads and strictly validates it, then removes the claimed copy. Returns
     * null when nothing is pending. Leftover claims are discarded, never
     * replayed.
     */
    static Selection consume(File filesDir) throws IOException {
        Path directory = WifiDirectBridgeFiles.dir(filesDir).toPath();
        Path selection = directory.resolve(WifiDirectBridgeFiles.SELECTION);
        Path claimed = directory.resolve(WifiDirectBridgeFiles.SELECTION_CLAIMED);
        deleteQuietly(claimed);
        if (!Files.exists(selection, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        if (Files.isSymbolicLink(selection)
                || !Files.isRegularFile(selection, LinkOption.NOFOLLOW_LINKS)) {
            deleteQuietly(selection);
            throw new IOException("invalid_selection");
        }
        try {
            Files.move(selection, claimed, StandardCopyOption.ATOMIC_MOVE);
        } catch (NoSuchFileException | FileAlreadyExistsException raced) {
            return null;
        }
        String text;
        try {
            if (Files.isSymbolicLink(claimed)
                    || !Files.isRegularFile(claimed, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(claimed) > MAX_SELECTION_JSON_CHARS) {
                throw new IOException("invalid_selection");
            }
            text = new String(Files.readAllBytes(claimed), StandardCharsets.UTF_8);
        } finally {
            deleteQuietly(claimed);
        }
        Selection parsed = parseSelectionJson(text);
        if (parsed == null) {
            throw new IOException("invalid_selection");
        }
        return parsed;
    }

    /**
     * Consumes the pending local selection for a selected-mode send and binds
     * its verified private snapshot to the session workspace. Any mismatch or
     * tampering fails closed; the caller invalidates the remaining staging.
     */
    static Selection consumeForSend(File filesDir, String session, long bytes,
            String nameHex, String sha256) throws IOException {
        Selection selection = consume(filesDir);
        if (selection == null) {
            throw new IOException("selection_missing");
        }
        if (selection.bytes != bytes || !selection.nameHex.equals(nameHex)
                || !selection.sha256.equals(sha256)) {
            throw new IOException("selection_mismatch");
        }
        DirectFileTestFiles.verifyStagedSelection(filesDir, bytes, sha256, selection.name);
        DirectFileTestFiles.bindSelectedSnapshot(filesDir, session);
        return selection;
    }

    /**
     * Drops any pending local selection on Clear or Activity restart. Never
     * follows symlinks and never touches session-owned received payloads.
     */
    static void invalidate(File filesDir) {
        if (filesDir == null) {
            return;
        }
        Path directory = WifiDirectBridgeFiles.dir(filesDir).toPath();
        deleteQuietly(directory.resolve(WifiDirectBridgeFiles.SELECTION));
        deleteQuietly(directory.resolve(WifiDirectBridgeFiles.SELECTION_TMP));
        deleteQuietly(directory.resolve(WifiDirectBridgeFiles.SELECTION_CLAIMED));
        Path staging = DirectFileTestFiles.selectionStagingDir(filesDir).toPath();
        deleteQuietly(staging.resolve(STAGED_NAME));
        deleteQuietly(staging.resolve(STAGED_TMP));
        try {
            Files.deleteIfExists(staging);
        } catch (IOException ignored) {
            // Non-empty or already gone; fail closed files were removed above.
        }
    }

    private static void rejectUnsafeSnapshot(Path snapshot) throws IOException {
        if (Files.isSymbolicLink(snapshot)) {
            throw new IOException("unsafe_selection_snapshot");
        }
        if (Files.exists(snapshot, LinkOption.NOFOLLOW_LINKS)
                && !Files.isRegularFile(snapshot, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("unsafe_selection_snapshot");
        }
    }

    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // Best effort; the caller fails closed or retries on restart.
        }
    }

    private static String hex(byte[] value) {
        StringBuilder out = new StringBuilder(value.length * 2);
        for (byte b : value) {
            out.append(Character.forDigit((b >>> 4) & 0xf, 16));
            out.append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }
}
