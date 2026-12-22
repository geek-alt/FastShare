package com.fastshare.app;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * The only file workspace the debug direct-file protocol may touch. It never
 * accepts a caller-supplied path: send bytes are generated at
 * {@code direct-files/<session>/direct-test.bin} as byte[i] = i % 251 and the
 * receive target is the private empty folder
 * {@code direct-files/<session>/received}. Only test fixtures live here; normal
 * paired data, shared storage and user-selected documents are out of scope.
 */
final class DirectFileTestFiles {
    static final String ROOT = "direct-files";
    static final String SEND_NAME = "direct-test.bin";
    static final String SEND_TMP = ".direct-test.tmp";
    static final String RECEIVE_NAME = "received";
    static final String SELECTION_STAGING = "selection";
    static final String SELECTED_SNAPSHOT = "selected-snapshot";
    static final String SELECTED_SNAPSHOT_TMP = ".selected-snapshot.tmp";
    static final int PATTERN_MODULUS = 251;
    private static final int CHUNK = 8192;

    private DirectFileTestFiles() {
    }

    static File root(File filesDir) {
        return new File(filesDir, ROOT);
    }

    static File sendFile(File filesDir, String session) {
        return new File(new File(root(filesDir), requireSession(session)), SEND_NAME);
    }

    static File receiveDir(File filesDir, String session) {
        return new File(new File(root(filesDir), requireSession(session)), RECEIVE_NAME);
    }

    static File selectionStagingDir(File filesDir) {
        return new File(root(filesDir), SELECTION_STAGING);
    }

    static File stagedSnapshot(File filesDir) {
        return new File(selectionStagingDir(filesDir), "snapshot.bin");
    }

    static File selectedSnapshot(File filesDir, String session) {
        return new File(new File(root(filesDir), requireSession(session)), SELECTED_SNAPSHOT);
    }

    static File receivedPayload(File filesDir, String session, String expectedName) {
        return new File(receiveDir(filesDir, session), expectedName);
    }

    private static String requireSession(String session) {
        if (!DirectFileProtocol.isSession(session)) {
            throw new IllegalArgumentException("invalid_session");
        }
        return session;
    }

    static Path ensurePrivateDirectory(Path path) throws IOException {
        if (Files.isSymbolicLink(path)) {
            throw new IOException("symlink_directory");
        }
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            if (!Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("not_a_directory");
            }
            return path;
        }
        Files.createDirectories(path);
        if (Files.isSymbolicLink(path) || !Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("unsafe_directory");
        }
        return path;
    }

    static Path prepareSendFixture(File filesDir, String session, long bytes) throws IOException {
        if (bytes < 1 || bytes > DirectFileProtocol.MAX_BYTES) {
            throw new IOException("invalid_bytes");
        }
        Path root = ensurePrivateDirectory(root(filesDir).toPath());
        Path sessionDir = ensurePrivateDirectory(root.resolve(requireSession(session)));
        Path target = sessionDir.resolve(SEND_NAME);
        Path temp = sessionDir.resolve(SEND_TMP);
        rejectUnsafeFile(target);
        rejectUnsafeFile(temp);
        Files.deleteIfExists(temp);
        try {
            try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(temp,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE))) {
                byte[] chunk = new byte[(int) Math.min(CHUNK, bytes)];
                int written = 0;
                while (written < bytes) {
                    int length = (int) Math.min(chunk.length, bytes - written);
                    for (int i = 0; i < length; i++) {
                        chunk[i] = (byte) ((written + i) % PATTERN_MODULUS);
                    }
                    out.write(chunk, 0, length);
                    written += length;
                }
                out.flush();
            }
            try (FileChannel channel = FileChannel.open(temp, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            if (Files.isSymbolicLink(target)
                    || (Files.exists(target, LinkOption.NOFOLLOW_LINKS)
                    && !Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS))) {
                throw new IOException("unsafe_target");
            }
            try {
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException error) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            try {
                Files.deleteIfExists(temp);
            } catch (IOException ignored) {
                // Best effort cleanup of the private temporary fixture.
            }
        }
        return target;
    }

    static Path prepareReceiveDir(File filesDir, String session) throws IOException {
        Path root = ensurePrivateDirectory(root(filesDir).toPath());
        Path sessionDir = ensurePrivateDirectory(root.resolve(requireSession(session)));
        Path received = ensurePrivateDirectory(sessionDir.resolve(RECEIVE_NAME));
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(received)) {
            if (entries.iterator().hasNext()) {
                throw new IOException("receive_dir_not_empty");
            }
        }
        return received;
    }

    static String sha256(File file) throws IOException {
        if (file == null || Files.isSymbolicLink(file.toPath())
                || !Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("not_regular_file");
        }
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("sha256_unavailable");
        }
        try (InputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[CHUNK];
            int read;
            while ((read = in.read(buffer)) > 0) {
                digest.update(buffer, 0, read);
            }
        }
        byte[] hash = digest.digest();
        StringBuilder out = new StringBuilder(64);
        for (byte b : hash) {
            out.append(Character.forDigit((b >>> 4) & 0xf, 16));
            out.append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }

    static VerifiedFixture verifySend(File filesDir, String session, long bytes,
            String expectedSha256) throws IOException {
        if (expectedSha256 == null || !expectedSha256.equals(patternSha256(bytes))) {
            throw new IOException("unexpected_fixture_hash");
        }
        File file = sendFile(filesDir, session);
        return verifySingle(file, bytes, expectedSha256, SEND_NAME);
    }

    /** Independent SHA-256 of the deterministic byte[i] = i % 251 fixture. */
    static String patternSha256(long bytes) throws IOException {
        if (bytes < 1 || bytes > DirectFileProtocol.MAX_BYTES) {
            throw new IOException("invalid_bytes");
        }
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("sha256_unavailable");
        }
        byte[] chunk = new byte[(int) Math.min(CHUNK, bytes)];
        int written = 0;
        while (written < bytes) {
            int length = (int) Math.min(chunk.length, bytes - written);
            for (int i = 0; i < length; i++) {
                chunk[i] = (byte) ((written + i) % PATTERN_MODULUS);
            }
            digest.update(chunk, 0, length);
            written += length;
        }
        byte[] hash = digest.digest();
        StringBuilder out = new StringBuilder(64);
        for (byte b : hash) {
            out.append(Character.forDigit((b >>> 4) & 0xf, 16));
            out.append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }

    static VerifiedFixture verifyReceived(File filesDir, String session, long bytes,
            String expectedSha256, String expectedReceipt) throws IOException {
        return verifyReceived(filesDir, session, bytes, expectedSha256, SEND_NAME,
                expectedReceipt);
    }

    /**
     * Selected-mode send verification: the session-owned private snapshot is
     * re-read, its size and SHA-256 must equal the locally selected values and
     * the verified fixture carries the validated original basename.
     */
    static VerifiedFixture verifySelectedSend(File filesDir, String session, long bytes,
            String expectedSha256, String originalName) throws IOException {
        if (!DirectFileProtocol.isSelectedName(originalName)
                || expectedSha256 == null || !DirectFileProtocol.isLowerHex64(expectedSha256)) {
            throw new IOException("invalid_expected_file");
        }
        return verifyStagedFile(selectedSnapshot(filesDir, session), bytes, expectedSha256,
                originalName);
    }

    /** Verifies the staged selection snapshot before it is bound to a session. */
    static VerifiedFixture verifyStagedSelection(File filesDir, long bytes,
            String expectedSha256, String originalName) throws IOException {
        if (!DirectFileProtocol.isSelectedName(originalName)
                || expectedSha256 == null || !DirectFileProtocol.isLowerHex64(expectedSha256)) {
            throw new IOException("invalid_expected_file");
        }
        return verifyStagedFile(stagedSnapshot(filesDir), bytes, expectedSha256, originalName);
    }

    /** Moves the staged private snapshot into the session workspace once. */
    static void bindSelectedSnapshot(File filesDir, String session) throws IOException {
        Path rootPath = ensurePrivateDirectory(root(filesDir).toPath());
        Path sessionDir = ensurePrivateDirectory(rootPath.resolve(requireSession(session)));
        Path staging = ensurePrivateDirectory(selectionStagingDir(filesDir).toPath());
        Path source = staging.resolve("snapshot.bin");
        Path target = sessionDir.resolve(SELECTED_SNAPSHOT);
        Path temp = sessionDir.resolve(SELECTED_SNAPSHOT_TMP);
        if (Files.isSymbolicLink(source)
                || !Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("selection_snapshot_missing");
        }
        rejectUnsafeFile(target);
        rejectUnsafeFile(temp);
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("selection_snapshot_exists");
        }
        try {
            Files.deleteIfExists(temp);
            try {
                Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException error) {
                Files.move(source, target);
            }
        } catch (IOException error) {
            throw new IOException("selection_bind_failed");
        }
        if (Files.isSymbolicLink(target)
                || !Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("selection_bind_failed");
        }
    }

    static void deleteSelectedSnapshot(File filesDir, String session) {
        if (filesDir == null || !DirectFileProtocol.isSession(session)) {
            return;
        }
        Path sessionDir = new File(root(filesDir), session).toPath();
        for (String name : new String[] {SELECTED_SNAPSHOT, SELECTED_SNAPSHOT_TMP}) {
            try {
                Files.deleteIfExists(sessionDir.resolve(name));
            } catch (IOException ignored) {
                // Best effort cleanup of the private selected snapshot.
            }
        }
    }

    /**
     * Selected-mode receive verification: the single private payload must be
     * named exactly the validated original basename, match the negotiated
     * size/SHA-256 and sit beside the exact saved receipt when present.
     */
    static VerifiedFixture verifyReceived(File filesDir, String session, long bytes,
            String expectedSha256, String expectedName, String expectedReceipt)
            throws IOException {
        boolean fixtureName = SEND_NAME.equals(expectedName);
        if ((!fixtureName && !DirectFileProtocol.isSelectedName(expectedName))
                || expectedSha256 == null || !DirectFileProtocol.isLowerHex64(expectedSha256)) {
            throw new IOException("invalid_expected_file");
        }
        File directory = receiveDir(filesDir, session);
        Path dir = directory.toPath();
        if (Files.isSymbolicLink(dir)
                || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("receive_dir_missing");
        }
        Path payload = null;
        Path receipts = null;
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(dir)) {
            for (Path entry : entries) {
                if (Files.isSymbolicLink(entry)) {
                    throw new IOException("receive_entry_symlink");
                }
                if (Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS)) {
                    if (!"receipts".equals(entry.getFileName().toString()) || receipts != null) {
                        throw new IOException("receive_dir_ambiguous");
                    }
                    receipts = entry;
                } else if (Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) {
                    if (payload != null) {
                        throw new IOException("receive_dir_ambiguous");
                    }
                    payload = entry;
                } else {
                    throw new IOException("receive_entry_unsafe");
                }
            }
        }
        if (payload == null) {
            throw new IOException("receive_file_missing");
        }
        if (receipts != null) {
            verifySavedReceipt(receipts, expectedReceipt);
        }
        return verifySingle(payload.toFile(), bytes, expectedSha256, expectedName);
    }

    /**
     * Local export used only after a verified receipt: re-verifies the private
     * payload and receipt, then copies exactly the expected bytes while
     * hashing them again so a changed source never finishes a save.
     */
    static VerifiedFixture saveVerifiedReceived(File filesDir, String session, long bytes,
            String expectedSha256, String expectedName, String expectedReceipt,
            OutputStream out) throws IOException {
        VerifiedFixture verified = verifyReceived(filesDir, session, bytes, expectedSha256,
                expectedName, expectedReceipt);
        if (out == null) {
            throw new IOException("output_required");
        }
        File payload = receivedPayload(filesDir, session, expectedName);
        Path path = payload.toPath();
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("receive_file_missing");
        }
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("sha256_unavailable");
        }
        byte[] buffer = new byte[CHUNK];
        long copied = 0L;
        try (InputStream in = Files.newInputStream(path, StandardOpenOption.READ,
                LinkOption.NOFOLLOW_LINKS)) {
            int read;
            while ((read = in.read(buffer)) > 0) {
                copied += read;
                if (copied > bytes) {
                    throw new IOException("source_changed");
                }
                digest.update(buffer, 0, read);
                out.write(buffer, 0, read);
            }
        }
        out.flush();
        if (copied != bytes || !expectedSha256.equals(hex(digest.digest()))) {
            throw new IOException("source_changed");
        }
        return verified;
    }

    private static String hex(byte[] value) {
        StringBuilder out = new StringBuilder(value.length * 2);
        for (byte b : value) {
            out.append(Character.forDigit((b >>> 4) & 0xf, 16));
            out.append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }

    /**
     * Native FTX receipt exchange writes exactly one receipts/&lt;sha256&gt;.fsreceipt
     * under the receive folder. When that folder exists it must contain only
     * the hash-named regular file holding the exact decoded native receipt.
     */
    private static void verifySavedReceipt(Path receipts, String expectedReceipt)
            throws IOException {
        if (expectedReceipt == null || expectedReceipt.isEmpty()) {
            throw new IOException("invalid_expected_receipt");
        }
        byte[] expectedBytes = expectedReceipt.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        String expectedName = hexSha256(expectedBytes) + ".fsreceipt";
        Path only = null;
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(receipts)) {
            for (Path entry : entries) {
                if (only != null || Files.isSymbolicLink(entry)
                        || !Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)
                        || !expectedName.equals(entry.getFileName().toString())) {
                    throw new IOException("receipt_dir_unsafe");
                }
                only = entry;
            }
        }
        if (only == null) {
            throw new IOException("receipt_file_missing");
        }
        if (only.toFile().length() != expectedBytes.length
                || only.toFile().length() > DirectFileProtocol.MAX_RESPONSE_CHARS) {
            throw new IOException("receipt_size_mismatch");
        }
        byte[] actual = Files.readAllBytes(only);
        if (!java.util.Arrays.equals(actual, expectedBytes)) {
            throw new IOException("receipt_content_mismatch");
        }
    }

    private static String hexSha256(byte[] value) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(value);
            StringBuilder out = new StringBuilder(64);
            for (byte b : hash) {
                out.append(Character.forDigit((b >>> 4) & 0xf, 16));
                out.append(Character.forDigit(b & 0xf, 16));
            }
            return out.toString();
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("sha256_unavailable");
        }
    }

    private static VerifiedFixture verifySingle(File file, long bytes, String expectedSha256,
            String expectedName) throws IOException {
        if (expectedSha256 == null || !DirectFileProtocol.isLowerHex64(expectedSha256)) {
            throw new IOException("invalid_expected_hash");
        }
        if (expectedName != null && !expectedName.equals(file.getName())) {
            throw new IOException("unexpected_name");
        }
        return verifyStagedFile(file, bytes, expectedSha256, file.getName());
    }

    /** Size + SHA-256 re-read for a private regular file with no path semantics. */
    private static VerifiedFixture verifyStagedFile(File file, long bytes, String expectedSha256,
            String displayName) throws IOException {
        if (expectedSha256 == null || !DirectFileProtocol.isLowerHex64(expectedSha256)) {
            throw new IOException("invalid_expected_hash");
        }
        Path path = file.toPath();
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("not_regular_file");
        }
        if (file.length() != (long) bytes) {
            throw new IOException("size_mismatch");
        }
        String actual = sha256(file);
        if (!expectedSha256.equals(actual)) {
            throw new IOException("hash_mismatch");
        }
        return new VerifiedFixture(displayName, actual, file.length());
    }

    private static void rejectUnsafeFile(Path path) throws IOException {
        if (Files.isSymbolicLink(path)) {
            throw new IOException("symlink_file");
        }
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)
                && !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("not_regular_file");
        }
    }

    static final class VerifiedFixture {
        final String name;
        final String sha256;
        final long bytes;

        VerifiedFixture(String name, String sha256, long bytes) {
            this.name = name;
            this.sha256 = sha256;
            this.bytes = bytes;
        }
    }
}
