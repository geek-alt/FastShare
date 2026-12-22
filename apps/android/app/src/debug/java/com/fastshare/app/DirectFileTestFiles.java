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

    private static String requireSession(String session) {
        if (!DirectFileProtocol.isSession(session)) {
            throw new IllegalArgumentException("invalid_session");
        }
        return session;
    }

    private static Path ensurePrivateDirectory(Path path) throws IOException {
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

    static Path prepareSendFixture(File filesDir, String session, int bytes) throws IOException {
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
                byte[] chunk = new byte[Math.min(CHUNK, bytes)];
                int written = 0;
                while (written < bytes) {
                    int length = Math.min(chunk.length, bytes - written);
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

    static VerifiedFixture verifySend(File filesDir, String session, int bytes,
            String expectedSha256) throws IOException {
        if (expectedSha256 == null || !expectedSha256.equals(patternSha256(bytes))) {
            throw new IOException("unexpected_fixture_hash");
        }
        File file = sendFile(filesDir, session);
        return verifySingle(file, bytes, expectedSha256, SEND_NAME);
    }

    /** Independent SHA-256 of the deterministic byte[i] = i % 251 fixture. */
    static String patternSha256(int bytes) throws IOException {
        if (bytes < 1 || bytes > DirectFileProtocol.MAX_BYTES) {
            throw new IOException("invalid_bytes");
        }
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("sha256_unavailable");
        }
        byte[] chunk = new byte[Math.min(CHUNK, bytes)];
        int written = 0;
        while (written < bytes) {
            int length = Math.min(chunk.length, bytes - written);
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

    static VerifiedFixture verifyReceived(File filesDir, String session, int bytes,
            String expectedSha256, String expectedReceipt) throws IOException {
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
        return verifySingle(payload.toFile(), bytes, expectedSha256, SEND_NAME);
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

    private static VerifiedFixture verifySingle(File file, int bytes, String expectedSha256,
            String expectedName) throws IOException {
        if (expectedSha256 == null || !DirectFileProtocol.isLowerHex64(expectedSha256)) {
            throw new IOException("invalid_expected_hash");
        }
        if (expectedName != null && !expectedName.equals(file.getName())) {
            throw new IOException("unexpected_name");
        }
        if (file.length() != (long) bytes) {
            throw new IOException("size_mismatch");
        }
        String actual = sha256(file);
        if (!expectedSha256.equals(actual)) {
            throw new IOException("hash_mismatch");
        }
        return new VerifiedFixture(file.getName(), actual, file.length());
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
