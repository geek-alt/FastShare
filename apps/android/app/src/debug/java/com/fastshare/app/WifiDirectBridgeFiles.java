package com.fastshare.app;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;

/**
 * App-private bridge file helpers. Request.json is claimed by atomic rename
 * to request.claimed and deleted after reading (at-most-once). status.json is
 * written to a temporary sibling and atomically moved into place.
 */
final class WifiDirectBridgeFiles {
    static final String DIR = "direct-bridge";
    static final String REQUEST = "request.json";
    static final String CLAIMED = "request.claimed";
    static final String STATUS = "status.json";
    static final String STATUS_TMP = "status.tmp";
    static final String MONITOR = "monitor.json";
    static final String MONITOR_TMP = "monitor.tmp";
    /** Separate low-cost platform snapshot; monitor.json schema is unchanged. */
    static final String PLATFORM = "platform.json";
    static final String PLATFORM_TMP = "platform.tmp";
    /** Direct-file diagnostic inbox/reply, separate from the connection bridge. */
    static final String FILE_REQUEST = "file-request.json";
    static final String FILE_CLAIMED = "file-request.claimed";
    static final String FILE_STATUS = "file-status.json";
    static final String FILE_STATUS_TMP = "file-status.tmp";
    /** Local sender selection snapshot metadata, consumed once by a selected trial. */
    static final String SELECTION = "selection.json";
    static final String SELECTION_TMP = "selection.tmp";
    static final String SELECTION_CLAIMED = "selection.claimed";

    private WifiDirectBridgeFiles() {
    }

    static File dir(File filesDir) {
        return new File(filesDir, DIR);
    }

    static void ensureDir(File filesDir) throws IOException {
        Files.createDirectories(dir(filesDir).toPath());
    }

    /**
     * Atomically claims request.json by rename and returns its text, or null
     * when no request is present. The claimed copy is always deleted.
     */
    static String consumeRequest(File filesDir, int maxBytes) throws IOException {
        File directory = dir(filesDir);
        if (!directory.isDirectory()) {
            return null;
        }
        File claimed = new File(directory, CLAIMED);
        if (claimed.exists()) {
            // Leftover from a crash after claim: consumed, do not replay.
            claimed.delete();
        }
        File request = new File(directory, REQUEST);
        if (!request.isFile()) {
            return null;
        }
        if (!request.renameTo(claimed)) {
            return null;
        }
        try {
            return readSmall(claimed, maxBytes);
        } finally {
            claimed.delete();
        }
    }

    static void writeStatus(File filesDir, String json) throws IOException {
        writeAtomic(filesDir, STATUS, STATUS_TMP, json);
    }

    static void writeMonitor(File filesDir, String json) throws IOException {
        writeAtomic(filesDir, MONITOR, MONITOR_TMP, json);
    }

    /** Atomically replaces platform.json via its sibling temporary file. */
    static void writePlatform(File filesDir, String json) throws IOException {
        writeAtomic(filesDir, PLATFORM, PLATFORM_TMP, json);
    }

    /** Removes platform.json and any temporary sibling on collection failure. */
    static void invalidatePlatform(File filesDir) {
        invalidate(filesDir, new String[] {PLATFORM, PLATFORM_TMP});
    }

    /** Removes monitor.json and any temporary sibling when monitoring stops. */
    static void invalidateMonitor(File filesDir) {
        invalidate(filesDir, new String[] {MONITOR, MONITOR_TMP});
    }

    private static void invalidate(File filesDir, String[] names) {
        Path directory = dir(filesDir).toPath();
        for (String name : names) {
            try {
                Files.deleteIfExists(directory.resolve(name));
            } catch (IOException ignored) {
                // Fail closed: no new snapshot was published; retry next sample.
            }
        }
    }

    /**
     * Atomically claims {@code file-request.json} by same-directory rename and
     * returns at most {@code maxBytes} of UTF-8 text. A leftover claimed file
     * from a crash is discarded without replay, giving at-most-once delivery.
     * Regular-file/no-follow checks reject symlinks and directories.
     */
    static String consumeFileRequest(File filesDir, int maxBytes) throws IOException {
        File directory = dir(filesDir);
        if (!directory.isDirectory()) {
            return null;
        }
        Path directoryPath = directory.toPath();
        Path claimed = directoryPath.resolve(FILE_CLAIMED);
        try {
            Files.deleteIfExists(claimed);
        } catch (IOException ignored) {
            // A claimed leftover is consumed by definition; never replay it.
        }
        Path request = directoryPath.resolve(FILE_REQUEST);
        if (Files.isSymbolicLink(request)
                || !Files.isRegularFile(request, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        try {
            Files.move(request, claimed, StandardCopyOption.ATOMIC_MOVE);
        } catch (NoSuchFileException | FileAlreadyExistsException raced) {
            return null;
        }
        try {
            if (Files.isSymbolicLink(claimed)
                    || !Files.isRegularFile(claimed, LinkOption.NOFOLLOW_LINKS)) {
                return null;
            }
            return readSmall(claimed.toFile(), maxBytes);
        } finally {
            try {
                Files.deleteIfExists(claimed);
            } catch (IOException ignored) {
                // Next call discards any leftover claim without replay.
            }
        }
    }

    /**
     * Atomically publishes the direct-file reply: the complete JSON is written
     * and fsynced to a sibling temporary file, then renamed over
     * {@code file-status.json}. Readers never observe a partial reply.
     */
    static void writeFileStatus(File filesDir, String json) throws IOException {
        writeFsyncedAtomic(filesDir, FILE_STATUS, FILE_STATUS_TMP, json, "symlink_reply");
    }

    /**
     * Atomically publishes the local sender selection metadata: complete JSON
     * is written and fsynced to a sibling temporary file, then renamed over
     * {@code selection.json}. Contains no filesystem path.
     */
    static void writeSelection(File filesDir, String json) throws IOException {
        writeFsyncedAtomic(filesDir, SELECTION, SELECTION_TMP, json, "symlink_selection");
    }

    private static void writeFsyncedAtomic(File filesDir, String name, String tempName,
            String json, String symlinkError) throws IOException {
        ensureDir(filesDir);
        Path directory = dir(filesDir).toPath();
        Path temp = directory.resolve(tempName);
        Path target = directory.resolve(name);
        if (Files.isSymbolicLink(temp) || Files.isSymbolicLink(target)) {
            throw new IOException(symlinkError);
        }
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        try {
            try (java.nio.channels.FileChannel channel = java.nio.channels.FileChannel.open(
                    temp, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                java.nio.ByteBuffer buffer = java.nio.ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                channel.force(true);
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
                // Best effort cleanup; the target was never partially written.
            }
        }
    }

    /** Removes a previous run's direct-file reply/claim before serving a new UI. */
    static void clearStaleFileReply(File filesDir) {
        File directory = dir(filesDir);
        if (!directory.isDirectory()) {
            return;
        }
        for (String name : new String[] {FILE_STATUS, FILE_STATUS_TMP, FILE_CLAIMED}) {
            try {
                Files.deleteIfExists(directory.toPath().resolve(name));
            } catch (IOException ignored) {
                // Fail closed later: a stale status is never treated as local state.
            }
        }
    }

    private static void writeAtomic(File filesDir, String name, String tempName, String json)
            throws IOException {
        ensureDir(filesDir);
        Path directory = dir(filesDir).toPath();
        Path temp = directory.resolve(tempName);
        Path target = directory.resolve(name);
        Files.write(temp, json.getBytes(StandardCharsets.UTF_8));
        try {
            Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException error) {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    static String readSmall(File file, int maxBytes) throws IOException {
        if (file == null || !file.isFile()) {
            throw new IOException("not_a_file");
        }
        if (file.length() > maxBytes) {
            throw new IOException("too_large");
        }
        try (InputStream in = new FileInputStream(file)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[1024];
            int total = 0;
            int read;
            while ((read = in.read(buffer)) > 0) {
                total += read;
                if (total > maxBytes) {
                    throw new IOException("too_large");
                }
                out.write(buffer, 0, read);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
