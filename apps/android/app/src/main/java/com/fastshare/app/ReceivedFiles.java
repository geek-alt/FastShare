package com.fastshare.app;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.AccessDeniedException;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Strict policy for offering files received by the JNI receiver to the user
 * for an explicit "Save a copy" through Android's document picker.
 *
 * <p>The only source of truth is the plain-text result just returned by
 * {@link NativeBridge#receive}. Its Rust producer
 * ({@code crates/ftx-jni/src/lib.rs}, {@code outcome_lines}) writes:
 *
 * <pre>
 * OK
 * &lt;sender relative path&gt; -&gt; &lt;committed relative path&gt; (&lt;size&gt; bytes, saved|skipped)
 * </pre>
 *
 * Only {@code saved} entries are ever offered. Each committed path must pass
 * relative-path validation, stay under the receive folder, traverse no
 * symbolic links, name a regular file (not a directory, device or partial
 * staging file), and still match the size reported by the verified result.
 * Journal, identity-key and staging names are rejected as defense in depth;
 * the receive folder itself is separate from private app storage.
 *
 * <p>This class uses only {@code java.*} APIs so its safety rules can be
 * tested offline on a plain JVM without Android, JNI or a device.
 */
final class ReceivedFiles {
    private static final int MAX_PATH_BYTES = 1024;
    private static final int MAX_SEGMENT_BYTES = 255;
    private static final int MAX_DEPTH = 32;
    private static final int MAX_ENTRIES = 10000;
    private static final int MAX_LINE_CHARS = 4096;

    private static final Pattern RESULT_LINE = Pattern.compile(
            "^([^>\\r\\n]+) " + Pattern.quote("->") + " ([^>\\r\\n]+) \\((\\d+) bytes, (saved|skipped)\\)\\z");

    private static final Set<String> FORBIDDEN_SEGMENTS = new HashSet<>();
    static {
        FORBIDDEN_SEGMENTS.add("ftx.sqlite");
        FORBIDDEN_SEGMENTS.add("ftx.sqlite-wal");
        FORBIDDEN_SEGMENTS.add("ftx.sqlite-shm");
        FORBIDDEN_SEGMENTS.add("ftx.sqlite-journal");
        FORBIDDEN_SEGMENTS.add("identity.key.der");
        FORBIDDEN_SEGMENTS.add("identity.cert.der");
    }

    static final class InvalidResultException extends Exception {
        InvalidResultException(String message) {
            super(message);
        }
    }

    static final class UnsafeFileException extends Exception {
        UnsafeFileException(String message) {
            super(message);
        }
    }

    /** One file line parsed from the native receive result. */
    static final class Entry {
        final String senderPath;
        final String committedPath;
        final long size;
        final boolean skipped;

        Entry(String senderPath, String committedPath, long size, boolean skipped) {
            this.senderPath = senderPath;
            this.committedPath = committedPath;
            this.size = size;
            this.skipped = skipped;
        }
    }

    /** A checked, regular committed file that may be copied by explicit user action. */
    static final class ExportFile {
        final File receiveRoot;
        final Entry entry;
        final File file;
        final String displayName;
        final String committedPath;
        final String senderPath;
        final long size;

        ExportFile(File receiveRoot, Entry entry, File file, String displayName) {
            this.receiveRoot = receiveRoot;
            this.entry = entry;
            this.file = file;
            this.displayName = displayName;
            this.committedPath = entry.committedPath;
            this.senderPath = entry.senderPath;
            this.size = entry.size;
        }
    }

    private ReceivedFiles() {
    }

    /**
     * Parse the exact result format produced by the Rust receive bridge.
     * Returns an empty list for a successful result with no file lines.
     */
    static List<Entry> parseReceiveResult(String result) throws InvalidResultException {
        if (result == null || result.isEmpty()) {
            throw new InvalidResultException("No native receive result was provided");
        }
        String[] lines = result.split("\n", -1);
        if (lines.length == 0 || !"OK".equals(lines[0])) {
            throw new InvalidResultException("The native receive result was not successful");
        }

        int end = lines.length;
        if (end > 1 && lines[end - 1].isEmpty()) {
            // Rust terminates every outcome line with a single trailing newline.
            end--;
        }

        List<Entry> entries = new ArrayList<>();
        Set<String> seenCommitted = new HashSet<>();
        for (int index = 1; index < end; index++) {
            String line = lines[index];
            if (line.isEmpty()) {
                throw new InvalidResultException("The native receive result contains an empty line");
            }
            if (line.length() > MAX_LINE_CHARS) {
                throw new InvalidResultException("The native receive result contains an overlong line");
            }
            if (entries.size() >= MAX_ENTRIES) {
                throw new InvalidResultException("The native receive result lists too many files");
            }
            Matcher matcher = RESULT_LINE.matcher(line);
            if (!matcher.matches()) {
                throw new InvalidResultException("The native receive result has an unrecognized file line");
            }
            String senderPath = matcher.group(1);
            String committedPath = matcher.group(2);
            validateRelativePath(senderPath, "sender path");
            validateRelativePath(committedPath, "committed path");
            long size;
            try {
                size = Long.parseLong(matcher.group(3));
            } catch (NumberFormatException error) {
                throw new InvalidResultException("The native receive result has an invalid file size");
            }
            if (size < 0) {
                throw new InvalidResultException("The native receive result has an invalid file size");
            }
            if (!seenCommitted.add(committedPath)) {
                throw new InvalidResultException("The native receive result lists a committed path more than once");
            }
            boolean skipped = "skipped".equals(matcher.group(4));
            entries.add(new Entry(senderPath, committedPath, size, skipped));
        }
        return entries;
    }

    /**
     * Resolve one parsed entry to a regular file under {@code receiveRoot},
     * rechecking every rule on the committed path and filesystem.
     */
    static ExportFile verifyForExport(File receiveRoot, Entry entry) throws UnsafeFileException {
        if (receiveRoot == null) {
            throw new UnsafeFileException("the receive folder is unavailable");
        }
        if (entry == null) {
            throw new UnsafeFileException("no received file was specified");
        }
        if (entry.skipped) {
            throw new UnsafeFileException("the receiver skipped this file and did not write a new one");
        }
        try {
            validateRelativePath(entry.senderPath, "sender path");
            validateRelativePath(entry.committedPath, "committed path");
        } catch (InvalidResultException error) {
            throw new UnsafeFileException(error.getMessage());
        }
        if (entry.size < 0) {
            throw new UnsafeFileException("the reported file size is invalid");
        }

        try {
            Path rootPath = receiveRoot.toPath();
            if (Files.isSymbolicLink(rootPath)) {
                throw new UnsafeFileException("the receive folder is a symbolic link");
            }
            if (!Files.exists(rootPath, LinkOption.NOFOLLOW_LINKS)
                    || !Files.isDirectory(rootPath, LinkOption.NOFOLLOW_LINKS)) {
                throw new UnsafeFileException("the receive folder is missing");
            }
            Path canonicalRoot = receiveRoot.getCanonicalFile().toPath();

            String[] segments = entry.committedPath.split("/", -1);
            Path current = canonicalRoot;
            for (int index = 0; index < segments.length; index++) {
                current = current.resolve(segments[index]);
                if (!current.normalize().startsWith(canonicalRoot)) {
                    throw new UnsafeFileException("the path leaves the receive folder");
                }
                if (Files.isSymbolicLink(current)) {
                    throw new UnsafeFileException("symbolic links are not allowed");
                }
                BasicFileAttributes attributes = readAttributesNoFollow(current);
                if (attributes.isSymbolicLink()) {
                    throw new UnsafeFileException("symbolic links are not allowed");
                }
                boolean last = index == segments.length - 1;
                if (!last) {
                    if (!attributes.isDirectory()) {
                        throw new UnsafeFileException("the received path is not a regular folder");
                    }
                } else if (!attributes.isRegularFile()) {
                    throw new UnsafeFileException("the received file is not a regular file");
                }
            }

            File canonicalFile = current.toFile().getCanonicalFile();
            Path canonicalFilePath = canonicalFile.toPath();
            if (canonicalFilePath.equals(canonicalRoot)
                    || !canonicalFilePath.startsWith(canonicalRoot)) {
                throw new UnsafeFileException("the path leaves the receive folder");
            }
            if (Files.isSymbolicLink(canonicalFilePath)) {
                throw new UnsafeFileException("symbolic links are not allowed");
            }
            BasicFileAttributes finalAttributes = readAttributesNoFollow(canonicalFilePath);
            if (!finalAttributes.isRegularFile()) {
                throw new UnsafeFileException("the received file is not a regular file");
            }
            if (finalAttributes.size() != entry.size) {
                throw new UnsafeFileException("the received file size does not match the verified result");
            }
            String displayName = segments[segments.length - 1];
            return new ExportFile(receiveRoot, entry, canonicalFile, displayName);
        } catch (UnsafeFileException error) {
            throw error;
        } catch (NoSuchFileException missing) {
            throw new UnsafeFileException("the received file is missing");
        } catch (AccessDeniedException denied) {
            throw new UnsafeFileException("the received file cannot be accessed");
        } catch (InvalidPathException invalid) {
            throw new UnsafeFileException("the received path is not valid on this device");
        } catch (SecurityException denied) {
            throw new UnsafeFileException("the received file cannot be accessed");
        } catch (IOException error) {
            throw new UnsafeFileException("the received file could not be checked");
        } catch (RuntimeException error) {
            throw new UnsafeFileException("the received file could not be checked");
        }
    }

    private static BasicFileAttributes readAttributesNoFollow(Path path)
            throws IOException, UnsafeFileException {
        BasicFileAttributes attributes = Files.readAttributes(
                path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (attributes == null) {
            throw new UnsafeFileException("the received file is missing");
        }
        return attributes;
    }

    /** Validate one Rust-style forward-slash relative path. */
    private static void validateRelativePath(String path, String label)
            throws InvalidResultException {
        if (path == null || path.isEmpty()) {
            throw new InvalidResultException("The " + label + " is empty");
        }
        for (int index = 0; index < path.length(); index++) {
            if (path.charAt(index) == '\0') {
                throw new InvalidResultException("The " + label + " contains a NUL character");
            }
        }
        if (path.startsWith("/") || path.startsWith("\\")) {
            throw new InvalidResultException("The " + label + " must be relative");
        }
        if (path.indexOf('\\') >= 0) {
            throw new InvalidResultException("The " + label + " contains a backslash");
        }
        if (utf8Length(path) > MAX_PATH_BYTES) {
            throw new InvalidResultException("The " + label + " is too long");
        }
        String[] segments = path.split("/", -1);
        if (segments.length > MAX_DEPTH) {
            throw new InvalidResultException("The " + label + " is too deep");
        }
        for (String segment : segments) {
            if (segment.isEmpty()) {
                throw new InvalidResultException("The " + label + " contains an empty segment");
            }
            if (".".equals(segment) || "..".equals(segment)) {
                throw new InvalidResultException("The " + label + " contains a traversal segment");
            }
            if (utf8Length(segment) > MAX_SEGMENT_BYTES) {
                throw new InvalidResultException("The " + label + " contains an overlong segment");
            }
            for (int index = 0; index < segment.length(); ) {
                int codePoint = segment.codePointAt(index);
                index += Character.charCount(codePoint);
                if (Character.isISOControl(codePoint)) {
                    throw new InvalidResultException("The " + label + " contains a control character");
                }
                if (isBidiControl(codePoint)) {
                    throw new InvalidResultException("The " + label + " contains a bidirectional control character");
                }
                if (codePoint == '<' || codePoint == '>' || codePoint == ':' || codePoint == '"'
                        || codePoint == '|' || codePoint == '?' || codePoint == '*') {
                    throw new InvalidResultException("The " + label + " contains a reserved character");
                }
            }
            char last = segment.charAt(segment.length() - 1);
            if (last == '.' || last == ' ') {
                throw new InvalidResultException("The " + label + " has a segment ending in a dot or space");
            }
            String lower = segment.toLowerCase(Locale.ROOT);
            if (lower.startsWith(".ftx-") || FORBIDDEN_SEGMENTS.contains(lower)) {
                throw new InvalidResultException("The " + label + " names an internal journal, identity or partial artifact");
            }
        }
    }

    private static boolean isBidiControl(int codePoint) {
        return (codePoint >= 0x202A && codePoint <= 0x202E)
                || (codePoint >= 0x2066 && codePoint <= 0x2069);
    }

    private static int utf8Length(String value) {
        return value.getBytes(StandardCharsets.UTF_8).length;
    }
}
