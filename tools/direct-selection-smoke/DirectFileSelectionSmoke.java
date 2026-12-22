package com.fastshare.app;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.UUID;

/**
 * Offline, test-only app_process smoke check for the real debug
 * DirectFileSelection implementation. This class is outside the APK.
 *
 * <p>Run as the lab app UID with the installed lab {@code base.apk} and a D8
 * test JAR on {@code CLASSPATH}. The single argument is an existing private
 * scratch parent (for example the lab cache directory). This class creates
 * one unique child sandbox, uses no real app files, mailboxes, production
 * sessions, approvals, radio, JNI, or network, and removes the sandbox before
 * returning.
 */
public final class DirectFileSelectionSmoke {
    private static final int BYTES = 65536;
    private static final int MODULUS = 251;
    private static final String PORTABLE_NAME = "FastShare Selection 65536.bin";
    // Independent SHA-256 of byte[i] = i % 251 for i in [0, 65536).
    private static final String EXPECTED_SHA256 =
            "4b640d85ab3ba30fd02c9fc9db4a8928f416322ad27022ea58a65aaee68a4df2";
    private static final String SANDBOX_PREFIX = "direct-selection-smoke-";
    private static final String PASS_LINE =
            "PASS: DirectFileSelection offline smoke (65536 bytes, i%251)";

    private DirectFileSelectionSmoke() {
    }

    public static void main(String[] args) {
        if (args == null || args.length != 1 || args[0] == null || args[0].isEmpty()) {
            System.err.println("usage: DirectFileSelectionSmoke <existing-private-cache-dir>");
            System.exit(2);
            return;
        }
        Path parent = null;
        Path sandbox = null;
        String session = null;
        boolean checksPassed = false;
        boolean cleanupSucceeded = false;
        try {
            parent = Paths.get(args[0]).toAbsolutePath().normalize();
            if (Files.isSymbolicLink(parent)
                    || !Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("scratch_parent_not_a_real_directory");
            }
            sandbox = Files.createTempDirectory(parent, SANDBOX_PREFIX);
            if (Files.isSymbolicLink(sandbox)
                    || !Files.isDirectory(sandbox, LinkOption.NOFOLLOW_LINKS)
                    || sandbox.getParent() == null
                    || !sandbox.getParent().equals(parent)) {
                throw new IOException("sandbox_not_created_under_scratch_parent");
            }
            session = UUID.randomUUID().toString().replace("-", "");
            runChecks(sandbox, session);
            checksPassed = true;
        } catch (Throwable error) {
            System.err.println("FAIL: " + error.getClass().getSimpleName()
                    + ": " + error.getMessage());
            error.printStackTrace(System.err);
        } finally {
            cleanupSucceeded = cleanup(sandbox, session);
            if (cleanupSucceeded) {
                System.out.println("OK cleanup_sandbox_removed");
            } else {
                System.err.println("FAIL cleanup_sandbox_not_removed: " + sandbox);
            }
        }
        if (checksPassed && cleanupSucceeded) {
            System.out.println(PASS_LINE);
            System.out.flush();
            System.exit(0);
        }
        System.err.flush();
        System.exit(1);
    }

    private static void runChecks(Path sandbox, String session) throws Exception {
        File filesDir = sandbox.toFile();
        require(DirectFileProtocol.isSelectedName(PORTABLE_NAME),
                "test basename must be portable");
        require(DirectFileProtocol.isSession(session), "invalid local test session");
        require(!DirectFileSelection.hasLocalSelection(filesDir),
                "sandbox must start without local selection artifacts");

        byte[] payload = new byte[BYTES];
        for (int i = 0; i < BYTES; i++) {
            payload[i] = (byte) (i % MODULUS);
        }
        require(payload[0] == 0
                && (payload[250] & 0xff) == 250
                && payload[251] == 0
                && (payload[BYTES - 1] & 0xff) == ((BYTES - 1) % MODULUS),
                "unexpected generated payload pattern");
        String expectedNameHex = utf8Hex(PORTABLE_NAME);
        String expectedSha = sha256Hex(payload);
        require(EXPECTED_SHA256.equals(expectedSha),
                "generated payload SHA-256 differs from the independent constant");

        DirectFileSelection.Selection staged = DirectFileSelection.stage(filesDir,
                PORTABLE_NAME, new ByteArrayInputStream(payload));
        requireSelection(staged, expectedNameHex, expectedSha);
        require(DirectFileSelection.hasLocalSelection(filesDir),
                "stage did not publish a local selection");
        Path stagedSnapshot = DirectFileTestFiles.stagedSnapshot(filesDir).toPath();
        require(isRegular(stagedSnapshot), "staged snapshot is not a regular file");
        require(Files.size(stagedSnapshot) == BYTES, "staged snapshot size mismatch");
        require(Arrays.equals(payload, Files.readAllBytes(stagedSnapshot)),
                "staged snapshot bytes mismatch");
        System.out.println("OK stage");

        File selectionFile = DirectFileSelection.selectionFile(filesDir);
        Path selectionPath = selectionFile.toPath();
        require(isRegular(selectionPath), "selection.json is not a regular file");
        String json = new String(Files.readAllBytes(selectionPath), StandardCharsets.UTF_8);
        String expectedJson = "{\"version\":1,\"bytes\":" + BYTES
                + ",\"name_hex\":\"" + expectedNameHex
                + "\",\"sha256\":\"" + expectedSha + "\"}";
        require(expectedJson.equals(json), "selection.json text mismatch: " + json);
        require(!json.contains("direct-files")
                && !json.contains("snapshot")
                && !json.contains(sandbox.toString()),
                "selection.json leaked a filesystem path");
        DirectFileSelection.Selection readback =
                DirectFileSelection.parseSelectionJson(json);
        requireSelection(readback, expectedNameHex, expectedSha);
        require(PORTABLE_NAME.equals(readback.name),
                "metadata readback did not preserve the original name");
        System.out.println("OK metadata_readback");

        DirectFileSelection.Selection consumed = DirectFileSelection.consumeForSend(
                filesDir, session, BYTES, expectedNameHex, expectedSha);
        requireSelection(consumed, expectedNameHex, expectedSha);
        require(!DirectFileSelection.hasLocalSelection(filesDir),
                "local selection remains after consumeForSend");
        require(!Files.exists(selectionPath, LinkOption.NOFOLLOW_LINKS),
                "selection.json remains after consumeForSend");
        require(!Files.exists(DirectFileSelection.claimedFile(filesDir).toPath(),
                LinkOption.NOFOLLOW_LINKS),
                "claimed selection remains after consumeForSend");
        require(!Files.exists(stagedSnapshot, LinkOption.NOFOLLOW_LINKS),
                "staged snapshot remains after consumeForSend");
        System.out.println("OK consume_for_send");

        Path boundSnapshot = DirectFileTestFiles.selectedSnapshot(filesDir, session)
                .toPath();
        require(isRegular(boundSnapshot), "bound snapshot is not a regular file");
        require(Files.size(boundSnapshot) == BYTES, "bound snapshot size mismatch");
        byte[] boundBytes = Files.readAllBytes(boundSnapshot);
        require(Arrays.equals(payload, boundBytes),
                "bound snapshot bytes differ from the generated payload");
        require(expectedSha.equals(sha256Hex(boundBytes)),
                "bound snapshot SHA-256 mismatch");
        require(PORTABLE_NAME.equals(consumed.name),
                "consumed selection did not preserve the original name");
        require(PORTABLE_NAME.equals(
                DirectFileProtocol.decodeSelectedNameHex(consumed.nameHex)),
                "decoded selection name differs from the original basename");
        DirectFileTestFiles.VerifiedFixture verified =
                DirectFileTestFiles.verifySelectedSend(
                        filesDir, session, BYTES, expectedSha, PORTABLE_NAME);
        require(verified != null
                && PORTABLE_NAME.equals(verified.name)
                && expectedSha.equals(verified.sha256)
                && verified.bytes == BYTES,
                "verifySelectedSend did not preserve original name, size and SHA-256");
        System.out.println("OK snapshot_bytes_and_original_name");

        String refusal = null;
        try {
            DirectFileSelection.consumeForSend(
                    filesDir, session, BYTES, expectedNameHex, expectedSha);
            refusal = "accepted";
        } catch (IOException expected) {
            refusal = expected.getMessage();
        }
        require("selection_missing".equals(refusal),
                "re-consume must fail with selection_missing, got " + refusal);
        require(DirectFileSelection.consume(filesDir) == null,
                "selection is still consumable after consumeForSend");
        require(!DirectFileSelection.hasLocalSelection(filesDir),
                "re-consume changed the local selection state");
        require(isRegular(boundSnapshot)
                && Arrays.equals(payload, Files.readAllBytes(boundSnapshot)),
                "re-consume altered the bound snapshot");
        System.out.println("OK reconsume_refused");

        DirectFileSelection.invalidate(filesDir);
        require(!DirectFileSelection.hasLocalSelection(filesDir),
                "invalidate left local selection artifacts");
        require(!Files.exists(selectionPath, LinkOption.NOFOLLOW_LINKS),
                "invalidate left selection.json");
        require(!Files.exists(stagedSnapshot, LinkOption.NOFOLLOW_LINKS),
                "invalidate left the staged snapshot");
        DirectFileTestFiles.deleteSelectedSnapshot(filesDir, session);
        require(!Files.exists(boundSnapshot, LinkOption.NOFOLLOW_LINKS),
                "cleanup left the bound snapshot");
        System.out.println("OK cleanup_artifacts");
    }

    private static void requireSelection(DirectFileSelection.Selection selection,
            String expectedNameHex, String expectedSha) {
        require(selection != null, "selection is null");
        require(selection.version == DirectFileSelection.VERSION,
                "selection version mismatch");
        require(selection.bytes == BYTES, "selection bytes mismatch");
        require(PORTABLE_NAME.equals(selection.name),
                "selection original name mismatch");
        require(expectedNameHex.equals(selection.nameHex),
                "selection name_hex mismatch");
        require(expectedSha.equals(selection.sha256),
                "selection sha256 mismatch");
    }

    private static boolean cleanup(Path sandbox, String session) {
        if (sandbox == null) {
            return false;
        }
        boolean ok = true;
        if (Files.exists(sandbox, LinkOption.NOFOLLOW_LINKS)
                && !Files.isSymbolicLink(sandbox)
                && Files.isDirectory(sandbox, LinkOption.NOFOLLOW_LINKS)) {
            File filesDir = sandbox.toFile();
            try {
                if (session != null && DirectFileProtocol.isSession(session)) {
                    DirectFileSelection.invalidate(filesDir);
                    DirectFileTestFiles.deleteSelectedSnapshot(filesDir, session);
                }
            } catch (Throwable error) {
                ok = false;
                System.err.println("FAIL cleanup_artifacts_error: "
                        + error.getClass().getSimpleName() + ": " + error.getMessage());
            }
        }
        try {
            deleteTree(sandbox);
        } catch (Throwable error) {
            ok = false;
            System.err.println("FAIL cleanup_tree_error: "
                    + error.getClass().getSimpleName() + ": " + error.getMessage());
        }
        return ok && !Files.exists(sandbox, LinkOption.NOFOLLOW_LINKS);
    }

    private static void deleteTree(Path path) throws IOException {
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        if (Files.isSymbolicLink(path)
                || !Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            Files.deleteIfExists(path);
            return;
        }
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(path)) {
            for (Path entry : entries) {
                deleteTree(entry);
            }
        }
        Files.deleteIfExists(path);
    }

    private static boolean isRegular(Path path) {
        return !Files.isSymbolicLink(path)
                && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS);
    }

    private static String utf8Hex(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            out.append(Character.forDigit((value >>> 4) & 0xf, 16));
            out.append(Character.forDigit(value & 0xf, 16));
        }
        return out.toString();
    }

    private static String sha256Hex(byte[] value) {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException("sha256_unavailable", error);
        }
        byte[] hash = digest.digest(value);
        StringBuilder out = new StringBuilder(hash.length * 2);
        for (byte b : hash) {
            out.append(Character.forDigit((b >>> 4) & 0xf, 16));
            out.append(Character.forDigit(b & 0xf, 16));
        }
        return out.toString();
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }
}
