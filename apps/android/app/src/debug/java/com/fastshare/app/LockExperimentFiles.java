package com.fastshare.app;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/**
 * App-private file helpers for the debug lock experiment: bounded config
 * reads, single staged fixture verification and atomic report writes.
 * Pure Java so JVM unit tests cover the same code.
 */
final class LockExperimentFiles {
    static final String DIR = "lock-experiment";
    static final String REQUEST = "request.properties";
    static final String ACTIVE = "active.properties";
    static final String STAGED = "staged";
    static final String REPORTS = "reports";

    private static final SecureRandom RANDOM = new SecureRandom();

    private LockExperimentFiles() {
    }

    static File dir(File filesDir) {
        return new File(filesDir, DIR);
    }

    /** Reads a regular, non-symlink file of at most {@code maxBytes}. */
    static String readSmallText(File file, int maxBytes) throws IOException {
        if (file == null || !file.isFile()) {
            throw new IOException("not_a_file");
        }
        Path path = file.toPath();
        if (Files.isSymbolicLink(path)) {
            throw new IOException("symlink");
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

    /**
     * Verifies the single staged fixture named by the config.
     *
     * @return {@code null} when valid, otherwise a short refusal code
     */
    static String verifyFixture(File filesDir, LockExperimentConfig config) {
        try {
            File stagedDir = new File(dir(filesDir), STAGED);
            Path stagedCanonical = stagedDir.getCanonicalFile().toPath();
            File fixture = new File(stagedDir, config.fixtureFile);
            Path fixtureCanonical = fixture.getCanonicalFile().toPath();
            if (!fixtureCanonical.startsWith(stagedCanonical)
                    || !stagedCanonical.equals(fixtureCanonical.getParent())) {
                return "fixture_path_invalid";
            }
            if (Files.isSymbolicLink(fixture.toPath())) {
                return "fixture_symlink";
            }
            if (!fixture.isFile()) {
                return "fixture_missing";
            }
            if (fixture.length() != config.fixtureBytes) {
                return "fixture_size_mismatch";
            }
            if (config.fixtureSha256 != null
                    && !config.fixtureSha256.equals(sha256Hex(fixture))) {
                return "fixture_sha256_mismatch";
            }
            return null;
        } catch (IOException | RuntimeException error) {
            return "fixture_unreadable";
        }
    }

    static String sha256Hex(File file) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException impossible) {
            throw new IOException("sha256_unavailable");
        }
        byte[] buffer = new byte[64 * 1024];
        try (InputStream in = new FileInputStream(file)) {
            int read;
            while ((read = in.read(buffer)) > 0) {
                digest.update(buffer, 0, read);
            }
        }
        byte[] hash = digest.digest();
        StringBuilder hex = new StringBuilder(hash.length * 2);
        for (byte value : hash) {
            hex.append(String.format(Locale.US, "%02x", value & 0xff));
        }
        return hex.toString();
    }

    /** Writes one JSON report atomically into {@code files/lock-experiment/reports}. */
    static File writeReport(File filesDir, String experiment, String json) throws IOException {
        File reports = new File(dir(filesDir), REPORTS);
        if (!reports.isDirectory() && !reports.mkdirs() && !reports.isDirectory()) {
            throw new IOException("reports_mkdir_failed");
        }
        String label = experiment != null && experiment.matches("E[1-5]") ? experiment : "refused";
        String name = String.format(Locale.US, "lock-%s-%s-%s.json", label, compactUtc(), randomHex(4));
        File target = new File(reports, name);
        File temp = new File(reports, name + ".tmp");
        try (FileOutputStream out = new FileOutputStream(temp)) {
            out.write(json.getBytes(StandardCharsets.UTF_8));
            out.flush();
            try {
                out.getFD().sync();
            } catch (IOException ignored) {
                // Best effort; rename below is still atomic on the same directory.
            }
        }
        if (!temp.renameTo(target)) {
            temp.delete();
            throw new IOException("report_rename_failed");
        }
        return target;
    }

    private static String compactUtc() {
        SimpleDateFormat format = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date());
    }

    private static String randomHex(int bytes) {
        byte[] data = new byte[bytes];
        RANDOM.nextBytes(data);
        StringBuilder hex = new StringBuilder(bytes * 2);
        for (byte value : data) {
            hex.append(String.format(Locale.US, "%02x", value & 0xff));
        }
        return hex.toString();
    }
}
