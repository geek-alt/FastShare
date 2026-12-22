package com.fastshare.app;

import android.os.Build;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Debug-only persistent app-private USB mailbox helper for the direct lab.
 *
 * <p>This class is not a component and has no manifest entry. It is started
 * explicitly by the host through:
 *
 * <pre>
 * run-as com.fastshare.app.directlab sh -c 'CLASSPATH=&lt;lab base.apk&gt; \
 *     app_process /system/bin com.fastshare.app.DirectUsbMailbox radio|file'
 * </pre>
 *
 * <p>Safety model:
 * <ul>
 *   <li>the process must run as the non-root direct-lab application UID with
 *       real and effective UIDs equal to the owner of the private app data
 *       directory;</li>
 *   <li>the canonical current directory must be exactly the fixed
 *       com.fastshare.app.directlab data directory and must be an owner-only
 *       real directory (not a symlink);</li>
 *   <li>mode {@code radio} can only touch fixed request.json/status.json
 *       paths and mode {@code file} can only touch fixed
 *       file-request.json/file-status.json paths; no input supplies a path
 *       or a shell command;</li>
 *   <li>request replacement uses android.system.Os open/write/close plus an
 *       atomic rename of a fixed temp path; status reads are bounded,
 *       no-follow, regular-file reads;</li>
 *   <li>stdin framing is bounded: fixed command lines, bounded payload lines
 *       and bounded drain of overlong frames.</li>
 * </ul>
 *
 * <p>Protocol matches tools/direct_android_transport.py
 * {@code _PersistentAdbSession}: newline-delimited commands C/W/S/Q with
 * decimal ids, and 0x1e + newline terminated replies
 * {@code @<op> <id> <ok|err|missing>[ data]}. C returns
 * SystemClock.elapsedRealtime milliseconds.
 */
public final class DirectUsbMailbox {
    static final String MODE_RADIO = "radio";
    static final String MODE_FILE = "file";
    static final String PRIVATE_CWD = "/data/user/0/com.fastshare.app.directlab";
    static final String LEGACY_CWD = "/data/data/com.fastshare.app.directlab";
    static final String FILES_DIR = "files";
    static final String BRIDGE_DIR = "files/direct-bridge";
    static final String RADIO_REQUEST = "files/direct-bridge/request.json";
    static final String RADIO_REQUEST_TMP = "files/direct-bridge/request.json.tmp";
    static final String RADIO_STATUS = "files/direct-bridge/status.json";
    static final String FILE_REQUEST = "files/direct-bridge/file-request.json";
    static final String FILE_REQUEST_TMP = "files/direct-bridge/file-request.json.tmp";
    static final String FILE_STATUS = "files/direct-bridge/file-status.json";
    static final int MAX_COMMAND_BYTES = 64;
    static final int MAX_PAYLOAD_BYTES = 65536;
    static final int MAX_STATUS_BYTES = 65536;
    static final int MAX_DRAIN_BYTES = 1048576;
    static final int MAX_ID_DIGITS = 18;
    static final int FILE_MODE = 0600;
    static final int DIR_MODE = 0700;
    static final int RECORD_SEPARATOR = 0x1e;

    private DirectUsbMailbox() {
    }

    public static void main(String[] args) {
        int exitCode = 1;
        try {
            // O_CLOEXEC is only exposed by android.system.OsConstants on API 27+.
            // This helper requires atomic exclusive + close-on-exec opens, so
            // older devices are refused before any directory or file is touched.
            if (Build.VERSION.SDK_INT < 27) {
                System.exit(1);
                return;
            }
            if (args == null || args.length != 1) {
                System.exit(1);
                return;
            }
            String mode = args[0];
            final String requestPath;
            final String requestTmpPath;
            final String statusPath;
            if (MODE_RADIO.equals(mode)) {
                requestPath = RADIO_REQUEST;
                requestTmpPath = RADIO_REQUEST_TMP;
                statusPath = RADIO_STATUS;
            } else if (MODE_FILE.equals(mode)) {
                requestPath = FILE_REQUEST;
                requestTmpPath = FILE_REQUEST_TMP;
                statusPath = FILE_STATUS;
            } else {
                System.exit(1);
                return;
            }
            int uid = verifyIdentityAndCwd();
            ensurePrivateDirectories(uid);
            runLoop(
                    new BufferedInputStream(new FileInputStream(FileDescriptor.in), 8192),
                    new FileOutputStream(FileDescriptor.out),
                    requestPath, requestTmpPath, statusPath, uid);
            exitCode = 0;
        } catch (Throwable error) {
            exitCode = 1;
        }
        System.exit(exitCode);
    }

    private static int verifyIdentityAndCwd() throws Exception {
        int uid = Os.getuid();
        int euid = Os.geteuid();
        if (uid < 10000 || uid != euid) {
            throw new SecurityException("uid");
        }
        String cwd = new File(".").getCanonicalPath();
        if (!PRIVATE_CWD.equals(cwd) && !LEGACY_CWD.equals(cwd)) {
            throw new SecurityException("cwd");
        }
        StructStat stat = Os.lstat(cwd);
        if (!OsConstants.S_ISDIR(stat.st_mode)
                || stat.st_uid != uid
                || (stat.st_mode & 0077) != 0) {
            throw new SecurityException("private_cwd");
        }
        return uid;
    }

    private static void ensurePrivateDirectories(int uid) throws Exception {
        ensurePrivateDirectory(FILES_DIR, uid);
        ensurePrivateDirectory(BRIDGE_DIR, uid);
    }

    private static void ensurePrivateDirectory(String path, int uid) throws Exception {
        try {
            Os.mkdir(path, DIR_MODE);
        } catch (ErrnoException error) {
            if (error.errno != OsConstants.EEXIST) {
                throw error;
            }
        }
        verifyPrivateDirectory(path, uid);
    }

    private static void verifyPrivateDirectory(String path, int uid) throws Exception {
        StructStat stat = Os.lstat(path);
        // The framework files directory is normally 0771 with the app's own GID.
        // Its parent and our mailbox directory must both be private (0700).
        boolean appFiles = FILES_DIR.equals(path) && stat.st_gid == uid
                && (stat.st_mode & 0777) == 0771;
        if (!OsConstants.S_ISDIR(stat.st_mode)
                || stat.st_uid != uid
                || (!appFiles && (stat.st_mode & 0077) != 0)) {
            throw new SecurityException("dir");
        }
    }

    private static void verifyBridgeDirectory(int uid) throws Exception {
        verifyPrivateDirectory(FILES_DIR, uid);
        verifyPrivateDirectory(BRIDGE_DIR, uid);
    }

    private static void runLoop(InputStream in, OutputStream out,
            String requestPath, String requestTmpPath, String statusPath, int uid)
            throws IOException {
        LineReader reader = new LineReader(in);
        ByteArrayOutputStream line = new ByteArrayOutputStream(MAX_COMMAND_BYTES + 1);
        ByteArrayOutputStream payload = new ByteArrayOutputStream(256);
        byte[] statusBuffer = new byte[MAX_STATUS_BYTES + 1];
        while (true) {
            int result = reader.readLine(MAX_COMMAND_BYTES, line);
            if (result != LineReader.OK) {
                break;
            }
            byte[] raw = line.toByteArray();
            int length = raw.length;
            if (length > 0 && raw[length - 1] == '\r') {
                length--;
            }
            if (length < 3 || raw[0] == ' ' || raw[1] != ' ') {
                break;
            }
            char op = (char) (raw[0] & 0xff);
            int idStart = 2;
            int idLength = length - idStart;
            if (idLength < 1 || idLength > MAX_ID_DIGITS) {
                break;
            }
            boolean validId = true;
            for (int i = idStart; i < length; i++) {
                int c = raw[i] & 0xff;
                if (c < '0' || c > '9') {
                    validId = false;
                    break;
                }
            }
            if (!validId) {
                break;
            }
            String id = new String(raw, idStart, idLength, StandardCharsets.US_ASCII);
            if (op == 'Q') {
                break;
            }
            if (op == 'C') {
                try {
                    byte[] value = Long.toString(SystemClock.elapsedRealtime())
                            .getBytes(StandardCharsets.US_ASCII);
                    sendOk(out, 'C', id, value, 0, value.length);
                } catch (Throwable error) {
                    sendStatus(out, 'C', id, "err");
                }
                continue;
            }
            if (op == 'W') {
                int payloadResult = reader.readLine(MAX_PAYLOAD_BYTES, payload);
                if (payloadResult == LineReader.EOF || payloadResult == LineReader.FATAL) {
                    break;
                }
                if (payloadResult != LineReader.OK) {
                    sendStatus(out, 'W', id, "err");
                    continue;
                }
                boolean written = writeRequest(requestTmpPath, requestPath,
                        payload.toByteArray(), uid);
                sendStatus(out, 'W', id, written ? "ok" : "err");
                continue;
            }
            if (op == 'S') {
                readAndSendStatus(out, id, statusPath, uid, statusBuffer);
                continue;
            }
            sendStatus(out, 'E', id, "err");
        }
        out.flush();
    }

    /** Linux O_CLOEXEC via the API 27+ public constant; callers guard API < 27. */
    private static int closeOnExecFlag() {
        if (Build.VERSION.SDK_INT < 27) {
            throw new UnsupportedOperationException("O_CLOEXEC requires API 27");
        }
        return OsConstants.O_CLOEXEC;
    }

    private static boolean writeRequest(String tmpPath, String requestPath,
            byte[] payload, int uid) {
        if (Build.VERSION.SDK_INT < 27) {
            return false;
        }
        FileDescriptor fd = null;
        boolean written = false;
        try {
            verifyBridgeDirectory(uid);
            fd = Os.open(tmpPath,
                    OsConstants.O_WRONLY | OsConstants.O_CREAT | OsConstants.O_EXCL
                            | OsConstants.O_NOFOLLOW | closeOnExecFlag(),
                    FILE_MODE);
            StructStat stat = Os.fstat(fd);
            if (!OsConstants.S_ISREG(stat.st_mode)
                    || stat.st_uid != uid
                    || stat.st_nlink != 1) {
                throw new SecurityException("tmp");
            }
            Os.fchmod(fd, FILE_MODE);
            writeAll(fd, payload, payload.length);
            byte[] newline = {'\n'};
            writeAll(fd, newline, 1);
            written = true;
        } catch (Throwable error) {
            written = false;
        } finally {
            if (fd != null) {
                try {
                    Os.close(fd);
                } catch (ErrnoException ignored) {
                    written = false;
                }
            }
        }
        if (!written) {
            if (fd == null) return false;
            try {
                Os.remove(tmpPath);
            } catch (ErrnoException ignored) {
                // Best-effort cleanup of the fixed temp path.
            }
            return false;
        }
        try {
            Os.rename(tmpPath, requestPath);
            return true;
        } catch (ErrnoException error) {
            try {
                Os.remove(tmpPath);
            } catch (ErrnoException ignored) {
                // Best-effort cleanup of the fixed temp path.
            }
            return false;
        }
    }

    private static void writeAll(FileDescriptor fd, byte[] data, int length) throws Exception {
        int offset = 0;
        while (offset < length) {
            int count = Os.write(fd, data, offset, length - offset);
            if (count <= 0) {
                throw new IOException("short write");
            }
            offset += count;
        }
    }

    private static void readAndSendStatus(OutputStream out, String id, String statusPath,
            int uid, byte[] buffer) throws IOException {
        if (Build.VERSION.SDK_INT < 27) {
            sendStatus(out, 'S', id, "err");
            return;
        }
        try {
            verifyBridgeDirectory(uid);
        } catch (Throwable error) {
            sendStatus(out, 'S', id, "err");
            return;
        }
        FileDescriptor fd = null;
        try {
            fd = Os.open(statusPath,
                    OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW | closeOnExecFlag(), 0);
            StructStat stat = Os.fstat(fd);
            if (!OsConstants.S_ISREG(stat.st_mode)
                    || stat.st_uid != uid
                    || stat.st_nlink != 1
                    || stat.st_size < 0
                    || stat.st_size > MAX_STATUS_BYTES) {
                sendStatus(out, 'S', id, "err");
                return;
            }
            int total = 0;
            while (total < buffer.length) {
                int count = Os.read(fd, buffer, total, buffer.length - total);
                if (count <= 0) {
                    break;
                }
                total += count;
            }
            if (total > MAX_STATUS_BYTES) {
                sendStatus(out, 'S', id, "err");
                return;
            }
            for (int i = 0; i < total; i++) {
                if ((buffer[i] & 0xff) == RECORD_SEPARATOR) {
                    sendStatus(out, 'S', id, "err");
                    return;
                }
            }
            sendOk(out, 'S', id, buffer, 0, total);
        } catch (ErrnoException error) {
            if (error.errno == OsConstants.ENOENT) {
                sendStatus(out, 'S', id, "missing");
            } else {
                sendStatus(out, 'S', id, "err");
            }
        } catch (Throwable error) {
            sendStatus(out, 'S', id, "err");
        } finally {
            if (fd != null) {
                try {
                    Os.close(fd);
                } catch (ErrnoException ignored) {
                    // Best-effort close.
                }
            }
        }
    }

    private static void sendStatus(OutputStream out, char op, String id, String status)
            throws IOException {
        String header = "@" + op + " " + id + " " + status;
        out.write(header.getBytes(StandardCharsets.US_ASCII));
        out.write(RECORD_SEPARATOR);
        out.write('\n');
        out.flush();
    }

    private static void sendOk(OutputStream out, char op, String id,
            byte[] data, int offset, int length) throws IOException {
        String header = "@" + op + " " + id + " ok ";
        out.write(header.getBytes(StandardCharsets.US_ASCII));
        if (length > 0) {
            out.write(data, offset, length);
        }
        out.write(RECORD_SEPARATOR);
        out.write('\n');
        out.flush();
    }

    private static final class LineReader {
        static final int OK = 0;
        static final int EOF = 1;
        static final int TOO_LONG = 2;
        static final int FATAL = 3;

        private final InputStream in;
        private final byte[] buffer = new byte[8192];
        private int position = 0;
        private int limit = 0;

        LineReader(InputStream in) {
            this.in = in;
        }

        private int readByte() throws IOException {
            if (position >= limit) {
                limit = in.read(buffer, 0, buffer.length);
                position = 0;
                if (limit <= 0) {
                    return -1;
                }
            }
            return buffer[position++] & 0xff;
        }

        int readLine(int maxBytes, ByteArrayOutputStream out) throws IOException {
            out.reset();
            boolean tooLong = false;
            int drained = 0;
            while (true) {
                int value = readByte();
                if (value < 0) {
                    return EOF;
                }
                if (value == '\n') {
                    return tooLong ? TOO_LONG : OK;
                }
                if (!tooLong) {
                    if (out.size() < maxBytes) {
                        out.write(value);
                    } else {
                        tooLong = true;
                        drained = 0;
                    }
                } else {
                    drained++;
                    if (drained > MAX_DRAIN_BYTES) {
                        return FATAL;
                    }
                }
            }
        }
    }
}
