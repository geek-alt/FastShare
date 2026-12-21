package com.fastshare.app;

import android.content.ContentResolver;
import android.provider.DocumentsContract;
import android.provider.DocumentsContract.Document;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.StatFs;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/**
 * Copies one shared content URI into private, app-owned staging storage while
 * computing its size and SHA-256 digest.
 *
 * <p>The copy uses a fixed 64 KiB buffer, never runs on the UI thread, and is
 * bounded by both free private storage and {@link #MAX_PREPARE_BYTES}. Staged
 * directories live under {@code filesDir/share-staging} (not {@code cacheDir})
 * and are tracked so cleanup cannot race an in-use transfer. Orphaned
 * directories from a killed process are removed by {@link #cleanupStale}.
 */
final class LocalStager {
    private static final String ROOT_NAME = "share-staging";
    private static final int BUFFER_BYTES = 64 * 1024;
    private static final long PROGRESS_STEP_BYTES = 256L * 1024L;
    private static final long RESERVE_BYTES = 32L * 1024L * 1024L;
    static final long MAX_PREPARE_BYTES = 64L * 1024L * 1024L * 1024L;
    private static final int MAX_NAME_CHARS = 120;
    private static final int MAX_NAME_BYTES = 180;

    private static final Set<String> ACTIVE_DIRS = new HashSet<>();
    private static final Set<String> RESERVED_STEMS = new HashSet<>(Arrays.asList(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"));
    private static final String ALLOWED_PUNCTUATION = " .-_()+,=@#&[]{}'!~;";

    interface CancelCheck {
        boolean isCancelled();
    }

    /**
     * Receives actual copied-byte counts on the preparation thread. The
     * declared total is the provider's reported size, or a value &lt;= 0 when
     * the provider did not declare one (the copy is then indeterminate).
     * Callbacks are throttled to roughly every 256 KiB plus start and end, so
     * the polling UI reads cheap volatile fields instead of per-buffer work.
     */
    interface ProgressListener {
        void onProgress(long copiedBytes, long declaredTotalBytes);
    }

    /** A selection stores only names, sizes and document grants. The engine
     * reopens one document at a time for hashing and transfer. */
    static final class DocumentPlan implements NativeBridge.DocumentOpener {
        final ContentResolver resolver;
        final java.util.List<Uri> uris = new java.util.ArrayList<>();
        final java.util.List<String> paths = new java.util.ArrayList<>();
        final java.util.List<Long> sizes = new java.util.ArrayList<>();
        long total;

        DocumentPlan(ContentResolver resolver) { this.resolver = resolver; }

        void add(Uri uri, String path) throws IOException {
            if (path.getBytes(StandardCharsets.UTF_8).length > 1024 || path.split("/").length > 32)
                throw new IOException("Folder path too long");
            long size = queryMetadata(resolver, uri).size;
            if (size < 0) {
                try (android.os.ParcelFileDescriptor fd = resolver.openFileDescriptor(uri, "r")) {
                    if (fd == null || (size = fd.getStatSize()) < 0)
                        throw new IOException("Provider requires ZIP");
                }
            }
            total = Math.addExact(total, size);
            uris.add(uri);
            paths.add(path);
            sizes.add(size);
        }

        // JNI takes ownership of the detached descriptor, including on errors.
        public int detachReadFd(int index) throws IOException {
            try (android.os.ParcelFileDescriptor fd = resolver.openFileDescriptor(uris.get(index), "r")) {
                if (fd == null || fd.getStatSize() != sizes.get(index))
                    throw new IOException("File changed or unavailable");
                return fd.detachFd();
            }
        }

        String[] names() { return paths.toArray(new String[0]); }
    }

    static final class PreparedSource {
        final DocumentPlan documents;
        final File directory;
        final File file;
        final String displayName;
        final long size;
        final String sha256;
        final boolean fromShareSheet;

        PreparedSource(File directory, File file, String displayName, long size,
                       String sha256, boolean fromShareSheet) {
            documents = null;
            this.directory = directory;
            this.file = file;
            this.displayName = displayName;
            this.size = size;
            this.sha256 = sha256;
            this.fromShareSheet = fromShareSheet;
        }

        PreparedSource(DocumentPlan plan, String title, boolean shared) {
            directory = null;
            file = null;
            displayName = title;
            size = plan.total;
            sha256 = "Calculated per file before transfer";
            fromShareSheet = shared;
            documents = plan;
        }
    }

    static final class PreparationException extends Exception {
        PreparationException(String message) {
            super(message);
        }
    }

    static final class PreparationCancelledException extends Exception {
        PreparationCancelledException() {
            super("Preparation cancelled");
        }
    }

    static final class BundleSource {
        final java.util.List<Uri> files;
        final boolean zipRequested;
        private DocumentPlan documents;
        final Uri tree;
        final String text;
        final byte[] buffer = new byte[BUFFER_BYTES];
        int entries;
        long bytes;

        BundleSource(java.util.List<Uri> files, Uri tree, String text) {
            this(files, tree, text, false);
        }

        BundleSource(java.util.List<Uri> files, Uri tree, String text, boolean zipRequested) {
            this.zipRequested = zipRequested;
            this.files = files;
            this.tree = tree;
            this.text = text;
        }

        String name() {
            if (text != null) return "Note.txt";
            return tree != null ? "Folder.zip" : "Selection-" + files.size() + ".zip";
        }

        static String unique(Set<String> names, String raw) {
            String name = safeFileName(raw);
            String candidate = name;
            for (int i = 2; !names.add(candidate.toLowerCase(Locale.ROOT)); i++) {
                candidate = i + "-" + name;
            }
            return candidate;
        }

        PreparedSource list(ContentResolver resolver, CancelCheck cancel, boolean shared)
                throws PreparationException, PreparationCancelledException {
            documents = new DocumentPlan(resolver);
            try {
                String title;
                if (tree != null) {
                    String id = DocumentsContract.getTreeDocumentId(tree);
                    Uri root = DocumentsContract.buildDocumentUriUsingTree(tree, id);
                    title = safeFileName(queryMetadata(resolver, root).displayName);
                    folder(resolver, null, id, title + "/", 0, cancel);
                } else {
                    Set<String> names = new HashSet<>();
                    for (Uri uri : files) {
                        checkCancelled(cancel);
                        add(resolver, null, uri, unique(names, queryMetadata(resolver, uri).displayName), cancel);
                    }
                    title = documents.paths.size() + " selected files";
                }
                checkCancelled(cancel);
                if (documents.paths.isEmpty()) throw new PreparationException("No files found in this folder");
                if (tree != null) title += " · " + documents.paths.size() + " files";
                return new PreparedSource(documents, title, shared);
            } catch (IOException | RuntimeException error) {
                throw new PreparationException("Cannot read this selection directly. Try ZIP or choose a smaller folder.");
            }
        }

        void write(ContentResolver resolver, OutputStream out, CancelCheck cancel)
                throws IOException, PreparationCancelledException {
            if (text != null) {
                out.write(text.getBytes(StandardCharsets.UTF_8));
                return;
            }
            try (ZipOutputStream zip = new ZipOutputStream(new java.io.BufferedOutputStream(out, BUFFER_BYTES))) {
                zip.setLevel(0);
                if (tree != null) {
                    folder(resolver, zip, DocumentsContract.getTreeDocumentId(tree), "", 0, cancel);
                } else {
                    Set<String> names = new HashSet<>();
                    for (Uri uri : files) {
                        String path = unique(names, queryMetadata(resolver, uri).displayName);
                        add(resolver, zip, uri, path, cancel);
                    }
                }
                if (entries == 0) throw new IOException("Empty selection");
            }
        }

        private void folder(ContentResolver resolver, ZipOutputStream zip, String id, String prefix,
                            int depth, CancelCheck cancel) throws IOException, PreparationCancelledException {
            if (depth > 32) throw new IOException("Folder nesting limit");
            Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, id);
            try (Cursor rows = resolver.query(children, new String[]{Document.COLUMN_DOCUMENT_ID,
                    Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE}, null, null, null)) {
                if (rows == null || rows.getExtras().getBoolean(DocumentsContract.EXTRA_LOADING)
                        || rows.getExtras().containsKey(DocumentsContract.EXTRA_ERROR)) {
                    throw new IOException("Incomplete folder listing");
                }
                Set<String> siblings = new HashSet<>();
                while (rows.moveToNext()) {
                    checkCancelled(cancel);
                    String child = rows.getString(0);
                    String path = prefix + unique(siblings, rows.getString(1));
                    if (Document.MIME_TYPE_DIR.equals(rows.getString(2))) {
                        if (++entries > 10000) throw new IOException("Too many entries");
                        if (zip != null) {
                            zip.putNextEntry(new ZipEntry(path + "/"));
                            zip.closeEntry();
                        }
                        folder(resolver, zip, child, path + "/", depth + 1, cancel);
                    } else {
                        add(resolver, zip, DocumentsContract.buildDocumentUriUsingTree(tree, child), path, cancel);
                    }
                }
            }
        }

        private void add(ContentResolver resolver, ZipOutputStream zip, Uri uri, String path,
                         CancelCheck cancel) throws IOException, PreparationCancelledException {
            checkCancelled(cancel);
            if (++entries > 10000) throw new IOException("Too many entries");
            if (zip == null) {
                documents.add(uri, path);
                return;
            }
            zip.putNextEntry(new ZipEntry(path));
            try (InputStream in = resolver.openInputStream(uri)) {
                if (in == null) throw new IOException("Unavailable document");
                int n;
                while ((n = in.read(buffer)) != -1) {
                    checkCancelled(cancel);
                    bytes += n;
                    if (bytes > MAX_PREPARE_BYTES) throw new IOException("Selection too large");
                    zip.write(buffer, 0, n);
                }
            }
            zip.closeEntry();
        }
    }

    private LocalStager() {
    }

    /**
     * Stage {@code uri} privately. Must be called on a background thread.
     */
    static PreparedSource prepare(Context context, Uri uri, boolean fromShareSheet,
                                  CancelCheck cancel) throws PreparationException,
            PreparationCancelledException {
        return prepare(context, uri, fromShareSheet, cancel, null);
    }

    /**
     * Stage {@code uri} privately while reporting actual copied bytes to an
     * optional listener. Must be called on a background thread.
     */
    static PreparedSource prepare(Context context, Uri uri, boolean fromShareSheet,
                                  CancelCheck cancel, ProgressListener progress)
            throws PreparationException, PreparationCancelledException {
        return stage(context, uri, null, fromShareSheet, cancel, progress);
    }

    static PreparedSource stage(Context context, Uri uri, BundleSource bundle, boolean fromShareSheet,
                                CancelCheck cancel, ProgressListener progress)
            throws PreparationException, PreparationCancelledException {
        if (bundle == null && (uri == null || !"content".equalsIgnoreCase(uri.getScheme())
                || uri.getAuthority() == null || uri.getAuthority().isEmpty())) {
            throw new PreparationException("Only content:// file shares can be prepared");
        }
        checkCancelled(cancel);

        if (bundle != null && bundle.text == null && !bundle.zipRequested) {
            return bundle.list(context.getContentResolver(), cancel, fromShareSheet);
        }
        File root = new File(context.getFilesDir(), ROOT_NAME);
        if (!root.exists() && !root.mkdirs()) {
            throw new PreparationException("Could not create private staging storage");
        }
        if (!root.isDirectory()) {
            throw new PreparationException("Private staging storage is unavailable");
        }

        File jobDir = new File(root, "stage-" + UUID.randomUUID());
        register(jobDir);
        if (!jobDir.mkdirs()) {
            unregister(jobDir);
            throw new PreparationException("Could not create private staging storage");
        }

        try {
            ContentResolver resolver = context.getContentResolver();
            Metadata metadata = bundle == null ? queryMetadata(resolver, uri) : new Metadata(bundle.name(), -1);
            String safeName = safeFileName(metadata.displayName);
            checkCancelled(cancel);

            long available;
            try {
                available = new StatFs(root.getAbsolutePath()).getAvailableBytes();
            } catch (RuntimeException error) {
                throw new PreparationException("Could not check private staging storage");
            }
            long capacity = Math.min(MAX_PREPARE_BYTES, available - RESERVE_BYTES);
            if (capacity <= 0) {
                throw new PreparationException("Not enough private storage is available to prepare this file");
            }
            if (metadata.size > 0 && metadata.size > capacity) {
                throw new PreparationException("This file is larger than the available private staging space");
            }

            File target = new File(jobDir, safeName);
            String canonicalDir = jobDir.getCanonicalPath() + File.separator;
            if (!target.getCanonicalPath().startsWith(canonicalDir)) {
                throw new PreparationException("The shared file name was not safe to stage");
            }

            MessageDigest digest;
            try {
                digest = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException error) {
                throw new PreparationException("SHA-256 is unavailable on this device");
            }

            if (bundle != null) {
                try (OutputStream output = new OutputStream() {
                    final FileOutputStream file = new FileOutputStream(target);
                    long count;
                    @Override public void write(int value) throws IOException {
                        write(new byte[]{(byte) value}, 0, 1);
                    }
                    @Override public void write(byte[] bytes, int off, int len) throws IOException {
                        if (len > capacity - count) throw new IOException("Staging space exhausted");
                        file.write(bytes, off, len);
                        digest.update(bytes, off, len);
                        count += len;
                        notifyProgress(progress, count, -1);
                    }
                    @Override public void close() throws IOException { file.close(); }
                }) {
                    bundle.write(resolver, output, cancel);
                }
                checkCancelled(cancel);
                return new PreparedSource(jobDir, target, safeName, target.length(), hex(digest.digest()), fromShareSheet);
            }

            long written = 0;
            long lastReported = 0;
            long declaredTotal = metadata.size > 0 ? metadata.size : -1L;
            notifyProgress(progress, 0, declaredTotal);
            byte[] buffer = new byte[BUFFER_BYTES];
            try (InputStream input = resolver.openInputStream(uri);
                 OutputStream output = new FileOutputStream(target)) {
                if (input == null) {
                    throw new PreparationException("The shared file could not be opened");
                }
                while (true) {
                    checkCancelled(cancel);
                    int read = input.read(buffer);
                    if (read < 0) {
                        break;
                    }
                    if (read == 0) {
                        continue;
                    }
                    if (read > capacity - written) {
                        throw new PreparationException("This file is larger than the available private staging space");
                    }
                    output.write(buffer, 0, read);
                    digest.update(buffer, 0, read);
                    written += read;
                    if (written - lastReported >= PROGRESS_STEP_BYTES) {
                        lastReported = written;
                        notifyProgress(progress, written, declaredTotal);
                    }
                }
                checkCancelled(cancel);
                output.flush();
                notifyProgress(progress, written, declaredTotal);
            }

            checkCancelled(cancel);
            return new PreparedSource(jobDir, target, safeName, written, hex(digest.digest()),
                    fromShareSheet);
        } catch (PreparationCancelledException | PreparationException error) {
            deleteJob(jobDir);
            throw error;
        } catch (SecurityException error) {
            deleteJob(jobDir);
            throw new PreparationException("Read permission for the shared file was denied or expired");
        } catch (IOException error) {
            deleteJob(jobDir);
            throw new PreparationException("The shared file could not be copied; it may be unavailable or storage may be full");
        } catch (RuntimeException error) {
            deleteJob(jobDir);
            throw new PreparationException("The shared file could not be prepared");
        }
    }

    /** Delete a prepared source and its private staging directory. */
    static void delete(PreparedSource source) {
        if (source != null && source.directory != null) {
            deleteJob(source.directory);
        }
    }

    /** Delete a directory tree owned by the app (for example the harness outbox). */
    static void deleteTree(File target) {
        deleteRecursively(target);
    }

    /**
     * Remove staging directories left behind by an earlier process. Directories
     * still owned by this process are skipped, so this can run concurrently
     * with an active transfer or preparation.
     */
    static void cleanupStale(Context context) {
        File root = new File(context.getFilesDir(), ROOT_NAME);
        File[] children = root.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            String key = keyOf(child);
            boolean active;
            synchronized (ACTIVE_DIRS) {
                active = ACTIVE_DIRS.contains(key);
            }
            if (!active) {
                deleteRecursively(child);
            }
        }
    }

    private static void deleteJob(File jobDir) {
        unregister(jobDir);
        deleteRecursively(jobDir);
    }

    private static void notifyProgress(ProgressListener progress, long copied, long total) {
        if (progress == null) {
            return;
        }
        try {
            progress.onProgress(copied, total);
        } catch (RuntimeException ignored) {
            // Progress display must never break the copy itself.
        }
    }

    private static void checkCancelled(CancelCheck cancel) throws PreparationCancelledException {
        if (Thread.currentThread().isInterrupted() || (cancel != null && cancel.isCancelled())) {
            throw new PreparationCancelledException();
        }
    }

    private static final class Metadata {
        final String displayName;
        final long size;

        Metadata(String displayName, long size) {
            this.displayName = displayName;
            this.size = size;
        }
    }

    private static Metadata queryMetadata(ContentResolver resolver, Uri uri) {
        String name = null;
        long size = -1;
        try (Cursor cursor = resolver.query(uri,
                new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE},
                null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (nameIndex >= 0 && !cursor.isNull(nameIndex)) {
                    name = cursor.getString(nameIndex);
                }
                int sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE);
                if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) {
                    size = cursor.getLong(sizeIndex);
                }
            }
        } catch (RuntimeException ignored) {
            // The provider may reject projections or metadata queries while
            // still serving bytes. Fall back to the URI segment and actual size.
        }
        if (name == null || name.trim().isEmpty()) {
            name = uri.getLastPathSegment();
        }
        return new Metadata(name, size);
    }

    /**
     * Produce a safe single-component staging file name while keeping the
     * user's original name (including its extension) for the receiver.
     */
    static String safeFileName(String raw) {
        if (raw == null) {
            raw = "";
        }
        String normalized = Normalizer.normalize(raw, Normalizer.Form.NFC);
        StringBuilder cleaned = new StringBuilder(normalized.length());
        for (int i = 0; i < normalized.length(); ) {
            int cp = normalized.codePointAt(i);
            i += Character.charCount(cp);
            int type = Character.getType(cp);
            boolean mark = type == Character.NON_SPACING_MARK
                    || type == Character.COMBINING_SPACING_MARK
                    || type == Character.ENCLOSING_MARK;
            if (Character.isISOControl(cp)) {
                cleaned.append('_');
            } else if (Character.isLetterOrDigit(cp) || mark
                    || (cp < 128 && ALLOWED_PUNCTUATION.indexOf(cp) >= 0)) {
                cleaned.appendCodePoint(cp);
            } else {
                cleaned.append('_');
            }
        }
        String value = cleaned.toString().replaceAll("\\s+", " ").trim();
        while (value.endsWith(".")) {
            value = value.substring(0, value.length() - 1).trim();
        }
        if (value.isEmpty() || ".".equals(value) || "..".equals(value)) {
            value = "shared.bin";
        }

        String stem = value;
        int firstDot = stem.indexOf('.');
        if (firstDot >= 0) {
            stem = stem.substring(0, firstDot);
        }
        if (RESERVED_STEMS.contains(stem.trim().toUpperCase(Locale.ROOT))) {
            value = "_" + value;
        }

        int dot = value.lastIndexOf('.');
        String extension = "";
        String base = value;
        if (dot > 0 && value.length() - dot <= 16) {
            extension = value.substring(dot);
            base = value.substring(0, dot);
        }
        while (!base.isEmpty()
                && (base.length() + extension.length() > MAX_NAME_CHARS
                || utf8Length(base + extension) > MAX_NAME_BYTES)) {
            int remove = Character.charCount(base.codePointBefore(base.length()));
            base = base.substring(0, base.length() - remove);
        }
        base = base.trim();
        while (base.endsWith(".")) {
            base = base.substring(0, base.length() - 1).trim();
        }
        if (base.isEmpty()) {
            base = "shared";
        }
        String result = base + extension;
        if (".".equals(result) || "..".equals(result)) {
            return "shared.bin";
        }
        return result;
    }

    private static int utf8Length(String value) {
        return value.getBytes(StandardCharsets.UTF_8).length;
    }

    private static String hex(byte[] bytes) {
        char[] digits = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xff;
            out[i * 2] = digits[value >>> 4];
            out[i * 2 + 1] = digits[value & 0x0f];
        }
        return new String(out);
    }

    private static void register(File directory) {
        synchronized (ACTIVE_DIRS) {
            ACTIVE_DIRS.add(keyOf(directory));
        }
    }

    private static void unregister(File directory) {
        synchronized (ACTIVE_DIRS) {
            ACTIVE_DIRS.remove(keyOf(directory));
        }
    }

    private static String keyOf(File file) {
        try {
            return file.getCanonicalPath();
        } catch (IOException error) {
            return file.getAbsolutePath();
        }
    }

    private static void deleteRecursively(File target) {
        if (target == null || !target.exists()) {
            return;
        }
        if (target.isDirectory()) {
            File[] children = target.listFiles();
            if (children != null) {
                for (File child : children) {
                    deleteRecursively(child);
                }
            }
        }
        //noinspection ResultOfMethodCallIgnored
        target.delete();
    }
}
