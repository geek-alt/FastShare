using System;
using System.IO;
using System.IO.Compression;
using System.Collections.Generic;
using System.Threading;

namespace FastShare.Windows
{
    // One ordinary FTX offer. No receiver-side extraction or special path handling.
    internal sealed class OutgoingBundle : IDisposable
    {
        private readonly string directory = Path.Combine(Path.GetTempPath(), "FastShare-" + Guid.NewGuid().ToString("N"));
        public string FilePath { get; private set; }
        private int entries;
        private long bytes;
        private readonly byte[] buffer = new byte[65536];

        public OutgoingBundle(string[] paths, string text, CancellationToken token)
        {
            Directory.CreateDirectory(directory);
            try
            {
                if (text != null)
                {
                    FilePath = Path.Combine(directory, "Note.txt");
                    File.WriteAllText(FilePath, text, new System.Text.UTF8Encoding(false));
                    return;
                }
                if (paths == null || paths.Length < 1 || paths.Length > 10000) throw new IOException();
                FilePath = Path.Combine(directory, paths.Length == 1 ? "Folder.zip" : "Selection-" + paths.Length + ".zip");
                using (var stream = new FileStream(FilePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (var archive = new ZipArchive(stream, ZipArchiveMode.Create))
                {
                    var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (string path in paths)
                    {
                        if (path.Length < 3 || path[1] != ':' || path[2] != '\\'
                            || path.IndexOf(':', 2) >= 0 || new DriveInfo(path.Substring(0, 3)).DriveType == DriveType.Network)
                            throw new IOException();
                        string full = Path.GetFullPath(path);
                        string name = Path.GetFileName(full);
                        if (String.IsNullOrEmpty(name)) throw new IOException();
                        string candidate = name;
                        for (int i = 2; !names.Add(candidate); i++) candidate = i + "-" + name;
                        Add(archive, full, candidate, 0, token);
                    }
                }
            }
            catch { Dispose(); throw; }
        }

        private void Add(ZipArchive archive, string path, string name, int depth, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            var attributes = File.GetAttributes(path);
            if (++entries > 10000 || depth > 32 || (attributes & FileAttributes.ReparsePoint) != 0
                || path.Equals(directory, StringComparison.OrdinalIgnoreCase)) throw new IOException();
            if ((attributes & FileAttributes.Directory) != 0)
            {
                archive.CreateEntry(name + "/");
                foreach (string child in Directory.EnumerateFileSystemEntries(path))
                    Add(archive, child, name + "/" + Path.GetFileName(child), depth + 1, token);
                return;
            }
            using (var input = File.OpenRead(path))
            using (var output = archive.CreateEntry(name, CompressionLevel.NoCompression).Open())
            {
                int n;
                while ((n = input.Read(buffer, 0, buffer.Length)) != 0)
                {
                    token.ThrowIfCancellationRequested();
                    bytes += n;
                    if (bytes > 64L * 1024 * 1024 * 1024) throw new IOException();
                    output.Write(buffer, 0, n);
                }
            }
        }

        public void Dispose()
        {
            try { if (FilePath != null) File.Delete(FilePath); Directory.Delete(directory); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
