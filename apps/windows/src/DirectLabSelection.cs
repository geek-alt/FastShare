using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace FastShare.Windows
{
    /// <summary>
    /// Portable ASCII basename rules for a locally selected Direct lab file. The same
    /// rules are used for the original name in IPC, the staged snapshot, the native
    /// start tokens and the verified private receipt.
    /// </summary>
    internal static class DirectLabSelectionName
    {
        internal const int MaxLength = 120;
        internal const int MaxNameHexLength = MaxLength * 2;

        internal static bool IsAsciiAlnum(char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        }

        internal static bool IsAllowed(char c)
        {
            return IsAsciiAlnum(c) || c == '.' || c == '_' || c == ' ' || c == '-';
        }

        internal static bool IsReservedDeviceStem(string stem)
        {
            if (string.IsNullOrEmpty(stem)) return false;
            string upper = stem.TrimEnd(' ').ToUpperInvariant();
            if (upper == "CON" || upper == "PRN" || upper == "AUX" || upper == "NUL") return true;
            if (upper.Length == 4 && upper[3] >= '1' && upper[3] <= '9'
                && (upper.StartsWith("COM", StringComparison.Ordinal) || upper.StartsWith("LPT", StringComparison.Ordinal)))
            {
                return true;
            }
            return false;
        }

        /// <summary>Full-match of ^[A-Za-z0-9][A-Za-z0-9._ -]{0,119}$ plus Windows and fixture exclusions.</summary>
        internal static bool TryValidate(string name, out string error)
        {
            error = null;
            if (string.IsNullOrEmpty(name) || name.Length > MaxLength) { error = "invalid_name_length"; return false; }
            if (!IsAsciiAlnum(name[0])) { error = "invalid_name"; return false; }
            for (int i = 1; i < name.Length; i++)
            {
                if (!IsAllowed(name[i])) { error = "invalid_name"; return false; }
            }
            char last = name[name.Length - 1];
            if (last == ' ' || last == '.') { error = "name_trailing_space_or_dot"; return false; }
            if (string.Equals(name, DirectLabGeneratedFile.FileName, StringComparison.OrdinalIgnoreCase))
            {
                error = "name_is_generated_fixture";
                return false;
            }
            int dot = name.IndexOf('.');
            string stem = dot >= 0 ? name.Substring(0, dot) : name;
            if (IsReservedDeviceStem(stem)) { error = "name_reserved_device"; return false; }
            return true;
        }

        internal static bool TryDecodeHexName(string nameHex, out string name, out string error)
        {
            name = null;
            error = null;
            if (!DirectLabText.TryHexDecodeUtf8(nameHex, MaxLength, out name, out error)) return false;
            return TryValidate(name, out error);
        }

        internal static string PortableZipNameFromFolder(string folderName)
        {
            StringBuilder builder = new StringBuilder();
            if (!string.IsNullOrEmpty(folderName))
            {
                for (int i = 0; i < folderName.Length && builder.Length < 100; i++)
                {
                    char c = folderName[i];
                    builder.Append(IsAllowed(c) ? c : '_');
                }
            }
            string stem = builder.ToString().Trim();
            while (stem.Length > 0 && !IsAsciiAlnum(stem[0])) stem = stem.Substring(1);
            stem = stem.TrimEnd(' ', '.');
            if (stem.Length > 100) stem = stem.Substring(0, 100).TrimEnd(' ', '.');
            string candidate = (stem.Length > 0 ? stem : "FastShare-folder") + ".zip";
            string error;
            if (!TryValidate(candidate, out error)) candidate = "FastShare-folder.zip";
            if (!TryValidate(candidate, out error)) candidate = "FastShare-selection.zip";
            return candidate;
        }
    }

    internal sealed class DirectLabLocalSelection
    {
        internal string Name;
        internal string NameHex;
        internal string Sha256;
        internal long Bytes;
        internal string SnapshotPath;
    }

    internal static class DirectLabSelectionPaths
    {
        internal const string SelectionFileName = "selection.json";
        internal const string StagingFolderName = "staging";

        internal static string SelectionFilePath(string appDataRoot)
        {
            return Path.Combine(DirectLabPaths.BridgeDirectory(appDataRoot), SelectionFileName);
        }

        internal static string StagingDirectory(string appDataRoot)
        {
            return Path.Combine(DirectLabPaths.BridgeDirectory(appDataRoot), StagingFolderName);
        }

        internal static string StagedSnapshotPath(string appDataRoot, string name)
        {
            string error;
            if (!DirectLabSelectionName.TryValidate(name, out error)) return null;
            return Path.Combine(StagingDirectory(appDataRoot), name);
        }

        internal static string SessionSendPath(string appDataRoot, string session, string name)
        {
            string directory, error;
            if (!DirectLabSelectionName.TryValidate(name, out error)) return null;
            if (!DirectLabPaths.TrySessionDirectory(appDataRoot, session, out directory, out error)) return null;
            return Path.Combine(directory, name);
        }

        internal static string SessionReceivedPath(string appDataRoot, string session, string name)
        {
            string directory, error;
            if (!DirectLabSelectionName.TryValidate(name, out error)) return null;
            if (!DirectLabPaths.TrySessionDirectory(appDataRoot, session, out directory, out error)) return null;
            return Path.Combine(directory, DirectLabGeneratedFile.ReceivedFolderName, name);
        }
    }

    /// <summary>
    /// Local staging, atomic selection.json publication, one-time consumption and
    /// verified private-receipt helpers for a single locally selected file.
    /// selection.json NEVER contains a path: only the exact four-key object
    /// {"version":1,"bytes":int,"name_hex":str,"sha256":str} without BOM.
    /// </summary>
    internal static class DirectLabSelectionStore
    {
        internal const long MaxBytes = DirectLabText.MaxFileBytes;
        internal const int MaxSelectionFileBytes = 1024;
        private const int MaxSelectionPaths = 4096;
        private const int MaxZipEntries = 4000;
        private const int MaxZipDepth = 16;
        private const int BufferSize = 65536;

        private static bool IsLowerHexChar(char c)
        {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        }

        internal static string CanonicalSelectionJson(long bytes, string nameHex, string sha256)
        {
            return "{\"version\":1,\"bytes\":" + bytes.ToString(CultureInfo.InvariantCulture)
                + ",\"name_hex\":\"" + nameHex + "\",\"sha256\":\"" + sha256 + "\"}";
        }

        // ------------------------- local user selection -------------------------

        internal static bool TryStage(string appDataRoot, string[] paths, out DirectLabLocalSelection selection, out string error)
        {
            selection = null;
            error = null;
            if (string.IsNullOrWhiteSpace(appDataRoot) || !Path.IsPathRooted(appDataRoot)) { error = "invalid_app_data_root"; return false; }
            if (paths == null || paths.Length == 0) { error = "no_selection"; return false; }
            if (paths.Length > MaxSelectionPaths) { error = "too_many_selection_paths"; return false; }

            string[] fullPaths = new string[paths.Length];
            for (int i = 0; i < paths.Length; i++)
            {
                string full, pathError;
                if (!TryNormalizeLocalSource(paths[i], out full, out pathError)) { error = pathError; return false; }
                fullPaths[i] = full;
            }

            string bridgeDir = DirectLabPaths.BridgeDirectory(appDataRoot);
            string stagingRoot = DirectLabSelectionPaths.StagingDirectory(appDataRoot);
            string tempDir = Path.Combine(bridgeDir, "staging.new-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(bridgeDir);
                Directory.CreateDirectory(tempDir);
                string stagedName;
                long written;
                string sha;
                bool ok;
                if (fullPaths.Length == 1 && File.Exists(fullPaths[0]))
                {
                    string baseName = Path.GetFileName(fullPaths[0]);
                    if (!DirectLabSelectionName.TryValidate(baseName, out error)) return false;
                    stagedName = baseName;
                    ok = TryCopySingleWithHash(fullPaths[0], Path.Combine(tempDir, stagedName), out written, out sha, out error);
                }
                else
                {
                    if (fullPaths.Length == 1)
                    {
                        string root = fullPaths[0].TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                        stagedName = DirectLabSelectionName.PortableZipNameFromFolder(Path.GetFileName(root));
                    }
                    else
                    {
                        stagedName = "FastShare-selection.zip";
                    }
                    ok = TryWriteBoundedZip(fullPaths, Path.Combine(tempDir, stagedName), out written, out sha, out error);
                }
                if (!ok) return false;
                if (written < 1) { error = "empty_selection"; return false; }
                if (!DirectLabText.ValidSize(written)) { error = "selection_too_large"; return false; }
                string stagedFile = Path.Combine(tempDir, stagedName);
                if (!TryVerifyFile(stagedFile, written, sha, out error)) { error = "selection_snapshot_invalid"; return false; }

                // Replace any older staged snapshot and unpublish the old selection first.
                TryDeleteFile(DirectLabSelectionPaths.SelectionFilePath(appDataRoot));
                DeleteDirectoryBestEffort(stagingRoot);
                Directory.Move(tempDir, stagingRoot);
                tempDir = null;

                string snapshot = Path.Combine(stagingRoot, stagedName);
                if (!TryVerifyFile(snapshot, written, sha, out error)) { error = "selection_snapshot_invalid"; DeleteDirectoryBestEffort(stagingRoot); return false; }
                selection = new DirectLabLocalSelection
                {
                    Name = stagedName,
                    NameHex = DirectLabText.HexEncodeUtf8(stagedName),
                    Sha256 = sha,
                    Bytes = written,
                    SnapshotPath = snapshot
                };
                return true;
            }
            catch (Exception)
            {
                error = "selection_stage_failed";
                return false;
            }
            finally
            {
                if (tempDir != null) DeleteDirectoryBestEffort(tempDir);
            }
        }

        private static bool TryNormalizeLocalSource(string path, out string full, out string error)
        {
            full = null;
            error = null;
            if (string.IsNullOrWhiteSpace(path)) { error = "invalid_source_path"; return false; }
            try
            {
                if (!Path.IsPathRooted(path)) { error = "invalid_source_path"; return false; }
                full = Path.GetFullPath(path);
                if (full.Length < 3 || full[1] != ':' || full[2] != '\\' || full.IndexOf(':', 2) >= 0)
                {
                    error = "invalid_source_path";
                    return false;
                }
                DriveInfo drive = new DriveInfo(full.Substring(0, 1));
                if (drive.DriveType != DriveType.Fixed && drive.DriveType != DriveType.Removable)
                {
                    error = "invalid_source_path";
                    return false;
                }
                FileAttributes attributes = File.GetAttributes(full);
                if ((attributes & FileAttributes.ReparsePoint) != 0) { error = "source_reparse_point"; return false; }
                if ((attributes & FileAttributes.Directory) != 0)
                {
                    if (!Directory.Exists(full)) { error = "source_missing"; return false; }
                }
                else if (!File.Exists(full))
                {
                    error = "source_missing";
                    return false;
                }
                return true;
            }
            catch (Exception)
            {
                error = "invalid_source_path";
                return false;
            }
        }

        internal static bool TryPublish(string appDataRoot, DirectLabLocalSelection selection, out string error)
        {
            error = null;
            if (selection == null) { error = "no_selection"; return false; }
            string name;
            if (!DirectLabSelectionName.TryDecodeHexName(selection.NameHex, out name, out error)) return false;
            if (!string.Equals(name, selection.Name, StringComparison.Ordinal)) { error = "selection_name_mismatch"; return false; }
            if (!DirectLabText.IsLowerHex(selection.Sha256, DirectLabText.Sha256HexLength)) { error = "invalid_sha256"; return false; }
            if (!DirectLabText.ValidSize(selection.Bytes)) { error = "invalid_bytes"; return false; }
            string expectedPath = DirectLabSelectionPaths.StagedSnapshotPath(appDataRoot, selection.Name);
            if (expectedPath == null || !string.Equals(Path.GetFullPath(expectedPath), Path.GetFullPath(selection.SnapshotPath ?? string.Empty), StringComparison.OrdinalIgnoreCase))
            {
                error = "selection_snapshot_invalid";
                return false;
            }
            if (!TryVerifyFile(selection.SnapshotPath, selection.Bytes, selection.Sha256, out error))
            {
                error = "selection_snapshot_invalid";
                return false;
            }
            string json = CanonicalSelectionJson(selection.Bytes, selection.NameHex, selection.Sha256);
            try
            {
                AtomicFile.WriteAllBytesAtomic(DirectLabSelectionPaths.SelectionFilePath(appDataRoot), new UTF8Encoding(false).GetBytes(json));
                return true;
            }
            catch (Exception)
            {
                error = "selection_publish_failed";
                return false;
            }
        }

        /// <summary>Deletes selection.json and the staged snapshot directory. Never creates folders.</summary>
        internal static void Invalidate(string appDataRoot)
        {
            if (string.IsNullOrWhiteSpace(appDataRoot) || !Path.IsPathRooted(appDataRoot)) return;
            try { TryDeleteFile(DirectLabSelectionPaths.SelectionFilePath(appDataRoot)); }
            catch (Exception) { }
            try { DeleteDirectoryBestEffort(DirectLabSelectionPaths.StagingDirectory(appDataRoot)); }
            catch (Exception) { }
            try
            {
                string bridgeDir = DirectLabPaths.BridgeDirectory(appDataRoot);
                if (Directory.Exists(bridgeDir))
                {
                    foreach (string leftover in Directory.GetDirectories(bridgeDir, "staging.new-*"))
                    {
                        try { Directory.Delete(leftover, true); } catch (Exception) { }
                    }
                }
            }
            catch (Exception) { }
        }

        internal static bool TryReadPublished(string appDataRoot, out DirectLabLocalSelection record, out string error)
        {
            record = null;
            error = null;
            if (string.IsNullOrWhiteSpace(appDataRoot) || !Path.IsPathRooted(appDataRoot)) { error = "selection_invalid"; return false; }
            string path = DirectLabSelectionPaths.SelectionFilePath(appDataRoot);
            byte[] data;
            try
            {
                if (!File.Exists(path)) { error = "selection_required"; return false; }
                FileInfo info = new FileInfo(path);
                if (info.Length <= 0 || info.Length > MaxSelectionFileBytes) { error = "selection_invalid"; return false; }
                data = File.ReadAllBytes(path);
            }
            catch (Exception)
            {
                error = "selection_unreadable";
                return false;
            }
            string text;
            try
            {
                for (int i = 0; i < data.Length; i++)
                {
                    if (data[i] < 0x20 || data[i] > 0x7E) { error = "selection_invalid"; return false; }
                }
                text = Encoding.ASCII.GetString(data);
            }
            catch (Exception)
            {
                error = "selection_invalid";
                return false;
            }
            // Exact canonical form only: no BOM, whitespace, extra keys, uppercase hex or leading zeros.
            const string prefix = "{\"version\":1,\"bytes\":";
            if (!text.StartsWith(prefix, StringComparison.Ordinal)) { error = "selection_invalid"; return false; }
            int pos = prefix.Length;
            int start = pos;
            while (pos < text.Length && text[pos] >= '0' && text[pos] <= '9') pos++;
            string bytesToken = text.Substring(start, pos - start);
            long bytesValue;
            if (!DirectLabText.TryParseDecimal(bytesToken, 1, DirectLabText.MaxFileBytes, out bytesValue) || !DirectLabText.ValidSize(bytesValue)) { error = "selection_invalid"; return false; }
            const string midName = ",\"name_hex\":\"";
            if (!MatchAt(text, ref pos, midName)) { error = "selection_invalid"; return false; }
            start = pos;
            while (pos < text.Length && IsLowerHexChar(text[pos])) pos++;
            string nameHex = text.Substring(start, pos - start);
            const string midSha = "\",\"sha256\":\"";
            if (!MatchAt(text, ref pos, midSha)) { error = "selection_invalid"; return false; }
            start = pos;
            while (pos < text.Length && IsLowerHexChar(text[pos])) pos++;
            string sha256 = text.Substring(start, pos - start);
            if (!MatchAt(text, ref pos, "\"}")) { error = "selection_invalid"; return false; }
            if (pos != text.Length) { error = "selection_invalid"; return false; }
            if (!DirectLabText.IsLowerHex(sha256, DirectLabText.Sha256HexLength)) { error = "selection_invalid"; return false; }
            string name;
            if (!DirectLabSelectionName.TryDecodeHexName(nameHex, out name, out error)) { error = "selection_invalid"; return false; }
            record = new DirectLabLocalSelection
            {
                Name = name,
                NameHex = nameHex,
                Sha256 = sha256,
                Bytes = bytesValue,
                SnapshotPath = DirectLabSelectionPaths.StagedSnapshotPath(appDataRoot, name)
            };
            return true;
        }

        private static bool MatchAt(string text, ref int pos, string token)
        {
            if (pos + token.Length > text.Length) return false;
            if (string.CompareOrdinal(text, pos, token, 0, token.Length) != 0) return false;
            pos += token.Length;
            return true;
        }

        /// <summary>
        /// Requires the locally published, hash-verified snapshot to match the IPC
        /// binding exactly, then consumes selection.json once so it cannot be reused.
        /// </summary>
        internal static bool TryConsumeForSend(string appDataRoot, string nameHex, string sha256, long bytes, out string snapshotPath, out string error)
        {
            snapshotPath = null;
            error = null;
            DirectLabLocalSelection published;
            if (!TryReadPublished(appDataRoot, out published, out error)) return false;
            if (published.Bytes != bytes || !string.Equals(published.NameHex, nameHex, StringComparison.Ordinal)
                || !string.Equals(published.Sha256, sha256, StringComparison.Ordinal))
            {
                error = "selection_mismatch";
                return false;
            }
            string staged = DirectLabSelectionPaths.StagedSnapshotPath(appDataRoot, published.Name);
            if (staged == null || !TryVerifyFile(staged, published.Bytes, published.Sha256, out error))
            {
                error = "selection_snapshot_invalid";
                return false;
            }
            string selectionPath = DirectLabSelectionPaths.SelectionFilePath(appDataRoot);
            try
            {
                File.Delete(selectionPath);
                if (File.Exists(selectionPath)) { error = "selection_consume_failed"; return false; }
            }
            catch (Exception)
            {
                error = "selection_consume_failed";
                return false;
            }
            snapshotPath = staged;
            return true;
        }

        internal static void DeleteStagedSnapshot(string appDataRoot, string stagedPath)
        {
            if (string.IsNullOrEmpty(stagedPath)) return;
            try
            {
                string stagingRoot = Path.GetFullPath(DirectLabSelectionPaths.StagingDirectory(appDataRoot));
                string full = Path.GetFullPath(stagedPath);
                string prefix = stagingRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
                if (!full.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return;
                if (File.Exists(full)) File.Delete(full);
                if (Directory.Exists(stagingRoot) && Directory.GetFileSystemEntries(stagingRoot).Length == 0)
                {
                    Directory.Delete(stagingRoot, false);
                }
            }
            catch (Exception) { }
        }

        // ------------------------- send artifact staging -------------------------

        internal static bool TryCreateSendArtifactFromSnapshot(string appDataRoot, string session, string originalName, long bytes,
            string sha256, string snapshotPath, out string path, out string sha256Out, out string error)
        {
            path = null;
            sha256Out = null;
            error = null;
            if (!DirectLabText.ValidSize(bytes)) { error = "invalid_bytes"; return false; }
            string nameError;
            if (!DirectLabSelectionName.TryValidate(originalName, out nameError)) { error = nameError; return false; }
            if (!DirectLabText.IsLowerHex(sha256, DirectLabText.Sha256HexLength)) { error = "invalid_sha256"; return false; }
            string target = DirectLabSelectionPaths.SessionSendPath(appDataRoot, session, originalName);
            if (target == null) { error = "invalid_path"; return false; }
            string directory = Path.GetDirectoryName(target);
            if (Directory.Exists(directory) || File.Exists(directory)) { error = "session_directory_exists"; return false; }
            // The staged snapshot must still match the approved hash before it is copied.
            string staged = snapshotPath;
            if (staged == null || !TryVerifyFile(staged, bytes, sha256, out error)) { error = "selection_snapshot_invalid"; return false; }
            bool created = false;
            try
            {
                Directory.CreateDirectory(directory);
                created = true;
                using (FileStream input = new FileStream(staged, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize, FileOptions.SequentialScan))
                using (FileStream output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None, BufferSize))
                using (SHA256 hasher = SHA256.Create())
                {
                    byte[] buffer = new byte[BufferSize];
                    long total = 0;
                    int read;
                    while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        total += read;
                        if (total > bytes) { error = "snapshot_size_mismatch"; break; }
                        output.Write(buffer, 0, read);
                        hasher.TransformBlock(buffer, 0, read, null, 0);
                    }
                    if (error == null && total != bytes) error = "snapshot_size_mismatch";
                    if (error == null)
                    {
                        hasher.TransformFinalBlock(new byte[0], 0, 0);
                        output.Flush(true);
                        string actual = DirectLabText.ToLowerHex(hasher.Hash);
                        if (!string.Equals(actual, sha256, StringComparison.Ordinal)) error = "snapshot_hash_mismatch";
                        else
                        {
                            sha256Out = actual;
                            path = target;
                        }
                    }
                }
                if (error == null && !TryVerifyFile(target, bytes, sha256, out error)) error = "snapshot_copy_mismatch";
                if (error != null)
                {
                    path = null;
                    sha256Out = null;
                    DeleteDirectoryBestEffort(directory);
                    return false;
                }
                return true;
            }
            catch (Exception)
            {
                path = null;
                sha256Out = null;
                if (created) DeleteDirectoryBestEffort(directory);
                error = "artifact_write_failed";
                return false;
            }
        }

        internal static bool TryVerifySendArtifact(string appDataRoot, string session, string originalName, long bytes, string expectedSha256, out string error)
        {
            error = null;
            string path = DirectLabSelectionPaths.SessionSendPath(appDataRoot, session, originalName);
            if (path == null || !File.Exists(path)) { error = "send_file_missing"; return false; }
            if (!TryVerifyFile(path, bytes, expectedSha256, out error)) { error = "send_" + (error ?? "verification_failed"); return false; }
            return true;
        }

        internal static bool TryVerifyReceivedArtifact(string appDataRoot, string session, string originalName, long bytes, string expectedSha256, out string error)
        {
            error = null;
            string directory, pathError;
            if (!DirectLabPaths.TrySessionDirectory(appDataRoot, session, out directory, out pathError)) { error = "received_directory_missing"; return false; }
            string received = Path.Combine(directory, DirectLabGeneratedFile.ReceivedFolderName);
            if (!Directory.Exists(received)) { error = "received_directory_missing"; return false; }
            string[] entries;
            try { entries = Directory.GetFileSystemEntries(received); }
            catch (Exception) { error = "received_unreadable"; return false; }
            if (entries.Length != 1) { error = "received_unexpected_entries"; return false; }
            string file = entries[0];
            if (!File.Exists(file) || !string.Equals(Path.GetFileName(file), originalName, StringComparison.Ordinal))
            {
                error = "received_unexpected_file";
                return false;
            }
            string nameError;
            if (!DirectLabSelectionName.TryValidate(originalName, out nameError)) { error = "received_unexpected_file"; return false; }
            if (!TryVerifyFile(file, bytes, expectedSha256, out error)) { error = "received_" + (error ?? "verification_failed"); return false; }
            return true;
        }

        // ------------------------- receiver Save As -------------------------

        internal static bool TryVerifyVerifiedReceipt(string privatePath, string originalName, long bytes, string sha256, out string error)
        {
            error = null;
            if (string.IsNullOrEmpty(privatePath) || !File.Exists(privatePath)) { error = "private_receipt_missing"; return false; }
            if (!string.Equals(Path.GetFileName(privatePath), originalName, StringComparison.Ordinal)) { error = "private_receipt_name_mismatch"; return false; }
            return TryVerifyFile(privatePath, bytes, sha256, out error);
        }

        internal static bool TrySaveVerifiedCopy(string privatePath, string destination, string originalName, long bytes, string sha256, out string error)
        {
            error = null;
            if (!TryVerifyVerifiedReceipt(privatePath, originalName, bytes, sha256, out error)) return false;
            if (string.IsNullOrWhiteSpace(destination) || !Path.IsPathRooted(destination)) { error = "invalid_destination"; return false; }
            string full;
            try { full = Path.GetFullPath(destination); }
            catch (Exception) { error = "invalid_destination"; return false; }
            string sourceFull = Path.GetFullPath(privatePath);
            if (string.Equals(full, sourceFull, StringComparison.OrdinalIgnoreCase)) { error = "destination_is_private_receipt"; return false; }
            string receivedDir = Path.GetDirectoryName(sourceFull);
            string receivedPrefix = receivedDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (full.StartsWith(receivedPrefix, StringComparison.OrdinalIgnoreCase)) { error = "destination_is_private_receipt"; return false; }
            try
            {
                if (Directory.Exists(full)) { error = "destination_is_directory"; return false; }
                string parent = Path.GetDirectoryName(full);
                if (string.IsNullOrEmpty(parent) || !Directory.Exists(parent)) { error = "destination_folder_missing"; return false; }
                File.Copy(sourceFull, full, true);
                if (!TryVerifyFile(full, bytes, sha256, out error))
                {
                    error = "saved_copy_mismatch";
                    try { File.Delete(full); } catch (Exception) { }
                    return false;
                }
                return true;
            }
            catch (Exception)
            {
                error = "save_failed";
                return false;
            }
        }

        // ------------------------- bounded ZIP snapshot -------------------------

        private sealed class ZipCounter
        {
            internal long RawBytes;
            internal int Entries;
            internal readonly HashSet<string> TopNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }

        private static bool TryWriteBoundedZip(string[] roots, string destPath, out long written, out string sha256, out string error)
        {
            written = 0;
            sha256 = null;
            error = null;
            bool created = false;
            try
            {
                ZipCounter counter = new ZipCounter();
                using (FileStream stream = new FileStream(destPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (ZipArchive archive = new ZipArchive(stream, ZipArchiveMode.Create))
                {
                    created = true;
                    foreach (string root in roots)
                    {
                        string trimmed = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                        string baseName = Path.GetFileName(trimmed);
                        if (string.IsNullOrEmpty(baseName)) { error = "invalid_source_path"; return false; }
                        string entryName = baseName;
                        for (int i = 2; !counter.TopNames.Add(entryName); i++) entryName = i.ToString(CultureInfo.InvariantCulture) + "-" + baseName;
                        if (!AddZipPath(archive, root, entryName, 0, counter, ref error)) return false;
                    }
                }
                FileInfo info = new FileInfo(destPath);
                if (info.Length < 1) { error = "empty_selection"; return false; }
                if (info.Length > MaxBytes) { error = "selection_too_large"; return false; }
                written = info.Length;
                sha256 = DirectLabGeneratedFile.ComputeFileSha256(destPath);
                // Verify the snapshot is a readable ZIP with the expected entry count.
                using (FileStream checkStream = new FileStream(destPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (ZipArchive check = new ZipArchive(checkStream, ZipArchiveMode.Read))
                {
                    if (check.Entries.Count != counter.Entries) { error = "zip_snapshot_invalid"; return false; }
                }
                return true;
            }
            catch (Exception)
            {
                error = "zip_stage_failed";
                if (created) { try { File.Delete(destPath); } catch (Exception) { } }
                return false;
            }
        }

        private static bool AddZipPath(ZipArchive archive, string path, string entryName, int depth, ZipCounter counter, ref string error)
        {
            if (depth > MaxZipDepth) { error = "selection_too_deep"; return false; }
            if (++counter.Entries > MaxZipEntries) { error = "selection_too_many_entries"; return false; }
            FileAttributes attributes;
            try { attributes = File.GetAttributes(path); }
            catch (Exception) { error = "source_unreadable"; return false; }
            if ((attributes & FileAttributes.ReparsePoint) != 0) { error = "source_reparse_point"; return false; }
            if ((attributes & FileAttributes.Directory) != 0)
            {
                archive.CreateEntry(entryName + "/");
                string[] children;
                try { children = Directory.GetFileSystemEntries(path); }
                catch (Exception) { error = "source_unreadable"; return false; }
                Array.Sort(children, StringComparer.OrdinalIgnoreCase);
                foreach (string child in children)
                {
                    if (!AddZipPath(archive, child, entryName + "/" + Path.GetFileName(child), depth + 1, counter, ref error)) return false;
                }
                return true;
            }
            try
            {
                using (FileStream input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize, FileOptions.SequentialScan))
                using (Stream output = archive.CreateEntry(entryName, CompressionLevel.Optimal).Open())
                {
                    byte[] buffer = new byte[BufferSize];
                    int read;
                    if (input.Length > MaxBytes - counter.RawBytes) { error = "selection_too_large"; return false; }
                    while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        counter.RawBytes += read;
                        if (counter.RawBytes > MaxBytes) { error = "selection_too_large"; return false; }
                        output.Write(buffer, 0, read);
                    }
                }
                return true;
            }
            catch (InvalidDataException)
            {
                error = "zip_stage_failed";
                return false;
            }
            catch (Exception)
            {
                error = "source_unreadable";
                return false;
            }
        }

        // ------------------------- hashing/copy helpers -------------------------

        private static bool TryCopySingleWithHash(string source, string destination, out long written, out string sha256, out string error)
        {
            written = 0;
            sha256 = null;
            error = null;
            try
            {
                using (FileStream input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize, FileOptions.SequentialScan))
                using (FileStream output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, BufferSize))
                using (SHA256 hasher = SHA256.Create())
                {
                    byte[] buffer = new byte[BufferSize];
                    if (input.Length > DirectLabText.MaxFileBytes)
                    { error = "selection_too_large"; return false; }
                    long total = 0;
                    int read;
                    while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        total += read;
                        if (total > DirectLabText.MaxFileBytes) { error = "selection_too_large"; return false; }
                        output.Write(buffer, 0, read);
                        hasher.TransformBlock(buffer, 0, read, null, 0);
                    }
                    if (total < 1) { error = "empty_selection"; return false; }
                    hasher.TransformFinalBlock(new byte[0], 0, 0);
                    output.Flush(true);
                    written = total;
                    sha256 = DirectLabText.ToLowerHex(hasher.Hash);
                }
                if (!TryVerifyFile(destination, written, sha256, out error)) { error = "selection_snapshot_invalid"; return false; }
                return true;
            }
            catch (Exception)
            {
                error = "selection_stage_failed";
                return false;
            }
        }

        internal static bool TryVerifyFile(string path, long bytes, string expectedSha256, out string error)
        {
            error = null;
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) { error = "missing"; return false; }
                FileInfo info = new FileInfo(path);
                if (info.Length != bytes) { error = "size_mismatch"; return false; }
                string actual = DirectLabGeneratedFile.ComputeFileSha256(path);
                if (!string.Equals(actual, expectedSha256, StringComparison.Ordinal)) { error = "hash_mismatch"; return false; }
                return true;
            }
            catch (Exception)
            {
                error = "unreadable";
                return false;
            }
        }

        private static void TryDeleteFile(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); }
            catch (Exception) { }
        }

        private static void DeleteDirectoryBestEffort(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !Directory.Exists(path)) return;
                Directory.Delete(path, true);
            }
            catch (Exception) { }
        }
    }
}
