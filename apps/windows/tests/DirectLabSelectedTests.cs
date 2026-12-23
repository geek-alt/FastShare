using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace FastShare.Windows.Tests
{
    internal static class DirectLabSelectedTests
    {
        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle file,
            uint code, IntPtr input, uint inputSize, IntPtr output, uint outputSize, out uint returned, IntPtr overlapped);

        private static void CreateOversizeSparseFile(string path)
        {
            using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write))
            {
                uint returned;
                Check.True(DeviceIoControl(file.SafeFileHandle, 0x900c4, IntPtr.Zero, 0, IntPtr.Zero, 0,
                    out returned, IntPtr.Zero), "FSCTL_SET_SPARSE before testing 100 GB boundary");
                file.SetLength(DirectLabText.MaxFileBytes + 1);
            }
        }

        private const string Session = "0123456789abcdef0123456789abcdef";
        private const string Session2 = "fedcba9876543210fedcba9876543210";
        private const string PinA = "1111111111111111111111111111111111111111111111111111111111111111";
        private const string PinB = "2222222222222222222222222222222222222222222222222222222222222222";
        private const string LocalIp = "192.168.49.10";
        private const string PeerIp = "192.168.49.1";
        private const string OfferNameHex = "6469726563742d746573742e62696e"; // "direct-test.bin"
        private static Application _application;

        public static void Register(TestSuite suite)
        {
            suite.Add("Direct lab selected protocol: two extra keys both-or-neither, portable names, reserved/fixture names and immutability fields", SelectedRequestParserAndNames);
            suite.Add("Direct lab selected protocol: native start appends exactly NAME_HEX SHA256 and generated start is unchanged", SelectedCommandBuilder);
            suite.Add("Direct lab selected files: private snapshot, exact selection.json (no BOM/paths), atomic publish, one-time consume and invalidate", SelectedSelectionStoreStagingAndPublish);
            suite.Add("Direct lab selected files: bounded folder/multi-file ZIP snapshots, portable zip names, size and entry caps", SelectedZipAndBounds);
            suite.Add("Direct lab bridge selected send: local matching selection required, consumed once, snapshot artifact, final start tokens and verified done", BridgeSelectedSendFlow);
            suite.Add("Direct lab bridge selected send: missing/mismatched/tampered local selection fails closed; deny and disarm clean staging", BridgeSelectedSendRequiresLocalSelection);
            suite.Add("Direct lab bridge selected mode: no downgrade to fixture, binding immutable across renew/cancel/close, generated mode stays independent", BridgeSelectedNoDowngrade);
            suite.Add("Direct lab bridge selected binding: role, size, port, local/peer address, name and SHA stay bound through renew, cancel and close", BridgeSelectedBindingBoundAllFields);
            suite.Add("Direct lab bridge selected receive: exact offer name/size, explicit accept, private receipt verification and explicit Save As copy", BridgeSelectedReceiveFlow);
            suite.Add("Direct lab bridge selected receive: done hash/size, received name and extra-entry mismatches fail closed", BridgeSelectedReceiveMismatches);
            suite.Add("WPF Direct lab selected send: local file picker before arming, real name/size/hash, progress and Cancel", UiSelectedSendFlow);
            suite.Add("WPF Direct lab selected receive: real offer details, verified private receipt and explicit Save As", UiSelectedReceiveAndSaveAs);
            suite.Add("WPF Direct lab selection: startup/close invalidation, clear, folder ZIP picker and rejected selections", UiSelectionClearRestartFolderAndFailures);
        }

        // ============================ protocol and names ============================

        private static void SelectedRequestParserAndNames()
        {
            long now = DirectLabClock.NowMs();
            byte[] payload = Payload(4096, 7);
            string sha = Sha(payload);
            string name = "Quarterly report - final v2.pdf";
            string valid = BuildSelectedRequest(Session, 1, "open", true, name, sha, 4096, 0, 0, now);
            DirectLabRequest request;
            string error;
            Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(valid), now, out request, out error), "selected open parses: " + error);
            Check.True(request.Selected, "selected flag");
            Check.Equal(name, request.OriginalName, "original name decoded");
            Check.Equal(Hex(name), request.NameHex, "name hex");
            Check.Equal(sha, request.Sha256, "sha256");
            Check.Equal(4096, request.Bytes, "bytes");

            string generated = BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 4096, 0, 0, now, 0);
            Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(generated), now, out request, out error), "generated open parses: " + error);
            Check.False(request.Selected, "generated not selected");
            Check.Equal(null, request.NameHex, "generated name hex null");
            Check.Equal(null, request.Sha256, "generated sha null");

            // Both or neither on every operation that can carry the binding.
            foreach (string op in new string[] { "open", "start", "renew", "cancel", "close" })
            {
                string baseline = op == "open"
                    ? valid
                    : (op == "start"
                        ? BuildSelectedRequest(Session, 2, op, true, name, sha, 4096, 1, 1, now, 0, PinB)
                        : BuildSelectedRequest(Session, 2, op, true, name, sha, 4096, 1, 1, now, 0));
                string onlyName = RemoveKey(baseline, "sha256");
                string onlySha = RemoveKey(baseline, "name_hex");
                Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(onlyName), now, out request, out error), "name_hex alone rejected: " + op);
                Check.Equal("incomplete_selection_binding", error, "name_hex alone error: " + op);
                Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(onlySha), now, out request, out error), "sha256 alone rejected: " + op);
                Check.Equal("incomplete_selection_binding", error, "sha256 alone error: " + op);
            }
            string withExtra = valid.Substring(0, valid.Length - 1) + ",\"path\":\"tmp\"}";
            Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(withExtra), now, out request, out error), "extra key alongside selection keys rejected");
            Check.Equal("unexpected_key", error, "extra key error");

            string[] badShas = new string[] { "", sha.Substring(1), sha + "0", sha.ToUpperInvariant(), new string('g', 64), " " + sha.Substring(1) };
            foreach (string bad in badShas)
            {
                string json = BuildSelectedRequest(Session, 1, "open", true, name, bad, 4096, 0, 0, now);
                Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(json), now, out request, out error), "bad sha accepted: " + bad);
            }

            string[] badNames = new string[]
            {
                " leading.txt", ".dot", "-dash", "_under", "sp ace?", "rep$ort.txt", "sub/dir.txt", "sub\\dir.txt", "C:name.txt",
                "trail ", "trail.", "caf\u00e9.txt", new string('a', 121), "C:\\temp.txt",
                "CON", "con.txt", "Con .txt", "PRN.log", "AUX", "NUL.bin", "COM1", "com9.txt", "COM1 .log", "LPT1", "lpt9.dat", "LPT9 .x",
                "direct-test.bin", "DIRECT-TEST.BIN", "Direct-Test.Bin", "", "a\0b"
            };
            foreach (string badName in badNames)
            {
                string json = BuildSelectedRequest(Session, 1, "open", true, badName, sha, 4096, 0, 0, now);
                Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(json), now, out request, out error), "bad name accepted: " + badName);
            }
            string[] badHexes = new string[] { Hex(name).ToUpperInvariant(), "zz", "abc", "0", Hex("bad/name"), Hex("trail."), Hex(name) + "00", "" };
            foreach (string badHex in badHexes)
            {
                string json = valid.Replace("\"name_hex\":\"" + Hex(name) + "\"", "\"name_hex\":\"" + badHex + "\"");
                Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(json), now, out request, out error), "bad name_hex accepted: " + badHex);
            }

            string maxName = "A" + new string('b', 116) + "9.z";
            Check.Equal(120, maxName.Length, "boundary name length");
            string[] goodNames = new string[] { "a", "1", "a.b", "file name - v1_2.tar.gz", "COM10.txt", "CONSOLE.txt", "nul_file.txt", "LPT10.txt", "a..b", maxName, "two  spaces.txt" };
            foreach (string goodName in goodNames)
            {
                Check.True(DirectLabSelectionName.TryValidate(goodName, out error), "valid name rejected: " + goodName + " " + error);
                string json = BuildSelectedRequest(Session, 1, "open", true, goodName, sha, 4096, 0, 0, now);
                Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(json), now, out request, out error), "valid selected request rejected: " + goodName + " " + error);
                Check.Equal(goodName, request.OriginalName, "name round trip: " + goodName);
                Check.Equal(Hex(goodName), request.NameHex, "name hex round trip: " + goodName);
            }
            Check.False(DirectLabSelectionName.TryValidate(maxName + "x", out error), "overlong name rejected");

            // Same ledger cap in selected mode.
            Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(BuildSelectedRequest(Session, 1, "open", true, name, sha, 0, 0, 0, now)), now, out request, out error), "selected size 0 rejected");
            Check.False(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(BuildSelectedRequest(Session, 1, "open", true, name, sha, 100000000001L, 0, 0, now)), now, out request, out error), "selected over cap rejected");
            foreach (bool send in new[] { true, false })
            {
                string movie = BuildSelectedRequest(Session, 1, "open", send, name, sha, 100000000000L, 0, 0, now);
                Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(movie), now, out request, out error), "large selected file");
                Check.Equal(100000000000L, request.Bytes, "100 GB preserves all digits");
            }
            string boundary = BuildSelectedRequest(Session, 1, "open", true, name, sha, 10000000, 0, 0, now);
            Check.True(DirectLabRequestParser.TryParse(Encoding.ASCII.GetBytes(boundary), now, out request, out error), "selected at cap accepted: " + error);
        }

        private static void SelectedCommandBuilder()
        {
            string name = "Quarterly report.txt";
            string nameHex = Hex(name);
            string sha = Sha(Payload(1234, 3));
            string path = Path.GetFullPath("C:\\Users\\Lab\\AppData\\FastShare\\direct-files\\" + Session + "\\" + name);
            string command, error;
            Check.True(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 1234, path, 5, 7, 123, "11111", nameHex, sha, out command, out error), "selected send start builds: " + error);
            string expected = "start " + Session + " send " + LocalIp + " " + PeerIp + " 9440 " + PinB + " 1234 " + DirectLabText.HexEncodeUtf8(path) + " 5 7 123 11111 " + nameHex + " " + sha;
            Check.Equal(expected, command, "selected start appends exactly NAME_HEX SHA256");
            Check.Equal(15, command.Split(' ').Length, "selected start token count");

            string receivePath = Path.GetFullPath("C:\\Data\\received");
            Check.True(DirectLabCommands.TryStart(Session, false, LocalIp, PeerIp, 9440, PinB, 1234, receivePath, 1, 2, 0, "11111", nameHex, sha, out command, out error), "selected receive start builds: " + error);
            string receiveExpected = "start " + Session + " receive " + LocalIp + " " + PeerIp + " 9440 " + PinB + " 1234 " + DirectLabText.HexEncodeUtf8(receivePath) + " 1 2 0 11111 " + nameHex + " " + sha;
            Check.Equal(receiveExpected, command, "selected receive start grammar");

            Check.True(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 4096, "C:\\x\\direct-test.bin", 5, 7, 123, "11111", out command, out error), "generated start builds");
            Check.Equal(13, command.Split(' ').Length, "generated start keeps its old token count");
            Check.Equal("start " + Session + " send " + LocalIp + " " + PeerIp + " 9440 " + PinB + " 4096 " + DirectLabText.HexEncodeUtf8(Path.GetFullPath("C:\\x\\direct-test.bin")) + " 5 7 123 11111", command, "generated start unchanged");
            Check.True(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 4096, "C:\\x\\direct-test.bin", 5, 7, 123, "11111", null, null, out command, out error), "explicit generated start builds");
            Check.Equal(13, command.Split(' ').Length, "explicit generated start has no selection tokens");

            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 1234, path, 5, 7, 123, "11111", nameHex, null, out command, out error), "name without sha rejected");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 1234, path, 5, 7, 123, "11111", null, sha, out command, out error), "sha without name rejected");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 1234, path, 5, 7, 123, "11111", Hex("direct-test.bin"), sha, out command, out error), "fixture name rejected in selected start");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 1234, path, 5, 7, 123, "11111", Hex("CON.txt"), sha, out command, out error), "reserved name rejected in selected start");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 1234, path, 5, 7, 123, "11111", nameHex.ToUpperInvariant(), sha, out command, out error), "uppercase name hex rejected");
            Check.False(DirectLabCommands.TryStart(Session, true, LocalIp, PeerIp, 9440, PinB, 1234, path, 5, 7, 123, "11111", nameHex, sha.ToUpperInvariant(), out command, out error), "uppercase sha rejected");
        }

        // ============================ local staging / selection.json ============================

        private static void SelectedSelectionStoreStagingAndPublish()
        {
            using (TempDir temp = new TempDir("direct-selected-stage"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                string sourceDir = Path.Combine(temp.Path, "source files");
                string name = "Quarterly report - final v2.pdf";
                byte[] payload = Payload(4321, 11);
                string sha = Sha(payload);
                DirectLabLocalSelection selection = StageAndPublish(paths, sourceDir, name, payload);
                Check.Equal(name, selection.Name, "staged original basename");
                Check.Equal(name, Path.GetFileName(selection.SnapshotPath), "snapshot keeps original basename");
                Check.Equal(sha, selection.Sha256, "selection sha");
                Check.Equal(4321, selection.Bytes, "selection bytes");
                Check.True(File.Exists(selection.SnapshotPath), "snapshot exists");
                Check.True(selection.SnapshotPath.StartsWith(DirectLabSelectionPaths.StagingDirectory(paths.AppDataRoot), StringComparison.OrdinalIgnoreCase), "snapshot under private staging");
                Check.True(File.ReadAllBytes(selection.SnapshotPath).SequenceEqual(payload), "snapshot content identical");

                string selectionFile = Path.Combine(paths.AppDataRoot, "direct-bridge", "selection.json");
                Check.Equal(selectionFile, DirectLabSelectionPaths.SelectionFilePath(paths.AppDataRoot), "selection.json fixed bridge path");
                string expectedJson = "{\"version\":1,\"bytes\":4321,\"name_hex\":\"" + Hex(name) + "\",\"sha256\":\"" + sha + "\"}";
                Check.Equal(expectedJson, DirectLabSelectionStore.CanonicalSelectionJson(4321, Hex(name), sha), "canonical JSON");
                byte[] raw = File.ReadAllBytes(selectionFile);
                Check.Equal(0x7B, (int)raw[0], "selection.json starts with { (no BOM)");
                Check.Equal(expectedJson, Encoding.ASCII.GetString(raw), "selection.json exact bytes");
                string text = Encoding.UTF8.GetString(raw);
                Check.False(raw.Any(delegate(byte b) { return b > 0x7E; }), "selection.json is ASCII");
                Check.NotContains("source files", text, "no source directory in selection.json");
                Check.NotContains("\\", text, "no backslash paths in selection.json");
                Check.NotContains("C:", text, "no drive path in selection.json");
                Check.NotContains("\"path\"", text, "no path key in selection.json");

                string[] badFiles = new string[]
                {
                    "\uFEFF" + expectedJson,
                    expectedJson.Replace("4321", "04321"),
                    expectedJson.Replace("\"version\":1", "\"version\":2"),
                    expectedJson.Replace(",\"sha256\"", ",\"extra\":1,\"sha256\""),
                    expectedJson + " ",
                    expectedJson.ToUpperInvariant(),
                    expectedJson + "{}"
                };
                foreach (string bad in badFiles)
                {
                    File.WriteAllBytes(selectionFile, Encoding.UTF8.GetBytes(bad));
                    DirectLabLocalSelection parsed;
                    string parseError;
                    Check.False(DirectLabSelectionStore.TryReadPublished(paths.AppDataRoot, out parsed, out parseError), "non-canonical selection accepted: " + bad.Substring(0, Math.Min(60, bad.Length)));
                }
                string pubError;
                Check.True(DirectLabSelectionStore.TryPublish(paths.AppDataRoot, selection, out pubError), "republish: " + pubError);

                string snapPath;
                string error;
                Check.False(DirectLabSelectionStore.TryConsumeForSend(paths.AppDataRoot, Hex(name), Sha(Payload(4321, 12)), 4321, out snapPath, out error), "wrong sha consume rejected");
                Check.Equal("selection_mismatch", error, "wrong sha mismatch code");
                Check.False(DirectLabSelectionStore.TryConsumeForSend(paths.AppDataRoot, Hex("other.txt"), sha, 4321, out snapPath, out error), "wrong name consume rejected");
                Check.Equal("selection_mismatch", error, "wrong name mismatch code");
                Check.False(DirectLabSelectionStore.TryConsumeForSend(paths.AppDataRoot, Hex(name), sha, 4320, out snapPath, out error), "wrong size consume rejected");
                Check.Equal("selection_mismatch", error, "wrong size mismatch code");
                Check.True(File.Exists(selectionFile), "mismatch leaves selection.json intact");

                byte[] tampered = (byte[])payload.Clone();
                tampered[0] ^= 0xFF;
                File.WriteAllBytes(selection.SnapshotPath, tampered);
                Check.False(DirectLabSelectionStore.TryConsumeForSend(paths.AppDataRoot, Hex(name), sha, 4321, out snapPath, out error), "tampered snapshot rejected");
                Check.Equal("selection_snapshot_invalid", error, "tampered snapshot code");
                Check.True(File.Exists(selectionFile), "tampered snapshot leaves selection.json intact");
                File.WriteAllBytes(selection.SnapshotPath, payload);

                Check.True(DirectLabSelectionStore.TryConsumeForSend(paths.AppDataRoot, Hex(name), sha, 4321, out snapPath, out error), "matching consume succeeds: " + error);
                Check.Equal(selection.SnapshotPath, snapPath, "consume returns staged snapshot");
                Check.False(File.Exists(selectionFile), "selection.json removed on consume");
                Check.False(DirectLabSelectionStore.TryConsumeForSend(paths.AppDataRoot, Hex(name), sha, 4321, out snapPath, out error), "second consume rejected");
                Check.Equal("selection_required", error, "second consume code");
                Check.True(File.Exists(selection.SnapshotPath), "snapshot remains until session owns cleanup");
                DirectLabSelectionStore.DeleteStagedSnapshot(paths.AppDataRoot, selection.SnapshotPath);
                Check.False(File.Exists(selection.SnapshotPath), "snapshot deleted");
                Check.False(Directory.Exists(DirectLabSelectionPaths.StagingDirectory(paths.AppDataRoot)), "empty staging dir removed");

                DirectLabLocalSelection second = StageAndPublish(paths, sourceDir, "notes.txt", Payload(10, 1));
                Check.True(File.Exists(selectionFile), "second selection published");
                DirectLabSelectionStore.Invalidate(paths.AppDataRoot);
                Check.False(File.Exists(selectionFile), "invalidate removes selection.json");
                Check.False(File.Exists(second.SnapshotPath), "invalidate removes snapshot");
                Check.False(Directory.Exists(DirectLabSelectionPaths.StagingDirectory(paths.AppDataRoot)), "invalidate removes staging dir");

                string absentRoot = Path.Combine(temp.Path, "AbsentLocalAppData");
                DirectLabSelectionStore.Invalidate(absentRoot);
                Check.False(Directory.Exists(absentRoot), "invalidate on an absent tree creates nothing");

                DirectLabLocalSelection rejected;
                string rejectError;
                string rejectedSource = Path.Combine(sourceDir, "direct-test.bin");
                File.WriteAllBytes(rejectedSource, Payload(16, 2));
                Check.False(DirectLabSelectionStore.TryStage(paths.AppDataRoot, new string[] { rejectedSource }, out rejected, out rejectError), "fixture name cannot be selected");
                Check.Equal("name_is_generated_fixture", rejectError, "fixture rejection code");
                Check.False(File.Exists(selectionFile), "fixture rejection publishes nothing");
                string emptySource = Path.Combine(sourceDir, "empty.txt");
                File.WriteAllBytes(emptySource, new byte[0]);
                Check.False(DirectLabSelectionStore.TryStage(paths.AppDataRoot, new string[] { emptySource }, out rejected, out rejectError), "empty file rejected");
                Check.Equal("empty_selection", rejectError, "empty rejection code");
                string bigSource = Path.Combine(sourceDir, "too big.txt");
                CreateOversizeSparseFile(bigSource);
                Check.False(DirectLabSelectionStore.TryStage(paths.AppDataRoot, new string[] { bigSource }, out rejected, out rejectError), "over-cap file rejected");
                Check.Equal("selection_too_large", rejectError, "over-cap rejection code");
                Check.False(File.Exists(selectionFile), "over-cap publishes nothing");
                Check.False(DirectLabSelectionStore.TryStage(paths.AppDataRoot, new string[] { "relative.txt" }, out rejected, out rejectError), "relative source rejected");
                Check.False(DirectLabSelectionStore.TryStage(paths.AppDataRoot, new string[] { @"\\server\share\file.txt" }, out rejected, out rejectError), "unc source rejected");
                if (Directory.Exists(DirectLabPaths.BridgeDirectory(paths.AppDataRoot)))
                    Check.Equal(0, Directory.GetDirectories(DirectLabPaths.BridgeDirectory(paths.AppDataRoot), "staging.new-*").Length, "no temp staging leftovers");
            }
        }

        private static void SelectedZipAndBounds()
        {
            Check.Equal("my photos_.zip", DirectLabSelectionName.PortableZipNameFromFolder("my photos!"), "folder name sanitized");
            Check.Equal("FastShare-folder.zip", DirectLabSelectionName.PortableZipNameFromFolder("CON"), "reserved folder falls back");
            Check.Equal("FastShare-folder.zip", DirectLabSelectionName.PortableZipNameFromFolder("..."), "empty stem falls back");
            Check.Equal("folder.zip", DirectLabSelectionName.PortableZipNameFromFolder(" folder... "), "trailing dots and spaces trimmed");
            using (TempDir temp = new TempDir("direct-selected-zip"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                string folder = Path.Combine(temp.Path, "Trip photos");
                Directory.CreateDirectory(Path.Combine(folder, "day 1"));
                File.WriteAllBytes(Path.Combine(folder, "first.txt"), Encoding.UTF8.GetBytes("first file"));
                File.WriteAllBytes(Path.Combine(folder, "day 1", "second.bin"), Payload(300, 5));
                DirectLabLocalSelection selection;
                string error;
                Check.True(DirectLabSelectionStore.TryStage(paths.AppDataRoot, new string[] { folder }, out selection, out error), "folder zip stages: " + error);
                Check.Equal("Trip photos.zip", selection.Name, "folder zip keeps portable folder basename");
                Check.True(DirectLabSelectionName.TryValidate(selection.Name, out error), "zip name valid: " + error);
                string zipPath = selection.SnapshotPath;
                Check.Equal("Trip photos.zip", Path.GetFileName(zipPath), "zip snapshot basename");
                Check.Equal(Sha(File.ReadAllBytes(zipPath)), selection.Sha256, "zip sha matches snapshot");
                Check.Equal((int)new FileInfo(zipPath).Length, selection.Bytes, "zip size matches snapshot");
                Check.True(selection.Bytes > 0 && selection.Bytes <= 10000000, "zip within cap");
                using (FileStream fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (ZipArchive archive = new ZipArchive(fs, ZipArchiveMode.Read))
                {
                    Check.Equal(4, archive.Entries.Count, "zip entries: root, first.txt, day 1, second.bin");
                    List<string> names = archive.Entries.Select(delegate(ZipArchiveEntry e) { return e.FullName; }).ToList();
                    Check.True(names.Contains("Trip photos/"), "root folder entry");
                    Check.True(names.Contains("Trip photos/first.txt"), "first file entry");
                    Check.True(names.Contains("Trip photos/day 1/"), "nested folder entry");
                    Check.True(names.Contains("Trip photos/day 1/second.bin"), "nested file entry");
                    ZipArchiveEntry second = archive.GetEntry("Trip photos/day 1/second.bin");
                    using (Stream s = second.Open())
                    {
                        byte[] buf = new byte[300];
                        int r = 0;
                        while (r < 300) { int n = s.Read(buf, r, 300 - r); if (n <= 0) break; r += n; }
                        Check.True(buf.SequenceEqual(Payload(300, 5)), "nested zip content");
                    }
                }
                Check.True(DirectLabSelectionStore.TryPublish(paths.AppDataRoot, selection, out error), "zip publish: " + error);
                DirectLabLocalSelection read;
                Check.True(DirectLabSelectionStore.TryReadPublished(paths.AppDataRoot, out read, out error), "zip read published: " + error);
                Check.Equal("Trip photos.zip", read.Name, "published zip name");

                string multi = Path.Combine(temp.Path, "multi");
                Directory.CreateDirectory(multi);
                string f1 = Path.Combine(multi, "one.txt");
                string f2 = Path.Combine(multi, "two.bin");
                File.WriteAllBytes(f1, Encoding.UTF8.GetBytes("one"));
                File.WriteAllBytes(f2, Payload(64, 9));
                Check.True(DirectLabSelectionStore.TryStage(paths.AppDataRoot, new string[] { f1, f2 }, out selection, out error), "multi-file zip stages: " + error);
                Check.Equal("FastShare-selection.zip", selection.Name, "multi-file zip name");
                using (FileStream fs = new FileStream(selection.SnapshotPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (ZipArchive archive = new ZipArchive(fs, ZipArchiveMode.Read))
                {
                    Check.Equal(2, archive.Entries.Count, "multi zip entry count");
                    Check.True(archive.GetEntry("one.txt") != null && archive.GetEntry("two.bin") != null, "multi zip basenames at root");
                }

                string big = Path.Combine(temp.Path, "big folder");
                Directory.CreateDirectory(big);
                string bigFile = Path.Combine(big, "huge.bin");
                CreateOversizeSparseFile(bigFile);
                Check.False(DirectLabSelectionStore.TryStage(paths.AppDataRoot, new string[] { big }, out selection, out error), "over-cap folder zip rejected");
                Check.Equal("selection_too_large", error, "over-cap folder code");
                Check.False(File.Exists(DirectLabSelectionPaths.SelectionFilePath(paths.AppDataRoot)), "over-cap zip publishes nothing");

                string many = Path.Combine(temp.Path, "many");
                Directory.CreateDirectory(many);
                for (int i = 0; i < 4001; i++) File.WriteAllBytes(Path.Combine(many, "f" + i.ToString("D4", CultureInfo.InvariantCulture)), new byte[] { 1 });
                Check.False(DirectLabSelectionStore.TryStage(paths.AppDataRoot, new string[] { many }, out selection, out error), "too many entries rejected");
                Check.Equal("selection_too_many_entries", error, "too many entries code");
                Check.False(File.Exists(DirectLabSelectionPaths.SelectionFilePath(paths.AppDataRoot)), "too many entries publishes nothing");
            }
        }

        // ============================ bridge selected send ============================

        private static void BridgeSelectedSendFlow()
        {
            const string name = "Quarterly report - final.txt";
            byte[] payload = Payload(1234, 4);
            string sha = Sha(payload);
            using (BridgeHarness h = new BridgeHarness())
            {
                DirectLabLocalSelection selection = StageAndPublish(h.Paths, Path.Combine(h.Temp.Path, "src"), name, payload);
                h.Arm();
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 1, "open", true, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation && s.Selected && s.SelectionName == name && s.SelectionSha256 == sha; }), "selected send open pending; ignored=" + h.Snapshot.LastIgnored + " status=" + h.ReadStatus());
                Check.Equal("pending", StatusResult(h.ReadStatus()), "selected open status pending");
                Check.Equal(1, h.Native.Commands.Length, "only native open ran");
                Check.Equal("open " + Session, h.Native.Commands[0], "open command unchanged");
                Check.True(h.Snapshot.LocalSelectionConsumed, "selection consumed flag visible");
                Check.False(File.Exists(DirectLabSelectionPaths.SelectionFilePath(h.Paths.AppDataRoot)), "selection.json consumed at open");
                Check.True(File.Exists(selection.SnapshotPath), "staged snapshot held for session until confirm");
                Check.False(Directory.Exists(Path.Combine(h.Paths.AppDataRoot, "direct-files")), "no session artifact before confirmation");

                // Consumed once: a second session with the same binding never reaches native.
                h.WriteRequestAtomic(BuildSelectedRequest(Session2, 1, "open", true, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                Thread.Sleep(70);
                Check.False(h.Native.Commands.Any(delegate(string c) { return c == "open " + Session2; }), "consumed selection cannot open a second session");
                Check.Equal(Session, h.Snapshot.SessionId, "first session remains current");

                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "selected send confirm pin; status=" + h.ReadStatus());
                string artifact = Path.Combine(h.Paths.AppDataRoot, "direct-files", Session, name);
                Check.True(File.Exists(artifact), "selected send artifact uses original basename");
                Check.False(File.Exists(Path.Combine(h.Paths.AppDataRoot, "direct-files", Session, "direct-test.bin")), "no generated fixture created in selected mode");
                Check.True(File.ReadAllBytes(artifact).SequenceEqual(payload), "artifact bytes match local snapshot");
                Check.False(File.Exists(selection.SnapshotPath), "staged snapshot removed after confirmed copy");
                Check.False(Directory.Exists(DirectLabSelectionPaths.StagingDirectory(h.Paths.AppDataRoot)), "staging directory cleaned");

                h.WriteRequestAtomic(BuildSelectedRequest(Session, 2, "start", true, name, sha, payload.Length, 1, 1, DirectLabClock.NowMs(), 0, PinB));
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "selected send start; status=" + h.ReadStatus() + " ignored=" + h.Snapshot.LastIgnored);
                string startCommand = h.Native.Commands.First(delegate(string c) { return c.StartsWith("start ", StringComparison.Ordinal); });
                string[] tokens = startCommand.Split(' ');
                Check.Equal(15, tokens.Length, "selected start has two extra final tokens");
                Check.Equal("send", tokens[2], "selected start role");
                Check.Equal(DirectLabText.HexEncodeUtf8(Path.GetFullPath(artifact)), tokens[8], "selected start path is real basename artifact");
                Check.Equal(Hex(name), tokens[13], "selected start NAME_HEX token");
                Check.Equal(sha, tokens[14], "selected start SHA256 token");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Starting; }), "starting snapshot");

                h.WriteRequestAtomic(BuildSelectedRequest(Session, 3, "renew", true, name, sha, payload.Length, 2, 2, DirectLabClock.NowMs(), 0, ""));
                Check.True(h.WaitFor(delegate { return h.Native.Commands.Any(delegate(string c) { return c.StartsWith("renew ", StringComparison.Ordinal); }); }), "selected renew reaches native");
                Check.True(h.WaitFor(delegate { return StatusSeq(h.ReadStatus()) == 3; }), "selected renew seq written");

                h.Native.SetStatus("progress 500 1234");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Transferring && s.ProgressDone == 500 && s.ProgressTotal == 1234; }), "selected progress snapshot");
                string receipt = "FastShare Direct receipt\nsession=" + Session + "\nname=" + name + "\nsha256=" + sha + "\n";
                string doneStatus = "done 1234 987654321 " + sha + " " + DirectLabText.HexEncodeUtf8(receipt);
                h.Native.SetStatus(doneStatus);
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Verified && s.Verified; }), "selected send verified; status=" + h.ReadStatus() + " detail=" + h.Snapshot.ErrorDetail);
                Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "selected done status written verbatim");
                DirectLabSnapshot v = h.Snapshot;
                Check.Equal((long)payload.Length, v.ResultBytes, "verified bytes");
                Check.Equal(sha, v.Sha256, "verified sha");
                Check.Equal(receipt, v.ReceiptText, "verified receipt");
                Check.True(v.Selected && v.SelectionName == name && v.SelectionSha256 == sha, "verified snapshot keeps selection binding");
                Check.True(h.Native.Commands.Any(delegate(string c) { return c == "close " + Session; }), "selected send closed natively");

                // Terminal close acknowledgement for a selected session requires the matching binding.
                int closesBefore = h.Native.Commands.Count(delegate(string c) { return c == "close " + Session; });
                h.WriteRequestAtomic(BuildRequest(Session, 9, "close", true, LocalIp, PeerIp, 9440, "", payload.Length, 2, 2, DirectLabClock.NowMs(), 0));
                Thread.Sleep(70);
                Check.Equal(closesBefore, h.Native.Commands.Count(delegate(string c) { return c == "close " + Session; }), "generated-shaped close cannot acknowledge selected session");
                Check.Equal("session_mismatch", h.Snapshot.LastIgnored, "close downgrade ignored");
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 9, "close", true, name, sha, payload.Length, 2, 2, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "ok"; }), "matching selected close acknowledges ok; status=" + h.ReadStatus());
                Check.True(h.Snapshot.Verified, "verified result retained after close ack");
            }
        }

        private static void BridgeSelectedSendRequiresLocalSelection()
        {
            const string name = "project notes.txt";
            byte[] payload = Payload(777, 6);
            string sha = Sha(payload);
            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 1, "open", true, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                Thread.Sleep(80);
                Check.Equal(0, h.Native.Commands.Length, "selected send without local selection never reaches native");
                Check.False(File.Exists(h.StatusPath), "no status without local selection");
                Check.Equal("selection_required", h.Snapshot.LastIgnored, "selection_required ignored reason");
                Check.Equal(1, h.Snapshot.IgnoredCount, "ignored count");

                DirectLabLocalSelection sel = StageAndPublish(h.Paths, Path.Combine(h.Temp.Path, "src"), name, payload);
                byte[] other = Payload(777, 7);
                string otherSha = Sha(other);
                string[] mismatches = new string[]
                {
                    BuildSelectedRequest(Session, 1, "open", true, name, otherSha, payload.Length, 0, 0, DirectLabClock.NowMs()),
                    BuildSelectedRequest(Session, 1, "open", true, "project note.txt", sha, payload.Length, 0, 0, DirectLabClock.NowMs()),
                    BuildSelectedRequest(Session, 1, "open", true, name, sha, payload.Length - 1, 0, 0, DirectLabClock.NowMs()),
                    BuildSelectedRequest(Session, 1, "open", true, name, sha, payload.Length + 1, 0, 0, DirectLabClock.NowMs())
                };
                foreach (string candidate in mismatches)
                {
                    h.WriteRequestAtomic(candidate);
                    Thread.Sleep(60);
                    Check.Equal(0, h.Native.Commands.Length, "mismatched local selection never reaches native: " + candidate);
                    Check.False(File.Exists(h.StatusPath), "no status for mismatched local selection");
                    Check.Equal("selection_mismatch", h.Snapshot.LastIgnored, "mismatch ignored reason");
                    Check.True(File.Exists(DirectLabSelectionPaths.SelectionFilePath(h.Paths.AppDataRoot)), "mismatch does not consume selection.json");
                    Check.True(File.Exists(sel.SnapshotPath), "mismatch does not delete snapshot");
                }

                File.WriteAllBytes(sel.SnapshotPath, other);
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 1, "open", true, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                Thread.Sleep(70);
                Check.Equal(0, h.Native.Commands.Length, "tampered snapshot never reaches native");
                Check.Equal("selection_snapshot_invalid", h.Snapshot.LastIgnored, "tampered snapshot ignored reason");
                Check.False(File.Exists(h.StatusPath), "no status for tampered snapshot");
                Check.True(File.Exists(DirectLabSelectionPaths.SelectionFilePath(h.Paths.AppDataRoot)), "tampered snapshot not consumed");
                File.WriteAllBytes(sel.SnapshotPath, payload);

                h.WriteRequestAtomic(BuildSelectedRequest(Session, 1, "open", true, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "matching selection accepted");
                Check.Equal("pending", StatusResult(h.ReadStatus()), "pending until confirmation");
                Thread.Sleep(80);
                Check.False(h.Native.Commands.Any(delegate(string c) { return c.StartsWith("start ", StringComparison.Ordinal); }), "no start without confirmation");
                Check.True(File.Exists(sel.SnapshotPath), "snapshot held until approval decision");
                h.Bridge.DenySession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "error denied"; }), "deny ends selected send");
                Check.False(File.Exists(sel.SnapshotPath), "denied session removes staged snapshot");
                Check.False(File.Exists(DirectLabSelectionPaths.SelectionFilePath(h.Paths.AppDataRoot)), "denied session leaves no selection.json");
                Check.False(File.Exists(Path.Combine(h.Paths.AppDataRoot, "direct-files", Session, name)), "denied session creates no artifact");
            }
            using (BridgeHarness h = new BridgeHarness())
            {
                StageAndPublish(h.Paths, Path.Combine(h.Temp.Path, "src"), name, payload);
                h.Arm();
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 1, "open", true, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "confirmed");
                string artifact = Path.Combine(h.Paths.AppDataRoot, "direct-files", Session, name);
                byte[] tampered = (byte[])payload.Clone();
                tampered[10] ^= 0x55;
                File.WriteAllBytes(artifact, tampered);
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 2, "start", true, name, sha, payload.Length, 1, 1, DirectLabClock.NowMs(), 0, PinB));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "artifact_missing"; }), "tampered artifact fails closed before start; detail=" + h.Snapshot.ErrorDetail + " ignored=" + h.Snapshot.LastIgnored);
                Check.False(h.Native.Commands.Any(delegate(string c) { return c.StartsWith("start ", StringComparison.Ordinal); }), "tampered artifact never reaches native start");
            }
            using (BridgeHarness h = new BridgeHarness())
            {
                DirectLabLocalSelection sel = StageAndPublish(h.Paths, Path.Combine(h.Temp.Path, "src"), name, payload);
                h.Arm();
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 1, "open", true, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation; }), "open before disarm");
                h.Bridge.Disarm();
                Check.False(File.Exists(sel.SnapshotPath), "disarm removes unconfirmed staged snapshot");
                Check.False(File.Exists(DirectLabSelectionPaths.SelectionFilePath(h.Paths.AppDataRoot)), "disarm leaves no selection.json");
            }
        }

        private static void BridgeSelectedNoDowngrade()
        {
            const string name = "design review.txt";
            byte[] payload = Payload(640, 8);
            string sha = Sha(payload);
            using (BridgeHarness h = new BridgeHarness(new DirectLabTimings { WorkerTickMs = 5, EvidenceIntervalMs = 25, StatusPollMs = 8, ConfirmTimeoutMs = 5000, StartTimeoutMs = 5000, CancelGraceMs = 120, JoinTimeoutMs = 2500, ActiveHeartbeatMs = 4000 }))
            {
                StageAndPublish(h.Paths, Path.Combine(h.Temp.Path, "src"), name, payload);
                h.Arm();
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 1, "open", true, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation && s.Selected; }), "selected open");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "selected pin");

                string[] rejectedPreStart = new string[]
                {
                    BuildRequest(Session, 2, "renew", true, LocalIp, PeerIp, 9440, "", payload.Length, 1, 1, DirectLabClock.NowMs(), 0),
                    BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, payload.Length, 1, 1, DirectLabClock.NowMs(), 0),
                    BuildSelectedRequest(Session, 2, "renew", true, name, Sha(Payload(640, 9)), payload.Length, 1, 1, DirectLabClock.NowMs(), 0),
                    BuildSelectedRequest(Session, 2, "renew", true, name, sha, payload.Length, 1, 1, DirectLabClock.NowMs(), 0).Replace(Hex(name), Hex("design reviewed.txt")),
                    BuildSelectedRequest(Session, 2, "renew", true, name, sha, payload.Length + 1, 1, 1, DirectLabClock.NowMs(), 0),
                    BuildSelectedRequest(Session, 2, "start", true, name, Sha(Payload(640, 9)), payload.Length, 1, 1, DirectLabClock.NowMs(), 0, PinB)
                };
                int renewsBefore = h.Native.Commands.Count(delegate(string c) { return c.StartsWith("renew ", StringComparison.Ordinal); });
                int startsBefore = h.Native.Commands.Count(delegate(string c) { return c.StartsWith("start ", StringComparison.Ordinal); });
                foreach (string candidate in rejectedPreStart)
                {
                    h.WriteRequestAtomic(candidate);
                    Thread.Sleep(45);
                    Check.Equal(renewsBefore, h.Native.Commands.Count(delegate(string c) { return c.StartsWith("renew ", StringComparison.Ordinal); }), "rebound pre-start renew never reaches native: " + candidate);
                    Check.Equal(startsBefore, h.Native.Commands.Count(delegate(string c) { return c.StartsWith("start ", StringComparison.Ordinal); }), "downgraded pre-start start never reaches native: " + candidate);
                    Check.Equal("pin " + PinA, StatusResult(h.ReadStatus()), "status unchanged after mismatched request");
                }

                h.WriteRequestAtomic(BuildSelectedRequest(Session, 2, "start", true, name, sha, payload.Length, 1, 1, DirectLabClock.NowMs(), 0, PinB));
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "selected start; status=" + h.ReadStatus());
                string start = h.Native.Commands.Last(delegate(string c) { return c.StartsWith("start ", StringComparison.Ordinal); });
                Check.Equal(Hex(name) + " " + sha, start.Substring(start.Length - (Hex(name).Length + sha.Length + 1)), "selected start tail");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Starting; }), "starting");

                string[] rejectedRunning = new string[]
                {
                    BuildRequest(Session, 3, "renew", true, LocalIp, PeerIp, 9440, "", payload.Length, 2, 2, DirectLabClock.NowMs(), 0),
                    BuildSelectedRequest(Session, 3, "renew", true, name, Sha(Payload(640, 10)), payload.Length, 2, 2, DirectLabClock.NowMs(), 0, ""),
                    BuildSelectedRequest(Session, 3, "renew", true, "design reviewed.txt", Sha(Payload(640, 10)), payload.Length, 2, 2, DirectLabClock.NowMs(), 0, ""),
                    BuildRequest(Session, 3, "cancel", true, LocalIp, PeerIp, 9440, "", payload.Length, 2, 2, DirectLabClock.NowMs() - 5000, 0),
                    BuildSelectedRequest(Session, 3, "cancel", true, name, Sha(Payload(640, 10)), payload.Length, 2, 2, DirectLabClock.NowMs() - 5000, 0),
                    BuildRequest(Session, 3, "close", true, LocalIp, PeerIp, 9440, "", payload.Length, 2, 2, DirectLabClock.NowMs() - 5000, 0)
                };
                int renewsRunning = h.Native.Commands.Count(delegate(string c) { return c.StartsWith("renew ", StringComparison.Ordinal); });
                int cancelsRunning = h.Native.Commands.Count(delegate(string c) { return c.StartsWith("cancel ", StringComparison.Ordinal); });
                int closesRunning = h.Native.Commands.Count(delegate(string c) { return c.StartsWith("close ", StringComparison.Ordinal); });
                foreach (string candidate in rejectedRunning)
                {
                    h.WriteRequestAtomic(candidate);
                    Thread.Sleep(45);
                    Check.Equal(renewsRunning, h.Native.Commands.Count(delegate(string c) { return c.StartsWith("renew ", StringComparison.Ordinal); }), "downgraded renew ignored: " + candidate);
                    Check.Equal(cancelsRunning, h.Native.Commands.Count(delegate(string c) { return c.StartsWith("cancel ", StringComparison.Ordinal); }), "downgraded cancel ignored: " + candidate);
                    Check.Equal(closesRunning, h.Native.Commands.Count(delegate(string c) { return c.StartsWith("close ", StringComparison.Ordinal); }), "downgraded close ignored: " + candidate);
                    Check.True(h.Snapshot.Phase == DirectLabPhase.Starting || h.Snapshot.Phase == DirectLabPhase.Transferring, "session stays alive after ignored request");
                }
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 4, "cancel", true, name, sha, payload.Length, 2, 2, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error cancelled"; }), "matching selected cancel works; status=" + h.ReadStatus());
            }

            // Generated mode stays independent even while a local selection is pending.
            using (BridgeHarness h = new BridgeHarness())
            {
                const string generatedName = "unrelated local file.txt";
                DirectLabLocalSelection pending = StageAndPublish(h.Paths, Path.Combine(h.Temp.Path, "src"), generatedName, Payload(99, 1));
                h.Arm();
                h.WriteRequestAtomic(BuildRequest(Session, 1, "open", true, LocalIp, PeerIp, 9440, "", 1024, 0, 0, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation && !s.Selected && s.SelectionName == null; }), "generated open still works; ignored=" + h.Snapshot.LastIgnored);
                Check.True(File.Exists(DirectLabSelectionPaths.SelectionFilePath(h.Paths.AppDataRoot)), "generated open does not consume a pending local selection");
                Check.Equal("pending", StatusResult(h.ReadStatus()), "generated pending");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "generated pin");
                Check.True(File.Exists(DirectLabGeneratedFile.SendFilePath(h.Paths.AppDataRoot, Session)), "generated fixture created");
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 2, "start", true, pending.Name, pending.Sha256, 1024, 1, 1, DirectLabClock.NowMs(), 0, PinB));
                Thread.Sleep(70);
                Check.False(h.Native.Commands.Any(delegate(string c) { return c.StartsWith("start ", StringComparison.Ordinal); }), "selected-shaped start cannot hijack generated session");
                Check.Equal("session_mismatch", h.Snapshot.LastIgnored, "hijack ignored");
                h.WriteRequestAtomic(BuildRequest(Session, 2, "start", true, LocalIp, PeerIp, 9440, PinB, 1024, 1, 1, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "generated start; status=" + h.ReadStatus());
                string startCommand = h.Native.Commands.Last(delegate(string c) { return c.StartsWith("start ", StringComparison.Ordinal); });
                Check.Equal(13, startCommand.Split(' ').Length, "generated start keeps 13 tokens");
                string fixture = DirectLabGeneratedFile.SendFilePath(h.Paths.AppDataRoot, Session);
                string fixtureSha = DirectLabGeneratedFile.ComputeFileSha256(fixture);
                string receipt = "FastShare Direct receipt\nsession=" + Session + "\n";
                string doneStatus = "done 1024 100000000 " + fixtureSha + " " + DirectLabText.HexEncodeUtf8(receipt);
                h.Native.SetStatus(doneStatus);
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Verified && s.Verified && !s.Selected; }), "generated verified; status=" + h.ReadStatus());
                Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "generated done status");
                Check.True(File.Exists(DirectLabSelectionPaths.SelectionFilePath(h.Paths.AppDataRoot)), "pending unrelated local selection still untouched by generated session");
            }
        }

        // ============================ bridge selected receive ============================

        private static void BridgeSelectedReceiveFlow()
        {
            const string name = "Holiday photo - copy.jpg";
            byte[] payload = Payload(1000, 12);
            string sha = Sha(payload);

            // The generated fixture name is not accepted as the selected offer.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSelectedReceive(h, name, sha, payload.Length);
                h.Native.SetStatus("offer " + OfferNameHex + " 1000");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.StatusResult == "error offer_mismatch" && s.ErrorDetail == "offer_mismatch"; }), "fixture offer rejected on selected receive; detail=" + h.Snapshot.ErrorDetail + " status=" + h.ReadStatus());
                Check.False(h.Native.Commands.Any(delegate(string c) { return c.StartsWith("accept ", StringComparison.Ordinal) || c.StartsWith("decline ", StringComparison.Ordinal); }), "mismatched offer never accepted or declined");
                Check.True(h.Native.Commands.Any(delegate(string c) { return c == "cancel " + Session; }), "mismatched offer cancelled natively");
            }
            // Case-changed name and wrong size are also mismatch.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSelectedReceive(h, name, sha, payload.Length);
                h.Native.SetStatus("offer " + Hex(name.ToUpperInvariant()) + " 1000");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "offer_mismatch"; }), "case-changed offer rejected");
            }
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSelectedReceive(h, name, sha, payload.Length);
                h.Native.SetStatus("offer " + Hex(name) + " 999");
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "offer_mismatch"; }), "wrong-size offer rejected");
                Check.False(h.Native.Commands.Any(delegate(string c) { return c.StartsWith("accept ", StringComparison.Ordinal) || c.StartsWith("decline ", StringComparison.Ordinal); }), "wrong-size offer never accepted or declined");
            }

            using (BridgeHarness h = new BridgeHarness())
            {
                h.Arm();
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 1, "open", false, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation && s.Selected && !s.Send && s.SelectionName == name && s.SelectionSha256 == sha; }), "selected receive open pending; ignored=" + h.Snapshot.LastIgnored);
                Check.Equal("pending", StatusResult(h.ReadStatus()), "receive pending");
                Check.False(h.Snapshot.LocalSelectionConsumed, "receive never consumes local selection");
                Check.False(File.Exists(DirectLabSelectionPaths.SelectionFilePath(h.Paths.AppDataRoot)), "receive open requires and publishes no local selection.json");
                Check.Equal("open " + Session, h.Native.Commands[0], "receive open command unchanged");
                h.Bridge.ConfirmSession();
                Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "receive pin");
                string receiveDir = DirectLabGeneratedFile.ReceiveDirectoryPath(h.Paths.AppDataRoot, Session);
                Check.True(Directory.Exists(receiveDir), "private received dir exists");
                Check.Equal(0, Directory.GetFileSystemEntries(receiveDir).Length, "private received dir empty before transfer");

                h.WriteRequestAtomic(BuildSelectedRequest(Session, 2, "start", false, name, sha, payload.Length, 1, 1, DirectLabClock.NowMs(), 0, PinB));
                Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "receive start; status=" + h.ReadStatus() + " ignored=" + h.Snapshot.LastIgnored);
                string startCommand = h.Native.Commands.First(delegate(string c) { return c.StartsWith("start ", StringComparison.Ordinal); });
                string[] tokens = startCommand.Split(' ');
                Check.Equal(15, tokens.Length, "selected receive start has 15 tokens");
                Check.Equal("receive", tokens[2], "receive role");
                Check.Equal(DirectLabText.HexEncodeUtf8(Path.GetFullPath(receiveDir)), tokens[8], "receive start path hex is the private received directory");
                Check.Equal(Hex(name), tokens[13], "receive NAME_HEX");
                Check.Equal(sha, tokens[14], "receive SHA256");

                h.Native.SetStatus("listening");
                Check.True(h.WaitStatus(delegate(string r) { return r == "listening"; }), "listening");
                string offerStatus = "offer " + Hex(name) + " " + payload.Length.ToString(CultureInfo.InvariantCulture);
                h.Native.SetStatus(offerStatus);
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.OfferPending && s.OfferToken != 0 && s.OfferName == name && s.OfferBytes == payload.Length; }), "matching offer pending; status=" + h.ReadStatus());
                long token = h.Snapshot.OfferToken;
                Thread.Sleep(120);
                Check.False(h.Native.Commands.Any(delegate(string c) { return c.StartsWith("accept ", StringComparison.Ordinal); }), "selected offer never auto-accepted");
                h.Bridge.AcceptOffer(token);
                Check.True(h.WaitFor(delegate { return h.Native.Commands.Any(delegate(string c) { return c == "accept " + Session; }); }), "accept after local approval");
                h.Native.SetStatus("progress 500 1000");
                Check.True(h.WaitStatus(delegate(string r) { return r == "progress 500 1000"; }), "progress");
                string privatePath = Path.Combine(receiveDir, name);
                File.WriteAllBytes(privatePath, payload);
                string receipt = "FastShare Direct receive receipt\nsession=" + Session + "\nname=" + name + "\nsha256=" + sha + "\n";
                string doneStatus = "done 1000 5000000 " + sha + " " + DirectLabText.HexEncodeUtf8(receipt);
                h.Native.SetStatus(doneStatus);
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Verified && s.Verified && s.Selected && s.SelectionName == name && s.SelectionSha256 == sha && s.ReceiptText == receipt; }), "selected receive verified; status=" + h.ReadStatus() + " detail=" + h.Snapshot.ErrorDetail + " nat=" + h.Snapshot.NativeError);
                Check.Equal(doneStatus, StatusResult(h.ReadStatus()), "done status verbatim");
                Check.Equal((long)payload.Length, h.Snapshot.ResultBytes, "result bytes");
                Check.True(File.Exists(privatePath), "private receipt remains after verification");

                string saveDir = Path.Combine(h.Temp.Path, "saved");
                Directory.CreateDirectory(saveDir);
                string destination = Path.Combine(saveDir, "my copy.jpg");
                string saveError;
                Check.True(DirectLabSelectionStore.TrySaveVerifiedCopy(privatePath, destination, name, payload.Length, sha, out saveError), "save verified copy: " + saveError);
                Check.True(File.ReadAllBytes(destination).SequenceEqual(payload), "saved copy content");
                Check.True(File.Exists(privatePath), "private receipt kept after save");
                Check.False(DirectLabSelectionStore.TrySaveVerifiedCopy(privatePath, privatePath, name, payload.Length, sha, out saveError), "saving over private receipt refused");
                Check.Equal("destination_is_private_receipt", saveError, "private receipt destination code");
                Check.False(DirectLabSelectionStore.TrySaveVerifiedCopy(privatePath, Path.Combine(receiveDir, "other.jpg"), name, payload.Length, sha, out saveError), "saving inside private received folder refused");
                Check.Equal("destination_is_private_receipt", saveError, "inside received folder code");
                File.WriteAllBytes(privatePath, Payload(payload.Length, 13));
                Check.False(DirectLabSelectionStore.TrySaveVerifiedCopy(privatePath, Path.Combine(saveDir, "bad.jpg"), name, payload.Length, sha, out saveError), "tampered private receipt not saved");
                Check.False(File.Exists(Path.Combine(saveDir, "bad.jpg")), "no destination written from tampered receipt");
            }
        }

        private static void BridgeSelectedReceiveMismatches()
        {
            const string name = "Budget 2026.xlsx";
            byte[] payload = Payload(900, 21);
            string sha = Sha(payload);
            byte[] other = Payload(900, 22);
            string otherSha = Sha(other);

            // Done carrying a different hash than the binding fails even if the private file matches that other hash.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSelectedReceive(h, name, sha, payload.Length);
                string receiveDir = DirectLabGeneratedFile.ReceiveDirectoryPath(h.Paths.AppDataRoot, Session);
                File.WriteAllBytes(Path.Combine(receiveDir, name), other);
                h.Native.SetStatus("done 900 1000 " + otherSha + " " + DirectLabText.HexEncodeUtf8("receipt"));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "verification_failed"; }), "done with unbound hash fails closed; detail=" + h.Snapshot.ErrorDetail + " status=" + h.ReadStatus());
                Check.Equal("done_hash_mismatch", h.Snapshot.NativeError, "done hash mismatch reason");
                Check.False(h.Snapshot.Verified, "not verified on mismatched done hash");
                Check.Equal("error verification_failed", StatusResult(h.ReadStatus()), "verification failure status");
                Check.True(h.Native.Commands.Any(delegate(string c) { return c == "close " + Session; }), "failed session closed");
            }
            // Private received bytes that do not match the bound hash fail.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSelectedReceive(h, name, sha, payload.Length);
                string receiveDir = DirectLabGeneratedFile.ReceiveDirectoryPath(h.Paths.AppDataRoot, Session);
                File.WriteAllBytes(Path.Combine(receiveDir, name), Payload(payload.Length, 23));
                h.Native.SetStatus("done 900 1000 " + sha + " " + DirectLabText.HexEncodeUtf8("receipt"));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "verification_failed"; }), "tampered received bytes fail closed");
                Check.Equal("received_hash_mismatch", h.Snapshot.NativeError, "received hash mismatch reason");
            }
            // A fixture-named private file is not the original selected name.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSelectedReceive(h, name, sha, payload.Length);
                string receiveDir = DirectLabGeneratedFile.ReceiveDirectoryPath(h.Paths.AppDataRoot, Session);
                File.WriteAllBytes(Path.Combine(receiveDir, "direct-test.bin"), payload);
                h.Native.SetStatus("done 900 1000 " + sha + " " + DirectLabText.HexEncodeUtf8("receipt"));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "verification_failed"; }), "fixture-named received file fails closed");
                Check.Equal("received_unexpected_file", h.Snapshot.NativeError, "received file name mismatch reason");
            }
            // Extra files in the private receipt folder fail.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSelectedReceive(h, name, sha, payload.Length);
                string receiveDir = DirectLabGeneratedFile.ReceiveDirectoryPath(h.Paths.AppDataRoot, Session);
                File.WriteAllBytes(Path.Combine(receiveDir, name), payload);
                File.WriteAllBytes(Path.Combine(receiveDir, "extra.txt"), new byte[] { 1 });
                h.Native.SetStatus("done 900 1000 " + sha + " " + DirectLabText.HexEncodeUtf8("receipt"));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "verification_failed"; }), "extra private receipt entry fails closed");
                Check.Equal("received_unexpected_entries", h.Snapshot.NativeError, "extra entry reason");
            }
            // Done byte count must equal the bound size.
            using (BridgeHarness h = new BridgeHarness())
            {
                StartSelectedReceive(h, name, sha, payload.Length);
                string receiveDir = DirectLabGeneratedFile.ReceiveDirectoryPath(h.Paths.AppDataRoot, Session);
                File.WriteAllBytes(Path.Combine(receiveDir, name), payload);
                h.Native.SetStatus("done 899 1000 " + sha + " " + DirectLabText.HexEncodeUtf8("receipt"));
                Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.Error && s.ErrorDetail == "verification_failed"; }), "done size mismatch fails closed");
                Check.False(h.Snapshot.Verified, "not verified on size mismatch");
            }
        }

        private static void BridgeSelectedBindingBoundAllFields()
        {
            const string name = "Bound report.txt";
            const string otherName = "Other report.txt";
            byte[] payload = Payload(1000, 51);
            string sha = Sha(payload);
            string otherSha = Sha(Payload(1000, 52));
            using (BridgeHarness h = new BridgeHarness(new DirectLabTimings { WorkerTickMs = 5, EvidenceIntervalMs = 25, StatusPollMs = 8, ConfirmTimeoutMs = 5000, StartTimeoutMs = 5000, CancelGraceMs = 120, JoinTimeoutMs = 2500, ActiveHeartbeatMs = 5000 }))
            {
                StartSelectedReceive(h, name, sha, payload.Length);
                List<KeyValuePair<string, Func<string, string>>> mutations = new List<KeyValuePair<string, Func<string, string>>>();
                mutations.Add(new KeyValuePair<string, Func<string, string>>("role", delegate(string json) { return json.Replace("\"send\":false", "\"send\":true"); }));
                mutations.Add(new KeyValuePair<string, Func<string, string>>("size", delegate(string json) { return json.Replace("\"bytes\":1000", "\"bytes\":1001"); }));
                mutations.Add(new KeyValuePair<string, Func<string, string>>("port", delegate(string json) { return json.Replace("\"port\":9440", "\"port\":9441"); }));
                mutations.Add(new KeyValuePair<string, Func<string, string>>("local address", delegate(string json) { return json.Replace("\"local_ip\":\"" + LocalIp + "\"", "\"local_ip\":\"192.168.49.11\""); }));
                mutations.Add(new KeyValuePair<string, Func<string, string>>("peer address", delegate(string json) { return json.Replace("\"peer_ip\":\"" + PeerIp + "\"", "\"peer_ip\":\"192.168.49.2\""); }));
                mutations.Add(new KeyValuePair<string, Func<string, string>>("name", delegate(string json) { return json.Replace("\"name_hex\":\"" + Hex(name) + "\"", "\"name_hex\":\"" + Hex(otherName) + "\""); }));
                mutations.Add(new KeyValuePair<string, Func<string, string>>("sha256", delegate(string json) { return json.Replace("\"sha256\":\"" + sha + "\"", "\"sha256\":\"" + otherSha + "\""); }));
                int renewBefore = h.Native.Commands.Count(delegate(string c) { return c.StartsWith("renew ", StringComparison.Ordinal); });
                int cancelBefore = h.Native.Commands.Count(delegate(string c) { return c.StartsWith("cancel ", StringComparison.Ordinal); });
                int closeBefore = h.Native.Commands.Count(delegate(string c) { return c.StartsWith("close ", StringComparison.Ordinal); });
                int ignoredBefore = h.Snapshot.IgnoredCount;
                int mutationsChecked = 0;
                foreach (string op in new string[] { "renew", "cancel", "close" })
                {
                    string baseline = BuildSelectedRequest(Session, 3, op, false, name, sha, payload.Length, 2, 2, DirectLabClock.NowMs(), 0);
                    Check.Contains("\"send\":false", baseline, "baseline role");
                    Check.Contains("\"bytes\":1000", baseline, "baseline size");
                    Check.Contains("\"port\":9440", baseline, "baseline port");
                    Check.Contains("\"local_ip\":\"" + LocalIp + "\"", baseline, "baseline local ip");
                    Check.Contains("\"peer_ip\":\"" + PeerIp + "\"", baseline, "baseline peer ip");
                    Check.Contains("\"name_hex\":\"" + Hex(name) + "\"", baseline, "baseline name hex");
                    Check.Contains("\"sha256\":\"" + sha + "\"", baseline, "baseline sha");
                    foreach (KeyValuePair<string, Func<string, string>> mutation in mutations)
                    {
                        // Each independent request must still be fresh when the worker checks its binding.
                        baseline = BuildSelectedRequest(Session, 3, op, false, name, sha, payload.Length, 2, 2, DirectLabClock.NowMs(), 0);
                        string mutated = mutation.Value(baseline);
                        Check.False(string.Equals(mutated, baseline, StringComparison.Ordinal), "mutation actually changes request: " + mutation.Key + "/" + op);
                        h.WriteRequestAtomic(mutated);
                        Thread.Sleep(55);
                        mutationsChecked++;
                        Check.Equal(renewBefore, h.Native.Commands.Count(delegate(string c) { return c.StartsWith("renew ", StringComparison.Ordinal); }), "changed " + mutation.Key + " renew never reaches native");
                        Check.Equal(cancelBefore, h.Native.Commands.Count(delegate(string c) { return c.StartsWith("cancel ", StringComparison.Ordinal); }), "changed " + mutation.Key + " cancel never reaches native");
                        Check.Equal(closeBefore, h.Native.Commands.Count(delegate(string c) { return c.StartsWith("close ", StringComparison.Ordinal); }), "changed " + mutation.Key + " close never reaches native");
                        Check.Equal("session_mismatch", h.Snapshot.LastIgnored, "changed " + mutation.Key + " ignored as mismatch on " + op);
                        Check.True(h.Snapshot.IgnoredCount > ignoredBefore, "ignored count advances for " + mutation.Key + "/" + op);
                        ignoredBefore = h.Snapshot.IgnoredCount;
                        Check.Equal(DirectLabPhase.Starting, h.Snapshot.Phase, "session stays active after changed " + mutation.Key + " on " + op);
                        Check.Equal("starting", StatusResult(h.ReadStatus()), "status unchanged after changed " + mutation.Key + " on " + op);
                    }
                }
                Check.Equal(21, mutationsChecked, "all seven fields checked on renew, cancel and close");

                // The untouched request with the same seq still works after all rejections.
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 3, "renew", false, name, sha, payload.Length, 2, 2, DirectLabClock.NowMs(), 0, ""));
                Check.True(h.WaitFor(delegate { return h.Native.Commands.Any(delegate(string c) { return c.StartsWith("renew ", StringComparison.Ordinal); }); }), "matching selected renew reaches native");
                Check.True(h.WaitFor(delegate { return StatusSeq(h.ReadStatus()) == 3; }), "matching selected renew advances status seq");
                h.WriteRequestAtomic(BuildSelectedRequest(Session, 4, "cancel", false, name, sha, payload.Length, 2, 2, DirectLabClock.NowMs(), 0));
                Check.True(h.WaitStatus(delegate(string r) { return r == "error cancelled"; }), "matching selected cancel ends session; status=" + h.ReadStatus());
            }
        }

        // ============================ WPF selected UI ============================

        private static void UiSelectedSendFlow()
        {
            using (TempDir temp = new TempDir("direct-selected-ui-send"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                SelectedFakeNative native = new SelectedFakeNative();
                SelectedFakeEvidence evidence = new SelectedFakeEvidence();
                MainWindow window = OpenLabWindow(paths, native, evidence, UiTimings());
                try
                {
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    Button pickFile = Ui<Button>(window, "DirectLabPickFileButton");
                    Button pickFolder = Ui<Button>(window, "DirectLabPickFolderButton");
                    Button clear = Ui<Button>(window, "DirectLabClearSelectionButton");
                    TextBlock selText = Ui<TextBlock>(window, "DirectLabSelectionText");
                    Check.True(pickFile.IsEnabled && pickFolder.IsEnabled, "choose buttons enabled before arming");
                    Check.False(clear.IsEnabled, "clear disabled without a selection");
                    Check.Contains("No local file selected", selText.Text, "initial selection text");
                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "DirectLabSavePanel").Visibility, "save panel hidden initially");

                    const string name = "Quarterly report - final v2.pdf";
                    byte[] payload = Payload(2048, 31);
                    string sha = Sha(payload);
                    string sourceDir = Path.Combine(temp.Path, "user files");
                    Directory.CreateDirectory(sourceDir);
                    string source = Path.Combine(sourceDir, name);
                    File.WriteAllBytes(source, payload);
                    window.DirectLabFilePickerOverride = delegate { return null; };
                    Click(pickFile);
                    Check.False(File.Exists(DirectLabSelectionPaths.SelectionFilePath(paths.AppDataRoot)), "cancelled picker publishes nothing");

                    window.DirectLabFilePickerOverride = delegate { return new string[] { source }; };
                    Click(pickFile);
                    string selectionFile = DirectLabSelectionPaths.SelectionFilePath(paths.AppDataRoot);
                    Check.True(File.Exists(selectionFile), "picker selection publishes selection.json");
                    string expectedJson = "{\"version\":1,\"bytes\":2048,\"name_hex\":\"" + Hex(name) + "\",\"sha256\":\"" + sha + "\"}";
                    byte[] raw = File.ReadAllBytes(selectionFile);
                    Check.Equal(expectedJson, Encoding.UTF8.GetString(raw), "selection.json exact JSON, no BOM");
                    Check.Equal((int)'{', (int)raw[0], "selection.json begins with brace");
                    string rawText = Encoding.UTF8.GetString(raw);
                    Check.NotContains("user files", rawText, "selection.json has no source path");
                    Check.NotContains("\\", rawText, "selection.json has no path separators");
                    Check.True(clear.IsEnabled, "clear enabled after selection");
                    Check.Contains(name, selText.Text, "summary shows real name");
                    Check.Contains("2,048 bytes", selText.Text, "summary shows size");
                    Check.Contains(sha, selText.Text, "summary shows hash");
                    string staged = Path.Combine(DirectLabSelectionPaths.StagingDirectory(paths.AppDataRoot), name);
                    Check.True(File.Exists(staged) && File.ReadAllBytes(staged).SequenceEqual(payload), "private snapshot staged with original basename");

                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return window.DirectLabArmed; }, 2000), "armed");
                    Check.False(pickFile.IsEnabled || pickFolder.IsEnabled || clear.IsEnabled, "selection controls disabled while armed");
                    window.ApplyDirectLabSelection(new string[] { source });
                    Check.Contains(name, selText.Text, "selection unchanged by attempted change while armed");
                    Check.True(File.Exists(selectionFile), "armed selection.json unchanged by attempted change");

                    string statusPath = DirectLabPaths.StatusPath(paths.AppDataRoot);
                    WriteRequest(paths, BuildSelectedRequest(Session, 1, "open", true, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Visible; }, 2500), "selected confirm panel visible; status=" + SafeRead(statusPath));
                    string details = Ui<TextBlock>(window, "DirectLabConfirmDetails").Text;
                    Check.Contains("Send " + name, details, "confirm shows real name");
                    Check.Contains("2,048 bytes", details, "confirm shows size");
                    Check.Contains("SHA-256: " + sha, details, "confirm shows hash");
                    Check.Contains("No network settings are changed", details, "confirm states no network changes");
                    Check.Contains("locally selected", details, "confirm says locally selected");
                    Check.False(File.Exists(selectionFile), "selection.json consumed when selected send opens");
                    Check.True(WaitFor(window, delegate { return selText.Text.Contains("consumed once"); }, 1500), "summary shows selection consumed once");
                    Check.False(clear.IsEnabled, "clear stays unavailable while armed");
                    Check.Equal("pending", StatusResult(SafeRead(statusPath)), "pending until confirmation");
                    Check.False(Directory.Exists(Path.Combine(paths.AppDataRoot, "direct-files")), "no artifact before confirmation");

                    Click(Ui<Button>(window, "DirectLabConfirmButton"));
                    Check.True(WaitFor(window, delegate { string json = SafeRead(statusPath); return json != null && StatusResult(json) == "pin " + PinA; }, 2500), "pin after confirm");
                    string artifact = Path.Combine(paths.AppDataRoot, "direct-files", Session, name);
                    Check.True(File.Exists(artifact) && File.ReadAllBytes(artifact).SequenceEqual(payload), "session artifact staged from snapshot with real basename");
                    Check.False(File.Exists(Path.Combine(paths.AppDataRoot, "direct-files", Session, "direct-test.bin")), "fixture never created for selected send");
                    Check.False(File.Exists(staged), "private staged snapshot removed after copy");

                    WriteRequest(paths, BuildSelectedRequest(Session, 2, "start", true, name, sha, payload.Length, 1, 1, DirectLabClock.NowMs(), 0, PinB));
                    Check.True(WaitFor(window, delegate { return native.Commands.Any(delegate(string c) { return c.StartsWith("start " + Session + " ", StringComparison.Ordinal); }); }, 2500), "selected start reaches native");
                    string startCommand = native.Commands.First(delegate(string c) { return c.StartsWith("start " + Session + " ", StringComparison.Ordinal); });
                    string[] tokens = startCommand.Split(' ');
                    Check.Equal(15, tokens.Length, "selected UI start command has final name/sha tokens");
                    Check.Equal(Hex(name), tokens[13], "UI start NAME_HEX");
                    Check.Equal(sha, tokens[14], "UI start SHA256");
                    Check.True(WaitFor(window, delegate { return StatusResult(SafeRead(statusPath)) == "starting"; }, 2500), "starting status");

                    native.SetStatus("progress 1024 2048");
                    Check.True(WaitFor(window, delegate { return Ui<StackPanel>(window, "DirectLabProgressPanel").Visibility == Visibility.Visible && Math.Abs(Ui<ProgressBar>(window, "DirectLabProgress").Value - 1024) < 0.01; }, 2500), "progress panel updates");
                    Check.Contains("1,024 / 2,048 bytes (50%)", Ui<TextBlock>(window, "DirectLabProgressText").Text, "progress text bytes and percent");
                    Check.Contains("Sending " + name, Ui<TextBlock>(window, "DirectLabProgressText").Text, "progress shows real name");
                    Check.Equal(Visibility.Visible, Ui<Button>(window, "DirectLabCancelButton").Visibility, "cancel available");

                    Click(Ui<Button>(window, "DirectLabCancelButton"));
                    Check.True(WaitFor(window, delegate { return StatusResult(SafeRead(statusPath)) == "error user_cancelled"; }, 2500), "cancel writes user_cancelled; status=" + SafeRead(statusPath));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabResultPanel").Visibility == Visibility.Visible && Ui<TextBlock>(window, "DirectLabResultTitle").Text == "Cancelled"; }, 2000), "cancelled result shown");
                    Check.True(native.Commands.Any(delegate(string c) { return c == "cancel " + Session; }), "native cancel on UI cancel");
                    Check.True(native.Commands.Any(delegate(string c) { return c == "close " + Session; }), "native close on UI cancel");
                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "DirectLabSavePanel").Visibility, "no Save As for a sender");
                    Check.Equal(Visibility.Collapsed, Ui<Button>(window, "DirectLabCancelButton").Visibility, "cancel hidden at terminal");
                    Check.Contains("cancelled", Ui<TextBlock>(window, "DirectLabStateText").Text, "state text shows cancelled");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        private static void UiSelectedReceiveAndSaveAs()
        {
            using (TempDir temp = new TempDir("direct-selected-ui-receive"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                SelectedFakeNative native = new SelectedFakeNative();
                SelectedFakeEvidence evidence = new SelectedFakeEvidence();
                MainWindow window = OpenLabWindow(paths, native, evidence, UiTimings());
                try
                {
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    Click(Ui<Button>(window, "DirectLabArmButton"));
                    Check.True(WaitFor(window, delegate { return window.DirectLabArmed; }, 2000), "armed");
                    Check.False(Ui<Button>(window, "DirectLabPickFileButton").IsEnabled, "picker disabled while armed");
                    Check.False(File.Exists(DirectLabSelectionPaths.SelectionFilePath(paths.AppDataRoot)), "receive needs no local selection publication");

                    const string name = "Budget 2026.xlsx";
                    byte[] payload = Payload(1000, 41);
                    string sha = Sha(payload);
                    string statusPath = DirectLabPaths.StatusPath(paths.AppDataRoot);
                    WriteRequest(paths, BuildSelectedRequest(Session, 1, "open", false, name, sha, payload.Length, 0, 0, DirectLabClock.NowMs()));
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabConfirmPanel").Visibility == Visibility.Visible; }, 2500), "receive confirm panel");
                    string details = Ui<TextBlock>(window, "DirectLabConfirmDetails").Text;
                    Check.Contains("Receive " + name, details, "receive confirm real name");
                    Check.Contains("1,000 bytes", details, "receive confirm size");
                    Check.Contains("SHA-256: " + sha, details, "receive confirm hash");
                    Click(Ui<Button>(window, "DirectLabConfirmButton"));
                    Check.True(WaitFor(window, delegate { string json = SafeRead(statusPath); return json != null && StatusResult(json) == "pin " + PinA; }, 2500), "receive pin");
                    string receiveDir = DirectLabGeneratedFile.ReceiveDirectoryPath(paths.AppDataRoot, Session);
                    Check.True(Directory.Exists(receiveDir), "private received folder exists");
                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "DirectLabSavePanel").Visibility, "save panel hidden before verification");

                    WriteRequest(paths, BuildSelectedRequest(Session, 2, "start", false, name, sha, payload.Length, 1, 1, DirectLabClock.NowMs(), 0, PinB));
                    Check.True(WaitFor(window, delegate { return native.Commands.Any(delegate(string c) { return c.StartsWith("start " + Session + " ", StringComparison.Ordinal); }); }, 2500), "receive start native");
                    string start = native.Commands.First(delegate(string c) { return c.StartsWith("start " + Session + " ", StringComparison.Ordinal); });
                    Check.Equal(15, start.Split(' ').Length, "receive start has final tokens");
                    Check.Equal(Hex(name), start.Split(' ')[13], "receive start NAME_HEX");
                    Check.Equal(sha, start.Split(' ')[14], "receive start SHA256");
                    Check.True(WaitFor(window, delegate { return StatusResult(SafeRead(statusPath)) == "starting"; }, 2500), "receive starting");

                    native.SetStatus("offer " + Hex(name) + " 1000");
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabOfferPanel").Visibility == Visibility.Visible; }, 2500), "offer panel visible");
                    string offerText = Ui<TextBlock>(window, "DirectLabOfferText").Text;
                    Check.Contains(name, offerText, "offer shows real name");
                    Check.Contains("1,000 bytes", offerText, "offer shows size");
                    Check.Contains("bound SHA-256 " + sha, offerText, "offer shows bound hash");
                    Check.Contains("needs your approval", Ui<TextBlock>(window, "DirectLabStateText").Text, "offer asks approval");
                    Thread.Sleep(140);
                    Check.False(native.Commands.Any(delegate(string c) { return c.StartsWith("accept ", StringComparison.Ordinal); }), "offer not auto-accepted");
                    Click(Ui<Button>(window, "DirectLabAcceptButton"));
                    Check.True(WaitFor(window, delegate { return native.Commands.Any(delegate(string c) { return c == "accept " + Session; }); }, 2500), "accept button sends native accept");

                    native.SetStatus("progress 500 1000");
                    Check.True(WaitFor(window, delegate { return Ui<StackPanel>(window, "DirectLabProgressPanel").Visibility == Visibility.Visible && Math.Abs(Ui<ProgressBar>(window, "DirectLabProgress").Value - 500) < 0.01; }, 2500), "receive progress");
                    Check.Contains("Receiving " + name, Ui<TextBlock>(window, "DirectLabProgressText").Text, "receive progress real name");
                    Check.Contains("500 / 1,000 bytes (50%)", Ui<TextBlock>(window, "DirectLabProgressText").Text, "receive progress value");

                    string privatePath = Path.Combine(receiveDir, name);
                    File.WriteAllBytes(privatePath, payload);
                    string receipt = "FastShare Direct receive receipt\nsession=" + Session + "\nsha256=" + sha + "\n";
                    string doneStatus = "done 1000 250000000 " + sha + " " + DirectLabText.HexEncodeUtf8(receipt);
                    native.SetStatus(doneStatus);
                    Check.True(WaitFor(window, delegate { return Ui<Border>(window, "DirectLabResultPanel").Visibility == Visibility.Visible && Ui<TextBlock>(window, "DirectLabResultTitle").Text == "Verified"; }, 2500), "receive verified; status=" + SafeRead(statusPath));
                    string result = Ui<TextBlock>(window, "DirectLabResultDetail").Text;
                    Check.Contains(name, result, "result shows real name");
                    Check.Contains("1,000 bytes", result, "result shows size");
                    Check.Contains("0.250 s", result, "result shows elapsed");
                    Check.Contains(sha, result, "result shows sha");
                    Check.Contains("received and independently verified", result, "result states verified");
                    Check.Equal(receipt, Ui<TextBox>(window, "DirectLabReceiptBox").Text, "receipt shown verbatim");
                    Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "DirectLabSavePanel").Visibility, "save panel visible after verified private receipt");
                    // Save As is gated until the supervisor's matching close request is acknowledged ok.
                    Check.False(Ui<Button>(window, "DirectLabSaveAsButton").IsEnabled, "Save As gated before close acknowledgement");
                    Check.Contains("Wait for supervisor cleanup", Ui<TextBlock>(window, "DirectLabSaveAsText").Text, "guidance to wait for supervisor cleanup");
                    Check.Contains("close acknowledgement", Ui<TextBlock>(window, "DirectLabSaveAsText").Text, "guidance names close acknowledgement");
                    int pickerCalls = 0;
                    window.DirectLabSavePickerOverride = delegate(string suggestedName) { pickerCalls++; return Path.Combine(temp.Path, "should-not-exist.bin"); };
                    Click(Ui<Button>(window, "DirectLabSaveAsButton"));
                    Check.Equal(0, pickerCalls, "Save As opens no dialog before close acknowledgement");
                    Check.False(File.Exists(Path.Combine(temp.Path, "should-not-exist.bin")), "nothing saved before close acknowledgement");

                    // A close request with any changed binding (port here) is ignored and still does not unlock Save As.
                    string badClose = BuildSelectedRequest(Session, 3, "close", false, name, sha, payload.Length, 2, 2, DirectLabClock.NowMs()).Replace("\"port\":9440", "\"port\":9441");
                    WriteRequest(paths, badClose);
                    Thread.Sleep(120);
                    Check.Equal(doneStatus, StatusResult(SafeRead(statusPath)), "mismatched close does not acknowledge");
                    Check.False(Ui<Button>(window, "DirectLabSaveAsButton").IsEnabled, "Save As still gated after mismatched close");
                    Check.Contains("Wait for supervisor cleanup", Ui<TextBlock>(window, "DirectLabSaveAsText").Text, "guidance persists after mismatched close");

                    // The matching selected close request verifies native close and writes ok, unlocking Save As.
                    WriteRequest(paths, BuildSelectedRequest(Session, 4, "close", false, name, sha, payload.Length, 2, 2, DirectLabClock.NowMs()));
                    Check.True(WaitFor(window, delegate { return StatusResult(SafeRead(statusPath)) == "ok"; }, 2500), "matching selected close acknowledged ok; status=" + SafeRead(statusPath));
                    Check.True(WaitFor(window, delegate { return Ui<Button>(window, "DirectLabSaveAsButton").IsEnabled; }, 2500), "Save As unlocked after close acknowledgement");
                    Check.NotContains("Wait for supervisor cleanup", Ui<TextBlock>(window, "DirectLabSaveAsText").Text, "wait guidance replaced after close acknowledgement");
                    Check.Contains(name, Ui<TextBlock>(window, "DirectLabSaveAsText").Text, "save hint names the file");
                    Check.Equal("Verified", Ui<TextBlock>(window, "DirectLabResultTitle").Text, "verified result retained after close acknowledgement");
                    Check.True(File.Exists(privatePath), "private receipt still present after close acknowledgement");

                    string suggested = null;
                    window.DirectLabSavePickerOverride = delegate(string suggestedName) { suggested = suggestedName; return null; };
                    Click(Ui<Button>(window, "DirectLabSaveAsButton"));
                    Check.Equal(name, suggested, "Save As suggests the original basename");
                    Check.Contains("Save cancelled", Ui<TextBlock>(window, "DirectLabSaveAsText").Text, "save cancel message");
                    Check.True(File.Exists(privatePath), "private receipt kept after save cancel");

                    window.DirectLabSavePickerOverride = delegate(string suggestedName) { return receiveDir; };
                    Click(Ui<Button>(window, "DirectLabSaveAsButton"));
                    Check.Contains("Save failed", Ui<TextBlock>(window, "DirectLabSaveAsText").Text, "directory destination refused");
                    Check.True(File.Exists(privatePath), "private receipt kept after failed save");

                    string saveDir = Path.Combine(temp.Path, "Saved by user");
                    Directory.CreateDirectory(saveDir);
                    string destination = Path.Combine(saveDir, "My budget.xlsx");
                    window.DirectLabSavePickerOverride = delegate(string suggestedName) { return destination; };
                    Click(Ui<Button>(window, "DirectLabSaveAsButton"));
                    Check.True(File.Exists(destination), "Save As wrote destination");
                    Check.True(File.ReadAllBytes(destination).SequenceEqual(payload), "saved bytes match verified receipt");
                    Check.Contains("Saved a verified copy", Ui<TextBlock>(window, "DirectLabSaveAsText").Text, "saved confirmation text");
                    Check.Contains(destination, Ui<TextBlock>(window, "DirectLabSaveAsText").Text, "saved text shows destination");
                    Check.True(File.Exists(privatePath), "private receipt remains after save");
                    Check.Equal("Verified", Ui<TextBlock>(window, "DirectLabResultTitle").Text, "result stays verified after save");

                    string destination2 = Path.Combine(saveDir, "second copy.xlsx");
                    window.DirectLabSavePickerOverride = delegate(string suggestedName) { return destination2; };
                    Click(Ui<Button>(window, "DirectLabSaveAsButton"));
                    Check.True(File.Exists(destination2) && File.ReadAllBytes(destination2).SequenceEqual(payload), "second Save As copy");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        private static void UiSelectionClearRestartFolderAndFailures()
        {
            using (TempDir temp = new TempDir("direct-selected-ui-pick"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "LocalAppData"));
                string staleDir = DirectLabSelectionPaths.StagingDirectory(paths.AppDataRoot);
                Directory.CreateDirectory(staleDir);
                File.WriteAllText(Path.Combine(staleDir, "stale.txt"), "stale");
                File.WriteAllText(DirectLabSelectionPaths.SelectionFilePath(paths.AppDataRoot), "{\"version\":1,\"bytes\":1,\"name_hex\":\"61\",\"sha256\":\"" + new string('a', 64) + "\"}");
                MainWindow window = OpenLabWindow(paths, new SelectedFakeNative(), new SelectedFakeEvidence(), UiTimings());
                try
                {
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    Check.False(File.Exists(DirectLabSelectionPaths.SelectionFilePath(paths.AppDataRoot)), "startup invalidates stale selection.json");
                    Check.False(Directory.Exists(staleDir), "startup invalidates stale staging");
                    Button pickFile = Ui<Button>(window, "DirectLabPickFileButton");
                    Button pickFolder = Ui<Button>(window, "DirectLabPickFolderButton");
                    Button clear = Ui<Button>(window, "DirectLabClearSelectionButton");
                    TextBlock selText = Ui<TextBlock>(window, "DirectLabSelectionText");
                    Check.Contains("No local file selected", selText.Text, "stale selection is not shown");

                    string folder = Path.Combine(temp.Path, "Trip photos");
                    Directory.CreateDirectory(Path.Combine(folder, "day 1"));
                    File.WriteAllBytes(Path.Combine(folder, "first.txt"), Encoding.UTF8.GetBytes("first"));
                    File.WriteAllBytes(Path.Combine(folder, "day 1", "second.txt"), Encoding.UTF8.GetBytes("second"));
                    window.DirectLabFolderPickerOverride = delegate { return folder; };
                    Click(pickFolder);
                    string selectionFile = DirectLabSelectionPaths.SelectionFilePath(paths.AppDataRoot);
                    Check.True(File.Exists(selectionFile), "folder picker publishes selection.json");
                    DirectLabLocalSelection read;
                    string error;
                    Check.True(DirectLabSelectionStore.TryReadPublished(paths.AppDataRoot, out read, out error), "folder selection readable: " + error);
                    Check.Equal("Trip photos.zip", read.Name, "folder selection published as portable ZIP");
                    string stagedZip = DirectLabSelectionPaths.StagedSnapshotPath(paths.AppDataRoot, read.Name);
                    Check.True(File.Exists(stagedZip), "zip snapshot exists");
                    Check.Equal(new FileInfo(stagedZip).Length, (long)read.Bytes, "zip bytes in selection");
                    Check.Equal(Sha(File.ReadAllBytes(stagedZip)), read.Sha256, "zip sha in selection");
                    Check.Contains("Trip photos.zip", selText.Text, "summary shows zip name");
                    Check.Contains(read.Sha256, selText.Text, "summary shows zip hash");
                    string json = File.ReadAllText(selectionFile, Encoding.UTF8);
                    Check.False(json.Contains("Trip photos"), "selection.json carries no path or plain name");
                    Check.True(clear.IsEnabled, "clear enabled with selection");

                    Click(clear);
                    Check.False(File.Exists(selectionFile), "clear removes selection.json");
                    Check.False(File.Exists(stagedZip), "clear removes staged zip");
                    Check.False(Directory.Exists(DirectLabSelectionPaths.StagingDirectory(paths.AppDataRoot)), "clear removes staging directory");
                    Check.False(clear.IsEnabled, "clear disabled after clearing");
                    Check.Contains("No local file selected", selText.Text, "summary cleared");

                    string bigDir = Path.Combine(temp.Path, "big");
                    Directory.CreateDirectory(bigDir);
                    string bigFile = Path.Combine(bigDir, "huge.bin");
                    CreateOversizeSparseFile(bigFile);
                    window.DirectLabFilePickerOverride = delegate { return new string[] { bigFile }; };
                    Click(pickFile);
                    Check.False(File.Exists(selectionFile), "too-large selection publishes nothing");
                    Check.False(Directory.Exists(DirectLabSelectionPaths.StagingDirectory(paths.AppDataRoot)), "too-large selection leaves no staging");
                    Check.Contains("rejected", selText.Text, "rejection shown");
                    Check.Contains("selection_too_large", selText.Text, "rejection reason shown");
                    Check.False(clear.IsEnabled, "clear disabled after failure");

                    string fixtureSource = Path.Combine(bigDir, "direct-test.bin");
                    File.WriteAllBytes(fixtureSource, Payload(32, 1));
                    window.DirectLabFilePickerOverride = delegate { return new string[] { fixtureSource }; };
                    Click(pickFile);
                    Check.False(File.Exists(selectionFile), "fixture-named local file publishes nothing");
                    Check.Contains("name_is_generated_fixture", selText.Text, "fixture rejection reason shown");

                    string goodSource = Path.Combine(bigDir, "notes.txt");
                    File.WriteAllBytes(goodSource, Payload(128, 2));
                    window.DirectLabFilePickerOverride = delegate { return new string[] { goodSource }; };
                    Click(pickFile);
                    Check.True(File.Exists(selectionFile), "valid selection published before close");
                    Check.True(File.Exists(Path.Combine(DirectLabSelectionPaths.StagingDirectory(paths.AppDataRoot), "notes.txt")), "snapshot exists before close");
                }
                finally
                {
                    window.Close();
                }
                Check.False(File.Exists(DirectLabSelectionPaths.SelectionFilePath(paths.AppDataRoot)), "closing/restart invalidates selection.json");
                Check.False(Directory.Exists(DirectLabSelectionPaths.StagingDirectory(paths.AppDataRoot)), "closing/restart removes staged snapshot");
                MainWindow second = OpenLabWindow(paths, new SelectedFakeNative(), new SelectedFakeEvidence(), UiTimings());
                try
                {
                    second.SetAdvancedExpanded(true);
                    Pump(second);
                    Check.Contains("No local file selected", Ui<TextBlock>(second, "DirectLabSelectionText").Text, "restarted window starts without a selection");
                }
                finally
                {
                    second.Close();
                }
            }
        }

        // ============================ helpers ============================

        private static void StartSelectedReceive(BridgeHarness h, string name, string sha, int bytes)
        {
            h.Arm();
            h.WriteRequestAtomic(BuildSelectedRequest(Session, 1, "open", false, name, sha, bytes, 0, 0, DirectLabClock.NowMs()));
            Check.True(h.WaitSnapshot(delegate(DirectLabSnapshot s) { return s.Phase == DirectLabPhase.AwaitingConfirmation && s.Selected && !s.Send; }), "selected receive open; ignored=" + h.Snapshot.LastIgnored);
            h.Bridge.ConfirmSession();
            Check.True(h.WaitStatus(delegate(string r) { return r == "pin " + PinA; }), "selected receive pin");
            h.WriteRequestAtomic(BuildSelectedRequest(Session, 2, "start", false, name, sha, bytes, 1, 1, DirectLabClock.NowMs(), 0, PinB));
            Check.True(h.WaitStatus(delegate(string r) { return r == "starting"; }), "selected receive start; status=" + h.ReadStatus() + " ignored=" + h.Snapshot.LastIgnored);
        }

        private static DirectLabTimings UiTimings()
        {
            return new DirectLabTimings
            {
                WorkerTickMs = 5,
                EvidenceIntervalMs = 40,
                EvidenceMaxAgeMs = 500,
                ActiveHeartbeatMs = 5000,
                ConfirmTimeoutMs = 5000,
                StartTimeoutMs = 5000,
                StatusPollMs = 10,
                StatusLostMs = 1500,
                CancelGraceMs = 120,
                JoinTimeoutMs = 2500
            };
        }

        private static byte[] Payload(int length, int seed)
        {
            byte[] data = new byte[length];
            for (int i = 0; i < length; i++) data[i] = (byte)((i * 31 + seed) % 251);
            return data;
        }

        private static string Sha(byte[] data)
        {
            using (SHA256 hasher = SHA256.Create()) return DirectLabText.ToLowerHex(hasher.ComputeHash(data));
        }

        private static string Hex(string value)
        {
            return DirectLabText.HexEncodeUtf8(value);
        }

        private static DirectLabLocalSelection StageAndPublish(EnginePaths paths, string sourceDir, string name, byte[] payload)
        {
            Directory.CreateDirectory(sourceDir);
            string source = Path.Combine(sourceDir, name);
            File.WriteAllBytes(source, payload);
            DirectLabLocalSelection selection;
            string error;
            Check.True(DirectLabSelectionStore.TryStage(paths.AppDataRoot, new string[] { source }, out selection, out error), "stage " + name + ": " + error);
            Check.True(DirectLabSelectionStore.TryPublish(paths.AppDataRoot, selection, out error), "publish " + name + ": " + error);
            return selection;
        }

        private static string BuildRequest(string session, long seq, string op, bool send, string localIp, string peerIp, int port,
            string peerPin, long bytes, long androidSeq, long windowsSeq, long issuedMs, long ageMs, string flags = "11111")
        {
            return "{\"session\":\"" + session + "\",\"seq\":" + seq.ToString(CultureInfo.InvariantCulture)
                + ",\"op\":\"" + op + "\",\"send\":" + (send ? "true" : "false")
                + ",\"local_ip\":\"" + localIp + "\",\"peer_ip\":\"" + peerIp + "\""
                + ",\"port\":" + port.ToString(CultureInfo.InvariantCulture)
                + ",\"peer_pin\":\"" + peerPin + "\""
                + ",\"bytes\":" + bytes.ToString(CultureInfo.InvariantCulture)
                + ",\"android_seq\":" + androidSeq.ToString(CultureInfo.InvariantCulture)
                + ",\"windows_seq\":" + windowsSeq.ToString(CultureInfo.InvariantCulture)
                + ",\"issued_ms\":" + issuedMs.ToString(CultureInfo.InvariantCulture)
                + ",\"age_ms\":" + ageMs.ToString(CultureInfo.InvariantCulture)
                + ",\"flags\":\"" + flags + "\"}";
        }

        private static string BuildSelectedRequest(string session, long seq, string op, bool send, string name, string sha256, long bytes,
            long androidSeq, long windowsSeq, long issuedMs, long ageMs = 0, string peerPin = "", string flags = "11111")
        {
            string json = BuildRequest(session, seq, op, send, LocalIp, PeerIp, 9440, peerPin, bytes, androidSeq, windowsSeq, issuedMs, ageMs, flags);
            return json.Substring(0, json.Length - 1) + ",\"name_hex\":\"" + Hex(name) + "\",\"sha256\":\"" + sha256 + "\"}";
        }

        private static string RemoveKey(string json, string key)
        {
            string marker = "\"" + key + "\":";
            int start = json.IndexOf(marker, StringComparison.Ordinal);
            if (start < 0) throw new Exception("key not found: " + key);
            int end = json.IndexOf(',', start);
            if (end < 0)
            {
                int close = json.LastIndexOf('}');
                int previousComma = json.LastIndexOf(',', close);
                return json.Substring(0, previousComma) + json.Substring(close);
            }
            return json.Substring(0, start) + json.Substring(end + 1);
        }

        private static string StatusResult(string json)
        {
            if (json == null) return null;
            const string marker = "\"result\":\"";
            int start = json.IndexOf(marker, StringComparison.Ordinal);
            if (start < 0) return null;
            start += marker.Length;
            int end = json.IndexOf('"', start);
            if (end < 0) return null;
            return json.Substring(start, end - start);
        }

        private static long StatusSeq(string json)
        {
            if (json == null) return -1;
            const string marker = "\"seq\":";
            int start = json.IndexOf(marker, StringComparison.Ordinal);
            if (start < 0) return -1;
            start += marker.Length;
            int end = start;
            while (end < json.Length && json[end] >= '0' && json[end] <= '9') end++;
            long value;
            if (end == start || !long.TryParse(json.Substring(start, end - start), NumberStyles.None, CultureInfo.InvariantCulture, out value)) return -1;
            return value;
        }

        private static string SafeRead(string path)
        {
            try { return File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8) : null; }
            catch (IOException) { return null; }
        }

        private static void WriteRequest(EnginePaths paths, string json)
        {
            Directory.CreateDirectory(DirectLabPaths.BridgeDirectory(paths.AppDataRoot));
            AtomicFile.WriteAllBytesAtomic(DirectLabPaths.RequestPath(paths.AppDataRoot), new UTF8Encoding(false).GetBytes(json));
        }

        private sealed class BridgeHarness : IDisposable
        {
            internal readonly TempDir Temp;
            internal readonly EnginePaths Paths;
            internal readonly SelectedFakeNative Native;
            internal readonly SelectedFakeEvidence Evidence;
            internal readonly DirectLabBridge Bridge;
            internal readonly DirectLabTimings Timings;

            internal BridgeHarness(DirectLabTimings timings = null)
            {
                Temp = new TempDir("direct-selected-bridge");
                Paths = new EnginePaths(Path.Combine(Temp.Path, "LocalAppData"));
                Native = new SelectedFakeNative();
                Evidence = new SelectedFakeEvidence();
                Timings = timings ?? new DirectLabTimings
                {
                    WorkerTickMs = 5,
                    EvidenceIntervalMs = 25,
                    StatusPollMs = 8,
                    ConfirmTimeoutMs = 5000,
                    StartTimeoutMs = 5000,
                    CancelGraceMs = 120,
                    JoinTimeoutMs = 2500
                };
                Bridge = new DirectLabBridge(Paths, Native, Evidence, Timings, delegate(DirectLabSnapshot s) { });
            }

            internal DirectLabSnapshot Snapshot { get { return Bridge.Snapshot; } }
            internal string RequestPath { get { return DirectLabPaths.RequestPath(Paths.AppDataRoot); } }
            internal string StatusPath { get { return DirectLabPaths.StatusPath(Paths.AppDataRoot); } }

            internal void Arm()
            {
                string error;
                Check.True(Bridge.TryArm(out error), "arm failed: " + error);
            }

            internal void WriteRequestAtomic(string json)
            {
                Directory.CreateDirectory(DirectLabPaths.BridgeDirectory(Paths.AppDataRoot));
                AtomicFile.WriteAllBytesAtomic(RequestPath, new UTF8Encoding(false).GetBytes(json));
            }

            internal string ReadStatus()
            {
                try { return File.Exists(StatusPath) ? File.ReadAllText(StatusPath, Encoding.UTF8) : null; }
                catch (IOException) { return null; }
            }

            internal bool WaitFor(Func<bool> condition, int timeoutMilliseconds = 3000)
            {
                Stopwatch watch = Stopwatch.StartNew();
                while (watch.ElapsedMilliseconds < timeoutMilliseconds)
                {
                    if (condition()) return true;
                    Thread.Sleep(5);
                }
                return condition();
            }

            internal bool WaitStatus(Func<string, bool> predicate, int timeoutMilliseconds = 3000)
            {
                return WaitFor(delegate
                {
                    string json = ReadStatus();
                    return json != null && predicate(StatusResult(json));
                }, timeoutMilliseconds);
            }

            internal bool WaitSnapshot(Func<DirectLabSnapshot, bool> predicate, int timeoutMilliseconds = 3000)
            {
                return WaitFor(delegate { return predicate(Bridge.Snapshot); }, timeoutMilliseconds);
            }

            public void Dispose()
            {
                try { Bridge.Dispose(); } catch (Exception) { }
                Temp.Dispose();
            }
        }

        private sealed class SelectedFakeNative : IDirectNativeClient
        {
            private readonly object _gate = new object();
            private readonly List<string> _commands = new List<string>();
            private string _status = "idle";
            private string _pin = PinA;

            internal string[] Commands
            {
                get { lock (_gate) { return _commands.ToArray(); } }
            }

            internal void SetStatus(string status)
            {
                lock (_gate) { _status = status; }
            }

            public bool TryExecute(string command, out string response, out string error)
            {
                response = null;
                error = null;
                lock (_gate)
                {
                    _commands.Add(command);
                    string[] parts = command.Split(' ');
                    switch (parts[0])
                    {
                        case "open":
                            response = "pin " + _pin;
                            return true;
                        case "start":
                            _status = "starting";
                            response = "ok";
                            return true;
                        case "renew":
                            response = "ok";
                            return true;
                        case "accept":
                        case "decline":
                            response = "ok";
                            return true;
                        case "cancel":
                            _status = "idle";
                            response = "ok";
                            return true;
                        case "close":
                            _status = "idle";
                            response = "ok";
                            return true;
                        case "timing":
                            response = "error invalid";
                            return true;
                        case "status":
                            response = _status;
                            return true;
                        default:
                            error = "unexpected_command";
                            return false;
                    }
                }
            }

            public void Dispose()
            {
            }
        }

        private sealed class SelectedFakeEvidence : IDirectEvidenceSource
        {
            private long _sequence;
            internal volatile bool Healthy = true;
            internal volatile string Reason = "ok";
            internal volatile int DurationMs = 0;

            public DirectEvidenceSample Sample(string localIp, string peerIp)
            {
                bool healthy = Healthy;
                return new DirectEvidenceSample
                {
                    Sequence = Interlocked.Increment(ref _sequence),
                    TakenAtMs = 0,
                    DurationMs = DurationMs,
                    Foreground = healthy,
                    RouteMatched = healthy,
                    AdapterMatched = healthy,
                    Reason = healthy ? "ok" : Reason
                };
            }

            public void Dispose()
            {
            }
        }

        private sealed class SelectedLabSuggester : IWifiAddressSuggester
        {
            public bool TrySuggest(out string address, out string reason)
            {
                address = null;
                reason = "No active Wi-Fi IPv4 address was found.";
                return false;
            }
        }

        private static void EnsureApplication()
        {
            if (Application.Current == null)
            {
                _application = new Application();
                _application.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            }
        }

        private static MainWindow OpenLabWindow(EnginePaths paths, IDirectNativeClient native, IDirectEvidenceSource evidence, DirectLabTimings timings)
        {
            EnsureApplication();
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
            MainWindow window = new MainWindow(paths, new SelectedLabSuggester());
            window.WiFiBandDetectorOverride = new StubWiFiBandDetector();
            window.AnimationsOverride = false;
            window.FitToWorkAreaOnShow = false;
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.Left = -32000;
            window.Top = -32000;
            window.ShowInTaskbar = false;
            window.ShowActivated = false;
            window.Width = 920;
            window.Height = 740;
            window.DirectLabNativeOverride = native;
            window.DirectLabEvidenceOverride = evidence;
            window.DirectLabTimingsOverride = timings;
            window.Show();
            Pump(window);
            return window;
        }

        private static void Pump(MainWindow window)
        {
            window.UpdateLayout();
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
        }

        private static bool WaitFor(MainWindow window, Func<bool> condition, int timeoutMilliseconds)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMilliseconds)
            {
                window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                window.UpdateLayout();
                if (condition()) return true;
                Thread.Sleep(8);
            }
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
            return condition();
        }

        private static T Ui<T>(MainWindow window, string name) where T : class
        {
            T element = window.RootVisual.FindName(name) as T;
            Check.True(element != null, "Missing UI element: " + name);
            return element;
        }

        private static void Click(Button button)
        {
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent, button));
        }
    }
}
