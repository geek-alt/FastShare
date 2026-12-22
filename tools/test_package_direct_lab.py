"""Offline tests for package_direct_lab using dummy fixture artifacts only."""
from __future__ import annotations

import contextlib
import hashlib
import io
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import package_direct_lab as pkg

SOURCE_NS = 1_700_000_000_000_000_000
ARTIFACT_NS = SOURCE_NS + 60_000_000_000
TEST_ONLY_NS = ARTIFACT_NS + 30_000_000_000
SECRET_SENTINEL = "FIXTURE-EXCLUDED-SECRET-7f3a"
PRIVATE_KEY_MARKER = "-----BEGIN PRIVATE KEY-----"


def write_file(root: Path, rel: str, data: bytes, mtime_ns: int = SOURCE_NS) -> Path:
    target = root.joinpath(*rel.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    os.utime(target, ns=(mtime_ns, mtime_ns))
    return target


class Fixture:
    WINDOWS_DIR = "apps/windows/bin-direct-selected"
    APK = "apps/android/app/build/outputs/apk/debug/app-debug.apk"
    WINDOWS_DATA = {
        "FastShare.exe": b"MZ-dummy-fastshare-exe\x00\x01",
        "ftx.exe": b"MZ-dummy-ftx-exe\x00\x02",
        "fastshare_engine.dll": b"MZ-dummy-engine-dll\x00\x03",
    }
    HELPER_DATA = {
        "tools/wifi_direct_windows/bin/DirectBridge.exe": b"MZ-dummy-direct-bridge\x00\x04",
        "tools/wifi_direct_windows/bin/PassiveMonitor.exe": b"MZ-dummy-passive-monitor\x00\x05",
        "tools/wifi_direct_windows/bin/FastShare.WiFiDirect.Windows.dll": b"MZ-dummy-wifi-direct-dll\x00\x06",
    }
    APK_DATA = b"PK\x03\x04-dummy-lab-apk\x00\x07"

    SCRIPTS = {
        "tools/direct_lab_run.py": (
            '"""Dummy lab entry."""\n'
            "import direct_lab_trial\n"
            "import direct_lab_focus\n"
            "import direct_ledger\n"
            "from direct_activity_log import ActivityLog\n"
            "from direct_selected import parse_selection\n"
        ),
        "tools/direct_activity_log.py": (
            '"""Dummy bounded activity diagnostics."""\n'
            "class ActivityLog:\n"
            "    pass\n"
        ),
        "tools/direct_lab_trial.py": (
            "import direct_bridge\n"
            "import direct_ledger\n"
            "from verify_receipt import verify\n"
        ),
        "tools/direct_lab_focus.py": "import direct_fast_monitor\n",
        "tools/direct_fast_monitor.py": (
            'DIRECT_LAB_FOREGROUND_APP = "apps/windows/bin-direct-file/FastShare.exe"\n'
        ),
        "tools/direct_bridge.py": '"""Dummy bridge."""\n',
        "tools/direct_ledger.py": '"""Dummy ledger module; no database."""\nCAP = 10000000\n',
        "tools/direct_desktop.py": (
            "import direct_lab_run\n"
            "from direct_lab_run import main as lab_main\n"
        ),
        "tools/direct_selected.py": (
            "import custom_dep\n"
            "from direct_file_session import validate_selection\n"
        ),
        "tools/direct_file_session.py": "from verify_receipt import verify\n",
        "tools/direct_parallel_reads.py": '"""Runtime helper."""\n',
        "tools/android_continuity.py": '"""Runtime helper."""\n',
        "tools/windows_continuity.py": '"""Runtime helper."""\n',
        "tools/custom_dep.py": '"""Transitive local dependency imported by selected."""\n',
        "tools/verify_receipt.py": '"""Offline verifier; requires cryptography."""\n',
    }

    REQUIREMENT_FILES = {
        "tools/direct-selection-aeps.ps1": b"# read-only selection helper\n",
        "tools/direct_restoration_probe.ps1": b"# read-only restoration helper\n",
        "tools/start-direct-lab.ps1": b"#requires -Version 5.1\n# dummy launcher\n",
        "docs/DIRECT-CONTROL.md": b"# Direct control\n\nDummy offline documentation.\n",
        "LICENSE": b"Dummy license text for packaging tests.\n",
    }

    SOURCE_FILES = {
        "apps/windows/src/MainWindow.xaml.cs": b"// dummy windows view\n",
        "apps/windows/build.ps1": b"# dummy windows build\n",
        "tools/wifi_direct_windows/src/host/Program.cs": b"// dummy helper source\n",
        "tools/wifi_direct_windows/build.ps1": b"# dummy helper build\n",
        "Cargo.toml": b"[workspace]\n",
        "Cargo.lock": b"version = 3\n",
        "rust-toolchain.toml": b"[toolchain]\n",
        "crates/ftx-cli/src/main.rs": b"fn main() {}\n",
        "crates/ftx-jni/src/lib.rs": b"// dummy jni engine source\n",
        "apps/android/build.gradle.kts": b"// dummy root gradle\n",
        "apps/android/app/build.gradle.kts": b"// dummy app gradle\n",
        "apps/android/settings.gradle.kts": b"// dummy settings\n",
        "apps/android/gradle.properties": b"org.gradle.jvmargs=-Xmx1g\n",
        "apps/android/app/src/main/AndroidManifest.xml": b"<manifest />\n",
        "apps/android/app/src/debug/java/com/fastshare/app/DirectFileSelection.java": (
            b"// dummy debug selection\n"
        ),
    }

    EXCLUDED = {
        "tools/test_direct_desktop.py": f'SECRET = "{SECRET_SENTINEL}"\n'.encode("ascii"),
        "tools/test_direct_lab_run.py": b"# excluded test\n",
        "tools/test_direct_selected.py": b"# excluded test\n",
        "tools/direct_dll_smoke.py": b"# excluded smoke test\n",
        "tools/direct_jni_smoke.py": b"# excluded smoke test\n",
        "tools/direct_idle_pair.py": b"# excluded diagnostic\n",
        "tools/direct_uid_route.py": b"# excluded diagnostic\n",
        "tools/direct_usb_control.py": b"# excluded usb experiment\n",
        "tools/direct_experiment.py": b"# excluded unrelated experiment\n",
        "tools/__pycache__/direct_lab_run.cpython-312.pyc": b"\x00\x01\x02compiled",
        "tools/direct-bridge/selection.json": b'{"version":1}\n',
        "lab-direct.log": f"{SECRET_SENTINEL}\n".encode("ascii"),
        "direct-trials.sqlite3": b"SQLite format 3\x00" + SECRET_SENTINEL.encode("ascii"),
        ".env": f"TOKEN={SECRET_SENTINEL}\n".encode("ascii"),
    }

    def __init__(self, root: Path) -> None:
        self.root = root
        for rel, data in self.SOURCE_FILES.items():
            write_file(root, rel, data, SOURCE_NS)
        for rel, text in self.SCRIPTS.items():
            write_file(root, rel, text.encode("utf-8"), SOURCE_NS)
        for rel, data in self.REQUIREMENT_FILES.items():
            write_file(root, rel, data, SOURCE_NS)
        for rel, data in self.EXCLUDED.items():
            write_file(root, rel, data, SOURCE_NS)
        # Android unit-test sources do not feed the APK and must not trigger stale checks.
        write_file(
            root,
            "apps/android/app/src/test/java/TestOnly.java",
            b"// newer unit-test source only\n",
            TEST_ONLY_NS,
        )
        for name, data in self.WINDOWS_DATA.items():
            write_file(root, f"{self.WINDOWS_DIR}/{name}", data, ARTIFACT_NS)
        write_file(root, f"{self.WINDOWS_DIR}/FastShare.Tests.exe", b"MZ-excluded-tests\x00", ARTIFACT_NS)
        write_file(root, f"{self.WINDOWS_DIR}/preview.png", SECRET_SENTINEL.encode("ascii"), ARTIFACT_NS)
        write_file(root, f"{self.WINDOWS_DIR}/test-run.log", SECRET_SENTINEL.encode("ascii"), ARTIFACT_NS)
        for rel, data in self.HELPER_DATA.items():
            write_file(root, rel, data, ARTIFACT_NS)
        write_file(
            root,
            "tools/wifi_direct_windows/bin/DirectBridge.Tests.exe",
            b"MZ-excluded-helper-tests\x00",
            ARTIFACT_NS,
        )
        write_file(root, self.APK, self.APK_DATA, ARTIFACT_NS)
        # Optional upstream outputs may exist; these older ones are not stale.
        write_file(root, "target/release/ftx.exe", b"MZ-upstream-ftx\x00", SOURCE_NS)
        write_file(root, "target/release/ftx_cli.dll", b"MZ-upstream-dll\x00", SOURCE_NS)


class PackageDirectLabTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory(prefix="fastshare-package-test-")
        self.addCleanup(self._temp.cleanup)
        temp_root = Path(self._temp.name)
        self.root = temp_root / "repo"
        self.root.mkdir()
        self.out_dir = temp_root / "out"
        self.out_dir.mkdir()
        self.output = self.out_dir / "FastShare-DirectLab.zip"
        Fixture(self.root)

    def build(self, output: Path | None = None) -> pkg.PackageResult:
        return pkg.build_archive(
            self.root,
            Fixture.WINDOWS_DIR,
            Fixture.APK,
            output or self.output,
        )

    def set_mtime(self, rel: str, mtime_ns: int) -> Path:
        target = self.root.joinpath(*rel.split("/"))
        os.utime(target, ns=(mtime_ns, mtime_ns))
        return target

    def test_archive_layout_maps_windows_and_includes_required_runtime(self) -> None:
        result = self.build()
        self.assertTrue(self.output.is_file())
        with zipfile.ZipFile(self.output) as archive:
            names = archive.namelist()
            self.assertEqual(names, sorted(names))
            self.assertEqual(tuple(names), result.entries)
            self.assertEqual(hashlib.sha256(self.output.read_bytes()).hexdigest(), result.sha256)
            self.assertEqual(self.output.stat().st_size, result.size)

            required = [
                "LICENSE",
                "README.txt",
                "SHA256SUMS",
                "docs/DIRECT-CONTROL.md",
                "apps/windows/bin-direct-file/FastShare.exe",
                "apps/windows/bin-direct-file/ftx.exe",
                "apps/windows/bin-direct-file/fastshare_engine.dll",
                f"tools/wifi_direct_windows/bin/DirectBridge.exe",
                f"tools/wifi_direct_windows/bin/PassiveMonitor.exe",
                f"tools/wifi_direct_windows/bin/FastShare.WiFiDirect.Windows.dll",
                "tools/direct-selection-aeps.ps1",
                "tools/direct_restoration_probe.ps1",
                "tools/start-direct-lab.ps1",
                "tools/direct_desktop.py",
                "tools/direct_lab_run.py",
                "tools/direct_selected.py",
                "tools/verify_receipt.py",
                Fixture.APK,
            ]
            for name in required:
                self.assertIn(name, names)

            for name, data in Fixture.WINDOWS_DATA.items():
                self.assertEqual(archive.read(f"apps/windows/bin-direct-file/{name}"), data)
            for rel, data in Fixture.HELPER_DATA.items():
                self.assertEqual(archive.read(rel), data)
            self.assertEqual(archive.read(Fixture.APK), Fixture.APK_DATA)

            self.assertFalse(any("bin-direct-selected" in name for name in names))
            for rel in Fixture.EXCLUDED:
                self.assertNotIn(rel, names)
            self.assertNotIn("apps/windows/bin-direct-file/FastShare.Tests.exe", names)
            self.assertNotIn("apps/windows/bin-direct-file/preview.png", names)
            self.assertNotIn("apps/windows/bin-direct-file/test-run.log", names)
            self.assertNotIn("tools/wifi_direct_windows/bin/DirectBridge.Tests.exe", names)

            python_names = {
                name for name in names
                if name.startswith("tools/") and name.endswith(".py")
            }
            expected_python = {
                "tools/direct_desktop.py",
                "tools/direct_lab_run.py",
                "tools/direct_lab_trial.py",
                "tools/direct_lab_focus.py",
                "tools/direct_fast_monitor.py",
                "tools/direct_activity_log.py",
                "tools/direct_bridge.py",
                "tools/direct_ledger.py",
                "tools/direct_selected.py",
                "tools/direct_file_session.py",
                "tools/direct_parallel_reads.py",
                "tools/android_continuity.py",
                "tools/windows_continuity.py",
                "tools/custom_dep.py",
                "tools/verify_receipt.py",
            }
            self.assertEqual(python_names, expected_python)

            for name in names:
                self.assertFalse(name.startswith("/"), name)
                self.assertNotIn("\\", name)
                self.assertNotIn("..", name.split("/"))
                self.assertIsNone(pkg._DRIVE_PREFIX.match(name), name)
            for name in names:
                self.assertNotIn(SECRET_SENTINEL.encode("ascii"), archive.read(name), name)

    def test_checksums_and_plain_text_instructions(self) -> None:
        self.build()
        with zipfile.ZipFile(self.output) as archive:
            sums = archive.read("SHA256SUMS").decode("ascii")
            self.assertTrue(sums.endswith("\n"))
            rows = []
            for line in sums.splitlines():
                digest, separator, name = line.partition("  ")
                self.assertEqual(separator, "  ")
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
                self.assertNotIn("\\", name)
                rows.append((digest, name))
            expected_names = sorted(
                name for name in archive.namelist() if name != "SHA256SUMS"
            )
            self.assertEqual([name for _, name in rows], expected_names)
            for digest, name in rows:
                self.assertEqual(digest, hashlib.sha256(archive.read(name)).hexdigest(), name)

            readme = archive.read("README.txt").decode("ascii")
            self.assertIn("Prerequisites", readme)
            self.assertIn("existing private Direct ledger SQLite file kept outside this folder", readme)
            self.assertIn("never includes, creates, resets or deletes a ledger", readme)
            self.assertIn("tools\\start-direct-lab.ps1", readme)
            self.assertIn(Fixture.APK, readme)
            self.assertIn("SHA256SUMS", readme)
            self.assertIn("com.fastshare.app.directlab", readme)
            self.assertNotIn(str(self.root), readme)
            self.assertNotIn(str(Path.home()), readme)
            self.assertIsNone(pkg._PRIVATE_PATH.search(readme))
            for name in archive.namelist():
                data = archive.read(name)
                if pkg._is_text_artifact(name):
                    self.assertNotIn(str(self.root).lower().encode("utf-8"), data.lower(), name)
                    self.assertNotIn(str(Path.home()).lower().encode("utf-8"), data.lower(), name)

    def test_zip_metadata_is_fixed_and_archive_is_deterministic(self) -> None:
        first = self.build()
        first_bytes = self.output.read_bytes()
        with zipfile.ZipFile(self.output) as archive:
            for info in archive.infolist():
                self.assertFalse(info.is_dir())
                self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual(info.create_system, 3)
                self.assertEqual(info.external_attr, pkg.ZIP_FILE_MODE)
                self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)
                self.assertEqual(info.extra, b"")
                self.assertEqual(info.comment, b"")

        # Non-input changes (excluded files, artifact copy time, output name) must
        # not change the archive bytes.
        write_file(self.root, "lab-direct.log", b"changed excluded log\n", ARTIFACT_NS + 10_000_000_000)
        self.set_mtime(f"{Fixture.WINDOWS_DIR}/FastShare.exe", ARTIFACT_NS + 5_000_000_000)
        second_output = self.out_dir / "renamed-output.zip"
        second = self.build(second_output)
        self.assertEqual(first_bytes, second_output.read_bytes())
        self.assertEqual(first.sha256, second.sha256)
        self.assertEqual(second.sha256, hashlib.sha256(first_bytes).hexdigest())

    def test_cli_success_and_error_status(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = pkg.main([
                "--repo", str(self.root),
                "--windows-dir", Fixture.WINDOWS_DIR,
                "--apk", Fixture.APK,
                "--output", str(self.output),
            ])
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertTrue(self.output.is_file())
        self.assertIn("Packaged", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")

        (self.root / "tools" / "direct_restoration_probe.ps1").unlink()
        failed_output = self.out_dir / "failed.zip"
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = pkg.main([
                "--repo", str(self.root),
                "--windows-dir", Fixture.WINDOWS_DIR,
                "--apk", Fixture.APK,
                "--output", str(failed_output),
            ])
        self.assertEqual(code, 2)
        self.assertFalse(failed_output.exists())
        self.assertIn("missing artifact", stderr.getvalue())
        self.assertIn("tools/direct_restoration_probe.ps1", stderr.getvalue())

    def test_missing_or_empty_artifacts_fail_without_touching_existing_output(self) -> None:
        required_paths = [
            f"{Fixture.WINDOWS_DIR}/FastShare.exe",
            f"{Fixture.WINDOWS_DIR}/ftx.exe",
            f"{Fixture.WINDOWS_DIR}/fastshare_engine.dll",
            *Fixture.HELPER_DATA.keys(),
            Fixture.APK,
            "tools/direct_desktop.py",
            "tools/direct_lab_run.py",
            "tools/direct_selected.py",
            "tools/verify_receipt.py",
            "tools/direct_activity_log.py",
            "tools/direct-selection-aeps.ps1",
            "tools/direct_restoration_probe.ps1",
            "tools/start-direct-lab.ps1",
            "docs/DIRECT-CONTROL.md",
            "LICENSE",
        ]
        self.output.write_bytes(b"previous-good-archive")
        for rel in required_paths:
            with self.subTest(missing=rel):
                target = self.root.joinpath(*rel.split("/"))
                saved = target.read_bytes()
                stat = target.stat()
                target.unlink()
                try:
                    with self.assertRaises(pkg.PackageError) as caught:
                        self.build()
                    self.assertIn("missing artifact", str(caught.exception))
                    self.assertIn(rel, str(caught.exception))
                    self.assertEqual(self.output.read_bytes(), b"previous-good-archive")
                    self.assertEqual(list(self.out_dir.glob("*.tmp")), [])
                finally:
                    target.write_bytes(saved)
                    os.utime(target, ns=(stat.st_atime_ns, stat.st_mtime_ns))

        ftx_path = self.root / Fixture.WINDOWS_DIR / "ftx.exe"
        saved = ftx_path.read_bytes()
        stat = ftx_path.stat()
        ftx_path.write_bytes(b"")
        try:
            with self.assertRaisesRegex(pkg.PackageError, "empty artifact"):
                self.build()
            self.assertEqual(self.output.read_bytes(), b"previous-good-archive")
        finally:
            ftx_path.write_bytes(saved)
            os.utime(ftx_path, ns=(stat.st_atime_ns, stat.st_mtime_ns))

        windows_path = self.root / Fixture.WINDOWS_DIR
        moved = self.root / "moved-windows-dir"
        windows_path.rename(moved)
        try:
            with self.assertRaisesRegex(pkg.PackageError, "missing artifact directory"):
                self.build()
        finally:
            moved.rename(windows_path)

    def test_stale_artifacts_are_rejected(self) -> None:
        stale_cases = [
            (f"{Fixture.WINDOWS_DIR}/FastShare.exe", "apps/windows/src/MainWindow.xaml.cs"),
            (f"{Fixture.WINDOWS_DIR}/ftx.exe", "Cargo.toml"),
            (f"{Fixture.WINDOWS_DIR}/fastshare_engine.dll", "Cargo.toml"),
            (
                "tools/wifi_direct_windows/bin/DirectBridge.exe",
                "tools/wifi_direct_windows/src/host/Program.cs",
            ),
            (
                "tools/wifi_direct_windows/bin/PassiveMonitor.exe",
                "tools/wifi_direct_windows/src/host/Program.cs",
            ),
            (
                "tools/wifi_direct_windows/bin/FastShare.WiFiDirect.Windows.dll",
                "tools/wifi_direct_windows/src/host/Program.cs",
            ),
            (Fixture.APK, "apps/android/build.gradle.kts"),
        ]
        for rel, expected_source in stale_cases:
            with self.subTest(stale=rel):
                target = self.root.joinpath(*rel.split("/"))
                stat = target.stat()
                os.utime(target, ns=(SOURCE_NS - 1, SOURCE_NS - 1))
                try:
                    with self.assertRaises(pkg.PackageError) as caught:
                        self.build()
                    message = str(caught.exception)
                    self.assertIn("stale artifact", message)
                    self.assertIn(rel, message)
                    self.assertIn(expected_source, message)
                finally:
                    os.utime(target, ns=(stat.st_atime_ns, stat.st_mtime_ns))

        reference = self.root / "target" / "release" / "ftx.exe"
        ref_stat = reference.stat()
        os.utime(reference, ns=(ARTIFACT_NS + 50_000_000_000, ARTIFACT_NS + 50_000_000_000))
        try:
            with self.assertRaisesRegex(pkg.PackageError, "target/release/ftx.exe"):
                self.build()
        finally:
            os.utime(reference, ns=(ref_stat.st_atime_ns, ref_stat.st_mtime_ns))

        # Only test sources are newer than the APK; they must not mark it stale.
        write_file(
            self.root,
            "apps/android/app/src/testDebug/java/NewerUnitTest.java",
            b"// ignored test variant\n",
            ARTIFACT_NS + 60_000_000_000,
        )
        self.build()

    def test_path_arguments_and_extensions_are_validated(self) -> None:
        with self.assertRaisesRegex(pkg.PackageError, "relative to the repository"):
            pkg.build_archive(
                self.root, str(self.root / Fixture.WINDOWS_DIR), Fixture.APK, self.output
            )
        with self.assertRaisesRegex(pkg.PackageError, "inside the repository"):
            pkg.build_archive(
                self.root, "../outside", Fixture.APK, self.output
            )
        with self.assertRaisesRegex(pkg.PackageError, "inside the repository"):
            pkg.build_archive(
                self.root, "apps/../../outside", Fixture.APK, self.output
            )
        with self.assertRaisesRegex(pkg.PackageError, "relative to the repository"):
            pkg.build_archive(
                self.root, Fixture.WINDOWS_DIR, str(self.root / Fixture.APK), self.output
            )
        with self.assertRaisesRegex(pkg.PackageError, "inside the repository"):
            pkg.build_archive(
                self.root, Fixture.WINDOWS_DIR, "../outside.apk", self.output
            )
        bad_apk = "apps/android/app/build/outputs/apk/debug/app-debug.bin"
        write_file(self.root, bad_apk, b"not an apk", ARTIFACT_NS)
        with self.assertRaisesRegex(pkg.PackageError, r"--apk must name an \.apk"):
            pkg.build_archive(self.root, Fixture.WINDOWS_DIR, bad_apk, self.output)
        with self.assertRaisesRegex(pkg.PackageError, r"--output must name a \.zip"):
            pkg.build_archive(
                self.root, Fixture.WINDOWS_DIR, Fixture.APK, self.out_dir / "out.txt"
            )
        directory_output = self.out_dir / "folder.zip"
        directory_output.mkdir()
        with self.assertRaisesRegex(pkg.PackageError, "--output is a directory"):
            pkg.build_archive(self.root, Fixture.WINDOWS_DIR, Fixture.APK, directory_output)
        with self.assertRaisesRegex(pkg.PackageError, "missing artifact directory"):
            pkg.build_archive(
                self.root, "apps/windows/bin-missing", Fixture.APK, self.output
            )
        with self.assertRaisesRegex(pkg.PackageError, "repository directory not found"):
            pkg.build_archive(
                self.root / "absent-repo", Fixture.WINDOWS_DIR, Fixture.APK, self.output
            )
        self.assertFalse(self.output.exists())

    def test_python_dependency_closure_errors_and_dummy_bytes(self) -> None:
        selected = self.root / "tools" / "direct_selected.py"
        original = selected.read_bytes()
        selected.write_bytes(original + b"import direct_missing_dep\n")
        try:
            with self.assertRaisesRegex(
                pkg.PackageError, r"missing Python dependency: tools/direct_missing_dep\.py"
            ):
                self.build()
        finally:
            selected.write_bytes(original)

        selected.write_bytes(original + b"import direct_dll_smoke\n")
        try:
            with self.assertRaisesRegex(pkg.PackageError, "excluded Python module"):
                self.build()
        finally:
            selected.write_bytes(original)

        # Arbitrary dummy bytes in a packaged script must not crash discovery.
        desktop = self.root / "tools" / "direct_desktop.py"
        write_file(self.root, "tools/direct_desktop.py", b"\x00\x01\x02dummy-bytes", SOURCE_NS)
        self.build()
        with zipfile.ZipFile(self.output) as archive:
            self.assertEqual(archive.read("tools/direct_desktop.py"), b"\x00\x01\x02dummy-bytes")
        self.assertIsNotNone(desktop)

    def test_private_paths_and_credentials_in_packaged_text_are_rejected(self) -> None:
        license_path = self.root / "LICENSE"
        original = license_path.read_bytes()
        license_path.write_bytes(original + b"\n" + str(self.root).encode("utf-8") + b"\n")
        try:
            with self.assertRaisesRegex(pkg.PackageError, "private path in artifact: LICENSE"):
                self.build()
        finally:
            license_path.write_bytes(original)

        dep_path = self.root / "tools" / "custom_dep.py"
        original_dep = dep_path.read_bytes()
        dep_path.write_bytes(original_dep + b"\n" + PRIVATE_KEY_MARKER.encode("ascii") + b"\n")
        try:
            with self.assertRaisesRegex(
                pkg.PackageError, "credential material in artifact: tools/custom_dep.py"
            ):
                self.build()
        finally:
            dep_path.write_bytes(original_dep)

        # A sample absolute user-profile path is refused even when it is not this repo.
        license_path.write_bytes(b"Example: C:\\Users\\SomeoneElse\\Documents\\ledger.sqlite3\n")
        try:
            with self.assertRaisesRegex(pkg.PackageError, "private path in artifact: LICENSE"):
                self.build()
        finally:
            license_path.write_bytes(original)

    def test_root_level_start_script_fallback_and_nested_output(self) -> None:
        tools_start = self.root / "tools" / "start-direct-lab.ps1"
        root_start = self.root / "start-direct-lab.ps1"
        tools_start.rename(root_start)
        nested = self.out_dir / "nested" / "deeper" / "lab.zip"
        result = self.build(nested)
        self.assertTrue(nested.is_file())
        self.assertEqual(result.output, nested.resolve())
        with zipfile.ZipFile(nested) as archive:
            self.assertIn("start-direct-lab.ps1", archive.namelist())
            self.assertNotIn("tools/start-direct-lab.ps1", archive.namelist())
            readme = archive.read("README.txt").decode("ascii")
            self.assertIn("-File start-direct-lab.ps1", readme)
            self.assertNotIn("tools\\start-direct-lab.ps1", readme)
        self.assertEqual(list(nested.parent.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
