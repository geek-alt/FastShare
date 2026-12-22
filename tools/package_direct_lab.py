"""Offline, deterministic packager for the Windows + Android Direct lab ZIP.

The packager reads only local build outputs and repository sources. It never
starts a device tool, opens a socket, activates a radio, creates a ledger or
writes outside the requested output ZIP. The archive keeps repository-relative
paths so the extracted tools/start-direct-lab.ps1 finds its fixed companions.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import os
import re
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent

WINDOWS_ARCHIVE_DIR = PurePosixPath("apps/windows/bin-direct-file")
WINDOWS_BINARIES = ("FastShare.exe", "ftx.exe", "fastshare_engine.dll")
WINDOWS_HELPER_BINARIES = (
    "tools/wifi_direct_windows/bin/DirectBridge.exe",
    "tools/wifi_direct_windows/bin/PassiveMonitor.exe",
    "tools/wifi_direct_windows/bin/FastShare.WiFiDirect.Windows.dll",
)
REQUIRED_ENTRY_PYTHON = (
    "direct_desktop.py",
    "direct_lab_run.py",
    "direct_selected.py",
)
REQUIRED_PYTHON = ("verify_receipt.py", "direct_activity_log.py")
# Runtime modules of the selected-file lab. Other direct*.py files (smoke tests,
# USB-only diagnostics, one-off experiments) are deliberately excluded.
KNOWN_RUNTIME_PYTHON = (
    "direct_activity_log.py",
    "direct_android_transport.py",
    "direct_app_reads.py",
    "direct_bounded_probe.py",
    "direct_bridge.py",
    "direct_desktop.py",
    "direct_fast_monitor.py",
    "direct_file_live.py",
    "direct_file_session.py",
    "direct_java_mailbox.py",
    "direct_lab_focus.py",
    "direct_lab_run.py",
    "direct_lab_trial.py",
    "direct_ledger.py",
    "direct_live_collector.py",
    "direct_parallel_reads.py",
    "direct_preservation_live.py",
    "direct_qualification.py",
    "direct_restoration.py",
    "direct_selected.py",
    "direct_selection.py",
    "direct_watchdog.py",
    "verify_receipt.py",
    "android_continuity.py",
    "windows_continuity.py",
)
REQUIRED_TOOL_SCRIPTS = (
    "tools/direct-selection-aeps.ps1",
    "tools/direct_restoration_probe.ps1",
)
START_SCRIPT_CANDIDATES = (
    "tools/start-direct-lab.ps1",
    "start-direct-lab.ps1",
)
REQUIRED_DOCUMENTS = (
    "docs/DIRECT-CONTROL.md",
    "LICENSE",
)
README_NAME = "README.txt"
CHECKSUMS_NAME = "SHA256SUMS"
FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
ZIP_FILE_MODE = 0o100644 << 16

_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")
_LOCAL_IMPORT_PREFIX = re.compile(r"^direct_[a-z0-9_]+$")
_PRIVATE_PATH = re.compile(
    r"(?i)(?:\b[a-z]:[\\/]users[\\/][^\\/\s\"'<>|]+|/(?:home|users)/[^/\s\"'<>]+)"
)
_PRIVATE_KEY_MARKERS = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
)
_TEXT_SUFFIXES = {".py", ".ps1", ".md", ".txt", ".json", ".toml", ".yml", ".yaml"}
_KNOWN_LOCAL_MODULES = frozenset({"verify_receipt", "android_continuity", "windows_continuity"})


class PackageError(RuntimeError):
    """Fail-closed packaging error with a path-safe message."""


@dataclass(frozen=True)
class PackageResult:
    output: Path
    entries: tuple[str, ...]
    sha256: str
    size: int


def _repo_relative(value: str | os.PathLike[str], flag: str) -> PurePosixPath:
    if not isinstance(value, (str, os.PathLike)):
        raise PackageError(f"--{flag} must be a repository-relative path")
    text = os.fspath(value)
    if not isinstance(text, str) or not text.strip() or "\x00" in text:
        raise PackageError(f"--{flag} must be a non-empty repository-relative path")
    normalized = text.strip().replace("\\", "/")
    if (normalized.startswith("/") or _DRIVE_PREFIX.match(normalized)
            or normalized.startswith("~")):
        raise PackageError(f"--{flag} must be relative to the repository: {text}")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise PackageError(f"--{flag} must stay inside the repository: {text}")
    if any(":" in part or "\x00" in part for part in parts):
        raise PackageError(f"--{flag} contains an invalid path component: {text}")
    return PurePosixPath(*parts)


def _resolve_inside(repo_root: Path, rel: PurePosixPath, label: str) -> Path:
    candidate = repo_root.joinpath(*rel.parts)
    try:
        resolved = candidate.resolve()
        resolved.relative_to(repo_root)
    except (OSError, ValueError):
        raise PackageError(f"{label} resolves outside the repository: {rel.as_posix()}") from None
    return candidate


def _require_artifact(repo_root: Path, rel: PurePosixPath | str) -> Path:
    rel_path = rel if isinstance(rel, PurePosixPath) else PurePosixPath(rel)
    label = rel_path.as_posix()
    candidate = _resolve_inside(repo_root, rel_path, "artifact path")
    if candidate.is_symlink() or not candidate.is_file():
        raise PackageError(f"missing artifact: {label}")
    try:
        size = candidate.stat().st_size
    except OSError:
        raise PackageError(f"unreadable artifact: {label}") from None
    if size <= 0:
        raise PackageError(f"empty artifact: {label}")
    return candidate


def _find_start_script(repo_root: Path) -> str:
    for rel in START_SCRIPT_CANDIDATES:
        candidate = repo_root.joinpath(*PurePosixPath(rel).parts)
        if candidate.is_file() or candidate.is_symlink():
            _require_artifact(repo_root, rel)
            return rel
    raise PackageError(
        "missing artifact: tools/start-direct-lab.ps1 (or start-direct-lab.ps1 at the repository root)"
    )


def _excluded_python(name: str) -> bool:
    lower = name.lower()
    stem = lower[:-3] if lower.endswith(".py") else lower
    return (stem.startswith("test_") or "smoke" in stem
            or stem.startswith("conftest"))


def _imported_modules(path: Path) -> set[str]:
    """Return statically imported top-level modules; dummy fixtures fail soft."""
    try:
        source = path.read_text(encoding="utf-8-sig")
        tree = ast.parse(source, filename=path.name)
    except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
        return set()
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.add(node.module.split(".", 1)[0])
    return modules


def _collect_python(repo_root: Path) -> dict[str, Path]:
    tools_dir = repo_root / "tools"
    if tools_dir.is_symlink() or not tools_dir.is_dir():
        raise PackageError("missing artifact: tools directory")
    selected: dict[str, Path] = {}
    queue: list[str] = []
    required = set(REQUIRED_ENTRY_PYTHON) | set(REQUIRED_PYTHON)
    for name in (*REQUIRED_ENTRY_PYTHON, *REQUIRED_PYTHON):
        _require_artifact(repo_root, f"tools/{name}")
    for name in KNOWN_RUNTIME_PYTHON:
        candidate = tools_dir / name
        if name in required or candidate.is_file():
            queue.append(name)
    queued = set(queue)
    processed: set[str] = set()

    while queue:
        name = queue.pop(0)
        if name in processed:
            continue
        processed.add(name)
        if _excluded_python(name):
            raise PackageError(f"excluded Python module is required: tools/{name}")
        rel = f"tools/{name}"
        path = _require_artifact(repo_root, rel)
        selected[rel] = path
        for module in sorted(_imported_modules(path)):
            if module in sys.stdlib_module_names or module in selected:
                continue
            local_path = repo_root / "tools" / f"{module}.py"
            if local_path.is_file():
                if _excluded_python(f"{module}.py"):
                    raise PackageError(
                        f"excluded Python module is required: tools/{module}.py (imported by tools/{name})"
                    )
                if module + ".py" not in queued:
                    queue.append(module + ".py")
                    queued.add(module + ".py")
            elif _LOCAL_IMPORT_PREFIX.fullmatch(module) or module in _KNOWN_LOCAL_MODULES:
                raise PackageError(
                    f"missing Python dependency: tools/{module}.py (imported by tools/{name})"
                )
    return selected


def _find_newest(repo_root: Path, paths: Iterable[Path]) -> tuple[int, str] | None:
    newest: tuple[int, str] | None = None
    seen: set[Path] = set()
    for path in paths:
        try:
            if path in seen or path.is_symlink() or not path.is_file():
                continue
            seen.add(path)
        except OSError:
            continue
        try:
            mtime_ns = path.stat().st_mtime_ns
        except OSError:
            continue
        relative = path.relative_to(repo_root).as_posix()
        if newest is None or mtime_ns > newest[0]:
            newest = (mtime_ns, relative)
    return newest


def _expand_sources(repo_root: Path, patterns: Sequence[str]) -> list[Path]:
    paths: list[Path] = []
    for pattern in patterns:
        try:
            paths.extend(repo_root.glob(pattern))
        except (OSError, ValueError):
            continue
    return paths


def _android_sources(repo_root: Path) -> list[Path]:
    paths = _expand_sources(
        repo_root,
        (
            "apps/android/build.gradle.kts",
            "apps/android/app/build.gradle.kts",
            "apps/android/settings.gradle.kts",
            "apps/android/gradle.properties",
            "apps/android/app/proguard-rules.pro",
        ),
    )
    src_root = repo_root / "apps" / "android" / "app" / "src"
    try:
        variants = sorted(src_root.iterdir(), key=lambda p: p.name)
    except OSError:
        variants = []
    for variant in variants:
        lower = variant.name.lower()
        if not variant.is_dir() or lower.startswith("test") or lower.startswith("androidtest"):
            continue
        try:
            paths.extend(variant.rglob("*"))
        except OSError:
            continue
    return paths


def _rust_sources(repo_root: Path) -> list[Path]:
    return _expand_sources(
        repo_root,
        (
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "crates/*/Cargo.toml",
            "crates/*/build.rs",
            "crates/*/src/**/*",
        ),
    )


def _assert_fresh(repo_root: Path, artifact: Path, artifact_label: str,
                  source_paths: Iterable[Path]) -> None:
    newest = _find_newest(repo_root, source_paths)
    if newest is None:
        return
    newest_ns, newest_rel = newest
    try:
        artifact_ns = artifact.stat().st_mtime_ns
    except OSError:
        raise PackageError(f"unreadable artifact: {artifact_label}") from None
    if artifact_ns < newest_ns:
        raise PackageError(
            f"stale artifact: {artifact_label} is older than {newest_rel}"
        )


def _assert_not_older(artifact: Path, artifact_label: str,
                      reference: Path, reference_label: str) -> None:
    try:
        if not reference.is_file():
            return
        artifact_ns = artifact.stat().st_mtime_ns
        reference_ns = reference.stat().st_mtime_ns
    except OSError:
        return
    if artifact_ns < reference_ns:
        raise PackageError(
            f"stale artifact: {artifact_label} is older than {reference_label}"
        )


def _is_text_artifact(name: str) -> bool:
    suffix = PurePosixPath(name).suffix.lower()
    return suffix in _TEXT_SUFFIXES or name == "LICENSE"


def _assert_safe_text(arcname: str, data: bytes, repo_root: Path) -> None:
    if not _is_text_artifact(arcname) or b"\x00" in data:
        return
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return
    private_markers = (
        os.path.normcase(str(repo_root)).replace("\\", "/").rstrip("/"),
        os.path.normcase(str(Path.home())).replace("\\", "/").rstrip("/"),
    )
    normalized = text.replace("\\", "/").lower()
    for marker in private_markers:
        if len(marker) > 3 and marker in normalized:
            raise PackageError(f"private path in artifact: {arcname}")
    if _PRIVATE_PATH.search(text):
        raise PackageError(f"private path in artifact: {arcname}")
    for marker in _PRIVATE_KEY_MARKERS:
        if marker in text:
            raise PackageError(f"credential material in artifact: {arcname}")


def _instructions(start_arc: str, apk_arc: str) -> bytes:
    start_windows = start_arc.replace("/", "\\")
    lines = [
        "FastShare Direct lab - Windows + Android",
        "========================================",
        "",
        "Experimental Wi-Fi Direct diagnostic bundle built from one exact set of",
        "lab applications and helpers. Extract the complete ZIP to a local folder;",
        "keep every file in its relative path.",
        "",
        "Prerequisites",
        "- Windows 10 or 11 x64, Windows PowerShell 5.1, and Python 3.11+ with Tk.",
        "- The Python package 'cryptography' (used by tools/verify_receipt.py).",
        "- An authorized USB-connected Android phone with USB debugging enabled,",
        "  Android SDK platform-tools adb, and the existing FastShare lab pairing.",
        "- The separate debug lab APK in this bundle (package",
        "  com.fastshare.app.directlab). Install it manually before starting; it is",
        "  not the normal FastShare app and may show a development-signing warning.",
        "- An existing private Direct ledger SQLite file kept outside this folder.",
        "  Create it once with direct_ledger.create in a trusted checkout if needed.",
        "  The default launcher path is %LOCALAPPDATA%\\FastShare\\direct-trials.sqlite3.",
        "",
        "Before starting",
        "1. Verify every file against SHA256SUMS (format: sha256, two spaces, path).",
        "2. Install or update the separate lab app with this matching APK:",
        "   " + apk_arc,
        "3. Keep normal Wi-Fi, VPN, routing and security settings unchanged. Keep",
        "   the phone unlocked for initial manual actions. In Android Settings allow",
        "   this debug lab app's existing precise while-in-use location, Location,",
        "   notifications and its FastShare Direct lab channel yourself. Start the",
        "   Android lab's ongoing foreground service from its visible screen; the",
        "   Windows armed worker and Android foreground service may continue while",
        "   background. Neither lab UI needs to stay in front during a trial;",
        "   switch back only for actual local approvals.",
        "4. This bundle never includes, creates, resets or deletes a ledger.",
        "   Each attempt uses temporary identities. Pass the existing ledger",
        "   with -LedgerPath if it is not at the default path. A failed attempt keeps",
        "   its ledger charge; never reuse a session or replace a ledger to retry.",
        "",
        "Start",
        "From the extracted folder run:",
        "  powershell -NoProfile -File " + start_windows,
        "Add -Generated for the 65,536-byte generated control instead of a selected",
        "file. The launcher prepares the apps and opens the desktop prompts; it never",
        "approves anything on your behalf. Review each prompt on the devices and see",
        "docs/DIRECT-CONTROL.md for the procedure and limits.",
        "",
    ]
    return "\n".join(lines).encode("ascii")


def _zipinfo(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(filename=name, date_time=FIXED_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = ZIP_FILE_MODE
    info.flag_bits = 0
    return info


def _write_zip_atomic(output: Path, files: dict[str, bytes]) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.", suffix=".tmp", dir=str(output.parent)
    )
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        with zipfile.ZipFile(
            temporary, "w", compression=zipfile.ZIP_DEFLATED,
            compresslevel=9, allowZip64=True
        ) as archive:
            for name in sorted(files):
                archive.writestr(
                    _zipinfo(name), files[name],
                    compress_type=zipfile.ZIP_DEFLATED, compresslevel=9
                )
        os.replace(temporary, output)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def build_archive(repo_root: str | os.PathLike[str], windows_dir: str | os.PathLike[str],
                  apk: str | os.PathLike[str], output: str | os.PathLike[str]) -> PackageResult:
    """Validate local artifacts and write one deterministic lab ZIP."""
    root = Path(repo_root).expanduser().resolve()
    if not root.is_dir():
        raise PackageError(f"repository directory not found: {repo_root}")

    windows_rel = _repo_relative(windows_dir, "windows-dir")
    apk_rel = _repo_relative(apk, "apk")
    windows_path = _resolve_inside(root, windows_rel, "--windows-dir")
    if windows_path.is_symlink() or not windows_path.is_dir():
        raise PackageError(f"missing artifact directory: {windows_rel.as_posix()}")
    if apk_rel.suffix.lower() != ".apk":
        raise PackageError(f"--apk must name an .apk file: {apk_rel.as_posix()}")

    output_path = Path(output).expanduser()
    if output_path.suffix.lower() != ".zip":
        raise PackageError(f"--output must name a .zip file: {output_path}")
    output_path = output_path.resolve()
    if output_path.is_dir():
        raise PackageError(f"--output is a directory: {output_path}")

    entries: dict[str, Path] = {}

    # Windows application binaries are remapped from the caller's build folder
    # to the fixed repository-relative location expected by the lab tools.
    win_artifacts: dict[str, Path] = {}
    for name in WINDOWS_BINARIES:
        source_rel = PurePosixPath(windows_rel.as_posix(), name)
        source = _require_artifact(root, source_rel)
        win_artifacts[name] = source
        entries[(WINDOWS_ARCHIVE_DIR / name).as_posix()] = source

    for rel in WINDOWS_HELPER_BINARIES:
        entries[rel] = _require_artifact(root, rel)

    entries[apk_rel.as_posix()] = _require_artifact(root, apk_rel)

    for rel in REQUIRED_TOOL_SCRIPTS:
        entries[rel] = _require_artifact(root, rel)
    start_arc = _find_start_script(root)
    entries[start_arc] = _require_artifact(root, start_arc)

    for rel in REQUIRED_DOCUMENTS:
        entries[rel] = _require_artifact(root, rel)

    entries.update(_collect_python(root))

    # Freshness checks compare staged artifacts with their real inputs.
    windows_sources = _expand_sources(
        root, ("apps/windows/src/**/*", "apps/windows/build.ps1")
    )
    rust_sources = _rust_sources(root)
    helper_sources = _expand_sources(
        root,
        ("tools/wifi_direct_windows/src/**/*", "tools/wifi_direct_windows/build.ps1"),
    )
    android_sources = _android_sources(root) + rust_sources

    fastshare_source_rel = (windows_rel / "FastShare.exe").as_posix()
    _assert_fresh(root, win_artifacts["FastShare.exe"], fastshare_source_rel, windows_sources)
    for engine_name in ("ftx.exe", "fastshare_engine.dll"):
        _assert_fresh(
            root, win_artifacts[engine_name],
            (windows_rel / engine_name).as_posix(), rust_sources
        )
    _assert_not_older(
        win_artifacts["ftx.exe"], (windows_rel / "ftx.exe").as_posix(),
        root / "target" / "release" / "ftx.exe", "target/release/ftx.exe"
    )
    _assert_not_older(
        win_artifacts["fastshare_engine.dll"],
        (windows_rel / "fastshare_engine.dll").as_posix(),
        root / "target" / "release" / "ftx_cli.dll", "target/release/ftx_cli.dll"
    )

    for rel in WINDOWS_HELPER_BINARIES:
        _assert_fresh(root, entries[rel], rel, helper_sources)

    _assert_fresh(root, entries[apk_rel.as_posix()], apk_rel.as_posix(), android_sources)

    # Snapshot bytes so the ZIP, README and checksums cannot drift while reading.
    files: dict[str, bytes] = {}
    for arcname, source in sorted(entries.items()):
        try:
            files[arcname] = source.read_bytes()
        except OSError:
            raise PackageError(f"unreadable artifact: {arcname}") from None

    files[README_NAME] = _instructions(start_arc, apk_rel.as_posix())

    for arcname in sorted(files):
        _assert_safe_text(arcname, files[arcname], root)

    checksum_lines = []
    for arcname in sorted(name for name in files if name != CHECKSUMS_NAME):
        digest = hashlib.sha256(files[arcname]).hexdigest()
        checksum_lines.append(f"{digest}  {arcname}\n")
    files[CHECKSUMS_NAME] = "".join(checksum_lines).encode("ascii")
    _assert_safe_text(CHECKSUMS_NAME, files[CHECKSUMS_NAME], root)

    for arcname in files:
        path = PurePosixPath(arcname)
        if (path.is_absolute() or ".." in path.parts or "\\" in arcname
                or _DRIVE_PREFIX.match(arcname)):
            raise PackageError(f"unsafe archive path: {arcname}")

    try:
        _write_zip_atomic(output_path, files)
    except OSError as exc:
        raise PackageError(f"cannot write archive: {exc}") from None

    try:
        raw = output_path.read_bytes()
    except OSError as exc:
        raise PackageError(f"cannot re-read archive: {exc}") from None
    return PackageResult(
        output=output_path,
        entries=tuple(sorted(files)),
        sha256=hashlib.sha256(raw).hexdigest(),
        size=len(raw),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build an offline deterministic FastShare Windows + Android Direct lab ZIP."
    )
    parser.add_argument(
        "--windows-dir", required=True,
        help="Windows build folder relative to the repository (for example apps/windows/bin-direct-selected)."
    )
    parser.add_argument(
        "--apk", required=True,
        help="Lab debug APK path relative to the repository."
    )
    parser.add_argument(
        "--output", required=True,
        help="Destination ZIP path."
    )
    parser.add_argument(
        "--repo", default=str(REPO_ROOT),
        help="Repository root (defaults to the checkout containing this script)."
    )
    args = parser.parse_args(argv)
    try:
        result = build_archive(args.repo, args.windows_dir, args.apk, args.output)
    except PackageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Packaged {len(result.entries)} files ({result.size} bytes): {result.output}")
    print(f"ZIP SHA-256: {result.sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
