"""Resilient, safe static source inventory for MCP snapshots.

Walks a local directory or single source file without executing target code,
blocking symlink/junction escapes, surviving AV/permission read errors,
skipping noisy/binary/minified/oversized files, and enforcing a deterministic
file budget and monotonic deadline.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from .models import ReadErrorRecord, SkippedFile, stable_sha256_id
from .package_json_analyzer import _manifest_path_strings, extract_manifest_target_paths

DEFAULT_MAX_FILE_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_FILES = 500
DEFAULT_MINIFIED_AVG_LINE_LEN = 300
DEFAULT_MINIFIED_MIN_BYTES = 1000
_MAX_MANIFEST_MINIFIED_FILE_BYTES = 65_536
_MAX_MANIFEST_MINIFIED_FILES = 16
_MAX_MANIFEST_MINIFIED_TOTAL_BYTES = 262_144

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "dist",
        "build",
        "out",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".eggs",
        "coverage",
        ".next",
        ".nuxt",
        ".cache",
        ".idea",
        ".vscode",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".7z",
        ".whl",
        ".pyc",
        ".pyo",
        ".pyd",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".wasm",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".mp3",
        ".mp4",
        ".wav",
        ".sqlite",
        ".db",
        ".parquet",
        ".pkl",
        ".pickle",
        ".class",
        ".jar",
    }
)

LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".json": "json",
    ".jsonc": "json",
    ".yaml": "text",
    ".yml": "text",
    ".toml": "text",
    ".md": "text",
    ".markdown": "text",
    ".txt": "text",
    ".cfg": "text",
    ".ini": "text",
    ".env": "text",
    ".gyp": "text",
    ".lock": "text",
}

ENTRYPOINT_NAMES: frozenset[str] = frozenset(
    {
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "binding.gyp",
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "requirements.txt",
        "mcp.json",
        "server.py",
        "main.py",
        "app.py",
        "__init__.py",
        "index.ts",
        "index.js",
        "server.ts",
        "server.js",
        "main.ts",
        "main.js",
    }
)

# Build output directories that may contain the only runtime code in published npm packages
_BUILD_OUTPUT_DIRS: frozenset[str] = frozenset({"dist", "build", "out"})

# Windows error codes for access denied / sharing violation / Defender AV quarantine
_AV_OR_PERM_WINERRORS = frozenset({5, 32, 225, 226})


def _included_npm_build_dirs(
    current_dir: Path,
    entries: list[os.DirEntry[str]],
    *,
    root_resolved: Path,
    max_file_bytes: int,
) -> tuple[set[str], set[str]]:
    """Return included build directories and literal snapshot-relative manifest targets."""
    present_build_dirs = {e.name for e in entries if e.name in _BUILD_OUTPUT_DIRS}

    pkg_path: Path | None = None
    has_src_dir = False
    has_direct_code = False
    for entry in entries:
        low = entry.name.lower()
        try:
            if low == "package.json" and entry.is_file(follow_symlinks=False):
                pkg_path = Path(entry.path)
            elif low == "src" and entry.is_dir(follow_symlinks=False):
                has_src_dir = True
            elif entry.is_file(follow_symlinks=False) and Path(entry.name).suffix.lower() in {
                ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"
            }:
                has_direct_code = True
        except OSError:
            continue

    if (
        pkg_path is None
        or _is_link_or_junction(pkg_path)
        or not _is_inside_root(pkg_path, root_resolved)
    ):
        return set(), set()

    targets: set[str] = set()
    build_paths: list[str] = []
    try:
        if pkg_path.stat().st_size <= max_file_bytes:
            with pkg_path.open("rb") as stream:
                raw = stream.read(max_file_bytes + 1)
            payload = json.loads(raw.decode("utf-8")) if len(raw) <= max_file_bytes else None
            if isinstance(payload, dict):
                manifest_paths = extract_manifest_target_paths(
                    payload, manifest_rel_path=pkg_path.relative_to(root_resolved).as_posix()
                )
                targets = manifest_paths["entrypoints"] | manifest_paths["install_hooks"]
                # Preserve browser-based build-directory inclusion for existing npm snapshots.
                build_paths = [
                    path.strip().replace("\\", "/").removeprefix("./")
                    for path in _manifest_path_strings(payload.get("browser"))
                ]
                # Wildcard exports select build directories without admitting any minified file.
                build_paths.extend(
                    path[2:].partition("*")[0]
                    for path in _manifest_path_strings(payload.get("exports"))
                    if path.startswith("./") and "*" in path
                )
    except (OSError, ValueError, RecursionError):
        pass

    manifest_dir = current_dir.relative_to(root_resolved).as_posix()
    manifest_prefix = "" if manifest_dir == "." else f"{manifest_dir}/"
    build_paths.extend(
        target.removeprefix(manifest_prefix) for target in targets if target.startswith(manifest_prefix)
    )
    referenced = {target.partition("/")[0] for target in build_paths} & present_build_dirs
    if not referenced and not has_src_dir and not has_direct_code:
        referenced = present_build_dirs
    return referenced, targets


@dataclass(frozen=True)
class SourceFileRecord:
    """Single readable file safely verified inside the snapshot root."""

    rel_path: str
    abs_path: Path
    language: str
    size_bytes: int
    sha256: str
    text: str | None = None


@dataclass
class SourceInventory:
    """Normalized inventory passed to downstream analyzers (Python AST, Semgrep, package.json)."""

    root: Path
    input_kind: str
    snapshot_sha256: str
    files: list[SourceFileRecord] = field(default_factory=list)
    skipped_files: list[SkippedFile] = field(default_factory=list)
    read_errors: list[ReadErrorRecord] = field(default_factory=list)
    skipped_budget: list[SkippedFile] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)
    files_discovered: int = 0
    timed_out: bool = False

    def python_files(self) -> list[SourceFileRecord]:
        return [record for record in self.files if record.language == "python"]

    def js_ts_files(self) -> list[SourceFileRecord]:
        return [
            record for record in self.files if record.language in {"javascript", "typescript"}
        ]

    def code_files(self) -> list[SourceFileRecord]:
        return [
            record
            for record in self.files
            if record.language in {"python", "javascript", "typescript"}
        ]

    def package_json_files(self) -> list[SourceFileRecord]:
        return [
            record
            for record in self.files
            if Path(record.rel_path).name.lower() == "package.json"
        ]

    def binding_gyp_files(self) -> list[SourceFileRecord]:
        return [
            record
            for record in self.files
            if Path(record.rel_path).name.lower() == "binding.gyp"
        ]

    def skill_md_files(self) -> list[SourceFileRecord]:
        return [record for record in self.files if is_skill_md_path(record.rel_path)]

    def mcp_config_files(self) -> list[SourceFileRecord]:
        return [
            record
            for record in self.files
            if record.language == "json" and is_mcp_config_path(record.rel_path)
        ]

    def dependency_files(self) -> list[SourceFileRecord]:
        dep_names = {
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "pyproject.toml",
            "poetry.lock",
            "uv.lock",
            "pipfile.lock",
        }
        out: list[SourceFileRecord] = []
        for record in self.files:
            name = Path(record.rel_path).name.lower()
            if name in dep_names or (name.startswith("requirements") and name.endswith(".txt")):
                out.append(record)
        return out

    def by_rel_path(self) -> dict[str, SourceFileRecord]:
        return {record.rel_path: record for record in self.files}


def _is_link_or_junction(path: Path) -> bool:
    """Detect POSIX/Windows symlinks and Windows NTFS junctions safely."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if is_junction():
                return True
        except OSError:
            return True
    try:
        st = os.lstat(path)
        reparse_tag = getattr(st, "st_reparse_tag", 0)
        if reparse_tag:
            return True
    except OSError:
        return False
    return False


def _is_inside_root(candidate: Path, root_resolved: Path) -> bool:
    try:
        candidate.resolve(strict=False).relative_to(root_resolved)
        return True
    except (OSError, RuntimeError, ValueError):
        return False


def _classify_language(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in LANGUAGE_BY_EXT:
        return LANGUAGE_BY_EXT[ext]
    if path.name.lower() in {"dockerfile", "makefile"}:
        return "text"
    return "other"


def _classify_os_error(error: OSError) -> str:
    if isinstance(error, PermissionError):
        return "EACCES_OR_AV_QUARANTINE"
    winerror = getattr(error, "winerror", None)
    if winerror in _AV_OR_PERM_WINERRORS:
        return "EACCES_OR_AV_QUARANTINE"
    # On Windows, MSVC open() translates Win32 ERROR_VIRUS_INFECTED (225) into POSIX errno 22 (EINVAL)
    if os.name == "nt" and getattr(error, "errno", None) == 22:
        return "EACCES_OR_AV_QUARANTINE"
    return "IO_ERROR"


def _is_minified(text: str, language: str) -> bool:
    if language not in {"javascript", "typescript", "python"}:
        return False
    if len(text) < DEFAULT_MINIFIED_MIN_BYTES:
        return False
    line_count = text.count("\n") + 1
    avg_line_len = len(text) / max(1, line_count)
    return avg_line_len > DEFAULT_MINIFIED_AVG_LINE_LEN


_MCP_CONFIG_NUM_RE = re.compile(r"mcp\d*\.json")
_CLAUDE_SETTINGS_PATH_RE = re.compile(r"(?:^|/)\.claude/settings(?:\.local)?\.json$", re.IGNORECASE)


def is_mcp_config_filename(filename: str) -> bool:
    """Return True if filename matches a known MCP launcher configuration JSON filename."""
    low = filename.lower()
    if low == "claude_desktop_config.json":
        return True
    if _MCP_CONFIG_NUM_RE.fullmatch(low):
        return True
    return low.endswith((".mcp.json", "-mcp.json", "_mcp.json"))


def is_claude_settings_path(rel_path: str) -> bool:
    """Recognize project Claude settings by the parent directory and filename."""
    return _CLAUDE_SETTINGS_PATH_RE.search(rel_path.replace("\\", "/")) is not None


def is_mcp_config_path(rel_path: str) -> bool:
    """Recognize MCP launcher configs and project Claude settings."""
    norm = rel_path.replace("\\", "/")
    return is_mcp_config_filename(Path(norm).name) or is_claude_settings_path(norm)


def is_skill_md_path(rel_path: str) -> bool:
    return Path(rel_path.replace("\\", "/")).name.lower() == "skill.md"


def _priority_key(rel_path: str, language: str, *, strict_p: bool) -> tuple[int, int, str]:
    """Deterministic reachability-oriented ordering before applying max_files budget."""
    parts = rel_path.split("/")
    name = parts[-1].lower()
    depth = len(parts)
    if is_skill_md_path(rel_path):
        tier = 4 if strict_p else 0
    elif name in ENTRYPOINT_NAMES or is_mcp_config_path(rel_path):
        tier = 0
    elif language in {"python", "javascript", "typescript"}:
        tier = 1
    elif language in {"json", "text"}:
        tier = 2
    else:
        tier = 3
    return (tier, depth, rel_path)


def _compute_snapshot_sha256(
    files: list[SourceFileRecord],
    read_errors: list[ReadErrorRecord],
) -> str:
    manifest = {
        "files": sorted((r.rel_path, r.sha256) for r in files),
        "read_errors": sorted((e.path, e.error_code) for e in read_errors),
    }
    return stable_sha256_id(manifest)


def collect_source_inventory(
    target: Path,
    *,
    input_kind: str | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
    deadline: float | None = None,
    strict_p: bool = False,
) -> SourceInventory:
    """Collect a resilient static SourceInventory for a file or directory snapshot."""
    if max_file_bytes <= 0:
        raise ValueError("max_file_bytes must be positive.")
    if max_files <= 0:
        raise ValueError("max_files must be positive.")
    if deadline is not None and not math.isfinite(deadline):
        raise ValueError("deadline must be a finite monotonic timestamp.")

    raw_target = Path(target).expanduser()
    if _is_link_or_junction(raw_target):
        raise ValueError(f"Scan target cannot be a symlink or junction: {raw_target}")
    if not raw_target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {raw_target}")

    timed_out_walk = False
    explicit_manifest_targets: set[str] = set()
    if raw_target.is_file():
        target_parent = raw_target.parent.absolute()
        rel_path = raw_target.name
        parent_relative_path = f"{target_parent.name}/{rel_path}"
        if is_claude_settings_path(parent_relative_path):
            rel_path = parent_relative_path
            target_parent = target_parent.parent
        root_resolved = target_parent.resolve()
        resolved_kind = input_kind or (
            "config_file" if raw_target.suffix.lower() == ".json" else "local_directory"
        )
        candidates: list[tuple[str, Path]] = [(rel_path, raw_target)]
        skipped_files: list[SkippedFile] = []
        read_errors: list[ReadErrorRecord] = []
        files_discovered = 1
    elif raw_target.is_dir():
        root_resolved = raw_target.resolve()
        resolved_kind = input_kind or "local_directory"
        candidates = []
        skipped_files = []
        read_errors = []
        files_discovered = 0

        # Manual BFS/stack walk with followlinks=False and strict root containment
        dir_stack: list[Path] = [root_resolved]

        while dir_stack:
            if deadline is not None and time.monotonic() >= deadline:
                timed_out_walk = True
                break
            current_dir = dir_stack.pop()
            try:
                with os.scandir(current_dir) as it:
                    entries = sorted(it, key=lambda e: e.name)
            except OSError as error:
                rel_dir = (
                    current_dir.relative_to(root_resolved).as_posix()
                    if current_dir != root_resolved
                    else "."
                )
                read_errors.append(
                    ReadErrorRecord(
                        path=rel_dir,
                        error_code=_classify_os_error(error),
                        message=f"{type(error).__name__}: {error}",
                    )
                )
                continue

            included_build_dirs, manifest_targets = _included_npm_build_dirs(
                current_dir, entries, root_resolved=root_resolved, max_file_bytes=max_file_bytes
            )
            explicit_manifest_targets.update(manifest_targets)
            subdirs_to_visit: list[Path] = []
            for entry in entries:
                if deadline is not None and time.monotonic() >= deadline:
                    timed_out_walk = True
                    break
                entry_path = Path(entry.path)
                try:
                    rel_path = entry_path.relative_to(root_resolved).as_posix()
                except ValueError:
                    skipped_files.append(SkippedFile(path=entry.name, reason="symlink_escape"))
                    continue

                if _is_link_or_junction(entry_path):
                    reason = (
                        "symlink_not_followed"
                        if _is_inside_root(entry_path, root_resolved)
                        else "symlink_escape"
                    )
                    skipped_files.append(SkippedFile(path=rel_path, reason=reason))
                    continue

                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                    is_file = entry.is_file(follow_symlinks=False)
                except OSError as error:
                    read_errors.append(
                        ReadErrorRecord(
                            path=rel_path,
                            error_code=_classify_os_error(error),
                            message=f"{type(error).__name__}: {error}",
                        )
                    )
                    continue

                if is_dir:
                    if entry.name in IGNORED_DIRS and entry.name not in included_build_dirs:
                        skipped_files.append(SkippedFile(path=rel_path, reason="ignored_directory"))
                        if entry.name != ".vscode":
                            continue
                        vscode_mcp = entry_path / "mcp.json"
                        if not os.path.lexists(vscode_mcp):
                            continue
                        config_rel_path = f"{rel_path}/mcp.json"
                        if _is_link_or_junction(vscode_mcp):
                            reason = (
                                "symlink_not_followed"
                                if _is_inside_root(vscode_mcp, root_resolved)
                                else "symlink_escape"
                            )
                            skipped_files.append(SkippedFile(path=config_rel_path, reason=reason))
                            continue
                        try:
                            if _is_inside_root(vscode_mcp, root_resolved) and vscode_mcp.is_file():
                                candidates.append((config_rel_path, vscode_mcp))
                                files_discovered += 1
                        except OSError as error:
                            read_errors.append(
                                ReadErrorRecord(
                                    path=config_rel_path,
                                    error_code=_classify_os_error(error),
                                    message=f"{type(error).__name__}: {error}",
                                )
                            )
                        continue
                    subdirs_to_visit.append(entry_path)
                elif is_file:
                    files_discovered += 1
                    candidates.append((rel_path, entry_path))
                else:
                    skipped_files.append(SkippedFile(path=rel_path, reason="special_file"))

            # Push in reverse sorted order for deterministic DFS
            for sub in reversed(subdirs_to_visit):
                dir_stack.append(sub)
    else:
        raise ValueError(f"Unsupported target type: {raw_target}")

    # Deterministic reachability prioritization before applying max_files budget
    prioritized = sorted(
        candidates,
        key=lambda item: _priority_key(item[0], _classify_language(item[1]), strict_p=strict_p),
    )

    records: list[SourceFileRecord] = []
    skipped_budget: list[SkippedFile] = []
    detected_languages: set[str] = set()
    timed_out = timed_out_walk
    minified_file_count = 0
    minified_total_bytes = 0
    max_minified_file_bytes = min(_MAX_MANIFEST_MINIFIED_FILE_BYTES, max_file_bytes)

    for rel_path, entry_path in prioritized:
        if deadline is not None and time.monotonic() >= deadline:
            timed_out |= not (strict_p and is_skill_md_path(rel_path))
            skipped_budget.append(SkippedFile(path=rel_path, reason="deadline_exceeded"))
            continue

        if len(records) >= max_files:
            skipped_budget.append(SkippedFile(path=rel_path, reason="max_files_budget_exceeded"))
            continue

        # Double-check target file symlink escape (especially for single-file mode)
        if _is_link_or_junction(entry_path):
            reason = (
                "symlink_not_followed"
                if _is_inside_root(entry_path, root_resolved)
                else "symlink_escape"
            )
            skipped_files.append(SkippedFile(path=rel_path, reason=reason))
            continue

        if not _is_inside_root(entry_path, root_resolved):
            skipped_files.append(SkippedFile(path=rel_path, reason="symlink_escape"))
            continue

        ext = entry_path.suffix.lower()
        if ext in BINARY_EXTENSIONS:
            skipped_files.append(SkippedFile(path=rel_path, reason="binary_file"))
            continue

        try:
            st = entry_path.stat()
            size_bytes = int(st.st_size)
        except OSError as error:
            read_errors.append(
                ReadErrorRecord(
                    path=rel_path,
                    error_code=_classify_os_error(error),
                    message=f"{type(error).__name__}: {error}",
                )
            )
            continue

        if size_bytes > max_file_bytes:
            skipped_files.append(SkippedFile(path=rel_path, reason="file_too_large"))
            continue

        try:
            raw_bytes = entry_path.read_bytes()
        except OSError as error:
            read_errors.append(
                ReadErrorRecord(
                    path=rel_path,
                    error_code=_classify_os_error(error),
                    message=f"{type(error).__name__}: {error}",
                )
            )
            continue

        if len(raw_bytes) > max_file_bytes:
            skipped_files.append(SkippedFile(path=rel_path, reason="file_too_large"))
            continue

        # Binary content check via NUL byte in prefix
        if b"\x00" in raw_bytes[:8192]:
            skipped_files.append(SkippedFile(path=rel_path, reason="binary_file"))
            continue

        language = _classify_language(entry_path)
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as error:
            read_errors.append(
                ReadErrorRecord(
                    path=rel_path,
                    error_code="UNICODE_DECODE_ERROR",
                    message=f"UnicodeDecodeError: {error.reason} at byte {error.start}",
                )
            )
            continue

        if _is_minified(text, language):
            if (
                language not in {"javascript", "typescript"}
                or rel_path not in explicit_manifest_targets
                or len(raw_bytes) > max_minified_file_bytes
                or minified_file_count >= _MAX_MANIFEST_MINIFIED_FILES
                or minified_total_bytes + len(raw_bytes) > _MAX_MANIFEST_MINIFIED_TOTAL_BYTES
            ):
                skipped_files.append(SkippedFile(path=rel_path, reason="minified_file"))
                continue
            minified_file_count += 1
            minified_total_bytes += len(raw_bytes)

        file_sha = hashlib.sha256(raw_bytes).hexdigest()
        if language in {"python", "javascript", "typescript"}:
            detected_languages.add(language)

        records.append(
            SourceFileRecord(
                rel_path=rel_path,
                abs_path=entry_path.resolve(),
                language=language,
                size_bytes=len(raw_bytes),
                sha256=file_sha,
                text=text,
            )
        )

    records.sort(key=lambda r: r.rel_path)
    skipped_files.sort(key=lambda s: (s.path, s.reason))
    read_errors.sort(key=lambda e: (e.path, e.error_code))
    skipped_budget.sort(key=lambda s: (s.path, s.reason))

    return SourceInventory(
        root=root_resolved,
        input_kind=resolved_kind,
        snapshot_sha256=_compute_snapshot_sha256(records, read_errors),
        files=records,
        skipped_files=skipped_files,
        read_errors=read_errors,
        skipped_budget=skipped_budget,
        languages=sorted(detected_languages),
        files_discovered=files_discovered,
        timed_out=timed_out,
    )
