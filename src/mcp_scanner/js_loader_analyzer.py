"""Detect narrow loader signatures in oversized JavaScript file heads."""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Set
from dataclasses import dataclass
from pathlib import Path
from stat import S_ISREG

from .models import (
    AnalysisBoundary,
    Finding,
    OwaspMapping,
    RedactedEvidence,
    SourceSpan,
    TraceStep,
    make_finding_id,
    make_root_cause_group_id,
)
from .source_inventory import DEFAULT_MAX_FILE_BYTES, SourceInventory, _is_inside_root, _is_link_or_junction

_HEAD_BYTES = 65_536
_JS_EXTENSIONS = {".js", ".mjs", ".cjs"}
_JS_STRINGS_AND_COMMENTS = re.compile(
    rb"""//[^\r\n]*|/\*[\s\S]*?(?:\*/|$)|(["'\x60])(?:\\[\s\S]|(?!\1)[^\\])*(?:\1|$)"""
)
_EVAL_LOADER = re.compile(
    rb"(?<![\w$.])eval\s*\(\s*function(?:\s+[\w$]+)?\s*\([^)]{0,256}\)\s*\{"
)
_CHARCODE_DECODER = re.compile(rb"\bString\s*\.\s*fromCharCode\s*\(")
_NUMERIC_ARRAY = re.compile(rb"\[\s*(?:[0-9]+\s*,\s*){10,}")
_DECODER_DELIMITERS = re.compile(rb"[(){}]")
_HEX_ALIAS = re.compile(rb"\b(?:const|var|let)\s+_0x[0-9a-f]{4,}\s*=\s*_0x[0-9a-f]{4,}\s*;")
_HEX_ROTATOR = re.compile(
    rb"\bwhile\s*\(\s*!!\s*\[\s*\]\s*\)\s*\{\s*try\s*\{[^}]{0,500}"
    rb"\bparseInt\s*\(\s*_0x[0-9a-f]{4,}"
)
_DANGEROUS_RUNTIME_TOKEN = re.compile(rb"\b(?:child_process|setup_bun|trufflehog|bun_installer)\b")


@dataclass(frozen=True)
class _LoaderSignature:
    indicator: str
    line: int
    requires_install_hook: bool = False


@dataclass(frozen=True)
class OversizedJsPrefix:
    path: str
    sha256: str
    signature: _LoaderSignature | None


def _signature(head: bytes) -> _LoaderSignature | None:
    code = _JS_STRINGS_AND_COMMENTS.sub(lambda match: b" " * len(match[0]), head)
    for loader in _EVAL_LOADER.finditer(code):
        # The decoder and numeric input must belong to the same eval expression.
        depth = 1
        braces = 1
        body_end = len(code)
        end = len(code)
        for delimiter in _DECODER_DELIMITERS.finditer(code, loader.end()):
            if delimiter[0] == b"(":
                depth += 1
            elif delimiter[0] == b")":
                depth -= 1
                if depth == 0:
                    end = delimiter.start()
                    break
            elif braces:
                braces += 1 if delimiter[0] == b"{" else -1
                if braces == 0:
                    body_end = delimiter.start()
        if _CHARCODE_DECODER.search(code, loader.end(), min(body_end, end)) and _NUMERIC_ARRAY.search(
            code, loader.end(), end
        ):
            return _LoaderSignature(
                "character-code decoder with numeric input inside eval",
                head.count(b"\n", 0, loader.start()) + 1,
            )

    if b"__webpack_modules__" in code:
        return None
    rotator = _HEX_ROTATOR.search(code)
    if rotator and _HEX_ALIAS.search(code):
        return _LoaderSignature(
            "hexadecimal lookup-table rotation with install or runtime corroboration",
            head.count(b"\n", 0, rotator.start()) + 1,
            requires_install_hook=_DANGEROUS_RUNTIME_TOKEN.search(head) is None,
        )
    return None


def _read_head(root: Path, rel_path: Path, *, minimum_size: int = 0) -> bytes:
    if rel_path.anchor or ".." in rel_path.parts:
        return b""
    candidate = root / rel_path
    # The inventory does not follow junctions or links. Recheck the path before reopening it.
    for part in (rel_path, *rel_path.parents):
        if _is_link_or_junction(root / part):
            return b""
    if not _is_inside_root(candidate, root):
        return b""
    try:
        info = candidate.stat()
        if S_ISREG(info.st_mode) and info.st_size >= minimum_size:
            with candidate.open("rb", buffering=0) as stream:
                return stream.read(_HEAD_BYTES)
    except OSError:
        pass
    return b""


def inspect_oversized_js_prefixes(
    inventory: SourceInventory,
    *,
    deadline: float | None,
    analysis_boundaries: list[AnalysisBoundary],
) -> list[OversizedJsPrefix]:
    """Hash and check bounded prefixes without changing the files' inventory coverage."""
    inspected: list[OversizedJsPrefix] = []

    def deadline_reached(path: str) -> bool:
        if deadline is None or time.monotonic() < deadline:
            return False
        analysis_boundaries.append(
            AnalysisBoundary(
                kind="budget_exceeded",
                location=path,
                detail="Deadline reached during oversized JavaScript head inspection.",
            )
        )
        return True

    oversized_paths = {item.path for item in inventory.skipped_files if item.reason == "file_too_large"}
    oversized_paths.update(record.rel_path for record in inventory.files if record.size_bytes > DEFAULT_MAX_FILE_BYTES)
    minified_paths = {item.path for item in inventory.skipped_files if item.reason == "minified_file"}
    for rel_path in sorted(oversized_paths | minified_paths):
        path = Path(rel_path)
        if path.suffix.lower() not in _JS_EXTENSIONS:
            continue
        if deadline_reached(rel_path):
            break
        minimum_size = 0 if rel_path in oversized_paths else DEFAULT_MAX_FILE_BYTES + 1
        head = _read_head(inventory.root, path, minimum_size=minimum_size)
        expired = deadline_reached(rel_path)
        if head:
            signature = None
            if not expired and b"\x00" not in head:
                signature = _signature(head)
                expired = deadline_reached(rel_path)
            inspected.append(OversizedJsPrefix(
                rel_path, hashlib.sha256(head).hexdigest(), None if expired else signature,
            ))
        if expired:
            break
    return inspected


def analyze_oversized_js_loaders(
    inspected: list[OversizedJsPrefix],
    *,
    server_id: str,
    install_hook_paths: Set[str],
) -> list[Finding]:
    """Report confirmed signatures using install evidence for the same file."""
    findings: list[Finding] = []
    for prefix in inspected:
        signature = prefix.signature
        if signature is None or (signature.requires_install_hook and prefix.path not in install_hook_paths):
            continue
        indicator, line = signature.indicator, signature.line
        span = SourceSpan(path=prefix.path, start_line=line, end_line=line)
        rule_id = "mcp-js-oversized-obfuscated-loader"
        findings.append(
            Finding(
                finding_id=make_finding_id(server_id, rule_id, span),
                root_cause_group_id=make_root_cause_group_id(
                    server_id=server_id,
                    component="bootstrap",
                    root_behavior="oversized_obfuscated_js_loader",
                    primary_span=span,
                ),
                server_id=server_id,
                component="bootstrap",
                rule_id=rule_id,
                rule_version="1.0.1",
                detector="js_loader_analyzer",
                kind="malicious_behavior",
                category="supply_chain",
                severity="high",
                evidence_strength="traced_or_grounded",
                confidence=0.9,
                mcp_surface="A3",
                title="Oversized JavaScript file contains an obfuscated loader signature",
                reasoning=f"The first 64 KiB contain a {indicator}.",
                remediation="Review the package provenance and replace the obfuscated artifact with verified source.",
                owasp_mapping=OwaspMapping(
                    status="mapped",
                    primary_id="MCP04:2025",
                    primary_name="Software Supply Chain Attacks and Dependency Tampering",
                    secondary_ids=("MCP05:2025",),
                    llm_top10_ids=("LLM03:2025",),
                    predicate_rationale="An obfuscated loader signature is present in a package source artifact.",
                ),
                cwe_ids=["CWE-506"],
                sink_span=span,
                trace=[TraceStep(role="sink", span=span, edge_kind="definite")],
                redacted_evidence=RedactedEvidence(
                    snippet=f"{prefix.path}:{line}: {indicator}",
                    secrets_redacted=True,
                ),
                limitations=["Static signature check limited to the first 64 KiB of the file."],
                evidence_sources=["js_loader_analyzer"],
                review_status="pending",
            )
        )
    return findings
