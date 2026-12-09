"""Detect narrow loader signatures in oversized JavaScript file heads."""

from __future__ import annotations

import re
import time
from pathlib import Path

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
from .source_inventory import SourceInventory, _is_inside_root, _is_link_or_junction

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


def _signature(head: bytes, *, has_install_hook: bool) -> tuple[str, int] | None:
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
            return "character-code decoder with numeric input inside eval", loader.start()

    if b"__webpack_modules__" in code or not (has_install_hook or _DANGEROUS_RUNTIME_TOKEN.search(head)):
        return None
    rotator = _HEX_ROTATOR.search(code)
    if rotator and _HEX_ALIAS.search(code):
        return "hexadecimal lookup-table rotation with install or runtime corroboration", rotator.start()
    return None


def _read_head(root: Path, rel_path: Path) -> bytes:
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
        if candidate.is_file():
            with candidate.open("rb", buffering=0) as stream:
                return stream.read(_HEAD_BYTES)
    except OSError:
        pass
    return b""


def analyze_oversized_js_loaders(
    inventory: SourceInventory,
    *,
    server_id: str,
    has_install_hook: bool,
    deadline: float | None,
    analysis_boundaries: list[AnalysisBoundary],
) -> list[Finding]:
    """Check only oversized skipped JS files and leave their inventory state intact."""
    findings: list[Finding] = []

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

    for item in inventory.skipped_files:
        path = Path(item.path)
        if item.reason != "file_too_large" or path.suffix.lower() not in _JS_EXTENSIONS:
            continue
        if deadline_reached(item.path):
            break
        head = _read_head(inventory.root, path)
        if deadline_reached(item.path):
            break
        if not head or b"\x00" in head:
            continue
        match = _signature(head, has_install_hook=has_install_hook)
        if deadline_reached(item.path):
            break
        if match is None:
            continue
        indicator, offset = match
        line = head.count(b"\n", 0, offset) + 1
        span = SourceSpan(path=item.path, start_line=line, end_line=line)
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
                    snippet=f"{item.path}:{line}: {indicator}",
                    secrets_redacted=True,
                ),
                limitations=["Static signature check limited to the first 64 KiB of the file."],
                evidence_sources=["js_loader_analyzer"],
                review_status="pending",
            )
        )
    return findings
