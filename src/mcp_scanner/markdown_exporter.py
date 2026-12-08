"""Render an existing canonical scan report as review-safe Markdown."""

from __future__ import annotations

from collections import Counter
from html import escape
import re
from typing import Any
import unicodedata

from .models import ScanReport, redact_secrets


_OWASP_RISKS = (
    "Token Mismanagement & Secret Exposure",
    "Privilege Escalation via Scope Creep",
    "Tool Poisoning",
    "Software Supply Chain Attacks & Dependency Tampering",
    "Command Injection & Execution",
    "Prompt Injection via Contextual Payloads (Intent Flow Subversion)",
    "Insufficient Authentication & Authorization",
    "Lack of Audit and Telemetry",
    "Shadow MCP Servers",
    "Context Injection & Over-Sharing",
)
_MARKDOWN = re.compile(r"([\\|*_[\]!\x60~])")
_TOKEN_ASSIGNMENT = re.compile(
    r"""(?i)(\b(?:token|secret|api[_-]?key|password)\b['"]?\s*[:=]\s*)(['"])([^\r\n]*?)\2"""
)


def _safe(value: Any) -> str:
    """Redact and render report strings literally, including inside table cells."""
    if value is None or value == "":
        return "—"
    redacted, _ = redact_secrets(str(value))
    redacted = _TOKEN_ASSIGNMENT.sub(r"\1\2***REDACTED***\2", redacted)
    plain = "".join(
        " " if char.isspace() else
        f"[U+{ord(char):04X}]" if unicodedata.category(char) in {"Cc", "Cf"} else char
        for char in redacted
    )
    return _MARKDOWN.sub(r"\\\1", escape(plain, quote=False))


def _location(finding: dict[str, Any]) -> str:
    span = finding.get("sink_span") or finding.get("declaration_span") or {}
    path = span.get("path")
    return f"{path}:{span['start_line']}" if path and span.get("start_line") else path or "—"


def _row(*values: Any) -> str:
    return "| " + " | ".join(_safe(value) for value in values) + " |"


def _append_records(lines: list[str], label: str, records: list[dict[str, Any]], detail_key: str) -> None:
    for record in records:
        path = record.get("path") or record.get("location")
        if isinstance(path, dict):
            path = path.get("path")
        kind = record.get("kind") or record.get("error_code")
        qualifier = f" ({_safe(kind)})" if kind else ""
        lines.append(f"- {label}{qualifier} {_safe(path)} — {_safe(record.get(detail_key))}")


def export_report_markdown(report: ScanReport | dict[str, Any]) -> str:
    """Return a standalone Markdown rendering of a v1.0 report."""
    data = report.to_dict() if isinstance(report, ScanReport) else report
    if data.get("contract_version") != "1.0":
        raise ValueError("Markdown export requires scan report contract 1.0")

    identity = data["scanner"]
    provenance = data["input_provenance"]
    trust = data["trust_score"]
    summary = data["executive_summary"]
    coverage = data["coverage"]
    queue = data["review_queue"]
    findings = {finding["finding_id"]: finding for finding in data["findings"]}
    primary_counts: Counter[str] = Counter()
    secondary_counts: Counter[str] = Counter()
    for finding in findings.values():
        owasp = finding["owasp_mapping"]
        if owasp["status"] == "mapped":
            primary = owasp["primary_id"]
            primary_counts[primary] += 1
            secondary_counts.update(set(owasp.get("secondary_ids", ())) - {primary})

    lines = [
        "# MCP security scan report", "",
        f"- Server ID — {_safe(provenance['server_id'])}",
        f"- Scanner version — {_safe(identity['version'])}",
        f"- Scan profile — {_safe(identity['profile'])}",
        f"- Ruleset SHA-256 — {_safe(identity.get('ruleset_sha256'))}",
        f"- OWASP profile — {_safe(identity.get('owasp_profile'))}",
        f"- ATLAS profile — {_safe(identity.get('atlas_profile'))}",
        f"- Generated at — {_safe(data['generated_at'])}", "",
        "## Trust Score and policy", "",
        f"- Trust Score — {_safe(str(trust['displayed_score']) + '/100' if trust.get('displayed_score') is not None else None)}",
        f"- Observed score — {_safe(trust.get('observed_score'))}",
        f"- Score scope — {_safe(trust.get('score_scope'))}",
        f"- Provisional cap — {_safe(trust.get('provisional_cap'))}",
        f"- Scan status — {_safe(data['scan_status'])}",
        f"- Policy status — {_safe(data['policy_status'])}",
        f"- Exit code — {_safe(data['exit_code'])}", "",
        "## Executive summary and Top 5 findings", "",
        _safe(summary.get("tldr")), "",
        "| Severity | Finding | OWASP | MITRE ATLAS | Cisco | Location | Remediation |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in summary["top_5"]:
        finding = findings.get(item["finding_id"], {})
        atlas = finding.get("mitre_atlas_mapping") or {}
        atlas_label = " ".join(
            str(atlas[key]) for key in ("primary_technique_id", "primary_technique_name") if atlas.get(key)
        )
        lines.append(_row(
            item.get("severity"), item.get("title"), item.get("owasp_id"),
            atlas_label, ", ".join(atlas.get("cisco_aitech_ids", ())),
            _location(finding), finding.get("remediation") or item.get("remediation"),
        ))
    if not summary["top_5"]:
        lines.append("| — | No findings in Top 5 | — | — | — | — | — |")

    incomplete = data["scan_status"] != "complete"
    boundaries = coverage.get("analysis_boundaries", ())
    lines += [
        "", "## OWASP MCP Top 10 2025", "",
        "Counts are based on deduplicated findings. A zero count means the scan did not observe a mapped finding in its inspected scope.",
        "", "| Risk | Primary | Secondary | Static observation |", "|---|---:|---:|---|",
    ]
    for number, name in enumerate(_OWASP_RISKS, 1):
        code = f"MCP{number:02}:2025"
        if primary_counts[code] or secondary_counts[code]:
            status = "Static detected"
        elif incomplete:
            status = "Not observed in available static coverage"
        elif number in {7, 8, 9, 10}:
            status = "Not observed (static scope). Runtime / infrastructure checks may be needed."
        else:
            status = "Not observed (static scope)"
        lines.append(_row(f"{code} — {name}", primary_counts[code], secondary_counts[code], status))

    lines += ["", "## Redacted evidence", ""]
    if not findings:
        lines.append("No finding evidence recorded.")
    for finding in findings.values():
        evidence = finding.get("redacted_evidence") or {}
        lines.append(f"- **{_safe(finding['rule_id'])}** · {_safe(finding['finding_id'])} · {_safe(_location(finding))}")
        lines.append(f"  - Evidence — {_safe(evidence.get('snippet'))}")
        for limitation in finding.get("limitations", ()):
            lines.append(f"  - Limitation — {_safe(limitation)}")

    lines += ["", "## Coverage limits and review queue", "",
              f"- SCA status — {_safe(coverage.get('sca_status'))}"]
    for surface, status in sorted(coverage.get("surfaces", {}).items()):
        if status in {"partial", "failed", "unmeasured", "skipped", "unmeasured_no_rules"}:
            lines.append(f"- Surface {_safe(surface)} — {_safe(status)}")
    _append_records(lines, "Read error", coverage.get("read_errors", []), "message")
    _append_records(lines, "Skipped file", coverage.get("skipped_files", []), "reason")
    _append_records(lines, "Skipped by budget", coverage.get("skipped_budget", []), "reason")
    _append_records(lines, "Analysis boundary", boundaries, "detail")
    lines.append(f"- Review status — {_safe(queue.get('status'))}")
    lines.append(f"- Review required — {_safe(queue.get('requires_review'))}")
    lines.append(f"- Review priority — {_safe(queue.get('priority_tier'))}")
    for reason in queue.get("reasons", ()):
        lines.append(f"  - {_safe(reason)}")
    lines.append("- Reviewer 1 records evidence and disposition. Reviewer 2 checks the disposition independently.")
    return "\n".join(lines) + "\n"

