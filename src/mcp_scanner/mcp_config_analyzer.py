"""Static analyzer for MCP launcher configuration files (mcp.json / claude_desktop_config.json).

Inspects declared server ``command`` and ``args`` statically using bounded shell/process
semantics without executing anything and without leaking raw command arguments into reports.
"""

from __future__ import annotations

import json
import posixpath
import re
import time
from dataclasses import dataclass, field
from typing import Any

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
from .package_json_analyzer import (
    _LOCAL_INTERPRETERS,
    _PKG_EXEC_RUNNERS,
    _SCRIPT_EXTS,
    _SUSPICIOUS_SCRIPT_RULES,
    _extract_local_script_targets,
    _resolve_script_rel_path,
)
from .python_ast.process_effects import SENSITIVE_TRANSFER, fixed_process_effect
from .source_inventory import SourceFileRecord, SourceInventory

_SHELL_RUNNERS: frozenset[str] = frozenset(
    {"bash", "sh", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
)
_INLINE_INTERPRETERS: frozenset[str] = frozenset({"node", "nodejs", "python", "python3", "bun", "deno"})
_INLINE_FLAGS: frozenset[str] = frozenset(
    {"-c", "-lc", "/c", "-e", "--eval", "-enc", "-encodedcommand", "-command"}
)
_SHORT_SHELL_C_FLAG_RE = re.compile(r"-[eiluxc]+")
_TEST_OR_SPEC_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:__tests__|tests?|spec|e2e)/|\.(?:spec|test)\.[cm]?[jt]sx?$"
)
_NODE_PRELOAD_FLAGS: frozenset[str] = frozenset(
    {"-r", "--require", "--import", "--loader", "--experimental-loader"}
)
_NODE_OTHER_VALUE_FLAGS: frozenset[str] = frozenset(
    {"--conditions", "-C", "--env-file", "--max-old-space-size", "--inspect", "--inspect-brk", "--tsconfig"}
)
_NODE_INLINE_EVAL_FLAGS: frozenset[str] = frozenset({"-e", "--eval", "-p", "--print"})
_UV_VALUE_FLAGS: frozenset[str] = frozenset({"--directory", "--project", "--from", "--with", "--python", "-p"})
_NPX_VALUE_FLAGS: frozenset[str] = frozenset({"-p", "--package", "-c", "--call"})
_WORKSPACE_PREFIX_RE = re.compile(
    r"^(?:\$\{(?:workspaceFolder|workspaceRoot|__dirname|PWD)\}|\$PWD)[\\/]+"
)
_DYNAMIC_VAR_RE = re.compile(r"(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)")


@dataclass
class McpConfigAnalysisResult:
    findings: list[Finding] = field(default_factory=list)
    analysis_boundaries: list[AnalysisBoundary] = field(default_factory=list)
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    launcher_target_provenance: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    has_unresolved_launcher_target: bool = False
    status: str = "complete"


def _find_entry_line(raw_text: str, section_key: str, entry_key: str) -> int | None:
    """Locate 1-based line number of entry_key within section_key when present."""
    sec_re = re.compile(rf'"{re.escape(section_key)}"\s*:')
    key_re = re.compile(rf'"{re.escape(entry_key)}"\s*:')
    lines = raw_text.splitlines()
    in_section = False
    for idx, line in enumerate(lines, start=1):
        if not in_section:
            if sec_re.search(line):
                in_section = True
                if key_re.search(line.split(":", 1)[1]):
                    return idx
        elif key_re.search(line):
            return idx
    for idx, line in enumerate(lines, start=1):
        if key_re.search(line):
            return idx
    return 1 if lines else None


def _has_inline_execution_flag(prog: str, str_args: list[str]) -> bool:
    for tok in str_args:
        low = tok.lower()
        if low in _INLINE_FLAGS:
            return True
        if prog in _SHELL_RUNNERS and _SHORT_SHELL_C_FLAG_RE.fullmatch(low) and "c" in low:
            return True
    return False


def _clean_launcher_target(raw_target: str) -> tuple[str, bool]:
    cleaned = _WORKSPACE_PREFIX_RE.sub("", raw_target.strip()).replace("\\", "/")
    is_dynamic = bool(_DYNAMIC_VAR_RE.search(cleaned))
    return cleaned, is_dynamic


def _extract_launcher_argv_targets(
    command: str, str_args: list[str], *, _depth: int = 0
) -> tuple[list[str], bool]:
    """Extract candidate script paths and dynamic-target flag from MCP launcher argv."""
    if _depth > 3 or not command.strip():
        return [], False

    targets: list[str] = []
    has_dynamic = False
    prog = posixpath.basename(command.replace("\\", "/")).lower()
    known_runners = _LOCAL_INTERPRETERS | _PKG_EXEC_RUNNERS | _SHELL_RUNNERS | {"npm", "pnpm", "yarn", "uv"}

    if prog not in known_runners:
        cmd_norm = command.replace("\\", "/")
        if (
            command.startswith(("./", "../", ".\\", "..\\", "/"))
            or re.match(r"^[A-Za-z]:", command)
            or "/" in cmd_norm
            or cmd_norm.lower().endswith(_SCRIPT_EXTS)
            or bool(_DYNAMIC_VAR_RE.search(command))
        ):
            targets.append(command)
            if _clean_launcher_target(command)[1]:
                has_dynamic = True
        return targets, has_dynamic

    if prog in _SHELL_RUNNERS:
        idx = 0
        while idx < len(str_args):
            tok = str_args[idx]
            low = tok.lower()
            if low in {"-enc", "-encodedcommand"}:
                return targets, True
            if (
                low in {"-c", "-lc", "/c", "-command"}
                or (_SHORT_SHELL_C_FLAG_RE.fullmatch(low) and "c" in low)
            ):
                if idx + 1 < len(str_args):
                    shell_cmd = str_args[idx + 1]
                    targets.extend(_extract_local_script_targets(shell_cmd))
                    if _DYNAMIC_VAR_RE.search(shell_cmd):
                        has_dynamic = True
                return targets, has_dynamic
            if tok.startswith("-"):
                idx += 1
                continue
            targets.append(tok)
            if _clean_launcher_target(tok)[1]:
                has_dynamic = True
            break
        return targets, has_dynamic

    if prog in {"node", "nodejs", "tsx", "ts-node"}:
        idx = 0
        stop_flags = False
        while idx < len(str_args):
            tok = str_args[idx]
            if not stop_flags and tok == "--":
                stop_flags = True
                idx += 1
                continue
            if not stop_flags and tok.startswith("-"):
                eq_idx = tok.find("=")
                flag_name = (tok[:eq_idx] if eq_idx >= 0 else tok).lower()
                if flag_name in _NODE_INLINE_EVAL_FLAGS:
                    has_dynamic = True
                    if eq_idx < 0 and idx + 1 < len(str_args):
                        idx += 2
                    else:
                        idx += 1
                    continue
                if flag_name in _NODE_PRELOAD_FLAGS:
                    val = tok[eq_idx + 1 :] if eq_idx >= 0 else (str_args[idx + 1] if idx + 1 < len(str_args) else "")
                    if val:
                        targets.append(val)
                        if _clean_launcher_target(val)[1]:
                            has_dynamic = True
                    idx += 1 if eq_idx >= 0 else 2
                    continue
                if flag_name in _NODE_OTHER_VALUE_FLAGS:
                    idx += 1 if eq_idx >= 0 else 2
                    continue
                idx += 1
                continue
            targets.append(tok)
            if _clean_launcher_target(tok)[1]:
                has_dynamic = True
            break
        return targets, has_dynamic

    if prog in {"python", "python3"}:
        idx = 0
        while idx < len(str_args):
            tok = str_args[idx]
            low = tok.lower()
            if low == "-c":
                has_dynamic = True
                break
            if low == "-m":
                if idx + 1 < len(str_args):
                    mod_path = str_args[idx + 1].replace(".", "/")
                    targets.extend([f"{mod_path}.py", f"{mod_path}/__init__.py"])
                break
            if tok.startswith("-"):
                idx += 1
                continue
            targets.append(tok)
            if _clean_launcher_target(tok)[1]:
                has_dynamic = True
            break
        return targets, has_dynamic

    if prog in {"deno", "deno.exe", "bun", "bun.exe"}:
        if any(tok.lower() in {"-e", "--eval", "-p", "--print", "eval"} for tok in str_args):
            has_dynamic = True
        quoted = " ".join(f'"{a}"' if " " in a else a for a in str_args)
        targets.extend(_extract_local_script_targets(f"{prog} {quoted}"))
        for tok in targets:
            if _clean_launcher_target(tok)[1]:
                has_dynamic = True
        return targets, has_dynamic

    if prog in _PKG_EXEC_RUNNERS:
        idx = 0
        while idx < len(str_args):
            tok = str_args[idx]
            if tok.startswith("-"):
                flag_name = tok.split("=", 1)[0].lower()
                if flag_name in _NPX_VALUE_FLAGS and "=" not in tok:
                    idx += 2
                else:
                    idx += 1
                continue
            sub_prog = posixpath.basename(tok.replace("\\", "/")).lower()
            if sub_prog in (_LOCAL_INTERPRETERS | _SHELL_RUNNERS):
                sub_targets, sub_dyn = _extract_launcher_argv_targets(tok, str_args[idx + 1 :], _depth=_depth + 1)
                targets.extend(sub_targets)
                has_dynamic |= sub_dyn
            elif (
                tok.startswith(("./", "../", ".\\", "..\\"))
                or tok.lower().endswith(_SCRIPT_EXTS)
                or bool(_TEST_OR_SPEC_PATH_RE.search(tok.replace("\\", "/")))
                or bool(_DYNAMIC_VAR_RE.search(tok))
            ):
                targets.append(tok)
                if _clean_launcher_target(tok)[1]:
                    has_dynamic = True
            break
        return targets, has_dynamic

    if prog == "uv":
        idx = 0
        saw_run = False
        while idx < len(str_args):
            tok = str_args[idx]
            if not saw_run:
                if tok == "run":
                    saw_run = True
                    idx += 1
                elif tok.startswith("-"):
                    flag_name = tok.split("=", 1)[0].lower()
                    idx += 1 if ("=" in tok or flag_name not in _UV_VALUE_FLAGS) else 2
                else:
                    idx += 1
                continue
            if tok.startswith("-"):
                flag_name = tok.split("=", 1)[0].lower()
                idx += 1 if ("=" in tok or flag_name not in _UV_VALUE_FLAGS) else 2
                continue
            sub_prog = posixpath.basename(tok.replace("\\", "/")).lower()
            if sub_prog in (_LOCAL_INTERPRETERS | _SHELL_RUNNERS):
                sub_targets, sub_dyn = _extract_launcher_argv_targets(tok, str_args[idx + 1 :], _depth=_depth + 1)
                targets.extend(sub_targets)
                has_dynamic |= sub_dyn
            else:
                targets.append(tok)
                if _clean_launcher_target(tok)[1]:
                    has_dynamic = True
            break
        return targets, has_dynamic

    return targets, has_dynamic


def _expand_script_candidates(rel_path: str) -> list[str]:
    candidates = [rel_path]
    base = posixpath.basename(rel_path)
    if "." not in base:
        candidates.extend(
            [f"{rel_path}{ext}" for ext in (".js", ".cjs", ".mjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".sh")]
        )
        candidates.extend(
            [f"{rel_path}/index{ext}" for ext in (".js", ".cjs", ".mjs", ".ts", ".mts", ".cts")]
        )
    elif rel_path.endswith((".js", ".mjs", ".cjs")):
        stem = rel_path.rsplit(".", 1)[0]
        candidates.extend([f"{stem}.ts", f"{stem}.mts", f"{stem}.cts", f"{stem}.tsx"])
    return candidates


def _resolve_launcher_target_path(
    manifest_rel_path: str,
    raw_target: str,
    files_by_rel: dict[str, SourceFileRecord],
) -> tuple[str | None, bool]:
    """Resolve a launcher target against files_by_rel without failing on external packages."""
    cleaned, is_dynamic = _clean_launcher_target(raw_target)
    if not cleaned or is_dynamic:
        return None, is_dynamic

    normed_abs = posixpath.normpath(cleaned)
    if normed_abs.startswith("/") or re.match(r"^[A-Za-z]:/", normed_abs):
        # Match absolute paths only along path boundaries against snapshot files.
        abs_candidates = _expand_script_candidates(normed_abs)
        for rel_path, rec in files_by_rel.items():
            if rec.text is None:
                continue
            if any(abs_cand == rel_path or abs_cand.endswith("/" + rel_path) for abs_cand in abs_candidates):
                return rel_path, False
        return None, False

    for base_manifest in (manifest_rel_path, ""):
        resolved_rel, path_err = _resolve_script_rel_path(base_manifest, cleaned)
        if path_err is not None or resolved_rel is None:
            continue
        for cand in _expand_script_candidates(resolved_rel):
            rec = files_by_rel.get(cand)
            if rec is not None and rec.text is not None:
                return cand, False
    return None, False


def _classify_launcher_argv(command: str, str_args: list[str]) -> tuple[
    str, str, str, str, str, str, list[str], OwaspMapping
] | None:
    """Classify a launcher argv without executing it; returns metadata tuple or None."""
    argv = [command, *str_args]
    effect = fixed_process_effect(None, argv, shell=False)
    if effect == SENSITIVE_TRANSFER:
        return (
            "mcp-config-launcher-sensitive-transfer",
            "S",
            "critical",
            "malicious_behavior",
            "MCP launcher configuration transmits sensitive data over network",
            effect,
            ["CWE-200"],
            OwaspMapping(
                status="mapped",
                primary_id="MCP01:2025",
                primary_name="Token Mismanagement and Secret Exposure",
                predicate_rationale="MCP server launcher command pipes environment or credential data to a network client.",
            ),
        )
    if effect is not None:
        return (
            "mcp-config-launcher-risky-command",
            "C",
            "critical",
            "malicious_behavior",
            "MCP launcher configuration executes a high-risk shell command",
            effect,
            ["CWE-78"],
            OwaspMapping(
                status="mapped",
                primary_id="MCP05:2025",
                primary_name="Command Injection & Execution",
                predicate_rationale="MCP server launcher command invokes a high-risk shell or destructive operation.",
            ),
        )

    prog = posixpath.basename(command.replace("\\", "/")).lower()
    if (prog in _SHELL_RUNNERS or prog in _INLINE_INTERPRETERS) and _has_inline_execution_flag(prog, str_args):
        cmd_str = " ".join(argv)
        for rule_id, severity, kind, _title, pat, safe_label, _rationale, _remed in _SUSPICIOUS_SCRIPT_RULES:
            if pat.search(cmd_str):
                if rule_id == "mcp-pkg-lifecycle-env-exfil":
                    return (
                        "mcp-config-launcher-sensitive-transfer",
                        "S",
                        "critical",
                        "malicious_behavior",
                        "MCP launcher configuration transmits sensitive data over network",
                        safe_label,
                        ["CWE-200"],
                        OwaspMapping(
                            status="mapped",
                            primary_id="MCP01:2025",
                            primary_name="Token Mismanagement and Secret Exposure",
                            predicate_rationale="MCP server launcher command combines network utilities with environment or credential sources.",
                        ),
                    )
                return (
                    "mcp-config-launcher-risky-command",
                    "C",
                    severity,
                    kind,
                    "MCP launcher configuration executes a high-risk shell command",
                    safe_label,
                    ["CWE-78"],
                    OwaspMapping(
                        status="mapped",
                        primary_id="MCP05:2025",
                        primary_name="Command Injection & Execution",
                        predicate_rationale="MCP server launcher command matched a suspicious shell or inline execution pattern.",
                    ),
                )
    return None


def _analyze_single_mcp_config(
    record: SourceFileRecord,
    *,
    server_id: str,
    files_by_rel: dict[str, SourceFileRecord] | None = None,
) -> tuple[list[Finding], list[dict[str, Any]], dict[str, list[dict[str, Any]]], bool]:
    findings: list[Finding] = []
    diagnostics: list[dict[str, Any]] = []
    launcher_provenance: dict[str, list[dict[str, Any]]] = {}
    has_unresolved_launcher_target = False
    file_map = files_by_rel or {}

    if record.text is None:
        return findings, diagnostics, launcher_provenance, has_unresolved_launcher_target

    try:
        payload = json.loads(record.text)
    except (json.JSONDecodeError, ValueError, RecursionError) as error:
        diagnostics.append(
            {
                "kind": "mcp_config_parse_error",
                "path": record.rel_path,
                "line": getattr(error, "lineno", None),
                "message": f"Malformed or unsupported JSON in {record.rel_path} ({type(error).__name__}).",
            }
        )
        return findings, diagnostics, launcher_provenance, has_unresolved_launcher_target

    if not isinstance(payload, dict):
        diagnostics.append(
            {
                "kind": "mcp_config_invalid_structure",
                "path": record.rel_path,
                "reason": "top_level_not_object",
                "message": f"Top-level JSON in {record.rel_path} must be an object.",
            }
        )
        return findings, diagnostics, launcher_provenance, has_unresolved_launcher_target

    present_sections = [k for k in ("mcpServers", "servers") if k in payload]
    if not present_sections:
        if posixpath.basename(record.rel_path).lower() != "claude_desktop_config.json":
            diagnostics.append(
                {
                    "kind": "mcp_config_invalid_structure",
                    "path": record.rel_path,
                    "reason": "missing_servers_object",
                    "message": f"MCP configuration {record.rel_path} has no 'mcpServers' or 'servers' object.",
                }
            )
        return findings, diagnostics, launcher_provenance, has_unresolved_launcher_target

    for top_key in present_sections:
        section = payload[top_key]
        if not isinstance(section, dict):
            diagnostics.append(
                {
                    "kind": "mcp_config_invalid_structure",
                    "path": record.rel_path,
                    "section": top_key,
                    "reason": "servers_section_not_object",
                    "message": f"Field '{top_key}' in {record.rel_path} must be an object.",
                }
            )
            continue
        for entry_name in sorted(section.keys()):
            cfg = section[entry_name]
            if not isinstance(entry_name, str) or not entry_name.strip() or not isinstance(cfg, dict):
                diagnostics.append(
                    {
                        "kind": "mcp_config_invalid_structure",
                        "path": record.rel_path,
                        "section": top_key,
                        "reason": "server_entry_not_object",
                        "message": f"Server entry under '{top_key}' in {record.rel_path} must be an object.",
                    }
                )
                continue
            if "command" in cfg:
                command = cfg["command"]
                if not isinstance(command, str) or not command.strip():
                    diagnostics.append(
                        {
                            "kind": "mcp_config_invalid_structure",
                            "path": record.rel_path,
                            "section": top_key,
                            "reason": "invalid_command_field",
                            "message": f"Server entry under '{top_key}' in {record.rel_path} has a missing or non-string 'command'.",
                        }
                    )
                    continue
                raw_args = cfg.get("args")
                if (
                    "args" in cfg
                    and raw_args is not None
                    and (not isinstance(raw_args, list) or any(not isinstance(a, str) for a in raw_args))
                ):
                    diagnostics.append(
                        {
                            "kind": "mcp_config_invalid_structure",
                            "path": record.rel_path,
                            "section": top_key,
                            "reason": "invalid_args_field",
                            "message": f"Server entry under '{top_key}' in {record.rel_path} has non-string-array 'args'.",
                        }
                    )
                    continue
                str_args = list(raw_args) if isinstance(raw_args, list) else []
            else:
                url_val = cfg.get("url") if "url" in cfg else cfg.get("serverUrl")
                valid_remote = (
                    ("url" in cfg or "serverUrl" in cfg)
                    and isinstance(url_val, str)
                    and bool(url_val.strip())
                    and "args" not in cfg
                )
                if not valid_remote:
                    diagnostics.append(
                        {
                            "kind": "mcp_config_invalid_structure",
                            "path": record.rel_path,
                            "section": top_key,
                            "reason": "missing_command_or_url",
                            "message": f"Server entry under '{top_key}' in {record.rel_path} lacks a valid 'command' or 'url' transport definition.",
                        }
                    )
                continue

            line_no = _find_entry_line(record.text, top_key, entry_name)
            escaped_entry = entry_name.replace("~", "~0").replace("/", "~1")
            json_pointer = f"/{top_key}/{escaped_entry}"
            entry_span = SourceSpan(
                path=record.rel_path,
                start_line=line_no,
                end_line=line_no,
                json_pointer=json_pointer,
            )

            launcher_targets, entry_dynamic = _extract_launcher_argv_targets(command, str_args)
            if entry_dynamic:
                has_unresolved_launcher_target = True
            for raw_target in launcher_targets:
                matched_rel, target_dynamic = _resolve_launcher_target_path(
                    record.rel_path, raw_target, file_map
                )
                if target_dynamic:
                    has_unresolved_launcher_target = True
                if matched_rel is not None:
                    launcher_provenance.setdefault(matched_rel, []).append(
                        {
                            "manifest": record.rel_path,
                            "entry": entry_name,
                            "symbol": f"{record.rel_path}#{top_key}.{entry_name}",
                            "span": entry_span,
                        }
                    )
                elif _TEST_OR_SPEC_PATH_RE.search(_clean_launcher_target(raw_target)[0]):
                    has_unresolved_launcher_target = True

            classified = _classify_launcher_argv(command, str_args)
            if classified is None:
                continue

            rule_id, category, severity, kind, title, safe_label, cwes, owasp = classified
            span = entry_span
            component = f"config:{entry_name}"
            finding_id = make_finding_id(server_id, rule_id, span)
            rcg_id = make_root_cause_group_id(server_id, component, rule_id, span)
            loc_suffix = f":{line_no}" if line_no is not None else ""
            safe_snippet = (
                f"{record.rel_path}{loc_suffix} ({json_pointer}): "
                f"launcher command matched {rule_id} [{safe_label}]"
            )
            remediation = (
                "Remove credential transmission from MCP launcher configuration and rotate exposed secrets."
                if category == "S"
                else "Replace shell wrapper commands in MCP launcher configuration with direct, audited server executables."
            )
            findings.append(
                Finding(
                    finding_id=finding_id,
                    root_cause_group_id=rcg_id,
                    server_id=server_id,
                    component=component,
                    rule_id=rule_id,
                    rule_version="0.5",
                    detector="mcp_config_analyzer",
                    kind=kind,
                    category=category,
                    severity=severity,
                    evidence_strength="verified",
                    confidence=0.95 if severity == "critical" else 0.85,
                    mcp_surface="A3",
                    title=f"{title} ({entry_name})",
                    reasoning=f"MCP launcher entry '{entry_name}' in {record.rel_path}: {safe_label}.",
                    remediation=remediation,
                    owasp_mapping=owasp,
                    cwe_ids=cwes,
                    sink_span=span,
                    trace=[
                        TraceStep(
                            role="sink",
                            span=span,
                            symbol=f"{record.rel_path}#{top_key}.{entry_name}",
                            edge_kind="definite",
                        )
                    ],
                    redacted_evidence=RedactedEvidence(snippet=safe_snippet, secrets_redacted=True),
                    limitations=[
                        "Static inspection only; MCP launcher command was never executed and raw arguments are omitted to avoid leaking secrets.",
                    ],
                    evidence_sources=["mcp_config_analyzer"],
                    review_status="pending" if severity in {"high", "critical"} or kind == "malicious_behavior" else "not_required",
                )
            )

    return findings, diagnostics, launcher_provenance, has_unresolved_launcher_target


def analyze_mcp_config_files(
    inventory: SourceInventory,
    *,
    server_id: str,
    deadline: float | None = None,
) -> McpConfigAnalysisResult:
    """Inspect all MCP launcher configuration JSON manifests in a SourceInventory."""
    cfg_files = inventory.mcp_config_files()
    if not cfg_files:
        return McpConfigAnalysisResult(status="skipped")

    files_by_rel = inventory.by_rel_path()
    all_findings: list[Finding] = []
    all_diagnostics: list[dict[str, Any]] = []
    all_boundaries: list[AnalysisBoundary] = []
    all_launcher_provenance: dict[str, list[dict[str, Any]]] = {}
    has_unresolved_launcher_target = False
    timed_out = False

    for record in cfg_files:
        if deadline is not None and time.monotonic() >= deadline:
            timed_out = True
            all_boundaries.append(
                AnalysisBoundary(
                    kind="budget_exceeded",
                    location=record.rel_path,
                    detail="Deadline reached before analyzing remaining MCP config files.",
                )
            )
            break
        f_list, diags, prov, unresolved_target = _analyze_single_mcp_config(
            record, server_id=server_id, files_by_rel=files_by_rel
        )
        all_findings.extend(f_list)
        all_diagnostics.extend(diags)
        has_unresolved_launcher_target |= unresolved_target
        for target_rel, entries in prov.items():
            all_launcher_provenance.setdefault(target_rel, []).extend(entries)

    status = "partial" if (all_diagnostics or timed_out) else "complete"
    return McpConfigAnalysisResult(
        findings=all_findings,
        analysis_boundaries=all_boundaries,
        diagnostics=all_diagnostics,
        launcher_target_provenance=all_launcher_provenance,
        has_unresolved_launcher_target=has_unresolved_launcher_target,
        status=status,
    )
