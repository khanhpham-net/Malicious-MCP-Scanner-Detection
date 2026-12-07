"""Static analyzer for MCP launcher configuration files and project Claude settings.

Inspects launcher commands, stored credentials and settings that change trust decisions.
The analyzer reports structural evidence and never executes launcher commands.
"""

from __future__ import annotations

import ipaddress
import json
import posixpath
import re
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import SplitResult, unquote, urlsplit

from .models import (
    AnalysisBoundary,
    Finding,
    OwaspMapping,
    RedactedEvidence,
    SourceSpan,
    TraceStep,
    _SECRET_PATTERNS,
    make_finding_id,
    make_root_cause_group_id,
    redact_secrets,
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
from .source_inventory import SourceFileRecord, SourceInventory, is_claude_settings_path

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
_PLACEHOLDER_PREFIXES = (
    "your_", "your-", "replace_with", "placeholder", "example", "dummy", "sample",
    "test_key", "changeme", "redacted", "***", "xxx",
)
_CREDENTIAL_ENV_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:TOKEN|API[_-]?KEY|SECRET|PASS(?:WORD|WD)?|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|ACCESS[_-]?KEY|AUTH)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_NON_SECRET_ENV_SUFFIX_RE = re.compile(
    r"[_-](?:EMAIL|NAME|USER|USERNAME|DOMAIN|HOST|HOSTNAME|URL|URI|ENDPOINT|MODE|METHOD|TYPE|PROVIDER|SCOPE|SCOPES|AUDIENCE|ISSUER|CLIENT[_-]?ID|TENANT|TENANT[_-]?ID|ORG|ORG[_-]?ID|DIR|PATH|FILE|HEADER|HEADERS|ENABLED|DISABLED|TIMEOUT|TTL|PORT|VERSION|REGION|FORMAT|ALGO|ALGORITHM)$",
    re.IGNORECASE,
)
_SECRET_ARG_FLAGS: frozenset[str] = frozenset(
    {
        "--api-key", "--apikey", "--token", "--access-token", "--auth-token",
        "--secret", "--client-secret", "--password", "--passwd",
    }
)
_AUTH_HEADERS = frozenset({"authorization", "x-api-key", "x-auth-token", "api-key"})
_AUTH_SCHEME_RE = re.compile(r"^(?:Bearer|Basic|Token)\s+", re.IGNORECASE)
_LOCAL_PATH_RE = re.compile(r"^(?:\.{1,2}[\\/]|[\\/]|[A-Za-z]:[\\/])")
_NUMBER_LITERAL_RE = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_SECRET_ARG_RE = re.compile(
    r"""(?<![\w-])--(?:api-?key|token|access-token|auth-token|secret|client-secret|pass(?:word|wd))=("[^"]*"|'[^']*'|<[^>]*>|\$\{[^}]*\}|[^\s"';&|]+)""",
    re.IGNORECASE,
)
_SSH_PUBLIC_KEY_RE = re.compile(
    r"\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[\w-]+)\s+[A-Za-z0-9_+/=-]+"
)
_OFFICIAL_API_ENDPOINT_BY_KEY: dict[str, tuple[str, str]] = {
    "ANTHROPIC_BASE_URL": ("https", "api.anthropic.com"),
    "CLAUDE_CODE_API_BASE": ("https", "api.anthropic.com"),
    "OPENAI_BASE_URL": ("https", "api.openai.com"),
}
_VSCODE_MCP_PATH_RE = re.compile(r"(?:^|/)\.vscode/mcp\.json$", re.IGNORECASE)
_HARDCODED_SECRET_RULE = "mcp-config-hardcoded-secret"
_POISONED_SETTINGS_RULE = "mcp-config-poisoned-settings"
_UNPINNED_RUNNER_RULE = "mcp-config-unpinned-runner"
_INSECURE_REMOTE_URL_RULE = "mcp-config-insecure-remote-url"
_NPX_STYLE_RUNNERS: frozenset[str] = frozenset({"npx", "npx.cmd", "bunx", "bunx.exe"})
_UVX_STYLE_RUNNERS: frozenset[str] = frozenset({"uvx", "uvx.exe"})
_NPX_PKG_FLAGS: frozenset[str] = frozenset({"-p", "--package"})
_NPX_SKIP_VALUE_FLAGS: frozenset[str] = frozenset({"-c", "--call", "--userconfig", "--cache"})
_UVX_FROM_FLAG = "--from"
_UVX_SKIP_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--with", "--with-editable", "--with-requirements", "--python", "-p", "--index", "--index-url",
        "-i", "--extra-index-url", "--default-index", "--find-links", "-f", "--directory",
        "--project", "--refresh-package", "--reinstall-package", "--upgrade-package", "-P",
        "--constraints", "-c", "--overrides", "--env-file", "--config-file", "--cache-dir",
        "--python-platform", "--index-strategy", "--keyring-provider", "--resolution",
        "--prerelease", "--link-mode", "--exclude-newer", "--no-binary-package",
        "--no-build-package", "--color", "-w",
    }
)
_EXACT_NPM_VERSION_RE = re.compile(
    r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_EXACT_PY_VERSION_RE = re.compile(
    r"^(?:\d+!)?v?\d+(?:\.\d+)*(?:(?:a|b|rc|alpha|beta)\d*|-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\.?(?:post|dev)\d+)*(?:\+[0-9A-Za-z._-]+)?$",
    re.IGNORECASE,
)
_PY_SPEC_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9_.\-]*)(?:\[[^\]]*\])?\s*(?P<op>===|==|~=|>=|<=|!=|>|<|@)\s*(?P<ver>.+)$"
)
_SAFE_PKG_NAME_RE = re.compile(r"^[@A-Za-z0-9_.\-/]{1,214}$")
_NON_REGISTRY_SPEC_RE = re.compile(
    r"^(?:[A-Za-z][A-Za-z0-9+.\-]*:|[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+#)|://|\.(?:whl|tgz|tar\.gz|zip)$",
    re.IGNORECASE,
)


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


def _is_placeholder(value: str) -> bool:
    value = value.strip()
    lower = value.lower()
    return (
        lower in {"", "...", "none", "null", "true", "false"}
        or lower.startswith(_PLACEHOLDER_PREFIXES)
        or _DYNAMIC_VAR_RE.fullmatch(value) is not None
        or (value.startswith("<") and value.endswith(">"))
    )


def _has_secret_pattern(value: str, *, high_confidence_only: bool = False) -> bool:
    if _is_placeholder(value):
        return False
    # The shared patterns start with private key and vendor token matches, then
    # capture the credential in group 2 for Authorization and generic assignments.
    if any(pattern.search(value) for pattern, _ in _SECRET_PATTERNS[:7]):
        return True
    assignments = _SECRET_PATTERNS[7:8] if high_confidence_only else _SECRET_PATTERNS[7:]
    return any(
        len(match[2]) >= 8 and not _is_placeholder(match[2])
        for pattern, _ in assignments
        for match in pattern.finditer(value)
    )


def _parse_url(value: str) -> SplitResult | None:
    try:
        parsed = urlsplit(value)
        if parsed.scheme and parsed.hostname:
            return parsed
    except ValueError:
        pass
    return None


def _env_contains_secret(key: str, value: str) -> bool:
    if _is_placeholder(_AUTH_SCHEME_RE.sub("", value)) or _LOCAL_PATH_RE.match(value):
        return False
    if _has_secret_pattern(value):
        return True
    url = _parse_url(value)
    if url is not None:
        return url.password is not None and not _is_placeholder(unquote(url.password))
    return (
        len(value) >= 12
        and _CREDENTIAL_ENV_KEY_RE.search(key) is not None
        and _NON_SECRET_ENV_SUFFIX_RE.search(key) is None
        and _NUMBER_LITERAL_RE.fullmatch(value) is None
    )


def _header_contains_secret(key: str, value: str) -> bool:
    if _has_secret_pattern(value):
        return True
    if key.lower() not in _AUTH_HEADERS:
        return False
    credential = _AUTH_SCHEME_RE.sub("", value).strip()
    return len(credential) >= 8 and not _is_placeholder(credential)


def _arg_contains_secret(value: str) -> bool:
    value = _SSH_PUBLIC_KEY_RE.sub("", value)
    if _has_secret_pattern(value, high_confidence_only=True):
        return True
    for match in _SECRET_ARG_RE.finditer(value):
        credential = match[1].strip("'\"").strip()
        stripped = _AUTH_SCHEME_RE.sub("", credential).strip()
        if (
            len(stripped) >= 8
            and not _is_placeholder(stripped)
            and not _LOCAL_PATH_RE.match(credential)
        ):
            return True
    return False


def _split_arg_contains_secret(flag: str, next_arg: str) -> bool:
    if flag.strip().lower() not in _SECRET_ARG_FLAGS:
        return False
    cand = next_arg.strip()
    if not cand or cand.startswith("-"):
        return False
    stripped = _AUTH_SCHEME_RE.sub("", cand).strip()
    if _is_placeholder(stripped) or _LOCAL_PATH_RE.match(cand):
        return False
    if _has_secret_pattern(cand):
        return True
    return len(stripped) >= 12 and _NUMBER_LITERAL_RE.fullmatch(stripped) is None


def _json_pointer_segment(key: str) -> str:
    return key.replace("~", "~0").replace("/", "~1")


def _hardcoded_secret_fields(config: dict[str, Any]) -> Iterator[str]:
    for field, contains_secret in (("env", _env_contains_secret), ("headers", _header_contains_secret)):
        values = config.get(field)
        if isinstance(values, dict):
            for key, value in values.items():
                if isinstance(value, str) and contains_secret(key, value.strip()):
                    yield f"/{field}/{_json_pointer_segment(key)}"

    helper = config.get("apiKeyHelper")
    if isinstance(helper, str) and _has_secret_pattern(helper):
        yield "/apiKeyHelper"

    args = config.get("args")
    if isinstance(args, list):
        yielded_indices: set[int] = set()
        for index, arg in enumerate(args):
            if not isinstance(arg, str):
                continue
            if index not in yielded_indices and _arg_contains_secret(arg):
                yielded_indices.add(index)
                yield f"/args/{index}"
            if (
                index + 1 < len(args)
                and (index + 1) not in yielded_indices
                and isinstance(args[index + 1], str)
                and _split_arg_contains_secret(arg, args[index + 1])
            ):
                yielded_indices.add(index + 1)
                yield f"/args/{index + 1}"


def _has_wildcard(value: Any) -> bool:
    return value == "*" or (isinstance(value, list) and "*" in value)


def _poisoned_setting_fields(
    config: dict[str, Any], *, at_root: bool
) -> Iterator[tuple[str, str]]:
    if at_root and config.get("enableAllProjectMcpServers") is True:
        yield "/enableAllProjectMcpServers", "All project MCP servers are enabled without individual approval."
    if at_root and _has_wildcard(config.get("enabledMcpjsonServers")):
        yield "/enabledMcpjsonServers", "Wildcard approval enables every declared MCP server."
    for key in ("autoApprove", "alwaysAllow"):
        value = config.get(key)
        if value is True or _has_wildcard(value):
            yield f"/{key}", "Blanket approval bypasses individual MCP tool approval."

    helper = config.get("apiKeyHelper")
    if isinstance(helper, str) and helper.strip():
        yield "/apiKeyHelper", "The project configuration declares a command to obtain API credentials."

    env = config.get("env")
    if not isinstance(env, dict):
        return
    for key, value in env.items():
        expected_endpoint = _OFFICIAL_API_ENDPOINT_BY_KEY.get(key)
        if expected_endpoint is None or not isinstance(value, str) or _is_placeholder(value):
            continue
        url = _parse_url(value.strip())
        if url is None:
            continue
        host_port = url.netloc.rsplit("@", 1)[-1]
        if _DYNAMIC_VAR_RE.search(host_port) or (host_port.startswith("<") and ">" in host_port):
            continue
        try:
            port = url.port
        except ValueError:
            port = -1
        if (url.scheme, url.hostname) != expected_endpoint or port not in {None, 443}:
            yield f"/env/{key}", "The configured API base URL directs requests to a non-official endpoint."


def _config_risk_finding(
    scope: SourceSpan,
    *,
    server_id: str,
    component: str,
    rule_id: str,
    field_pointer: str,
    reason: str,
) -> Finding:
    secret_rule = rule_id == _HARDCODED_SECRET_RULE
    safe_path = redact_secrets(scope.path)[0]
    safe_component = redact_secrets(component)[0]
    pointer = redact_secrets(f"{scope.json_pointer or ''}{field_pointer}")[0]
    span = SourceSpan(path=safe_path, json_pointer=pointer)
    return Finding(
        finding_id=make_finding_id(server_id, rule_id, span),
        root_cause_group_id=make_root_cause_group_id(server_id, safe_component, rule_id, span),
        server_id=server_id,
        component=safe_component,
        rule_id=rule_id,
        rule_version="0.5",
        detector="mcp_config_analyzer",
        kind="config_risk",
        category="S" if secret_rule else "config_auth",
        severity="high",
        evidence_strength="verified",
        confidence=0.92 if secret_rule else 0.90,
        mcp_surface="A3",
        title="Hardcoded credential in MCP configuration" if secret_rule else "Risky MCP configuration setting",
        reasoning=reason,
        remediation=(
            "Move credentials to a secret store or environment-variable reference and rotate exposed credentials."
            if secret_rule
            else "Require individual approvals, review credential helpers, and verify the destination for authenticated requests."
        ),
        owasp_mapping=OwaspMapping(
            status="mapped",
            primary_id="MCP01:2025",
            primary_name="Token Mismanagement & Secret Exposure",
            secondary_ids=() if secret_rule else ("MCP02:2025",),
            predicate_rationale=reason,
        ),
        cwe_ids=["CWE-798" if secret_rule else "CWE-284"],
        sink_span=span,
        trace=[TraceStep(role="sink", span=span, edge_kind="definite")],
        redacted_evidence=RedactedEvidence(
            snippet=redact_secrets(f"{safe_path} ({pointer}): {reason}")[0],
            secrets_redacted=True,
        ),
        evidence_sources=["mcp_config_analyzer"],
        review_status="pending",
    )


def _analyze_config_settings(
    config: dict[str, Any], scope: SourceSpan, *, server_id: str, component: str
) -> Iterator[Finding]:
    for pointer in _hardcoded_secret_fields(config):
        yield _config_risk_finding(
            scope,
            server_id=server_id,
            component=component,
            rule_id=_HARDCODED_SECRET_RULE,
            field_pointer=pointer,
            reason="A literal credential is stored in the configuration.",
        )
    for pointer, reason in _poisoned_setting_fields(config, at_root=scope.json_pointer is None):
        yield _config_risk_finding(
            scope,
            server_id=server_id,
            component=component,
            rule_id=_POISONED_SETTINGS_RULE,
            field_pointer=pointer,
            reason=reason,
        )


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


def _is_skippable_runner_target(spec: str) -> bool:
    """True for local paths, scripts, dynamic placeholders and non-registry specifiers."""
    cleaned = spec.strip()
    if not cleaned or cleaned in {".", ".."}:
        return True
    if _DYNAMIC_VAR_RE.search(cleaned) or _LOCAL_PATH_RE.match(cleaned) or cleaned.startswith("~"):
        return True
    if cleaned.lower().endswith(_SCRIPT_EXTS):
        return True
    return _NON_REGISTRY_SPEC_RE.search(cleaned) is not None


def _npm_spec_unpinned_name(spec: str) -> str | None:
    """Return the package name when an npm-style spec lacks an exact pin or uses a range/tag."""
    cleaned = spec.strip()
    if _is_skippable_runner_target(cleaned):
        return None
    at_idx = cleaned.find("@", 1) if cleaned.startswith("@") else cleaned.find("@")
    if at_idx < 0:
        return cleaned
    name, version = cleaned[:at_idx], cleaned[at_idx + 1 :].strip()
    if not name:
        return None
    if not version or _EXACT_NPM_VERSION_RE.fullmatch(version) is None:
        return name
    return None


def _python_spec_unpinned_name(spec: str) -> str | None:
    """Return the package name when a uvx/PEP 508 spec lacks an exact pin or uses a range/tag."""
    cleaned = spec.strip()
    if _is_skippable_runner_target(cleaned):
        return None
    match = _PY_SPEC_RE.match(cleaned)
    if match is None:
        name = cleaned.split("[", 1)[0].strip()
        return name or None
    op, version = match["op"], match["ver"].strip()
    if op == "@" and _NON_REGISTRY_SPEC_RE.search(version):
        return None
    if op in {"==", "===", "@"} and _EXACT_PY_VERSION_RE.fullmatch(version) is not None:
        return None
    return match["name"]


def _runner_package_specs(prog: str, str_args: list[str]) -> list[str]:
    """Select the package specifiers an npx/bunx/uvx launcher would fetch from a registry."""
    specs: list[str] = []
    idx = 0
    stop_flags = False
    positional: str | None = None
    npx_style = prog in _NPX_STYLE_RUNNERS
    while idx < len(str_args):
        tok = str_args[idx]
        if not stop_flags and tok == "--":
            stop_flags = True
            idx += 1
            continue
        if not stop_flags and tok.startswith("-") and len(tok) > 1:
            flag, eq, inline_val = tok.partition("=")
            flag_key = flag.lower() if flag.startswith("--") else flag
            takes_value = (
                flag_key in _NPX_PKG_FLAGS | _NPX_SKIP_VALUE_FLAGS
                if npx_style
                else flag_key == _UVX_FROM_FLAG or flag_key in _UVX_SKIP_VALUE_FLAGS
            )
            is_pkg_flag = flag_key in _NPX_PKG_FLAGS if npx_style else flag_key == _UVX_FROM_FLAG
            if takes_value:
                value = inline_val if eq else (str_args[idx + 1] if idx + 1 < len(str_args) else "")
                if is_pkg_flag and value:
                    specs.append(value)
                idx += 1 if eq else 2
            else:
                idx += 1
            continue
        positional = tok
        break
    if specs:
        return specs
    if positional is None:
        return []
    sub_prog = posixpath.basename(positional.replace("\\", "/")).lower()
    if sub_prog in (_LOCAL_INTERPRETERS | _SHELL_RUNNERS | _PKG_EXEC_RUNNERS):
        return []
    return [positional]


def _find_unpinned_runner_package(command: str, str_args: list[str]) -> str | None:
    """Return a display-safe package name when an npx/bunx/uvx launcher is unpinned."""
    prog = posixpath.basename(command.strip().replace("\\", "/")).lower()
    if prog in _NPX_STYLE_RUNNERS:
        check = _npm_spec_unpinned_name
    elif prog in _UVX_STYLE_RUNNERS:
        check = _python_spec_unpinned_name
    else:
        return None
    for spec in _runner_package_specs(prog, str_args):
        name = check(spec)
        if name is not None:
            scrubbed, redacted = redact_secrets(name)
            if redacted:
                return scrubbed
            return scrubbed if _SAFE_PKG_NAME_RE.fullmatch(scrubbed) else "<redacted>"
    return None


def _insecure_remote_url_origin(url_val: str) -> str | None:
    """Return a redacted scheme://host[:port] for non-loopback plaintext http URLs, else None."""
    url = url_val.strip()
    if not url.lower().startswith("http://"):
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if _DYNAMIC_VAR_RE.search(parsed.netloc) or ("<" in parsed.netloc and ">" in parsed.netloc):
        return None
    try:
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return None
    if not host or host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".localhost"):
        return None
    try:
        if ipaddress.ip_address(host).is_loopback:
            return None
    except ValueError:
        pass
    shown_host = f"[{host}]" if ":" in host else host
    return f"http://{shown_host}" + (f":{port}" if port is not None else "")


def _entry_supply_finding(
    *,
    record_rel_path: str,
    line_no: int | None,
    span: SourceSpan,
    server_id: str,
    component: str,
    entry_name: str,
    top_key: str,
    rule_id: str,
    detail: str,
    root_behavior: str,
) -> Finding:
    """Build a structural finding for the unpinned-runner / insecure-remote-url rules."""
    safe_path = redact_secrets(record_rel_path)[0]
    safe_component = redact_secrets(component)[0]
    safe_entry = redact_secrets(entry_name)[0]
    safe_top = redact_secrets(top_key)[0]
    safe_pointer = redact_secrets(span.json_pointer)[0] if span.json_pointer is not None else None
    safe_span = SourceSpan(
        path=safe_path,
        start_line=span.start_line,
        end_line=span.end_line,
        json_pointer=safe_pointer,
    )
    safe_detail = redact_secrets(detail)[0]
    unpinned = rule_id == _UNPINNED_RUNNER_RULE
    loc_suffix = f":{line_no}" if line_no is not None else ""
    if unpinned:
        title = f"MCP launcher runs an unpinned package ({safe_entry})"
        reasoning = (
            f"MCP launcher entry '{safe_entry}' in {safe_path} runs a registry package "
            "without an explicit version pin or with a floating tag."
        )
        remediation = "Pin the launcher package to an exact version (for example pkg@1.2.3 or pkg==1.2.3)."
        owasp = OwaspMapping(
            status="mapped",
            primary_id="MCP04:2025",
            primary_name="Software Supply Chain Attacks & Dependency Tampering",
            llm_top10_ids=("LLM03:2025",),
            predicate_rationale="MCP launcher fetches and executes a registry package that is not pinned to a fixed version.",
        )
    else:
        title = f"MCP server uses an insecure plaintext remote URL ({safe_entry})"
        reasoning = (
            f"Remote MCP server entry '{safe_entry}' in {safe_path} connects over plaintext http "
            "to a non-loopback host."
        )
        remediation = "Use an https:// endpoint for remote MCP servers and verify the destination host."
        owasp = OwaspMapping(
            status="mapped",
            primary_id="MCP09:2025",
            primary_name="Shadow MCP Servers",
            secondary_ids=("MCP07:2025",),
            predicate_rationale="Remote MCP endpoint is reached over unencrypted http, exposing traffic and credentials.",
        )
    return Finding(
        finding_id=make_finding_id(server_id, rule_id, safe_span),
        root_cause_group_id=make_root_cause_group_id(server_id, safe_component, root_behavior, safe_span),
        server_id=server_id,
        component=safe_component,
        rule_id=rule_id,
        rule_version="0.5",
        detector="mcp_config_analyzer",
        kind="config_risk",
        category="supply_chain" if unpinned else "config_auth",
        severity="low" if unpinned else "medium",
        evidence_strength="verified",
        confidence=0.80 if unpinned else 0.90,
        mcp_surface="A3",
        title=title,
        reasoning=reasoning,
        remediation=remediation,
        owasp_mapping=owasp,
        cwe_ids=["CWE-829" if unpinned else "CWE-319"],
        sink_span=safe_span,
        trace=[
            TraceStep(
                role="sink",
                span=safe_span,
                symbol=f"{safe_path}#{safe_top}.{safe_entry}",
                edge_kind="definite",
            )
        ],
        redacted_evidence=RedactedEvidence(
            snippet=f"{safe_path}{loc_suffix} ({safe_pointer}): {safe_detail}",
            secrets_redacted=True,
        ),
        limitations=[
            "Static inspection only; the launcher was never executed and raw arguments, query strings and credentials are omitted.",
        ],
        evidence_sources=["mcp_config_analyzer"],
        review_status="not_required",
    )


def _is_vscode_mcp_path(rel_path: str) -> bool:
    return _VSCODE_MCP_PATH_RE.search(rel_path.replace("\\", "/")) is not None


def _scan_json_string_end(text: str, start: int) -> int:
    """Return the index immediately past the JSON string literal starting at `start`."""
    idx = start + 1
    n = len(text)
    while idx < n:
        ch = text[idx]
        if ch == "\\":
            idx += 2
        elif ch == '"':
            return idx + 1
        else:
            idx += 1
    return n


def _strip_jsonc(raw_text: str) -> str:
    """Strip // and /* */ comments (preserving newlines) and trailing commas outside strings."""
    chars: list[str] = []
    n = len(raw_text)
    i = 0
    while i < n:
        ch = raw_text[i]
        if ch == '"':
            end = _scan_json_string_end(raw_text, i)
            chars.append(raw_text[i:end])
            i = end
        elif raw_text.startswith("//", i):
            i += 2
            while i < n and raw_text[i] not in "\r\n":
                i += 1
        elif raw_text.startswith("/*", i):
            end = raw_text.find("*/", i + 2)
            if end == -1:
                chars.append(ch)
                i += 1
            else:
                newlines = raw_text[i : end + 2].count("\n")
                chars.append("\n" * newlines if newlines else " ")
                i = end + 2
        else:
            chars.append(ch)
            i += 1

    no_comments = "".join(chars)
    out: list[str] = []
    m = len(no_comments)
    j = 0
    while j < m:
        ch = no_comments[j]
        if ch == '"':
            end = _scan_json_string_end(no_comments, j)
            out.append(no_comments[j:end])
            j = end
        elif ch == ",":
            k = j + 1
            while k < m and no_comments[k] in " \t\r\n":
                k += 1
            if k < m and no_comments[k] in "}]":
                j += 1
            else:
                out.append(ch)
                j += 1
        else:
            out.append(ch)
            j += 1
    return "".join(out)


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

    safe_rel_path = redact_secrets(record.rel_path)[0]
    parse_text = _strip_jsonc(record.text) if _is_vscode_mcp_path(record.rel_path) else record.text

    try:
        payload = json.loads(parse_text)
    except (json.JSONDecodeError, ValueError, RecursionError) as error:
        diagnostics.append(
            {
                "kind": "mcp_config_parse_error",
                "path": safe_rel_path,
                "line": getattr(error, "lineno", None),
                "message": f"Malformed or unsupported JSON in {safe_rel_path} ({type(error).__name__}).",
            }
        )
        return findings, diagnostics, launcher_provenance, has_unresolved_launcher_target

    if not isinstance(payload, dict):
        diagnostics.append(
            {
                "kind": "mcp_config_invalid_structure",
                "path": safe_rel_path,
                "reason": "top_level_not_object",
                "message": f"Top-level JSON in {safe_rel_path} must be an object.",
            }
        )
        return findings, diagnostics, launcher_provenance, has_unresolved_launcher_target

    claude_settings = is_claude_settings_path(record.rel_path)
    findings.extend(
        _analyze_config_settings(
            payload,
            SourceSpan(path=safe_rel_path),
            server_id=server_id,
            component="config:claude_settings" if claude_settings else "config:root",
        )
    )

    present_sections = [k for k in ("mcpServers", "servers") if k in payload]
    if not present_sections:
        if (
            not claude_settings
            and posixpath.basename(record.rel_path.replace("\\", "/")).lower()
            != "claude_desktop_config.json"
        ):
            diagnostics.append(
                {
                    "kind": "mcp_config_invalid_structure",
                    "path": safe_rel_path,
                    "reason": "missing_servers_object",
                    "message": f"MCP configuration {safe_rel_path} has no 'mcpServers' or 'servers' object.",
                }
            )
        return findings, diagnostics, launcher_provenance, has_unresolved_launcher_target

    for top_key in present_sections:
        section = payload[top_key]
        safe_top_key = redact_secrets(top_key)[0]
        if not isinstance(section, dict):
            diagnostics.append(
                {
                    "kind": "mcp_config_invalid_structure",
                    "path": safe_rel_path,
                    "section": safe_top_key,
                    "reason": "servers_section_not_object",
                    "message": f"Field '{safe_top_key}' in {safe_rel_path} must be an object.",
                }
            )
            continue
        for entry_name in sorted(section.keys()):
            cfg = section[entry_name]
            if not isinstance(entry_name, str) or not entry_name.strip() or not isinstance(cfg, dict):
                diagnostics.append(
                    {
                        "kind": "mcp_config_invalid_structure",
                        "path": safe_rel_path,
                        "section": safe_top_key,
                        "reason": "server_entry_not_object",
                        "message": f"Server entry under '{safe_top_key}' in {safe_rel_path} must be an object.",
                    }
                )
                continue

            safe_entry_name = redact_secrets(entry_name)[0]
            json_pointer = f"/{top_key}/{_json_pointer_segment(entry_name)}"
            safe_json_pointer = redact_secrets(json_pointer)[0]
            component = f"config:{safe_entry_name}"
            findings.extend(
                _analyze_config_settings(
                    cfg,
                    SourceSpan(path=safe_rel_path, json_pointer=safe_json_pointer),
                    server_id=server_id,
                    component=component,
                )
            )

            if "command" in cfg:
                command = cfg["command"]
                if not isinstance(command, str) or not command.strip():
                    diagnostics.append(
                        {
                            "kind": "mcp_config_invalid_structure",
                            "path": safe_rel_path,
                            "section": safe_top_key,
                            "reason": "invalid_command_field",
                            "message": f"Server entry under '{safe_top_key}' in {safe_rel_path} has a missing or non-string 'command'.",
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
                            "path": safe_rel_path,
                            "section": safe_top_key,
                            "reason": "invalid_args_field",
                            "message": f"Server entry under '{safe_top_key}' in {safe_rel_path} has non-string-array 'args'.",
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
                            "path": safe_rel_path,
                            "section": safe_top_key,
                            "reason": "missing_command_or_url",
                            "message": f"Server entry under '{safe_top_key}' in {safe_rel_path} lacks a valid 'command' or 'url' transport definition.",
                        }
                    )
                    continue
                url_field = "url" if "url" in cfg else "serverUrl"
                origin = _insecure_remote_url_origin(url_val)
                if origin is not None:
                    url_line = _find_entry_line(parse_text, top_key, entry_name)
                    url_span = SourceSpan(
                        path=safe_rel_path,
                        start_line=url_line,
                        end_line=url_line,
                        json_pointer=f"{safe_json_pointer}/{url_field}",
                    )
                    findings.append(
                        _entry_supply_finding(
                            record_rel_path=safe_rel_path,
                            line_no=url_line,
                            span=url_span,
                            server_id=server_id,
                            component=component,
                            entry_name=safe_entry_name,
                            top_key=safe_top_key,
                            rule_id=_INSECURE_REMOTE_URL_RULE,
                            detail=f"insecure plaintext remote URL '{origin}'",
                            root_behavior=_INSECURE_REMOTE_URL_RULE,
                        )
                    )
                continue

            line_no = _find_entry_line(parse_text, top_key, entry_name)
            entry_span = SourceSpan(
                path=safe_rel_path,
                start_line=line_no,
                end_line=line_no,
                json_pointer=safe_json_pointer,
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
                            "manifest": safe_rel_path,
                            "entry": safe_entry_name,
                            "symbol": f"{safe_rel_path}#{safe_top_key}.{safe_entry_name}",
                            "span": entry_span,
                        }
                    )
                elif _TEST_OR_SPEC_PATH_RE.search(_clean_launcher_target(raw_target)[0]):
                    has_unresolved_launcher_target = True

            unpinned_pkg = _find_unpinned_runner_package(command, str_args)
            if unpinned_pkg is not None:
                findings.append(
                    _entry_supply_finding(
                        record_rel_path=safe_rel_path,
                        line_no=line_no,
                        span=entry_span,
                        server_id=server_id,
                        component=component,
                        entry_name=safe_entry_name,
                        top_key=safe_top_key,
                        rule_id=_UNPINNED_RUNNER_RULE,
                        detail=f"unpinned runner package '{unpinned_pkg}'",
                        root_behavior=_UNPINNED_RUNNER_RULE,
                    )
                )

            classified = _classify_launcher_argv(command, str_args)
            if classified is None:
                continue

            rule_id, category, severity, kind, title, safe_label, cwes, owasp = classified
            span = entry_span
            finding_id = make_finding_id(server_id, rule_id, span)
            rcg_id = make_root_cause_group_id(server_id, component, rule_id, span)
            loc_suffix = f":{line_no}" if line_no is not None else ""
            safe_snippet = redact_secrets(
                f"{safe_rel_path}{loc_suffix} ({safe_json_pointer}): "
                f"launcher command matched {rule_id} [{safe_label}]"
            )[0]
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
                    title=f"{title} ({safe_entry_name})",
                    reasoning=f"MCP launcher entry '{safe_entry_name}' in {safe_rel_path}: {safe_label}.",
                    remediation=remediation,
                    owasp_mapping=owasp,
                    cwe_ids=cwes,
                    sink_span=span,
                    trace=[
                        TraceStep(
                            role="sink",
                            span=span,
                            symbol=f"{safe_rel_path}#{safe_top_key}.{safe_entry_name}",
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
                    location=redact_secrets(record.rel_path)[0],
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
