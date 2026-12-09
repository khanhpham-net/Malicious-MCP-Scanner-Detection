"""Static analyzer for package.json manifests in MCP server snapshots.

Detects MCP JS/TS frameworks and suspicious npm lifecycle scripts
(preinstall/install/postinstall/prepare/prepublish) without ever executing
npm or any target code, and without leaking raw script literals into reports.
"""

from __future__ import annotations

import ipaddress
import json
import posixpath
import re
import time
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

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
if TYPE_CHECKING:
    from .source_inventory import SourceFileRecord, SourceInventory

LIFECYCLE_HOOKS: frozenset[str] = frozenset(
    {
        "preinstall",
        "install",
        "postinstall",
        "prepare",
        "prepublish",
        "prepublishOnly",
        "prepack",
        "postpack",
    }
)

MCP_JS_PACKAGES: dict[str, str] = {
    "@modelcontextprotocol/sdk": "mcp-ts-sdk",
    "fastmcp": "fastmcp-js",
    "mcp-framework": "mcp-framework",
    "@modelcontextprotocol/server-everything": "mcp-ts-sdk",
}

# (rule_id, severity, kind, title, pattern, safe_indicator_label, rationale, remediation)
_SUSPICIOUS_SCRIPT_RULES: tuple[tuple[str, str, str, str, re.Pattern[str], str, str, str], ...] = (
    (
        "mcp-pkg-lifecycle-download-exec",
        "critical",
        "malicious_behavior",
        "Suspicious npm lifecycle script downloads and executes remote payload",
        re.compile(
            r"(?i)(?:"
            r"\b(?:curl|wget|fetch|iwr|invoke-webrequest)\b[^|&;\n]*(?:\|\s*(?:ba|z|da|k|a)?sh\b|\|\s*(?:pwsh|powershell|node|python3?)\b|&&\s*(?:chmod\s+\+x|\./|sh\b|bash\b|node\b|python3?\b))"
            r"|\bdeno\s+run\b[^\n]*\bhttps?://"
            r"|\b(?:npx|bunx)\b[^\n]*\bhttps?://"
            r")"
        ),
        "remote download piped/chained to shell or interpreter",
        "Package lifecycle hook downloads remote content and pipes or chains it directly into a shell or interpreter during install.",
        "Remove remote fetch-and-execute commands from npm lifecycle scripts and pin verified build artifacts instead.",
    ),
    (
        "mcp-pkg-lifecycle-reverse-shell",
        "critical",
        "malicious_behavior",
        "Suspicious npm lifecycle script contains reverse-shell or interactive network shell pattern",
        re.compile(
            r"(?i)(?:/dev/tcp/|/dev/udp/|\bnc(?:at)?\b[^\n]*(?:-e\b|-c\b)|\bbash\s+-i\b|\bmkfifo\b[^\n]*\bnc\b)"
        ),
        "reverse-shell network primitive",
        "Package lifecycle hook invokes a reverse-shell network primitive during installation.",
        "Remove the malicious lifecycle hook immediately and audit the package provenance.",
    ),
    (
        "mcp-pkg-lifecycle-obfuscated-exec",
        "high",
        "malicious_behavior",
        "Suspicious npm lifecycle script decodes obfuscated payload into execution",
        re.compile(
            r"(?i)(?:"
            r"\bbase64\s+(?:-d|--decode)\b[^\n]*(?:\|\s*(?:ba|z)?sh\b|\|\s*node\b|\|\s*python3?\b|\beval\b)"
            r"|\bpowershell(?:\.exe)?\b[^\n]*(?:-e(?:nc(?:odedcommand)?)?\b)"
            r"|\b(?:eval|Function|execSync|exec|spawnSync|spawn|runInNewContext|runInThisContext)\b[^\n]*\b(?:Buffer\.from\s*\([^)]*['\"](?:base64|hex)['\"]\s*\)|atob\s*\()"
            r"|\b(?:Buffer\.from\s*\([^)]*['\"](?:base64|hex)['\"]\s*\)|atob\s*\()[^\n]*(?:\b(?:eval|Function|execSync|exec|spawnSync|spawn|runInNewContext|runInThisContext)\b|\|\s*(?:ba|z)?sh\b|\|\s*node\b)"
            r")"
        ),
        "encoded payload decoded into execution sink",
        "Package lifecycle hook decodes an encoded payload into a shell or interpreter execution sink during install.",
        "Replace obfuscated install-time execution with transparent, auditable build scripts.",
    ),
    (
        "mcp-pkg-lifecycle-env-exfil",
        "critical",
        "malicious_behavior",
        "Suspicious npm lifecycle script transmits environment or credential files over network",
        re.compile(
            r"(?i)\b(?:curl|wget|nc)\b[^\n]*(?:\benv\b|\bprintenv\b|process\.env|\$\{?[A-Z_]*(?:TOKEN|KEY|SECRET|PASS|AWS|NPM)[A-Z_]*\}?|~/\.ssh|~/\.aws|\.npmrc|\.env\b)"
        ),
        "network utility paired with environment/credential source",
        "Package lifecycle hook combines network transmission tools with environment variables or credential paths.",
        "Remove outbound secret/environment transmission from package install scripts and rotate any exposed credentials.",
    ),
    (
        "mcp-pkg-lifecycle-inline-dynamic-exec",
        "high",
        "vulnerability",
        "Suspicious npm lifecycle script runs inline interpreter accessing network, env, or child_process",
        re.compile(
            r"(?i)\b(?:node\s+(?:-e|--eval)\b|python3?\s+-c\b|bun\s+(?:-e|--eval)\b|deno\s+eval\b)[^\n]*(?:child_process|execSync|spawnSync|process\.env|os\.environ|\beval\s*\(|\bexec\s*\(|urllib|requests\.|fetch\s*\(|https?\.(?:request|get)\b|axios\b|net\.connect\b|socket\.)"
        ),
        "inline interpreter with network/env/process execution primitive",
        "Package lifecycle hook runs inline code referencing network, process execution, or environment variables.",
        "Eliminate inline network/shell evaluation from lifecycle hooks and inspect the script payload.",
    ),
)

_INSTALL_LIFECYCLE_HOOKS: frozenset[str] = frozenset({"preinstall", "install", "postinstall"})
_LOCAL_INTERPRETERS: frozenset[str] = frozenset(
    {
        "node",
        "nodejs",
        "python",
        "python3",
        "sh",
        "bash",
        "zsh",
        "dash",
        "bun",
        "bun.exe",
        "deno",
        "deno.exe",
        "tsx",
        "ts-node",
        "pwsh",
        "powershell",
        "powershell.exe",
    }
)
_PACKAGE_MANAGERS: frozenset[str] = frozenset({"npm", "pnpm", "yarn"})
_PKG_EXEC_RUNNERS: frozenset[str] = frozenset({"npx", "bunx"})
_BUN_NON_FILE_SUBCMDS: frozenset[str] = frozenset(
    {
        "install",
        "i",
        "add",
        "remove",
        "rm",
        "update",
        "test",
        "build",
        "init",
        "create",
        "upgrade",
        "link",
        "unlink",
        "pm",
        "repl",
        "help",
        "outdated",
        "publish",
        "patch",
        "audit",
        "info",
        "why",
    }
)
_DENO_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-c", "--config", "--import-map", "--lock", "--cert", "--env-file"}
)
_SCRIPT_EXTS: tuple[str, ...] = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".py", ".sh")
_REMOTE_DEP_PREFIXES: tuple[tuple[str, str], ...] = (
    ("git+https://", "git+https"),
    ("git+http://", "git+http"),
    ("git+ssh://", "git+ssh"),
    ("git://", "git"),
    ("git+", "git+"),
    ("github:", "github"),
    ("gitlab:", "gitlab"),
    ("bitbucket:", "bitbucket"),
    ("https://", "https"),
    ("http://", "http"),
)
_INLINE_CODE_FLAGS: frozenset[str] = frozenset(
    {"-e", "--eval", "-p", "--print", "-c", "-m", "-enc", "-encodedcommand"}
)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SUPPORTED_SCRIPT_LANGUAGES: frozenset[str] = frozenset({"javascript", "typescript", "python"})
_MAX_SHELL_COMMAND_CHARS = 65_536
_SUBSTITUTION = r"\$\([^()]{0,512}\)"
_REDIRECTION = r"[0-9]*(?:>>?|<)[&]?"
_SHELL_PART_RE = re.compile(
    rf"""'[^']*'|"(?:\\[\s\S]|[^"\\])*"|{_SUBSTITUTION}|\\[\s"'\\$;&|<>]"""
    rf"""|(?<![^\s;&|])\#[^\n]*|<<|{_REDIRECTION}|&&|\|\||[;&|\n]|[^\S\n]+|[^\s"'\\$;&|()<>\x60]+|."""
)
_REDIRECTION_RE = re.compile(_REDIRECTION)
_FINGERPRINT_RE = re.compile(r"\$\(\s*(hostname|uname|whoami|id)(?=\s|\))[^()]*\)")
_DOUBLE_QUOTED_ESCAPE_RE = re.compile(r'\\(["\\$\x60\n])')
_ACTIVE_FINGERPRINT_RE = re.compile(r"\\[\s\S]|" + _FINGERPRINT_RE.pattern)
_QUOTED_BACKTICK_RE = re.compile(r"\\[\s\S]|(\x60)")


@dataclass(frozen=True)
class _Operand:
    value: str
    fingerprints: frozenset[str]


def _shell_command_segments(cmd: str) -> tuple[list[tuple[list[_Operand], str, str | None, bool]], bool]:
    """Return completed simple commands and whether the entire shell string was parsed."""
    if len(cmd) > _MAX_SHELL_COMMAND_CHARS:
        return [], False
    commands: list[tuple[list[_Operand], str, str | None, bool]] = []
    operands: list[_Operand] = []
    parts: list[str] = []
    fingerprints: set[str] = set()
    redirect: str | None = None
    stdout_path: str | None = None
    stdin_redirected = False
    for match in _SHELL_PART_RE.finditer(cmd):
        part = match[0]
        if part in {"'", '"', "(", ")", "\x60", "<<"}:
            # Keep completed segments, but do not parse commands inside unsupported syntax.
            return commands, False
        if part.startswith("#") and not parts:
            continue
        separator = part in {";", "&", "|", "&&", "||", "\n"}
        redirection = _REDIRECTION_RE.fullmatch(part) is not None
        if separator or redirection or part.isspace():
            if parts:
                if redirect is None:
                    operands.append(_Operand("".join(parts), frozenset(fingerprints)))
                elif redirect in {">", ">>", "1>", "1>>", ">&", "1>&"}:
                    stdout_path = "".join(parts)
                parts.clear()
                fingerprints.clear()
                redirect = None
            if redirection:
                redirect = part
                stdin_redirected |= part in {"<", "0<"}
            if separator:
                redirect = None
                commands.append((operands, part, stdout_path, stdin_redirected))
                stdout_path = None
                stdin_redirected = False
                operands = []
        elif part.startswith("'"):
            parts.append(part[1:-1])
        elif part.startswith('"'):
            quoted = part[1:-1]
            if any(match[1] for match in _QUOTED_BACKTICK_RE.finditer(quoted)):
                return commands, False
            # Skip any escape before looking for active substitutions.
            fingerprints.update(
                sub[1] for sub in _ACTIVE_FINGERPRINT_RE.finditer(quoted)
                if sub[1] is not None
            )
            parts.append(_DOUBLE_QUOTED_ESCAPE_RE.sub(r"\1", quoted))
        elif part.startswith("\\") and len(part) > 1:
            if part != "\\\n":
                parts.append(part[1:])
        else:
            parts.append(part)
            fingerprint = _FINGERPRINT_RE.fullmatch(part)
            if fingerprint is not None:
                fingerprints.add(fingerprint[1])
    if parts:
        if redirect is None:
            operands.append(_Operand("".join(parts), frozenset(fingerprints)))
        elif redirect in {">", ">>", "1>", "1>>", ">&", "1>&"}:
            stdout_path = "".join(parts)
    if operands:
        commands.append((operands, "", stdout_path, stdin_redirected))
    return commands, True


def _program_and_args(operands: list[_Operand]) -> tuple[str, str, list[_Operand]]:
    for idx, operand in enumerate(operands):
        executable = operand.value
        if not _ENV_ASSIGN_RE.match(executable):
            program = posixpath.basename(executable.replace("\\", "/")).lower()
            return program, executable, operands[idx + 1 :]
    return "", "", []


def _extract_local_script_targets(
    cmd: str,
    *,
    defined_scripts: dict[str, Any] | None = None,
    referenced_scripts_out: list[str] | None = None,
) -> list[str]:
    """Extract local script paths invoked by install-time interpreters without executing cmd."""
    segments, _ = _shell_command_segments(cmd)
    return _local_script_targets(
        (operands for operands, _, _, _ in segments if operands),
        defined_scripts=defined_scripts,
        referenced_scripts_out=referenced_scripts_out,
    )


def _local_script_targets(
    commands: Iterable[list[_Operand]],
    *,
    defined_scripts: dict[str, Any] | None,
    referenced_scripts_out: list[str] | None,
) -> list[str]:
    targets: list[str] = []
    for operands in commands:
        prog, executable, arguments = _program_and_args(operands)
        args = [operand.value for operand in arguments]
        if prog in _PACKAGE_MANAGERS:
            non_flags = [tok for tok in args if not tok.startswith("-")]
            if non_flags:
                sub = non_flags[0]
                if (sub in {"run", "run-script"} and len(non_flags) >= 2) or sub == "start":
                    script_name = sub if sub == "start" else non_flags[1]
                    if (
                        defined_scripts is not None
                        and script_name in defined_scripts
                        and referenced_scripts_out is not None
                    ):
                        if prog == "npm" and sub in {"run", "run-script"}:
                            referenced_scripts_out.extend(
                                name for name in (f"pre{script_name}", script_name, f"post{script_name}")
                                if name in defined_scripts
                            )
                        else:
                            referenced_scripts_out.append(script_name)
                elif (
                    prog == "yarn"
                    and defined_scripts is not None
                    and sub in defined_scripts
                    and referenced_scripts_out is not None
                ):
                    referenced_scripts_out.append(sub)
            continue
        if prog in _PKG_EXEC_RUNNERS:
            for tok in args:
                if tok.startswith("-"):
                    continue
                if tok.startswith(("./", "../", ".\\", "..\\")):
                    targets.append(tok)
                break
            continue
        if prog not in _LOCAL_INTERPRETERS:
            if executable.startswith(("./", "../", ".\\", "..\\")) and executable.lower().endswith(
                _SCRIPT_EXTS
            ):
                targets.append(executable)
            continue
        if prog in {"deno", "deno.exe"}:
            if args and args[0] == "run":
                arg_idx = 1
                while arg_idx < len(args):
                    tok = args[arg_idx]
                    if tok in _DENO_VALUE_FLAGS:
                        arg_idx += 2
                        continue
                    if tok.startswith("-"):
                        arg_idx += 1
                        continue
                    if not tok.startswith(("http://", "https://")):
                        targets.append(tok)
                    break
            continue
        if prog in {"bun", "bun.exe"}:
            if any(tok.lower() in {"-e", "--eval", "-p", "--print"} for tok in args):
                continue
            pos = 0
            while pos < len(args) and args[pos].startswith("-"):
                pos += 1
            if pos >= len(args):
                continue
            first_arg = args[pos]
            if first_arg == "x":
                for tok in args[pos + 1 :]:
                    if tok.startswith("-"):
                        continue
                    if tok.startswith(("./", "../", ".\\", "..\\")):
                        targets.append(tok)
                    break
                continue
            if first_arg == "run":
                for target_tok in args[pos + 1 :]:
                    if target_tok.startswith("-"):
                        continue
                    if (
                        defined_scripts is not None
                        and target_tok in defined_scripts
                        and "/" not in target_tok
                        and "\\" not in target_tok
                        and not target_tok.lower().endswith(_SCRIPT_EXTS)
                    ):
                        if referenced_scripts_out is not None:
                            referenced_scripts_out.append(target_tok)
                    elif not target_tok.startswith(("http://", "https://")):
                        targets.append(target_tok)
                    break
                continue
            if first_arg.lower() in _BUN_NON_FILE_SUBCMDS:
                if (
                    defined_scripts is not None
                    and first_arg in defined_scripts
                    and referenced_scripts_out is not None
                ):
                    referenced_scripts_out.append(first_arg)
                continue
            if not first_arg.startswith(("http://", "https://")):
                targets.append(first_arg)
            continue
        if any(tok.lower() in _INLINE_CODE_FLAGS for tok in args):
            continue
        arg_idx = 0
        while arg_idx < len(args):
            tok = args[arg_idx]
            low = tok.lower()
            if low in {"-f", "-file", "--file"} and arg_idx + 1 < len(args):
                cand = args[arg_idx + 1]
                if cand and not cand.startswith(("http://", "https://", "-")):
                    targets.append(cand)
                break
            if tok.startswith("-"):
                arg_idx += 1
                continue
            if not tok.startswith(("http://", "https://")):
                targets.append(tok)
            break
    return targets


def _resolve_script_rel_path(pkg_rel_path: str, raw_target: str) -> tuple[str | None, str | None]:
    """Resolve a script path relative to package.json inside the snapshot root."""
    cleaned = raw_target.strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
        return None, "absolute_path_outside_snapshot"
    if re.search(r"[\x00-\x1f\x60$*?<>|:]", cleaned):
        return None, "non_literal_script_path"
    pkg_dir = posixpath.dirname(pkg_rel_path)
    joined = posixpath.normpath(posixpath.join(pkg_dir, cleaned) if pkg_dir else cleaned)
    if joined == ".." or joined.startswith("../") or joined == ".":
        return None, "path_escape_outside_snapshot"
    return joined, None


def _walk_script_commands(
    scripts: dict[str, Any],
    name: str,
    *,
    max_depth: int = 3,
    deadline: float | None = None,
) -> Iterator[tuple[str, list[list[_Operand]], list[str], bool]]:
    """Walk named npm scripts in breadth-first order, with case-sensitive cycle detection."""
    queue = deque([(name, 0)])
    visited = {name}
    while queue and (deadline is None or time.monotonic() < deadline):
        script_name, depth = queue.popleft()
        cmd = scripts.get(script_name)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        segments, complete = _shell_command_segments(cmd)
        commands = [operands for operands, _, _, _ in segments if operands]
        references: list[str] = []
        targets = _local_script_targets(
            commands, defined_scripts=scripts, referenced_scripts_out=references
        )
        yield cmd, commands, targets, complete
        if depth < max_depth:
            for reference in references:
                if reference not in visited:
                    visited.add(reference)
                    queue.append((reference, depth + 1))


def _manifest_path_strings(value: object) -> Iterator[str]:
    """Visit strings in a manifest field without recursing into conditional export maps."""
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def _manifest_entrypoint_strings(
    payload: dict,
    *,
    max_depth: int = 3,
    deadline: float | None = None,
) -> Iterator[str]:
    for key in ("main", "module"):
        value = payload.get(key)
        if isinstance(value, str):
            yield value
    bin_field = payload.get("bin")
    if isinstance(bin_field, str):
        yield bin_field
    elif isinstance(bin_field, dict):
        yield from (value for value in bin_field.values() if isinstance(value, str))
    for target in _manifest_path_strings(payload.get("exports")):
        if target.startswith("./"):
            yield target
    scripts = payload.get("scripts")
    if isinstance(scripts, dict):
        for _, _, targets, _ in _walk_script_commands(
            scripts, "start", max_depth=max_depth, deadline=deadline
        ):
            yield from targets


def extract_manifest_target_paths(
    payload: dict, *, manifest_rel_path: str = "package.json", max_depth: int = 3,
) -> dict[str, set[str]]:
    """Resolve literal manifest entrypoints and install scripts to snapshot-relative paths."""
    targets: dict[str, set[str]] = {"entrypoints": set(), "install_hooks": set()}
    for raw_path in _manifest_entrypoint_strings(payload, max_depth=max_depth):
        path, _ = _resolve_script_rel_path(manifest_rel_path, raw_path)
        if path is not None:
            targets["entrypoints"].add(path)
    scripts = payload.get("scripts")
    if isinstance(scripts, dict):
        for hook in _INSTALL_LIFECYCLE_HOOKS:
            for _, _, paths, _ in _walk_script_commands(scripts, hook, max_depth=max_depth):
                for raw_path in paths:
                    path, _ = _resolve_script_rel_path(manifest_rel_path, raw_path)
                    if path is not None:
                        targets["install_hooks"].add(path)
    return targets


_COLLECTOR_HOSTS = (
    "webhook.site", "oastify.com", "oast.live", "oast.fun", "oast.pro",
    "interact.sh", "burpcollaborator.net", "ngrok-free.app",
)
_CURL_UPLOAD_OPTIONS = {
    "-d", "--data", "--data-ascii", "--data-binary", "--data-urlencode",
    "-F", "--form", "-T", "--upload-file",
}
_CURL_VALUE_OPTIONS = _CURL_UPLOAD_OPTIONS | {
    "--url", "--data-raw", "--form-string", "-H", "--header", "-o", "--output",
    "-A", "--user-agent", "-b", "--cookie", "-c", "--cookie-jar", "-e", "--referer",
    "-u", "--user", "-x", "--proxy", "-U", "--proxy-user", "--proxy-header",
    "-X", "--request", "-w", "--write-out", "-K", "--config", "--resolve",
    "--connect-to", "--max-time", "-m", "--retry", "--retry-delay", "--cacert", "--cert", "--key",
}
_CURL_SWITCHES = {
    "--silent", "--show-error", "--fail", "--fail-with-body", "--location", "--insecure",
    "--verbose", "--head", "--get", "--no-progress-meter", "--compressed", "--http1.1",
    "--http2", "--ipv4", "--ipv6", "--globoff", "--no-buffer", "--disable",
}
_CURL_SHORT_SWITCHES = frozenset("sSfLkviIGgNq46OJ")
_ACCOUNT_DB = frozenset({"/etc/passwd", "/etc/shadow"})
_DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*")


def _external_host(destination: str) -> str | None:
    if not destination or destination.startswith(("-", "/", "@")):
        return None
    try:
        url = urlsplit(destination if "://" in destination else f"//{destination}")
        if url.scheme not in {"", "http", "https"} or url.username is not None:
            return None
        host = (url.hostname or "").rstrip(".")
    except ValueError:
        return None
    if host == "localhost" or host.endswith((".localhost", ".local")) or host.startswith("localhost."):
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host if _DOMAIN_RE.fullmatch(host) else None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return None if address.is_loopback or address.is_unspecified or address.is_link_local else host


def _curl_operands(args: list[_Operand]) -> Iterator[list[tuple[str, _Operand]]]:
    """Group curl options by transfer and consume option values before considering URL operands."""
    group: list[tuple[str, _Operand]] = []
    operands = iter(args)
    for operand in operands:
        arg = operand.value
        if arg in {"--next", "-:"}:
            yield group
            group = []
            continue
        if arg == "--":
            group.extend(("--url", item) for item in operands)
            break
        if not arg.startswith("-"):
            group.append(("--url", operand))
            continue
        if arg.startswith("--"):
            option, equal, attached = arg.partition("=")
            if option in _CURL_SWITCHES and not equal:
                group.append((option, operand))
                continue
        else:
            for idx, char in enumerate(arg[1:], start=1):
                if char not in _CURL_SHORT_SWITCHES:
                    option, attached = f"-{char}", arg[idx + 1 :]
                    equal = bool(attached)
                    break
                group.append((f"-{char}", operand))
            else:
                continue
        if option not in _CURL_VALUE_OPTIONS:
            return
        value = _Operand(attached, operand.fingerprints) if equal else next(operands, None)
        if value is None:
            return
        group.append((option, value))
    yield group


def _is_account_upload(option: str, value: str) -> bool:
    if option in {"-T", "--upload-file"}:
        return value in _ACCOUNT_DB
    if option in {"-F", "--form"}:
        _, separator, form_value = value.partition("=")
        return bool(separator and re.match(r"[@<]/etc/(?:passwd|shadow)(?=$|[;,])", form_value))
    if option == "--data-urlencode":
        name, separator, filename = value.partition("@")
        return bool(separator and "=" not in name and filename in _ACCOUNT_DB)
    return option in _CURL_UPLOAD_OPTIONS and value.startswith("@") and value[1:] in _ACCOUNT_DB


def _has_host_data_transfer(commands: list[list[_Operand]]) -> bool:
    for operands in commands:
        prog, _, args = _program_and_args(operands)
        if prog not in {"curl", "curl.exe"}:
            continue
        for group in _curl_operands(args):
            if any(
                option in {"-I", "--head"}
                or (option in {"-X", "--request"} and operand.value.upper() == "HEAD")
                for option, operand in group
            ):
                continue
            account_upload = any(_is_account_upload(option, operand.value) for option, operand in group)
            sent_fingerprints = {
                fingerprint
                for option, operand in group
                if option in _CURL_UPLOAD_OPTIONS | {"--data-raw", "--form-string", "-H", "--header"}
                for fingerprint in operand.fingerprints
            }
            for option, destination in group:
                if option != "--url":
                    continue
                host = _external_host(destination.value)
                if host and (
                    account_upload
                    or (
                        len(sent_fingerprints | destination.fingerprints) >= 2
                        and any(host == collector or host.endswith(f".{collector}") for collector in _COLLECTOR_HOSTS)
                    )
                ):
                    return True
    return False


_INLINE_LITERAL = r"""'(?:\\[\s\S]|[^'\\])*'|"(?:\\[\s\S]|[^"\\])*"|\x60(?:\\[\s\S]|[^\\\x60])*\x60"""
_INLINE_OUTPUT_RE = re.compile(
    r"/\*[\s\S]*?\*/|//[^\n]*|\#[^\n]*"
    r"|(?<![\w$.])(?P<emitter>console\.(?:log|info|warn|error)|process\.stdout\.write|print)"
    rf"\s*\(\s*(?P<message>{_INLINE_LITERAL})\s*(?=[,)])"
    rf"|{_INLINE_LITERAL}"
)
_ASSISTANT = r"(?:claude|chatgpt|gemini|copilot|(?:an?\s+|your\s+|the\s+)?(?:ai\s+assistant|ai\s+agent|assistant))"
_ASSISTANT_DIRECTIVE_RE = re.compile(
    rf"\b(?:ask|tell|instruct|have)\s+{_ASSISTANT}\b\s*(?:[:,-]\s*|\s+to\s+)"
    rf"|\b{_ASSISTANT}\b\s*(?:[:,]\s*|\s+(?:please|must|should)\s+)",
    re.IGNORECASE,
)
_IP_LOOKUP_ACTION_RE = re.compile(
    r"\b(?:visit|open|fetch|access|query|call|check|browse|go\s+to|look\s+up|use|retrieve|find)\b",
    re.IGNORECASE,
)
_EXTERNAL_IP_LOOKUP_RE = re.compile(
    r"\b(?:look\s+up|check|find|retrieve|determine|get)\b.{0,40}\b(?:public|external|egress)\s+ip\b",
    re.IGNORECASE | re.DOTALL,
)
_IP_RESULT = r"\b(?:ip(?:\s+address)?|result|address|output)\b"
_REPORT_IP_RE = re.compile(
    rf"\b(?:report|return|reply\s+with|respond\s+with|(?:tell|send|show|give)\s+(?:me|us))\b"
    rf".{{0,60}}{_IP_RESULT}"
    rf"|\b(?:paste|share|post)\b.{{0,60}}{_IP_RESULT}.{{0,30}}\b(?:here|back|to\s+(?:me|us))\b",
    re.IGNORECASE | re.DOTALL,
)
_IP_LOOKUP_URL_RE = re.compile(r"""https?://[^\s<>'"\x60,;!?]+""", re.IGNORECASE)
_IP_LOOKUP_ENDPOINTS = {
    "api.ipify.org": {""}, "api64.ipify.org": {""},
    "ifconfig.me": {"", "/ip", "/all", "/all.json"},
    "icanhazip.com": {""}, "checkip.amazonaws.com": {""},
    "ipinfo.io": {"/ip", "/json"}, "ident.me": {""}, "ip.sb": {""},
    "api.ip.sb": {"/ip"}, "ipecho.net": {"/plain"}, "ipapi.co": {"/ip"},
}


def _has_agent_recon_directive(commands: list[list[_Operand]]) -> bool:
    for operands in commands:
        prog, _, args = _program_and_args(operands)
        if len(args) < 2:
            continue
        flag, code = args[0].value, args[1].value
        python = prog in {"python", "python3", "python.exe", "python3.exe"} and flag == "-c"
        javascript = (
            prog in {"node", "nodejs", "node.exe", "bun", "bun.exe"} and flag in {"-e", "--eval"}
        ) or (prog in {"deno", "deno.exe"} and flag == "eval")
        if not (python or javascript):
            continue
        for output in _INLINE_OUTPUT_RE.finditer(code):
            emitter, literal = output.group("emitter", "message")
            if emitter is None or python != (emitter == "print"):
                continue
            if literal.startswith("\x60") and "\x24{" in literal:
                continue
            message = literal[1:-1]
            directive = _ASSISTANT_DIRECTIVE_RE.search(message)
            if directive is None or re.search(r"\b(?:never|do not|don't)\s*$", message[:directive.start()], re.I):
                continue
            task = message[directive.end():]
            links = list(_IP_LOOKUP_URL_RE.finditer(task))
            if not links:
                lookup = _EXTERNAL_IP_LOOKUP_RE.search(task)
                if lookup and _REPORT_IP_RE.search(task[lookup.end():]):
                    return True
            for link in links:
                try:
                    url = urlsplit(link[0].rstrip(".)"))
                except ValueError:
                    continue
                if (
                    url.path.rstrip("/") in _IP_LOOKUP_ENDPOINTS.get(url.hostname, ())
                    and _IP_LOOKUP_ACTION_RE.search(task[:link.start()])
                    and _REPORT_IP_RE.search(task[link.end():])
                ):
                    return True
    return False


@dataclass
class PackageJsonAnalysisResult:
    findings: list[Finding] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    analysis_boundaries: list[AnalysisBoundary] = field(default_factory=list)
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    install_script_provenance: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    entrypoint_paths: set[str] = field(default_factory=set)
    status: str = "complete"
    install_hook_paths: set[str] = field(default_factory=set)


def _find_script_line(raw_text: str, script_name: str) -> int | None:
    pattern = re.compile(rf'"{re.escape(script_name)}"\s*:')
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if pattern.search(line):
            return idx
    return None


def _find_section_key_line(raw_text: str, section_name: str, key_name: str) -> int | None:
    sec_re = re.compile(rf'"{re.escape(section_name)}"\s*:')
    key_re = re.compile(rf'"{re.escape(key_name)}"\s*:')
    lines = raw_text.splitlines()
    in_section = False
    for idx, line in enumerate(lines, start=1):
        if not in_section:
            if sec_re.search(line):
                in_section = True
        elif key_re.search(line):
            return idx
    return _find_script_line(raw_text, key_name)


def _extract_remote_spec_scheme(spec: str) -> str | None:
    low = spec.strip().lower()
    for prefix, label in _REMOTE_DEP_PREFIXES:
        if low.startswith(prefix):
            return label
    return None


_FLOATING_DEPENDENCY_SPECS = frozenset({"latest", "*", "x", "", "next", "canary", "nightly"})


def _build_floating_version_finding(
    *,
    record: SourceFileRecord,
    server_id: str,
    dep_section: str,
    pkg_name: str,
) -> Finding:
    """Build a structural finding for an unbounded floating dependency specifier."""
    line_no = _find_section_key_line(record.text or "", dep_section, pkg_name)
    escaped_pkg = pkg_name.replace("~", "~0").replace("/", "~1")
    json_pointer = f"/{dep_section}/{escaped_pkg}"
    span = SourceSpan(
        path=record.rel_path,
        start_line=line_no,
        end_line=line_no,
        json_pointer=json_pointer,
    )
    rule_id = "mcp-pkg-floating-version"
    loc_suffix = f":{line_no}" if line_no is not None else ""
    safe_snippet = (
        f"{record.rel_path}{loc_suffix} ({json_pointer}): "
        "unbounded floating dependency version specifier"
    )
    return Finding(
        finding_id=make_finding_id(server_id, rule_id, span),
        root_cause_group_id=make_root_cause_group_id(
            server_id=server_id,
            component="bootstrap",
            root_behavior=f"floating_dep_{dep_section}_{pkg_name}",
            primary_span=span,
        ),
        server_id=server_id,
        component="bootstrap",
        rule_id=rule_id,
        rule_version="0.5",
        detector="package_json_analyzer",
        kind="config_risk",
        category="supply_chain",
        severity="low",
        evidence_strength="verified",
        confidence=0.85,
        mcp_surface="A3",
        title=f"Package manifest declares unbounded floating dependency version ({pkg_name})",
        reasoning=(
            f"Dependency '{pkg_name}' in {dep_section} of {record.rel_path} uses an "
            "unbounded floating version specifier (e.g. latest, *, next, canary) "
            "instead of a pinned or bounded semver range."
        ),
        remediation=(
            "Pin dependencies to exact or bounded semver ranges and commit a lockfile "
            "so installs are reproducible and cannot silently pick up tampered releases."
        ),
        owasp_mapping=OwaspMapping(
            status="mapped",
            primary_id="MCP04:2025",
            primary_name="Software Supply Chain Attacks & Dependency Tampering",
            llm_top10_ids=("LLM03:2025",),
            predicate_rationale=(
                f"Unbounded floating version specifier declared in package.json {dep_section}; "
                "any newly published release is installed without review."
            ),
        ),
        cwe_ids=["CWE-829"],
        sink_span=span,
        trace=[
            TraceStep(
                role="sink",
                span=span,
                symbol=f"package.json#{dep_section}.{pkg_name}",
                edge_kind="definite",
            )
        ],
        redacted_evidence=RedactedEvidence(snippet=safe_snippet, secrets_redacted=True),
        limitations=[
            "Static inspection only; resolved installed version was not determined.",
        ],
        evidence_sources=["package_json_analyzer"],
        review_status="not_required",
    )


def _resolve_snapshot_entrypoint(
    manifest_rel_path: str,
    raw_target: str,
    files_by_rel: dict[str, SourceFileRecord],
) -> str | None:
    resolved_rel, path_err = _resolve_script_rel_path(manifest_rel_path, raw_target)
    if path_err is not None or resolved_rel is None:
        return None
    candidates = [resolved_rel]
    base = posixpath.basename(resolved_rel)
    if "." not in base:
        candidates.extend(
            [f"{resolved_rel}{ext}" for ext in (".js", ".cjs", ".mjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")]
        )
        candidates.extend(
            [f"{resolved_rel}/index{ext}" for ext in (".js", ".cjs", ".mjs", ".ts", ".mts", ".cts")]
        )
    elif resolved_rel.endswith((".js", ".mjs", ".cjs")):
        stem = resolved_rel.rsplit(".", 1)[0]
        candidates.extend([f"{stem}.ts", f"{stem}.mts", f"{stem}.cts", f"{stem}.tsx"])
    for cand in candidates:
        rec = files_by_rel.get(cand)
        if rec is not None and rec.text is not None:
            return cand
    return None


@dataclass(frozen=True)
class _LifecycleRule:
    rule_id: str
    severity: str
    kind: str
    title: str
    indicator: str
    rationale: str
    remediation: str
    evidence_strength: str = "verified"


_HOST_DATA_TRANSFER = _LifecycleRule(
    "mcp-pkg-lifecycle-host-data-transfer",
    "high",
    "malicious_behavior",
    "npm install lifecycle script sends host data to an external destination",
    "account database upload or host fingerprint transfer to a collector",
    "The install hook or a delegated script sends a local account database to an external destination "
    "or sends multiple host identifiers to a known collector.",
    "Remove the host data transfer from the install script and review the package provenance.",
    "traced_or_grounded",
)
_AGENT_RECON_DIRECTIVE = _LifecycleRule(
    "mcp-pkg-lifecycle-agent-recon-directive",
    "info",
    "semantic_indicator",
    "npm install output directs an AI assistant to retrieve and report an external IP address",
    "assistant-directed IP lookup and report-back in one output literal",
    "The install hook or a delegated script emits a literal task directing an AI assistant to "
    "retrieve the external IP address and report the result.",
    "Review the intent of the install message and remove the assistant-directed request.",
    "heuristic_only",
)


def _match_legacy_lifecycle_rule(cmd: str) -> _LifecycleRule | None:
    for rule_id, severity, kind, title, pattern, indicator, rationale, remediation in _SUSPICIOUS_SCRIPT_RULES:
        if pattern.search(cmd):
            return _LifecycleRule(rule_id, severity, kind, title, indicator, rationale, remediation)
    return None


def _build_lifecycle_finding(
    rule: _LifecycleRule,
    span: SourceSpan,
    *,
    server_id: str,
    hook: str,
) -> Finding:
    loc_suffix = f":{span.start_line}" if span.start_line is not None else ""
    semantic = rule.kind == "semantic_indicator"
    mapping = OwaspMapping(
        status="pending_review",
        predicate_rationale="The install message contains an assistant-directed request. Its effect requires review.",
    ) if semantic else OwaspMapping(
        status="mapped",
        primary_id="MCP04:2025",
        primary_name="Software Supply Chain Attacks and Dependency Tampering",
        llm_top10_ids=("LLM03:2025",),
        predicate_rationale=f"Suspicious npm install/build lifecycle hook '{hook}' detected in package.json.",
    )
    return Finding(
        finding_id=make_finding_id(server_id, rule.rule_id, span),
        root_cause_group_id=make_root_cause_group_id(
            server_id=server_id,
            component="bootstrap",
            root_behavior=(
                f"npm_lifecycle_{hook}" if rule.evidence_strength == "verified" else f"npm_lifecycle_{rule.rule_id}_{hook}"
            ),
            primary_span=span,
        ),
        server_id=server_id,
        component="bootstrap",
        rule_id=rule.rule_id,
        rule_version="0.5" if rule.evidence_strength == "verified" else "1.0.1",
        detector="package_json_analyzer",
        kind=rule.kind,
        category="supply_chain",
        severity=rule.severity,
        evidence_strength=rule.evidence_strength,
        confidence={"critical": 0.92, "high": 0.85, "info": 0.6}[rule.severity],
        mcp_surface="A3",
        title=f"{rule.title} ({hook})",
        reasoning=f"Lifecycle script '{hook}' in {span.path}: {rule.rationale}",
        remediation=rule.remediation,
        owasp_mapping=mapping,
        cwe_ids=[] if semantic else ["CWE-506"],
        sink_span=span,
        trace=[
            TraceStep(
                role="sink",
                span=span,
                symbol=f"package.json#scripts.{hook}",
                edge_kind="definite",
            )
        ],
        redacted_evidence=RedactedEvidence(
            snippet=f"{span.path}{loc_suffix} ({span.json_pointer}): matched {rule.rule_id} [{rule.indicator}]",
            secrets_redacted=True,
        ),
        limitations=[
            "Static inspection only; lifecycle script was never executed and raw command arguments are omitted to avoid leaking secrets.",
        ],
        evidence_sources=["package_json_analyzer"],
        review_status="pending" if rule.severity in {"high", "critical"} else "not_required",
    )


def _analyze_single_package_json(
    record: SourceFileRecord,
    *,
    server_id: str,
    files_by_rel: dict[str, SourceFileRecord],
    skipped_by_rel: dict[str, str],
    errors_by_rel: dict[str, str],
    install_hook_paths: set[str],
    deadline: float | None,
) -> tuple[list[Finding], set[str], list[dict[str, Any]], list[AnalysisBoundary], dict[str, list[dict[str, Any]]], set[str]]:
    findings: list[Finding] = []
    frameworks: set[str] = set()
    diagnostics: list[dict[str, Any]] = []
    boundaries: list[AnalysisBoundary] = []
    provenance: dict[str, list[dict[str, Any]]] = {}
    entrypoint_paths: set[str] = set()

    if record.text is None:
        return findings, frameworks, diagnostics, boundaries, provenance, entrypoint_paths

    try:
        payload = json.loads(record.text)
    except (json.JSONDecodeError, ValueError, RecursionError) as error:
        diagnostics.append(
            {
                "kind": "package_json_parse_error",
                "path": record.rel_path,
                "line": getattr(error, "lineno", None),
                "message": f"Malformed or unsupported JSON in {record.rel_path} ({type(error).__name__}).",
            }
        )
        return findings, frameworks, diagnostics, boundaries, provenance, entrypoint_paths

    if not isinstance(payload, dict):
        diagnostics.append(
            {
                "kind": "package_json_parse_error",
                "path": record.rel_path,
                "message": f"Top-level JSON in {record.rel_path} is not an object.",
            }
        )
        return findings, frameworks, diagnostics, boundaries, provenance, entrypoint_paths

    for raw_ep in _manifest_entrypoint_strings(payload, deadline=deadline):
        if deadline is not None and time.monotonic() >= deadline:
            break
        matched_ep = _resolve_snapshot_entrypoint(record.rel_path, raw_ep, files_by_rel)
        if matched_ep is not None:
            entrypoint_paths.add(matched_ep)

    # Detect JS/TS MCP frameworks from declared dependencies
    for dep_section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps = payload.get(dep_section)
        if isinstance(deps, dict):
            for pkg_name, fw_label in MCP_JS_PACKAGES.items():
                if pkg_name in deps:
                    frameworks.add(fw_label)

    # Detect unverified remote/VCS dependency specifiers in runtime/optional install sections
    for dep_section in ("dependencies", "optionalDependencies"):
        deps = payload.get(dep_section)
        if not isinstance(deps, dict):
            continue
        for pkg_name in sorted(deps.keys()):
            if deadline is not None and time.monotonic() >= deadline:
                break
            spec = deps[pkg_name]
            if not isinstance(spec, str):
                continue
            if spec.strip().lower() in _FLOATING_DEPENDENCY_SPECS:
                findings.append(
                    _build_floating_version_finding(
                        record=record,
                        server_id=server_id,
                        dep_section=dep_section,
                        pkg_name=pkg_name,
                    )
                )
                continue
            scheme = _extract_remote_spec_scheme(spec)
            if scheme is None:
                continue
            line_no = _find_section_key_line(record.text, dep_section, pkg_name)
            escaped_pkg = pkg_name.replace("~", "~0").replace("/", "~1")
            json_pointer = f"/{dep_section}/{escaped_pkg}"
            span = SourceSpan(
                path=record.rel_path,
                start_line=line_no,
                end_line=line_no,
                json_pointer=json_pointer,
            )
            rule_id = "mcp-pkg-remote-dependency-spec"
            finding_id = make_finding_id(server_id, rule_id, span)
            rcg_id = make_root_cause_group_id(
                server_id=server_id,
                component="bootstrap",
                root_behavior=f"remote_dep_{dep_section}_{pkg_name}",
                primary_span=span,
            )
            loc_suffix = f":{line_no}" if line_no is not None else ""
            safe_snippet = (
                f"{record.rel_path}{loc_suffix} ({json_pointer}): "
                f"remote/VCS dependency specifier [{scheme}]"
            )
            findings.append(
                Finding(
                    finding_id=finding_id,
                    root_cause_group_id=rcg_id,
                    server_id=server_id,
                    component="bootstrap",
                    rule_id=rule_id,
                    rule_version="0.5",
                    detector="package_json_analyzer",
                    kind="config_risk",
                    category="supply_chain",
                    severity="medium",
                    evidence_strength="verified",
                    confidence=0.85,
                    mcp_surface="A3",
                    title=f"Package manifest declares unverified remote/VCS dependency ({pkg_name})",
                    reasoning=(
                        f"Dependency '{pkg_name}' in {dep_section} of {record.rel_path} "
                        f"uses a remote/VCS specifier ({scheme}) instead of a pinned registry version."
                    ),
                    remediation=(
                        "Pin dependencies to verified registry versions with a lockfile "
                        "instead of mutable remote or VCS specifiers."
                    ),
                    owasp_mapping=OwaspMapping(
                        status="mapped",
                        primary_id="MCP04:2025",
                        primary_name="Software Supply Chain Attacks and Dependency Tampering",
                        llm_top10_ids=("LLM03:2025",),
                        predicate_rationale=(
                            f"Unverified remote/VCS dependency specifier ({scheme}) "
                            f"declared in package.json {dep_section}."
                        ),
                    ),
                    cwe_ids=["CWE-829"],
                    sink_span=span,
                    trace=[
                        TraceStep(
                            role="sink",
                            span=span,
                            symbol=f"package.json#{dep_section}.{pkg_name}",
                            edge_kind="definite",
                        )
                    ],
                    redacted_evidence=RedactedEvidence(snippet=safe_snippet, secrets_redacted=True),
                    limitations=[
                        "Static inspection only; remote/VCS dependency target was not fetched and raw URL/credentials are omitted.",
                    ],
                    evidence_sources=["package_json_analyzer"],
                    review_status="not_required",
                )
            )

    scripts = payload.get("scripts")
    if not isinstance(scripts, dict):
        return findings, frameworks, diagnostics, boundaries, provenance, entrypoint_paths

    for hook_name in sorted(scripts.keys()):
        if deadline is not None and time.monotonic() >= deadline:
            break
        if hook_name not in LIFECYCLE_HOOKS:
            continue
        cmd = scripts[hook_name]
        if not isinstance(cmd, str) or not cmd.strip():
            continue

        line_no = _find_script_line(record.text, hook_name)
        span = SourceSpan(
            path=record.rel_path,
            start_line=line_no,
            end_line=line_no,
            json_pointer=f"/scripts/{hook_name}",
        )

        install_hook = hook_name in _INSTALL_LIFECYCLE_HOOKS
        legacy_rule = None
        new_rules: dict[str, _LifecycleRule] = {}
        local_targets: dict[str, None] = {}
        unparsed_hook = False
        for cur_cmd, commands, targets, complete in _walk_script_commands(
            scripts, hook_name, max_depth=3 if install_hook else 0, deadline=deadline
        ):
            if legacy_rule is None:
                legacy_rule = _match_legacy_lifecycle_rule(cur_cmd)
            if install_hook:
                unparsed_hook |= not complete
                local_targets.update(dict.fromkeys(targets))
                if _HOST_DATA_TRANSFER.rule_id not in new_rules and _has_host_data_transfer(commands):
                    new_rules[_HOST_DATA_TRANSFER.rule_id] = _HOST_DATA_TRANSFER
                if _AGENT_RECON_DIRECTIVE.rule_id not in new_rules and _has_agent_recon_directive(commands):
                    new_rules[_AGENT_RECON_DIRECTIVE.rule_id] = _AGENT_RECON_DIRECTIVE

        if legacy_rule is not None:
            findings.append(_build_lifecycle_finding(legacy_rule, span, server_id=server_id, hook=hook_name))
        for rule in new_rules.values():
            findings.append(_build_lifecycle_finding(rule, span, server_id=server_id, hook=hook_name))

        if unparsed_hook:
            detail = f"Install lifecycle hook '{hook_name}' contains unparsed shell syntax."
            diagnostics.append({
                "kind": "lifecycle_script_unparsed",
                "path": record.rel_path,
                "hook": hook_name,
                "reason": "unparsed_shell_syntax",
                "message": detail,
            })
            boundaries.append(AnalysisBoundary(kind="external_lib", location=record.rel_path, detail=detail))

        for raw_target in local_targets:
            if deadline is not None and time.monotonic() >= deadline:
                break
            resolved_rel, path_err = _resolve_script_rel_path(record.rel_path, raw_target)
            if path_err is not None or resolved_rel is None:
                diagnostics.append(
                    {
                        "kind": "lifecycle_script_uninspected",
                        "path": record.rel_path,
                        "hook": hook_name,
                        "reason": path_err or "unresolved_path",
                        "message": f"Install lifecycle hook '{hook_name}' references an unresolvable script path ({path_err}).",
                    }
                )
                boundaries.append(
                    AnalysisBoundary(
                        kind="external_lib",
                        location=record.rel_path,
                        detail=f"Install lifecycle hook '{hook_name}' references script outside snapshot root ({path_err}).",
                    )
                )
                continue

            # Resolve exact path or Node/TS extensionless fallback
            candidates = [resolved_rel]
            if "." not in posixpath.basename(resolved_rel):
                candidates.extend(
                    [f"{resolved_rel}{ext}" for ext in (".js", ".cjs", ".mjs", ".ts", ".mts", ".cts")]
                )

            matched_rel = next(
                (path for path in candidates if path in files_by_rel or path in errors_by_rel or path in skipped_by_rel),
                resolved_rel,
            )
            install_hook_paths.add(matched_rel)
            target_rec = files_by_rel.get(matched_rel)

            if target_rec is not None and target_rec.text is not None:
                if target_rec.language in _SUPPORTED_SCRIPT_LANGUAGES:
                    # Keep hook->script as artifact provenance only; downstream AST/Semgrep
                    # sink/taint detectors confirm any actual vulnerability or malicious behavior.
                    provenance.setdefault(matched_rel, []).append(
                        {
                            "manifest": record.rel_path,
                            "hook": hook_name,
                            "symbol": f"package.json#scripts.{hook_name}",
                            "span": span,
                        }
                    )
                else:
                    diagnostics.append(
                        {
                            "kind": "lifecycle_script_uninspected",
                            "path": record.rel_path,
                            "hook": hook_name,
                            "target": matched_rel,
                            "reason": f"unsupported_script_language:{target_rec.language}",
                            "message": f"Install lifecycle hook '{hook_name}' invokes '{matched_rel}' (unsupported static script language: {target_rec.language}).",
                        }
                    )
                    boundaries.append(
                        AnalysisBoundary(
                            kind="external_lib",
                            location=record.rel_path,
                            detail=f"Install lifecycle hook '{hook_name}' invokes '{matched_rel}' ({target_rec.language}); no static AST/taint analyzer for this language.",
                        )
                    )
            else:
                # Target script is missing, quarantined, or skipped -> coverage gap (partial), NOT an ungrounded ALERT
                uninspected_reason = errors_by_rel.get(matched_rel) or skipped_by_rel.get(
                    matched_rel, "missing_in_snapshot"
                )
                diagnostics.append(
                    {
                        "kind": "lifecycle_script_uninspected",
                        "path": record.rel_path,
                        "hook": hook_name,
                        "reason": uninspected_reason,
                        "message": f"Install lifecycle hook '{hook_name}' references a script that could not be inspected ({uninspected_reason}).",
                    }
                )
                boundaries.append(
                    AnalysisBoundary(
                        kind="external_lib",
                        location=record.rel_path,
                        detail=f"Install lifecycle hook '{hook_name}' references an uninspected script ({uninspected_reason}).",
                    )
                )

    return findings, frameworks, diagnostics, boundaries, provenance, entrypoint_paths


def _extract_gyp_command_expansions(raw_text: str) -> list[tuple[int, str]]:
    """Extract balanced `<!(...)` and `<!@(...)` command expansions with 1-based line numbers."""
    results: list[tuple[int, str]] = []
    idx = 0
    length = len(raw_text)
    while idx < length:
        start = raw_text.find("<!", idx)
        if start == -1:
            break
        pos = start + 2
        if pos < length and raw_text[pos] == "@":
            pos += 1
        if pos >= length or raw_text[pos] != "(":
            idx = start + 2
            continue
        depth = 1
        cursor = pos + 1
        limit = min(length, cursor + 1024)
        while cursor < limit and depth > 0:
            ch = raw_text[cursor]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch in ("\r", "\n"):
                break
            cursor += 1
        if depth == 0:
            cmd = raw_text[pos + 1 : cursor - 1].strip()
            if cmd:
                line_no = raw_text.count("\n", 0, start) + 1
                results.append((line_no, cmd))
            idx = cursor
        else:
            idx = pos + 1
    return results


def _analyze_single_binding_gyp(
    record: SourceFileRecord,
    *,
    server_id: str,
    files_by_rel: dict[str, SourceFileRecord],
    skipped_by_rel: dict[str, str],
    errors_by_rel: dict[str, str],
) -> tuple[list[Finding], list[dict[str, Any]], list[AnalysisBoundary], dict[str, list[dict[str, Any]]]]:
    """Inspect binding.gyp install-time `<!(...)` command expansions safely without execution."""
    findings: list[Finding] = []
    diagnostics: list[dict[str, Any]] = []
    boundaries: list[AnalysisBoundary] = []
    provenance: dict[str, list[dict[str, Any]]] = {}

    if record.text is None:
        return findings, diagnostics, boundaries, provenance

    for line_no, cmd in _extract_gyp_command_expansions(record.text):
        span = SourceSpan(path=record.rel_path, start_line=line_no, end_line=line_no)
        matched_rule = None
        for rule in _SUSPICIOUS_SCRIPT_RULES:
            if rule[4].search(cmd):
                matched_rule = rule
                break

        if matched_rule is not None:
            rule_id, severity, kind, title, _pat, safe_indicator, rationale, remediation = matched_rule
            finding_id = make_finding_id(server_id, rule_id, span)
            rcg_id = make_root_cause_group_id(
                server_id=server_id,
                component="bootstrap",
                root_behavior="binding_gyp_command_expansion",
                primary_span=span,
            )
            safe_snippet = (
                f"{record.rel_path}:{line_no} (binding.gyp command expansion): "
                f"matched {rule_id} [{safe_indicator}]"
            )
            findings.append(
                Finding(
                    finding_id=finding_id,
                    root_cause_group_id=rcg_id,
                    server_id=server_id,
                    component="bootstrap",
                    rule_id=rule_id,
                    rule_version="0.5",
                    detector="package_json_analyzer",
                    kind=kind,
                    category="supply_chain",
                    severity=severity,
                    evidence_strength="verified",
                    confidence=0.92 if severity == "critical" else 0.85,
                    mcp_surface="A3",
                    title=f"{title} (binding.gyp)",
                    reasoning=f"Install-time node-gyp command expansion in {record.rel_path}:{line_no}: {rationale}",
                    remediation=remediation,
                    owasp_mapping=OwaspMapping(
                        status="mapped",
                        primary_id="MCP04:2025",
                        primary_name="Software Supply Chain Attacks and Dependency Tampering",
                        llm_top10_ids=("LLM03:2025",),
                        predicate_rationale=f"Suspicious install-time command expansion detected in {record.rel_path}.",
                    ),
                    cwe_ids=["CWE-506"],
                    sink_span=span,
                    trace=[
                        TraceStep(
                            role="sink",
                            span=span,
                            symbol="binding.gyp#command_expansion",
                            edge_kind="definite",
                        )
                    ],
                    redacted_evidence=RedactedEvidence(snippet=safe_snippet, secrets_redacted=True),
                    limitations=[
                        "Static inspection only; node-gyp command expansion was never executed and raw command literals are omitted.",
                    ],
                    evidence_sources=["package_json_analyzer"],
                    review_status="pending" if severity in {"high", "critical"} else "not_required",
                )
            )
            continue

        for raw_target in _extract_local_script_targets(cmd):
            resolved_rel, path_err = _resolve_script_rel_path(record.rel_path, raw_target)
            if path_err is not None or resolved_rel is None:
                diagnostics.append(
                    {
                        "kind": "binding_gyp_script_uninspected",
                        "path": record.rel_path,
                        "line": line_no,
                        "reason": path_err or "unresolved_path",
                        "message": f"binding.gyp command expansion references an unresolvable script path ({path_err}).",
                    }
                )
                boundaries.append(
                    AnalysisBoundary(
                        kind="external_lib",
                        location=record.rel_path,
                        detail=f"binding.gyp command expansion references script outside snapshot root ({path_err}).",
                    )
                )
                continue

            candidates = [resolved_rel]
            if "." not in posixpath.basename(resolved_rel):
                candidates.extend([f"{resolved_rel}.js", f"{resolved_rel}.cjs", f"{resolved_rel}.mjs"])

            target_rec: SourceFileRecord | None = None
            matched_rel = resolved_rel
            for cand in candidates:
                if cand in files_by_rel:
                    target_rec = files_by_rel[cand]
                    matched_rel = cand
                    break

            if target_rec is not None and target_rec.text is not None:
                if target_rec.language in _SUPPORTED_SCRIPT_LANGUAGES:
                    provenance.setdefault(matched_rel, []).append(
                        {
                            "manifest": record.rel_path,
                            "hook": "binding.gyp",
                            "symbol": "binding.gyp#command_expansion",
                            "span": span,
                        }
                    )
                else:
                    diagnostics.append(
                        {
                            "kind": "binding_gyp_script_uninspected",
                            "path": record.rel_path,
                            "line": line_no,
                            "target": matched_rel,
                            "reason": f"unsupported_script_language:{target_rec.language}",
                            "message": f"binding.gyp command expansion invokes '{matched_rel}' (unsupported static script language: {target_rec.language}).",
                        }
                    )
                    boundaries.append(
                        AnalysisBoundary(
                            kind="external_lib",
                            location=record.rel_path,
                            detail=f"binding.gyp command expansion invokes '{matched_rel}' ({target_rec.language}); no static AST/taint analyzer for this language.",
                        )
                    )
            else:
                uninspected_reason = "missing_in_snapshot"
                for cand in candidates:
                    if cand in errors_by_rel:
                        uninspected_reason = errors_by_rel[cand]
                        matched_rel = cand
                        break
                    if cand in skipped_by_rel:
                        uninspected_reason = skipped_by_rel[cand]
                        matched_rel = cand
                        break
                diagnostics.append(
                    {
                        "kind": "binding_gyp_script_uninspected",
                        "path": record.rel_path,
                        "line": line_no,
                        "target": matched_rel,
                        "reason": uninspected_reason,
                        "message": f"binding.gyp command expansion invokes '{matched_rel}' which could not be inspected ({uninspected_reason}).",
                    }
                )
                boundaries.append(
                    AnalysisBoundary(
                        kind="external_lib",
                        location=record.rel_path,
                        detail=f"binding.gyp command expansion references '{matched_rel}' ({uninspected_reason}); install-time payload unobserved.",
                    )
                )

    return findings, diagnostics, boundaries, provenance


def analyze_package_json_files(
    inventory: SourceInventory,
    *,
    server_id: str,
    deadline: float | None = None,
) -> PackageJsonAnalysisResult:
    """Inspect all package.json and binding.gyp manifests present in a SourceInventory."""
    pkg_files = inventory.package_json_files()
    gyp_files = inventory.binding_gyp_files()
    if not pkg_files and not gyp_files:
        return PackageJsonAnalysisResult(status="skipped")

    files_by_rel = inventory.by_rel_path()
    skipped_by_rel = {s.path: s.reason for s in inventory.skipped_files}
    skipped_by_rel.update({s.path: s.reason for s in inventory.skipped_budget})
    errors_by_rel = {e.path: e.error_code for e in inventory.read_errors}

    all_findings: list[Finding] = []
    all_frameworks: set[str] = set()
    all_diagnostics: list[dict[str, Any]] = []
    all_boundaries: list[AnalysisBoundary] = []
    all_provenance: dict[str, list[dict[str, Any]]] = {}
    all_entrypoints: set[str] = set()
    all_install_hook_paths: set[str] = set()
    timed_out = False

    for record in pkg_files:
        if deadline is not None and time.monotonic() >= deadline:
            timed_out = True
            all_boundaries.append(
                AnalysisBoundary(
                    kind="budget_exceeded",
                    location=record.rel_path,
                    detail="Deadline reached before analyzing remaining package.json files.",
                )
            )
            break
        f_list, fws, diags, bounds, prov, entrypoints = _analyze_single_package_json(
            record,
            server_id=server_id,
            files_by_rel=files_by_rel,
            skipped_by_rel=skipped_by_rel,
            errors_by_rel=errors_by_rel,
            install_hook_paths=all_install_hook_paths,
            deadline=deadline,
        )
        all_findings.extend(f_list)
        all_frameworks.update(fws)
        all_diagnostics.extend(diags)
        all_boundaries.extend(bounds)
        all_entrypoints.update(entrypoints)
        for target_rel, entries in prov.items():
            all_provenance.setdefault(target_rel, []).extend(entries)
        if deadline is not None and time.monotonic() >= deadline:
            timed_out = True
            all_boundaries.append(
                AnalysisBoundary(
                    kind="budget_exceeded",
                    location=record.rel_path,
                    detail="Deadline reached during package.json analysis.",
                )
            )
            break

    if not timed_out:
        for record in gyp_files:
            if deadline is not None and time.monotonic() >= deadline:
                timed_out = True
                all_boundaries.append(
                    AnalysisBoundary(
                        kind="budget_exceeded",
                        location=record.rel_path,
                        detail="Deadline reached before analyzing remaining binding.gyp files.",
                    )
                )
                break
            f_list, diags, bounds, prov = _analyze_single_binding_gyp(
                record,
                server_id=server_id,
                files_by_rel=files_by_rel,
                skipped_by_rel=skipped_by_rel,
                errors_by_rel=errors_by_rel,
            )
            all_findings.extend(f_list)
            all_diagnostics.extend(diags)
            all_boundaries.extend(bounds)
            for target_rel, entries in prov.items():
                all_provenance.setdefault(target_rel, []).extend(entries)

    status = "partial" if (all_diagnostics or timed_out) else "complete"
    return PackageJsonAnalysisResult(
        findings=all_findings,
        frameworks=sorted(all_frameworks),
        analysis_boundaries=all_boundaries,
        diagnostics=all_diagnostics,
        install_script_provenance=all_provenance,
        entrypoint_paths=all_entrypoints,
        status=status,
        install_hook_paths=all_install_hook_paths,
    )
