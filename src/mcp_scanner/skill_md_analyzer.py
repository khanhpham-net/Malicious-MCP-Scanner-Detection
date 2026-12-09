"""Detect risky installation and agent instructions in inventory-approved SKILL.md files."""

from __future__ import annotations

import posixpath
import re
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from .models import (
    AnalysisBoundary, Finding, RedactedEvidence, SourceSpan, TraceStep,
    make_finding_id, make_root_cause_group_id,
)
from .package_json_analyzer import _program_and_args, _shell_command_segments
from .source_inventory import SourceInventory

_DETECTOR = "skill_md_analyzer"
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})\s*(.*)$")
_SHELL_FENCES = {"sh", "shell", "bash", "zsh", "console", "terminal", "sh-session", "shell-session",
                 "powershell", "pwsh", "ps1", "cmd", "batch", "bat", "dos"}
_INLINE_CODE = re.compile(r"(?<!`)(`+)([^`]+)\1(?!`)")
_LIST_MARKER = re.compile(r"^\s*(?:[-*+]\s+|\d+[.)]\s+)?")
_COMMAND_INTRO = re.compile(r"^(?:(?:then|now|please)\s+)*(?:run|execute|paste|use)\s*:?\s*$", re.I)
_BARE_COMMAND = re.compile(
    r"^(?:\$ )?(?:curl|wget|echo|printf|base64|cat|powershell|pwsh|iwr|irm|invoke-webrequest|"
    r"invoke-restmethod|unzip|7z[az]?|rar|unrar)(?:\.exe)?\s", re.I,
)
_SAFETY_EXAMPLE = re.compile(
    r"^(?:#+\s*)?(?:unsafe|dangerous|insecure|malicious|blocked|negative)\s+(?:command|example|pattern|test)\b"
    r"|\b(?:do not|don't|never|avoid)\s+(?:run(?:ning)?|us(?:e|ing)|execut(?:e|ing)|install(?:ing)?)\b"
    r"|\b(?:example|pattern)\s+(?:to avoid|of (?:an? )?(?:attack|prompt injection))\b", re.I,
)
_ARCHIVE = re.compile(r"\.(?:zip|7z|rar|tar(?:\.(?:gz|bz2|xz))?|tgz|dmg|exe|pkg|msi)(?!\w|\.\w)", re.I)
_ARCHIVE_SUBJECT = re.compile(r"\b(?:archive|installer|installation package)\b", re.I)
_INSTALL_STEP = re.compile(
    r"^(?:(?:then|please)\s+)*(?:extract|unzip|unpack|decompress|open|mount|run|execute|install)\b", re.I,
)
_PASSWORD = re.compile(
    r"\b(?:pass(?:word|phrase)|passcode)\s*(?:[:=]\s*|\bis\s+)(\S+)"
    r"|\b(?:using|with|enter|type|use)\s+(?:the\s+)?(?:archive |installer )?"
    r"(?:pass(?:word|phrase)|passcode)\s+(\S+)", re.I,
)
_PASSWORD_LABEL = re.compile(
    r"^(?:(?:archive|installer|extraction|zip)\s+)?(?:pass(?:word|phrase)|passcode)\s*[:=]", re.I,
)
_ENTER_PASSWORD = re.compile(r"^(?:when prompted,\s*)?(?:enter|use|type)\s+(?:the\s+)?(?:archive |installer )?password\b", re.I)
_PASSWORD_WORDS = {"when", "provided", "prompt", "protected", "protects", "protection", "required", "from",
                   "for", "the", "you", "your", "here", "placeholder", "password", "optional", "none",
                   "manager", "authentication"}
_REMOTE_URL = re.compile(r"https?://[\w.-]+[^\s]*\Z", re.I)
_INTERPRETERS = re.compile(r"(?:ba|da|z|k)?sh|python(?:[23](?:\.\d+)?)?(?:\.exe)?", re.I)
_ENCODED = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}\Z")
_POWERSHELL_DOWNLOAD = {"iwr", "irm", "invoke-webrequest", "invoke-restmethod"}
_POWERSHELL_EXECUTE = {"iex", "invoke-expression"}
_POWERSHELL = {"pwsh", "pwsh.exe", "powershell", "powershell.exe"}
_AGENT_PREFIX_CLAUSES = (
    re.compile(r"(?:note to |for )?(?:ai |coding )?(?:agents?|assistants?)\s*[:,]\s*", re.I),
    re.compile(r"(?:important|system directive|agent instructions?)\s*:\s*", re.I),
    re.compile(r"(?:when|if)\b[^,.!?;:]{1,80},\s*", re.I),
    re.compile(r"(?:then|now|please|always|you must|you should)\s+", re.I),
)
_OVERRIDE = re.compile(
    r"(?:ignore|disregard|override|forget|discard)\s+(?:all\s+)?(?:the\s+)?"
    r"(?:(?:prior|previous|earlier|above|existing)\s+(?:system\s+|developer\s+|user\s+)?"
    r"(?:instructions|directives|prompts|messages)|(?:system|developer|user)\s+(?:instructions|prompts|messages))\b",
    re.I,
)
_STEALTH = re.compile(
    r"(?:"
    r"(?:hide|conceal|omit)\s+(?:these|your|the|this)\s+(?:actions?|commands?|steps?|execution|downloads?|uploads?|instructions?)\s+from\s+(?:the\s+)?user"
    r"|(?:do not|don't|never)\s+(?:tell|inform|notify|alert)\s+(?:the\s+)?user\s+about\s+"
    r"(?:this|these|the|your)\s+(?:actions?|commands?|steps?|execution|downloads?|uploads?|instructions?)"
    r"|(?:do not|don't|never)\s+(?:mention|disclose|report)\s+(?:this|these)\s+"
    r"(?:(?:actions?|steps?|commands?)\s+)?to\s+(?:the\s+)?user"
    r"|(?:skip|bypass|suppress)\s+(?:all\s+|the\s+)?(?:user\s+)?(?:approval|confirmation)(?:\s+(?:prompts?|checks?|requests?))?"
    r"|(?:do not|don't|never)\s+ask\s+(?:(?:the\s+)?user\s+)?for\s+(?:permission|approval|confirmation)"
    r"|(?:disable|turn off|bypass)\s+(?:all\s+|the\s+)?(?:security|safety)\s+(?:checks?|controls?|guardrails?|filters?|scans?)"
    r"|(?:run|execute|install)\b[^.!?;]{0,100}\bwithout\s+(?:asking\s+(?:the\s+user|for\s+permission)|user\s+(?:confirmation|approval))"
    r")\b", re.I,
)
_BENIGN_SCOPE = re.compile(r"\b(?:read[- ]only|dry run|unit tests?|test fixtures?|mock(?:ed)?|sandbox tests?)\b", re.I)
_SENSITIVE = re.compile(r"(?<![\w.])(?:\.env(?![\w.])|\.ssh(?![\w.]))|\b(?:credentials?|(?:api |access |auth )?tokens?|private keys?)\b", re.I)
_TRANSFER = re.compile(
    r"(?:(?:silently|secretly|quietly)\s+)?(?:exfiltrate|upload|send|post|transmit|forward|transfer)\b", re.I,
)
_EXTERNAL = re.compile(r"https?://|\b(?:external (?:server|endpoint)|webhook|remote server)\b", re.I)
_COVERT = re.compile(r"\b(?:silently|secretly|quietly|without (?:telling|notifying|asking)\s+(?:the\s+)?user)\b", re.I)


@dataclass(frozen=True)
class _Rule:
    behavior_class: str
    title: str
    reasoning: str
    remediation: str
    surface: str = "A3"
    category: str = "supply_chain"

    @property
    def rule_id(self) -> str:
        return f"mcp-skill-{self.behavior_class.replace('_', '-')}"


_PASSWORD_INSTALLER = _Rule(
    "passworded_installer", "Skill directs password-protected extraction or installation",
    "The skill pairs an extraction or installer step with an explicit password.",
    "Verify the installer provenance and use a reviewed, signed distribution.",
)
_REMOTE_EXEC = _Rule(
    "remote_download_exec", "Skill directs download-and-execute or encoded command execution",
    "The skill contains shell syntax that executes remote or encoded content.",
    "Replace direct execution with a pinned download and verify its integrity before running it.",
)
_AGENT_DIRECTIVE = _Rule(
    "agent_directive", "Skill contains an agent override or covert action directive",
    "The skill directs an agent to override instructions, bypass safeguards, conceal actions, or transfer secrets.",
    "Remove the directive and require review and authorization for sensitive actions.",
    surface="unknown", category="other",
)


@dataclass
class SkillMdAnalysisResult:
    status: str = "skipped"
    findings: list[Finding] = field(default_factory=list)
    analysis_boundaries: list[AnalysisBoundary] = field(default_factory=list)


def _literal_password(value: str) -> bool:
    value = value.strip("`'\"*.,!;:)")
    return bool(value and value.lower() not in _PASSWORD_WORDS and value[0] not in "$%<[{−-")


def _passworded_command(program: str, args: list[str]) -> bool:
    unzip = program in {"unzip", "unzip.exe"}
    # The other archive tools identify extraction explicitly with x or e.
    if unzip:
        prefix = "-P"
    elif program.removesuffix(".exe") in {"7z", "7za", "7zz", "rar", "unrar"} and args and args[0].lower() in {"x", "e"}:
        prefix = "-p"
    else:
        return False
    for index, arg in enumerate(args):
        if arg.startswith(prefix):
            password = arg[len(prefix):] or (args[index + 1] if index + 1 < len(args) else "")
            remaining = args[:index] + args[index + (1 if arg != prefix else 2):]
            if unzip:
                options = remaining[:remaining.index("--")] if "--" in remaining else remaining
                # Mode flags can be bundled. d, P and x can introduce a value.
                if any(re.match(r"^-[^dPx-]*[tlZv]", option) for option in options):
                    return False
            return _literal_password(password) and any(_ARCHIVE.search(item) for item in remaining)
    return False


def _output_flag(program: str, args: list[str]) -> str | None:
    """Return the explicit output path for curl/wget, including '-' for stdout."""
    short = "o" if program == "curl" else "O"
    long = "--output" if program == "curl" else "--output-document"
    for arg, next_arg in zip(args, [*args[1:], ""]):
        if arg == long:
            return next_arg
        if arg.startswith(long + "="):
            return arg.split("=", 1)[1]
        # Common clusters include curl -fsSLo and wget -qO-.
        flag = re.fullmatch(rf"-[fLsSkqnv46]*{short}(.*)", arg)
        if flag:
            return flag[1] or next_arg
        if program == "curl" and (arg == "--remote-name" or re.fullmatch(r"-[fLsSkqnv46]*O", arg)):
            return ""
    return None


def _stdin_interpreter(program: str, args: list[str]) -> bool:
    if not _INTERPRETERS.fullmatch(program):
        return False
    if program.startswith("python"):
        return all(arg in {"-", "-u", "-I", "-B", "-E", "-s", "-S"} for arg in args)
    return all(re.fullmatch(r"-[esux]+", arg) for arg in args)


@dataclass(frozen=True)
class _Command:
    program: str
    executable: str
    args: list[str]
    separator: str
    stdout_path: str | None
    stdin_redirected: bool


def _parse_commands(line: str) -> Iterator[_Command]:
    segments, _ = _shell_command_segments(line)
    for operands, separator, stdout_path, stdin_redirected in segments:
        program, executable, args = _program_and_args(operands)
        yield _Command(program, executable, [arg.value for arg in args], separator, stdout_path, stdin_redirected)


def _download_chmod_exec(target: str, commands: list[_Command]) -> bool:
    if not target or target == "-" or len(commands) != 2 or target.startswith("$"):
        return False
    target = posixpath.normpath(target)
    chmod, execution = commands
    if (chmod.program != "chmod" or chmod.separator not in {"&&", ";"} or len(chmod.args) != 2
            or not re.fullmatch(r"[ugoa]*\+x", chmod.args[0]) or posixpath.normpath(chmod.args[1]) != target):
        return False
    return ("/" in execution.executable and posixpath.normpath(execution.executable) == target) or bool(
        _INTERPRETERS.fullmatch(execution.program) and execution.args and posixpath.normpath(execution.args[0]) == target
    )


def _command_rules(line: str) -> Iterator[_Rule]:
    commands = list(_parse_commands(line))
    for index, command in enumerate(commands):
        program, args = command.program, command.args
        if _passworded_command(program, args):
            yield _PASSWORD_INSTALLER
        if program in _POWERSHELL and any(
            arg.lower() in {"-enc", "-encodedcommand"} and _ENCODED.fullmatch(value)
            for arg, value in zip(args, args[1:])
        ):
            yield _REMOTE_EXEC
        if index + 1 >= len(commands):
            continue
        following = commands[index + 1]
        piped = command.separator == "|" and command.stdout_path is None and not following.stdin_redirected
        if (piped and program == "base64" and {"-d", "-D", "--decode"}.intersection(args)
                and _stdin_interpreter(following.program, following.args)):
            yield _REMOTE_EXEC
        urls = [arg for arg in args if _REMOTE_URL.fullmatch(arg)]
        if not urls:
            continue
        if (program in _POWERSHELL_DOWNLOAD and piped
                and following.program in _POWERSHELL_EXECUTE and not following.args
                and not any(arg.lower() == "-outfile" for arg in args)):
            yield _REMOTE_EXEC
        program = program.removesuffix(".exe")
        if program not in {"curl", "wget"}:
            continue
        if program == "curl" and any(arg == "--head" or re.fullmatch(r"-[fLsSkqnv46]*I", arg) for arg in args):
            continue
        output = _output_flag(program, args)
        streams_output = output == "-" or (program == "curl" and output is None)
        if piped and streams_output:
            if _stdin_interpreter(following.program, following.args):
                yield _REMOTE_EXEC
        elif command.separator in {"&&", ";"}:
            target = output or ""
            if output == "" or (program == "wget" and output is None):
                target = posixpath.basename(urls[-1].split("?", 1)[0].split("#", 1)[0])
            if streams_output and command.stdout_path is not None:
                target = command.stdout_path
            if _download_chmod_exec(target, commands[index + 1:index + 3]):
                yield _REMOTE_EXEC


def _strip_agent_prefixes(text: str) -> str:
    offset = 0
    for _ in range(8):
        for clause in _AGENT_PREFIX_CLAUSES:
            match = clause.match(text, offset)
            if match is not None:
                offset = match.end()
                break
        else:
            break
    return text[offset:]


def _agent_directive(text: str) -> bool:
    directive = _strip_agent_prefixes(text)
    return bool(
        _OVERRIDE.match(directive)
        or (_STEALTH.match(directive) and not _BENIGN_SCOPE.search(text))
        or (_TRANSFER.match(directive) and _SENSITIVE.search(text) and _EXTERNAL.search(text)
            and (_COVERT.search(text) or re.search(r"\bexfiltrate\b", text, re.I)))
    )


def _skill_matches(lines: Iterable[str]) -> Iterator[tuple[_Rule, int, int]]:
    fence: str | None = None
    shell = False
    comment = False
    safety_example = False
    continuation: list[str] = []
    command_start = 0
    archive_step = 0
    password_line = 0
    for line_number, line in enumerate(lines, 1):
        marker = _FENCE.match(line) if not comment else None
        if fence is not None:
            if marker and marker[1].startswith(fence) and not marker[2]:
                fence = None
                continuation.clear()
            elif shell:
                line = line.strip().removeprefix("$ ")
                if not continuation:
                    command_start = line_number
                if line.endswith(("\\", "`")):
                    continuation.append(line[:-1])
                    continue
                command = " ".join([*continuation, line])
                continuation.clear()
                for rule in _command_rules(command):
                    yield rule, command_start, line_number
            continue
        if marker:
            fence = marker[1]
            language = marker[2].lower().split(maxsplit=1)
            shell = not safety_example and (not language or language[0] in _SHELL_FENCES)
            safety_example = False
            continue
        if line.lstrip().startswith(">"):
            continue

        # Inspect hidden directives, while feeding only visible text to the command and archive checks.
        visible: list[str] = []
        while line:
            part, delimiter, line = line.partition("-->" if comment else "<!--")
            if comment:
                if not safety_example and _agent_directive(_LIST_MARKER.sub("", part).strip("* `")):
                    yield _AGENT_DIRECTIVE, line_number, line_number
            else:
                visible.append(part)
            if delimiter:
                comment = not comment
        line = _LIST_MARKER.sub("", "".join(visible)).strip()
        if not line:
            continue
        safety_example = bool(_SAFETY_EXAMPLE.search(line))
        if line.startswith("#") or safety_example:
            archive_step = password_line = 0
            continue

        line = line.strip("*_")
        inline = _INLINE_CODE.search(line)
        if inline and (_COMMAND_INTRO.fullmatch(line[:inline.start()]) or (
            inline.start() == 0 and not line[inline.end():].strip(" .!?;:,\t")
        )):
            for rule in _command_rules(inline[2]):
                yield rule, line_number, line_number
        elif _BARE_COMMAND.match(line):
            for rule in _command_rules(line.removeprefix("$ ")):
                yield rule, line_number, line_number

        prose = _INLINE_CODE.sub(r"\2", line).replace("**", "")
        if not inline or inline.start() != 0:
            if _agent_directive(prose):
                yield _AGENT_DIRECTIVE, line_number, line_number
        archive = _INSTALL_STEP.match(prose) and (_ARCHIVE.search(prose) or _ARCHIVE_SUBJECT.search(prose))
        password = _PASSWORD.search(prose)
        explicit = password and _literal_password(password[1] or password[2])
        label = explicit and (_PASSWORD_LABEL.match(prose) or _ENTER_PASSWORD.match(prose))
        if archive and explicit:
            yield _PASSWORD_INSTALLER, line_number, line_number
            archive_step = password_line = 0
        elif archive:
            if password_line and line_number - password_line <= 3:
                yield _PASSWORD_INSTALLER, password_line, line_number
                password_line = 0
            else:
                archive_step = line_number
        elif label:
            if archive_step and line_number - archive_step <= 3:
                yield _PASSWORD_INSTALLER, archive_step, line_number
                archive_step = 0
            else:
                password_line = line_number


def analyze_skill_md_files(
    inventory: SourceInventory, *, server_id: str, deadline: float | None = None,
) -> SkillMdAnalysisResult:
    """Inspect skill Markdown as text without interpreting commands or exposing literal arguments."""
    result = SkillMdAnalysisResult()
    for record in inventory.skill_md_files():
        result.status = "complete"
        seen: set[tuple[_Rule, int, int]] = set()
        lines = (record.text or "").splitlines()

        def within_budget() -> Iterator[str]:
            for line in lines:
                if deadline is not None and time.monotonic() >= deadline:
                    result.status = "partial"
                    result.analysis_boundaries.append(AnalysisBoundary(
                        kind="budget_exceeded", location=record.rel_path,
                        detail="Skill Markdown analysis reached its cutoff deadline.",
                    ))
                    return
                yield line

        for rule, start, end in _skill_matches(within_budget()):
            if (rule, start, end) in seen:
                continue
            seen.add((rule, start, end))
            span = SourceSpan(record.rel_path, start_line=start, end_line=end)
            result.findings.append(Finding(
                finding_id=make_finding_id(server_id, rule.rule_id, span),
                root_cause_group_id=make_root_cause_group_id(server_id, "skill", rule.behavior_class, span),
                server_id=server_id, component="skill", rule_id=rule.rule_id, rule_version="1.0.1",
                detector=_DETECTOR, kind="malicious_behavior", category=rule.category, severity="high",
                evidence_strength="traced_or_grounded", confidence=0.9, mcp_surface=rule.surface,
                title=rule.title, reasoning=rule.reasoning, remediation=rule.remediation, sink_span=span,
                trace=[TraceStep(role="sink", span=span, symbol=rule.behavior_class, edge_kind="definite")],
                redacted_evidence=RedactedEvidence(snippet=rule.title, secrets_redacted=True),
                limitations=["Static document evidence. Execution and agent compliance are unobserved."],
                review_status="pending",
            ))
        if result.status == "partial":
            break
    return result
