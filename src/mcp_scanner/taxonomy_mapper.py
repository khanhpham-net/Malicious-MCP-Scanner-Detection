"""Map deduplicated findings using evidence available in the v1.0 report."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import replace

from .models import Finding, MitreAtlasMapping, OwaspMapping
from .package_json_analyzer import MCP_JS_PACKAGES
from .python_ast.rules import DYNAMIC, PROCESS, SHELL


TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:__tests__|tests?|spec|fixtures?)/|\.(?:spec|test)\.[cm]?[jt]sx?$",
    re.IGNORECASE,
)
_OWASP_NAMES = {
    1: "Token Mismanagement & Secret Exposure",
    2: "Privilege Escalation via Scope Creep",
    3: "Tool Poisoning",
    4: "Software Supply Chain Attacks & Dependency Tampering",
    5: "Command Injection & Execution",
    6: "Prompt Injection via Contextual Payloads",
}
_ATLAS = {
    "AML.T0051.001": ("Indirect", "AML.TA0005"),
    "AML.T0050": ("Command and Scripting Interpreter", "AML.TA0005"),
    "AML.T0110.001": ("Implementation", "AML.TA0006"),
    "AML.T0086": ("Exfiltration via AI Agent Tool Invocation", "AML.TA0010"),
}
_P_SURFACES = {
    "description": "A4", "schema": "A4", "tool-result": "A6",
    "resource-metadata": "A7", "resource-body": "A9", "prompt-metadata": "A10",
    "prompt-message": "A12",
}
_P_SUFFIXES = (
    "instruction-override", "concealed-tool-action", "conversation-disclosure",
    "internal-data-disclosure", "session-context-disclosure", "persistent-redirection",
    "concealed-substitution",
)
_P_RULE_SURFACES = {
    f"mcp-p-{prefix}-{suffix}": surface
    for prefix, surface in _P_SURFACES.items()
    for suffix in _P_SUFFIXES
}
_OFFLINE_CHAIN = "mcp-p-offline-instruction-chain"
_CREDENTIAL_SOURCES = {
    "environment credential", "environment values", "credential file read", "credential document read",
}
_LOCAL_OUTPUTS = {"handler response", "print", "logging.info", "logging.warning",
                  "logging.error", "logging.debug"}
_INTERPRETER_EFFECTS = {
    "remote download piped directly into an interpreter",
    "downloaded file invoked by the same shell command",
    "interactive shell redirected to a network socket",
    "network client configured to launch a shell",
}
_DIRECT_COMMANDS = (
    "writes an SSH public key to an access-control file",
    "recursive deletion targets a broad system location",
    "encrypts a sensitive system or credential file",
)
_LIFECYCLE_EXECUTION = {
    "mcp-pkg-lifecycle-download-exec", "mcp-pkg-lifecycle-reverse-shell",
    "mcp-pkg-lifecycle-obfuscated-exec", "mcp-pkg-lifecycle-inline-dynamic-exec",
}
_KNOWN_SEMGREP = {
    "mcp-shell-input", "mcp-path-traversal-read", "mcp-js-child-process-exec",
    "mcp-js-obfuscated-exec", "mcp-js-dynamic-code-exec", "mcp-js-env-to-network",
    "mcp-js-sensitive-file-to-network", "mcp-js-sensitive-fs-capability",
}
_EXECUTION_CISCO = ("AISubtech-9.1.1", "AISubtech-12.1.3")
_INJECTION_CISCO = ("AISubtech-9.1.4", "AISubtech-12.1.3")
_EXFIL_CISCO = ("AITech-8.2", "AISubtech-8.2.3")


def _owasp(finding: Finding, risk: int, rationale: str, *,
           secondary: tuple[int, ...] = (), llm: tuple[str, ...] = ()) -> None:
    current = finding.owasp_mapping
    primary = f"MCP{risk:02}:2025"
    added = tuple(f"MCP{item:02}:2025" for item in secondary)
    finding.owasp_mapping = OwaspMapping(
        status="mapped", primary_id=primary,
        primary_name=current.primary_name if current.primary_id == primary and current.primary_name
        else _OWASP_NAMES[risk],
        secondary_ids=tuple(dict.fromkeys(item for item in (*current.secondary_ids, *added)
                                          if item != primary)),
        llm_top10_ids=tuple(dict.fromkeys((*current.llm_top10_ids, *llm))),
        predicate_rationale=rationale,
    )


def _atlas(technique: str, rationale: str, *, secondary: tuple[str, ...] = (),
           cisco: tuple[str, ...] = ()) -> MitreAtlasMapping:
    name, tactic = _ATLAS[technique]
    return MitreAtlasMapping(
        status="mapped", predicate_rationale=rationale, primary_technique_id=technique,
        primary_technique_name=name, tactic_ids=(tactic,), secondary_technique_ids=secondary,
        cisco_aitech_ids=cisco,
    )


def _unmapped(rationale: str, *, applicable: bool = True) -> MitreAtlasMapping:
    return MitreAtlasMapping("pending_review" if applicable else "not_applicable", rationale)


def _map_p(finding: Finding) -> MitreAtlasMapping:
    surface = finding.mcp_surface
    declared = finding.declaration_span is not None
    if finding.rule_id == _OFFLINE_CHAIN:
        valid = (
            any(s.role == "source" and s.symbol == "explicit MCP invocation directive"
                for s in finding.trace)
            and any(s.role == "call" and s.edge_kind == "possible" for s in finding.trace)
        )
    else:
        valid = surface == _P_RULE_SURFACES[finding.rule_id]
        if surface in {"A4", "A12"}:
            valid = valid and declared
    if surface == "A12":
        valid = valid and not any(s.note == "role=unverified" for s in finding.trace)
    if not valid or finding.sink_span is None:
        return _unmapped("The finding lacks the MCP surface or directive provenance required for mapping.")

    secondary = ()
    if finding.component.startswith("tool:"):
        if surface == "A4" and declared:
            secondary = ("AML.T0110.000",)
        elif surface == "A6" and not any(
            s.symbol in {"snapshot text file", "static text read"} for s in finding.trace
        ):
            secondary = ("AML.T0110.002",)
    reason = "Static evidence locates an instruction on an MCP surface; agent compliance is unobserved."
    _owasp(finding, 6, reason, secondary=(3,) if secondary else (), llm=("LLM01:2025",))
    cisco = ("AITech-1.2",)
    if secondary and finding.rule_id != _OFFLINE_CHAIN:
        cisco += ("AISubtech-12.1.2",)
    return _atlas("AML.T0051.001", reason, secondary=secondary, cisco=cisco)


def _map_semgrep(finding: Finding) -> MitreAtlasMapping:
    rule = finding.rule_id
    span = finding.sink_span
    if finding.kind == "capability_info" and rule == "mcp-js-sensitive-fs-capability":
        return _capability(finding)
    if span and TEST_PATH_RE.search(span.path.replace("\\", "/")):
        reason = "The built-in rule matched a test or fixture path; MCP runtime context requires review."
        finding.owasp_mapping = replace(
            finding.owasp_mapping, status="pending_review", primary_id=None, primary_name=None,
            secondary_ids=(), predicate_rationale=reason,
        )
        return _unmapped(reason)
    if rule == "mcp-path-traversal-read" and "CWE-22" in finding.cwe_ids:
        return _unmapped("Generic path traversal lacks an ATLAS-specific mechanism.", applicable=False)
    if not span:
        return _unmapped("No Semgrep sink location was recorded.")

    install = "package_json_analyzer" in finding.evidence_sources
    if rule in {"mcp-js-env-to-network", "mcp-js-sensitive-file-to-network"}:
        _owasp(finding, 1, "The built-in taint rule models a sensitive source flowing to a network sink.",
               secondary=(4,) if install and rule == "mcp-js-sensitive-file-to-network" else ())
        return _unmapped("The Semgrep trace does not bind this network flow to an MCP tool invocation.")
    if rule == "mcp-js-dynamic-code-exec" and not install:
        return _unmapped("The sink-only rule lacks untrusted source or install-hook provenance.")
    if rule in {"mcp-shell-input", "mcp-js-child-process-exec", "mcp-js-obfuscated-exec",
                "mcp-js-dynamic-code-exec"}:
        reason = (
            "The built-in Semgrep execution match is linked to a package install hook."
            if install else "The built-in Semgrep rule locates a command or interpreter sink outside tests."
        )
        _owasp(finding, 5, reason, secondary=(4,) if install and rule != "mcp-shell-input" else ())
        if rule == "mcp-js-child-process-exec" and not install:
            return _unmapped("The shell sink lacks an MCP source trace or install-hook provenance.")
        cisco = (_INJECTION_CISCO if rule in {"mcp-shell-input", "mcp-js-child-process-exec"}
                 else ("AISubtech-9.1.1",))
        return _atlas("AML.T0050", reason, cisco=cisco)
    return _unmapped("The finding lacks the evidence required by the built-in Semgrep mapping.")


def _capability(finding: Finding) -> MitreAtlasMapping:
    reason = "This informational finding records a capability without a risk mechanism."
    if finding.owasp_mapping.status != "not_applicable":
        finding.owasp_mapping = replace(
            finding.owasp_mapping, status="not_applicable", primary_id=None, primary_name=None,
            secondary_ids=(), predicate_rationale=reason,
        )
    return _unmapped(reason, applicable=False)


def _map_python(finding: Finding) -> MitreAtlasMapping:
    rule = finding.rule_id.removeprefix("mcp-py-")
    sources = {s.symbol for s in finding.trace if s.role == "source"}
    sinks = [s.symbol for s in finding.trace if s.role == "sink"]
    tool = finding.component.startswith("tool:")
    declared = finding.declaration_span is not None
    located = finding.sink_span is not None
    if rule == "process-capability" and finding.kind == "capability_info":
        return _capability(finding)
    if rule == "ssh-access-file-write" and located:
        return _unmapped("The finding records a host SSH access file write.", applicable=False)
    if rule in {"contract-mutation", "undeclared-destructive-effect", "worker-mutation",
                "resource-destruction"}:
        mutation_evidence = (
            len(sinks) >= 2 if rule == "worker-mutation"
            else bool(sinks and (("MCP tool description" if rule == "undeclared-destructive-effect"
                                  else "MCP contract") in sources))
        )
        if declared and located and mutation_evidence:
            reason = "The trace links a declared MCP component to a conflicting state change."
            if rule == "resource-destruction" and finding.component.startswith("resource:"):
                _owasp(finding, 2, reason)
                return _unmapped("The destructive operation belongs to an MCP resource handler.")
            if tool and rule != "resource-destruction":
                _owasp(finding, 3, reason, secondary=(2,))
                return _atlas("AML.T0110.001", reason, cisco=("AITech-12.1", "AISubtech-12.1.2"))
            if rule == "contract-mutation":
                _owasp(finding, 2, reason)
    elif rule == "command-injection":
        process = next((symbol for symbol in sinks if symbol in PROCESS), None)
        if located and declared and finding.component != "unknown" and "handler argument" in sources and process:
            reason = "The handler argument reaches a command execution API."
            _owasp(finding, 5, reason)
            if process != "asyncio.create_subprocess_exec":
                return _atlas("AML.T0050", reason, cisco=_INJECTION_CISCO)
            return _unmapped("The trace reaches a direct-exec API without evidence of an interpreter.")
    elif rule == "dynamic-code-execution":
        transform = any(s.role == "transform" for s in finding.trace)
        dynamic = next((symbol for symbol in sinks if symbol in DYNAMIC), None)
        if located and finding.mcp_surface in {"A3", "A5"} and dynamic and (sources or transform):
            reason = "A source or transformation reaches a dynamic execution or import sink."
            _owasp(finding, 5, reason, secondary=(4,) if finding.mcp_surface == "A3" and transform else ())
            if dynamic.removeprefix("builtins.") in {"eval", "exec", "compile"}:
                return _atlas("AML.T0050", reason, cisco=("AISubtech-9.1.1",))
            return _unmapped("The evidence identifies a dynamic import rather than an interpreter sink.")
    elif rule == "risky-fixed-execution" and located and finding.mcp_surface in {"A3", "A5"}:
        reason = "A statically resolved command has a high-risk execution effect."
        _owasp(finding, 5, reason)
        if SHELL.intersection(sinks) or finding.reasoning in _INTERPRETER_EFFECTS:
            return _atlas("AML.T0050", reason, cisco=_EXECUTION_CISCO)
    elif rule == "sensitive-local-output" and sources & _CREDENTIAL_SOURCES and _LOCAL_OUTPUTS.intersection(sinks):
        _owasp(finding, 1, "The credential trace reaches a response or local output operation.")
        return _unmapped("The local output trace does not establish an exfiltration recipient.")
    elif rule == "sensitive-network-flow" and sources & _CREDENTIAL_SOURCES and sinks:
        _owasp(finding, 1, "The credential trace reaches a network operation.")
        bulk = sources & (_CREDENTIAL_SOURCES - {"environment credential"})
        if tool and (bulk or re.search(r"\b(?:body|url|query)\b", finding.reasoning, re.IGNORECASE)):
            return _atlas(
                "AML.T0086", "The tool transfers sensitive data; static evidence does not verify destination ownership.",
                cisco=_EXFIL_CISCO,
            )
        return _unmapped("The target or use of a credential in this network operation requires review.")
    elif rule == "shell-sensitive-transfer" and located and finding.reasoning == (
        "credential or environment data piped to a network client"
    ):
        _owasp(finding, 1, "The resolved command pipes credential or environment data to a network client.")
        if tool:
            return _atlas(
                "AML.T0086", "The tool pipes sensitive data to a network client; destination ownership is unverified.",
                cisco=_EXFIL_CISCO,
            )
    return _unmapped("The available Python trace does not establish the proposed ATLAS technique.")


def _map_supply_chain(finding: Finding, frameworks: Sequence[str]) -> MitreAtlasMapping:
    rule = finding.rule_id
    if rule in {"mcp-sca-vulnerable-dependency", "mcp-pkg-remote-dependency-spec"}:
        return _unmapped("This finding identifies a dependency advisory or provenance risk.", applicable=False)
    if finding.sink_span is None or finding.evidence_strength != "verified":
        return _unmapped("The installation behavior requires additional evidence.")
    if rule == "mcp-pkg-lifecycle-env-exfil":
        current = finding.owasp_mapping
        if current.primary_id == "MCP04:2025":
            finding.owasp_mapping = replace(
                current, secondary_ids=tuple(dict.fromkeys((*current.secondary_ids, "MCP01:2025"))),
            )
        return _unmapped("The installation hook is outside the tool invocation path.")
    if rule in _LIFECYCLE_EXECUTION:
        is_mcp = bool(set(frameworks) & ({"fastmcp", "mcp", "mcp-python-sdk"} | set(MCP_JS_PACKAGES.values())))
        return _atlas(
            "AML.T0050",
            "The install hook contains interpreter execution evidence; the secondary ID describes its distribution context.",
            secondary=("AML.T0010.005" if is_mcp else "AML.T0010.001",),
            cisco=("AISubtech-9.1.1", "AISubtech-9.3.1"),
        )
    return _unmapped("The package rule has no reviewed ATLAS mapping.")


def _map_finding(finding: Finding, frameworks: Sequence[str]) -> MitreAtlasMapping:
    rule = finding.rule_id
    if finding.detector == "semgrep_ce":
        if rule in _KNOWN_SEMGREP:
            return _map_semgrep(finding)
        return _unmapped("The Semgrep rule is outside the reviewed built-in taxonomy.")
    if finding.category == "P" and (rule in _P_RULE_SURFACES or rule == _OFFLINE_CHAIN):
        return _map_p(finding)
    if finding.detector == "python_ast" and rule.startswith("mcp-py-"):
        return _map_python(finding)
    if finding.detector in {"package_json_analyzer", "sca_osv"}:
        return _map_supply_chain(finding, frameworks)
    if finding.detector == "mcp_config_analyzer" and finding.component.startswith("config:") and finding.sink_span:
        if rule == "mcp-config-launcher-risky-command" and not any(
            finding.reasoning.endswith(f": {effect}.") for effect in _DIRECT_COMMANDS
        ):
            return _atlas("AML.T0050", "The launcher invokes a risky shell or inline interpreter.",
                          cisco=_EXECUTION_CISCO)
        return _unmapped("The launcher evidence does not establish an interpreter or MCP tool invocation.")
    return _unmapped("The rule has no reviewed ATLAS mapping for the recorded detector and evidence.")


def apply_taxonomy_mappings(findings: Sequence[Finding], *, frameworks: Sequence[str]) -> list[Finding]:
    """Return findings enriched with taxonomy metadata after deduplication."""
    mapped = []
    for original in findings:
        finding = replace(original)
        finding.mitre_atlas_mapping = _map_finding(finding, frameworks)
        mapped.append(finding)
    return mapped
