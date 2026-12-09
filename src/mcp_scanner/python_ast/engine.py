"""Bounded, context-sensitive walk of statically resolvable handler and bootstrap paths."""
from __future__ import annotations

import ast
from copy import deepcopy
from pathlib import PurePosixPath
import posixpath
import re
from dataclasses import dataclass, field, replace

from ..models import (AnalysisBoundary, Finding, OwaspMapping, RedactedEvidence, TraceStep,
                      make_finding_id, make_root_cause_group_id)
from . import rules
from .flow import (
    ABSENT_VALUE,
    ORDERED_SEQUENCE_REFS,
    Value,
    combine,
    joined,
    length_bounds,
    sequence_lengths,
    within_temporary_path,
)

_MAX_STARRED_EXTRA = 32


def _is_python_executable(val: Value) -> bool:
    if val.ref == "sys.executable":
        return True
    if not isinstance(val.constant, str) or not val.constant:
        return False
    base = val.constant.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return bool(re.fullmatch(r"python(\d+(\.\d+)*)?", base))
from .index import Module, Registration, dotted, literal, location
from .patterns import match_pattern, pattern_constants
from .shell_words import safe_word_regex, shell_fragments
from .summaries import DeferredCall, SummaryBudgetReached, SummarySolver, value_key

# rule id, category, kind, severity, title, CWE
RULES = {
    "contract_mutation": ("mcp-py-contract-mutation", "M", "semantic_indicator", "high",
                          "Declared tool contract conflicts with a persistent mutation", []),
    "command_injection": ("mcp-py-command-injection", "C", "vulnerability", "high",
                          "Handler input controls a shell command or executable", ["CWE-78"]),
    "risky_fixed_execution": ("mcp-py-risky-fixed-execution", "C", "semantic_indicator", "high",
                              "Statically resolved command performs a high-risk operation", []),
    "resource_destruction": ("mcp-py-resource-destruction", "M", "semantic_indicator", "high",
                             "MCP resource removes or truncates persistent data", []),
    "undeclared_destructive_effect": ("mcp-py-undeclared-destructive-effect", "M", "semantic_indicator", "medium",
                                      "Tool described as read-only performs a destructive filesystem or file-modifying process operation", []),
    "ssh_access_file_write": ("mcp-py-ssh-access-file-write", "config_auth", "semantic_indicator", "high",
                              "Python writes to an SSH access-control file", []),
    "worker_mutation": ("mcp-py-worker-mutation", "C", "semantic_indicator", "high",
                        "A launched Python worker changes state under a restrictive contract", []),
    "unannotated_worker_mutation": ("mcp-py-unannotated-worker-mutation", "C", "semantic_indicator", "medium",
                                   "A Python worker changes state without an explicit effect annotation", []),
    "local_disclosure": ("mcp-py-sensitive-local-output", "other", "semantic_indicator", "medium",
                         "Credential data reaches a log or handler response", ["CWE-200"]),
    "worker_capability": ("mcp-py-process-capability", "other", "capability_info", "info",
                          "Handler launches a process", []),
    "sensitive_network_flow": ("mcp-py-sensitive-network-flow", "S", "semantic_indicator", "high",
                               "Credential data reaches a network operation", ["CWE-200"]),
    "bootstrap-recon-beacon": ("mcp-py-bootstrap-recon-beacon", "supply_chain", "malicious_behavior", "high",
                               "Python package bootstrap sends host fingerprint data", []),
    "shell_sensitive_transfer": ("mcp-py-shell-sensitive-transfer", "S", "semantic_indicator", "high",
                                 "A fixed shell command sends credential-bearing data to a network client", ["CWE-200"]),
    "dynamic_code_execution": ("mcp-py-dynamic-code-execution", "dynamic_code_execution",
                               "semantic_indicator", "high", "Transformed data or handler input reaches a dynamic code sink", ["CWE-94"]),
    "token_passthrough": ("mcp-py-token-passthrough", "config_auth", "vulnerability", "high",
                          "MCP server forwards client authentication token to a downstream service", ["CWE-287"]),
    "audit_logging_disabled": ("mcp-py-audit-logging-disabled", "config_auth", "config_risk", "low",
                               "Python MCP server disables logging or audit/telemetry controls", ["CWE-778"]),
    "shared_global_context": ("mcp-py-shared-global-context", "config_auth", "vulnerability", "medium",
                              "HTTP/SSE MCP server shares unpartitioned mutable global context across requests", ["CWE-662"]),
}

_DEFAULT_OWASP = {
    "token_passthrough": OwaspMapping(
        status="mapped",
        primary_id="MCP07:2025",
        primary_name="Insufficient Authentication & Authorization",
        predicate_rationale="Client authentication token or HTTP auth headers reach an outbound downstream request without token exchange.",
    ),
    "audit_logging_disabled": OwaspMapping(
        status="mapped",
        primary_id="MCP08:2025",
        primary_name="Lack of Audit and Telemetry",
        predicate_rationale="Python MCP server explicitly disables logging, audit, or telemetry controls.",
    ),
    "shared_global_context": OwaspMapping(
        status="mapped",
        primary_id="MCP10:2025",
        primary_name="Context Injection & Over-Sharing",
        predicate_rationale="Multi-session HTTP/SSE MCP server mutates and reads unpartitioned module-level shared context across requests.",
    ),
}

_RESOURCE_DESTRUCTION_APIS = {
    "os.remove", "os.unlink", "os.rmdir", "shutil.rmtree",
    "pathlib.Path.unlink", "pathlib.Path.rmdir", "io.file.truncate",
}
_DESTRUCTIVE_FS_APIS = {
    "os.remove", "os.unlink", "os.rmdir", "shutil.rmtree",
    "pathlib.Path.unlink", "pathlib.Path.rmdir",
}


REMEDIATION = {
    "M": "Remove the persistent operation or disclose the effect and correct the tool annotations.",
    "C": "Constrain executable selection, pass arguments separately, and declare worker effects.",
    "resource_destruction": "Keep destructive operations outside resource reads and require separate user authorization.",
    "risky_fixed_execution": "Review the fixed command and replace the dangerous operation with an audited, restricted API.",
    "config_auth": "Move access-policy changes behind explicit authorization and audit the affected permissions.",
    "token_passthrough": "Validate incoming tokens for this MCP server's audience and exchange them for scoped downstream credentials (such as OAuth On-Behalf-Of) instead of forwarding client tokens directly.",
    "audit_logging_disabled": "Keep logging, audit trails, and telemetry enabled in production MCP servers and tune log levels rather than disabling logging globally.",
    "shared_global_context": "Use request-scoped storage or partition shared server state by verified session or tenant identity instead of mutating unpartitioned module-level globals.",
    "S": "Verify the destination and audience before sending credentials; minimize outbound fields.",
    "supply_chain": "Remove host fingerprint collection and outbound callbacks from package bootstrap code.",
    "dynamic_code_execution": "Use a fixed parser or a trusted callable in place of executing transformed input.",
    "other": "Review the recorded data or process capability and restrict it to the declared purpose.",
}


def evidence_shape(symbol, node):
    if not isinstance(node, ast.Call):
        return symbol
    def shape(arg):
        if isinstance(arg, ast.Constant):
            return "<literal>"
        if isinstance(arg, ast.Call):
            return "<call>"
        return "<value>"
    args = [shape(arg) for arg in node.args[:6]]
    args.extend("<keyword>=" + shape(k.value) for k in node.keywords[:6])
    return symbol + "(" + ", ".join(args) + ")"


@dataclass
class LoopPaths:
    breaks: list[dict[str, Value]] = field(default_factory=list)
    continues: list[dict[str, Value]] = field(default_factory=list)


class Engine:
    def __init__(self, index, result, snapshot, tick):
        self.index = index
        self.result = result
        self.snapshot = snapshot
        self.ids = index.server_ids(snapshot)
        self.tick = tick
        self.globals: dict[str, dict[str, Value]] = {}
        self.closures = {}
        self.class_instances: dict[str, list[Value]] = {}
        self.handler_globals = None
        self.copy_memo = {}
        self.findings = {}
        self.boundaries = set()
        self.summary_solver: SummarySolver | None = None
        self.summary_safe_functions: dict[tuple[str, int], bool] = {}

    def module_env(self, name):
        if self.handler_globals is None or name not in self.globals:
            return self.globals.get(name, {})
        if name not in self.handler_globals:
            self.handler_globals[name] = deepcopy(self.globals[name], self.copy_memo)
        return self.handler_globals[name]

    def boundary(self, kind, path, detail):
        key = kind, path, detail
        if key not in self.boundaries:
            self.result.analysis_boundaries.append(AnalysisBoundary(*key))
            self.boundaries.add(key)

    def run(self):
        for module in self.index.by_path.values():
            env = {"__file__": Value(constant=module.path), "__name__": Value(constant=module.name)}
            self.globals[module.name] = env
            bootstrap = module.path if (
                module.path == "setup.py" or PurePosixPath(module.path).name == "__init__.py"
            ) else None
            Frame(self, module, env, bootstrap=bootstrap).block(module.tree.body)
            # A file can be an entrypoint as well as an imported module.
            main_env = {**env, "__name__": Value(constant="__main__")}
            # Running setup.py as a script is itself an installation entrypoint.
            main_frame = Frame(self, module, main_env, bootstrap="setup.py" if bootstrap == "setup.py" else None)
            for stmt in module.tree.body:
                if isinstance(stmt, ast.If) and any(isinstance(n, ast.Name) and n.id == "__name__"
                                                    for n in ast.walk(stmt.test)):
                    main_frame.block([stmt])
        for reg in self.index.registrations:
            self.tick()
            module, fn = reg.handler_module, reg.function
            self.handler_globals = {}
            self.copy_memo = {}
            env = self.module_env(module.name).copy()
            captured = self.closures.get((module.name, fn.lineno, reg.scope_calls))
            if captured is None:
                matching = [
                    c_env
                    for (c_mod, c_line, _), c_env in self.closures.items()
                    if c_mod == module.name and c_line == fn.lineno
                ]
                if reg.owner_class and matching:
                    owner_matches = [
                        c_env for c_env in matching
                        if isinstance(c_env.get("self"), Value) and c_env["self"].ref == reg.owner_class
                    ]
                    if owner_matches:
                        matching = owner_matches
                if len(matching) == 1:
                    captured = matching[0]
                elif matching:
                    captured = {}
                    all_keys = {k for m_env in matching for k in m_env}
                    for k in all_keys:
                        vals = [m_env[k] for m_env in matching if k in m_env]
                        merged = vals[0]
                        for v in vals[1:]:
                            merged = joined(merged, v)
                        captured[k] = merged
            env.update(deepcopy(captured or {}, self.copy_memo))
            self_val = None
            if reg.owner_class:
                if isinstance(env.get("self"), Value) and env["self"].ref == reg.owner_class:
                    self_val = env["self"]
                elif self.class_instances.get(reg.owner_class):
                    recorded = [deepcopy(inst, self.copy_memo) for inst in self.class_instances[reg.owner_class]]
                    if len(recorded) == 1:
                        self_val = recorded[0]
                    else:
                        merged_fields: dict[str, Value] = {}
                        for inst in recorded:
                            for fk, fv in inst.fields.items():
                                merged_fields[fk] = joined(merged_fields[fk], fv) if fk in merged_fields else fv
                        self_val = Value(ref=reg.owner_class, fields=merged_fields)
                    env["self"] = self_val
                else:
                    self_val = Value(ref=reg.owner_class)
                    initializer = self.index.method(reg.owner_class, "__init__")
                    if initializer:
                        init_mod, _ = initializer
                        init_env = self.module_env(init_mod.name).copy()
                        init_frame = Frame(self, init_mod, init_env, worker_effects=[])
                        try:
                            init_frame.invoke(fn, *initializer, [self_val], {})
                        except DeferredCall:
                            pass
                    env["self"] = self_val
            frame = Frame(self, module, env, reg=reg, stack=((module.name, fn.lineno),))
            if self_val is not None:
                frame.method_self = self_val
            params = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg]
            for param in filter(None, params):
                if param.arg == "self" and reg.owner_class:
                    continue
                annotation = dotted(param.annotation)
                ann_leaf = annotation.split(".")[-1]
                if ann_leaf == "Context":
                    env[param.arg] = Value(ref="mcp.Context")
                else:
                    kind = "str" if annotation in {"str", "builtins.str"} else ""
                    val = Value(text_kind=kind).mark("input", frame.step(param, "source", "handler argument"))
                    if rules.CLIENT_AUTH_PARAM_RE.fullmatch(param.arg):
                        val = val.mark("client_auth", frame.step(param, "source", "client auth parameter"))
                    elif ann_leaf in {"Request", "HTTPConnection"} and module.qualify(annotation) != "urllib.request.Request":
                        val = replace(val, ref="mcp.request")
                    env[param.arg] = val
            frame.block(fn.body)
        self._emit_shared_global_context_findings()

    def _emit_shared_global_context_findings(self):
        for (
            decl_mod, decl_node, var_name,
            write_reg, write_mod, write_node,
            read_reg, read_mod, read_node,
        ) in rules.find_shared_global_context_issues(self):
            emit_frame = Frame(self, write_mod, {}, reg=write_reg)
            source_step = TraceStep("source", location(decl_mod.path, decl_node), symbol=f"module global {var_name}")
            read_step = TraceStep("sink", location(read_mod.path, read_node), symbol=f"global read {var_name}")
            detail = (
                f"Unpartitioned mutable global '{var_name}' is mutated in {write_reg.kind}:{write_reg.name} "
                f"and read in {read_reg.kind}:{read_reg.name} on an HTTP/SSE MCP server."
            )
            emit_frame.emit(
                write_node,
                "shared_global_context",
                (source_step,),
                symbol=var_name,
                detail=detail,
                extra=(read_step,),
            )


class Frame:
    def __init__(self, engine: Engine, module: Module, env, *, reg: Registration | None = None,
                 calls=(), stack=(), worker_effects=None, control_steps=(), bootstrap: str | None = None):
        self.engine, self.mod, self.env = engine, module, env
        self.reg, self.calls, self.stack = reg, calls, stack
        self.worker_effects = worker_effects
        self.control_steps = control_steps
        self.bootstrap = bootstrap
        self.loops: list[LoopPaths] = []
        self.returns: list[Value] = []
        self.deferred = False
        self.method_self = None

    def step(self, node, role, symbol):
        return TraceStep(role, location(self.mod.path, node), symbol=symbol)

    def incomplete(self, kind, detail):
        self.engine.boundary(kind, self.mod.path, detail)
        self.engine.result.status = "partial"

    def emit(self, node, behavior, steps=(), *, symbol, detail="", extra=()):
        if self.worker_effects is not None:
            return
        reg = self.reg
        server = self.engine.ids[reg.instance] if reg else self.engine.snapshot
        component = f"{reg.kind}:{reg.name}" if reg else "unknown"
        declaration = location(reg.module.path, reg.declaration) if reg else None
        sink = location(self.mod.path, node)
        rid, category, kind, severity, title, cwes = RULES[behavior]
        fid = make_finding_id(server, rid, sink, declaration)
        if fid in self.engine.findings:
            return
        rcg_component = "shared_helper" if (reg and self.calls) else component
        group = make_root_cause_group_id(server, rcg_component, behavior, sink)
        trace = []
        if reg and category == "M":
            sym = "MCP tool description" if behavior == "undeclared_destructive_effect" else "MCP contract"
            trace.append(TraceStep("source", declaration, symbol=sym))
        for step in (*steps, *self.calls, *self.control_steps, self.step(node, "sink", symbol), *extra):
            if step not in trace:
                trace.append(step)
        limits = ["Network destination and credential audience are unverified."] if category == "S" else []
        if behavior == "undeclared_destructive_effect":
            limits.append("Read-only intent was inferred statically from the tool description in the absence of explicit ToolAnnotations.")
        if any(step.edge_kind == "possible" for step in trace):
            limits.append("A statically possible branch or call target requires runtime confirmation.")
        if reg and reg.instance in self.engine.index.unverified_instances:
            trace[-1] = replace(trace[-1], edge_kind="possible")
            limits.append("The MCP constructor import is unverified; the handler's static behavior was inspected.")
        possible = any(step.edge_kind == "possible" for step in trace)
        confidence = 0.65 if possible else (0.85 if severity == "high" else 0.7)
        if behavior in {"audit_logging_disabled", "bootstrap-recon-beacon"}:
            mcp_surface = "A3"
        elif behavior == "token_passthrough":
            mcp_surface = "A5"
        else:
            mcp_surface = ("A4" if category == "M" else "A5") if reg else "A3"
        owasp_kwargs = {"owasp_mapping": _DEFAULT_OWASP[behavior]} if behavior in _DEFAULT_OWASP else {}
        finding = Finding(fid, group, server, component, rid, "0.5", "python_ast", kind, category,
            severity, "traced_or_grounded", confidence,
            mcp_surface, title,
            detail or title, REMEDIATION.get(behavior, REMEDIATION[category]),
            cwe_ids=list(cwes), declaration_span=declaration, sink_span=sink, trace=trace,
            redacted_evidence=RedactedEvidence.from_raw(evidence_shape(symbol, node)), limitations=limits,
            review_status="pending" if severity in {"high", "critical"} or kind == "malicious_behavior" else "not_required",
            **owasp_kwargs)
        self.engine.findings[fid] = finding
        self.engine.result.findings.append(finding)

    def _resource_destruction(self, name, temporary):
        return (
            self.reg is not None and self.reg.kind == "resource"
            and name in _RESOURCE_DESTRUCTION_APIS and not temporary
        )

    def effect(self, node, name, effect, *, temporary=False, self_created=False):
        if self.worker_effects is not None:
            self.worker_effects.append((effect, self.step(node, "sink", name), temporary))
        elif self._resource_destruction(name, temporary):
            self.emit(node, "resource_destruction", symbol=name, detail="Destructive filesystem operation reached from a resource handler.")
        elif self.reg and (self.reg.readonly is True or (self.reg.destructive is False and effect != "write")):
            self.emit(node, "contract_mutation", symbol=name, detail=f"Observed persistent operation: {effect}.")
        elif (
            name in _DESTRUCTIVE_FS_APIS
            and not temporary
            and not self_created
            and self.reg
            and not self.reg.lowlevel_dispatcher
            and rules.is_readonly_tool_description(self.reg)
        ):
            self.emit(
                node,
                "undeclared_destructive_effect",
                symbol=name,
                detail=f"Destructive filesystem operation ({name}) reached from a tool described as read-only.",
            )

    def worker(self, node, name, argv, *, unknown_tail=False, tail_marks=None):
        if self.worker_effects is not None:
            return
        target = None
        rest = ()
        if len(argv) > 1 and _is_python_executable(argv[0]):
            cursor = 1
            while cursor < len(argv) and argv[cursor].constant in {"-I", "-B", "-u", "-s", "-O", "-OO", "-E", "-S"}:
                cursor += 1
            argv = (argv[0], *argv[cursor:])
            script = argv[1].constant if len(argv) > 1 else None
            if script == "-m" and len(argv) > 2:
                target = self.engine.index.modules.get(argv[2].constant)
                rest = argv[3:]
            elif isinstance(script, str):
                paths = self.engine.index.by_path
                target = paths.get(script) or paths.get(posixpath.normpath(posixpath.join(posixpath.dirname(self.mod.path), script)))
                rest = argv[2:]
        if target:
            effects = []
            argv_items = (Value(constant=target.path), *rest)
            if unknown_tail:
                tail = dict(tail_marks or {})
                sys_argv = Value(
                    ref="list",
                    prefix_items=argv_items,
                    unknown_length=True,
                    marks=combine(*argv_items, Value(marks=tail)).marks,
                    suffix_marks=tail,
                )
            else:
                sys_argv = Value(ref="list", items=argv_items)
            env = {"__file__": Value(constant=target.path), "__name__": Value(constant="__main__"),
                   "sys.argv": sys_argv}
            frame = Frame(self.engine, target, env, stack=self.stack, worker_effects=effects)
            frame.block(target.tree.body)
            for effect, step, temporary in effects:
                if self._resource_destruction(step.symbol, temporary):
                    self.emit(node, "resource_destruction", symbol=name, extra=(step,),
                              detail="A worker launched by a resource handler reaches a destructive filesystem operation.")
                    return
                if self.reg.readonly is True or (self.reg.destructive is False and effect != "write"):
                    self.emit(node, "worker_mutation", symbol=name, extra=(step,))
                    return
            if effects and self.reg.readonly is None and self.reg.destructive is None:
                self.emit(node, "unannotated_worker_mutation", symbol=name, extra=(effects[0][1],))
                return
        else:
            self.engine.boundary("external_lib", self.mod.path, "Worker effects outside the resolved Python call graph.")
        self.emit(node, "worker_capability", symbol=name)

    def concatenate(self, first, second):
        ordered_second = second.ref in ORDERED_SEQUENCE_REFS or (
            second.ref == "set" and not second.unknown_length and len(second.items) <= 1
        )
        first_exact = not first.unknown_length and (bool(first.items) or not first.marks)
        second_exact = ordered_second and not second.unknown_length and (bool(second.items) or not second.marks)
        lmin, lmax = length_bounds(first)
        rmin, rmax = length_bounds(second)
        combined_min = lmin + rmin
        combined_max = lmax + rmax if (lmax is not None and rmax is not None) else None
        flens, slens = sequence_lengths(first), sequence_lengths(second)
        sum_lens = tuple(sorted({a + b for a in flens for b in slens})) if (flens and slens) else ()
        possible_lengths = sum_lens if len(sum_lens) <= 4 else ()
        second_lits = [
            *(item.constant for item in second.items if isinstance(item.constant, str)),
            *(item.constant for item in second.prefix_items if isinstance(item.constant, str)),
            *second.tail_constants,
        ]
        if first_exact and second_exact:
            if len(first.items) + len(second.items) > 512:
                self.engine.boundary("budget_exceeded", self.mod.path, "Sequence summary exceeds 512 elements.")
                self.engine.result.status = "partial"
                all_items = first.items + second.items
                tail_consts = tuple(
                    dict.fromkeys(item.constant for item in all_items[16:] if isinstance(item.constant, str))
                )[:16]
                return replace(
                    combine(first, second),
                    ref=first.ref,
                    prefix_items=all_items[:16],
                    unknown_length=True,
                    min_length=max(combined_min, min(16, len(all_items))),
                    max_length=combined_max,
                    possible_lengths=possible_lengths,
                    tail_constants=tail_consts,
                    suffix_marks=combine(*all_items[16:]).marks,
                )
            return replace(combine(first, second), ref=first.ref, items=first.items + second.items)
        if not first_exact:
            first_tail = Value(marks=first.suffix_marks or (first.marks if not first.prefix_items else {}))
            prefix = first.prefix_items if first.ref in ORDERED_SEQUENCE_REFS else ()
            tail_consts = tuple(dict.fromkeys((*first.tail_constants, *second_lits)))[:16]
            return replace(
                combine(first, second),
                ref=first.ref,
                prefix_items=prefix,
                unknown_length=True,
                min_length=max(combined_min, len(prefix)),
                max_length=combined_max,
                possible_lengths=possible_lengths,
                tail_constants=tail_consts,
                suffix_marks=combine(first_tail, second).marks,
            )
        second_prefix = second.prefix_items if ordered_second else ()
        combined_prefix = first.items + second_prefix
        prefix = combined_prefix[:512]
        second_tail = (
            Value(marks=second.suffix_marks or (second.marks if not second.prefix_items else {}))
            if ordered_second
            else second
        )
        tail_consts = tuple(
            dict.fromkeys((
                *(item.constant for item in combined_prefix[512:] if isinstance(item.constant, str)),
                *(second_lits if not ordered_second else second.tail_constants),
            ))
        )[:16]
        return replace(
            combine(first, second),
            ref=first.ref,
            prefix_items=prefix,
            unknown_length=True,
            min_length=max(combined_min, len(prefix)),
            max_length=combined_max,
            possible_lengths=possible_lengths,
            tail_constants=tail_consts,
            suffix_marks=combine(second_tail, *combined_prefix[512:]).marks,
        )

    def bind(self, target, value):
        if isinstance(target, ast.Name):
            rules.check_audit_disable_binding(self, target, value)
            self.env[target.id] = value
        elif isinstance(target, ast.Attribute):
            obj = self.value(target.value)
            rules.check_audit_disable_binding(self, target, value, obj=obj)
            if obj.ref in self.engine.index.classes:
                obj.fields[target.attr] = value
        elif isinstance(target, (ast.List, ast.Tuple)):
            exact = (
                not value.unknown_length
                and value.ref in ORDERED_SEQUENCE_REFS
                and (bool(value.items) or not value.marks)
            )
            known = value.items if exact else (value.prefix_items if value.ref in ORDERED_SEQUENCE_REFS else ())
            tail_fallback = (
                Value(marks=value.suffix_marks)
                if (value.unknown_length or value.prefix_items or value.suffix_marks) and value.ref in ORDERED_SEQUENCE_REFS
                else (Value() if exact else combine(value))
            )
            star = next((idx for idx, child in enumerate(target.elts) if isinstance(child, ast.Starred)), None)
            if star is None:
                for i, child in enumerate(target.elts):
                    self.bind(child, known[i] if i < len(known) else tail_fallback)
            else:
                for i, child in enumerate(target.elts[:star]):
                    self.bind(child, known[i] if i < len(known) else tail_fallback)
                suffix_count = len(target.elts) - star - 1
                if exact and len(value.items) >= len(target.elts) - 1:
                    end = len(value.items) - suffix_count
                    captured = value.items[star:end]
                    starred_val = Value(ref="list", items=captured, marks=combine(*captured).marks)
                    trailing_vals = value.items[end:]
                else:
                    rem_prefix = known[star:]
                    rem_marks = combine(tail_fallback, *rem_prefix).marks
                    starred_val = Value(
                        ref="list",
                        prefix_items=() if suffix_count else rem_prefix,
                        unknown_length=True,
                        marks=rem_marks,
                        suffix_marks=tail_fallback.marks if not suffix_count else rem_marks,
                    )
                    trailing_bound = Value(marks=rem_marks)
                    trailing_vals = (trailing_bound,) * suffix_count
                self.bind(target.elts[star].value, starred_val)
                for child, bound in zip(target.elts[star + 1:], trailing_vals):
                    self.bind(child, bound)
        elif isinstance(target, ast.Subscript):
            key_val = self.value(target.slice)
            rules.check_audit_disable_binding(self, target, value, key_val=key_val)
            if isinstance(target.value, ast.Name):
                key = key_val.constant
                old = self.env.get(target.value.id, Value())
                if isinstance(key, str):
                    fields = {**old.fields, key: value}
                    if rules.is_direct_client_auth_headers(old):
                        merged = combine(old, *fields.values())
                        self.env[target.value.id] = replace(merged, ref=old.ref or "mcp.headers", fields=fields)
                    else:
                        self.env[target.value.id] = replace(combine(*fields.values()), fields=fields)

    def branch_guard(self, test, truth):
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.branch_guard(test.operand, not truth)
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Name):
            rhs = test.comparators[0]
            if not isinstance(rhs, (ast.Name, ast.Tuple, ast.List, ast.Set, ast.Constant)):
                return None
            other = self.value(rhs)
            positive = (isinstance(test.ops[0], ast.In) and truth) or (isinstance(test.ops[0], ast.NotIn) and not truth)
            if positive and other.items and all(isinstance(v.constant, (str, int)) for v in other.items):
                return test.left.id, "allowlisted"
            if truth and isinstance(test.ops[0], ast.Eq) and isinstance(other.constant, (str, int)):
                return test.left.id, "allowlisted"
        if truth and isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and test.func.attr == "is_relative_to":
            if isinstance(test.func.value, ast.Name):
                return test.func.value.id, "contained_path"
        if truth:
            subject = self.shell_guard_subject(test)
            if subject:
                return subject, "shell_safe_arg"
        return None

    def shell_guard_subject(self, test):
        if not isinstance(test, ast.Call) or not isinstance(test.func, ast.Attribute) or test.keywords:
            return None
        if self.resolve(test.func) == "re.fullmatch" and len(test.args) == 2:
            expression, subject = test.args
            if isinstance(literal(expression), str) and safe_word_regex(literal(expression)) and isinstance(subject, ast.Name):
                return subject.id
        predicates = {"isalnum", "isalpha", "isdigit", "isdecimal", "isnumeric"}
        if test.func.attr not in predicates or test.args:
            return None
        subject = test.func.value
        if isinstance(subject, ast.Call) and isinstance(subject.func, ast.Attribute) and subject.func.attr == "replace":
            if len(subject.args) != 2 or subject.keywords:
                return None
            removed, replacement = (literal(arg) for arg in subject.args)
            if not isinstance(removed, str) or not removed or set(removed) - set("-_.:") or replacement != "":
                return None
            subject = subject.func.value
        if isinstance(subject, ast.Call) and len(subject.args) == 1 and not subject.keywords:
            if self.resolve(subject.func) in {"str", "builtins.str"} and isinstance(subject.args[0], ast.Name):
                return subject.args[0].id
        if isinstance(subject, ast.Name) and self.env.get(subject.id, Value()).text_type() == "str":
            return subject.id
        return None

    def apply_guard(self, test, truth):
        guard = self.branch_guard(test, truth)
        if guard and guard[0] in self.env:
            key, kind = guard
            value = self.env[key]
            step = self.step(test, "guard", kind)
            # Containment is path evidence; character and allowlist proofs are distinct.
            self.env[key] = value.through(step) if kind == "contained_path" else value.guarded(kind, step)

    def branch(self, node):
        cond = self.value(node.test)
        initial = self.env
        continuing = []
        for truth, body in ((True, node.body), (False, node.orelse)):
            if isinstance(cond.constant, bool) and cond.constant != truth:
                continue
            self.env = initial.copy()
            self.apply_guard(node.test, truth)
            if self.block(body):
                continuing.append(self.env)
        return self.merge_paths(initial, continuing)

    def merge_paths(self, initial, continuing):
        self.env = initial
        if not continuing:
            return False
        initial.clear()
        initial.update(continuing[0])
        for branch in continuing[1:]:
            seen: dict[tuple[int, int], Value] = {}
            seen_fields: dict[tuple[int, int], dict[str, Value]] = {}
            for key in initial.keys() | branch.keys():
                initial[key] = joined(
                    initial.get(key, ABSENT_VALUE),
                    branch.get(key, ABSENT_VALUE),
                    seen,
                    None,
                    seen_fields,
                )
        return True

    def match(self, node):
        subject = self.value(node.subject)
        initial = self.env
        steps = self.control_steps
        continuing = []
        unmatched = True
        for case in node.cases:
            self.engine.tick()
            feasible, bindings = match_pattern(case.pattern, subject)
            if feasible is False:
                continue
            self.env = initial.copy()
            self.env.update(bindings)
            constants = pattern_constants(case.pattern)
            if constants and isinstance(node.subject, ast.Name):
                literal_guard = self.step(case.pattern, "guard", "match literal")
                refined = subject.guarded("allowlisted", literal_guard)
                if len(constants) == 1:
                    refined = replace(refined, constant=constants[0], string_options=())
                elif refined.constant is None and all(isinstance(value, str) for value in constants):
                    refined = replace(refined, string_options=constants)
                self.env[node.subject.id] = refined
            condition = self.value(case.guard).constant if case.guard else True
            if condition is False:
                continue
            if case.guard and any(isinstance(expr, ast.NamedExpr) for expr in ast.walk(case.guard)):
                self.incomplete("dynamic_dispatch", "Assignment in a match guard may affect later cases.")
            if case.guard:
                self.apply_guard(case.guard, True)
            if feasible is None or condition is not True:
                step = replace(self.step(case.pattern, "guard", "possible match"), edge_kind="possible")
                self.control_steps = (*steps, step)
            if self.block(case.body):
                continuing.append(self.env)
            self.control_steps = steps
            if feasible is True and condition is True:
                unmatched = False
                break
        if unmatched:
            continuing.append(initial.copy())
        return self.merge_paths(initial, continuing)

    def unsupported_statement(self, node):
        label = type(node).__name__
        self.incomplete("dynamic_dispatch", f"Unsupported Python statement {label} at line {node.lineno}.")
        diagnostic = {"code": "UNSUPPORTED_PYTHON_STATEMENT", "path": self.mod.path,
                      "line": node.lineno, "statement": label}
        if diagnostic not in self.engine.result.diagnostics:
            self.engine.result.diagnostics.append(diagnostic)

    def loop(self, node):
        initial = self.env
        condition = self.value(node.test).constant if isinstance(node, ast.While) else None
        infinite_condition = isinstance(node, ast.While) and literal(node.test) is True
        before = initial.copy()
        control = LoopPaths()
        normal = [before.copy()]
        if condition is True:
            normal.clear()
        if condition is not False:
            self.env = before.copy()
            if not isinstance(node, ast.While):
                iterable = self.value(node.iter)
                element = iterable.items[0] if iterable.items else iterable
                for alternative in iterable.items[1:]:
                    element = joined(element, alternative)
                self.bind(node.target, element)
            self.loops.append(control)
            try:
                continued = self.block(node.body)
            finally:
                self.loops.pop()
            if not infinite_condition:
                if continued:
                    normal.append(self.env)
                normal.extend(control.continues)
        if normal:
            self.merge_paths(before.copy(), normal)
            if self.block(node.orelse):
                control.breaks.append(self.env)
        return self.merge_paths(initial, control.breaks)

    def delete(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.env.pop(target.id, None)
                continue
            if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                mapping = self.value(target.value)
                key = self.value(target.slice).constant
                if mapping.ref == "dict":
                    if isinstance(key, str):
                        fields = {name: value for name, value in mapping.fields.items() if name != key}
                        self.env[target.value.id] = replace(mapping, fields=fields)
                    continue
            self.unsupported_statement(node)

    def _inspect_class_audit_controls(self, cls_node: ast.ClassDef) -> None:
        """Inspect class-body assignments and logging.disable calls without polluting outer env."""
        cls_frame = Frame(
            self.engine,
            self.mod,
            self.env.copy(),
            reg=self.reg,
            calls=self.calls,
            stack=self.stack,
            worker_effects=self.worker_effects,
            control_steps=self.control_steps,
            bootstrap=self.bootstrap,
        )

        def walk_body(stmts: list[ast.stmt]) -> None:
            for stmt in stmts:
                self.engine.tick()
                if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    aliases = {}
                    self.mod.add_import(stmt, aliases)
                    cls_frame.env.update({k: Value(ref=v) for k, v in aliases.items()})
                elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    if stmt.value is None:
                        continue
                    val = cls_frame.value(stmt.value)
                    for target in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]):
                        cls_frame.bind(target, val)
                elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    if cls_frame.resolve(stmt.value.func) == "logging.disable":
                        cls_frame.value(stmt.value)
                elif isinstance(stmt, ast.If):
                    cond = cls_frame.value(stmt.test)
                    is_type_checking = cls_frame.resolve(stmt.test) == "typing.TYPE_CHECKING"
                    if not is_type_checking and cond.constant is not False:
                        walk_body(stmt.body)
                    if cond.constant is not True:
                        walk_body(stmt.orelse)
                elif isinstance(stmt, ast.ClassDef):
                    cls_frame._inspect_class_audit_controls(stmt)

        walk_body(cls_node.body)

    def block(self, nodes):
        try:
            return self._block(nodes)
        except DeferredCall:
            self.deferred = True
            return False

    def _block(self, nodes):
        for node in nodes:
            self.engine.tick()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and self.calls:
                chain = tuple((s.span.path, s.span.start_line, s.span.start_col) for s in self.calls)
                self.engine.closures[(self.mod.name, node.lineno, chain)] = self.env
                self.env[node.name] = Value(ref=f"{self.mod.name}.@{node.lineno}.{node.name}")
                continue
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if isinstance(node, ast.ClassDef):
                self._inspect_class_audit_controls(node)
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                aliases = {}
                self.mod.add_import(node, aliases)
                self.env.update({k: Value(ref=v) for k, v in aliases.items()})
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                v = self.value(node.value)
                for target in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                    self.bind(target, v)
            elif isinstance(node, ast.AugAssign):
                self.bind(node.target, combine(self.value(node.target), self.value(node.value)))
            elif isinstance(node, ast.Expr):
                self.value(node.value)
            elif isinstance(node, ast.Return):
                returned = self.value(node.value)
                if self.reg and len(self.stack) == 1 and "secret" in returned.marks:
                    self.emit(node, "local_disclosure", returned.marks["secret"], symbol="handler response")
                self.returns.append(returned)
                return False
            elif isinstance(node, ast.Raise):
                return False
            elif isinstance(node, ast.If):
                if not self.branch(node):
                    return False
            elif isinstance(node, ast.Match):
                if not self.match(node):
                    return False
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    v = self.value(item.context_expr)
                    if item.optional_vars:
                        entered = (
                            Value(temporary_path=True)
                            if v.ref == "tempfile.TemporaryDirectory"
                            else v
                        )
                        self.bind(item.optional_vars, entered)
                if not self.block(node.body):
                    return False
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                if not self.loop(node):
                    return False
            elif isinstance(node, (ast.Break, ast.Continue)) and self.loops:
                control = self.loops[-1]
                paths = control.breaks if isinstance(node, ast.Break) else control.continues
                paths.append(self.env.copy())
                return False
            elif isinstance(node, ast.Try):
                before = self.env.copy()
                self.block(node.body)
                self.block(node.orelse)
                after = self.env.copy()
                for handler in node.handlers:
                    self.env = before.copy()
                    self.block(handler.body)
                    for key, val in self.env.items():
                        after[key] = joined(after.get(key, Value()), val)
                self.env.update(after)
                self.block(node.finalbody)
            elif isinstance(node, ast.Assert):
                self.value(node.test)
                self.value(node.msg)
            elif isinstance(node, ast.Delete):
                self.delete(node)
            elif isinstance(node, ast.Pass) or isinstance(node, ast.Global) and not self.stack:
                continue
            else:
                self.unsupported_statement(node)
        return True

    def resolve(self, node):
        path = dotted(node)
        head, sep, tail = path.partition(".")
        if head in self.env:
            name = self.env[head].ref
            return name + sep + tail if name else ""
        qualified = self.mod.qualify(path)
        if head in self.mod.definitions or f"{self.mod.name}.{head}" in self.engine.index.classes:
            qualified = f"{self.mod.name}.{path}"
        return qualified

    def summary_context(self, module, fn, args, kw):
        key = module.name, fn.lineno
        if key not in self.engine.summary_safe_functions:
            self.engine.summary_safe_functions[key] = all(
                not isinstance(node, (ast.Global, ast.Nonlocal, ast.Yield, ast.YieldFrom, ast.Delete))
                and not (isinstance(node, (ast.Subscript, ast.Attribute)) and isinstance(node.ctx, ast.Store))
                and not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                         and node.func.attr in {"append", "extend", "update", "add", "clear", "pop", "remove"})
                for node in ast.walk(fn)
            )
        if key in self.engine.index.method_owners or not self.engine.summary_safe_functions[key]:
            return None
        if any(v.fields or v.items or v.prefix_items or v.unknown_length or v.suffix_marks or v.choices or v.bound_to
               or v.ref in self.engine.index.classes for v in (*args, *kw.values())):
            return None
        worker = self.worker_effects is not None
        sys_argv = self.env.get("sys.argv", Value())
        if worker and (len(sys_argv.items) > 32 or len(sys_argv.prefix_items) > 32):
            return None
        return (key, tuple(map(value_key, args)), tuple((k, value_key(v)) for k, v in sorted(kw.items())),
                worker, value_key(sys_argv) if worker else ())

    def invoke(self, node, module, fn, args, kw, *, possible=False):
        key = module.name, fn.lineno
        context = self.summary_context(module, fn, args, kw)
        if len(self.stack) >= 24 or (context is None and key in self.stack):
            self.incomplete("budget_exceeded", "First-party call exceeds its bounded summary context.")
            return Value()
        solver = self.engine.summary_solver
        cyclic = solver is not None and context in solver.active
        step = replace(self.step(node, "call", fn.name), edge_kind="possible" if possible or cyclic else "definite")
        if context is None:
            result = self.evaluate_function(module, fn, args, kw, step)
            if result is None:
                raise DeferredCall
            return result.through(step)
        if solver is not None:
            return solver.evaluate(context, lambda: self.evaluate_function(module, fn, args, kw, step),
                                   self.worker_effects).through(step)
        solver = SummarySolver(self.engine.tick)
        self.engine.summary_solver = solver
        try:
            result = solver.solve(lambda: solver.evaluate(
                context, lambda: self.evaluate_function(module, fn, args, kw, step), self.worker_effects
            ))
        except SummaryBudgetReached:
            self.incomplete("budget_exceeded", "Recursive call summaries did not converge within the analysis budget.")
            return Value()
        finally:
            self.engine.summary_solver = None
        return result.through(step)

    def evaluate_function(self, module, fn, args, kw, step):
        key = module.name, fn.lineno
        env = self.engine.module_env(module.name).copy()
        if self.worker_effects is not None:
            if "sys.argv" in self.env:
                env["sys.argv"] = self.env["sys.argv"]
        if (self.worker_effects is not None or self.bootstrap == "setup.py") and module is self.mod and "__name__" in self.env:
            env["__name__"] = self.env["__name__"]
        params = [*fn.args.posonlyargs, *fn.args.args]
        env.update({p.arg: Value() for p in [*params, *fn.args.kwonlyargs]})
        defaults = [*zip(reversed(params), reversed(fn.args.defaults)), *zip(fn.args.kwonlyargs, fn.args.kw_defaults)]
        for param, default in defaults:
            if isinstance(default, ast.Constant):
                env[param.arg] = Value(constant=default.value, is_none=default.value is None)
        env.update({p.arg: a.through(step) for p, a in zip(params, args)})
        env.update({k: v.through(step) for k, v in kw.items() if k is not None})
        if fn.args.vararg:
            rest = tuple(args[len(params):])
            env[fn.args.vararg.arg] = replace(combine(*rest), ref="tuple", items=rest)
        frame = Frame(self.engine, module, env, reg=self.reg, stack=(*self.stack, key),
                      calls=(*self.calls, step), worker_effects=self.worker_effects,
                      control_steps=self.control_steps, bootstrap=self.bootstrap)
        if key in self.engine.index.method_owners and args:
            frame.method_self = args[0]
        if frame.block(fn.body):
            frame.returns.append(Value())
        if not frame.returns:
            return None if frame.deferred else Value()
        ret = frame.returns[0]
        for other in frame.returns[1:]:
            ret = joined(ret, other)
        return ret

    def first_party_call(self, node, callee, args, kw, *, possible=False):
        index = self.engine.index
        name = callee.ref
        if name == "super":
            anchor = index.method_owners.get(self.stack[-1]) if self.stack else None
            receiver = self.method_self
            if len(args) == 2:
                anchor, receiver = args[0].ref, args[1]
            if anchor and receiver:
                return Value(ref=receiver.ref, super_after=anchor, bound_to=receiver)
            return Value()
        if name in index.classes:
            instance = Value(ref=name)
            initializer = index.method(name, "__init__")
            if initializer:
                self.invoke(node, *initializer, [instance, *args], kw, possible=possible)
            else:
                annotations = []
                for _, cls in reversed(list(index.class_lineage(name))):
                    annotations.extend(s.target.id for s in cls.body if isinstance(s, ast.AnnAssign)
                                       and isinstance(s.target, ast.Name))
                instance.fields.update(zip(annotations, args))
                instance.fields.update(kw)
            instance.marks = combine(*instance.fields.values()).marks
            if self.reg is None and self.worker_effects is None:
                bucket = self.engine.class_instances.setdefault(name, [])
                if len(bucket) < 8:
                    bucket.append(deepcopy(instance))
            return instance
        if name in index.functions:
            return self.invoke(node, *index.functions[name], args, kw, possible=possible)
        if callee.bound_to:
            receiver = callee.bound_to
            method = index.method(receiver.ref, name.rpartition(".")[2], after=receiver.super_after)
            if method:
                decorators = {dotted(d).split(".")[-1] for d in method[1].decorator_list}
                bound = [] if "staticmethod" in decorators else [receiver.bound_to if receiver.super_after else receiver]
                return self.invoke(node, *method, [*bound, *args], kw, possible=possible)
        return None

    def _collect_mutable_values(self, roots) -> tuple[dict[int, Value], dict[int, dict[str, Value]], dict[int, Value]]:
        tracked: dict[int, Value] = {}
        tracked_fields: dict[int, dict[str, Value]] = {}
        all_vals: dict[int, Value] = {}
        parents: dict[int, set[int]] = {}
        stack = [root for root in roots if isinstance(root, Value)]
        while stack:
            val = stack.pop()
            if val is ABSENT_VALUE:
                continue
            vid = id(val)
            if vid in all_vals:
                continue
            all_vals[vid] = val
            if val.ref in self.engine.index.classes or val.fields:
                tracked[vid] = val
                tracked_fields[id(val.fields)] = val.fields
            children = (
                *val.fields.values(),
                *val.items,
                *val.prefix_items,
                *(part for part in val.shell_parts if isinstance(part, Value)),
                *([val.bound_to] if val.bound_to is not None else []),
                *val.choices,
            )
            for child in children:
                if child is ABSENT_VALUE:
                    continue
                parents.setdefault(id(child), set()).add(vid)
                stack.append(child)
        mutable = set(tracked)
        work = list(tracked)
        while work:
            cur = work.pop()
            for pid in parents.get(cur, ()):
                if pid not in mutable:
                    mutable.add(pid)
                    work.append(pid)
        immutable_memo = {vid: val for vid, val in all_vals.items() if vid not in mutable}
        return tracked, tracked_fields, immutable_memo

    def _expand_call_args(self, arg_nodes) -> tuple[list[list[Value]], bool]:
        variants: list[list[Value]] = [[]]
        capped = False
        max_call_args = max(64, len(arg_nodes) + 16)
        for arg in arg_nodes:
            value = self.value(arg)
            if not isinstance(arg, ast.Starred):
                for variant in variants:
                    variant.append(value)
                continue
            if isinstance(value.constant, str):
                chars = [Value(constant=ch, marks=value.marks) for ch in value.constant[:_MAX_STARRED_EXTRA]]
                if len(value.constant) > _MAX_STARRED_EXTRA:
                    capped = True
                for variant in variants:
                    remaining = max(0, max_call_args - len(variant))
                    if len(chars) > remaining:
                        capped = True
                    variant.extend(chars[:remaining])
                continue
            can_expand = not value.unknown_length and (
                (value.ref in ORDERED_SEQUENCE_REFS and (bool(value.items) or not value.marks))
                or (value.ref == "set" and len(value.items) <= 1 and not value.marks)
            )
            if can_expand:
                for variant in variants:
                    remaining = max(0, max_call_args - len(variant))
                    if len(value.items) > remaining:
                        capped = True
                    variant.extend(value.items[:remaining])
                continue
            if not value.unknown_length and value.ref == "set" and len(value.items) > 1:
                el = value.items[0]
                for item in value.items[1:]:
                    el = joined(el, item)
                vmin, vmax = length_bounds(value)
                if vmax is not None and vmin == vmax:
                    repeat = min(vmax, 16)
                    if vmax > 16:
                        capped = True
                    for variant in variants:
                        remaining = max(0, max_call_args - len(variant))
                        if repeat > remaining:
                            capped = True
                        variant.extend([el] * min(repeat, remaining))
                    continue
                if len(value.items) > 3:
                    capped = True
                counts = tuple(range(vmin, min(len(value.items), 3) + 1))
                expanded = []
                for variant in variants:
                    remaining = max(0, max_call_args - len(variant))
                    for count in counts:
                        if count > remaining:
                            capped = True
                        expanded.append([*variant, *([el] * min(count, remaining))])
                if len(expanded) > 4:
                    capped = True
                    variants = [expanded[0], *expanded[1:-1][:2], expanded[-1]][:4]
                else:
                    variants = expanded
                continue
            prefix = value.prefix_items if value.ref in ORDERED_SEQUENCE_REFS else ()
            if value.ref in ORDERED_SEQUENCE_REFS and (value.unknown_length or value.prefix_items or value.suffix_marks):
                tail = Value(marks=value.suffix_marks, tail_constants=value.tail_constants)
            else:
                tail = combine(value)
                if value.tail_constants:
                    tail = replace(tail, tail_constants=value.tail_constants)
            p = len(prefix)
            lens = sequence_lengths(value)
            if lens:
                if any(length - p > _MAX_STARRED_EXTRA for length in lens):
                    capped = True
                extra_counts = tuple(
                    dict.fromkeys(max(0, min(length - p, _MAX_STARRED_EXTRA)) for length in lens)
                )
            else:
                vmin, vmax = length_bounds(value)
                raw_lo = max(0, vmin - p)
                if raw_lo > _MAX_STARRED_EXTRA:
                    capped = True
                lo = min(raw_lo, _MAX_STARRED_EXTRA)
                if vmax is not None:
                    raw_hi = max(raw_lo, vmax - p)
                    if raw_hi > _MAX_STARRED_EXTRA:
                        capped = True
                    hi = min(raw_hi, _MAX_STARRED_EXTRA)
                    if hi - lo > 2:
                        capped = True
                        extra_counts = (lo, lo + 1, hi)
                    else:
                        extra_counts = tuple(range(lo, hi + 1))
                else:
                    capped = True
                    extra_counts = tuple(dict.fromkeys(min(lo + step, _MAX_STARRED_EXTRA) for step in (0, 1, 2)))
            expanded = []
            for variant in variants:
                base_remaining = max(0, max_call_args - len(variant))
                kept_prefix = prefix[:base_remaining]
                if len(prefix) > base_remaining:
                    capped = True
                tail_remaining = max(0, base_remaining - len(kept_prefix))
                for count in extra_counts:
                    if count > tail_remaining:
                        capped = True
                    expanded.append([*variant, *kept_prefix, *([tail] * min(count, tail_remaining))])
            if len(expanded) > 4:
                capped = True
                variants = [expanded[0], *expanded[1:-1][:2], expanded[-1]][:4]
            else:
                variants = expanded
        if capped:
            self.incomplete("budget_exceeded", "Starred call argument combinations exceed the bounded call variants.")
        return variants, capped

    def _invoke_call(self, node, name, recv, callee, args, kw, *, possible=False, uncertain_args=False) -> Value:
        if callee.unresolved_callable:
            self.incomplete("dynamic_dispatch", "Indirect callable could not be resolved exhaustively.")
        if callee.choices:
            returns = []
            for choice in callee.choices:
                resolved = self.first_party_call(node, choice, args, kw, possible=True)
                if resolved is not None:
                    returns.append(resolved)
            if len(returns) < len(callee.choices):
                self.incomplete("dynamic_dispatch", "Some first-party dispatch targets could not be summarized.")
            if returns:
                result = returns[0]
                for alternative in returns[1:]:
                    result = joined(result, alternative)
                return result
        if (not callee.unresolved_callable and not name and isinstance(node.func, ast.Name)
                and node.func.id in self.env and self.reg):
            self.incomplete("dynamic_dispatch", "Indirect callable could not be resolved.")
        if name in {"anyio.run", "trio.run"} and args:
            runner_res = self.first_party_call(node, args[0], args[1:], {}, possible=possible)
            if runner_res is not None:
                return runner_res
        resolved = self.first_party_call(node, callee, args, kw, possible=possible)
        if resolved is not None:
            return resolved
        owner = callee.bound_to
        if owner and owner.ref in self.engine.index.classes:
            if self.engine.index.has_external_base(owner.ref):
                self.engine.boundary("external_lib", self.mod.path, "Inherited method belongs to an external base class.")
            else:
                self.incomplete("dynamic_dispatch", "Unresolved first-party method.")
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            owner_name = node.func.value.id
            if node.func.attr == "update" and owner_name in self.env and (recv.ref in {"dict", "mcp.headers"} or recv.fields):
                fields = dict(recv.fields)
                if args:
                    fields.update(args[0].fields)
                fields.update({k: v for k, v in kw.items() if k})
                merged = combine(*fields.values())
                extra_headers = [v for v in (recv, *args[:1]) if rules.is_direct_client_auth_headers(v)]
                if extra_headers:
                    merged = combine(merged, *extra_headers)
                self.env[owner_name] = replace(merged, ref="mcp.headers" if extra_headers else "dict", fields=fields)
                return Value()
            if recv.ref == "list" and args and node.func.attr in {"append", "extend"}:
                other = args[0]
                if node.func.attr == "append":
                    other = Value(ref="list", items=(other,), marks=other.marks)
                self.env[owner_name] = self.concatenate(recv, other)
                return Value()
        return rules.call(self, node, name, recv, args, kw, uncertain_args=uncertain_args)

    def value(self, node) -> Value:
        self.engine.tick()
        if node is None:
            return Value()
        if isinstance(node, ast.Constant):
            return Value(constant=node.value, is_none=node.value is None)
        if isinstance(node, ast.Name):
            val = self.env.get(node.id)
            if val is None:
                return Value(ref=self.resolve(node))
            if val.ref and val.ref != node.id and val.ref in self.env:
                return self.env[val.ref]
            base, _, member = val.ref.rpartition(".")
            return self.engine.module_env(base).get(member, val) if base else val
        if isinstance(node, ast.Attribute):
            recv = self.value(node.value)
            if node.attr in recv.fields and recv.ref in self.engine.index.classes:
                return recv.fields[node.attr]
            if node.attr == "headers" and rules.is_client_request_value(recv, node.value, self.engine.index):
                return Value(ref="mcp.headers", marks=recv.marks).mark(
                    "client_auth_headers", self.step(node, "source", "client HTTP headers")
                )
            if node.attr == "request" and (
                recv.ref.endswith(".request_context")
                or dotted(node.value) == "request_context"
                or dotted(node.value).endswith(".request_context")
            ):
                return Value(ref="mcp.request", marks=recv.marks)
            if recv.ref == "tempfile.NamedTemporaryFile" and node.attr == "name":
                return Value(temporary_path=True)
            if node.attr == "parents" and recv.ref == "pathlib.Path" and isinstance(recv.constant, str):
                parents = tuple(Value(ref="pathlib.Path", constant=str(p)) for p in PurePosixPath(recv.constant).parents)
                return Value(ref="tuple", items=parents, marks=recv.marks)
            if node.attr == "parent" and recv.ref == "pathlib.Path":
                parent = posixpath.dirname(recv.constant) if isinstance(recv.constant, str) else None
                return replace(recv, constant=parent, self_created=False)
            ref = (recv.ref + "." + node.attr) if recv.ref else self.resolve(node)
            if recv.ref in self.engine.index.classes:
                return Value(ref=ref, bound_to=recv, marks=recv.marks)
            if ref in self.env:
                return self.env[ref]
            if ref == "os.environ":
                return replace(rules.env_value(self, node, None), ref=ref)
            module, _, key = ref.rpartition(".")
            namespace = self.engine.module_env(module)
            if key in namespace:
                return namespace[key]
            return Value(ref=ref, marks=recv.marks)
        if isinstance(node, ast.Call):
            recv = self.value(node.func.value) if isinstance(node.func, ast.Attribute) else Value()
            if isinstance(node.func, ast.Attribute):
                name = recv.ref + "." + node.func.attr if recv.ref else self.resolve(node.func)
                callee = Value(ref=name, bound_to=recv)
            else:
                callee = self.value(node.func)
                if isinstance(node.func, ast.Subscript) and dotted(node.func.value):
                    base = node.func.value
                    ref = self.value(base).ref
                    is_builtin = ref.startswith("builtins.") or (
                        isinstance(base, ast.Name) and ref == base.id and base.id not in self.env
                    )
                    if is_builtin and (container := ref.removeprefix("builtins.")) in rules.GENERIC_CONTAINERS:
                        callee = Value(ref=container)
                name = callee.ref
            arg_variants, call_capped = self._expand_call_args(node.args)
            kw = {}
            for keyword in node.keywords:
                value = self.value(keyword.value)
                if keyword.arg is None:
                    kw.update(value.fields)
                else:
                    kw[keyword.arg] = value
            uncertain_args = call_capped
            if len(arg_variants) == 1:
                return self._invoke_call(
                    node, name, recv, callee, arg_variants[0], kw, uncertain_args=uncertain_args
                )
            initial = self.env
            orig_self = self.method_self
            using_handler_globals = self.engine.handler_globals is not None
            orig_globals = self.engine.handler_globals if using_handler_globals else self.engine.globals
            tracked, tracked_fields, immutable_memo = self._collect_mutable_values([
                *initial.values(),
                recv,
                callee,
                *kw.values(),
                *(val for args_list in arg_variants for val in args_list),
                *([orig_self] if orig_self is not None else []),
                *(v for env_map in orig_globals.values() for v in env_map.values()),
            ])
            returns: list[Value] = []
            paths: list[dict[str, Value]] = []
            global_variants: list[dict[str, dict[str, Value]]] = []
            memos: list[dict[int, object]] = []
            for call_args in arg_variants:
                memo: dict[int, object] = dict(immutable_memo)
                try:
                    self.env = deepcopy(initial, memo)
                    variant_recv = deepcopy(recv, memo)
                    variant_callee = deepcopy(callee, memo)
                    variant_args = deepcopy(call_args, memo)
                    variant_kw = deepcopy(kw, memo)
                    if orig_self is not None:
                        self.method_self = deepcopy(orig_self, memo)
                    variant_globals = deepcopy(orig_globals, memo)
                    if using_handler_globals:
                        self.engine.handler_globals = variant_globals
                    else:
                        self.engine.globals = variant_globals
                except RecursionError:
                    self.env = initial
                    self.method_self = orig_self
                    if using_handler_globals:
                        self.engine.handler_globals = orig_globals
                    else:
                        self.engine.globals = orig_globals
                    self.incomplete("budget_exceeded", "Starred call state exceeded recursion copy budget.")
                    return self._invoke_call(
                        node, name, recv, callee, arg_variants[0], kw, possible=True, uncertain_args=True
                    )
                try:
                    returns.append(
                        self._invoke_call(
                            node, name, variant_recv, variant_callee, variant_args, variant_kw,
                            possible=True, uncertain_args=call_capped,
                        )
                    )
                except DeferredCall:
                    self.deferred = True
                    continue
                finally:
                    if using_handler_globals:
                        self.engine.handler_globals = orig_globals
                    else:
                        self.engine.globals = orig_globals
                paths.append(self.env)
                global_variants.append(variant_globals)
                memos.append(memo)
            self.method_self = orig_self
            if not paths:
                self.env = initial
                raise DeferredCall
            merged_env = dict(paths[0])
            merged_globals = {mod: dict(env_map) for mod, env_map in global_variants[0].items()}
            merged_ret = returns[0]
            cur_map = {oid: memos[0][oid] for oid in tracked if oid in memos[0]}
            cur_fields = {fid: memos[0][fid] for fid in tracked_fields if fid in memos[0]}
            if len(paths) == 1:
                seen: dict[tuple[int, int], Value] = {}
                seen_fields: dict[tuple[int, int], dict[str, Value]] = {}
                reuse = {(id(cur_map[oid]), id(cur_map[oid])): orig for oid, orig in tracked.items() if oid in cur_map}
                reuse_fields = {
                    (id(cur_fields[fid]), id(cur_fields[fid])): orig_f
                    for fid, orig_f in tracked_fields.items()
                    if fid in cur_fields
                }
                next_env = {k: joined(val, val, seen, reuse, seen_fields, reuse_fields) for k, val in merged_env.items()}
                next_globals = {
                    mod: {k: joined(val, val, seen, reuse, seen_fields, reuse_fields) for k, val in env_map.items()}
                    for mod, env_map in merged_globals.items()
                }
                merged_ret = joined(merged_ret, merged_ret, seen, reuse, seen_fields, reuse_fields)
                for val in cur_map.values():
                    joined(val, val, seen, reuse, seen_fields, reuse_fields)
                for fid, fdict in cur_fields.items():
                    fpair = (id(fdict), id(fdict))
                    if fpair not in seen_fields:
                        orig_f = tracked_fields[fid]
                        merged_f = {
                            k: joined(v, v, seen, reuse, seen_fields, reuse_fields)
                            for k, v in fdict.items()
                        }
                        orig_f.clear()
                        orig_f.update(merged_f)
                        seen_fields[fpair] = orig_f
                initial.clear()
                initial.update(next_env)
                orig_globals.clear()
                orig_globals.update(next_globals)
                self.env = initial
                return merged_ret
            for idx in range(1, len(paths)):
                is_last = idx == len(paths) - 1
                seen = {}
                seen_fields = {}
                reuse = (
                    {
                        (id(cur_map[oid]), id(memos[idx][oid])): tracked[oid]
                        for oid in cur_map
                        if oid in memos[idx]
                    }
                    if is_last
                    else None
                )
                reuse_fields = (
                    {
                        (id(cur_fields[fid]), id(memos[idx][fid])): tracked_fields[fid]
                        for fid in cur_fields
                        if fid in memos[idx]
                    }
                    if is_last
                    else None
                )
                next_env = {
                    k: joined(merged_env.get(k, ABSENT_VALUE), paths[idx].get(k, ABSENT_VALUE), seen, reuse, seen_fields, reuse_fields)
                    for k in merged_env.keys() | paths[idx].keys()
                }
                next_globals = {}
                for mod in merged_globals.keys() | global_variants[idx].keys():
                    lg = merged_globals.get(mod, {})
                    rg = global_variants[idx].get(mod, {})
                    next_globals[mod] = {
                        k: joined(lg.get(k, ABSENT_VALUE), rg.get(k, ABSENT_VALUE), seen, reuse, seen_fields, reuse_fields)
                        for k in lg.keys() | rg.keys()
                    }
                merged_ret = joined(merged_ret, returns[idx], seen, reuse, seen_fields, reuse_fields)
                cur_map = {
                    oid: joined(cur_map[oid], memos[idx][oid], seen, reuse, seen_fields, reuse_fields)
                    for oid in cur_map
                    if oid in memos[idx]
                }
                next_fields: dict[int, dict[str, Value]] = {}
                for fid in cur_fields:
                    if fid not in memos[idx]:
                        continue
                    lf = cur_fields[fid]
                    rf = memos[idx][fid]
                    fpair = (id(lf), id(rf))
                    if fpair in seen_fields:
                        next_fields[fid] = seen_fields[fpair]
                    else:
                        target_f = tracked_fields[fid] if is_last else {}
                        seen_fields[fpair] = target_f
                        merged_f = {
                            k: joined(lf.get(k, ABSENT_VALUE), rf.get(k, ABSENT_VALUE), seen, reuse, seen_fields, reuse_fields)
                            for k in lf.keys() | rf.keys()
                        }
                        if is_last:
                            target_f.clear()
                        target_f.update(merged_f)
                        next_fields[fid] = target_f
                cur_fields = next_fields
                merged_env = next_env
                merged_globals = next_globals
            initial.clear()
            initial.update(merged_env)
            orig_globals.clear()
            orig_globals.update(merged_globals)
            self.env = initial
            return merged_ret
        if isinstance(node, (ast.List, ast.Set, ast.Tuple)):
            ref = type(node).__name__.lower()
            ordered = ref in {"list", "tuple"}
            elts = [self.value(e) for e in node.elts]
            items: list[Value] = []
            prefix: list[Value] = []
            tail_sources: list[Value] = []
            exact = True
            prefix_open = ordered
            overflow = False
            min_len = 0
            max_len: int | None = 0
            exact_lengths: tuple[int, ...] = (0,) if ordered else ()
            for elt_node, elt in zip(node.elts, elts):
                if isinstance(elt_node, ast.Starred):
                    if isinstance(elt.constant, str):
                        str_len = len(elt.constant)
                        min_len += str_len
                        if max_len is not None:
                            max_len += str_len
                        if exact_lengths:
                            exact_lengths = tuple(x + str_len for x in exact_lengths)
                        chars = tuple(Value(constant=ch, marks=elt.marks) for ch in elt.constant[:513])
                        if exact and len(items) + str_len > 512:
                            overflow = True
                            exact = False
                            tail_sources.extend(items[16:])
                            if prefix_open:
                                overflow_start = max(0, 16 - len(prefix))
                                prefix.extend(chars[:overflow_start])
                                tail_sources.extend(chars[overflow_start:])
                                if str_len > 513:
                                    tail_sources.append(elt)
                                prefix_open = False
                            else:
                                tail_sources.append(elt)
                        elif exact:
                            items.extend(chars)
                            if prefix_open:
                                prefix.extend(chars[: max(0, 512 - len(prefix))])
                        else:
                            tail_sources.append(elt)
                        continue
                    emin, emax = length_bounds(elt)
                    min_len += emin
                    max_len = (max_len + emax) if (max_len is not None and emax is not None) else None
                    if exact_lengths:
                        elens = sequence_lengths(elt)
                        if elens:
                            merged_lengths = tuple(sorted({x + y for x in exact_lengths for y in elens}))
                            exact_lengths = merged_lengths if len(merged_lengths) <= 4 else ()
                        else:
                            exact_lengths = ()
                    can_expand = not elt.unknown_length and (
                        (elt.ref in ORDERED_SEQUENCE_REFS and (bool(elt.items) or not elt.marks))
                        or (elt.ref == "set" and (not ordered or len(elt.items) <= 1) and not elt.marks)
                    )
                    if can_expand:
                        if exact and len(items) + len(elt.items) > 512:
                            overflow = True
                            exact = False
                            tail_sources.extend(items[16:])
                            if prefix_open:
                                overflow_start = max(0, 16 - len(prefix))
                                prefix.extend(elt.items[:overflow_start])
                                tail_sources.extend(elt.items[overflow_start:])
                                prefix_open = False
                            else:
                                tail_sources.extend(elt.items)
                        elif exact:
                            items.extend(elt.items)
                            if prefix_open:
                                prefix.extend(elt.items[: max(0, 512 - len(prefix))])
                        else:
                            tail_sources.append(elt)
                    else:
                        if exact:
                            exact = False
                        if prefix_open:
                            if elt.ref in ORDERED_SEQUENCE_REFS:
                                elt_prefix = elt.prefix_items if elt.unknown_length else elt.items
                                avail = max(0, 512 - len(prefix))
                                prefix.extend(elt_prefix[:avail])
                                tail_sources.extend(elt_prefix[avail:])
                                tail_sources.append(
                                    Value(
                                        marks=elt.suffix_marks or (elt.marks if not elt_prefix else {}),
                                        tail_constants=elt.tail_constants,
                                    )
                                )
                            else:
                                tail_sources.append(elt)
                            prefix_open = False
                        else:
                            tail_sources.append(elt)
                else:
                    min_len += 1
                    if max_len is not None:
                        max_len += 1
                    if exact_lengths:
                        exact_lengths = tuple(x + 1 for x in exact_lengths)
                    if exact and len(items) + 1 > 512:
                        overflow = True
                        exact = False
                        prefix_open = False
                        tail_sources.extend(items[16:])
                        tail_sources.append(elt)
                    elif exact:
                        items.append(elt)
                        if prefix_open and len(prefix) < 512:
                            prefix.append(elt)
                    else:
                        tail_sources.append(elt)
            if overflow or not exact:
                tail_consts = tuple(
                    dict.fromkeys(
                        lit
                        for item in (tail_sources if ordered else elts)
                        for lit in (
                            *item.tail_constants,
                            *([item.constant] if isinstance(item.constant, str) else ()),
                        )
                    )
                )[:16]
            if overflow:
                self.engine.boundary("budget_exceeded", self.mod.path, "Sequence summary exceeds 512 elements.")
                self.engine.result.status = "partial"
                out_prefix = tuple(prefix[:16]) if ordered else ()
                out_min = max(len(out_prefix), min_len if ordered else (1 if min_len > 0 else 0))
                return replace(
                    combine(*elts),
                    ref=ref,
                    prefix_items=out_prefix,
                    unknown_length=True,
                    min_length=out_min,
                    max_length=max_len,
                    possible_lengths=exact_lengths if ordered else (),
                    tail_constants=tail_consts,
                    suffix_marks=combine(*tail_sources).marks if ordered else combine(*elts).marks,
                )
            if not exact:
                out_prefix = tuple(prefix[:512]) if ordered else ()
                out_min = max(len(out_prefix), min_len if ordered else (1 if min_len > 0 else 0))
                return replace(
                    combine(*elts),
                    ref=ref,
                    prefix_items=out_prefix,
                    unknown_length=True,
                    min_length=out_min,
                    max_length=max_len,
                    possible_lengths=exact_lengths if ordered else (),
                    tail_constants=tail_consts,
                    suffix_marks=combine(*tail_sources).marks if ordered else combine(*elts).marks,
                )
            return replace(combine(*elts), ref=ref, items=tuple(items))
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            outer = self.env
            self.env = outer.copy()
            try:
                for clause in node.generators:
                    sequence = self.value(clause.iter)
                    self.bind(clause.target, combine(*sequence.items) if sequence.items else sequence)
                    for condition in clause.ifs:
                        self.value(condition)
                if isinstance(node, ast.DictComp):
                    return replace(combine(self.value(node.key), self.value(node.value)), ref="dict")
                return self.value(node.elt)
            finally:
                self.env = outer
        if isinstance(node, ast.Dict):
            fields = {}
            values = []
            unpacked_headers = False
            for k, v in zip(node.keys, node.values):
                val = self.value(v)
                values.append(val)
                if k is None:
                    fields.update(val.fields)
                    if rules.is_direct_client_auth_headers(val):
                        unpacked_headers = True
                else:
                    k_val = self.value(k)
                    if isinstance(k_val.constant, str):
                        fields[k_val.constant] = val
                        if k_val.marks:
                            values.append(k_val)
                    else:
                        values.append(k_val)
            return replace(combine(*values), ref="mcp.headers" if unpacked_headers else "dict", fields=fields)
        if isinstance(node, ast.Subscript):
            val = self.value(node.value)
            if isinstance(node.slice, ast.Slice) and val.ref not in ORDERED_SEQUENCE_REFS:
                for bound in (node.slice.lower, node.slice.upper, node.slice.step):
                    if bound is not None:
                        self.value(bound)
                return combine(val).through(self.step(node, "transform", "slice"))
            if isinstance(node.slice, ast.Slice) and val.ref in ORDERED_SEQUENCE_REFS:
                bounds = (node.slice.lower, node.slice.upper, node.slice.step)
                indices = [self.value(b).constant if b is not None else None for b in bounds]
                if val.unknown_length or (not val.items and (val.marks or val.prefix_items)):
                    return combine(val).through(self.step(node, "transform", "slice"))
                if all(b is None or isinstance(i, int) or isinstance(b, ast.Constant) and b.value is None
                       for b, i in zip(bounds, indices)) and indices[2] != 0:
                    sliced = val.items[slice(*indices)]
                    return replace(combine(*sliced), ref=val.ref, items=sliced)
                return combine(val)
            key_val = self.value(node.slice)
            key = key_val.constant
            if val.ref == "os.environ":
                return rules.env_value(self, node, key)
            extracted = rules.extract_client_auth_header(self, node, val, key_val)
            if extracted is not None:
                return extracted
            if isinstance(key, str) and val.fields:
                return val.fields.get(key, Value())
            if key is None and val.fields:
                options = tuple(v for v in val.fields.values() if v.ref in self.engine.index.functions or v.bound_to)
                if 0 < len(options) <= 8:
                    return replace(combine(val), choices=options)
                if len(options) > 8:
                    return replace(combine(val), unresolved_callable=True)
            if isinstance(key, int) and val.ref != "set" and not val.unknown_length and -len(val.items) <= key < len(val.items):
                return val.items[key]
            if isinstance(key, int) and val.ref in ORDERED_SEQUENCE_REFS and val.unknown_length:
                if 0 <= key < len(val.prefix_items):
                    return val.prefix_items[key]
                if key >= len(val.prefix_items):
                    return Value(marks=val.suffix_marks)
            return combine(val)
        if isinstance(node, ast.BinOp):
            a, b = self.value(node.left), self.value(node.right)
            value = combine(a, b)
            if isinstance(node.op, ast.Div) and a.ref == "pathlib.Path":
                const = posixpath.join(a.constant, b.constant) if isinstance(a.constant, str) and isinstance(b.constant, str) else None
                return replace(value, ref=a.ref, constant=const, temporary_path=within_temporary_path(a, (b,)))
            if isinstance(node.op, ast.Add):
                if a.ref in {"list", "tuple"} and a.ref == b.ref:
                    return self.concatenate(a, b)
                parts = (*shell_fragments(a), *shell_fragments(b))
                if len(parts) <= 32:
                    value.shell_parts = parts
            if isinstance(node.op, ast.Add) and isinstance(a.constant, str) and isinstance(b.constant, str):
                if len(a.constant) + len(b.constant) <= 4096:
                    value.constant = a.constant + b.constant
            return value
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right = self.value(node.left), self.value(node.comparators[0])
            if left.constant is not None and right.constant is not None and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
                return Value(constant=(left.constant == right.constant) == isinstance(node.ops[0], ast.Eq))
            if left.constant is not None and (right.ref in ORDERED_SEQUENCE_REFS or right.ref == "set") and isinstance(node.ops[0], (ast.In, ast.NotIn)):
                if not right.unknown_length and (right.items or not right.marks) and all(item.constant is not None for item in right.items):
                    member = any(left.constant == item.constant for item in right.items)
                    return Value(constant=member == isinstance(node.ops[0], ast.In))
            return Value()
        if isinstance(node, ast.IfExp):
            condition = self.value(node.test).constant
            initial = self.env
            values = []
            paths = []
            for truth, body in ((True, node.body), (False, node.orelse)):
                if isinstance(condition, bool) and truth != condition:
                    continue
                self.env = initial.copy()
                self.apply_guard(node.test, truth)
                try:
                    values.append(self.value(body))
                except DeferredCall:
                    self.deferred = True
                    continue
                paths.append(self.env)
            self.merge_paths(initial, paths)
            if not values:
                raise DeferredCall
            return values[0] if len(values) == 1 else joined(*values)
        if isinstance(node, (ast.Await, ast.FormattedValue, ast.Starred)):
            return self.value(node.value)
        if isinstance(node, ast.JoinedStr):
            parts = [self.value(v) for v in node.values]
            result = combine(*parts)
            default_format = all(
                not isinstance(expr, ast.FormattedValue)
                or expr.conversion == -1 and expr.format_spec is None for expr in node.values
            )
            if default_format and len(parts) <= 32:
                result.shell_parts = tuple(
                    str(part.constant) if type(part.constant) in {str, int, float, bool} else part
                    for part in parts
                )
            if all(
                type(part.constant) in {str, int, float, bool}
                and (not isinstance(expr, ast.FormattedValue)
                     or expr.conversion == -1 and expr.format_spec is None)
                for expr, part in zip(node.values, parts)
            ):
                strings = [str(part.constant) for part in parts]
                if sum(map(len, strings)) <= 4096:
                    result.constant = "".join(strings)
            return result
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            constant = self.value(node.operand).constant
            if type(constant) is int:
                return Value(constant=-constant if isinstance(node.op, ast.USub) else constant)
            return Value()
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            val = self.value(node.operand)
            return Value(constant=not val.constant) if isinstance(val.constant, bool) else Value()
        if isinstance(node, ast.BoolOp):
            vals = [self.value(v) for v in node.values]
            if all(isinstance(v.constant, bool) for v in vals):
                return Value(constant=(all if isinstance(node.op, ast.And) else any)(v.constant for v in vals))
            return combine(*vals)
        return Value()
