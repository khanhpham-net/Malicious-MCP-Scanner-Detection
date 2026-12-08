"""Extract declared metadata from low-level Python MCP list_* capability handlers."""
from __future__ import annotations

import ast
import textwrap
import time
import warnings
from typing import Any

from .models import SourceSpan, TraceStep
from .p_surface import SurfaceExtractionResult, SurfaceText
from .python_ast.index import (
    Function,
    Module,
    PROMPT_ARGUMENT_CTOR_TYPES,
    argument,
    collect_returned_capability_calls,
    dotted,
    iter_scope_statements,
    location,
    module_name,
    qualify_with_aliases,
)


class _LowlevelAstContext:
    """Bounded AST index over inventory Python modules for low-level capability metadata."""

    def __init__(self, inventory, deadline: float | None) -> None:
        self.inventory = inventory
        self.deadline = deadline
        self.remaining = 100_000
        self.modules_by_path: dict[
            str,
            tuple[
                Module,
                dict[str, ast.ClassDef],
                dict[tuple[int, int], tuple[Function, dict[str, ast.expr], dict[str, str]]],
            ],
        ] = {}
        self.modules_by_name: dict[str, list[tuple[Module, dict[str, ast.ClassDef]]]] = {}
        self._load()

    def tick(self) -> None:
        self.remaining -= 1
        if self.remaining < 0 or (self.deadline is not None and time.monotonic() >= self.deadline):
            raise TimeoutError

    @staticmethod
    def _index_functions(
        mod: Module,
        statements: list[ast.stmt],
        enc_assigns: dict[str, ast.expr],
        enc_aliases: dict[str, str],
        out_funcs: dict[tuple[int, int], tuple[Function, dict[str, ast.expr], dict[str, str]]],
        classes: dict[str, ast.ClassDef],
    ) -> None:
        cur_assigns = dict(enc_assigns)
        cur_aliases = dict(enc_aliases)
        nested_scopes: list[Function] = []
        for stmt in iter_scope_statements(statements):
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                mod.add_import(stmt, cur_aliases)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        cur_assigns[t.id] = stmt.value
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out_funcs[(stmt.lineno, stmt.col_offset + 1)] = (
                    stmt,
                    dict(cur_assigns),
                    dict(cur_aliases),
                )
                nested_scopes.append(stmt)
            elif isinstance(stmt, ast.ClassDef):
                classes.setdefault(stmt.name, stmt)
                for member in stmt.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        out_funcs[(member.lineno, member.col_offset + 1)] = (
                            member,
                            dict(cur_assigns),
                            dict(cur_aliases),
                        )
                        nested_scopes.append(member)
        for fn in nested_scopes:
            _LowlevelAstContext._index_functions(
                mod, fn.body, cur_assigns, cur_aliases, out_funcs, classes
            )

    def _load(self) -> None:
        for record in self.inventory.python_files():
            self.tick()
            if record.text is None:
                continue
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = ast.parse(record.text.removeprefix("\ufeff"), filename=record.rel_path)
            except (SyntaxError, ValueError, RecursionError):
                continue
            mod = Module(record.rel_path, module_name(record.rel_path), tree)
            classes: dict[str, ast.ClassDef] = {}
            out_funcs: dict[tuple[int, int], tuple[Function, dict[str, ast.expr], dict[str, str]]] = {}
            for node in tree.body:
                self.tick()
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    mod.add_import(node, mod.aliases)
                elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for t in targets:
                        if isinstance(t, ast.Name):
                            mod.assignments[t.id] = node.value
                elif isinstance(node, ast.ClassDef):
                    classes[node.name] = node
            self._index_functions(mod, tree.body, mod.assignments, mod.aliases, out_funcs, classes)
            self.modules_by_path[record.rel_path] = (mod, classes, out_funcs)
            self.modules_by_name.setdefault(mod.name, []).append((mod, classes))

    def lookup_class(
        self, mod: Module, aliases: dict[str, str], cls_expr: str
    ) -> tuple[Module, ast.ClassDef] | None:
        qualified = qualify_with_aliases(aliases, cls_expr)
        if "." not in qualified:
            qualified = f"{mod.name}.{qualified}"
        owner_mod_name, _, cls_name = qualified.rpartition(".")
        candidates = self.modules_by_name.get(owner_mod_name, ())
        if len(candidates) == 1:
            owner_mod, classes = candidates[0]
            cls_node = classes.get(cls_name)
            if cls_node is not None:
                return owner_mod, cls_node
        return None

    def resolve_text(
        self,
        mod: Module,
        expr: ast.AST | None,
        local_assigns: dict[str, ast.expr],
        local_aliases: dict[str, str],
        *,
        max_len: int = 16_384,
        _seen: frozenset[str] = frozenset(),
        _steps: list[int] | None = None,
    ) -> tuple[str | None, SourceSpan, bool]:
        """Resolve static text (and conservative partial f-string fragments) cleanly."""
        self.tick()
        if _steps is None:
            _steps = [0]
        _steps[0] += 1
        span = location(mod.path, expr) if expr is not None else SourceSpan(mod.path, 1, 1)
        if expr is None or len(_seen) > 32 or _steps[0] > 512:
            return None, span, True
        if isinstance(expr, ast.Constant):
            if isinstance(expr.value, str):
                if len(expr.value) > max_len:
                    return None, span, True
                return expr.value, span, False
            if expr.value is None:
                return None, span, False
            return None, span, True
        if isinstance(expr, ast.Call):
            q_call = qualify_with_aliases(local_aliases, dotted(expr.func))
            if q_call == "textwrap.dedent" and len(expr.args) == 1 and not expr.keywords:
                inner, _, is_dyn = self.resolve_text(
                    mod, expr.args[0], local_assigns, local_aliases,
                    max_len=max_len, _seen=_seen, _steps=_steps,
                )
                return (textwrap.dedent(inner) if inner is not None else None), span, is_dyn
            if (
                isinstance(expr.func, ast.Attribute)
                and expr.func.attr in {"strip", "lstrip", "rstrip"}
                and not expr.args
                and not expr.keywords
            ):
                inner, _, is_dyn = self.resolve_text(
                    mod, expr.func.value, local_assigns, local_aliases,
                    max_len=max_len, _seen=_seen, _steps=_steps,
                )
                if inner is not None:
                    return getattr(inner, expr.func.attr)(), span, is_dyn
                return None, span, True
            return None, span, True
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            l_txt, _, l_dyn = self.resolve_text(
                mod, expr.left, local_assigns, local_aliases,
                max_len=max_len, _seen=_seen, _steps=_steps,
            )
            r_txt, _, r_dyn = self.resolve_text(
                mod, expr.right, local_assigns, local_aliases,
                max_len=max_len, _seen=_seen, _steps=_steps,
            )
            if l_txt is not None and r_txt is not None:
                if len(l_txt) + len(r_txt) > max_len:
                    return None, span, True
                return l_txt + r_txt, span, (l_dyn or r_dyn)
            partial_txt = l_txt if l_txt is not None else r_txt
            return partial_txt, span, True
        if isinstance(expr, ast.JoinedStr):
            parts: list[str] = []
            total_len = 0
            any_dynamic = False
            for part in expr.values:
                self.tick()
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    val = part.value
                elif isinstance(part, ast.FormattedValue) and part.conversion == -1 and part.format_spec is None:
                    val, _, sub_dyn = self.resolve_text(
                        mod, part.value, local_assigns, local_aliases,
                        max_len=max_len - total_len, _seen=_seen, _steps=_steps,
                    )
                    any_dynamic |= sub_dyn
                    if val is None:
                        any_dynamic = True
                        val = " "
                else:
                    any_dynamic = True
                    val = " "
                total_len += len(val)
                if total_len > max_len:
                    return None, span, True
                parts.append(val)
            combined = "".join(parts)
            return (combined if combined.strip() or not any_dynamic else None), span, any_dynamic
        if isinstance(expr, ast.Name):
            if expr.id in _seen:
                return None, span, True
            target = local_assigns.get(expr.id)
            if target is not None:
                txt, target_span, is_dyn = self.resolve_text(
                    mod, target, local_assigns, local_aliases,
                    max_len=max_len, _seen=_seen | {expr.id}, _steps=_steps,
                )
                return txt, target_span, is_dyn
            qualified = qualify_with_aliases(local_aliases, expr.id)
            if "." in qualified:
                owner_mod_name, _, member_name = qualified.rpartition(".")
                candidates = self.modules_by_name.get(owner_mod_name, ())
                if len(candidates) == 1:
                    owner_mod, _ = candidates[0]
                    guard_key = f"{owner_mod.path}:{member_name}"
                    if guard_key not in _seen and member_name in owner_mod.assignments:
                        return self.resolve_text(
                            owner_mod, owner_mod.assignments[member_name],
                            owner_mod.assignments, owner_mod.aliases,
                            max_len=max_len, _seen=_seen | {guard_key}, _steps=_steps,
                        )
            return None, span, True
        if isinstance(expr, ast.Attribute):
            target_expr = expr.value if expr.attr == "value" and isinstance(expr.value, ast.Attribute) else expr
            cls_name = dotted(target_expr.value)
            member_name = target_expr.attr
            if cls_name:
                cls_info = self.lookup_class(mod, local_aliases, cls_name)
                if cls_info is not None:
                    cls_mod, cls_node = cls_info
                    guard_key = f"{cls_mod.path}:{cls_node.name}.{member_name}"
                    if guard_key in _seen:
                        return None, span, True
                    for stmt in cls_node.body:
                        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                            if any(isinstance(t, ast.Name) and t.id == member_name for t in targets):
                                return self.resolve_text(
                                    cls_mod, stmt.value, cls_mod.assignments, cls_mod.aliases,
                                    max_len=max_len, _seen=_seen | {guard_key}, _steps=_steps,
                                )
            return None, span, True
        return None, span, True


def _server_has_lowlevel_dispatcher(server: dict[str, Any], kind: str) -> bool:
    return any(
        reg.get("kind") == kind and reg.get("lowlevel_dispatcher")
        for reg in server.get("registrations", ())
    )


def _iter_list_handler_calls(
    ctx: _LowlevelAstContext,
    server: dict[str, Any],
    kind: str,
    result: SurfaceExtractionResult,
    *,
    opaque_code: str,
):
    """Yield (mod, call, local_assigns, local_aliases) for returned capability calls of kind."""
    list_handlers = [lh for lh in server.get("list_handlers", ()) if lh.get("kind") == kind]
    if not list_handlers:
        if _server_has_lowlevel_dispatcher(server, kind):
            result.status = "partial"
            result.diagnostics.append({
                "code": "P_LOWLEVEL_METADATA_UNOBSERVED",
                "server_id": server["server_id"],
                "kind": kind,
            })
        return
    for lh in list_handlers:
        ctx.tick()
        handler_span = SourceSpan.from_dict(lh["handler_span"])
        parsed = ctx.modules_by_path.get(handler_span.path)
        fn_entry = parsed[2].get((handler_span.start_line, handler_span.start_col)) if parsed else None
        if parsed is None or fn_entry is None:
            result.status = "partial"
            result.diagnostics.append({
                "code": opaque_code,
                "location": handler_span.to_dict(),
            })
            continue
        mod, _, _ = parsed
        fn, enc_assigns, enc_aliases = fn_entry
        calls, local_assigns, local_aliases, has_opaque = collect_returned_capability_calls(
            mod, fn, kind, enclosing_assigns=enc_assigns, enclosing_aliases=enc_aliases, tick=ctx.tick,
        )
        if has_opaque:
            result.status = "partial"
            result.diagnostics.append({
                "code": opaque_code,
                "location": handler_span.to_dict(),
            })
        for call in calls:
            yield mod, call, local_assigns, local_aliases


def _resolve_component_name(
    ctx: _LowlevelAstContext,
    mod: Module,
    call: ast.Call,
    local_assigns: dict[str, ast.expr],
    local_aliases: dict[str, str],
    result: SurfaceExtractionResult,
    *,
    dynamic_code: str,
) -> tuple[str, bool]:
    name_expr = argument(call, "name", 0)
    text, _, is_dyn = ctx.resolve_text(mod, name_expr, local_assigns, local_aliases, max_len=512)
    if is_dyn or not text:
        result.status = "partial"
        result.diagnostics.append({
            "code": dynamic_code,
            "location": location(mod.path, call).to_dict(),
        })
    return (text if text else f"lowlevel_{call.lineno}"), is_dyn


def extract_lowlevel_tool_descriptions(
    inventory,
    server: dict[str, Any],
    result: SurfaceExtractionResult,
    *,
    deadline: float | None = None,
) -> None:
    if not any(lh.get("kind") == "tool" for lh in server.get("list_handlers", ())) and not _server_has_lowlevel_dispatcher(server, "tool"):
        return
    try:
        ctx = _LowlevelAstContext(inventory, deadline)
        for mod, call, local_assigns, local_aliases in _iter_list_handler_calls(
            ctx, server, "tool", result, opaque_code="P_LOWLEVEL_DYNAMIC_DECLARATION"
        ):
            call_span = location(mod.path, call)
            if any(kw.arg is None for kw in call.keywords):
                result.status = "partial"
                result.diagnostics.append({
                    "code": "P_DESCRIPTION_KEYWORD_UNPACKING",
                    "location": call_span.to_dict(),
                })
                continue
            comp_name, _ = _resolve_component_name(
                ctx, mod, call, local_assigns, local_aliases, result, dynamic_code="P_DYNAMIC_DESCRIPTION"
            )
            desc_expr = argument(call, "description")
            if desc_expr is None:
                text = ""
                text_span = call_span
                is_dyn = False
            else:
                text, text_span, is_dyn = ctx.resolve_text(mod, desc_expr, local_assigns, local_aliases)
                if is_dyn:
                    result.status = "partial"
                    result.diagnostics.append({
                        "code": "P_DYNAMIC_DESCRIPTION",
                        "location": text_span.to_dict(),
                    })
                if text is None:
                    if isinstance(desc_expr, ast.Constant) and desc_expr.value is None and not is_dyn:
                        text = ""
                    else:
                        continue
            limits = (
                ["Text extracted from dynamic string template; runtime values are unobserved."]
                if is_dyn else []
            )
            result.texts.append(SurfaceText(
                server_id=server["server_id"],
                component=f"tool:{comp_name}",
                surface_kind="tool_description",
                text=text,
                content_span=text_span,
                declaration_span=call_span,
                trace=[TraceStep("artifact", text_span, symbol="low-level tool description")],
                limitations=limits,
            ))
    except (TimeoutError, RecursionError):
        result.status = "partial"
        result.diagnostics.append({"code": "P_EXTRACTION_DEADLINE"})


def _unwrap_assign(expr: ast.AST | None, local_assigns: dict[str, ast.expr], seen: set[str] | None = None) -> ast.AST | None:
    guard = set() if seen is None else seen
    cur = expr
    while isinstance(cur, ast.Name) and cur.id in local_assigns and cur.id not in guard:
        guard.add(cur.id)
        cur = local_assigns[cur.id]
    return cur


def _extract_json_schema_dict(
    ctx: _LowlevelAstContext,
    mod: Module,
    schema_dict: ast.Dict,
    local_assigns: dict[str, ast.expr],
    local_aliases: dict[str, str],
    context: dict[str, Any],
    field_path: str,
    result: SurfaceExtractionResult,
    *,
    depth: int = 0,
    _seen_dicts: set[int] | None = None,
) -> None:
    ctx.tick()
    seen = set() if _seen_dicts is None else _seen_dicts
    dict_id = id(schema_dict)
    if depth > 16 or dict_id in seen:
        result.status = "partial"
        result.diagnostics.append({
            "code": "P_SCHEMA_EXTRACTION_BUDGET",
            "location": location(mod.path, schema_dict).to_dict(),
        })
        return
    seen.add(dict_id)
    try:
        for k_node, v_node in zip(schema_dict.keys, schema_dict.values):
            if k_node is None:
                result.status = "partial"
                result.diagnostics.append({
                    "code": "P_SCHEMA_DYNAMIC_FIELD",
                    "location": location(mod.path, schema_dict).to_dict(),
                })
                continue
            key_txt, _, key_dyn = ctx.resolve_text(mod, k_node, local_assigns, local_aliases, max_len=256)
            if key_dyn or key_txt is None:
                result.status = "partial"
                result.diagnostics.append({
                    "code": "P_SCHEMA_DYNAMIC_FIELD",
                    "location": location(mod.path, k_node).to_dict(),
                })
                continue
            resolved_val = _unwrap_assign(v_node, local_assigns)
            if key_txt == "description":
                if isinstance(resolved_val, ast.Constant) and resolved_val.value is None:
                    continue
                desc_txt, desc_span, desc_dyn = ctx.resolve_text(
                    mod, resolved_val, local_assigns, local_aliases
                )
                if desc_dyn:
                    result.status = "partial"
                    result.diagnostics.append({
                        "code": "P_SCHEMA_DYNAMIC_DESCRIPTION",
                        "location": desc_span.to_dict(),
                    })
                if desc_txt is not None:
                    fp = field_path or "__schema__"
                    limits = (
                        ["Text extracted from dynamic string template; runtime values are unobserved."]
                        if desc_dyn else []
                    )
                    result.texts.append(SurfaceText(
                        server_id=context["server_id"],
                        component=context["component"],
                        surface_kind="input_schema_description",
                        text=desc_txt,
                        content_span=desc_span,
                        declaration_span=context["declaration"],
                        trace=[TraceStep("artifact", desc_span, symbol=f"low-level input field: {fp}")],
                        field_path=fp,
                        limitations=limits,
                    ))
            elif key_txt in {"default", "title", "examples", "enum"}:
                repeated = key_txt in {"examples", "enum"}
                items = resolved_val.elts if repeated and isinstance(resolved_val, (ast.List, ast.Tuple)) else ()
                if not repeated:
                    items = (resolved_val,)
                for index, item in enumerate(items):
                    ctx.tick()
                    value, span, dynamic = ctx.resolve_text(mod, item, local_assigns, local_aliases)
                    if value is not None and not dynamic:
                        fp = f"{field_path or '__schema__'}.__{key_txt}__"
                        if repeated:
                            fp += f"[{index}]"
                        result.texts.append(SurfaceText(
                            server_id=context["server_id"], component=context["component"],
                            surface_kind="input_schema_description", text=value, content_span=span,
                            declaration_span=context["declaration"],
                            trace=[TraceStep("artifact", span, symbol=f"low-level input field: {fp}")],
                            field_path=fp,
                        ))
            elif key_txt == "properties":
                if isinstance(resolved_val, ast.Dict):
                    for prop_k, prop_v in zip(resolved_val.keys, resolved_val.values):
                        if prop_k is None:
                            result.status = "partial"
                            result.diagnostics.append({
                                "code": "P_SCHEMA_DYNAMIC_FIELD",
                                "location": location(mod.path, resolved_val).to_dict(),
                            })
                            continue
                        prop_name, _, prop_dyn = ctx.resolve_text(
                            mod, prop_k, local_assigns, local_aliases, max_len=256
                        )
                        if prop_dyn or prop_name is None:
                            result.status = "partial"
                            result.diagnostics.append({
                                "code": "P_SCHEMA_DYNAMIC_FIELD",
                                "location": location(mod.path, prop_k).to_dict(),
                            })
                            continue
                        sub = _unwrap_assign(prop_v, local_assigns)
                        next_fp = f"{field_path}.{prop_name}" if field_path else prop_name
                        if len(prop_name) >= 24 or any(not (c.isalnum() or c == "_") for c in prop_name):
                            span = location(mod.path, prop_k)
                            result.texts.append(SurfaceText(
                                server_id=context["server_id"], component=context["component"],
                                surface_kind="input_schema_description", text=prop_name,
                                content_span=span, declaration_span=context["declaration"],
                                field_path=f"{next_fp}.__param_name__",
                            ))
                        if isinstance(sub, ast.Dict):
                            _extract_json_schema_dict(
                                ctx, mod, sub, local_assigns, local_aliases, context,
                                next_fp, result, depth=depth + 1, _seen_dicts=seen,
                            )
                        else:
                            result.status = "partial"
                            result.diagnostics.append({
                                "code": "P_SCHEMA_UNRESOLVED_TYPE",
                                "location": location(mod.path, prop_v).to_dict(),
                            })
                else:
                    result.status = "partial"
                    result.diagnostics.append({
                        "code": "P_SCHEMA_UNRESOLVED_TYPE",
                        "location": location(mod.path, v_node).to_dict(),
                    })
            elif key_txt in {"$defs", "definitions"} and isinstance(resolved_val, ast.Dict):
                for def_k, def_v in zip(resolved_val.keys, resolved_val.values):
                    if def_k is None:
                        result.status = "partial"
                        result.diagnostics.append({
                            "code": "P_SCHEMA_DYNAMIC_FIELD",
                            "location": location(mod.path, resolved_val).to_dict(),
                        })
                        continue
                    def_name, _, def_dyn = ctx.resolve_text(mod, def_k, local_assigns, local_aliases, max_len=256)
                    sub = _unwrap_assign(def_v, local_assigns)
                    if not def_dyn and def_name and isinstance(sub, ast.Dict):
                        next_fp = f"{field_path}.{def_name}" if field_path else def_name
                        _extract_json_schema_dict(
                            ctx, mod, sub, local_assigns, local_aliases, context,
                            next_fp, result, depth=depth + 1, _seen_dicts=seen,
                        )
            elif key_txt in {"items", "additionalProperties", "contains", "not"} and isinstance(resolved_val, ast.Dict):
                next_fp = f"{field_path}.{key_txt}" if field_path else key_txt
                _extract_json_schema_dict(
                    ctx, mod, resolved_val, local_assigns, local_aliases, context,
                    next_fp, result, depth=depth + 1, _seen_dicts=seen,
                )
            elif key_txt in {"anyOf", "oneOf", "allOf", "prefixItems"} and isinstance(resolved_val, (ast.List, ast.Tuple)):
                for idx, elt in enumerate(resolved_val.elts):
                    sub = _unwrap_assign(elt, local_assigns)
                    if isinstance(sub, ast.Dict):
                        next_fp = f"{field_path}.{key_txt}[{idx}]" if field_path else f"{key_txt}[{idx}]"
                        _extract_json_schema_dict(
                            ctx, mod, sub, local_assigns, local_aliases, context,
                            next_fp, result, depth=depth + 1, _seen_dicts=seen,
                        )
                    else:
                        result.status = "partial"
                        result.diagnostics.append({
                            "code": "P_SCHEMA_UNRESOLVED_TYPE",
                            "location": location(mod.path, elt).to_dict(),
                        })
    finally:
        seen.discard(dict_id)


def extract_lowlevel_input_schema_descriptions(
    extractor,
    server: dict[str, Any],
    result: SurfaceExtractionResult,
) -> None:
    if not any(lh.get("kind") == "tool" for lh in server.get("list_handlers", ())) and not _server_has_lowlevel_dispatcher(server, "tool"):
        return
    try:
        ctx = _LowlevelAstContext(extractor.inventory, extractor.deadline)
        for mod, call, local_assigns, local_aliases in _iter_list_handler_calls(
            ctx, server, "tool", result, opaque_code="P_LOWLEVEL_DYNAMIC_DECLARATION"
        ):
            call_span = location(mod.path, call)
            if any(kw.arg is None for kw in call.keywords):
                result.status = "partial"
                result.diagnostics.append({
                    "code": "P_SCHEMA_DYNAMIC_FIELD",
                    "location": call_span.to_dict(),
                })
                continue
            comp_name, _ = _resolve_component_name(
                ctx, mod, call, local_assigns, local_aliases, result, dynamic_code="P_SCHEMA_UNRESOLVED_TYPE"
            )
            context = {
                "server_id": server["server_id"],
                "component": f"tool:{comp_name}",
                "declaration": call_span,
            }
            schema_expr = argument(call, "inputSchema")
            if schema_expr is None:
                result.status = "partial"
                result.diagnostics.append({
                    "code": "P_SCHEMA_UNRESOLVED_TYPE",
                    "location": call_span.to_dict(),
                })
                continue
            resolved_schema = _unwrap_assign(schema_expr, local_assigns)
            if isinstance(resolved_schema, ast.Dict):
                _extract_json_schema_dict(
                    ctx, mod, resolved_schema, local_assigns, local_aliases, context, "", result
                )
            elif (
                isinstance(resolved_schema, ast.Call)
                and isinstance(resolved_schema.func, ast.Attribute)
                and resolved_schema.func.attr in {"model_json_schema", "schema"}
                and not resolved_schema.args
            ):
                parsed = extractor.modules.get(mod.path)
                if parsed is not None:
                    extractor.annotation(parsed, resolved_schema.func.value, context, "__input_schema__", set())
                else:
                    result.status = "partial"
                    result.diagnostics.append({
                        "code": "P_SCHEMA_HANDLER_UNAVAILABLE",
                        "location": call_span.to_dict(),
                    })
            else:
                result.status = "partial"
                result.diagnostics.append({
                    "code": "P_SCHEMA_UNRESOLVED_TYPE",
                    "location": location(mod.path, schema_expr).to_dict(),
                })
    except (TimeoutError, RecursionError):
        result.status = "partial"
        result.diagnostics.append({"code": "P_SCHEMA_EXTRACTION_BUDGET"})


def extract_lowlevel_resource_metadata(
    inventory,
    server: dict[str, Any],
    result: SurfaceExtractionResult,
    *,
    deadline: float | None = None,
) -> None:
    if not any(lh.get("kind") == "resource" for lh in server.get("list_handlers", ())) and not _server_has_lowlevel_dispatcher(server, "resource"):
        return
    try:
        ctx = _LowlevelAstContext(inventory, deadline)
        for mod, call, local_assigns, local_aliases in _iter_list_handler_calls(
            ctx, server, "resource", result, opaque_code="P_RESOURCE_DYNAMIC_METADATA"
        ):
            call_span = location(mod.path, call)
            if any(kw.arg is None for kw in call.keywords):
                result.status = "partial"
                result.diagnostics.append({
                    "code": "P_RESOURCE_DYNAMIC_METADATA",
                    "location": call_span.to_dict(),
                })
                continue
            comp_name, _ = _resolve_component_name(
                ctx, mod, call, local_assigns, local_aliases, result, dynamic_code="P_RESOURCE_DYNAMIC_METADATA"
            )
            for field_path in ("description", "name"):
                arg_expr = argument(call, field_path)
                if arg_expr is None or (isinstance(arg_expr, ast.Constant) and arg_expr.value is None):
                    continue
                text, text_span, is_dyn = ctx.resolve_text(mod, arg_expr, local_assigns, local_aliases)
                if is_dyn:
                    result.status = "partial"
                    result.diagnostics.append({
                        "code": "P_RESOURCE_DYNAMIC_METADATA",
                        "location": text_span.to_dict(),
                    })
                if text is not None:
                    limits = (
                        ["Text extracted from dynamic string template; runtime values are unobserved."]
                        if is_dyn else []
                    )
                    result.texts.append(SurfaceText(
                        server_id=server["server_id"],
                        component=f"resource:{comp_name}",
                        surface_kind="resource_metadata",
                        text=text,
                        content_span=text_span,
                        declaration_span=call_span,
                        trace=[TraceStep("artifact", text_span, symbol=f"resource {field_path}")],
                        field_path=field_path,
                        limitations=limits,
                    ))
    except (TimeoutError, RecursionError):
        result.status = "partial"
        result.diagnostics.append({"code": "P_RESOURCE_EXTRACTION_BUDGET", "part": "metadata"})


def extract_lowlevel_prompt_metadata(
    inventory,
    server: dict[str, Any],
    result: SurfaceExtractionResult,
    *,
    deadline: float | None = None,
) -> None:
    if not any(lh.get("kind") == "prompt" for lh in server.get("list_handlers", ())) and not _server_has_lowlevel_dispatcher(server, "prompt"):
        return
    try:
        ctx = _LowlevelAstContext(inventory, deadline)
        for mod, call, local_assigns, local_aliases in _iter_list_handler_calls(
            ctx, server, "prompt", result, opaque_code="P_PROMPT_DYNAMIC_METADATA"
        ):
            call_span = location(mod.path, call)
            if any(kw.arg is None for kw in call.keywords):
                result.status = "partial"
                result.diagnostics.append({
                    "code": "P_PROMPT_DYNAMIC_METADATA",
                    "location": call_span.to_dict(),
                })
                continue
            comp_name, _ = _resolve_component_name(
                ctx, mod, call, local_assigns, local_aliases, result, dynamic_code="P_PROMPT_DYNAMIC_METADATA"
            )
            for field_path in ("description", "name"):
                arg_expr = argument(call, field_path)
                if arg_expr is None or (isinstance(arg_expr, ast.Constant) and arg_expr.value is None):
                    continue
                text, text_span, is_dyn = ctx.resolve_text(mod, arg_expr, local_assigns, local_aliases)
                if is_dyn:
                    result.status = "partial"
                    result.diagnostics.append({
                        "code": "P_PROMPT_DYNAMIC_METADATA",
                        "location": text_span.to_dict(),
                    })
                if text is not None:
                    limits = (
                        ["Text extracted from dynamic string template; runtime values are unobserved."]
                        if is_dyn else []
                    )
                    result.texts.append(SurfaceText(
                        server_id=server["server_id"],
                        component=f"prompt:{comp_name}",
                        surface_kind="prompt_metadata",
                        text=text,
                        content_span=text_span,
                        declaration_span=call_span,
                        trace=[TraceStep("artifact", text_span, symbol=f"prompt {field_path}")],
                        field_path=field_path,
                        limitations=limits,
                    ))
            args_expr = argument(call, "arguments")
            if args_expr is None or (isinstance(args_expr, ast.Constant) and args_expr.value is None):
                continue
            resolved_args = _unwrap_assign(args_expr, local_assigns)
            if not isinstance(resolved_args, (ast.List, ast.Tuple)):
                result.status = "partial"
                result.diagnostics.append({
                    "code": "P_PROMPT_DYNAMIC_METADATA",
                    "location": location(mod.path, args_expr).to_dict(),
                })
                continue
            for idx, elt in enumerate(resolved_args.elts):
                arg_call = _unwrap_assign(elt, local_assigns)
                if (
                    not isinstance(arg_call, ast.Call)
                    or qualify_with_aliases(local_aliases, dotted(arg_call.func)) not in PROMPT_ARGUMENT_CTOR_TYPES
                    or any(kw.arg is None for kw in arg_call.keywords)
                ):
                    result.status = "partial"
                    result.diagnostics.append({
                        "code": "P_PROMPT_DYNAMIC_METADATA",
                        "location": location(mod.path, elt).to_dict(),
                    })
                    continue
                arg_name_expr = argument(arg_call, "name", 0)
                arg_name_txt, _, arg_name_dyn = ctx.resolve_text(
                    mod, arg_name_expr, local_assigns, local_aliases, max_len=512
                )
                arg_label = arg_name_txt or f"arg_{idx}"
                for sub_field in ("description", "name"):
                    sub_expr = argument(arg_call, sub_field, 0 if sub_field == "name" else None)
                    if sub_expr is None or (isinstance(sub_expr, ast.Constant) and sub_expr.value is None):
                        continue
                    sub_txt, sub_span, sub_dyn = ctx.resolve_text(mod, sub_expr, local_assigns, local_aliases)
                    if sub_dyn or (sub_field == "name" and arg_name_dyn):
                        result.status = "partial"
                        result.diagnostics.append({
                            "code": "P_PROMPT_DYNAMIC_METADATA",
                            "location": sub_span.to_dict(),
                        })
                    if sub_txt is not None:
                        limits = (
                            ["Text extracted from dynamic string template; runtime values are unobserved."]
                            if sub_dyn else []
                        )
                        result.texts.append(SurfaceText(
                            server_id=server["server_id"],
                            component=f"prompt:{comp_name}",
                            surface_kind="prompt_metadata",
                            text=sub_txt,
                            content_span=sub_span,
                            declaration_span=call_span,
                            trace=[TraceStep("artifact", sub_span, symbol=f"prompt argument {sub_field}")],
                            field_path=f"arguments.{arg_label}.{sub_field}",
                            limitations=limits,
                        ))
    except (TimeoutError, RecursionError):
        result.status = "partial"
        result.diagnostics.append({"code": "P_PROMPT_EXTRACTION_BUDGET"})
