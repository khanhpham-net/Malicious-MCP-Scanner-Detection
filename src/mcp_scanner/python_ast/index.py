"""Index first-party Python modules and MCP declarations without importing target code."""
from __future__ import annotations

import ast
import posixpath
from dataclasses import dataclass, field
from typing import Callable

from ..models import SourceSpan, stable_sha256_id

Function = ast.FunctionDef | ast.AsyncFunctionDef
SERVER_TYPES = {
    "fastmcp.FastMCP": "fastmcp",
    "mcp.server.fastmcp.FastMCP": "fastmcp",
    "mcp.server.fastmcp.server.FastMCP": "fastmcp",
    "mcp.server.FastMCP": "fastmcp",
    "mcp.server.Server": "mcp",
    "mcp.server.lowlevel.Server": "mcp",
    "mcp.server.lowlevel.server.Server": "mcp",
}
UNVERIFIED_SERVER_TYPES = {"mcp.FastMCP": "fastmcp"}
REGISTRATIONS = {"tool", "resource", "prompt", "add_tool", "call_tool", "read_resource", "get_prompt"}
LOWLEVEL_DISPATCHER_ATTRS = {"call_tool": "tool", "read_resource": "resource", "get_prompt": "prompt"}
LIST_DECORATOR_KINDS = {
    "list_tools": "tool",
    "list_resources": "resource",
    "list_resource_templates": "resource",
    "list_prompts": "prompt",
}
CORO_ASYNC_RUNNERS = {"asyncio.run"}
CALLABLE_ASYNC_RUNNERS = {"anyio.run", "trio.run"}
CAPABILITY_CTOR_TYPES: dict[str, frozenset[str]] = {
    "tool": frozenset({"mcp.types.Tool", "mcp.Tool"}),
    "resource": frozenset({
        "mcp.types.Resource",
        "mcp.types.ResourceTemplate",
        "mcp.Resource",
        "mcp.ResourceTemplate",
    }),
    "prompt": frozenset({"mcp.types.Prompt", "mcp.Prompt"}),
}
PROMPT_ARGUMENT_CTOR_TYPES: frozenset[str] = frozenset(
    {"mcp.types.PromptArgument", "mcp.PromptArgument"}
)


def qualify_with_aliases(aliases: dict[str, str], name: str) -> str:
    head, sep, tail = name.partition(".")
    return aliases.get(head, head) + sep + tail


def iter_scope_statements(statements: list[ast.stmt]):
    """Yield statements within the current function/class body without entering nested defs/classes."""
    stack = list(reversed(statements))
    while stack:
        stmt = stack.pop()
        yield stmt
        if isinstance(stmt, ast.If):
            stack.extend(reversed(stmt.orelse))
            stack.extend(reversed(stmt.body))
        elif isinstance(stmt, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
            if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                stack.extend(reversed(stmt.orelse))
            stack.extend(reversed(stmt.body))
        elif isinstance(stmt, ast.Try):
            stack.extend(reversed(stmt.finalbody))
            stack.extend(reversed(stmt.orelse))
            for handler in reversed(stmt.handlers):
                stack.extend(reversed(handler.body))
            stack.extend(reversed(stmt.body))
        elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
            for case in reversed(stmt.cases):
                stack.extend(reversed(case.body))


def collect_returned_capability_calls(
    mod: Module,
    fn: Function,
    kind: str,
    *,
    enclosing_assigns: dict[str, ast.expr] | None = None,
    enclosing_aliases: dict[str, str] | None = None,
    tick: Callable | None = None,
) -> tuple[list[ast.Call], dict[str, ast.expr], dict[str, str], bool]:
    """Collect SDK capability constructor calls reachable from return statements of a list_* handler."""
    target_types = CAPABILITY_CTOR_TYPES.get(kind, frozenset())
    merged_aliases: dict[str, str] = dict(mod.aliases)
    if enclosing_aliases:
        merged_aliases.update(enclosing_aliases)

    merged_assigns: dict[str, ast.expr] = dict(mod.assignments)
    if enclosing_assigns:
        merged_assigns.update(enclosing_assigns)

    var_exprs: dict[str, list[ast.expr]] = {}
    return_exprs: list[ast.expr] = []

    for stmt in iter_scope_statements(fn.body):
        if tick is not None:
            tick()
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            mod.add_import(stmt, merged_aliases)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    var_exprs.setdefault(t.id, []).append(stmt.value)
                    merged_assigns[t.id] = stmt.value
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.op, ast.Add) and isinstance(stmt.target, ast.Name):
            var_exprs.setdefault(stmt.target.id, []).append(stmt.value)
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            c = stmt.value
            if (
                isinstance(c.func, ast.Attribute)
                and isinstance(c.func.value, ast.Name)
                and c.func.attr in {"append", "extend"}
                and c.args
            ):
                var_exprs.setdefault(c.func.value.id, []).extend(c.args)
        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            return_exprs.append(stmt.value)

    matched_calls: list[ast.Call] = []
    has_opaque_return = False
    seen_vars: set[str] = set()
    queue: list[ast.expr] = list(reversed(return_exprs))
    steps = 0

    while queue:
        if tick is not None:
            tick()
        steps += 1
        if steps > 1024:
            has_opaque_return = True
            break
        expr = queue.pop()
        if isinstance(expr, ast.Starred):
            queue.append(expr.value)
        elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for elt in reversed(expr.elts):
                queue.append(elt)
        elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            queue.append(expr.right)
            queue.append(expr.left)
        elif isinstance(expr, ast.IfExp):
            queue.append(expr.orelse)
            queue.append(expr.body)
        elif isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            has_opaque_return = True
            queue.append(expr.elt)
        elif isinstance(expr, ast.Name):
            if expr.id in var_exprs:
                if expr.id not in seen_vars:
                    seen_vars.add(expr.id)
                    for bound in reversed(var_exprs[expr.id]):
                        queue.append(bound)
            elif enclosing_assigns and expr.id in enclosing_assigns:
                if expr.id not in seen_vars:
                    seen_vars.add(expr.id)
                    queue.append(enclosing_assigns[expr.id])
            elif expr.id in mod.assignments:
                if expr.id not in seen_vars:
                    seen_vars.add(expr.id)
                    queue.append(mod.assignments[expr.id])
            else:
                has_opaque_return = True
        elif isinstance(expr, ast.Call):
            qualified = qualify_with_aliases(merged_aliases, dotted(expr.func))
            if qualified in target_types:
                matched_calls.append(expr)
            elif qualified in {"list", "tuple", "builtins.list", "builtins.tuple"} and len(expr.args) == 1:
                queue.append(expr.args[0])
            else:
                has_opaque_return = True
        elif isinstance(expr, ast.Constant) and expr.value is None:
            continue
        else:
            has_opaque_return = True

    return matched_calls, merged_assigns, merged_aliases, has_opaque_return


def dotted(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


def location(path: str, node: ast.AST) -> SourceSpan:
    return SourceSpan(path, node.lineno, node.col_offset + 1,
                      node.end_lineno, node.end_col_offset + 1 if node.end_col_offset is not None else None)


def literal(node: ast.AST | None):
    return node.value if isinstance(node, ast.Constant) else None


def argument(call: ast.Call, name: str, position: int | None = None):
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    if position is not None and position < len(call.args):
        return call.args[position]
    return None


@dataclass
class Module:
    path: str
    name: str
    tree: ast.Module
    aliases: dict[str, str] = field(default_factory=dict)
    definitions: dict[str, Function] = field(default_factory=dict)
    assignments: dict[str, ast.expr] = field(default_factory=dict)

    def qualify(self, name: str) -> str:
        return qualify_with_aliases(self.aliases, name)

    def add_import(self, node: ast.Import | ast.ImportFrom, aliases: dict[str, str]):
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.partition(".")[0]] = item.name if item.asname else item.name.partition(".")[0]
            return
        prefix = node.module or ""
        if node.level:
            package = self.name.split(".")
            if not self.path.endswith("__init__.py"):
                package = package[:-1]
            if node.level > 1:
                package = package[:max(0, len(package) + 1 - node.level)]
            prefix = ".".join(part for part in [*package, prefix] if part)
        for item in node.names:
            aliases[item.asname or item.name] = ".".join(x for x in [prefix, item.name] if x)


@dataclass
class Registration:
    module: Module
    handler_module: Module
    function: Function
    declaration: ast.AST
    instance: str
    kind: str
    name: str
    readonly: bool | None
    destructive: bool | None
    scope_calls: tuple = ()
    description: str = ""
    lowlevel_dispatcher: bool = False
    owner_class: str | None = None


@dataclass
class ListHandler:
    module: Module
    handler_module: Module
    function: Function
    declaration: ast.AST
    instance: str
    kind: str
    decorator_attr: str


class Index:
    def __init__(self, modules: list[Module], tick: Callable):
        self.modules = {m.name: m for m in modules}
        self.by_path = {m.path: m for m in modules}
        self.functions: dict[str, tuple[Module, Function]] = {}
        self.classes: dict[str, tuple[Module, ast.ClassDef]] = {}
        self.method_owners = {}
        self.instances: dict[str, tuple[Module, str, str]] = {}
        self.unverified_instances: set[str] = set()
        self.registrations: list[Registration] = []
        self.list_handlers: list[ListHandler] = []
        self.unresolved: list[tuple[str, int]] = []
        self.declared_capabilities: dict[str, dict[str, set[str]]] = {}
        self._visited_functions: set[tuple[str, int]] = set()
        self.instance_aliases = {}
        self._known_regs = set()
        self._known_list_handlers: set = set()
        self.tick = tick
        for mod in modules:
            for node in mod.tree.body:
                tick()
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    mod.add_import(node, mod.aliases)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    mod.definitions[node.name] = node
                    self.functions[f"{mod.name}.{node.name}"] = mod, node
                elif isinstance(node, ast.ClassDef):
                    owner = f"{mod.name}.{node.name}"
                    self.classes[owner] = mod, node
                    for method in node.body:
                        if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            self.method_owners[(mod.name, method.lineno)] = owner
                elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        if isinstance(target, ast.Name):
                            mod.assignments[target.id] = node.value
        for mod in modules:
            for name, value in mod.assignments.items():
                tick()
                if not isinstance(value, ast.Call):
                    continue
                self._register_instance(mod, value, f"{mod.name}.{name}", name)
        for mod in modules:
            for name, value in mod.assignments.items():
                if isinstance(value, (ast.Name, ast.Attribute)):
                    target = self.resolve(mod, dotted(value))
                    if target in self.instances:
                        self.instance_aliases[f"{mod.name}.{name}"] = target
        for mod in modules:
            self._scope(mod, mod.tree.body, {}, (), ())
        for mod in modules:
            for stmt in mod.tree.body:
                tick()
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    ident = (mod.path, stmt.lineno)
                    if ident not in self._visited_functions and self._contains_server_constructor(mod, stmt):
                        self._visited_functions.add(ident)
                        self._scope(
                            mod, stmt.body, {},
                            ((mod.path, stmt.lineno, stmt.col_offset + 1),), (ident,),
                        )
        for owner_class, (mod, cls) in self.classes.items():
            class_bindings: dict[str, str] = {}
            for m in cls.body:
                if not isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                m_calls = ((mod.path, m.lineno, m.col_offset + 1),)
                local_servers: dict[str, str] = {}
                for stmt in iter_scope_statements(m.body):
                    tick()
                    if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                        inst: str | None = None
                        if isinstance(stmt.value, ast.Call):
                            self_target = next(
                                (
                                    t.attr
                                    for t in targets
                                    if isinstance(t, ast.Attribute)
                                    and isinstance(t.value, ast.Name)
                                    and t.value.id == "self"
                                ),
                                None,
                            )
                            if self_target is not None:
                                inst_key = f"{owner_class}.self.{self_target}"
                                binding_name = self_target
                            else:
                                name_target = next(
                                    (t.id for t in targets if isinstance(t, ast.Name)),
                                    None,
                                )
                                if name_target is None:
                                    continue
                                inst_key = f"{mod.name}.{m_calls!r}.{name_target}"
                                binding_name = name_target
                            inst = self._register_instance(mod, stmt.value, inst_key, binding_name)
                        elif isinstance(stmt.value, (ast.Name, ast.Attribute)):
                            src = dotted(stmt.value)
                            if src in local_servers:
                                inst = local_servers[src]
                            elif src in class_bindings:
                                inst = class_bindings[src]
                            elif src:
                                resolved_src = self.resolve(mod, src)
                                resolved_src = self.instance_aliases.get(resolved_src, resolved_src)
                                if resolved_src in self.instances:
                                    inst = resolved_src
                        if inst:
                            for t in targets:
                                if isinstance(t, ast.Name):
                                    local_servers[t.id] = inst
                                elif isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                                    class_bindings[f"self.{t.attr}"] = inst
            if class_bindings:
                for m in cls.body:
                    if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        ident = (mod.path, m.lineno)
                        if ident not in self._visited_functions:
                            self._visited_functions.add(ident)
                            self._scope(
                                mod, m.body, class_bindings,
                                ((mod.path, m.lineno, m.col_offset + 1),), (ident,),
                                owner_class=owner_class,
                            )

    def _contains_server_constructor(self, mod: Module, node: ast.AST) -> bool:
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                constructor = mod.qualify(dotted(child.func))
                if constructor in SERVER_TYPES or constructor in UNVERIFIED_SERVER_TYPES:
                    return True
        return False

    def _resolve_handler(self, mod: Module, expr: ast.AST | None, *,
                         bindings=None, local_functions=None, owner_class: str | None = None):
        if expr is None:
            return None
        if owner_class and isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name) and expr.value.id == "self":
            return self.method(owner_class, expr.attr)
        name = dotted(expr)
        if not name:
            return None
        if bindings and name in bindings:
            target = self.functions.get(bindings[name])
            if target:
                return target
        if local_functions and name in local_functions:
            target = self.functions.get(local_functions[name])
            if target:
                return target
        return self.functions.get(self.resolve(mod, name))

    def _static_string(
        self,
        mod: Module,
        expr: ast.AST | None,
        local_assigns: dict[str, ast.expr],
        *,
        max_len: int = 512,
        _seen: frozenset[str] = frozenset(),
        _memo: dict[tuple[int, str], str] | None = None,
        _steps: list[int] | None = None,
    ) -> str | None:
        self.tick()
        if expr is None or len(_seen) > 32:
            return None
        if _memo is None:
            _memo = {}
        if _steps is None:
            _steps = [0]
        _steps[0] += 1
        if _steps[0] > 512:
            return None
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value if len(expr.value) <= max_len else None
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left = self._static_string(
                mod, expr.left, local_assigns,
                max_len=max_len, _seen=_seen, _memo=_memo, _steps=_steps,
            )
            if left is None or len(left) > max_len:
                return None
            right = self._static_string(
                mod, expr.right, local_assigns,
                max_len=max_len - len(left), _seen=_seen, _memo=_memo, _steps=_steps,
            )
            if right is None or len(left) + len(right) > max_len:
                return None
            return left + right
        if isinstance(expr, ast.JoinedStr):
            parts: list[str] = []
            total_len = 0
            for part in expr.values:
                self.tick()
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    val = part.value
                elif isinstance(part, ast.FormattedValue) and part.conversion == -1 and part.format_spec is None:
                    val = self._static_string(
                        mod, part.value, local_assigns,
                        max_len=max_len - total_len, _seen=_seen, _memo=_memo, _steps=_steps,
                    )
                    if val is None:
                        return None
                else:
                    return None
                total_len += len(val)
                if total_len > max_len:
                    return None
                parts.append(val)
            return "".join(parts)
        if isinstance(expr, ast.Name):
            memo_key = (id(mod), expr.id)
            if memo_key in _memo:
                cached = _memo[memo_key]
                return cached if len(cached) <= max_len else None
            if expr.id in _seen:
                return None
            target = local_assigns.get(expr.id)
            if target is not None:
                val = self._static_string(
                    mod, target, local_assigns,
                    max_len=max_len, _seen=_seen | {expr.id}, _memo=_memo, _steps=_steps,
                )
                if val is not None:
                    _memo[memo_key] = val
                return val
            return None
        if isinstance(expr, ast.Attribute):
            target_expr = expr.value if expr.attr == "value" and isinstance(expr.value, ast.Attribute) else expr
            cls_name = dotted(target_expr.value)
            member_name = target_expr.attr
            if cls_name:
                cls_key = self.resolve(mod, cls_name)
                if cls_key in self.classes:
                    cls_mod, cls_node = self.classes[cls_key]
                    guard_key = f"{cls_key}.{member_name}"
                    memo_key = (id(cls_mod), guard_key)
                    if memo_key in _memo:
                        cached = _memo[memo_key]
                        return cached if len(cached) <= max_len else None
                    if guard_key in _seen:
                        return None
                    for stmt in cls_node.body:
                        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                            if any(isinstance(t, ast.Name) and t.id == member_name for t in targets):
                                val = self._static_string(
                                    cls_mod, stmt.value, cls_mod.assignments,
                                    max_len=max_len, _seen=_seen | {guard_key}, _memo=_memo, _steps=_steps,
                                )
                                if val is not None:
                                    _memo[memo_key] = val
                                return val
        return None

    def _extract_declared_names(
        self,
        mod: Module,
        fn: Function,
        kind: str,
        enclosing_assigns: dict[str, ast.expr],
        enclosing_aliases: dict[str, str] | None = None,
    ) -> set[str]:
        calls, local_assigns, _, _ = collect_returned_capability_calls(
            mod,
            fn,
            kind,
            enclosing_assigns=enclosing_assigns,
            enclosing_aliases=enclosing_aliases,
            tick=self.tick,
        )
        names: set[str] = set()
        for node in calls:
            name_expr = argument(node, "name", 0)
            resolved = self._static_string(mod, name_expr, local_assigns)
            if resolved:
                names.add(resolved)
        return names

    def _record_list_handler(
        self,
        mod: Module,
        decl_node: ast.AST,
        handler: tuple[Module, Function],
        instance: str,
        decorator_attr: str,
        enclosing_assigns: dict[str, ast.expr],
        enclosing_aliases: dict[str, str] | None = None,
    ) -> None:
        list_kind = LIST_DECORATOR_KINDS[decorator_attr]
        h_mod, h_fn = handler
        lh_key = (
            instance, list_kind, mod.path, decl_node.lineno, decl_node.col_offset,
            h_mod.path, h_fn.lineno,
        )
        if lh_key not in self._known_list_handlers:
            self._known_list_handlers.add(lh_key)
            self.list_handlers.append(
                ListHandler(mod, h_mod, h_fn, decl_node, instance, list_kind, decorator_attr)
            )
        extra_assigns = enclosing_assigns if h_mod is mod else {}
        extra_aliases = enclosing_aliases if h_mod is mod else None
        names = self._extract_declared_names(h_mod, h_fn, list_kind, extra_assigns, extra_aliases)
        if names:
            self.declared_capabilities.setdefault(instance, {}).setdefault(list_kind, set()).update(names)

    def _register_instance(self, mod, call, instance, binding):
        constructor = mod.qualify(dotted(call.func))
        framework = SERVER_TYPES.get(constructor) or UNVERIFIED_SERVER_TYPES.get(constructor)
        if framework is None:
            return None
        title = literal(argument(call, "name", 0))
        self.instances.setdefault(instance, (mod, framework, title if isinstance(title, str) else binding))
        if constructor in UNVERIFIED_SERVER_TYPES:
            self.unverified_instances.add(instance)
        return instance

    def _scope(self, mod, statements, supplied, calls, active, *, owner_class=None, enclosing_aliases=None):
        """Resolve registration inside explicitly called first-party server factories."""
        env = supplied.copy()
        local_assigns: dict[str, ast.expr] = {}
        scope_aliases: dict[str, str] = dict(enclosing_aliases) if enclosing_aliases else {}
        functions = {}
        for stmt in statements:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbol = f"{mod.name}.@{stmt.lineno}.{stmt.name}" if calls else f"{mod.name}.{stmt.name}"
                functions[stmt.name] = symbol
                self.functions[symbol] = mod, stmt

        def symbol(expr):
            name = dotted(expr)
            return env.get(name, functions.get(name, self.resolve(mod, name)))

        def resolve_call(call, binding):
            qualified_call = qualify_with_aliases(scope_aliases, mod.qualify(dotted(call.func)))
            if qualified_call in CORO_ASYNC_RUNNERS and call.args and isinstance(call.args[0], ast.Call):
                return resolve_call(call.args[0], None)
            if qualified_call in CALLABLE_ASYNC_RUNNERS and call.args:
                runner_target = self._resolve_handler(
                    mod, call.args[0], bindings=env, local_functions=functions, owner_class=owner_class
                )
                if runner_target and len(calls) < 12:
                    owner, fn = runner_target
                    ident = owner.path, fn.lineno
                    if ident not in active:
                        self._visited_functions.add(ident)
                        params = [*fn.args.posonlyargs, *fn.args.args]
                        is_self_method = (
                            owner_class is not None
                            and isinstance(call.args[0], ast.Attribute)
                            and isinstance(call.args[0].value, ast.Name)
                            and call.args[0].value.id == "self"
                        )
                        args: dict[str, str] = {}
                        if is_self_method:
                            args.update({k: v for k, v in env.items() if k.startswith("self.")})
                            if params and params[0].arg == "self":
                                params = params[1:]
                        args.update({p.arg: symbol(a) for p, a in zip(params, call.args[1:])})
                        site = (mod.path, call.lineno, call.col_offset + 1)
                        return self._scope(
                            owner, fn.body, args, (*calls, site), (*active, ident),
                            owner_class=owner_class if is_self_method else None,
                            enclosing_aliases=scope_aliases if owner is mod else None,
                        )
                return None
            if binding:
                if owner_class and binding.startswith("self."):
                    instance = f"{owner_class}.{binding}"
                else:
                    instance = f"{mod.name}.{calls!r}.{binding}" if calls else f"{mod.name}.{binding}"
                if instance := self._register_instance(mod, call, instance, binding):
                    return instance
            target = self.functions.get(symbol(call.func))
            if target and len(calls) < 12:
                owner, fn = target
                ident = owner.path, fn.lineno
                if ident not in active:
                    self._visited_functions.add(ident)
                    params = [*fn.args.posonlyargs, *fn.args.args]
                    args = {p.arg: symbol(a) for p, a in zip(params, call.args)}
                    args.update({kw.arg: symbol(kw.value) for kw in call.keywords if kw.arg})
                    site = (mod.path, call.lineno, call.col_offset + 1)
                    return self._scope(
                        owner, fn.body, args, (*calls, site), (*active, ident),
                        enclosing_aliases=scope_aliases if owner is mod else None,
                    )
            return None

        for stmt in statements:
            self.tick()
            if isinstance(stmt, (ast.Import, ast.ImportFrom)) and calls:
                mod.add_import(stmt, scope_aliases)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        local_assigns[t.id] = stmt.value
                        value = resolve_call(stmt.value, t.id) if isinstance(stmt.value, ast.Call) else symbol(stmt.value)
                        if value:
                            env[t.id] = value
                            if not calls and value in self.instances:
                                self.instance_aliases[f"{mod.name}.{t.id}"] = value
                    elif owner_class and isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                        if isinstance(stmt.value, ast.Call):
                            inst = resolve_call(stmt.value, f"self.{t.attr}")
                        else:
                            inst = symbol(stmt.value)
                        if inst:
                            env[f"self.{t.attr}"] = inst
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in stmt.decorator_list:
                    dec_fn = dec.func if isinstance(dec, ast.Call) else dec
                    if isinstance(dec_fn, ast.Attribute) and dec_fn.attr in LIST_DECORATOR_KINDS:
                        owner = dotted(dec_fn.value)
                        instance = env.get(owner, self.resolve(mod, owner))
                        instance = self.instance_aliases.get(instance, instance)
                        if instance in self.instances:
                            self._record_list_handler(
                                mod, dec, (mod, stmt), instance, dec_fn.attr, local_assigns, scope_aliases
                            )
                    else:
                        attr = dec_fn.attr if isinstance(dec_fn, ast.Attribute) else None
                        self.register(
                            mod, dec, (mod, stmt),
                            bindings=env, scope_calls=calls,
                            owner_class=owner_class,
                            lowlevel_dispatcher=(attr in LOWLEVEL_DISPATCHER_ATTRS),
                        )
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                if isinstance(call.func, ast.Attribute) and call.func.attr == "add_tool":
                    target_expr = argument(call, "fn", 0) or argument(call, "tool")
                    handler = self._resolve_handler(
                        mod, target_expr, bindings=env, local_functions=functions, owner_class=owner_class
                    )
                    self.register(mod, call, handler, bindings=env, scope_calls=calls, owner_class=owner_class)
                elif isinstance(call.func, ast.Call) and isinstance(call.func.func, ast.Attribute) and call.args:
                    inner_call = call.func
                    attr = inner_call.func.attr
                    if attr in LIST_DECORATOR_KINDS:
                        owner = dotted(inner_call.func.value)
                        instance = env.get(owner, self.resolve(mod, owner))
                        instance = self.instance_aliases.get(instance, instance)
                        if instance in self.instances:
                            handler = self._resolve_handler(
                                mod, call.args[0], bindings=env, local_functions=functions, owner_class=owner_class
                            )
                            if handler:
                                self._record_list_handler(
                                    mod, inner_call, handler, instance, attr, local_assigns, scope_aliases
                                )
                            elif (mod.path, call.lineno) not in self.unresolved:
                                self.unresolved.append((mod.path, call.lineno))
                    elif attr in REGISTRATIONS:
                        handler = self._resolve_handler(
                            mod, call.args[0], bindings=env, local_functions=functions, owner_class=owner_class
                        )
                        self.register(
                            mod, inner_call, handler,
                            bindings=env, scope_calls=calls, owner_class=owner_class,
                            lowlevel_dispatcher=(attr in LOWLEVEL_DISPATCHER_ATTRS),
                        )
                    else:
                        resolve_call(call, None)
                else:
                    resolve_call(call, None)
            elif isinstance(stmt, ast.If):
                known = literal(stmt.test)
                paths = (stmt.body if known else stmt.orelse,) if isinstance(known, bool) else (stmt.body, stmt.orelse)
                for body in paths:
                    self._scope(
                        mod, body, env, calls, active,
                        owner_class=owner_class, enclosing_aliases=scope_aliases,
                    )
            elif isinstance(stmt, ast.Return):
                return resolve_call(stmt.value, None) if isinstance(stmt.value, ast.Call) else symbol(stmt.value)
        return None

    def resolve(self, mod: Module, name: str) -> str:
        return mod.qualify(name) if name.partition(".")[0] in mod.aliases else f"{mod.name}.{name}"

    def register(self, mod: Module, node: ast.expr, handler, *, bindings=None, scope_calls=(),
                 owner_class: str | None = None, lowlevel_dispatcher: bool = False):
        call = node if isinstance(node, ast.Call) else None
        fn = node.func if call else node
        if not isinstance(fn, ast.Attribute) or fn.attr not in REGISTRATIONS:
            return
        owner = dotted(fn.value)
        instance = (bindings or {}).get(owner, self.resolve(mod, owner))
        instance = self.instance_aliases.get(instance, instance)
        if instance not in self.instances:
            return
        if fn.attr == "add_tool" and call and handler is None:
            target = argument(call, "fn", 0) or argument(call, "tool")
            handler = self._resolve_handler(mod, target, bindings=bindings, owner_class=owner_class)
        if not handler:
            if (mod.path, node.lineno) not in self.unresolved:
                self.unresolved.append((mod.path, node.lineno))
            return
        kind = LOWLEVEL_DISPATCHER_ATTRS.get(fn.attr, "tool" if fn.attr == "add_tool" else fn.attr)
        handler_module, function = handler
        key = (instance, kind, mod.path, node.lineno, node.col_offset, handler_module.path, function.lineno)
        if key in self._known_regs:
            return
        is_dispatcher = lowlevel_dispatcher or (fn.attr in LOWLEVEL_DISPATCHER_ATTRS)
        name = literal(argument(call, "name")) if call else None
        annotation = argument(call, "annotations") if call else None
        if isinstance(annotation, ast.Name):
            annotation = mod.assignments.get(annotation.id)
        hints = {}
        if isinstance(annotation, ast.Call) and mod.qualify(dotted(annotation.func)).rsplit(".", 1)[-1] in {"ToolAnnotations", "dict"}:
            hints = {kw.arg: literal(kw.value) for kw in annotation.keywords}
        elif isinstance(annotation, ast.Dict):
            hints = {literal(k): literal(v) for k, v in zip(annotation.keys, annotation.values)}
        dec_desc = literal(argument(call, "description")) if call else None
        doc = ast.get_docstring(function) or ""
        description = "\n".join(
            part.strip() for part in (dec_desc, doc) if isinstance(part, str) and part.strip()
        )
        self.registrations.append(Registration(
            mod, handler_module, function, node, instance, kind,
            name if isinstance(name, str) else function.name,
            hints.get("readOnlyHint"), hints.get("destructiveHint"), scope_calls, description,
            lowlevel_dispatcher=is_dispatcher, owner_class=owner_class,
        ))
        self._known_regs.add(key)

    def class_lineage(self, name):
        pending = [name]
        visited = set()
        while pending:
            current = pending.pop()
            if current in visited or current not in self.classes:
                continue
            visited.add(current)
            module, cls = self.classes[current]
            yield module, cls
            pending.extend(self.resolve(module, self.base_name(base)) for base in reversed(cls.bases))

    @staticmethod
    def base_name(base):
        return dotted(base.value if isinstance(base, ast.Subscript) else base)

    def has_external_base(self, owner):
        builtin_bases = {"Exception", "BaseException", "dict", "list", "set", "tuple", "str", "int", "bytes"}
        for module, cls in self.class_lineage(owner):
            for base in cls.bases:
                name = self.base_name(base)
                if self.resolve(module, name) in self.classes:
                    continue
                if name in builtin_bases or name.partition(".")[0] in module.aliases:
                    return True
        return False

    def method(self, owner, name, *, after=""):
        for module, cls in self.class_lineage(owner):
            if after:
                if after == f"{module.name}.{cls.name}":
                    after = ""
                continue
            for stmt in cls.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name == name:
                    return module, stmt
        return None

    def method_names(self, owner):
        seen = set()
        for _, cls in self.class_lineage(owner):
            for stmt in cls.body:
                self.tick()
                if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) or stmt.name in seen:
                    continue
                seen.add(stmt.name)
                yield stmt.name

    def server_ids(self, snapshot_id: str) -> dict[str, str]:
        return {key: snapshot_id if len(self.instances) == 1 else stable_sha256_id([snapshot_id, mod.path, key])
                for key, (mod, _, _) in self.instances.items()}


def module_name(path: str) -> str:
    name = posixpath.splitext(path)[0].replace("/", ".")
    if name.startswith("src."):
        name = name[4:]
    return name.removesuffix(".__init__")
