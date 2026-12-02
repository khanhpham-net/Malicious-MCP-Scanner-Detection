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
LOWLEVEL_CTOR_KWARGS = {"on_call_tool": "tool", "on_read_resource": "resource", "on_get_prompt": "prompt"}
LIST_DECORATOR_KINDS = {
    "list_tools": "tool",
    "list_resources": "resource",
    "list_resource_templates": "resource",
    "list_prompts": "prompt",
}
ASYNC_RUNNERS = {"asyncio.run", "anyio.run", "trio.run"}
_CAPABILITY_CTOR_LEAVES = {
    "tool": {"Tool"},
    "resource": {"Resource", "ResourceTemplate"},
    "prompt": {"Prompt"},
}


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
        head, sep, tail = name.partition(".")
        return self.aliases.get(head, head) + sep + tail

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
        self.unresolved: list[tuple[str, int]] = []
        self.declared_capabilities: dict[str, dict[str, set[str]]] = {}
        self._visited_functions: set[tuple[str, int]] = set()
        self.instance_aliases = {}
        self._known_regs = set()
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
                m_local_funcs: dict[str, str] = {}
                for stmt in m.body:
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        sym = f"{mod.name}.@{stmt.lineno}.{stmt.name}"
                        m_local_funcs[stmt.name] = sym
                        self.functions[sym] = mod, stmt
                for node in ast.walk(m):
                    tick()
                    if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
                        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                        for t in targets:
                            if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                                inst_key = f"{owner_class}.self.{t.attr}"
                                inst = self._register_instance(
                                    mod, node.value, inst_key, t.attr,
                                    local_functions=m_local_funcs,
                                    scope_calls=m_calls,
                                    owner_class=owner_class,
                                )
                                if inst:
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

    def _static_string(self, mod: Module, expr: ast.AST | None,
                       local_assigns: dict[str, ast.expr],
                       _seen: frozenset[str] = frozenset()) -> str | None:
        if expr is None:
            return None
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value
        if isinstance(expr, ast.JoinedStr):
            parts: list[str] = []
            for part in expr.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    parts.append(part.value)
                elif isinstance(part, ast.FormattedValue) and part.conversion == -1 and part.format_spec is None:
                    val = self._static_string(mod, part.value, local_assigns, _seen)
                    if val is None:
                        return None
                    parts.append(val)
                else:
                    return None
            return "".join(parts)
        if isinstance(expr, ast.Name):
            if expr.id in _seen:
                return None
            target = local_assigns.get(expr.id)
            if target is not None:
                return self._static_string(mod, target, local_assigns, _seen | {expr.id})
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
                    if guard_key in _seen:
                        return None
                    for stmt in cls_node.body:
                        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                            if any(isinstance(t, ast.Name) and t.id == member_name for t in targets):
                                return self._static_string(
                                    cls_mod, stmt.value, cls_mod.assignments, _seen | {guard_key}
                                )
        return None

    def _extract_declared_names(self, mod: Module, fn: Function, kind: str,
                                enclosing_assigns: dict[str, ast.expr]) -> set[str]:
        target_leaves = _CAPABILITY_CTOR_LEAVES.get(kind)
        if not target_leaves:
            return set()
        local_assigns = dict(mod.assignments)
        local_assigns.update(enclosing_assigns)
        for node in ast.walk(fn):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        local_assigns[t.id] = node.value
        roots: list[ast.AST] = list(fn.body)
        seen_names: set[str] = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Name):
                name_id = node.value.id
                if name_id in local_assigns and name_id not in seen_names:
                    seen_names.add(name_id)
                    roots.append(local_assigns[name_id])
        queue = list(roots)
        while queue:
            cur = queue.pop()
            for node in ast.walk(cur):
                if isinstance(node, ast.Name) and node.id in local_assigns and node.id not in seen_names:
                    seen_names.add(node.id)
                    expr = local_assigns[node.id]
                    roots.append(expr)
                    queue.append(expr)
        names: set[str] = set()
        for root in roots:
            for node in ast.walk(root):
                if isinstance(node, ast.Call):
                    leaf = dotted(node.func).rsplit(".", 1)[-1]
                    if leaf in target_leaves:
                        name_expr = argument(node, "name", 0)
                        resolved = self._static_string(mod, name_expr, local_assigns)
                        if resolved:
                            names.add(resolved)
        return names

    def _register_instance(self, mod, call, instance, binding, *,
                           bindings=None, local_functions=None, scope_calls=(),
                           owner_class: str | None = None):
        constructor = mod.qualify(dotted(call.func))
        framework = SERVER_TYPES.get(constructor) or UNVERIFIED_SERVER_TYPES.get(constructor)
        if framework is None:
            return None
        title = literal(argument(call, "name", 0))
        self.instances.setdefault(instance, (mod, framework, title if isinstance(title, str) else binding))
        if constructor in UNVERIFIED_SERVER_TYPES:
            self.unverified_instances.add(instance)
        if framework == "mcp":
            for kw in call.keywords:
                if kw.arg not in LOWLEVEL_CTOR_KWARGS:
                    continue
                kind = LOWLEVEL_CTOR_KWARGS[kw.arg]
                handler = self._resolve_handler(
                    mod, kw.value,
                    bindings=bindings, local_functions=local_functions, owner_class=owner_class,
                )
                if not handler:
                    if (mod.path, call.lineno) not in self.unresolved:
                        self.unresolved.append((mod.path, call.lineno))
                    continue
                handler_module, function = handler
                key = (instance, kind, mod.path, call.lineno, call.col_offset,
                       handler_module.path, function.lineno)
                if key in self._known_regs:
                    continue
                doc = ast.get_docstring(function) or ""
                self.registrations.append(Registration(
                    mod, handler_module, function, call, instance, kind, function.name,
                    None, None, scope_calls, doc.strip(),
                    lowlevel_dispatcher=True, owner_class=owner_class,
                ))
                self._known_regs.add(key)
        return instance

    def _scope(self, mod, statements, supplied, calls, active, *, owner_class=None):
        """Resolve registration inside explicitly called first-party server factories."""
        env = supplied.copy()
        local_assigns: dict[str, ast.expr] = {}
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
            if mod.qualify(dotted(call.func)) in ASYNC_RUNNERS and call.args and isinstance(call.args[0], ast.Call):
                return resolve_call(call.args[0], None)
            if binding:
                if owner_class and binding.startswith("self."):
                    instance = f"{owner_class}.{binding}"
                else:
                    instance = f"{mod.name}.{calls!r}.{binding}" if calls else f"{mod.name}.{binding}"
                if instance := self._register_instance(
                    mod, call, instance, binding,
                    bindings=env, local_functions=functions, scope_calls=calls, owner_class=owner_class,
                ):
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
                    return self._scope(owner, fn.body, args, (*calls, site), (*active, ident))
            return None

        for stmt in statements:
            self.tick()
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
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
                            list_kind = LIST_DECORATOR_KINDS[dec_fn.attr]
                            names = self._extract_declared_names(mod, stmt, list_kind, local_assigns)
                            if names:
                                self.declared_capabilities.setdefault(instance, {}).setdefault(list_kind, set()).update(names)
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
                                list_kind = LIST_DECORATOR_KINDS[attr]
                                h_mod, h_fn = handler
                                extra_assigns = local_assigns if h_mod is mod else {}
                                names = self._extract_declared_names(h_mod, h_fn, list_kind, extra_assigns)
                                if names:
                                    self.declared_capabilities.setdefault(instance, {}).setdefault(list_kind, set()).update(names)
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
                    self._scope(mod, body, env, calls, active, owner_class=owner_class)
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
