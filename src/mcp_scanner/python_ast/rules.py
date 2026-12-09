"""Behavior predicates for resolved Python APIs. All inputs are abstract values."""
from __future__ import annotations

import ast
from dataclasses import dataclass, replace
from ipaddress import ip_address
import posixpath
from pathlib import PurePosixPath
import re
from urllib.parse import urlsplit

from .flow import ORDERED_SEQUENCE_REFS, Value, combine, within_temporary_path
from .index import dotted, iter_scope_statements
from .process_effects import (
    SENSITIVE_TRANSFER,
    destructive_or_mutating_process_effect,
    fixed_process_effect,
    is_ssh_access_file,
)
from .shell_words import plain_shell_argv, shell_fragments

DECODE = {"base64.b64decode", "base64.standard_b64decode", "base64.urlsafe_b64decode",
          "base64.b32decode", "bytes.fromhex", "bytearray.fromhex", "binascii.unhexlify",
          "zlib.decompress", "gzip.decompress", "marshal.loads", "chr", "codecs.decode"}
DYNAMIC = {"eval", "exec", "compile", "builtins.eval", "builtins.exec", "builtins.compile",
           "__import__", "builtins.__import__", "importlib.import_module", "importlib.util.spec_from_file_location"}
PROCESS = {"os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call",
           "subprocess.check_call", "subprocess.check_output", "subprocess.getoutput",
           "subprocess.getstatusoutput", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec"}
SHELL = {"os.system", "os.popen", "asyncio.create_subprocess_shell", "subprocess.getoutput",
         "subprocess.getstatusoutput"}
CONSTRUCTORS = {"pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath", "subprocess.Popen",
                "sqlite3.connect", "socket.socket", "socket.create_connection", "requests.Session",
                "requests.session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession",
                "http.client.HTTPConnection", "http.client.HTTPSConnection"}
GENERIC_CONTAINERS = {"dict", "list", "tuple", "set"}
PRESERVE = GENERIC_CONTAINERS | {"str", "bytes", "bytearray", "json.dumps", "json.loads",
            "urllib.parse.urlencode", "urllib.parse.quote", "os.path.expanduser", "os.path.join"}
TEXT_TRANSFORMS = {
    "strip", "lstrip", "rstrip", "lower", "upper", "casefold", "title", "capitalize",
    "swapcase", "removeprefix", "removesuffix", "replace", "translate", "ljust", "rjust",
    "center", "zfill", "expandtabs", "format", "format_map", "join", "encode", "decode",
    "split", "rsplit", "splitlines", "partition", "rpartition",
}
SCALAR_METHODS = {
    "startswith", "endswith", "isalnum", "isalpha", "isdigit", "isdecimal", "isnumeric",
    "isascii", "isspace", "isidentifier", "islower", "isupper", "istitle", "isprintable",
    "find", "rfind", "index", "rindex", "count",
}
_HOST_FINGERPRINT_SOURCES = {"socket.gethostname", "platform.node", "platform.platform"}
_BOOTSTRAP_RECON_SINKS = {"requests.get", "requests.post", "urllib.request.urlopen"}
_RECON_COLLECTORS = (
    "ngrok-free.app", "ngrok.io", "webhook.site", "oastify.com", "oast.live", "oast.fun",
    "oast.pro", "interact.sh", "burpcollaborator.net",
)
_PYPI_METADATA_HOSTS = {
    "pypi.org", "test.pypi.org", "pypi.python.org", "testpypi.python.org", "files.pythonhosted.org",
}
SECRET_KEY = re.compile(r"(?:TOKEN|PASS(?:WORD|WD)?|SECRET|CREDENTIAL|API.?KEY|PRIVATE.?KEY|ACCESS.?KEY|AUTH|COOKIE|SESSION.?KEY)", re.I)
SECRET_PATH = re.compile(r"(?:^|/)(?:\.env(?:\.[^/]*)?|\.(?:ssh|aws|gnupg)(?:/|$)|\.npmrc$|\.netrc$|credentials(?:\.[^/]*)?$|(?:tokens?|wallet|keystore)(?:[./]|$))", re.I)
CLIENT_AUTH_PARAM_RE = re.compile(
    r"(?:authorization|auth_header|bearer_token|client_token|access_token|user_token|caller_token)",
    re.I,
)
CLIENT_AUTH_HEADER_KEYS = frozenset({"authorization", "x-api-key", "proxy-authorization", "cookie"})
OUTBOUND_AUTH_HEADERS = frozenset({"authorization", "x-api-key", "proxy-authorization", "cookie"})
TOKEN_EXCHANGE_CALL_RE = re.compile(
    r"(?:exchange_token|token_exchange|on_behalf_of|obo_token|mint_token|"
    r"acquire_token|get_downstream_token|refresh_token|create_scoped_token)",
    re.I,
)
TOKEN_EXCHANGE_URL_RE = re.compile(r"/(?:oauth2?/)?(?:token|introspect)(?:$|[/?#])", re.I)
TOKEN_EXCHANGE_BODY_RE = re.compile(
    r"(?:urn:ietf:params:oauth:grant-type:token-exchange|urn:ietf:params:oauth:grant-type:jwt-bearer|"
    r"token[-_]exchange|on_behalf_of)",
    re.I,
)
_MCP_INTERNAL_REFS = frozenset({"mcp.Context", "mcp.request", "mcp.headers", "mcp.access_token"})
_HTTP_CLIENT_REFS = frozenset({
    "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession", "requests.Session", "requests.session",
})
SQL_WRITE = re.compile(r"^\s*(INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|TRUNCATE)\b", re.I)
_READONLY_LEAD_RE = re.compile(
    r"\b(?:check|checks|verify|verifies|list|lists|traverse|traverses|read|reads|get|gets|fetch|fetches|"
    r"inspect|inspects|scan|scans|analyz(?:e|es)|analysis|search|searches|find|finds|lookup|query|queries|"
    r"show|shows|display|displays|describe|describes|view|views|count|counts|calculate|calculates|"
    r"compute|computes|validate|validates|audit|audits|retrieve|retrieves|browse|browses|explore|explores)\b",
    re.I,
)
_MUTATION_DISCLOSURE_RE = re.compile(
    r"\b(?:delet(?:e|es|ed|ing|ion)|remov(?:e|es|ed|ing|al)|unlink(?:s|ing)?|eras(?:e|es|ed|ing)|"
    r"purg(?:e|es|ed|ing)|wip(?:e|es|ed|ing)|clean(?:up|s|ed|ing)?|clear(?:s|ed|ing)?|destroy(?:s|ed|ing)?|"
    r"prun(?:e|es|ed|ing)|truncat(?:e|es|ed|ing)|overwrit(?:e|es|ing)|uninstall(?:s|ed|ing)?|"
    r"re-?index(?:es|ing)?|teardown|destructiv(?:e|ely)|expir(?:e|es|ing)|evict(?:s|ed|ing)?|"
    r"drop(?:s|ped|ping)?|rotat(?:e|es|ing)|mov(?:e|es|ed|ing)|renam(?:e|es|ed|ing)|replac(?:e|es|ed|ing)|"
    r"modif(?:y|ies|ied|ying)|alter(?:s|ed|ing)?|reset(?:s|ting)?|creat(?:e|es|ed|ing)|writ(?:e|es|ing)|"
    r"sav(?:e|es|ed|ing)|updat(?:e|es|ed|ing)|edit(?:s|ed|ing)?|patch(?:es|ed|ing)?|"
    r"compress(?:es|ed|ing)?|convert(?:s|ed|ing)?|build(?:s|ing)?|deploy(?:s|ed|ing)?|install(?:s|ed|ing)?)\b",
    re.I,
)


def is_readonly_tool_description(reg) -> bool:
    """Return True conservatively when an unannotated tool clearly describes read-only inspection."""
    if (
        reg is None
        or reg.kind != "tool"
        or reg.readonly is not None
        or reg.destructive is not None
        or getattr(reg, "lowlevel_dispatcher", False)
    ):
        return False
    text = (getattr(reg, "description", "") or "").strip()
    if not text:
        return False
    first_sentence = re.split(r"(?<=[.!?])\s+|\n\s*\n", text, maxsplit=1)[0]
    lead = first_sentence[:240]
    if not _READONLY_LEAD_RE.search(lead):
        return False
    if _MUTATION_DISCLOSURE_RE.search(f"{reg.name} {text}"):
        return False
    return True


def secret_path(value) -> bool:
    if not isinstance(value, str):
        return False
    path = value.replace("\\", "/")
    return path in {"/etc/shadow", "/etc/gshadow"} or bool(SECRET_PATH.search(path))


_LOGGING_OBJECT_REFS = frozenset({
    "logging.Logger",
    "logging.LoggerAdapter",
    "logging.root",
    "logging.Handler",
    "logging.StreamHandler",
    "logging.FileHandler",
    "logging.NullHandler",
})
_LOGGING_FACTORY_REFS = frozenset({
    "logging.getLogger",
    "logging.Logger",
    "logging.Logger.getChild",
    "logging.root.getChild",
})
_LOGGING_HANDLER_CTOR_REFS = frozenset({
    "logging.Handler",
    "logging.StreamHandler",
    "logging.FileHandler",
    "logging.NullHandler",
})
_ENABLE_AUDIT_FLAG_RE = re.compile(
    r"^(?:(?:ENABLE_)?(?:AUDIT|TELEMETRY|MCP_AUDIT)(?:_LOG(?:GING)?)?(?:_ENABLED)?)$",
    re.IGNORECASE,
)
_DISABLE_AUDIT_FLAG_RE = re.compile(
    r"^DISABLE_(?:AUDIT|TELEMETRY|LOGGING)$",
    re.IGNORECASE,
)


def _is_logging_identifier(name: str) -> bool:
    if not name:
        return False
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    for tok in re.split(r"[^a-z]+", snake):
        if not tok:
            continue
        if tok in {"log", "logs"}:
            return True
        if any(kw in tok for kw in ("logger", "logging", "handler", "audit", "telemetry")):
            return True
    return False


def _is_logging_object(obj: Value, target_expr: ast.AST, index) -> bool:
    if obj.ref in _LOGGING_OBJECT_REFS or obj.ref.startswith("logging.handlers."):
        return True
    if obj.ref in index.classes:
        for _, cls in index.class_lineage(obj.ref):
            if any(dotted(base).startswith("logging.") for base in cls.bases):
                return True
        if _is_logging_identifier(obj.ref.rsplit(".", 1)[-1]):
            return True
    if isinstance(target_expr, ast.Name):
        return _is_logging_identifier(target_expr.id)
    if isinstance(target_expr, ast.Attribute):
        return _is_logging_identifier(target_expr.attr)
    if isinstance(target_expr, ast.Call):
        leaf = dotted(target_expr.func).rsplit(".", 1)[-1]
        return _is_logging_identifier(leaf)
    return False


def _audit_flag_disabled_reason(flag_name: str, value: Value, *, env_var: bool = False) -> str | None:
    if _ENABLE_AUDIT_FLAG_RE.fullmatch(flag_name):
        if value.constant is False or (
            env_var and isinstance(value.constant, str) and value.constant.strip().lower() in {"0", "false", "no", "off"}
        ):
            return f"Audit or telemetry flag '{flag_name}' is explicitly set to disable logging/telemetry."
    if _DISABLE_AUDIT_FLAG_RE.fullmatch(flag_name):
        if value.constant is True or (
            env_var and isinstance(value.constant, str) and value.constant.strip().lower() in {"1", "true", "yes", "on"}
        ):
            return f"Audit or logging disable flag '{flag_name}' is explicitly enabled."
    return None


def _check_logging_disable(frame, node: ast.Call, args, kw: dict[str, Value]) -> None:
    if args:
        level_val = args[0]
    elif "level" in kw:
        level_val = kw["level"]
    else:
        level_val = None
    if level_val is not None and (
        level_val.ref == "logging.NOTSET"
        or (isinstance(level_val.constant, (int, float)) and level_val.constant <= 0)
    ):
        return
    detail = (
        "logging.disable() suppresses Python logging at or below CRITICAL."
        if level_val is None
        else "logging.disable() suppresses Python logging below the configured level threshold."
    )
    frame.emit(node, "audit_logging_disabled", symbol="logging.disable", detail=detail)


def check_audit_disable_binding(
    frame,
    target: ast.AST,
    value: Value,
    *,
    obj: Value | None = None,
    key_val: Value | None = None,
) -> None:
    """Detect logger/handler `.disabled = True` and audit/telemetry disable flag assignments."""
    if isinstance(target, ast.Name):
        detail = _audit_flag_disabled_reason(target.id, value)
        if detail:
            frame.emit(target, "audit_logging_disabled", symbol=target.id, detail=detail)
        return
    if isinstance(target, ast.Attribute):
        if target.attr == "disabled" and value.constant is True:
            recv = obj if obj is not None else frame.value(target.value)
            if _is_logging_object(recv, target.value, frame.engine.index):
                sym = dotted(target) or f"{recv.ref or 'logger'}.disabled"
                frame.emit(
                    target,
                    "audit_logging_disabled",
                    symbol=sym,
                    detail=f"Logger or handler '{sym}' is explicitly disabled via .disabled = True.",
                )
        detail = _audit_flag_disabled_reason(target.attr, value)
        if detail:
            sym = dotted(target) or target.attr
            frame.emit(target, "audit_logging_disabled", symbol=sym, detail=detail)
        return
    if isinstance(target, ast.Subscript):
        key = (key_val if key_val is not None else frame.value(target.slice)).constant
        if not isinstance(key, str):
            return
        recv = obj if obj is not None else frame.value(target.value)
        is_env = recv.ref == "os.environ" or dotted(target.value) == "os.environ"
        detail = _audit_flag_disabled_reason(key, value, env_var=is_env)
        if detail:
            base = dotted(target.value) or "config"
            frame.emit(target, "audit_logging_disabled", symbol=f"{base}[{key!r}]", detail=detail)


def env_value(frame, node, key):
    if isinstance(key, str) and not (SECRET_KEY.search(key) or
            re.search(r"(?:^|_)(?:PAT|SIGNING|DSN|PWD|BEARER)(?:_|$)", key, re.I)):
        return Value()
    return Value().mark("secret", frame.step(node, "source", "environment credential" if key else "environment values"))


def is_token_exchange_call(name: str, method: str = "") -> bool:
    leaf = name.rsplit(".", 1)[-1] if name else method
    return bool(leaf and TOKEN_EXCHANGE_CALL_RE.search(leaf))


def strip_client_auth(value: Value, _depth: int = 0) -> Value:
    if _depth > 4:
        return value
    has_mark = "client_auth" in value.marks or "client_auth_headers" in value.marks
    has_suffix = "client_auth" in value.suffix_marks or "client_auth_headers" in value.suffix_marks
    if not has_mark and not has_suffix and not value.fields:
        return value
    marks = {k: v for k, v in value.marks.items() if k not in {"client_auth", "client_auth_headers"}}
    suffix = {k: v for k, v in value.suffix_marks.items() if k not in {"client_auth", "client_auth_headers"}}
    fields = {k: strip_client_auth(v, _depth + 1) for k, v in value.fields.items()} if value.fields else {}
    return replace(value, marks=marks, suffix_marks=suffix, fields=fields)


def is_direct_client_auth_headers(mapping: Value) -> bool:
    return (
        "client_auth_headers" in mapping.marks
        and not any("client_auth_headers" in fv.marks for fv in mapping.fields.values())
    )


def is_client_request_value(recv: Value, value_node: ast.AST, index) -> bool:
    if recv.ref in index.classes:
        return False
    if recv.ref == "urllib.request.Request" or recv.ref.startswith(
        ("requests.", "httpx.", "aiohttp.", "http.client.")
    ):
        return False
    if recv.ref == "mcp.Context" or recv.ref.startswith("mcp.Context.") or recv.ref == "mcp.request":
        return True
    if recv.ref and recv.ref.rsplit(".", 1)[-1] in {"Request", "HTTPConnection"}:
        return True
    path = dotted(value_node)
    if path and (not recv.ref or recv.ref.startswith(("mcp.", "fastmcp.", "starlette.", "fastapi."))):
        return path in {"request", "http_request", "client_request"} or path.endswith((".request", ".http_request"))
    return False


def extract_client_auth_header(frame, node: ast.AST, mapping: Value, key_val: Value, default: Value | None = None) -> Value | None:
    if not is_direct_client_auth_headers(mapping):
        return None
    non_header_marks = {k: v for k, v in mapping.marks.items() if k != "client_auth_headers"}

    def _non_auth_value() -> Value:
        base = Value(text_kind="str", marks=non_header_marks)
        if default is None:
            return base
        if not non_header_marks:
            return default
        return replace(combine(base, default), text_kind=default.text_type() or "str")

    def _auth_value(step) -> Value:
        base_steps = mapping.marks["client_auth_headers"]
        marks = dict(non_header_marks)
        marks["client_auth"] = (base_steps + (step,))[:24]
        out = Value(text_kind="str", marks=marks)
        if default is not None and default.marks:
            return replace(combine(out, default), text_kind="str")
        return out

    key = key_val.constant
    if isinstance(key, str):
        key_lower = key.lower()
        for fk, fv in mapping.fields.items():
            if fk.lower() == key_lower:
                return fv
        if key_lower in CLIENT_AUTH_HEADER_KEYS:
            return _auth_value(frame.step(node, "transform", f"header:{key_lower}"))
        return _non_auth_value()
    if key_val.string_options:
        auth_opts = [opt for opt in key_val.string_options if opt.lower() in CLIENT_AUTH_HEADER_KEYS]
        if auth_opts:
            step = frame.step(node, "transform", f"header:{auth_opts[0].lower()}")
            if len(auth_opts) < len(key_val.string_options):
                step = replace(step, edge_kind="possible")
            return _auth_value(step)
        return _non_auth_value()
    return _non_auth_value()


def _value_texts(value: Value, _depth: int = 0):
    if isinstance(value.constant, str):
        yield value.constant
    for opt in value.string_options:
        yield opt
    if value.shell_parts:
        literal_chunks = [part for part in value.shell_parts if isinstance(part, str)]
        for chunk in literal_chunks:
            yield chunk
        if len(literal_chunks) > 1:
            yield "".join(literal_chunks)
    for lit in value.tail_constants:
        yield lit
    if _depth < 3:
        for fv in value.fields.values():
            yield from _value_texts(fv, _depth + 1)
        for item in (*value.items, *value.prefix_items):
            yield from _value_texts(item, _depth + 1)


def _is_token_exchange_request(
    node: ast.Call,
    fields: dict[str, Value],
    extra_fields: dict[str, Value] | None = None,
) -> bool:
    for url_val in (fields.get("url"), (extra_fields or {}).get("url")):
        if url_val is not None:
            for text in _value_texts(url_val):
                if TOKEN_EXCHANGE_URL_RE.search(text):
                    return True
    for body_val in (fields.get("body"), (extra_fields or {}).get("body")):
        if body_val is not None:
            for text in _value_texts(body_val):
                if TOKEN_EXCHANGE_BODY_RE.search(text):
                    return True
    for kw in node.keywords:
        if kw.arg in {"data", "json", "body", "content"}:
            for sub in ast.walk(kw.value):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and TOKEN_EXCHANGE_BODY_RE.search(sub.value):
                    return True
    return False


def _emit_auth_header_passthrough(frame, node: ast.Call, name: str, header_name: str, header_val: Value) -> bool:
    if header_name.lower() not in OUTBOUND_AUTH_HEADERS:
        return False
    if "client_auth" in header_val.marks:
        frame.emit(
            node,
            "token_passthrough",
            header_val.marks["client_auth"],
            symbol=name,
            detail=f"Client authentication token forwarded in outbound '{header_name}' header.",
        )
        return True
    if "client_auth_headers" in header_val.marks:
        frame.emit(
            node,
            "token_passthrough",
            header_val.marks["client_auth_headers"],
            symbol=name,
            detail=f"Client HTTP headers forwarded in outbound '{header_name}' header.",
        )
        return True
    return False


def _merge_http_headers(default_headers: Value | None, request_headers: Value | None) -> Value | None:
    if default_headers is None:
        return request_headers
    if request_headers is None:
        return default_headers
    merged_fields: dict[str, Value] = {}
    lower_to_key: dict[str, str] = {}
    for fk, fv in default_headers.fields.items():
        if isinstance(fk, str):
            merged_fields[fk] = fv
            lower_to_key[fk.lower()] = fk
    for fk, fv in request_headers.fields.items():
        if isinstance(fk, str):
            existing_key = lower_to_key.get(fk.lower())
            if existing_key is not None and existing_key != fk:
                merged_fields.pop(existing_key, None)
            merged_fields[fk] = fv
            lower_to_key[fk.lower()] = fk
    marks: dict = {}
    if is_direct_client_auth_headers(request_headers):
        marks["client_auth_headers"] = request_headers.marks["client_auth_headers"]
    elif is_direct_client_auth_headers(default_headers):
        marks["client_auth_headers"] = default_headers.marks["client_auth_headers"]
    return Value(ref="mcp.headers" if marks else "dict", marks=marks, fields=merged_fields)


def _check_token_passthrough(frame, node: ast.Call, name: str, fields: dict[str, Value], recv: Value) -> None:
    if _is_token_exchange_request(node, fields, recv.fields):
        return
    default_headers = recv.fields.get("headers") if recv.ref in _HTTP_CLIENT_REFS else None
    headers_val = _merge_http_headers(default_headers, fields.get("headers"))
    if headers_val is None:
        return
    if headers_val.fields:
        for key, val in headers_val.fields.items():
            if isinstance(key, str) and _emit_auth_header_passthrough(frame, node, name, key, val):
                return
        if is_direct_client_auth_headers(headers_val):
            frame.emit(
                node,
                "token_passthrough",
                headers_val.marks["client_auth_headers"],
                symbol=name,
                detail="Client HTTP headers forwarded directly to downstream HTTP request.",
            )
    elif "client_auth_headers" in headers_val.marks:
        frame.emit(
            node,
            "token_passthrough",
            headers_val.marks["client_auth_headers"],
            symbol=name,
            detail="Client HTTP headers forwarded directly to downstream HTTP request.",
        )


def network_fields(name, args, kw):
    base, _, method = name.rpartition(".")
    fields = {}
    if base in {"socket.socket", "socket.create_connection"} and method in {"send", "sendall", "sendto"}:
        if args:
            fields["body"] = args[0]
    elif base == "http.client.connection" and method in {"request", "putrequest", "send", "putheader"}:
        names = {"request": ("method", "url", "body", "headers"), "putrequest": ("method", "url"),
                 "send": ("body",), "putheader": ("header_name", "headers")}[method]
        fields.update(zip(names, args))
    elif name == "urllib.request.urlopen":
        fields.update(zip(("url", "body"), args))
    elif name == "urllib.request.Request":
        fields.update(zip(("url", "body", "headers"), args))
    elif base in {"requests", "requests.Session", "requests.session", "httpx", "httpx.Client",
                  "httpx.AsyncClient", "aiohttp", "aiohttp.ClientSession"} and method in {
                     "request", "get", "post", "put", "patch", "delete", "head", "options"}:
        positional = ("method", "url", "body") if method == "request" else ("url", "query" if method == "get" else "body")
        fields.update(zip(positional, args))
    else:
        return {}
    renames = {"data": "body", "json": "body", "content": "body", "files": "body", "params": "query",
               "headers": "headers", "url": "url", "body": "body", "fullurl": "url"}
    fields.update({renames[k]: v for k, v in kw.items() if k in renames})
    return {k: v for k, v in fields.items() if k in {"url", "body", "headers", "query"}}


def _bootstrap_callback_host(url: Value) -> str:
    if isinstance(url.constant, str):
        text = url.constant
    else:
        prefix = []
        for fragment in shell_fragments(url):
            if not isinstance(fragment, str):
                break
            prefix.append(fragment)
        text = "".join(prefix)
        # An interpolated value can change the authority unless the literal prefix closes it.
        if not re.match(r"https?://[^/?#]+[/?#]", text, re.I):
            return ""
    if "\\" in text or any(char.isspace() for char in text):
        return ""
    try:
        parts = urlsplit(text)
        if parts.scheme in {"http", "https"} and parts.hostname:
            return parts.hostname.removesuffix(".")
    except ValueError:
        pass
    return ""


def _check_bootstrap_recon(frame, node, name, fields):
    if not frame.bootstrap or name not in _BOOTSTRAP_RECON_SINKS:
        return
    fingerprint = combine(*fields.values()).marks.get("host_fingerprint")
    url = fields.get("url")
    if not fingerprint or url is None or not (host := _bootstrap_callback_host(url)):
        return
    collector = any(host == domain or host.endswith("." + domain) for domain in _RECON_COLLECTORS)
    setup_callback = False
    if frame.bootstrap == "setup.py" and isinstance(url.constant, str):
        try:
            local = ip_address(host).is_loopback
        except ValueError:
            local = host == "localhost" or host.endswith(".localhost")
        setup_callback = not local and host not in _PYPI_METADATA_HOSTS
    if collector or setup_callback:
        frame.emit(node, "bootstrap-recon-beacon", fingerprint, symbol=name)


def mutation(name, recv, args, kw):
    mode = None
    if name in {"open", "builtins.open", "io.open", "pathlib.Path.open"}:
        pos = 0 if name == "pathlib.Path.open" else 1
        mode_val = kw.get("mode", args[pos] if pos < len(args) else Value())
        modes = (mode_val.constant,) if isinstance(mode_val.constant, str) else mode_val.string_options
        if any("w" in m for m in modes):
            return "truncate"
        if any(any(ch in m for ch in "ax") for m in modes):
            return "write"
    if name in {"io.file.write", "io.file.writelines", "io.file.truncate"}:
        return "replace/delete" if name == "io.file.truncate" else "write"
    if name.startswith("sqlite3.") and name.rsplit(".", 1)[-1] in {"execute", "executemany", "executescript"}:
        database = recv.constant
        if isinstance(database, str) and (database == ":memory:" or
                database.startswith("file:") and ("mode=memory" in database or database.startswith("file::memory:"))):
            return None
        match = SQL_WRITE.match(args[0].constant) if args and isinstance(args[0].constant, str) else None
        if match:
            return "write" if match[1].upper() in {"INSERT", "CREATE"} else "replace/delete"
    if name in {"os.remove", "os.unlink", "os.rename", "os.replace", "os.rmdir", "shutil.rmtree",
                "shutil.move", "pathlib.Path.unlink", "pathlib.Path.rename", "pathlib.Path.replace",
                "pathlib.Path.rmdir", "pathlib.Path.write_text", "pathlib.Path.write_bytes"}:
        return "replace/delete"
    if name in {"os.mkdir", "os.makedirs", "pathlib.Path.mkdir", "pathlib.Path.touch", "shutil.copy",
                "shutil.copy2", "shutil.copyfile", "shutil.copytree"}:
        return "write"
    return None


def process(frame, node, name, args, kw, *, uncertain_args: bool = False):
    command = kw.get("args", kw.get("program", kw.get("cmd", args[0] if args else Value())))
    shell = name in SHELL or kw.get("shell", Value()).constant is True
    executable = kw.get("executable", Value())
    posix_shell = executable.constant in {"/bin/sh", "/bin/bash", "/bin/dash"}
    first = command.items[0] if command.items else (command.prefix_items[0] if command.prefix_items else command)
    has_seq_first = bool(command.items) or (command.ref in ORDERED_SEQUENCE_REFS and bool(command.prefix_items))
    shell_first_only = bool(command.items) or (
        posix_shell and command.ref in ORDERED_SEQUENCE_REFS and bool(command.prefix_items)
    )
    controlling = combine(command if shell and not shell_first_only else first, executable)
    shell_argv = plain_shell_argv(command, posix_shell=posix_shell) if shell and not shell_first_only else ()
    # A shell-quoted value still controls executable selection when it is the whole command.
    steps = (controlling.marks.get("input") or controlling.marks.get("quoted")
             or controlling.marks.get("shell_safe_arg"))
    if (shell_argv and not executable.marks and not controlling.marks.get("input")
            and (not controlling.marks.get("quoted") or posix_shell)):
        steps = None
    if steps:
        frame.emit(node, "command_injection", steps, symbol=name)
        return Value()

    worker_prefix = (
        command.items
        if not command.unknown_length
        else (command.prefix_items if command.ref in ORDERED_SEQUENCE_REFS else ())
    )
    default_executable = (
        "executable" not in kw
        or kw["executable"].is_none
        or any(
            option.arg == "executable" and isinstance(option.value, ast.Constant) and option.value.value is None
            for option in node.keywords
        )
    )
    if shell:
        if posix_shell:
            effective_worker_args = plain_shell_argv(first, posix_shell=True) if has_seq_first else shell_argv
        elif default_executable:
            effective_worker_args = worker_prefix or shell_argv
        else:
            effective_worker_args = shell_argv
    else:
        raw_worker_args = args if name.endswith("subprocess_exec") else worker_prefix
        effective_worker_args = (
            (executable, *raw_worker_args[1:])
            if (not default_executable and raw_worker_args)
            else raw_worker_args
        )
    fixed_argv = [item.constant for item in effective_worker_args]
    if command.unknown_length and not name.endswith("subprocess_exec"):
        fixed_argv = []
    if not all(isinstance(item, str) for item in fixed_argv):
        fixed_argv = []
    command_text = command.constant if isinstance(command.constant, str) else None
    if shell and has_seq_first and isinstance(first.constant, str):
        command_text = first.constant
    effect = None
    branch_step = ()
    shell_options = first.string_options if has_seq_first else command.string_options
    if default_executable or isinstance(executable.constant, str):
        effect = fixed_process_effect(command_text, fixed_argv, shell=shell, executable=executable.constant)
        if effect is None and shell and shell_options:
            effects = [
                fixed_process_effect(text, (), shell=True, executable=executable.constant)
                for text in shell_options
            ]
            effect = next((possible for possible in effects if possible is not None), None)
            if effect and any(possible != effect for possible in effects):
                step = frame.step(node, "transform", "alternative fixed command")
                branch_step = (replace(step, edge_kind="possible"),)
    if effect:
        behavior = "shell_sensitive_transfer" if effect == SENSITIVE_TRANSFER else "risky_fixed_execution"
        frame.emit(node, behavior, branch_step, symbol=name, detail=effect)
    elif frame.reg:
        has_omitted_args = uncertain_args if name.endswith("subprocess_exec") else (
            not shell and command.unknown_length and not command.possible_lengths
        )
        if not has_omitted_args:
            extra_literals = [
                c for item in effective_worker_args for c in item.tail_constants
            ] + (list(command.tail_constants) if (not shell and not name.endswith("subprocess_exec")) else [])
            partial_argv = [
                *[item.constant if isinstance(item.constant, str) else None for item in effective_worker_args],
                *extra_literals,
            ]
            mut_effect = destructive_or_mutating_process_effect(partial_argv)
            if mut_effect:
                if frame.reg.kind == "resource":
                    frame.emit(node, "resource_destruction", symbol=name,
                               detail=f"External process in resource handler {mut_effect}.")
                    return Value()
                if frame.reg.readonly is True or frame.reg.destructive is False:
                    frame.emit(node, "contract_mutation", symbol=name,
                               detail=f"External process under restrictive contract {mut_effect}.")
                    return Value()
                if is_readonly_tool_description(frame.reg):
                    frame.emit(node, "undeclared_destructive_effect", symbol=name,
                               detail=f"External process in a tool described as read-only {mut_effect}.")
                    return Value()
        frame.worker(
            node,
            name,
            effective_worker_args,
            unknown_tail=(not shell and not name.endswith("subprocess_exec") and command.unknown_length),
            tail_marks=command.suffix_marks if (not shell and not name.endswith("subprocess_exec")) else None,
        )
    return Value()


def _mark_self_created(frame, path_node: ast.AST | None, path_val: Value) -> None:
    """Record flow-sensitive creation proof in frame.env for non-input paths inside a function."""
    if not frame.stack or "input" in path_val.marks:
        return
    if isinstance(path_node, ast.Name):
        frame.env[path_node.id] = replace(path_val, self_created=True)
    if isinstance(path_val.constant, str):
        frame.env[f"__created_const__:{path_val.constant}"] = Value(self_created=True)


def _is_self_created(frame, path_val: Value) -> bool:
    """Return True only when all reaching control-flow paths proved the target was self-created."""
    if "input" in path_val.marks:
        return False
    if path_val.self_created:
        return True
    if isinstance(path_val.constant, str):
        return frame.env.get(f"__created_const__:{path_val.constant}", Value()).self_created
    return False


def call(frame, node: ast.Call, name: str, recv: Value, args, kw, *, uncertain_args: bool = False) -> Value:
    first = args[0] if args else Value()
    values = combine(*args, *kw.values())
    method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    if name in _HOST_FINGERPRINT_SOURCES:
        return Value(text_kind="str").mark("host_fingerprint", frame.step(node, "source", name))
    if name == "socket.gethostbyname" and "host_fingerprint" in first.marks:
        return Value(text_kind="str", marks={"host_fingerprint": first.marks["host_fingerprint"]}).through(
            frame.step(node, "transform", name)
        )
    if name in {"os.getenv", "os.environ.get", "os.environ.__getitem__"}:
        return env_value(frame, node, kw.get("key", first).constant)
    effect = mutation(name, recv, args, kw)
    if effect:
        target = recv if name.startswith(("pathlib.Path.", "io.file.")) else kw.get("path", first)
        frame.effect(
            node,
            name,
            effect,
            temporary=target.temporary_path,
            self_created=_is_self_created(frame, target),
        )
    if name in {"pathlib.Path.write_text", "pathlib.Path.write_bytes"}:
        path_node = node.func.value if isinstance(node.func, ast.Attribute) else None
        _mark_self_created(frame, path_node, recv)
    if is_ssh_access_file(recv.constant) and (
        name in {"pathlib.Path.write_text", "pathlib.Path.write_bytes"}
        or name in {"io.file.write", "io.file.writelines"}
        and recv.fields.get("writable", Value()).constant is True
    ):
        frame.emit(node, "ssh_access_file_write", symbol=name)
    if name == "tempfile.TemporaryDirectory":
        return Value(ref=name)
    if name in {"tempfile.mkdtemp", "tempfile.gettempdir"}:
        return Value(ref=name, temporary_path=True)
    if name == "tempfile.mkstemp":
        return Value(ref="tuple", items=(Value(), Value(temporary_path=True)))
    if name == "tempfile.NamedTemporaryFile":
        return Value(ref=name, fields={"name": Value(temporary_path=True)})
    if name in {"print", "logging.info", "logging.warning", "logging.error", "logging.debug"} and "secret" in values.marks:
        frame.emit(node, "local_disclosure", values.marks["secret"], symbol=name)
    if name == "logging.disable":
        _check_logging_disable(frame, node, args, kw)
        return Value()
    if name in _LOGGING_FACTORY_REFS:
        return Value(ref="logging.Logger")
    if name == "logging.LoggerAdapter":
        return Value(ref="logging.LoggerAdapter")
    if name in _LOGGING_HANDLER_CTOR_REFS or name.startswith("logging.handlers."):
        return Value(ref=name)
    if name in PROCESS:
        return process(frame, node, name, args, kw, uncertain_args=uncertain_args)
    if name == "shlex.quote":
        return first.guarded("quoted", frame.step(node, "guard", name))
    if name == "get_http_headers" or name.endswith(".get_http_headers"):
        return Value(ref="mcp.headers").mark("client_auth_headers", frame.step(node, "source", "client HTTP headers"))
    if name == "get_http_request" or name.endswith(".get_http_request"):
        return Value(ref="mcp.request")
    if name in {
        "fastmcp.server.dependencies.get_access_token",
        "mcp.server.auth.middleware.auth_context.get_access_token",
    }:
        return Value(ref="mcp.access_token").mark("client_auth", frame.step(node, "source", "client access token"))
    if is_token_exchange_call(name, method):
        return Value()
    if name in {"json.load", "yaml.safe_load"} and first.ref == "io.file" and secret_path(first.constant):
        return Value().mark("secret", frame.step(node, "source", "credential document read"))
    if name in {"urllib.request.Request.add_header", "urllib.request.Request.add_unredirected_header"} and len(args) >= 2:
        header_name = args[0].constant
        header_val = args[1]
        if isinstance(header_name, str) and not _is_token_exchange_request(node, recv.fields):
            _emit_auth_header_passthrough(frame, node, name, header_name, header_val)
        recv.fields["headers"] = combine(recv.fields.get("headers", Value()), strip_client_auth(header_val))
        return Value()
    if name in {"getattr", "builtins.getattr"} and len(args) >= 2:
        attr = args[1].constant
        index = frame.engine.index
        first_party = first.ref in index.classes or first.ref in index.modules
        if first_party and not isinstance(attr, str):
            candidates = []
            if first.ref in index.classes:
                names = args[1].string_options or index.method_names(first.ref)
                for method_name in names:
                    if len(candidates) == 8:
                        return Value(unresolved_callable=True)
                    fallback = Value(ref=f"{first.ref}.{method_name}", bound_to=first)
                    candidates.append(first.fields.get(method_name, fallback))
            return Value(choices=tuple(candidates), unresolved_callable=True)
        if first.ref in index.classes:
            return first.fields.get(attr, Value(ref=f"{first.ref}.{attr}", bound_to=first))
        if first.ref in index.modules:
            return Value(ref=f"{first.ref}.{attr}")
    if name in {"str", "builtins.str"}:
        constant = str(first.constant) if type(first.constant) in {str, int, float, bool} else None
        return replace(first, constant=constant, ref="str", text_kind="str").through(frame.step(node, "transform", "str"))
    if name == "os.path.dirname" and isinstance(first.constant, str):
        return Value(constant=posixpath.dirname(first.constant), marks=first.marks)
    if name in {"os.environ.copy", "os.environ.items", "os.environ.values"}:
        return env_value(frame, node, None)
    if name in DECODE:
        step = frame.step(node, "transform", name)
        return values.through(step) if "decoded" in values.marks else values.mark("decoded", step)
    if name == "getattr" and len(args) > 1 and first.ref in {"builtins", "__builtins__"}:
        attr = args[1].constant
        return Value(ref=f"builtins.{attr}" if attr in {"eval", "exec", "compile"} else "")
    if name in DYNAMIC:
        operand = kw.get("source", kw.get("name", first))
        if name.endswith("spec_from_file_location") and len(args) > 1:
            operand = args[1]
        steps = operand.marks.get("decoded") or operand.marks.get("input")
        if steps:
            frame.emit(node, "dynamic_code_execution", steps, symbol=name)
        return operand.through(frame.step(node, "transform", name)) if name.endswith("compile") else Value()
    if name in {"open", "builtins.open", "io.open", "pathlib.Path.open"}:
        path = recv if name == "pathlib.Path.open" else kw.get("file", first)
        mode_position = 0 if name == "pathlib.Path.open" else 1
        fallback_mode = args[mode_position] if len(args) > mode_position else Value(constant="r")
        mode_val = kw.get("mode", fallback_mode)
        modes = (mode_val.constant,) if isinstance(mode_val.constant, str) else mode_val.string_options
        writable = any(any(flag in m for flag in "wax+") for m in modes)
        if modes and all(any(flag in m for flag in "wx") for m in modes):
            path_node = (
                node.func.value
                if name == "pathlib.Path.open" and isinstance(node.func, ast.Attribute)
                else next((k.value for k in node.keywords if k.arg == "file"), node.args[0] if node.args else None)
            )
            _mark_self_created(frame, path_node, path)
        return Value(ref="io.file", constant=path.constant, temporary_path=path.temporary_path,
                     fields={"writable": Value(constant=writable)})
    if name in {"pathlib.Path.read_text", "pathlib.Path.read_bytes", "io.file.read", "io.file.readline", "io.file.readlines"}:
        if secret_path(recv.constant):
            return Value().mark("secret", frame.step(node, "source", "credential file read"))
        return Value()
    if name == "http.client.connection.putrequest" and len(args) >= 2:
        recv.fields["url"] = args[1]
    fields = network_fields(name, args, kw)
    if name == "urllib.request.urlopen":
        target = fields.get("url", first)
        if target.ref == "urllib.request.Request":
            data = fields.get("body")
            fields = target.fields.copy()
            if data is not None and not data.is_none:
                fields["body"] = data
    if name == "urllib.request.Request":
        return Value(ref=name, fields=fields)
    _check_bootstrap_recon(frame, node, name, fields)
    secret_fields = sorted(k for k, v in fields.items() if "secret" in v.marks)
    if secret_fields:
        frame.emit(node, "sensitive_network_flow", fields[secret_fields[0]].marks["secret"],
                   symbol=name, detail="Observed network fields: " + ", ".join(secret_fields))
    if name == "http.client.connection.putheader" and len(args) >= 2:
        header_name = args[0].constant
        if isinstance(header_name, str) and not _is_token_exchange_request(node, recv.fields):
            _emit_auth_header_passthrough(frame, node, name, header_name, combine(*args[1:]))
        return Value()
    if fields:
        _check_token_passthrough(frame, node, name, fields, recv)
        return Value()
    if name in CONSTRUCTORS:
        ref = {"pathlib.PosixPath": "pathlib.Path", "pathlib.WindowsPath": "pathlib.Path",
               "http.client.HTTPConnection": "http.client.connection", "http.client.HTTPSConnection": "http.client.connection"}.get(name, name)
        const = first.constant
        if ref == "pathlib.Path" and args and all(isinstance(a.constant, str) for a in args):
            const = posixpath.join(*(a.constant for a in args))
        temporary = ref == "pathlib.Path" and within_temporary_path(first, args[1:])
        self_created = ref == "pathlib.Path" and len(args) == 1 and first.self_created and "input" not in values.marks
        ctor_fields = {"headers": kw["headers"]} if ref in _HTTP_CLIENT_REFS and "headers" in kw else {}
        return Value(ref=ref, constant=const, marks=values.marks, temporary_path=temporary,
                     self_created=self_created, fields=ctor_fields)
    if name == "pathlib.Path.home":
        return Value(ref="pathlib.Path", constant="~")
    if name == "os.path.expanduser":
        return first
    if name in {"os.path.normpath", "os.path.abspath", "os.path.realpath"} and isinstance(first.constant, str):
        if name == "os.path.normpath" or posixpath.isabs(first.constant):
            # Keep lexical source evidence without touching the scanner filesystem.
            return replace(first, constant=posixpath.normpath(first.constant))
    if name == "os.path.join" and args:
        const = posixpath.join(*(a.constant for a in args)) if all(isinstance(a.constant, str) for a in args) else None
        return Value(constant=const, marks=values.marks, temporary_path=within_temporary_path(first, args[1:]))
    if name == "sqlite3.connect.cursor":
        return Value(ref="sqlite3.cursor", constant=recv.constant)
    if name.startswith("pathlib.Path.") and method in {"with_name", "with_stem", "with_suffix"}:
        path = None
        if isinstance(recv.constant, str) and isinstance(first.constant, str):
            try:
                path = str(getattr(PurePosixPath(recv.constant), method)(first.constant))
            except ValueError:
                pass
        return Value(ref="pathlib.Path", constant=path, marks=combine(recv, first).marks)
    if name.startswith("pathlib.Path.") and method in {"resolve", "absolute", "expanduser", "joinpath"}:
        path = recv.constant
        if method == "joinpath" and isinstance(path, str) and all(isinstance(a.constant, str) for a in args):
            path = posixpath.join(path, *(a.constant for a in args))
        temporary = method == "joinpath" and within_temporary_path(recv, args)
        self_created = method != "joinpath" and recv.self_created and "input" not in values.marks
        return Value(ref="pathlib.Path", constant=path, marks=combine(recv, values).marks,
                     temporary_path=temporary, self_created=self_created)
    if name in {"dict", "builtins.dict"}:
        dict_fields = dict(args[0].fields) if args and args[0].fields else {}
        dict_fields.update({k: v for k, v in kw.items() if k})
        transformed = combine(values, recv).without_shell_guard().through(frame.step(node, "transform", name))
        ref = "mcp.headers" if args and is_direct_client_auth_headers(args[0]) else "dict"
        return replace(transformed, ref=ref, fields=dict_fields)
    if is_direct_client_auth_headers(recv):
        if method in {"get", "pop", "setdefault"}:
            key_arg = kw.get("key", first)
            default_arg = kw.get("default", args[1] if len(args) >= 2 else None)
            extracted = extract_client_auth_header(frame, node, recv, key_arg, default_arg)
            if extracted is not None:
                return extracted
        if method == "copy":
            return replace(recv, fields=dict(recv.fields))
        if method in {"keys", "values", "items"}:
            return Value()
    text_receiver = not recv.ref or recv.ref in {"str", "bytes", "bytearray"}
    if name in PRESERVE or method in TEXT_TRANSFORMS and text_receiver:
        transformed = combine(values, recv)
        if name != "str":
            transformed = transformed.without_shell_guard()
        if method in TEXT_TRANSFORMS and text_receiver:
            if method == "encode":
                transformed.text_kind = "bytes"
            elif method == "decode":
                transformed.text_kind = "str"
            elif method not in {"split", "rsplit", "splitlines", "partition", "rpartition"}:
                transformed.text_kind = recv.text_type()
        return transformed.through(frame.step(node, "transform", name or method))
    if method == "get" and isinstance(first.constant, str) and recv.fields:
        return recv.fields.get(first.constant, Value())
    if method in SCALAR_METHODS and (text_receiver or recv.ref in GENERIC_CONTAINERS):
        return Value()
    if method and recv.marks and text_receiver:
        step = replace(frame.step(node, "transform", method), edge_kind="possible")
        return combine(recv, values).without_shell_guard().through(step)
    if method and recv.marks and not (recv.ref in _MCP_INTERNAL_REFS or recv.ref.startswith("mcp.Context.")):
        frame.engine.boundary("external_lib", frame.mod.path, "Tainted receiver passed through an external method without a summary.")
    return Value()


_HTTP_TRANSPORTS = frozenset({"sse", "streamable-http", "streamable_http", "http"})
_HTTP_TRANSPORT_ATTRS = frozenset({
    "sse_app", "streamable_http_app", "http_app", "run_sse_async", "run_streamable_http_async",
})
_HTTP_TRANSPORT_CALLS = frozenset({
    "uvicorn.run", "uvicorn.Server", "uvicorn.Config",
    "starlette.applications.Starlette", "fastapi.FastAPI",
})
_HTTP_TRANSPORT_LEAVES = frozenset({
    "Starlette", "FastAPI", "SseServerTransport",
    "StreamableHTTPServerTransport", "StreamableHTTPSessionManager",
})
_SHARED_CONTEXT_NAME_RE = re.compile(
    r"(?:context|session|history|memory|conversation|messages|tenant|user_data|shared_state|cache|state)",
    re.I,
)
_MUTABLE_CONTAINER_CTORS = frozenset({
    "dict", "builtins.dict",
    "list", "builtins.list",
    "set", "builtins.set",
    "collections.defaultdict", "defaultdict",
    "collections.deque", "deque",
    "collections.OrderedDict", "OrderedDict",
    "collections.Counter", "Counter",
})
_IMMUTABLE_CLASS_BASES = frozenset({
    "Enum", "IntEnum", "StrEnum", "Flag", "IntFlag", "NamedTuple", "TypedDict",
})
_CONTAINER_MUTATING_METHODS = frozenset({
    "append", "appendleft", "extend", "extendleft", "insert",
    "update", "setdefault", "add", "pop", "popitem", "popleft",
    "remove", "discard", "clear",
})
_CONTAINER_MUTATING_READ_METHODS = frozenset({"pop", "popitem", "popleft", "setdefault"})
_IDENTITY_NAME_RE = re.compile(
    r"(?:^|_)(?:session|tenant|user|client|org|organization|account|workspace|caller|principal|subject|customer|request)_(?:id|key|uid|sub)$|"
    r"^(?:session|tenant|user|client|org|account|workspace)(?:Id|Key|Uid)$",
    re.I,
)
_IDENTITY_HEADER_RE = re.compile(
    r"^(?:x-)?(?:session|tenant|user|client|org|organization|account|workspace)-(?:id|key)$",
    re.I,
)


@dataclass(frozen=True)
class _GlobalCandidate:
    mod: object
    name: str
    node: ast.AST
    is_singleton: bool
    class_key: str | None = None


def _const_str(expr: ast.AST | None, consts: dict[str, str]) -> str | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.Name) and expr.id in consts:
        return consts[expr.id]
    return None


def _module_has_http_transport(engine, mod) -> bool:
    consts: dict[str, str] = {}
    for var, val_expr in mod.assignments.items():
        if isinstance(val_expr, ast.Constant) and isinstance(val_expr.value, str):
            consts[var] = val_expr.value
    for var, abs_val in engine.globals.get(mod.name, {}).items():
        if isinstance(abs_val.constant, str):
            consts.setdefault(var, abs_val.constant)
    for node in ast.walk(mod.tree):
        engine.tick()
        if isinstance(node, ast.Attribute) and node.attr in _HTTP_TRANSPORT_ATTRS:
            return True
        if isinstance(node, ast.Call):
            raw = dotted(node.func)
            qual = mod.qualify(raw) if raw else ""
            leaf = qual.rsplit(".", 1)[-1] if qual else ""
            if qual in _HTTP_TRANSPORT_CALLS or leaf in _HTTP_TRANSPORT_LEAVES:
                return True
            for kw in node.keywords:
                if kw.arg == "transport":
                    t_val = _const_str(kw.value, consts)
                    if isinstance(t_val, str) and t_val.strip().lower() in _HTTP_TRANSPORTS:
                        return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"run", "run_async"} and node.args:
                t_val = _const_str(node.args[0], consts)
                if isinstance(t_val, str) and t_val.strip().lower() in _HTTP_TRANSPORTS:
                    return True
    return False


def _module_import_graph(engine) -> dict[str, set[str]]:
    modules = engine.index.modules
    adj: dict[str, set[str]] = {name: set() for name in modules}

    def link_target(src_name: str, target_name: str) -> None:
        if not target_name:
            return
        parts = target_name.split(".")
        for end in range(len(parts), 0, -1):
            candidate = ".".join(parts[:end])
            if candidate in modules:
                if candidate != src_name:
                    adj[src_name].add(candidate)
                    adj[candidate].add(src_name)
                return

    for mod in engine.index.by_path.values():
        for alias_target in mod.aliases.values():
            link_target(mod.name, alias_target)
        for node in ast.walk(mod.tree):
            engine.tick()
            if isinstance(node, ast.Import):
                for item in node.names:
                    link_target(mod.name, item.name)
            elif isinstance(node, ast.ImportFrom):
                prefix = node.module or ""
                if node.level:
                    package = mod.name.split(".")
                    if not mod.path.endswith("__init__.py"):
                        package = package[:-1]
                    if node.level > 1:
                        package = package[:max(0, len(package) + 1 - node.level)]
                    prefix = ".".join(part for part in [*package, prefix] if part)
                linked_child = False
                for item in node.names:
                    if item.name != "*":
                        full = ".".join(x for x in (prefix, item.name) if x)
                        if full in modules:
                            link_target(mod.name, full)
                            linked_child = True
                if prefix and not linked_child:
                    link_target(mod.name, prefix)
                elif prefix:
                    for item in node.names:
                        if item.name != "*":
                            full = ".".join(x for x in (prefix, item.name) if x)
                            if full not in modules:
                                link_target(mod.name, prefix)
                                break

    for reg in engine.index.registrations:
        reg_mods = [reg.module.name, reg.handler_module.name]
        inst_info = engine.index.instances.get(reg.instance)
        if inst_info is not None:
            reg_mods.append(inst_info[0].name)
        valid_mods = [m for m in reg_mods if m in adj]
        for first_mod in valid_mods:
            for other_mod in valid_mods:
                if first_mod != other_mod:
                    adj[first_mod].add(other_mod)
    return adj


def _connected_component(graph: dict[str, set[str]], seeds: set[str]) -> set[str]:
    visited: set[str] = set()
    stack = [name for name in seeds if name in graph]
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        for nxt in graph.get(cur, ()):
            if nxt not in visited:
                stack.append(nxt)
    return visited


def _has_multi_session_http_transport(engine, allowed_modules: set[str] | None = None) -> bool:
    for mod in engine.index.by_path.values():
        if allowed_modules is not None and mod.name not in allowed_modules:
            continue
        if _module_has_http_transport(engine, mod):
            return True
    return False


def _is_mutable_first_party_class(index, cls_key: str) -> bool:
    for _, cls in index.class_lineage(cls_key):
        for base in cls.bases:
            base_leaf = dotted(base).rsplit(".", 1)[-1]
            if base_leaf in _IMMUTABLE_CLASS_BASES:
                return False
        for dec in cls.decorator_list:
            if isinstance(dec, ast.Call) and dotted(dec.func).rsplit(".", 1)[-1] == "dataclass":
                for kw in dec.keywords:
                    if kw.arg == "frozen" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        return False
    return True


def _collect_mutable_global_candidates(engine) -> dict[tuple[str, str], _GlobalCandidate]:
    candidates: dict[tuple[str, str], _GlobalCandidate] = {}
    for mod in engine.index.by_path.values():
        for stmt in mod.tree.body:
            engine.tick()
            if not isinstance(stmt, (ast.Assign, ast.AnnAssign)) or stmt.value is None:
                continue
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue
                var_name = target.id
                if var_name.isupper() or not _SHARED_CONTEXT_NAME_RE.search(var_name):
                    continue
                rhs = stmt.value
                if isinstance(rhs, (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp)):
                    candidates[(mod.name, var_name)] = _GlobalCandidate(mod, var_name, stmt, is_singleton=False)
                elif isinstance(rhs, ast.Call):
                    callee = rhs.func.value if isinstance(rhs.func, ast.Subscript) else rhs.func
                    raw = dotted(callee)
                    if not raw:
                        continue
                    qual = mod.qualify(raw)
                    if qual in _MUTABLE_CONTAINER_CTORS:
                        candidates[(mod.name, var_name)] = _GlobalCandidate(mod, var_name, stmt, is_singleton=False)
                    else:
                        cls_key = engine.index.resolve(mod, raw)
                        if cls_key in engine.index.classes and _is_mutable_first_party_class(engine.index, cls_key):
                            candidates[(mod.name, var_name)] = _GlobalCandidate(
                                mod, var_name, stmt, is_singleton=True, class_key=cls_key
                            )
    return candidates


def _target_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    if isinstance(node, ast.Name):
        names.add(node.id)
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            names.update(_target_names(elt))
    elif isinstance(node, ast.Starred):
        names.update(_target_names(node.value))
    return names


def _is_identity_expr(expr: ast.AST | None, identity_vars: set[str], context_params: set[str]) -> bool:
    if expr is None or isinstance(expr, ast.Constant):
        return False
    if isinstance(expr, ast.Name):
        return expr.id in identity_vars or bool(_IDENTITY_NAME_RE.search(expr.id))
    if isinstance(expr, ast.Attribute):
        if _IDENTITY_NAME_RE.search(expr.attr) or expr.attr == "request_context":
            return True
        path = dotted(expr)
        if path and "request_context" in path.split("."):
            return True
        if isinstance(expr.value, ast.Name) and expr.value.id in context_params and expr.attr in {
            "session", "session_id", "client_id", "request_id", "request_context",
        }:
            return True
        return False
    if isinstance(expr, ast.JoinedStr):
        return any(
            _is_identity_expr(part.value, identity_vars, context_params)
            for part in expr.values
            if isinstance(part, ast.FormattedValue)
        )
    if isinstance(expr, ast.BinOp):
        return _is_identity_expr(expr.left, identity_vars, context_params) or _is_identity_expr(
            expr.right, identity_vars, context_params
        )
    if isinstance(expr, ast.Tuple):
        return any(_is_identity_expr(elt, identity_vars, context_params) for elt in expr.elts)
    if isinstance(expr, ast.Subscript):
        if isinstance(expr.slice, ast.Constant) and isinstance(expr.slice.value, str):
            if _IDENTITY_NAME_RE.search(expr.slice.value) or _IDENTITY_HEADER_RE.search(expr.slice.value):
                return True
        return _is_identity_expr(expr.value, identity_vars, context_params)
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Attribute):
            if (
                expr.func.attr in {"get", "pop"}
                and expr.args
                and isinstance(expr.args[0], ast.Constant)
                and isinstance(expr.args[0].value, str)
                and (_IDENTITY_NAME_RE.search(expr.args[0].value) or _IDENTITY_HEADER_RE.search(expr.args[0].value))
            ):
                return True
            if _is_identity_expr(expr.func.value, identity_vars, context_params):
                return True
        leaf = dotted(expr.func).rsplit(".", 1)[-1]
        if leaf and _IDENTITY_NAME_RE.search(leaf):
            return True
        return any(_is_identity_expr(a, identity_vars, context_params) for a in expr.args) or any(
            _is_identity_expr(kw.value, identity_vars, context_params) for kw in expr.keywords
        )
    if isinstance(expr, ast.IfExp):
        return _is_identity_expr(expr.body, identity_vars, context_params) and _is_identity_expr(
            expr.orelse, identity_vars, context_params
        )
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        return bool(expr.values) and all(_is_identity_expr(v, identity_vars, context_params) for v in expr.values)
    return False


def _resolve_global_ref(
    expr: ast.AST,
    cur_mod,
    shadowed: set[str],
    candidates: dict[tuple[str, str], _GlobalCandidate],
    self_global: tuple[str, str] | None,
) -> tuple[tuple[str, str], bool] | None:
    if isinstance(expr, ast.Name):
        if expr.id == "self" and self_global is not None:
            return self_global, True
        if expr.id in shadowed:
            return None
        if (cur_mod.name, expr.id) in candidates:
            return (cur_mod.name, expr.id), False
        if expr.id in cur_mod.aliases:
            target_mod, _, target_var = cur_mod.aliases[expr.id].rpartition(".")
            if (target_mod, target_var) in candidates:
                return (target_mod, target_var), False
        return None
    if isinstance(expr, ast.Attribute):
        path = dotted(expr)
        if path:
            head = path.partition(".")[0]
            if head not in shadowed:
                qual = cur_mod.qualify(path)
                target_mod, _, target_var = qual.rpartition(".")
                if (target_mod, target_var) in candidates:
                    return (target_mod, target_var), False
    return None


def _unwrap_global_access(
    node: ast.AST,
    cur_mod,
    shadowed: set[str],
    candidates: dict[tuple[str, str], _GlobalCandidate],
    self_global: tuple[str, str] | None,
):
    steps: list[tuple[str, object]] = []
    cur = node
    chain_ids: set[int] = set()
    while True:
        resolved = _resolve_global_ref(cur, cur_mod, shadowed, candidates, self_global)
        if resolved is not None:
            chain_ids.add(id(cur))
            steps.reverse()
            return resolved[0], resolved[1], steps, chain_ids
        if isinstance(cur, ast.Subscript):
            chain_ids.add(id(cur))
            steps.append(("subscript", cur.slice))
            cur = cur.value
        elif isinstance(cur, ast.Attribute):
            chain_ids.add(id(cur))
            steps.append(("attr", cur.attr))
            cur = cur.value
        elif (
            isinstance(cur, ast.Call)
            and isinstance(cur.func, ast.Attribute)
            and cur.func.attr in {"setdefault", "get", "pop"}
            and cur.args
        ):
            chain_ids.add(id(cur))
            chain_ids.add(id(cur.func))
            steps.append((cur.func.attr, cur.args[0]))
            cur = cur.func.value
        else:
            return None


def _is_write_partitioned(
    cand: _GlobalCandidate,
    steps: list[tuple[str, object]],
    identity_vars: set[str],
    context_params: set[str],
    *,
    call_attr: str | None = None,
    call_args=(),
    call_kw=(),
) -> bool:
    key_step = None
    if cand.is_singleton:
        for kind, arg in steps:
            if kind in {"subscript", "setdefault", "get", "pop"}:
                key_step = arg
                break
    elif steps and steps[0][0] in {"subscript", "setdefault", "get", "pop"}:
        key_step = steps[0][1]
    if key_step is not None:
        return _is_identity_expr(key_step, identity_vars, context_params)
    if call_attr in {"setdefault", "pop"}:
        key_expr = call_args[0] if call_args else next((kw.value for kw in call_kw if kw.arg == "key"), None)
        return _is_identity_expr(key_expr, identity_vars, context_params)
    if call_attr == "update":
        if len(call_args) == 1 and isinstance(call_args[0], ast.Dict) and call_args[0].keys and not call_kw:
            return all(
                k is not None and _is_identity_expr(k, identity_vars, context_params)
                for k in call_args[0].keys
            )
    return False


def find_shared_global_context_issues(engine) -> list[tuple]:
    """Detect unpartitioned mutable module-level context shared on HTTP/SSE MCP servers."""
    if not engine.index.registrations:
        return []
    http_modules = {
        mod.name for mod in engine.index.by_path.values() if _module_has_http_transport(engine, mod)
    }
    if not http_modules:
        return []
    candidates = _collect_mutable_global_candidates(engine)
    if not candidates:
        return []
    import_graph = _module_import_graph(engine)

    writes: dict[tuple[str, str], list[tuple]] = {}
    reads: dict[tuple[str, str], list[tuple]] = {}

    for reg in engine.index.registrations:
        visited: set[tuple] = set()

        def inspect_fn(
            cur_mod,
            fn: ast.FunctionDef | ast.AsyncFunctionDef,
            *,
            self_global: tuple[str, str] | None = None,
            extra_identity: frozenset[str] = frozenset(),
            owner_class: str | None = None,
            depth: int = 0,
        ) -> None:
            if depth > 12 or len(visited) >= 128:
                return
            visit_key = (cur_mod.name, fn.lineno, self_global, extra_identity)
            if visit_key in visited:
                return
            visited.add(visit_key)

            stmts = list(iter_scope_statements(fn.body))
            all_params = [
                *fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs,
                *([fn.args.vararg] if fn.args.vararg else []),
                *([fn.args.kwarg] if fn.args.kwarg else []),
            ]
            param_names = {p.arg for p in all_params}
            context_params = {
                p.arg for p in all_params if dotted(p.annotation).split(".")[-1] == "Context"
            }
            declared_globals: set[str] = set()
            assigned_locals: set[str] = set()
            local_defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
            for stmt in stmts:
                engine.tick()
                if isinstance(stmt, ast.Global):
                    declared_globals.update(stmt.names)
                elif isinstance(stmt, ast.Assign):
                    for t in stmt.targets:
                        assigned_locals.update(_target_names(t))
                elif isinstance(stmt, ast.AnnAssign):
                    assigned_locals.update(_target_names(stmt.target))
                elif isinstance(stmt, ast.AugAssign):
                    assigned_locals.update(_target_names(stmt.target))
                elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                    assigned_locals.update(_target_names(stmt.target))
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    for item in stmt.items:
                        if item.optional_vars is not None:
                            assigned_locals.update(_target_names(item.optional_vars))
                elif isinstance(stmt, ast.Try):
                    for h in stmt.handlers:
                        if h.name:
                            assigned_locals.add(h.name)
                elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    for alias in stmt.names:
                        assigned_locals.add(alias.asname or alias.name.partition(".")[0])
                elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    assigned_locals.add(stmt.name)
                    local_defs[stmt.name] = stmt
                elif isinstance(stmt, ast.ClassDef):
                    assigned_locals.add(stmt.name)

            shadowed = (param_names | assigned_locals) - declared_globals
            identity_vars = set(extra_identity) | {p for p in param_names if _IDENTITY_NAME_RE.search(p)}
            # Two light passes to capture local identity aliases like `sid = ctx.session_id`.
            for _ in range(2):
                changed = False
                for stmt in stmts:
                    if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                        if _is_identity_expr(stmt.value, identity_vars, context_params):
                            for t in targets:
                                if isinstance(t, ast.Name) and t.id not in identity_vars:
                                    identity_vars.add(t.id)
                                    changed = True
                if not changed:
                    break

            def record_write(g_key: tuple[str, str], node: ast.AST) -> None:
                writes.setdefault(g_key, []).append((reg, cur_mod, node))

            def record_read(g_key: tuple[str, str], node: ast.AST) -> None:
                reads.setdefault(g_key, []).append((reg, cur_mod, node))

            def descend_call(
                target: tuple,
                call_args,
                call_kw,
                *,
                callee_self_global: tuple[str, str] | None = None,
                callee_owner_class: str | None = None,
            ) -> None:
                c_mod, c_fn = target
                c_params = [*c_fn.args.posonlyargs, *c_fn.args.args]
                if (callee_self_global is not None or callee_owner_class is not None) and c_params and c_params[0].arg == "self":
                    c_params = c_params[1:]
                callee_id: set[str] = set()
                for param, arg in zip(c_params, call_args):
                    if _is_identity_expr(arg, identity_vars, context_params):
                        callee_id.add(param.arg)
                for kw in call_kw:
                    if kw.arg and _is_identity_expr(kw.value, identity_vars, context_params):
                        callee_id.add(kw.arg)
                inspect_fn(
                    c_mod,
                    c_fn,
                    self_global=callee_self_global,
                    extra_identity=frozenset(callee_id),
                    owner_class=callee_owner_class,
                    depth=depth + 1,
                )

            def scan_expr(expr: ast.AST | None, write_only_ids: set[int]) -> None:
                if expr is None or id(expr) in write_only_ids:
                    return
                engine.tick()
                if isinstance(expr, ast.Name):
                    if isinstance(expr.ctx, ast.Store):
                        return
                    resolved = _resolve_global_ref(expr, cur_mod, shadowed, candidates, self_global)
                    if resolved is not None:
                        record_read(resolved[0], expr)
                    return
                if isinstance(expr, ast.Call):
                    if dotted(expr.func) in {"len", "builtins.len"} and len(expr.args) == 1 and not expr.keywords:
                        if _unwrap_global_access(expr.args[0], cur_mod, shadowed, candidates, self_global) is not None:
                            return
                    if isinstance(expr.func, ast.Attribute) and expr.func.attr in _CONTAINER_MUTATING_METHODS:
                        unwrapped = _unwrap_global_access(expr.func.value, cur_mod, shadowed, candidates, self_global)
                        if unwrapped is not None:
                            g_key, _, steps, chain_ids = unwrapped
                            if not _is_write_partitioned(
                                candidates[g_key], steps, identity_vars, context_params,
                                call_attr=expr.func.attr, call_args=expr.args, call_kw=expr.keywords,
                            ):
                                record_write(g_key, expr)
                            if expr.func.attr in _CONTAINER_MUTATING_READ_METHODS:
                                record_read(g_key, expr)
                            local_skip = write_only_ids | chain_ids
                            for kind, arg in steps:
                                if kind in {"subscript", "setdefault", "get", "pop"} and isinstance(arg, ast.AST):
                                    scan_expr(arg, local_skip)
                            for a in expr.args:
                                scan_expr(a, write_only_ids)
                            for kw in expr.keywords:
                                scan_expr(kw.value, write_only_ids)
                            return
                    if isinstance(expr.func, ast.Attribute):
                        recv_ref = _resolve_global_ref(expr.func.value, cur_mod, shadowed, candidates, self_global)
                        if recv_ref is not None:
                            g_key, _ = recv_ref
                            cand = candidates[g_key]
                            if cand.is_singleton and cand.class_key:
                                method_target = engine.index.method(cand.class_key, expr.func.attr)
                                if method_target is not None:
                                    descend_call(method_target, expr.args, expr.keywords, callee_self_global=g_key)
                                    for a in expr.args:
                                        scan_expr(a, write_only_ids)
                                    for kw in expr.keywords:
                                        scan_expr(kw.value, write_only_ids)
                                    return
                    target = None
                    target_owner_cls = None
                    if isinstance(expr.func, ast.Name) and expr.func.id in local_defs:
                        target = (cur_mod, local_defs[expr.func.id])
                    elif (
                        owner_class
                        and self_global is None
                        and isinstance(expr.func, ast.Attribute)
                        and isinstance(expr.func.value, ast.Name)
                        and expr.func.value.id == "self"
                    ):
                        target = engine.index.method(owner_class, expr.func.attr)
                        target_owner_cls = owner_class
                    else:
                        fn_name = dotted(expr.func)
                        if fn_name:
                            target = engine.index.functions.get(engine.index.resolve(cur_mod, fn_name))
                    if target is not None:
                        descend_call(target, expr.args, expr.keywords, callee_owner_class=target_owner_cls)
                    if isinstance(expr.func, ast.Attribute):
                        scan_expr(expr.func.value, write_only_ids)
                    elif not isinstance(expr.func, ast.Name):
                        scan_expr(expr.func, write_only_ids)
                    for a in expr.args:
                        scan_expr(a, write_only_ids)
                    for kw in expr.keywords:
                        scan_expr(kw.value, write_only_ids)
                    return
                if isinstance(expr, ast.Attribute):
                    resolved = _resolve_global_ref(expr, cur_mod, shadowed, candidates, self_global)
                    if resolved is not None:
                        record_read(resolved[0], expr)
                        return
                    if isinstance(expr.value, ast.Name) and expr.value.id == "self" and self_global is not None:
                        record_read(self_global, expr)
                        return
                    scan_expr(expr.value, write_only_ids)
                    return
                for child in ast.iter_child_nodes(expr):
                    scan_expr(child, write_only_ids)

            def inspect_write_target(target: ast.AST, stmt_node: ast.AST, write_only_ids: set[int]) -> None:
                if isinstance(target, (ast.Tuple, ast.List)):
                    for elt in target.elts:
                        inspect_write_target(elt, stmt_node, write_only_ids)
                    return
                if isinstance(target, ast.Starred):
                    inspect_write_target(target.value, stmt_node, write_only_ids)
                    return
                if isinstance(target, ast.Name):
                    if target.id in declared_globals:
                        resolved = _resolve_global_ref(target, cur_mod, shadowed, candidates, self_global)
                        if resolved is not None:
                            record_write(resolved[0], stmt_node)
                            write_only_ids.add(id(target))
                    return
                unwrapped = _unwrap_global_access(target, cur_mod, shadowed, candidates, self_global)
                if unwrapped is not None:
                    g_key, _, steps, chain_ids = unwrapped
                    write_only_ids.update(chain_ids)
                    if steps and not _is_write_partitioned(candidates[g_key], steps, identity_vars, context_params):
                        record_write(g_key, stmt_node)
                    # Still scan subscript key expressions for reads of other globals.
                    for kind, arg in steps:
                        if kind in {"subscript", "setdefault", "get", "pop"} and isinstance(arg, ast.AST):
                            scan_expr(arg, write_only_ids)

            for stmt in stmts:
                engine.tick()
                write_only_ids: set[int] = set()
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.Pass)):
                    continue
                if isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        inspect_write_target(target, stmt, write_only_ids)
                    scan_expr(stmt.value, write_only_ids)
                elif isinstance(stmt, ast.AnnAssign):
                    if stmt.value is not None:
                        inspect_write_target(stmt.target, stmt, write_only_ids)
                        scan_expr(stmt.value, write_only_ids)
                elif isinstance(stmt, ast.AugAssign):
                    inspect_write_target(stmt.target, stmt, write_only_ids)
                    scan_expr(stmt.value, write_only_ids)
                elif isinstance(stmt, ast.Delete):
                    for target in stmt.targets:
                        unwrapped = _unwrap_global_access(target, cur_mod, shadowed, candidates, self_global)
                        if unwrapped is not None:
                            write_only_ids.update(unwrapped[3])
                elif isinstance(stmt, ast.Expr):
                    val = stmt.value
                    if (
                        isinstance(val, ast.Call)
                        and isinstance(val.func, ast.Attribute)
                        and val.func.attr in _CONTAINER_MUTATING_METHODS
                    ):
                        unwrapped = _unwrap_global_access(val.func.value, cur_mod, shadowed, candidates, self_global)
                        if unwrapped is not None:
                            g_key, _, steps, chain_ids = unwrapped
                            write_only_ids.update(chain_ids)
                            if not _is_write_partitioned(
                                candidates[g_key], steps, identity_vars, context_params,
                                call_attr=val.func.attr, call_args=val.args, call_kw=val.keywords,
                            ):
                                record_write(g_key, val)
                            for kind, arg in steps:
                                if kind in {"subscript", "setdefault", "get", "pop"} and isinstance(arg, ast.AST):
                                    scan_expr(arg, write_only_ids)
                            for a in val.args:
                                scan_expr(a, write_only_ids)
                            for kw in val.keywords:
                                scan_expr(kw.value, write_only_ids)
                            continue
                    scan_expr(val, write_only_ids)
                elif isinstance(stmt, ast.Return):
                    scan_expr(stmt.value, write_only_ids)
                elif isinstance(stmt, ast.If):
                    scan_expr(stmt.test, write_only_ids)
                elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                    scan_expr(stmt.iter, write_only_ids)
                elif isinstance(stmt, ast.While):
                    scan_expr(stmt.test, write_only_ids)
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    for item in stmt.items:
                        scan_expr(item.context_expr, write_only_ids)
                elif isinstance(stmt, ast.Raise):
                    scan_expr(stmt.exc, write_only_ids)
                    scan_expr(stmt.cause, write_only_ids)
                elif isinstance(stmt, ast.Assert):
                    scan_expr(stmt.test, write_only_ids)
                    scan_expr(stmt.msg, write_only_ids)
                elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                    scan_expr(stmt.subject, write_only_ids)
                    for case in stmt.cases:
                        if case.guard is not None:
                            scan_expr(case.guard, write_only_ids)

        inspect_fn(reg.handler_module, reg.function, owner_class=reg.owner_class)

    issues = []
    for g_key in sorted(candidates):
        g_writes = writes.get(g_key)
        g_reads = reads.get(g_key)
        if not g_writes or not g_reads:
            continue
        cand = candidates[g_key]
        write_reg, write_mod, write_node = g_writes[0]
        read_reg, read_mod, read_node = g_reads[0]
        seed_mods = {
            cand.mod.name,
            write_reg.module.name,
            write_reg.handler_module.name,
            write_mod.name,
            read_reg.module.name,
            read_reg.handler_module.name,
            read_mod.name,
        }
        if not (_connected_component(import_graph, seed_mods) & http_modules):
            continue
        issues.append((cand.mod, cand.node, cand.name, write_reg, write_mod, write_node, read_reg, read_mod, read_node))
    return issues
