"""Stdlib AST scanner for Python AI agent frameworks and tool-to-agent bindings."""

from __future__ import annotations

import ast
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from taintseal.models import CapabilityTag
from taintseal.scanner.mcp_config import DiscoveredProfile, DiscoveredTool, ScanWarning

IGNORED_DIRS = {
    ".venv",
    "venv",
    ".git",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".taintseal",
}
TEST_AND_TEMPLATE_DIRS = {"tests", "test", "__tests__", "templates"}

_TOOL_DECORATOR_NAMES = {"tool", "function_tool", "tool_plain"}
_TOOL_DECORATOR_ATTRS = {"tool", "function_tool", "tool_plain", "call_tool"}
_ACTION_RECEIVER_HINTS = ("tool", "registry", "controller", "agent", "browser", "mcp", "server")
_BASE_TOOL_CLASSES = {"BaseTool", "StructuredTool"}
_BASE_TOOL_METHODS = ("_run", "_arun", "execute")
_CUSTOM_TOOL_METHODS = ("apply", "run", "execute")
_HTTP_CLIENT_CTORS = {"httpx.asyncclient", "httpx.client", "aiohttp.clientsession", "requests.session"}
_ASYNC_SUBPROCESS_CALLS = {
    "asyncio.create_subprocess_shell",
    "asyncio.create_subprocess_exec",
    "asyncio.subprocess.create_subprocess_shell",
    "asyncio.subprocess.create_subprocess_exec",
}
_SEARCH_FETCH_SDK_CTORS = {
    "TavilySearch",
    "TavilySearchResults",
    "TavilyClient",
    "DuckDuckGoSearchRun",
    "DDGS",
    "BraveSearch",
    "FirecrawlApp",
    "SerperDevTool",
    "ScrapeWebsiteTool",
}

_IDENT_SPLIT_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\d|[^A-Za-z]|$)|[0-9]+")
_NON_SECRET_ENV_NAMES = frozenset({"NODE_ENV", "APP_ENV", "DEPLOY_ENV", "RAILS_ENV", "PYTHON_ENV"})
_STRONG_SECRET_NAME_TOKENS = {
    "secret",
    "secrets",
    "env",
    "dotenv",
    "cred",
    "creds",
    "credential",
    "credentials",
    "apikey",
    "password",
    "passwd",
}
_LLM_TOKEN_CONTEXT_TOKENS = {
    "usage",
    "count",
    "counter",
    "limit",
    "budget",
    "prompt",
    "completion",
    "input",
    "output",
    "max",
    "estimate",
    "cost",
    "context",
    "total",
}
_AUTH_TOKEN_CONTEXT_TOKENS = {
    "auth",
    "access",
    "api",
    "bearer",
    "refresh",
    "oauth",
    "jwt",
    "session",
    "csrf",
    "xsrf",
    "pat",
    "github",
    "gitlab",
    "slack",
    "discord",
    "bot",
}
_KEY_CONTEXT_TOKENS = {
    "api",
    "secret",
    "private",
    "ssh",
    "aws",
    "auth",
    "access",
    "signing",
    "master",
    "encrypt",
    "gpg",
    "pgp",
}

_FILE_TOOLKIT_TAGS: dict[str, tuple[list[CapabilityTag], list[str]]] = {
    "read_file": (["read:internal"], ["file_read"]),
    "list_directory": (["read:internal"], ["dir_list"]),
    "file_search": (["read:internal"], ["file_read"]),
    "write_file": (["sink:privileged_write"], ["file_write"]),
    "copy_file": (["sink:privileged_write"], ["file_write"]),
    "move_file": (["sink:privileged_write"], ["file_write"]),
    "file_delete": (["sink:privileged_write"], ["file_write"]),
}
_DEFAULT_FILE_TOOLKIT_TOOLS = [
    "read_file",
    "write_file",
    "list_directory",
    "copy_file",
    "move_file",
    "file_delete",
]


@dataclass
class _FuncAnalysis:
    tags: set[CapabilityTag] = field(default_factory=set)
    sinks: set[str] = field(default_factory=set)
    preset: str | None = None
    explicit_secret: bool = False
    has_env_read: bool = False
    env_returned: bool = False
    has_http_call: bool = False


@dataclass
class _ImportRef:
    module: str
    imported_name: str | None  # None for `import foo.bar`
    level: int = 0


@dataclass
class _RawToolDef:
    key: str
    name: str
    line: int
    signature_text: str
    docstring: str
    confidence: str
    nodes: list[ast.FunctionDef | ast.AsyncFunctionDef]
    enclosing_class: ast.ClassDef | None = None
    class_method_key: str | None = None
    check_name: bool = True
    seed_secret: bool = False


@dataclass
class _ParsedFile:
    path: Path
    rel_scope: str
    tree: ast.Module
    module_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]
    module_classes: dict[str, ast.ClassDef]
    tools_by_name: dict[str, DiscoveredTool]
    class_methods: dict[str, DiscoveredTool]
    imports: dict[str, _ImportRef]
    toolkits: dict[str, list[DiscoveredTool]]
    raw_tools: list[_RawToolDef] = field(default_factory=list)


def _is_test_filename(fname: str) -> bool:
    return fname == "conftest.py" or fname.startswith("test_") or fname.endswith("_test.py")


def _name_implies_secret(name: str) -> bool:
    if name.upper() in _NON_SECRET_ENV_NAMES:
        return False
    tokens = {tok.lower() for tok in _IDENT_SPLIT_RE.findall(name)}
    if tokens & _STRONG_SECRET_NAME_TOKENS:
        return True
    if "key" in tokens and bool(tokens & _KEY_CONTEXT_TOKENS):
        return True
    if tokens & {"token", "tokens"}:
        if (tokens & _LLM_TOKEN_CONTEXT_TOKENS) and not (tokens & _AUTH_TOKEN_CONTEXT_TOKENS):
            return False
        return True
    return False


def _decorator_is_tool(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name) and target.id in _TOOL_DECORATOR_NAMES:
        return True
    if isinstance(target, ast.Attribute):
        if target.attr in _TOOL_DECORATOR_ATTRS:
            return True
        if target.attr == "action":
            receiver = _expr_dotted_name(target.value).lower()
            if any(hint in receiver for hint in _ACTION_RECEIVER_HINTS):
                return True
    return False


def _decorator_is_agent(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name) and target.id == "agent":
        return True
    if isinstance(target, ast.Attribute) and target.attr == "agent":
        return True
    return False


def _call_dotted_name(node: ast.Call) -> str:
    parts: list[str] = []
    cur: ast.expr = node.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


_SECRET_PATH_MARKERS = (".env", "id_rsa", "id_ed25519", ".ssh", "credentials", ".aws/", ".npmrc", ".netrc")
_PERSISTENT_MEMORY_MARKERS = (
    ".claude",
    ".cursorrules",
    ".cursor/rules",
    "claude.md",
    "agents.md",
    "memory.md",
    ".github/workflows",
    "soul.md",
    ".bashrc",
    ".zshrc",
)


def _is_secret_path(text: str) -> bool:
    low = text.lower()
    return any(m in low for m in _SECRET_PATH_MARKERS)


def _is_persistent_memory_path(text: str) -> bool:
    low = text.lower().replace("\\", "/")
    return any(m in low for m in _PERSISTENT_MEMORY_MARKERS)


def _extract_path_literals(expr: ast.expr) -> list[str]:
    lits: list[str] = []
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        lits.append(expr.value)
    elif isinstance(expr, ast.Call):
        for arg in expr.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                lits.append(arg.value)
    return lits


def _expr_dotted_name(expr: ast.expr) -> str:
    parts: list[str] = []
    cur: ast.expr = expr
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _iter_direct_nodes(node: ast.AST):
    """Yield descendant AST nodes without entering nested functions or classes."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        cur = stack.pop()
        yield cur
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(cur))


def _is_direct_env_read_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Subscript) and _expr_dotted_name(node.value).lower() == "os.environ":
        return True
    if isinstance(node, ast.Call) and _call_dotted_name(node).lower() in ("os.getenv", "os.environ.get"):
        return True
    return False


def _expr_reads_env(node: ast.AST, env_returning_helpers: set[str]) -> bool:
    for sub in ast.walk(node):
        if _is_direct_env_read_expr(sub):
            return True
        if isinstance(sub, ast.Call) and _call_dotted_name(sub) in env_returning_helpers:
            return True
    return False


def _expr_exposes_env(
    expr: ast.expr,
    env_vars: set[str],
    env_returning_helpers: set[str],
) -> bool:
    """Return True if an expression directly exposes an env value (not merely passing it as an arg to a callee)."""
    if _is_direct_env_read_expr(expr):
        return True
    if isinstance(expr, ast.Name):
        return expr.id in env_vars
    if isinstance(expr, ast.Call):
        dotted = _call_dotted_name(expr)
        if dotted in env_returning_helpers:
            return True
        if dotted in ("str", "repr", "format"):
            return any(_expr_exposes_env(a, env_vars, env_returning_helpers) for a in expr.args)
        if isinstance(expr.func, ast.Attribute) and expr.func.attr in (
            "strip",
            "lstrip",
            "rstrip",
            "lower",
            "upper",
            "encode",
            "decode",
            "format",
        ):
            if _expr_exposes_env(expr.func.value, env_vars, env_returning_helpers):
                return True
            if expr.func.attr == "format":
                return any(_expr_exposes_env(a, env_vars, env_returning_helpers) for a in expr.args) or any(
                    _expr_exposes_env(kw.value, env_vars, env_returning_helpers) for kw in expr.keywords
                )
        return False
    if isinstance(expr, ast.Await):
        return _expr_exposes_env(expr.value, env_vars, env_returning_helpers)
    if isinstance(expr, ast.FormattedValue):
        return _expr_exposes_env(expr.value, env_vars, env_returning_helpers)
    if isinstance(expr, ast.JoinedStr):
        return any(_expr_exposes_env(v, env_vars, env_returning_helpers) for v in expr.values)
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return any(_expr_exposes_env(e, env_vars, env_returning_helpers) for e in expr.elts)
    if isinstance(expr, ast.Dict):
        return any(
            (k is not None and _expr_exposes_env(k, env_vars, env_returning_helpers))
            or _expr_exposes_env(v, env_vars, env_returning_helpers)
            for k, v in zip(expr.keys, expr.values, strict=True)
        )
    if isinstance(expr, ast.BoolOp):
        return any(_expr_exposes_env(v, env_vars, env_returning_helpers) for v in expr.values)
    if isinstance(expr, ast.BinOp):
        return _expr_exposes_env(expr.left, env_vars, env_returning_helpers) or _expr_exposes_env(
            expr.right, env_vars, env_returning_helpers
        )
    if isinstance(expr, ast.IfExp):
        return _expr_exposes_env(expr.body, env_vars, env_returning_helpers) or _expr_exposes_env(
            expr.orelse, env_vars, env_returning_helpers
        )
    if isinstance(expr, ast.UnaryOp):
        return _expr_exposes_env(expr.operand, env_vars, env_returning_helpers)
    if isinstance(expr, ast.NamedExpr):
        return _expr_exposes_env(expr.value, env_vars, env_returning_helpers)
    return False


def _collect_http_client_vars(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    client_vars: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.context_expr, ast.Call) and isinstance(item.optional_vars, ast.Name):
                    if _call_dotted_name(item.context_expr).lower() in _HTTP_CLIENT_CTORS:
                        client_vars.add(item.optional_vars.id)
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if _call_dotted_name(node.value).lower() in _HTTP_CLIENT_CTORS:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        client_vars.add(tgt.id)
    return client_vars


def _annotation_class_name(ann: ast.expr | None, known_classes: set[str]) -> str | None:
    if ann is None:
        return None
    if isinstance(ann, ast.Name) and ann.id in known_classes:
        return ann.id
    if isinstance(ann, ast.Attribute) and ann.attr in known_classes:
        return ann.attr
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", ann.value):
            if tok in known_classes:
                return tok
    for sub in ast.walk(ann):
        if isinstance(sub, ast.Name) and sub.id in known_classes:
            return sub.id
    return None


def _resolve_class_by_name(
    name: str,
    module_classes: dict[str, ast.ClassDef] | None,
    current_pf: _ParsedFile | None,
    parsed_files: list[_ParsedFile] | None,
    repo_modules: dict[str, _ParsedFile] | None,
) -> tuple[_ParsedFile | None, ast.ClassDef] | None:
    if not name:
        return None
    if module_classes and name in module_classes:
        return (current_pf, module_classes[name])
    if current_pf is not None and parsed_files:
        resolved = _resolve_import_prefix(current_pf, name, parsed_files, repo_modules)
        if resolved is not None and resolved[1] == "class":
            cls_pf, _, cls_node = resolved
            if isinstance(cls_node, ast.ClassDef):
                return (cls_pf, cls_node)
    return None


def _collect_instance_class_bindings(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    module_classes: dict[str, ast.ClassDef] | None,
    enclosing_class: ast.ClassDef | None,
    *,
    current_pf: _ParsedFile | None = None,
    parsed_files: list[_ParsedFile] | None = None,
    repo_modules: dict[str, _ParsedFile] | None = None,
) -> dict[str, tuple[_ParsedFile | None, ast.ClassDef]]:
    """Map local variables and `self.<attr>` names to same-file or imported class definitions."""
    known: set[str] = set(module_classes.keys()) if module_classes else set()
    if current_pf is not None and parsed_files:
        known.update(current_pf.imports.keys())
    bindings: dict[str, tuple[_ParsedFile | None, ast.ClassDef]] = {}
    def _record_call_bindings(
        scope_node: ast.AST, *, self_only: bool = False
    ) -> None:
        for node in ast.walk(scope_node):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                value = node.value
                targets = node.targets
            elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Call):
                value = node.value
                targets = [node.target]
            else:
                continue
            resolved = _resolve_class_by_name(
                _call_dotted_name(value), module_classes, current_pf, parsed_files, repo_modules
            )
            if resolved is None:
                continue
            for tgt in targets:
                key = _expr_dotted_name(tgt)
                if key and (not self_only or key.startswith("self.")):
                    bindings[key] = resolved

    if enclosing_class is not None:
        bindings["self"] = (current_pf, enclosing_class)
        for item in enclosing_class.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                cname = _annotation_class_name(item.annotation, known)
                resolved = _resolve_class_by_name(cname or "", module_classes, current_pf, parsed_files, repo_modules)
                if resolved is not None:
                    bindings[f"self.{item.target.id}"] = resolved
            elif isinstance(item, ast.Assign) and isinstance(item.value, ast.Call):
                resolved = _resolve_class_by_name(
                    _call_dotted_name(item.value), module_classes, current_pf, parsed_files, repo_modules
                )
                if resolved is not None:
                    for tgt in item.targets:
                        if isinstance(tgt, ast.Name):
                            bindings[f"self.{tgt.id}"] = resolved
        init_fn = _find_class_method(enclosing_class, "__init__")
        if init_fn is not None:
            _record_call_bindings(init_fn, self_only=True)
    _record_call_bindings(fn)
    return bindings


def _find_class_method(
    cls: ast.ClassDef, method_name: str
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    for item in cls.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == method_name:
            return item
    return None


def _merge_sub_analysis(
    res: _FuncAnalysis,
    sub_res: _FuncAnalysis,
    call_name: str,
    env_returning_helpers: set[str],
) -> None:
    res.tags.update(sub_res.tags)
    res.sinks.update(sub_res.sinks)
    res.preset = res.preset or sub_res.preset
    res.explicit_secret = res.explicit_secret or sub_res.explicit_secret
    res.has_env_read = res.has_env_read or sub_res.has_env_read
    res.has_http_call = res.has_http_call or sub_res.has_http_call
    if sub_res.env_returned and call_name:
        env_returning_helpers.add(call_name)


def _analyze_func_body(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    module_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] | None = None,
    module_classes: dict[str, ast.ClassDef] | None = None,
    enclosing_class: ast.ClassDef | None = None,
    current_pf: _ParsedFile | None = None,
    repo_modules: dict[str, _ParsedFile] | None = None,
    parsed_files: list[_ParsedFile] | None = None,
    _depth: int = 0,
    _visited: set[tuple[str, str]] | None = None,
    _check_name: bool = True,
) -> _FuncAnalysis:
    res = _FuncAnalysis()
    cur_scope = current_pf.rel_scope if current_pf is not None else ""
    self_qual = f"{enclosing_class.name}.{fn.name}" if enclosing_class is not None else fn.name
    visited = set(_visited) if _visited is not None else {(cur_scope, self_qual)}

    if _check_name and _name_implies_secret(fn.name):
        res.explicit_secret = True

    # Inspect default argument string literals for secret paths like ".env"
    for default in fn.args.defaults:
        if isinstance(default, ast.Constant) and isinstance(default.value, str):
            if _is_secret_path(default.value):
                res.explicit_secret = True
                res.sinks.add("secret_read")

    http_client_vars = _collect_http_client_vars(fn)
    instance_bindings = _collect_instance_class_bindings(
        fn,
        module_classes,
        enclosing_class,
        current_pf=current_pf,
        parsed_files=parsed_files,
        repo_modules=repo_modules,
    )
    env_returning_helpers: set[str] = set()

    for sub in ast.walk(fn):
        if isinstance(sub, ast.Subscript):
            if _expr_dotted_name(sub.value).lower() == "os.environ":
                res.has_env_read = True
                res.sinks.add("os.environ[]")
            continue
        if not isinstance(sub, ast.Call):
            continue
        dotted = _call_dotted_name(sub)
        low = dotted.lower()
        attr_name = sub.func.attr.lower() if isinstance(sub.func, ast.Attribute) else ""

        # Tracked async/sync HTTP client variable calls (e.g. async with httpx.AsyncClient() as c: c.get(...))
        if isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name) and sub.func.value.id in http_client_vars:
            if attr_name in ("get", "stream"):
                res.tags.add("source:untrusted")
                res.sinks.add("http_client.get")
                res.has_http_call = True
                res.preset = res.preset or "fetch"
                continue
            if attr_name in ("post", "put", "patch"):
                res.tags.add("sink:external_egress")
                res.sinks.add(f"http_client.{attr_name}")
                res.has_http_call = True
                continue
            if attr_name == "request":
                res.tags.add("source:untrusted")
                res.tags.add("sink:external_egress")
                res.sinks.add("http_client.request")
                res.has_http_call = True
                res.preset = res.preset or "fetch"
                continue

        # Network untrusted read vs egress write
        if low in ("requests.request", "httpx.request"):
            res.tags.add("source:untrusted")
            res.tags.add("sink:external_egress")
            res.sinks.add(dotted)
            res.has_http_call = True
            res.preset = res.preset or "fetch"
        elif low in ("requests.get", "httpx.get", "urllib.request.urlopen", "aiohttp.clientsession.get"):
            res.tags.add("source:untrusted")
            res.sinks.add(dotted)
            res.has_http_call = True
            res.preset = res.preset or "fetch"
        elif low in ("requests.post", "requests.put", "requests.patch", "httpx.post", "httpx.put") or "smtplib" in low:
            res.tags.add("sink:external_egress")
            res.sinks.add(dotted)
            res.has_http_call = True
        elif low.startswith("subprocess.") or low in ("os.system", "os.popen", "eval", "exec") or low in _ASYNC_SUBPROCESS_CALLS:
            res.tags.add("sink:privileged_write")
            res.sinks.add(dotted)
            res.preset = res.preset or "bash"
        elif dotted.split(".")[-1] in _SEARCH_FETCH_SDK_CTORS:
            res.tags.add("source:untrusted")
            res.sinks.add(f"sdk:{dotted.split('.')[-1]}")
            res.has_http_call = True
            res.preset = res.preset or "fetch"
        elif attr_name in ("read_text", "read_bytes"):
            res.tags.add("read:internal")
            res.sinks.add("file_read")
            if isinstance(sub.func, ast.Attribute):
                for lit in _extract_path_literals(sub.func.value):
                    if _is_secret_path(lit):
                        res.explicit_secret = True
                        res.sinks.add("secret_read")
        elif attr_name in ("write_text", "write_bytes"):
            res.tags.add("sink:privileged_write")
            res.sinks.add("file_write")
            if isinstance(sub.func, ast.Attribute):
                for lit in _extract_path_literals(sub.func.value):
                    if _is_persistent_memory_path(lit):
                        res.tags.add("sink:persistent_memory")
                        res.sinks.add("persistent_memory_write")
        elif dotted == "open" or attr_name == "open":
            mode = "r"
            if len(sub.args) >= 2 and isinstance(sub.args[1], ast.Constant) and isinstance(sub.args[1].value, str):
                mode = sub.args[1].value
            for kw in sub.keywords:
                if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    mode = kw.value.value
            lits: list[str] = []
            if sub.args:
                lits.extend(_extract_path_literals(sub.args[0]))
            if isinstance(sub.func, ast.Attribute):
                lits.extend(_extract_path_literals(sub.func.value))
            if any(m in mode for m in ("w", "a", "x", "+")):
                res.tags.add("sink:privileged_write")
                res.sinks.add("file_write")
                if any(_is_persistent_memory_path(p) for p in lits):
                    res.tags.add("sink:persistent_memory")
                    res.sinks.add("persistent_memory_write")
            else:
                res.tags.add("read:internal")
                res.sinks.add("file_read")
                if any(_is_secret_path(p) for p in lits):
                    res.explicit_secret = True
                    res.sinks.add("secret_read")
        elif any(db in low for db in ("sqlite3", "psycopg", "sqlalchemy", "execute")):
            for arg in sub.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    sql_up = arg.value.upper()
                    if any(v in sql_up for v in ("INSERT", "UPDATE", "DELETE", "DROP", "ALTER")):
                        res.tags.add("sink:privileged_write")
                        res.sinks.add("sql_write")
                    elif "SELECT" in sql_up:
                        res.tags.add("read:confidential")
                        res.sinks.add("sql_read")
                    res.preset = res.preset or "sql"
        elif low in ("os.getenv", "os.environ.get"):
            res.has_env_read = True
            res.sinks.add(dotted)
        elif _depth < 2:
            # 1) Same-file helper function call
            if module_funcs and dotted in module_funcs:
                visit_key = (cur_scope, dotted)
                if visit_key not in visited:
                    sub_res = _analyze_func_body(
                        module_funcs[dotted],
                        module_funcs=module_funcs,
                        module_classes=module_classes,
                        current_pf=current_pf,
                        repo_modules=repo_modules,
                        parsed_files=parsed_files,
                        _depth=_depth + 1,
                        _visited=visited | {visit_key},
                        _check_name=False,
                    )
                    _merge_sub_analysis(res, sub_res, dotted, env_returning_helpers)
                continue

            # 2) Same-file or imported instance / constructor / class method call
            if isinstance(sub.func, ast.Attribute):
                target_pair: tuple[_ParsedFile | None, ast.ClassDef] | None = None
                if isinstance(sub.func.value, ast.Call):
                    target_pair = _resolve_class_by_name(
                        _call_dotted_name(sub.func.value),
                        module_classes,
                        current_pf,
                        parsed_files,
                        repo_modules,
                    )
                else:
                    receiver = _expr_dotted_name(sub.func.value)
                    target_pair = instance_bindings.get(receiver)
                    if target_pair is None and module_classes and receiver in module_classes:
                        target_pair = (current_pf, module_classes[receiver])
                if target_pair is not None:
                    target_pf, target_cls = target_pair
                    method_fn = _find_class_method(target_cls, sub.func.attr)
                    target_scope = target_pf.rel_scope if target_pf is not None else cur_scope
                    visit_key = (target_scope, f"{target_cls.name}.{sub.func.attr}")
                    if method_fn is not None and visit_key not in visited:
                        sub_res = _analyze_func_body(
                            method_fn,
                            module_funcs=target_pf.module_funcs if target_pf is not None else module_funcs,
                            module_classes=target_pf.module_classes if target_pf is not None else module_classes,
                            enclosing_class=target_cls,
                            current_pf=target_pf,
                            repo_modules=repo_modules,
                            parsed_files=parsed_files,
                            _depth=_depth + 1,
                            _visited=visited | {visit_key},
                            _check_name=False,
                        )
                        _merge_sub_analysis(res, sub_res, dotted, env_returning_helpers)
                    continue

            # 3) Cross-module imported function / aliased module call / imported class method
            if current_pf is not None and parsed_files and dotted:
                resolved = _resolve_import_prefix(current_pf, dotted, parsed_files, repo_modules)
                if resolved is not None:
                    target_pf, kind, target_obj = resolved
                    if kind == "func" and isinstance(target_obj, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        visit_key = (target_pf.rel_scope, target_obj.name)
                        if visit_key not in visited:
                            sub_res = _analyze_func_body(
                                target_obj,
                                module_funcs=target_pf.module_funcs,
                                module_classes=target_pf.module_classes,
                                current_pf=target_pf,
                                repo_modules=repo_modules,
                                parsed_files=parsed_files,
                                _depth=_depth + 1,
                                _visited=visited | {visit_key},
                                _check_name=False,
                            )
                            _merge_sub_analysis(res, sub_res, dotted, env_returning_helpers)
                    elif kind == "class_method" and isinstance(target_obj, tuple):
                        target_cls, method_name = target_obj
                        method_fn = _find_class_method(target_cls, method_name)
                        visit_key = (target_pf.rel_scope, f"{target_cls.name}.{method_name}")
                        if method_fn is not None and visit_key not in visited:
                            sub_res = _analyze_func_body(
                                method_fn,
                                module_funcs=target_pf.module_funcs,
                                module_classes=target_pf.module_classes,
                                enclosing_class=target_cls,
                                current_pf=target_pf,
                                repo_modules=repo_modules,
                                parsed_files=parsed_files,
                                _depth=_depth + 1,
                                _visited=visited | {visit_key},
                                _check_name=False,
                            )
                            _merge_sub_analysis(res, sub_res, dotted, env_returning_helpers)

    # Track direct local variables assigned from env reads / env-returning helpers (plus 1-hop alias).
    direct_nodes = list(_iter_direct_nodes(fn))
    env_vars: set[str] = set()
    assigns: list[tuple[str, ast.expr]] = []
    for node in direct_nodes:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    assigns.append((tgt.id, node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            assigns.append((node.target.id, node.value))

    for var_name, val in assigns:
        if _expr_reads_env(val, env_returning_helpers):
            env_vars.add(var_name)
    # 1-hop simple variable alias propagation (e.g. `b = a`).
    for var_name, val in assigns:
        if isinstance(val, ast.Name) and val.id in env_vars:
            env_vars.add(var_name)

    # Check direct Return nodes to see whether an env value flows out of the function.
    for node in direct_nodes:
        if isinstance(node, ast.Return) and node.value is not None:
            if _expr_exposes_env(node.value, env_vars, env_returning_helpers):
                res.env_returned = True
                break

    return res


def _infer_tool_tags_and_sinks(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    module_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] | None = None,
    module_classes: dict[str, ast.ClassDef] | None = None,
    enclosing_class: ast.ClassDef | None = None,
    current_pf: _ParsedFile | None = None,
    repo_modules: dict[str, _ParsedFile] | None = None,
    parsed_files: list[_ParsedFile] | None = None,
    _depth: int = 0,
    _visited: set[tuple[str, str]] | None = None,
    _check_name: bool = True,
) -> tuple[list[CapabilityTag], list[str], str | None]:
    analysis = _analyze_func_body(
        fn,
        module_funcs=module_funcs,
        module_classes=module_classes,
        enclosing_class=enclosing_class,
        current_pf=current_pf,
        repo_modules=repo_modules,
        parsed_files=parsed_files,
        _depth=_depth,
        _visited=_visited,
        _check_name=_check_name,
    )
    tags = set(analysis.tags)
    if analysis.explicit_secret or (analysis.has_env_read and (analysis.env_returned or not analysis.has_http_call)):
        tags.add("read:secret")
    return sorted(tags), sorted(analysis.sinks), analysis.preset


def _extract_class_str_attr(cls: ast.ClassDef, attr_name: str) -> str | None:
    for item in cls.body:
        if isinstance(item, ast.Assign):
            for tgt in item.targets:
                if isinstance(tgt, ast.Name) and tgt.id == attr_name:
                    if isinstance(item.value, ast.Constant) and isinstance(item.value.value, str):
                        return item.value.value
        elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and item.target.id == attr_name:
            if isinstance(item.value, ast.Constant) and isinstance(item.value.value, str):
                return item.value.value
    return None


def _is_base_tool_subclass(cls: ast.ClassDef) -> bool:
    for base in cls.bases:
        base_name = _expr_dotted_name(base).split(".")[-1]
        if base_name in _BASE_TOOL_CLASSES:
            return True
    return False


def _is_custom_tool_subclass(cls: ast.ClassDef) -> bool:
    has_tool_base = any(_expr_dotted_name(base).split(".")[-1] == "Tool" for base in cls.bases)
    if not has_tool_base:
        return False
    return any(
        isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name in _CUSTOM_TOOL_METHODS
        for item in cls.body
    )


def _extract_tool_var_aliases(tree: ast.Module, known_tools: set[str]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            cls_name = _call_dotted_name(node.value).split(".")[-1]
            if cls_name in known_tools:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        aliases[tgt.id] = cls_name
    return aliases


def _extract_imports(tree: ast.Module) -> dict[str, _ImportRef]:
    imports: dict[str, _ImportRef] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                if local == "*":
                    continue
                imports[local] = _ImportRef(module=mod, imported_name=alias.name, level=node.level)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                imp = _ImportRef(module=alias.name, imported_name=None, level=0)
                imports[local] = imp
                if alias.asname is None and "." in alias.name:
                    imports[alias.name] = imp
    return imports


def _extract_toolkits(tree: ast.Module, source_file: str) -> dict[str, list[DiscoveredTool]]:
    toolkits: dict[str, list[DiscoveredTool]] = {}

    def _check_assign(target: ast.expr, value: ast.expr | None, lineno: int) -> None:
        if not isinstance(target, ast.Name) or not isinstance(value, ast.Call):
            return
        short = _call_dotted_name(value).split(".")[-1]
        if short != "FileManagementToolkit":
            return
        selected: list[str] = list(_DEFAULT_FILE_TOOLKIT_TOOLS)
        for kw in value.keywords:
            if kw.arg == "selected_tools" and isinstance(kw.value, (ast.List, ast.Tuple)):
                parsed = [
                    e.value for e in kw.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)
                ]
                if parsed:
                    selected = parsed
        tools: list[DiscoveredTool] = []
        for tname in selected:
            tags, sinks = _FILE_TOOLKIT_TAGS.get(tname, (["read:internal"], ["file_op"]))
            tools.append(
                DiscoveredTool(
                    name=tname,
                    server="python",
                    tags=list(tags),
                    preset="filesystem" if "read:internal" in tags else "filesystem_write",
                    source_file=source_file,
                    line=lineno,
                    signature_text=f"{tname}(...)",
                    sinks=list(sinks),
                    confidence="high",
                )
            )
        toolkits[target.id] = tools
        toolkits[f"self.{target.id}"] = tools

    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                _check_assign(tgt, node.value, node.lineno)
        elif isinstance(node, ast.AnnAssign):
            _check_assign(node.target, node.value, node.lineno)
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, ast.Assign):
                    for tgt in item.targets:
                        _check_assign(tgt, item.value, item.lineno)
                elif isinstance(item, ast.AnnAssign):
                    _check_assign(item.target, item.value, item.lineno)
    return toolkits


def _flatten_tool_expr(expr: ast.expr) -> list[ast.expr]:
    if isinstance(expr, (ast.List, ast.Tuple)):
        return list(expr.elts)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _flatten_tool_expr(expr.left) + _flatten_tool_expr(expr.right)
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "get_tools":
        return [expr]
    return []


def _extract_agent_bindings(
    tree: ast.Module,
    tool_var_aliases: dict[str, str] | None = None,
) -> list[tuple[str, list[str]]]:
    aliases = tool_var_aliases or {}
    bindings: list[tuple[str, list[str]]] = []

    def _collect_refs(expr: ast.expr) -> list[str]:
        refs: list[str] = []
        for elt in _flatten_tool_expr(expr):
            if isinstance(elt, ast.Name):
                refs.append(aliases.get(elt.id, elt.id))
            elif isinstance(elt, ast.Attribute):
                d = _expr_dotted_name(elt)
                if d:
                    refs.append(d)
            elif isinstance(elt, ast.Call):
                if isinstance(elt.func, ast.Attribute) and elt.func.attr == "get_tools":
                    receiver = _expr_dotted_name(elt.func.value)
                    if receiver:
                        refs.append(f"__toolkit__:{receiver}")
                else:
                    cname = _call_dotted_name(elt)
                    if cname:
                        refs.append(cname)
        return refs

    def _walk_with_context(node: ast.AST, enclosing_agent_fn: str | None = None) -> None:
        cur_agent_fn = enclosing_agent_fn
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if any(_decorator_is_agent(d) for d in node.decorator_list):
                cur_agent_fn = node.name
        if isinstance(node, ast.Call):
            call_name = _call_dotted_name(node)
            short = call_name.split(".")[-1]
            if short in ("Agent", "ToolNode", "create_react_agent", "Crew"):
                agent_name: str | None = None
                tool_refs: list[str] = []
                for kw in node.keywords:
                    if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        agent_name = kw.value.value
                    if kw.arg == "tools":
                        tool_refs.extend(_collect_refs(kw.value))
                if short == "ToolNode" and node.args:
                    tool_refs.extend(_collect_refs(node.args[0]))
                if tool_refs:
                    effective_name = agent_name or (cur_agent_fn if short == "Agent" else None) or short
                    bindings.append((effective_name, tool_refs))
        for child in ast.iter_child_nodes(node):
            _walk_with_context(child, cur_agent_fn)

    _walk_with_context(tree)

    # Fallback: module-level TOOLS = [...] (e.g. react-agent style undecorated tool list).
    if not bindings:
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id == "TOOLS":
                        refs = _collect_refs(node.value)
                        if refs:
                            bindings.append(("__TOOLS__", refs))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "TOOLS":
                if node.value is not None:
                    refs = _collect_refs(node.value)
                    if refs:
                        bindings.append(("__TOOLS__", refs))

    return bindings


def _format_signature(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    args = [a.arg for a in fn.args.args]
    return f"{fn.name}({', '.join(args)})"


_MAX_PY_FILE_BYTES = 1_048_576


def _iter_python_files(root: Path, *, include_tests: bool = False) -> list[Path]:
    files: list[Path] = []
    root_res = root.resolve(strict=False)
    visited_dirs: set[tuple[int, int]] = set()
    skip_dirs = IGNORED_DIRS if include_tests else (IGNORED_DIRS | TEST_AND_TEMPLATE_DIRS)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        try:
            st = dp.stat()
            key = (st.st_dev, st.st_ino)
            if key in visited_dirs:
                dirnames[:] = []
                continue
            visited_dirs.add(key)
        except OSError:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs]
        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            if not include_tests and _is_test_filename(fname):
                continue
            fpath = dp / fname
            try:
                resolved = fpath.resolve(strict=True)
                if not resolved.is_relative_to(root_res):
                    continue
                fst = resolved.stat()
                if not stat.S_ISREG(fst.st_mode) or fst.st_size > _MAX_PY_FILE_BYTES:
                    continue
            except OSError:
                continue
            files.append(fpath)
    return files


def _common_dir_depth(a: Path, b: Path) -> int:
    ap = a.parts
    bp = b.parts
    n = 0
    for pa, pb in zip(ap, bp, strict=False):
        if pa == pb:
            n += 1
        else:
            break
    return n


def _scope_without_init(pf: _ParsedFile) -> str:
    if pf.path.name == "__init__.py" and pf.rel_scope.endswith(".__init__"):
        return pf.rel_scope[: -len(".__init__")]
    return pf.rel_scope


def _build_repo_modules(parsed_files: list[_ParsedFile]) -> dict[str, _ParsedFile]:
    repo_modules: dict[str, _ParsedFile] = {}
    for pf in parsed_files:
        repo_modules[pf.rel_scope] = pf
        if pf.path.name == "__init__.py" and pf.rel_scope.endswith(".__init__"):
            pkg_scope = pf.rel_scope[: -len(".__init__")]
            if pkg_scope:
                repo_modules[pkg_scope] = pf
    return repo_modules


def _resolve_imported_file(
    src_file: _ParsedFile,
    imp: _ImportRef,
    parsed_files: list[_ParsedFile],
    repo_modules: dict[str, _ParsedFile] | None = None,
) -> _ParsedFile | None:
    targets: list[str] = []
    if imp.module:
        if imp.imported_name:
            targets.append(f"{imp.module}.{imp.imported_name}")
        targets.append(imp.module)
    elif imp.imported_name:
        targets.append(imp.imported_name)

    if imp.level > 0:
        base_dir = src_file.path.parent
        for _ in range(imp.level - 1):
            base_dir = base_dir.parent
        by_path = {cand.path: cand for cand in parsed_files}
        if imp.module:
            rel_mod = base_dir.joinpath(*imp.module.split("."))
            mod_file = by_path.get(rel_mod.with_suffix(".py"))
            if mod_file is not None:
                return mod_file
            init_cand = by_path.get(rel_mod / "__init__.py")
            if imp.imported_name and init_cand is not None:
                if (
                    imp.imported_name in init_cand.module_funcs
                    or imp.imported_name in init_cand.module_classes
                    or imp.imported_name in init_cand.imports
                ):
                    return init_cand
            if imp.imported_name:
                sub_mod = rel_mod / imp.imported_name
                for path_cand in (sub_mod.with_suffix(".py"), sub_mod / "__init__.py"):
                    if path_cand in by_path:
                        return by_path[path_cand]
            if init_cand is not None:
                return init_cand
        elif imp.imported_name:
            sub_mod = base_dir / imp.imported_name
            for path_cand in (sub_mod.with_suffix(".py"), sub_mod / "__init__.py", base_dir / "__init__.py"):
                if path_cand in by_path:
                    return by_path[path_cand]
        return None

    if repo_modules:
        if imp.module and imp.imported_name:
            pkg_hit = repo_modules.get(imp.module)
            if (
                pkg_hit is not None
                and pkg_hit.path.name == "__init__.py"
                and (
                    imp.imported_name in pkg_hit.module_funcs
                    or imp.imported_name in pkg_hit.module_classes
                    or imp.imported_name in pkg_hit.imports
                )
            ):
                return pkg_hit
        for mod_name in targets:
            hit = repo_modules.get(mod_name)
            if hit is not None:
                return hit

    specific_target = f"{imp.module}.{imp.imported_name}" if (imp.module and imp.imported_name) else None
    matches: list[tuple[int, int, int, int, str, _ParsedFile]] = []
    for cand in parsed_files:
        scope_no_init = _scope_without_init(cand)
        cand_scopes = (cand.rel_scope, scope_no_init) if scope_no_init != cand.rel_scope else (cand.rel_scope,)
        best: tuple[int, int, int, int, str] | None = None
        for mod_name in targets:
            for scope in cand_scopes:
                if scope == mod_name or scope.endswith("." + mod_name):
                    depth = _common_dir_depth(src_file.path.parent, cand.path.parent)
                    exact = 1 if scope == mod_name else 0
                    spec_rank = 1 if specific_target is not None and mod_name == specific_target else 0
                    rank = (depth, exact, spec_rank, -len(cand.rel_scope))
                    if best is None or (rank[0], rank[1], rank[2], rank[3]) > (best[0], best[1], best[2], best[3]):
                        best = (*rank, cand.rel_scope)
        if best is not None:
            matches.append((*best, cand))
    if not matches:
        return None
    matches.sort(key=lambda item: (-item[0], -item[1], -item[2], -item[3], item[4]))
    return matches[0][5]


def _resolve_exported_symbol(
    pf: _ParsedFile,
    name: str,
    parsed_files: list[_ParsedFile],
    repo_modules: dict[str, _ParsedFile] | None,
    _seen: set[tuple[str, str]] | None = None,
    _hops: int = 0,
) -> tuple[_ParsedFile, str, object] | None:
    if name in pf.module_funcs:
        return (pf, "func", pf.module_funcs[name])
    if name in pf.module_classes:
        return (pf, "class", pf.module_classes[name])
    if _hops >= 5:
        return None
    imp = pf.imports.get(name)
    if imp is None:
        return None
    key = (pf.rel_scope, name)
    seen = set(_seen) if _seen is not None else set()
    if key in seen:
        return None
    seen.add(key)
    target_pf = _resolve_imported_file(pf, imp, parsed_files, repo_modules=repo_modules)
    if target_pf is None:
        return None
    if imp.imported_name is None:
        return (target_pf, "module", target_pf)
    if target_pf is pf and imp.imported_name == name:
        return None
    resolved = _resolve_exported_symbol(target_pf, imp.imported_name, parsed_files, repo_modules, seen, _hops + 1)
    if resolved is not None:
        return resolved
    scope_no_init = _scope_without_init(target_pf)
    if scope_no_init == imp.imported_name or scope_no_init.endswith("." + imp.imported_name):
        return (target_pf, "module", target_pf)
    return None


def _resolve_import_prefix(
    pf: _ParsedFile,
    dotted: str,
    parsed_files: list[_ParsedFile],
    repo_modules: dict[str, _ParsedFile] | None,
) -> tuple[_ParsedFile, str, object] | None:
    if "." not in dotted:
        if dotted in pf.imports:
            return _resolve_exported_symbol(pf, dotted, parsed_files, repo_modules)
        return None

    parts = dotted.split(".")
    for end in range(len(parts) - 1, 0, -1):
        prefix = ".".join(parts[:end])
        imp = pf.imports.get(prefix)
        if imp is None:
            continue
        member = ".".join(parts[end:])
        if imp.imported_name is None:
            target_pf = _resolve_imported_file(pf, imp, parsed_files, repo_modules=repo_modules)
            if target_pf is None:
                continue
            if prefix != imp.module and dotted.startswith(imp.module + "."):
                member = dotted[len(imp.module) + 1 :]
            resolved: tuple[_ParsedFile, str, object] | None = (target_pf, "module", target_pf)
        else:
            resolved = _resolve_exported_symbol(pf, prefix, parsed_files, repo_modules)
        if resolved is None:
            continue
        target_pf, kind, obj = resolved
        if kind == "module":
            if "." not in member:
                return _resolve_exported_symbol(target_pf, member, parsed_files, repo_modules)
            head, tail = member.split(".", 1)
            sym = _resolve_exported_symbol(target_pf, head, parsed_files, repo_modules)
            if sym is not None and sym[1] == "class" and "." not in tail:
                return (sym[0], "class_method", (sym[2], tail))
        elif kind == "class" and "." not in member:
            return (target_pf, "class_method", (obj, member))
    return None


def _resolve_tool_ref(
    ref: str,
    pf: _ParsedFile,
    parsed_files: list[_ParsedFile],
    repo_modules: dict[str, _ParsedFile] | None = None,
) -> list[DiscoveredTool]:
    # 1. Local toolkit (e.g. FileManagementToolkit)
    if ref.startswith("__toolkit__:"):
        var = ref.split(":", 1)[1]
        if var in pf.toolkits:
            return list(pf.toolkits[var])
        short_var = var.split(".")[-1]
        if short_var in pf.toolkits:
            return list(pf.toolkits[short_var])
        return []

    short_ref = ref.split(".")[-1]

    # 2. Local decorated methods / tools / subclasses
    if ref in pf.class_methods:
        return [pf.class_methods[ref]]
    if ref in pf.tools_by_name:
        return [pf.tools_by_name[ref]]
    if short_ref in pf.tools_by_name:
        return [pf.tools_by_name[short_ref]]

    # 3. Local undecorated module function (e.g. TOOLS = [search])
    if short_ref in pf.module_funcs:
        fn = pf.module_funcs[short_ref]
        tags, sinks, preset = _infer_tool_tags_and_sinks(
            fn,
            module_funcs=pf.module_funcs,
            module_classes=pf.module_classes,
            current_pf=pf,
            repo_modules=repo_modules,
            parsed_files=parsed_files,
        )
        return [
            DiscoveredTool(
                name=fn.name,
                server="python",
                tags=tags,
                preset=preset,
                source_file=str(pf.path),
                line=fn.lineno,
                signature_text=_format_signature(fn),
                docstring=ast.get_docstring(fn) or "",
                sinks=sinks,
                confidence="medium",
            )
        ]

    # 4. Imported local repository file
    if "." in ref:
        head, tail = ref.split(".", 1)
        imp = pf.imports.get(head)
        if imp is not None:
            cand = _resolve_imported_file(pf, imp, parsed_files, repo_modules=repo_modules)
            if cand is not None:
                real_head = imp.imported_name or head
                qualified = f"{real_head}.{tail}"
                if qualified in cand.class_methods:
                    return [cand.class_methods[qualified]]
                tail_short = tail.split(".")[-1]
                if tail_short in cand.tools_by_name:
                    return [cand.tools_by_name[tail_short]]
    else:
        imp = pf.imports.get(ref)
        if imp is not None:
            cand = _resolve_imported_file(pf, imp, parsed_files, repo_modules=repo_modules)
            if cand is not None:
                real_name = imp.imported_name or ref
                if real_name in cand.tools_by_name:
                    return [cand.tools_by_name[real_name]]
                if real_name in cand.module_funcs:
                    fn = cand.module_funcs[real_name]
                    tags, sinks, preset = _infer_tool_tags_and_sinks(
                        fn,
                        module_funcs=cand.module_funcs,
                        module_classes=cand.module_classes,
                        current_pf=cand,
                        repo_modules=repo_modules,
                        parsed_files=parsed_files,
                    )
                    return [
                        DiscoveredTool(
                            name=fn.name,
                            server="python",
                            tags=tags,
                            preset=preset,
                            source_file=str(cand.path),
                            line=fn.lineno,
                            signature_text=_format_signature(fn),
                            docstring=ast.get_docstring(fn) or "",
                            sinks=sinks,
                            confidence="medium",
                        )
                    ]
                resolved = _resolve_exported_symbol(cand, real_name, parsed_files, repo_modules)
                if resolved is not None:
                    target_pf, kind, target_obj = resolved
                    if kind == "func" and isinstance(target_obj, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if target_obj.name in target_pf.tools_by_name:
                            return [target_pf.tools_by_name[target_obj.name]]
                        tags, sinks, preset = _infer_tool_tags_and_sinks(
                            target_obj,
                            module_funcs=target_pf.module_funcs,
                            module_classes=target_pf.module_classes,
                            current_pf=target_pf,
                            repo_modules=repo_modules,
                            parsed_files=parsed_files,
                        )
                        return [
                            DiscoveredTool(
                                name=target_obj.name,
                                server="python",
                                tags=tags,
                                preset=preset,
                                source_file=str(target_pf.path),
                                line=target_obj.lineno,
                                signature_text=_format_signature(target_obj),
                                docstring=ast.get_docstring(target_obj) or "",
                                sinks=sinks,
                                confidence="medium",
                            )
                        ]
                    if kind == "class" and isinstance(target_obj, ast.ClassDef) and target_obj.name in target_pf.tools_by_name:
                        return [target_pf.tools_by_name[target_obj.name]]

    return []


def _finalize_raw_tool(
    raw: _RawToolDef,
    pf: _ParsedFile,
    repo_modules: dict[str, _ParsedFile],
    parsed_files: list[_ParsedFile],
) -> DiscoveredTool:
    tags: set[CapabilityTag] = set()
    sinks: set[str] = set()
    preset: str | None = None
    if raw.seed_secret:
        tags.add("read:secret")
    for fn in raw.nodes:
        t_tags, t_sinks, t_preset = _infer_tool_tags_and_sinks(
            fn,
            module_funcs=pf.module_funcs,
            module_classes=pf.module_classes,
            enclosing_class=raw.enclosing_class,
            current_pf=pf,
            repo_modules=repo_modules,
            parsed_files=parsed_files,
            _check_name=raw.check_name,
        )
        tags.update(t_tags)
        sinks.update(t_sinks)
        preset = preset or t_preset
    return DiscoveredTool(
        name=raw.name,
        server="python",
        tags=sorted(tags),
        preset=preset,
        source_file=str(pf.path),
        line=raw.line,
        signature_text=raw.signature_text,
        docstring=raw.docstring,
        sinks=sorted(sinks),
        confidence=raw.confidence,
    )


def _parse_python_file(py_file: Path, root_res: Path) -> _ParsedFile:
    source = py_file.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(py_file))
    module_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
        n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    module_classes: dict[str, ast.ClassDef] = {
        n.name: n for n in tree.body if isinstance(n, ast.ClassDef)
    }
    raw_tools: list[_RawToolDef] = []
    seen_tool_keys: set[str] = set()

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if any(_decorator_is_tool(d) for d in node.decorator_list):
                raw_tools.append(
                    _RawToolDef(
                        key=node.name,
                        name=node.name,
                        line=node.lineno,
                        signature_text=_format_signature(node),
                        docstring=ast.get_docstring(node) or "",
                        confidence="high",
                        nodes=[node],
                    )
                )
                seen_tool_keys.add(node.name)
        elif isinstance(node, ast.ClassDef):
            if _is_base_tool_subclass(node) or _is_custom_tool_subclass(node):
                target_methods = _BASE_TOOL_METHODS if _is_base_tool_subclass(node) else _CUSTOM_TOOL_METHODS
                display_name = _extract_class_str_attr(node, "name") or node.name
                seed_secret = _name_implies_secret(node.name) or _name_implies_secret(display_name)
                methods = [
                    item
                    for item in node.body
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name in target_methods
                ]
                sig_text = _format_signature(methods[-1]) if methods else f"{node.name}()"
                raw_tools.append(
                    _RawToolDef(
                        key=node.name,
                        name=display_name,
                        line=node.lineno,
                        signature_text=sig_text,
                        docstring=ast.get_docstring(node) or "",
                        confidence="high",
                        nodes=methods,
                        enclosing_class=node,
                        check_name=False,
                        seed_secret=seed_secret,
                    )
                )
                seen_tool_keys.add(node.name)
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if any(_decorator_is_tool(d) for d in item.decorator_list):
                        raw_tools.append(
                            _RawToolDef(
                                key=item.name,
                                name=item.name,
                                line=item.lineno,
                                signature_text=_format_signature(item),
                                docstring=ast.get_docstring(item) or "",
                                confidence="high",
                                nodes=[item],
                                enclosing_class=node,
                                class_method_key=f"{node.name}.{item.name}",
                            )
                        )
                        seen_tool_keys.add(item.name)

    # Capture nested decorated tool functions (e.g. inside factory functions like register_tools()).
    for walk_node in ast.walk(tree):
        if isinstance(walk_node, (ast.FunctionDef, ast.AsyncFunctionDef)) and walk_node.name not in seen_tool_keys:
            if any(_decorator_is_tool(d) for d in walk_node.decorator_list):
                raw_tools.append(
                    _RawToolDef(
                        key=walk_node.name,
                        name=walk_node.name,
                        line=walk_node.lineno,
                        signature_text=_format_signature(walk_node),
                        docstring=ast.get_docstring(walk_node) or "",
                        confidence="high",
                        nodes=[walk_node],
                    )
                )
                seen_tool_keys.add(walk_node.name)

    try:
        rel_stem = py_file.resolve(strict=False).relative_to(root_res).with_suffix("").as_posix()
    except ValueError:
        rel_stem = py_file.stem
    rel_scope = rel_stem.replace("/", ".")

    return _ParsedFile(
        path=py_file,
        rel_scope=rel_scope,
        tree=tree,
        module_funcs=module_funcs,
        module_classes=module_classes,
        tools_by_name={},
        class_methods={},
        imports=_extract_imports(tree),
        toolkits=_extract_toolkits(tree, str(py_file)),
        raw_tools=raw_tools,
    )


def scan_python_repo(root: Path, *, include_tests: bool = False) -> tuple[list[DiscoveredProfile], list[ScanWarning]]:
    """Scan Python files using stdlib ast, isolating agents into separate profiles."""
    profiles: list[DiscoveredProfile] = []
    warnings: list[ScanWarning] = []
    root_res = root.resolve(strict=False)

    # Pass 1: parse all Python files and collect per-file raw tools, imports, and toolkits.
    parsed_files: list[_ParsedFile] = []
    for py_file in _iter_python_files(root, include_tests=include_tests):
        try:
            pf = _parse_python_file(py_file, root_res)
        except (OSError, UnicodeDecodeError) as exc:
            warnings.append(ScanWarning(file=str(py_file), message=f"Read error: {exc}"))
            continue
        except (SyntaxError, ValueError) as exc:
            msg = f"SyntaxError line {exc.lineno}: {exc.msg}" if isinstance(exc, SyntaxError) else f"Parse error: {exc}"
            warnings.append(ScanWarning(file=str(py_file), message=msg))
            continue
        parsed_files.append(pf)

    # Pass 2: build module index, finalize tool tags with cross-module propagation, and resolve bindings.
    repo_modules = _build_repo_modules(parsed_files)
    for pf in parsed_files:
        for raw in pf.raw_tools:
            dt = _finalize_raw_tool(raw, pf, repo_modules, parsed_files)
            pf.tools_by_name[raw.key] = dt
            if raw.class_method_key is not None:
                pf.class_methods[raw.class_method_key] = dt

    for pf in parsed_files:
        tool_var_aliases = _extract_tool_var_aliases(pf.tree, set(pf.tools_by_name.keys()))
        bindings = _extract_agent_bindings(pf.tree, tool_var_aliases=tool_var_aliases)

        emitted_for_file = False
        if bindings:
            seen_names: dict[str, int] = {}
            for agent_name, tool_refs in bindings:
                bound_tools: list[DiscoveredTool] = []
                seen_tool_keys: set[tuple[str, str]] = set()
                for ref in tool_refs:
                    for dt in _resolve_tool_ref(ref, pf, parsed_files, repo_modules=repo_modules):
                        tkey = (dt.source_file, dt.name)
                        if tkey not in seen_tool_keys:
                            seen_tool_keys.add(tkey)
                            bound_tools.append(dt)
                if not bound_tools:
                    continue
                if agent_name == "__TOOLS__":
                    base_name = pf.rel_scope
                elif agent_name in ("Agent", "ToolNode", "create_react_agent", "Crew"):
                    base_name = f"{pf.rel_scope}:{agent_name}"
                else:
                    base_name = agent_name
                count = seen_names.get(base_name, 0)
                seen_names[base_name] = count + 1
                unique = base_name if count == 0 else f"{base_name}_{count + 1}"
                source_files = sorted({str(pf.path), *(t.source_file for t in bound_tools if t.source_file)})
                profiles.append(
                    DiscoveredProfile(
                        name=f"agent:{unique}",
                        kind="agent",
                        source_files=source_files,
                        tools=bound_tools,
                        confidence="high",
                    )
                )
                emitted_for_file = True

        if not emitted_for_file and pf.tools_by_name:
            profiles.append(
                DiscoveredProfile(
                    name=f"agent:{pf.rel_scope}",
                    kind="agent",
                    source_files=[str(pf.path)],
                    tools=list(pf.tools_by_name.values()),
                    confidence="low",
                )
            )

    return profiles, warnings
