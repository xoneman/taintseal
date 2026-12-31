"""Pure-stdlib static scanner for TypeScript/JavaScript MCP servers and agent tools."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from taintseal.models import CapabilityTag
from taintseal.scanner.mcp_config import DiscoveredProfile, DiscoveredTool, ScanWarning
from taintseal.scanner.python_ast import _NON_SECRET_ENV_NAMES, _name_implies_secret

MAX_TS_FILE_BYTES = 524_288
MAX_BRACE_DEPTH = 128
MAX_HELPER_DEPTH = 2

_TS_JS_EXTENSIONS = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
_TS_JS_EXT_ORDER = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
_ALWAYS_IGNORED_DIRS = {
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".turbo",
    "coverage",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".taintseal",
    ".superpowers",
    ".svelte-kit",
    "out",
}
_TEST_AND_TEMPLATE_DIRS = {"tests", "test", "__tests__", "templates", "fixtures"}
_ALWAYS_SKIP_SUFFIXES = (".d.ts", ".min.js", ".min.mjs", ".bundle.js")
_TEST_FILE_GLOBS = ("*.test.*", "*.spec.*", "*.stories.*")

_ESM_REMAP: dict[str, tuple[str, ...]] = {
    ".js": (".ts", ".tsx", ".mts"),
    ".mjs": (".mts",),
    ".cjs": (".cts",),
}

_REGEX_PREFIX_KEYWORDS = frozenset(
    {
        "return",
        "case",
        "throw",
        "delete",
        "void",
        "typeof",
        "yield",
        "await",
        "in",
        "instanceof",
        "new",
        "of",
        "else",
        "do",
        "export",
        "default",
    }
)
_CONTROL_HEADER_KEYWORDS = frozenset({"if", "while", "for", "with"})
_MULTI_CHAR_OPS = (
    "===",
    "!==",
    ">>>",
    "&&=",
    "||=",
    "??=",
    "=>",
    "?.",
    "??",
    "...",
    "&&",
    "||",
    "==",
    "!=",
    "<=",
    ">=",
    "++",
    "--",
    "+=",
    "-=",
    "*=",
    "/=",
    "%=",
    "**",
    "<<",
    ">>",
)
_SINGLE_CHAR_OPS = frozenset("+-*/%=<>!&|^~?:")
_PUNCT_CHARS = frozenset("(){}[],;.")
_CLASS_MODIFIERS = frozenset(
    {"public", "private", "protected", "static", "async", "readonly", "override", "abstract", "get", "set"}
)
_STMT_START_KEYWORDS = frozenset(
    {
        "const",
        "let",
        "var",
        "function",
        "class",
        "export",
        "import",
        "return",
        "if",
        "for",
        "while",
        "switch",
        "try",
        "throw",
        "do",
        "break",
        "continue",
        "abstract",
        "interface",
        "type",
        "enum",
    }
)
_TYPE_CONTINUATION_KEYWORDS = frozenset(
    {"is", "asserts", "readonly", "keyof", "typeof", "infer", "extends", "implements", "new", "unique"}
)
_TYPE_CONTINUATION_OPS = frozenset({":", "|", "&", "=>", "<", "?"})
_TYPE_CONTINUATION_PUNCTS = frozenset({".", ","})
_METHOD_SKIP_NAMES = frozenset({"if", "for", "while", "switch", "catch", "return", "new", "throw"})
_JSDOC_LINE_PREFIX_RE = re.compile(r"^\s*\*\s?")
_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", "'": "'", '"': '"', "`": "`"}

_SQL_WRITE_RE = re.compile(r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE)\b", re.IGNORECASE)
_SQL_SELECT_RE = re.compile(r"\bSELECT\b", re.IGNORECASE)
_SECRET_PATH_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.[A-Za-z0-9_-]+)?|\.ssh|id_rsa(?:\.pub)?|id_ed25519(?:\.pub)?|"
    r"\.npmrc|\.netrc|credentials\.json|secrets\.[A-Za-z0-9_-]+)(?:$|/)|\.aws/credentials|\.(?:pem|key)$",
    re.IGNORECASE,
)
_PERSISTENT_MEMORY_MARKERS = (
    ".claude",
    ".cursorrules",
    ".cursor/",
    ".github/workflows",
    ".git/hooks",
    "claude.md",
    "agents.md",
    "memory.md",
    ".bashrc",
    ".zshrc",
    "soul.md",
)
_MEMORY_MUTATION_TOOL_NAMES = frozenset(
    {"create_entities", "create_relations", "add_observations", "save_memory", "write_memory"}
)
_HTTP_READ_METHODS = frozenset({"get", "head"})
_HTTP_WRITE_METHODS = frozenset({"post", "put", "patch", "delete"})
_HTTP_MODULE_NAMES = frozenset({"axios", "got", "ky", "http", "https", "superagent"})
_HTTP_CLIENT_CTOR_CALLS = frozenset(
    {"axios.create", "got.extend", "ky.create", "undici.client", "undici.pool", "openai", "anthropic"}
)
_HTTP_AUTH_CONTAINER_KEYS = frozenset({"headers", "auth"})
_HTTP_AUTH_LEAF_KEYS = frozenset(
    {"authorization", "x-api-key", "apikey", "api_key", "token", "accesstoken", "access_token", "bearer"}
)
_FS_READ_FUNCS = frozenset(
    {"readFile", "readFileSync", "readdir", "readdirSync", "stat", "statSync", "lstat", "lstatSync"}
)
_FS_WRITE_FUNCS = frozenset(
    {
        "writeFile",
        "writeFileSync",
        "appendFile",
        "appendFileSync",
        "rm",
        "rmSync",
        "unlink",
        "unlinkSync",
        "rename",
        "renameSync",
        "chmod",
        "chmodSync",
        "chown",
        "chownSync",
        "createWriteStream",
    }
)
_CHILD_PROC_FUNCS = frozenset({"exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"})
_REGEX_VAR_HINTS = ("re", "regex", "regexp", "pattern", "rx", "matcher")
_DB_RECEIVER_HINTS = frozenset(
    {"db", "conn", "connection", "sqlite", "pool", "client", "pg", "mysql", "knex", "stmt", "prisma", "drizzle"}
)
_DB_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|$|\d)|[A-Z]?[a-z]+|\d+")


def _is_db_receiver(name: str) -> bool:
    return any(tok.lower() in _DB_RECEIVER_HINTS for tok in _DB_TOKEN_RE.findall(name))
_DB_QUERY_METHODS = frozenset({"query", "execute", "all", "get", "prepare", "raw", "$queryRaw", "$executeRaw"})
_DB_WRITE_METHODS = frozenset({"run", "exec"})
_WHOLESALE_ENV_CALLS = frozenset({"Object.entries", "Object.keys", "Object.values", "JSON.stringify"})
_EXPOSE_ENV_CALLS = frozenset(
    {"JSON.stringify", "console.log", "console.info", "console.warn", "console.error", "console.debug"}
)
_HTTP_RESULT_CHAIN_METHODS = frozenset({"json", "text", "arrayBuffer", "blob", "bytes", "then"})
_MCP_IGNORE_RECEIVERS = frozenset({"Reflect", "Object", "JSON", "console", "Math", "Array", "Promise", "Symbol"})
_PKG_NAME_SANITIZE_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_CASE_STOP_KEYWORDS = frozenset({"case", "default"})
_IF_NAME_NAMES = frozenset({"name", "tool", "toolname", "tool_name"})


@dataclass
class _Token:
    kind: str  # IDENT | STRING | TEMPLATE | REGEX | NUMBER | OP | PUNCT | JSDOC
    value: str
    line: int
    end_line: int
    raw: str = ""
    expr_tokens: list["_Token"] = field(default_factory=list)


@dataclass
class _ImportRef:
    local_name: str
    imported_name: str | None  # None for namespace imports (`import * as ns` / `const ns = require(...)`)
    specifier: str
    is_namespace: bool


@dataclass
class _FuncDef:
    name: str
    start: int
    body_start: int
    body_end: int
    params: str
    jsdoc: str
    class_name: str | None = None
    line: int = 1


@dataclass
class _ParsedTsFile:
    path: Path
    rel_path: str
    tokens: list[_Token]
    funcs: dict[str, _FuncDef]
    methods: dict[str, _FuncDef]
    imports: dict[str, _ImportRef]
    env_aliases: dict[str, str]
    package_root: Path
    package_name: str | None
    is_mcp_entrypoint: bool
    instances: dict[str, str] = field(default_factory=dict)
    overflow_spans: list[tuple[int, int]] = field(default_factory=list)
    const_strings: dict[str, str] = field(default_factory=dict)
    class_http_fields: dict[str, set[str]] = field(default_factory=dict)
    class_url_fields: dict[str, set[str]] = field(default_factory=dict)


@dataclass
class _CodeSlice:
    pf: _ParsedTsFile
    start: int
    end: int  # exclusive
    jsdoc: str = ""
    params: str = ""
    enclosing_class: str | None = None
    line: int = 1
    is_implicit_return: bool = False
    extra_instances: dict[str, str] = field(default_factory=dict)


@dataclass
class _ExtractedTool:
    name: str
    pf: _ParsedTsFile
    line: int
    body: _CodeSlice | None
    docstring: str
    signature_text: str
    kind: str  # "mcp" | "agent"


@dataclass
class _AnalysisResult:
    tags: set[CapabilityTag] = field(default_factory=set)
    sinks: set[str] = field(default_factory=set)
    explicit_secret: bool = False
    has_secret_env_read: bool = False
    env_exposed: bool = False
    env_used_in_http_auth: bool = False
    env_returned: bool = False
    has_http_call: bool = False
    has_persistence_call: bool = False


@dataclass
class _RepoGraph:
    by_path: dict[Path, _ParsedTsFile]
    root_res: Path
    forward_imports: dict[Path, set[Path]]
    import_cache: dict[tuple[Path, str], Path | None] = field(default_factory=dict)

    def resolve(self, src: _ParsedTsFile, specifier: str) -> _ParsedTsFile | None:
        key = (src.path, specifier)
        if key not in self.import_cache:
            self.import_cache[key] = _resolve_local_import(src.path, specifier, self.root_res)
        target = self.import_cache[key]
        return self.by_path.get(target) if target is not None else None


def _is_secret_env_name(name: str) -> bool:
    if name.upper() in _NON_SECRET_ENV_NAMES:
        return False
    # Replace '_' / '-' so python_ast._IDENT_SPLIT_RE splits ALL_CAPS env names cleanly.
    return _name_implies_secret(name.replace("_", " ").replace("-", " "))


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch in ("_", "$")


def _is_ident_part(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def _is_test_filename(fname: str) -> bool:
    lower = fname.lower()
    return any(fnmatch.fnmatch(lower, pat) for pat in _TEST_FILE_GLOBS)


def _iter_ts_js_sources(
    root: Path,
    *,
    include_tests: bool = False,
) -> tuple[list[tuple[Path, str]], list[ScanWarning]]:
    """Discover and read TS/JS source files inside root once, respecting size, UTF-8, and ignore bounds."""
    items: list[tuple[Path, str]] = []
    warnings: list[ScanWarning] = []
    if not root.exists():
        return items, warnings

    root_res = root.resolve(strict=False)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _ALWAYS_IGNORED_DIRS and (include_tests or d not in _TEST_AND_TEMPLATE_DIRS)
        )
        cur_dir = Path(dirpath)
        for fname in sorted(filenames):
            lower = fname.lower()
            if lower.endswith(_ALWAYS_SKIP_SUFFIXES):
                continue
            if not include_tests and _is_test_filename(fname):
                continue
            fpath = cur_dir / fname
            if fpath.suffix.lower() not in _TS_JS_EXTENSIONS:
                continue
            try:
                resolved = fpath.resolve(strict=True)
                if not resolved.is_relative_to(root_res):
                    warnings.append(ScanWarning(file=str(fpath), message="Skipped symlink resolving outside repository root."))
                    continue
                st = resolved.stat()
            except OSError as exc:
                warnings.append(ScanWarning(file=str(fpath), message=f"Skipped unreadable TS/JS file: {exc}"))
                continue
            if st.st_size > MAX_TS_FILE_BYTES:
                warnings.append(
                    ScanWarning(
                        file=str(fpath),
                        message=f"Skipped oversized TS/JS file ({st.st_size} bytes > {MAX_TS_FILE_BYTES} bytes).",
                    )
                )
                continue
            try:
                source = resolved.read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                warnings.append(ScanWarning(file=str(fpath), message=f"Skipped non-UTF-8 or unreadable TS/JS file: {exc}"))
                continue
            items.append((fpath, source))
    return items, warnings


def _iter_ts_js_files(root: Path, *, include_tests: bool = False) -> tuple[list[Path], list[ScanWarning]]:
    """Discover TS/JS source files inside root respecting size, UTF-8, and ignore bounds."""
    items, warnings = _iter_ts_js_sources(root, include_tests=include_tests)
    return [fpath for fpath, _ in items], warnings


def _clean_jsdoc(raw: str) -> str:
    inner = raw[3:-2]
    lines = [_JSDOC_LINE_PREFIX_RE.sub("", line).strip() for line in inner.splitlines()]
    return "\n".join(line for line in lines if line).strip()


def _can_start_regex(prev_sig: _Token | None, paren_stack: list[bool]) -> bool:
    if prev_sig is None:
        return True
    if prev_sig.kind == "PUNCT":
        if prev_sig.value in ("(", "{", "[", ",", ";", "}"):
            return True
        if prev_sig.value == ")":
            return bool(paren_stack and paren_stack[-1])
        return False
    if prev_sig.kind == "OP":
        return prev_sig.value not in ("++", "--", "<")
    if prev_sig.kind == "IDENT":
        return prev_sig.value in _REGEX_PREFIX_KEYWORDS
    return False


def _read_quoted_string(
    source: str,
    pos: int,
    line: int,
    file_path: str,
    warnings: list[ScanWarning],
) -> tuple[_Token, int, int]:
    quote = source[pos]
    start_line = line
    n = len(source)
    i = pos + 1
    out: list[str] = []
    closed = False

    while i < n:
        ch = source[i]
        if ch == "\\":
            if i + 1 >= n:
                i += 1
                break
            nxt = source[i + 1]
            if nxt == "\n":
                line += 1
            elif nxt == "x" and i + 3 < n:
                try:
                    out.append(chr(int(source[i + 2 : i + 4], 16)))
                    i += 4
                    continue
                except ValueError:
                    out.append(nxt)
            elif nxt == "u" and i + 5 < n:
                try:
                    out.append(chr(int(source[i + 2 : i + 6], 16)))
                    i += 6
                    continue
                except ValueError:
                    out.append(nxt)
            else:
                out.append(_SIMPLE_ESCAPES.get(nxt, nxt))
            i += 2
            continue
        if ch == quote:
            i += 1
            closed = True
            break
        if ch == "\n":
            line += 1
        out.append(ch)
        i += 1

    if not closed:
        warnings.append(ScanWarning(file=file_path, message=f"Unclosed string literal at line {start_line}."))
    return _Token(kind="STRING", value="".join(out), line=start_line, end_line=line, raw=source[pos:i]), i, line


def _read_regex_literal(
    source: str,
    pos: int,
    line: int,
) -> tuple[_Token | None, int, int]:
    n = len(source)
    i = pos + 1
    in_char_class = False
    closed = False

    while i < n:
        ch = source[i]
        if ch == "\\":
            if i + 1 >= n or source[i + 1] == "\n":
                return None, pos + 1, line
            i += 2
            continue
        if ch == "\n":
            return None, pos + 1, line
        if ch == "[":
            in_char_class = True
        elif ch == "]" and in_char_class:
            in_char_class = False
        elif ch == "/" and not in_char_class:
            i += 1
            closed = True
            break
        i += 1

    if not closed:
        return None, pos + 1, line

    flags_start = i
    while i < n and source[i].isalpha():
        i += 1
    pattern = source[pos + 1 : flags_start - 1]
    return _Token(kind="REGEX", value=pattern, line=line, end_line=line, raw=source[pos:i]), i, line


def _read_template_literal(
    source: str,
    pos: int,
    line: int,
    file_path: str,
    warnings: list[ScanWarning],
    depth: int,
) -> tuple[_Token, int, int]:
    start_line = line
    n = len(source)
    i = pos + 1
    chunks: list[str] = []
    expr_tokens: list[_Token] = []
    closed = False

    while i < n:
        ch = source[i]
        if ch == "\\":
            if i + 1 >= n:
                i += 1
                break
            nxt = source[i + 1]
            if nxt == "\n":
                line += 1
            else:
                chunks.append(_SIMPLE_ESCAPES.get(nxt, nxt))
            i += 2
            continue
        if ch == "`":
            i += 1
            closed = True
            break
        if ch == "$" and i + 1 < n and source[i + 1] == "{":
            chunks.append("${}")
            i += 2
            if depth + 1 > MAX_BRACE_DEPTH:
                warnings.append(
                    ScanWarning(
                        file=file_path,
                        message=f"Max brace nesting depth ({MAX_BRACE_DEPTH}) exceeded inside template literal at line {line}.",
                    )
                )
                # Best-effort skip to closing brace without recursing.
                b_depth = 1
                while i < n and b_depth > 0:
                    c = source[i]
                    if c == "\n":
                        line += 1
                    elif c == "{":
                        b_depth += 1
                    elif c == "}":
                        b_depth -= 1
                    i += 1
                continue
            sub_tokens, i, line, expr_closed = _lex_segment(
                source,
                i,
                line,
                file_path,
                warnings,
                stop_on_brace=True,
                depth=depth + 1,
            )
            expr_tokens.extend(sub_tokens)
            if not expr_closed:
                break
            continue
        if ch == "\n":
            line += 1
        chunks.append(ch)
        i += 1

    if not closed:
        warnings.append(ScanWarning(file=file_path, message=f"Unclosed template literal at line {start_line}."))
    return (
        _Token(
            kind="TEMPLATE",
            value="".join(chunks),
            line=start_line,
            end_line=line,
            raw=source[pos:i],
            expr_tokens=expr_tokens,
        ),
        i,
        line,
    )


def _read_number(source: str, pos: int, line: int) -> tuple[_Token, int]:
    n = len(source)
    i = pos
    if source[i] == "0" and i + 1 < n and source[i + 1] in "xXbBoO":
        i += 2
        while i < n and (source[i].isalnum() or source[i] == "_"):
            i += 1
    else:
        while i < n and (source[i].isdigit() or source[i] == "_"):
            i += 1
        if i < n and source[i] == "." and i + 1 < n and source[i + 1].isdigit():
            i += 1
            while i < n and (source[i].isdigit() or source[i] == "_"):
                i += 1
        if i < n and source[i] in "eE":
            j = i + 1
            if j < n and source[j] in "+-":
                j += 1
            if j < n and source[j].isdigit():
                i = j
                while i < n and (source[i].isdigit() or source[i] == "_"):
                    i += 1
        if i < n and source[i] == "n":
            i += 1
    raw = source[pos:i]
    return _Token(kind="NUMBER", value=raw, line=line, end_line=line, raw=raw), i


def _lex_segment(
    source: str,
    pos: int,
    line: int,
    file_path: str,
    warnings: list[ScanWarning],
    *,
    stop_on_brace: bool,
    depth: int,
) -> tuple[list[_Token], int, int, bool]:
    tokens: list[_Token] = []
    n = len(source)
    i = pos
    prev_sig: _Token | None = None
    # Tracks whether each open '(' belongs to a control header (`if`/`while`/`for`/`with`).
    open_paren_is_control: list[bool] = []
    # Holds the control flag for the most recently closed ')'.
    closed_paren_is_control: list[bool] = []
    brace_depth = 0

    while i < n:
        ch = source[i]

        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch.isspace():
            i += 1
            continue

        # Comments
        if ch == "/" and i + 1 < n:
            nxt = source[i + 1]
            if nxt == "/":
                nl = source.find("\n", i + 2)
                i = n if nl == -1 else nl
                continue
            if nxt == "*":
                start_line = line
                end = source.find("*/", i + 2)
                if end == -1:
                    warnings.append(ScanWarning(file=file_path, message=f"Unclosed block comment at line {start_line}."))
                    return tokens, n, line + source.count("\n", i + 2), False
                raw = source[i : end + 2]
                end_line = start_line + raw.count("\n")
                if raw.startswith("/**") and len(raw) > 4 and raw[3] != "/":
                    tokens.append(
                        _Token(kind="JSDOC", value=_clean_jsdoc(raw), line=start_line, end_line=end_line, raw=raw)
                    )
                line = end_line
                i = end + 2
                continue

        # String literals
        if ch in ("'", '"'):
            tok, i, line = _read_quoted_string(source, i, line, file_path, warnings)
            tokens.append(tok)
            prev_sig = tok
            continue

        # Template literals
        if ch == "`":
            tok, i, line = _read_template_literal(source, i, line, file_path, warnings, depth)
            tokens.append(tok)
            prev_sig = tok
            continue

        # Regex literal vs division
        if ch == "/" and _can_start_regex(prev_sig, closed_paren_is_control):
            rx_tok, new_i, new_line = _read_regex_literal(source, i, line)
            if rx_tok is not None:
                tokens.append(rx_tok)
                prev_sig = rx_tok
                i = new_i
                line = new_line
                continue

        # Identifiers & keywords
        if _is_ident_start(ch):
            start = i
            i += 1
            while i < n and _is_ident_part(source[i]):
                i += 1
            ident = source[start:i]
            tok = _Token(kind="IDENT", value=ident, line=line, end_line=line, raw=ident)
            tokens.append(tok)
            prev_sig = tok
            continue

        # Numbers
        if ch.isdigit() or (ch == "." and i + 1 < n and source[i + 1].isdigit()):
            tok, i = _read_number(source, i, line)
            tokens.append(tok)
            prev_sig = tok
            continue

        # Spread/rest operator `...` must precede single `.` punctuation.
        if source.startswith("...", i):
            tok = _Token(kind="OP", value="...", line=line, end_line=line, raw="...")
            tokens.append(tok)
            prev_sig = tok
            i += 3
            continue

        # Punctuation
        if ch in _PUNCT_CHARS:
            if ch == "(":
                is_ctrl = bool(
                    prev_sig is not None and prev_sig.kind == "IDENT" and prev_sig.value in _CONTROL_HEADER_KEYWORDS
                )
                open_paren_is_control.append(is_ctrl)
            elif ch == ")":
                is_ctrl = open_paren_is_control.pop() if open_paren_is_control else False
                closed_paren_is_control = [is_ctrl]
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                if stop_on_brace and brace_depth == 0:
                    return tokens, i + 1, line, True
                if brace_depth > 0:
                    brace_depth -= 1
            tok = _Token(kind="PUNCT", value=ch, line=line, end_line=line, raw=ch)
            tokens.append(tok)
            prev_sig = tok
            i += 1
            continue

        # Multi-char operators
        matched_op: str | None = None
        for op in _MULTI_CHAR_OPS:
            if source.startswith(op, i):
                matched_op = op
                break
        if matched_op is not None:
            tok = _Token(kind="OP", value=matched_op, line=line, end_line=line, raw=matched_op)
            tokens.append(tok)
            prev_sig = tok
            i += len(matched_op)
            continue

        # Single-char operators
        if ch in _SINGLE_CHAR_OPS:
            tok = _Token(kind="OP", value=ch, line=line, end_line=line, raw=ch)
            tokens.append(tok)
            prev_sig = tok
            i += 1
            continue

        # Unknown character (e.g., decorator '@', hash '#'): skip safely without crashing.
        i += 1

    return tokens, i, line, not stop_on_brace


def _lex_ts_js(source: str, file_path: str) -> tuple[list[_Token], list[ScanWarning]]:
    """Single-pass linear TS/JS lexer stripping comments/regexes while preserving JSDoc & nested templates."""
    warnings: list[ScanWarning] = []
    normalized = source.replace("\r\n", "\n").replace("\r", "\n")
    tokens, _, _, _ = _lex_segment(
        normalized,
        0,
        1,
        file_path,
        warnings,
        stop_on_brace=False,
        depth=0,
    )
    return tokens, warnings


def _safe_existing_file(candidate: Path, root_res: Path) -> Path | None:
    try:
        if not candidate.is_file():
            return None
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_relative_to(root_res):
        return None
    return resolved


def _resolve_local_import(src: Path, specifier: str, root_res: Path) -> Path | None:
    """Resolve a relative TS/JS import specifier strictly within root_res."""
    if not (specifier.startswith("./") or specifier.startswith("../")):
        return None
    clean = specifier.split("?", 1)[0].split("#", 1)[0]
    base = src.parent / clean
    suffix = base.suffix.lower()

    # 1. Exact file match.
    if suffix in _TS_JS_EXTENSIONS:
        hit = _safe_existing_file(base, root_res)
        if hit is not None:
            return hit

    # 2. TypeScript ESM extension remapping (.js -> .ts/.tsx/.mts, .mjs -> .mts, .cjs -> .cts).
    if suffix in _ESM_REMAP:
        for mapped_ext in _ESM_REMAP[suffix]:
            hit = _safe_existing_file(base.with_suffix(mapped_ext), root_res)
            if hit is not None:
                return hit

    # 3. Extensionless resolution (also handles dotted stems like ./foo.config -> ./foo.config.ts).
    if suffix not in _TS_JS_EXTENSIONS:
        for ext in _TS_JS_EXT_ORDER:
            hit = _safe_existing_file(Path(f"{base}{ext}"), root_res)
            if hit is not None:
                return hit

    # 4. Directory index resolution.
    for ext in _TS_JS_EXT_ORDER:
        hit = _safe_existing_file(base / f"index{ext}", root_res)
        if hit is not None:
            return hit

    return None


def _sig_indices(tokens: list[_Token]) -> list[int]:
    return [idx for idx, tok in enumerate(tokens) if tok.kind != "JSDOC"]


def _preceding_jsdoc(tokens: list[_Token], decl_idx: int) -> str:
    idx = decl_idx - 1
    while idx >= 0 and tokens[idx].kind == "IDENT" and tokens[idx].value in (
        {"export", "default", "async", "declare"} | _CLASS_MODIFIERS
    ):
        idx -= 1
    if idx >= 0 and tokens[idx].kind == "JSDOC":
        return tokens[idx].value
    return ""


def _match_balanced_checked(
    tokens: list[_Token],
    open_idx: int,
    open_ch: str,
    close_ch: str,
    *,
    file_path: str | None = None,
    warnings: list[ScanWarning] | None = None,
    max_depth: int | None = None,
    base_depth: int = 0,
) -> tuple[int | None, bool]:
    depth = 0
    overflowed = False
    for i in range(open_idx, len(tokens)):
        tok = tokens[i]
        if tok.kind == "PUNCT":
            if tok.value == open_ch:
                depth += 1
                if max_depth is not None and not overflowed and (base_depth + depth) > max_depth:
                    overflowed = True
                    if warnings is not None and file_path is not None:
                        warnings.append(
                            ScanWarning(
                                file=file_path,
                                message=f"Max brace nesting depth ({max_depth}) exceeded at line {tok.line}; skipping deep block.",
                            )
                        )
            elif tok.value == close_ch:
                depth -= 1
                if depth == 0:
                    return i, overflowed
    return None, overflowed


def _match_balanced(
    tokens: list[_Token],
    open_idx: int,
    open_ch: str,
    close_ch: str,
    *,
    file_path: str | None = None,
    warnings: list[ScanWarning] | None = None,
    max_depth: int | None = None,
    base_depth: int = 0,
) -> int | None:
    close_idx, overflowed = _match_balanced_checked(
        tokens,
        open_idx,
        open_ch,
        close_ch,
        file_path=file_path,
        warnings=warnings,
        max_depth=max_depth,
        base_depth=base_depth,
    )
    return None if overflowed else close_idx


def _compact_params(tokens: list[_Token], open_paren: int, close_paren: int) -> str:
    parts = [t.raw or t.value for t in tokens[open_paren + 1 : close_paren] if t.kind != "JSDOC"]
    text = " ".join(parts)
    text = re.sub(r"\s*([,()\[\]{}:?])\s*", r"\1", text).replace(",", ", ")
    return text[:200]


def _skip_generic_params(tokens: list[_Token], sig: list[int], pos: int) -> int:
    """If sig[pos] is '<', advance past the balanced '<...>' type parameter list."""
    if pos >= len(sig):
        return pos
    tok = tokens[sig[pos]]
    if tok.kind != "OP" or tok.value != "<":
        return pos
    depth = 0
    b_depth = 0
    cur = pos
    while cur < len(sig):
        t = tokens[sig[cur]]
        if t.kind == "OP" and t.value == "<":
            depth += 1
        elif t.kind == "OP" and t.value == ">":
            depth -= 1
            if depth <= 0:
                return cur + 1
        elif t.kind == "OP" and t.value == ">>":
            depth -= 2
            if depth <= 0:
                return cur + 1
        elif t.kind == "OP" and t.value == ">>>":
            depth -= 3
            if depth <= 0:
                return cur + 1
        elif t.kind == "PUNCT" and t.value == "{":
            b_depth += 1
        elif t.kind == "PUNCT" and t.value == "}" and b_depth > 0:
            b_depth -= 1
        elif t.kind == "PUNCT" and t.value == ";" and b_depth == 0:
            return pos
        cur += 1
    return pos


def _is_type_continuation(prev_tok: _Token | None) -> bool:
    if prev_tok is None:
        return False
    if prev_tok.kind == "OP":
        return prev_tok.value in _TYPE_CONTINUATION_OPS
    if prev_tok.kind == "PUNCT":
        return prev_tok.value in _TYPE_CONTINUATION_PUNCTS
    if prev_tok.kind == "IDENT":
        return prev_tok.value in _TYPE_CONTINUATION_KEYWORDS
    return False


def _find_body_brace(
    tokens: list[_Token],
    sig: list[int],
    after_params_pos: int,
    *,
    require_arrow: bool = False,
) -> int | None:
    """Find opening '{' after parameter list (skipping optional TS return type annotations)."""
    cur = after_params_pos
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    prev_tok: _Token | None = None
    while cur < len(sig):
        tok = tokens[sig[cur]]
        at_top = angle_depth == 0 and paren_depth == 0 and bracket_depth == 0

        if at_top:
            if tok.kind == "PUNCT" and tok.value == ";":
                return None
            if tok.kind == "OP" and tok.value == "=":
                return None
            if tok.kind == "IDENT" and tok.value in _STMT_START_KEYWORDS:
                return None
            if tok.kind == "OP" and tok.value == "=>":
                if require_arrow:
                    if cur + 1 < len(sig) and tokens[sig[cur + 1]].kind == "PUNCT" and tokens[sig[cur + 1]].value == "{":
                        return sig[cur + 1]
                    return None
                prev_tok = tok
                cur += 1
                continue
            if tok.kind == "IDENT":
                if cur == after_params_pos:
                    if require_arrow or tok.value not in ("extends", "implements"):
                        return None
                elif tok.value not in ("is", "asserts") and not (not require_arrow and tok.value == "implements"):
                    if not _is_type_continuation(prev_tok):
                        return None
            elif cur == after_params_pos and tok.kind == "OP" and tok.value != ":":
                return None
            elif cur == after_params_pos and tok.kind == "PUNCT" and tok.value != "{":
                return None

        if tok.kind == "OP":
            if tok.value == "<":
                angle_depth += 1
            elif tok.value == ">" and angle_depth > 0:
                angle_depth -= 1
            elif tok.value == ">>" and angle_depth > 0:
                angle_depth = max(0, angle_depth - 2)
            elif tok.value == ">>>" and angle_depth > 0:
                angle_depth = max(0, angle_depth - 3)
        elif tok.kind == "PUNCT":
            if tok.value == "(":
                paren_depth += 1
            elif tok.value == ")" and paren_depth > 0:
                paren_depth -= 1
            elif tok.value == "[":
                bracket_depth += 1
            elif tok.value == "]" and bracket_depth > 0:
                bracket_depth -= 1
            elif tok.value == "{" and paren_depth == 0 and bracket_depth == 0:
                if require_arrow or angle_depth > 0:
                    # Skip balanced object type literals (`: { ... } =>` or `Promise<{ ... }>`).
                    close = _match_balanced(tokens, sig[cur], "{", "}")
                    if close is None:
                        return None
                    prev_tok = tokens[close]
                    while cur < len(sig) and sig[cur] <= close:
                        cur += 1
                    continue
                return sig[cur]

        prev_tok = tok
        cur += 1
    return None


def _match_func_body(
    tokens: list[_Token],
    open_brace: int,
    file_path: str,
    warnings: list[ScanWarning],
) -> tuple[int | None, bool]:
    return _match_balanced_checked(
        tokens,
        open_brace,
        "{",
        "}",
        file_path=file_path,
        warnings=warnings,
        max_depth=MAX_BRACE_DEPTH,
        base_depth=0,
    )


def _find_sig_pos_after(sig: list[int], target_tok_idx: int) -> int:
    for pos, idx in enumerate(sig):
        if idx > target_tok_idx:
            return pos
    return len(sig)


def _env_expr_span(tokens: list[_Token], sig: list[int], pos: int) -> tuple[str, int] | None:
    """Return (env_var_name, end_sig_pos) if tokens at sig[pos] match process.env / Bun.env / Deno.env.get."""
    if pos + 2 >= len(sig):
        return None
    t0, t1, t2 = tokens[sig[pos]], tokens[sig[pos + 1]], tokens[sig[pos + 2]]
    is_dot1 = (t1.kind == "PUNCT" and t1.value == ".") or (t1.kind == "OP" and t1.value == "?.")
    if t0.kind == "IDENT" and t0.value in ("process", "Bun") and is_dot1:
        if t2.kind == "IDENT" and t2.value == "env" and pos + 4 < len(sig):
            t3, t4 = tokens[sig[pos + 3]], tokens[sig[pos + 4]]
            is_dot3 = (t3.kind == "PUNCT" and t3.value == ".") or (t3.kind == "OP" and t3.value == "?.")
            if is_dot3 and t4.kind == "IDENT":
                return t4.value, pos + 5
            if t3.kind == "PUNCT" and t3.value == "[" and t4.kind == "STRING":
                if pos + 5 < len(sig) and tokens[sig[pos + 5]].kind == "PUNCT" and tokens[sig[pos + 5]].value == "]":
                    return t4.value, pos + 6
            if (
                t3.kind == "OP"
                and t3.value == "?."
                and t4.kind == "PUNCT"
                and t4.value == "["
                and pos + 6 < len(sig)
                and tokens[sig[pos + 5]].kind == "STRING"
                and tokens[sig[pos + 6]].kind == "PUNCT"
                and tokens[sig[pos + 6]].value == "]"
            ):
                return tokens[sig[pos + 5]].value, pos + 7
    if (
        t0.kind == "IDENT"
        and t0.value == "Deno"
        and is_dot1
        and t2.kind == "IDENT"
        and t2.value == "env"
        and pos + 7 < len(sig)
    ):
        t3, t4, t5, t6, t7 = (tokens[sig[pos + k]] for k in range(3, 8))
        is_dot3 = (t3.kind == "PUNCT" and t3.value == ".") or (t3.kind == "OP" and t3.value == "?.")
        if (
            is_dot3
            and t4.kind == "IDENT"
            and t4.value == "get"
            and t5.kind == "PUNCT"
            and t5.value == "("
            and t6.kind == "STRING"
            and t7.kind == "PUNCT"
            and t7.value == ")"
        ):
            return t6.value, pos + 8
    return None


def _index_env_expr(tokens: list[_Token], sig: list[int], pos: int) -> str | None:
    """Return env var name if tokens starting at sig[pos] match process.env / Bun.env / Deno.env.get."""
    span = _env_expr_span(tokens, sig, pos)
    return span[0] if span is not None else None


def _parse_esm_import(
    tokens: list[_Token],
    sig: list[int],
    pos: int,
    imports: dict[str, _ImportRef],
) -> int:
    """Parse an ESM import statement starting at sig[pos] ('import')."""
    n = len(sig)
    cur = pos + 1
    if cur >= n:
        return cur

    # Skip `import type ...` (stop after `from <STRING>` so no-semi TS never drops the rest of the file)
    if tokens[sig[cur]].kind == "IDENT" and tokens[sig[cur]].value == "type":
        if cur + 1 < n and tokens[sig[cur + 1]].kind in ("IDENT", "PUNCT", "OP"):
            nxt = tokens[sig[cur + 1]]
            if not (nxt.kind == "IDENT" and nxt.value == "from"):
                brace_d = 0
                while cur < n:
                    t = tokens[sig[cur]]
                    if t.kind == "PUNCT" and t.value == "{":
                        brace_d += 1
                    elif t.kind == "PUNCT" and t.value == "}":
                        brace_d = max(0, brace_d - 1)
                    elif t.kind == "PUNCT" and t.value == ";" and brace_d == 0:
                        return cur
                    elif t.kind == "IDENT" and t.value == "from" and brace_d == 0:
                        if cur + 1 < n and tokens[sig[cur + 1]].kind == "STRING":
                            end = cur + 1
                            if (
                                end + 1 < n
                                and tokens[sig[end + 1]].kind == "PUNCT"
                                and tokens[sig[end + 1]].value == ";"
                            ):
                                end += 1
                            return end
                        return cur
                    elif t.kind == "IDENT" and t.value in _STMT_START_KEYWORDS and brace_d == 0 and cur > pos + 1:
                        return cur - 1
                    cur += 1
                return cur

    # Side-effect import `import "./poly";`
    if tokens[sig[cur]].kind == "STRING":
        return cur

    pending: list[tuple[str, str | None, bool]] = []
    while cur < n:
        tok = tokens[sig[cur]]
        if tok.kind == "IDENT" and tok.value == "from":
            if cur + 1 < n and tokens[sig[cur + 1]].kind == "STRING":
                spec = tokens[sig[cur + 1]].value
                for local_name, imported_name, is_ns in pending:
                    imports[local_name] = _ImportRef(
                        local_name=local_name,
                        imported_name=imported_name,
                        specifier=spec,
                        is_namespace=is_ns,
                    )
                return cur + 1
            break
        if tok.kind == "OP" and tok.value == "*":
            if (
                cur + 2 < n
                and tokens[sig[cur + 1]].kind == "IDENT"
                and tokens[sig[cur + 1]].value == "as"
                and tokens[sig[cur + 2]].kind == "IDENT"
            ):
                pending.append((tokens[sig[cur + 2]].value, None, True))
                cur += 3
                continue
        if tok.kind == "PUNCT" and tok.value == "{":
            cur += 1
            while cur < n and not (tokens[sig[cur]].kind == "PUNCT" and tokens[sig[cur]].value == "}"):
                item = tokens[sig[cur]]
                if item.kind == "IDENT" and item.value == "type":
                    # Skip type-only specifier like `{ type Foo, bar }`.
                    cur += 1
                    while cur < n and not (
                        tokens[sig[cur]].kind == "PUNCT" and tokens[sig[cur]].value in (",", "}")
                    ):
                        cur += 1
                    if cur < n and tokens[sig[cur]].value == ",":
                        cur += 1
                    continue
                if item.kind == "IDENT":
                    imported = item.value
                    local = imported
                    if (
                        cur + 2 < n
                        and tokens[sig[cur + 1]].kind == "IDENT"
                        and tokens[sig[cur + 1]].value == "as"
                        and tokens[sig[cur + 2]].kind == "IDENT"
                    ):
                        local = tokens[sig[cur + 2]].value
                        cur += 3
                    else:
                        cur += 1
                    pending.append((local, imported, False))
                    continue
                cur += 1
            if cur < n and tokens[sig[cur]].kind == "PUNCT" and tokens[sig[cur]].value == "}":
                cur += 1
            continue
        if tok.kind == "IDENT":
            pending.append((tok.value, "default", False))
            cur += 1
            continue
        if tok.kind == "PUNCT" and tok.value == ",":
            cur += 1
            continue
        if tok.kind == "PUNCT" and tok.value == ";":
            break
        cur += 1
    return cur


def _parse_cjs_require(
    tokens: list[_Token],
    sig: list[int],
    eq_pos: int,
    lhs_start: int,
    imports: dict[str, _ImportRef],
) -> bool:
    """Parse `const x = require('./mod')` or `const { a, b: c } = require('./mod')`."""
    n = len(sig)
    if eq_pos + 4 >= n:
        return False
    t_req, t_lp, t_spec, t_rp = (tokens[sig[eq_pos + k]] for k in range(1, 5))
    if not (
        t_req.kind == "IDENT"
        and t_req.value == "require"
        and t_lp.kind == "PUNCT"
        and t_lp.value == "("
        and t_spec.kind == "STRING"
        and t_rp.kind == "PUNCT"
        and t_rp.value == ")"
    ):
        return False
    spec = t_spec.value
    lhs = tokens[sig[lhs_start]]
    if lhs.kind == "IDENT" and lhs_start + 1 == eq_pos:
        imports[lhs.value] = _ImportRef(local_name=lhs.value, imported_name=None, specifier=spec, is_namespace=True)
        return True
    if lhs.kind == "PUNCT" and lhs.value == "{":
        cur = lhs_start + 1
        while cur < eq_pos and not (tokens[sig[cur]].kind == "PUNCT" and tokens[sig[cur]].value == "}"):
            item = tokens[sig[cur]]
            if item.kind == "IDENT":
                imported = item.value
                local = imported
                cur += 1
                if cur < eq_pos and tokens[sig[cur]].kind == "OP" and tokens[sig[cur]].value == ":":
                    if cur + 1 < eq_pos and tokens[sig[cur + 1]].kind == "IDENT":
                        local = tokens[sig[cur + 1]].value
                        cur += 2
                imports[local] = _ImportRef(
                    local_name=local,
                    imported_name=imported,
                    specifier=spec,
                    is_namespace=False,
                )
                # Skip optional default initializer `= expr` until ',' or '}'.
                while cur < eq_pos and not (
                    tokens[sig[cur]].kind == "PUNCT" and tokens[sig[cur]].value in (",", "}")
                ):
                    cur += 1
                continue
            cur += 1
        return True
    return False


_ASSIGN_OPS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "&&=", "||=", "??="})
_CHAIN_CONT_OPS = frozenset({"+", "||", "&&", "??", "?", ".", "?."})
_TYPE_STOP_KEYWORDS = _STMT_START_KEYWORDS | _CLASS_MODIFIERS | frozenset({"declare"})
_PURE_BUILTIN_CALLS = frozenset(
    {"Array.isArray", "Boolean", "String", "Number", "Object.keys", "Object.entries", "Object.values", "Object.fromEntries"}
)
_PURE_FORBIDDEN_IDENTS = frozenset(
    {
        "process",
        "Bun",
        "Deno",
        "fetch",
        "axios",
        "WebSocket",
        "eval",
        "Function",
        "require",
        "globalThis",
        "window",
        "document",
        "self",
        "global",
        "location",
        "navigator",
        "XMLHttpRequest",
        "fs",
        "child_process",
        "new",
    }
)
_TAGGED_TEMPLATE_NON_CALL_KW = _REGEX_PREFIX_KEYWORDS | frozenset({"const", "let", "var"})


def _skip_type_annotation_to_eq(
    tokens: list[_Token],
    sig: list[int],
    colon_pos: int,
    *,
    stop_keywords: frozenset[str],
) -> int | None:
    """Walk a TS type annotation starting at ':' to its depth-0 '='; abort on ';', newline new stmt, or EOF."""
    n = len(sig)
    cur = colon_pos + 1
    b_d = p_d = s_d = 0
    while cur < n:
        et = tokens[sig[cur]]
        if b_d == 0 and p_d == 0 and s_d == 0:
            if et.kind == "OP" and et.value == "=":
                return cur
            if et.kind == "PUNCT" and et.value in (";", "}"):
                return None
            if cur > colon_pos + 1:
                prev = tokens[sig[cur - 1]]
                if et.line > prev.line:
                    if et.kind == "IDENT" and et.value in stop_keywords:
                        return None
                    if not _is_type_continuation(prev) and et.kind == "IDENT" and et.value not in _TYPE_CONTINUATION_KEYWORDS:
                        return None
        if et.kind == "PUNCT":
            if et.value == "{":
                b_d += 1
            elif et.value == "}":
                b_d = max(0, b_d - 1)
            elif et.value == "(":
                p_d += 1
            elif et.value == ")":
                p_d = max(0, p_d - 1)
            elif et.value == "[":
                s_d += 1
            elif et.value == "]":
                s_d = max(0, s_d - 1)
        cur += 1
    return None


def _stmt_terminates_after(tokens: list[_Token], sig: list[int], end_sig_pos: int) -> bool:
    """Return True if an initializer ending right before sig[end_sig_pos] terminates cleanly."""
    if end_sig_pos >= len(sig):
        return True
    nxt = tokens[sig[end_sig_pos]]
    prev = tokens[sig[end_sig_pos - 1]]
    if nxt.kind == "PUNCT" and nxt.value in (";", "}"):
        return True
    if nxt.line > prev.line:
        if nxt.kind == "OP" and nxt.value in _CHAIN_CONT_OPS:
            return False
        if nxt.kind == "PUNCT" and nxt.value in (".", "["):
            return False
        return True
    return False


def _is_literal_url_object(tokens: list[_Token], obj_open: int, obj_close: int) -> bool:
    """Return True iff object literal has >=1 property, zero spreads, and every value is an http(s) string literal."""
    cur = obj_open + 1
    has_prop = False
    while cur < obj_close:
        while cur < obj_close and (tokens[cur].kind == "JSDOC" or (tokens[cur].kind == "PUNCT" and tokens[cur].value == ",")):
            cur += 1
        if cur >= obj_close:
            break
        if tokens[cur].kind == "OP" and tokens[cur].value == "...":
            return False
        if tokens[cur].kind not in ("IDENT", "STRING"):
            return False
        nxt = cur + 1
        while nxt < obj_close and tokens[nxt].kind == "JSDOC":
            nxt += 1
        if nxt >= obj_close or tokens[nxt].kind != "OP" or tokens[nxt].value != ":":
            return False
        vs = nxt + 1
        ve = vs
        p_d = b_d = s_d = 0
        while ve < obj_close:
            vt = tokens[ve]
            if vt.kind == "PUNCT":
                if vt.value == "(":
                    p_d += 1
                elif vt.value == ")":
                    p_d = max(0, p_d - 1)
                elif vt.value == "{":
                    b_d += 1
                elif vt.value == "}":
                    b_d = max(0, b_d - 1)
                elif vt.value == "[":
                    s_d += 1
                elif vt.value == "]":
                    s_d = max(0, s_d - 1)
                elif vt.value == "," and p_d == 0 and b_d == 0 and s_d == 0:
                    break
            ve += 1
        val = _extract_str_literal(tokens, vs, ve)
        if val is None or not val.startswith(("http://", "https://")):
            return False
        has_prop = True
        cur = ve + 1
    return has_prop


def _record_class_fields(
    class_name: str,
    tokens: list[_Token],
    body_start: int,
    body_end: int,
    class_http_fields: dict[str, set[str]],
    class_url_fields: dict[str, set[str]],
) -> None:
    """Record `this.<field> = <http_ctor>(...)` and immutable depth-0 literal URL config fields in a class body."""
    sig = _sig_slice(tokens, body_start + 1, body_end)
    n = len(sig)
    cand_url_fields: set[str] = set()
    url_decl_counts: dict[str, int] = {}
    invalidated_url_fields: set[str] = set()

    # Pass 1: depth-0 class body walk for literal URL field declarations (skip method bodies).
    pos = 0
    while pos < n:
        tok = tokens[sig[pos]]
        if tok.kind == "PUNCT" and tok.value == "{":
            close = _match_balanced(tokens, sig[pos], "{", "}")
            if close is None:
                break
            pos = _find_sig_pos_after(sig, close)
            continue
        if tok.kind == "IDENT" and tok.value in _CLASS_MODIFIERS:
            pos += 1
            continue
        if tok.kind == "IDENT":
            field_name = tok.value
            after_name = pos + 1
            # Skip method declarations `name<T>(...) { ... }`.
            after_gen = _skip_generic_params(tokens, sig, after_name)
            if after_gen < n and tokens[sig[after_gen]].kind == "PUNCT" and tokens[sig[after_gen]].value == "(":
                close_p = _match_balanced(tokens, sig[after_gen], "(", ")")
                if close_p is not None:
                    after_p = _find_sig_pos_after(sig, close_p)
                    m_body = _find_body_brace(tokens, sig, after_p, require_arrow=False)
                    if m_body is not None:
                        m_end = _match_balanced(tokens, m_body, "{", "}")
                        if m_end is not None:
                            pos = _find_sig_pos_after(sig, m_end)
                            continue
                pos = after_gen + 1
                continue
            eq_pos = after_name
            if eq_pos < n and tokens[sig[eq_pos]].kind == "OP" and tokens[sig[eq_pos]].value == ":":
                found_eq = _skip_type_annotation_to_eq(tokens, sig, eq_pos, stop_keywords=_TYPE_STOP_KEYWORDS)
                if found_eq is None:
                    pos = eq_pos + 1
                    continue
                eq_pos = found_eq
            if eq_pos < n and tokens[sig[eq_pos]].kind == "OP" and tokens[sig[eq_pos]].value == "=" and eq_pos + 1 < n:
                url_decl_counts[field_name] = url_decl_counts.get(field_name, 0) + 1
                rhs_pos = eq_pos + 1
                rhs_tok = tokens[sig[rhs_pos]]
                if (
                    rhs_tok.kind == "STRING"
                    and rhs_tok.value.startswith(("http://", "https://"))
                    and _stmt_terminates_after(tokens, sig, rhs_pos + 1)
                ):
                    cand_url_fields.add(field_name)
                    pos = rhs_pos + 1
                    continue
                if rhs_tok.kind == "PUNCT" and rhs_tok.value == "{":
                    close_b = _match_balanced(tokens, sig[rhs_pos], "{", "}")
                    if close_b is not None:
                        after_b = _find_sig_pos_after(sig, close_b)
                        if _is_literal_url_object(tokens, sig[rhs_pos], close_b) and _stmt_terminates_after(tokens, sig, after_b):
                            cand_url_fields.add(field_name)
                        else:
                            invalidated_url_fields.add(field_name)
                        pos = after_b
                        continue
                invalidated_url_fields.add(field_name)
                pos = rhs_pos + 1
                continue
        pos += 1

    # Pass 2: scan full class body for `this.<field> = <http_ctor>(...)` and URL field reassignments.
    for pos in range(n - 3):
        t0 = tokens[sig[pos]]
        if (
            t0.kind == "IDENT"
            and t0.value == "this"
            and tokens[sig[pos + 1]].kind == "PUNCT"
            and tokens[sig[pos + 1]].value == "."
            and tokens[sig[pos + 2]].kind == "IDENT"
        ):
            field_name = tokens[sig[pos + 2]].value
            op_tok = tokens[sig[pos + 3]]
            if op_tok.kind == "OP" and op_tok.value in _ASSIGN_OPS:
                invalidated_url_fields.add(field_name)
                if op_tok.value == "=" and pos + 4 < n:
                    rhs_tok = tokens[sig[pos + 4]]
                    if rhs_tok.kind == "IDENT" and rhs_tok.value == "new" and pos + 5 < n:
                        cls_tok = tokens[sig[pos + 5]]
                        if cls_tok.kind == "IDENT" and cls_tok.value.lower() in ("openai", "anthropic"):
                            class_http_fields.setdefault(class_name, set()).add(field_name)
                    elif (
                        pos + 6 < n
                        and rhs_tok.kind == "IDENT"
                        and tokens[sig[pos + 5]].kind == "PUNCT"
                        and tokens[sig[pos + 5]].value == "."
                        and tokens[sig[pos + 6]].kind == "IDENT"
                    ):
                        call_name = f"{rhs_tok.value}.{tokens[sig[pos + 6]].value}".lower()
                        if call_name in _HTTP_CLIENT_CTOR_CALLS:
                            class_http_fields.setdefault(class_name, set()).add(field_name)
            elif (
                pos + 5 < n
                and op_tok.kind == "PUNCT"
                and op_tok.value == "."
                and tokens[sig[pos + 4]].kind == "IDENT"
                and tokens[sig[pos + 5]].kind == "OP"
                and tokens[sig[pos + 5]].value in _ASSIGN_OPS
            ):
                invalidated_url_fields.add(field_name)
            elif op_tok.kind == "PUNCT" and op_tok.value == "[":
                close_sq = _match_balanced(tokens, sig[pos + 3], "[", "]")
                if close_sq is not None:
                    after_sq = _find_sig_pos_after(sig, close_sq)
                    if after_sq < n and tokens[sig[after_sq]].kind == "OP" and tokens[sig[after_sq]].value in _ASSIGN_OPS:
                        invalidated_url_fields.add(field_name)

    verified = {f for f in cand_url_fields if url_decl_counts.get(f, 0) == 1 and f not in invalidated_url_fields}
    if verified:
        class_url_fields.setdefault(class_name, set()).update(verified)


def _index_class_methods(
    class_name: str,
    tokens: list[_Token],
    body_start: int,
    body_end: int,
    methods: dict[str, _FuncDef],
    class_http_fields: dict[str, set[str]] | None = None,
    class_url_fields: dict[str, set[str]] | None = None,
) -> None:
    if class_http_fields is not None and class_url_fields is not None:
        _record_class_fields(class_name, tokens, body_start, body_end, class_http_fields, class_url_fields)
    sig = [idx for idx in range(body_start + 1, body_end) if tokens[idx].kind != "JSDOC"]
    cur = 0
    while cur < len(sig):
        tok = tokens[sig[cur]]
        if tok.kind == "PUNCT" and tok.value == "{":
            close = _match_balanced(tokens, sig[cur], "{", "}")
            if close is None:
                return
            cur = _find_sig_pos_after(sig, close)
            continue
        if tok.kind != "IDENT":
            cur += 1
            continue
        decl_idx = sig[cur]
        name_pos = cur
        while (
            name_pos + 1 < len(sig)
            and tokens[sig[name_pos]].kind == "IDENT"
            and tokens[sig[name_pos]].value in _CLASS_MODIFIERS
            and tokens[sig[name_pos + 1]].kind == "IDENT"
        ):
            name_pos += 1
        if name_pos >= len(sig) or tokens[sig[name_pos]].kind != "IDENT":
            cur += 1
            continue
        method_name = tokens[sig[name_pos]].value
        if method_name in _METHOD_SKIP_NAMES:
            cur += 1
            continue
        after_name = _skip_generic_params(tokens, sig, name_pos + 1)
        if after_name >= len(sig) or tokens[sig[after_name]].kind != "PUNCT" or tokens[sig[after_name]].value != "(":
            cur += 1
            continue
        open_paren = sig[after_name]
        close_paren = _match_balanced(tokens, open_paren, "(", ")")
        if close_paren is None:
            cur += 1
            continue
        after_params = _find_sig_pos_after(sig, close_paren)
        if any(tokens[sig[p]].value == "abstract" for p in range(cur, name_pos)):
            cur = after_params
            continue
        m_body_start = _find_body_brace(tokens, sig, after_params, require_arrow=False)
        if m_body_start is None:
            cur = after_params
            continue
        m_body_end = _match_balanced(tokens, m_body_start, "{", "}")
        if m_body_end is None:
            return
        methods[f"{class_name}.{method_name}"] = _FuncDef(
            name=method_name,
            start=decl_idx,
            body_start=m_body_start,
            body_end=m_body_end,
            params=_compact_params(tokens, open_paren, close_paren),
            jsdoc=_preceding_jsdoc(tokens, decl_idx),
            class_name=class_name,
            line=tokens[sig[name_pos]].line,
        )
        cur = _find_sig_pos_after(sig, m_body_end)


def _detect_mcp_entrypoint(tokens: list[_Token]) -> bool:
    sig = _sig_indices(tokens)
    n = len(sig)
    for pos in range(n):
        tok = tokens[sig[pos]]
        if tok.kind == "IDENT" and tok.value == "new" and pos + 2 < n:
            cls_tok, lp_tok = tokens[sig[pos + 1]], tokens[sig[pos + 2]]
            if cls_tok.kind == "IDENT" and cls_tok.value in ("Server", "McpServer") and lp_tok.value == "(":
                return True
        if tok.kind == "PUNCT" and tok.value == "." and pos + 3 < n:
            m_tok, lp_tok, schema_tok = tokens[sig[pos + 1]], tokens[sig[pos + 2]], tokens[sig[pos + 3]]
            if (
                m_tok.kind == "IDENT"
                and m_tok.value == "setRequestHandler"
                and lp_tok.kind == "PUNCT"
                and lp_tok.value == "("
                and schema_tok.kind == "IDENT"
                and schema_tok.value == "CallToolRequestSchema"
            ):
                return True
    return False


def _find_package_info(
    path: Path,
    root_res: Path,
    warnings: list[ScanWarning],
    pkg_cache: dict[Path, tuple[Path, str | None]] | None = None,
) -> tuple[Path, str | None]:
    cur = path.resolve(strict=False).parent
    while cur.is_relative_to(root_res):
        if pkg_cache is not None and cur in pkg_cache:
            return pkg_cache[cur]
        pkg_json = cur / "package.json"
        if pkg_json.is_file():
            try:
                resolved = pkg_json.resolve(strict=True)
                result: tuple[Path, str | None]
                if not resolved.is_relative_to(root_res):
                    result = (cur, None)
                else:
                    data = json.loads(resolved.read_text(encoding="utf-8"))
                    if not isinstance(data, dict):
                        warnings.append(ScanWarning(file=str(pkg_json), message="Malformed package.json: expected JSON object."))
                        result = (cur, None)
                    else:
                        raw_name = data.get("name")
                        name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None
                        result = (cur, name)
            except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                warnings.append(ScanWarning(file=str(pkg_json), message=f"Malformed package.json: {exc}"))
                result = (cur, None)
            if pkg_cache is not None:
                pkg_cache[cur] = result
            return result
        if cur == root_res:
            break
        cur = cur.parent
    return root_res, None


def _index_top_level(
    tokens: list[_Token],
    file_path: str,
    warnings: list[ScanWarning],
) -> tuple[
    dict[str, _FuncDef],
    dict[str, _FuncDef],
    dict[str, _ImportRef],
    dict[str, str],
    dict[str, str],
    dict[str, str],
    dict[str, set[str]],
    dict[str, set[str]],
    list[tuple[int, int]],
]:
    funcs: dict[str, _FuncDef] = {}
    methods: dict[str, _FuncDef] = {}
    imports: dict[str, _ImportRef] = {}
    env_aliases: dict[str, str] = {}
    instances: dict[str, str] = {}
    const_strings: dict[str, str] = {}
    class_http_fields: dict[str, set[str]] = {}
    class_url_fields: dict[str, set[str]] = {}
    overflow_spans: list[tuple[int, int]] = []

    sig = _sig_indices(tokens)
    n = len(sig)
    cur = 0
    while cur < n:
        tok = tokens[sig[cur]]

        # Skip arbitrary top-level brace blocks safely while guarding brace depth.
        if tok.kind == "PUNCT" and tok.value == "{":
            close, overflowed = _match_func_body(tokens, sig[cur], file_path, warnings)
            if close is None:
                if overflowed:
                    overflow_spans.append((sig[cur], len(tokens) - 1))
                return funcs, methods, imports, env_aliases, instances, const_strings, class_http_fields, class_url_fields, overflow_spans
            if overflowed:
                overflow_spans.append((sig[cur], close))
            cur = _find_sig_pos_after(sig, close)
            continue

        if tok.kind == "IDENT" and tok.value == "import":
            nxt_tok = tokens[sig[cur + 1]] if cur + 1 < n else None
            if nxt_tok is not None and nxt_tok.kind == "PUNCT" and nxt_tok.value in (".", "("):
                cur += 1
                continue
            cur = _parse_esm_import(tokens, sig, cur, imports) + 1
            continue

        decl_pos = cur
        if tok.kind == "IDENT" and tok.value == "export":
            cur += 1
            if cur < n and tokens[sig[cur]].kind == "IDENT" and tokens[sig[cur]].value == "default":
                cur += 1
            if cur >= n:
                break
            tok = tokens[sig[cur]]

        # `function foo(...) { ... }` / `async function foo(...) { ... }`
        fn_pos = cur
        if tok.kind == "IDENT" and tok.value == "async":
            fn_pos += 1
        if fn_pos < n and tokens[sig[fn_pos]].kind == "IDENT" and tokens[sig[fn_pos]].value == "function":
            name_pos = fn_pos + 1
            if name_pos < n and tokens[sig[name_pos]].kind == "OP" and tokens[sig[name_pos]].value == "*":
                name_pos += 1
            if name_pos < n and tokens[sig[name_pos]].kind == "IDENT":
                fn_name = tokens[sig[name_pos]].value
                after_name = _skip_generic_params(tokens, sig, name_pos + 1)
                if after_name < n and tokens[sig[after_name]].kind == "PUNCT" and tokens[sig[after_name]].value == "(":
                    open_paren = sig[after_name]
                    close_paren = _match_balanced(tokens, open_paren, "(", ")")
                    if close_paren is not None:
                        after_params = _find_sig_pos_after(sig, close_paren)
                        body_start = _find_body_brace(tokens, sig, after_params, require_arrow=False)
                        if body_start is not None:
                            body_end, overflowed = _match_func_body(tokens, body_start, file_path, warnings)
                            if body_end is None:
                                if overflowed:
                                    overflow_spans.append((body_start, len(tokens) - 1))
                                return funcs, methods, imports, env_aliases, instances, const_strings, class_http_fields, class_url_fields, overflow_spans
                            if overflowed:
                                overflow_spans.append((body_start, body_end))
                            else:
                                funcs[fn_name] = _FuncDef(
                                    name=fn_name,
                                    start=sig[decl_pos],
                                    body_start=body_start,
                                    body_end=body_end,
                                    params=_compact_params(tokens, open_paren, close_paren),
                                    jsdoc=_preceding_jsdoc(tokens, sig[decl_pos]),
                                    line=tokens[sig[name_pos]].line,
                                )
                            cur = _find_sig_pos_after(sig, body_end)
                            continue

        # `class Foo ... { ... }`
        if tok.kind == "IDENT" and tok.value == "class" and cur + 1 < n and tokens[sig[cur + 1]].kind == "IDENT":
            class_name = tokens[sig[cur + 1]].value
            after_class_name = _skip_generic_params(tokens, sig, cur + 2)
            body_start = _find_body_brace(tokens, sig, after_class_name, require_arrow=False)
            if body_start is not None:
                body_end, overflowed = _match_func_body(tokens, body_start, file_path, warnings)
                if body_end is None:
                    if overflowed:
                        overflow_spans.append((body_start, len(tokens) - 1))
                    return funcs, methods, imports, env_aliases, instances, const_strings, class_http_fields, class_url_fields, overflow_spans
                if overflowed:
                    overflow_spans.append((body_start, body_end))
                else:
                    _index_class_methods(
                        class_name,
                        tokens,
                        body_start,
                        body_end,
                        methods,
                        class_http_fields,
                        class_url_fields,
                    )
                cur = _find_sig_pos_after(sig, body_end)
                continue

        # `const/let/var ... = ...` (CJS require, secret env alias, instance binding, arrow/function expression)
        if tok.kind == "IDENT" and tok.value in ("const", "let", "var"):
            lhs_start = cur + 1
            eq_pos = lhs_start
            # Skip simple TS type annotation `: Type` at top level before '='.
            brace_d = 0
            while eq_pos < n:
                t = tokens[sig[eq_pos]]
                if t.kind == "PUNCT" and t.value == "{":
                    brace_d += 1
                elif t.kind == "PUNCT" and t.value == "}":
                    brace_d = max(0, brace_d - 1)
                elif t.kind == "OP" and t.value == "=" and brace_d == 0:
                    break
                elif t.kind == "PUNCT" and t.value == ";" and brace_d == 0:
                    eq_pos = n
                    break
                elif t.kind == "IDENT" and t.value in _STMT_START_KEYWORDS and brace_d == 0:
                    eq_pos = n
                    break
                eq_pos += 1
            if eq_pos < n and lhs_start < eq_pos:
                if _parse_cjs_require(tokens, sig, eq_pos, lhs_start, imports):
                    cur = eq_pos + 5
                    continue
                if tokens[sig[lhs_start]].kind == "IDENT":
                    var_name = tokens[sig[lhs_start]].value
                    rhs_pos = eq_pos + 1
                    env_name = _index_env_expr(tokens, sig, rhs_pos)
                    if env_name is not None and _is_secret_env_name(env_name):
                        env_aliases[var_name] = env_name
                        cur = rhs_pos + 1
                        continue
                    if (
                        tokens[sig[rhs_pos]].kind == "STRING"
                        and (
                            rhs_pos + 1 >= n
                            or tokens[sig[rhs_pos + 1]].line > tokens[sig[rhs_pos]].line
                            or (tokens[sig[rhs_pos + 1]].kind == "PUNCT" and tokens[sig[rhs_pos + 1]].value == ";")
                        )
                    ):
                        const_strings[var_name] = tokens[sig[rhs_pos]].value
                        cur = rhs_pos + 1
                        continue
                    if (
                        rhs_pos + 1 < n
                        and tokens[sig[rhs_pos]].kind == "IDENT"
                        and tokens[sig[rhs_pos]].value == "new"
                        and tokens[sig[rhs_pos + 1]].kind == "IDENT"
                    ):
                        instances[var_name] = tokens[sig[rhs_pos + 1]].value
                    # Arrow function or function expression
                    f_pos = rhs_pos
                    if f_pos < n and tokens[sig[f_pos]].kind == "IDENT" and tokens[sig[f_pos]].value == "async":
                        f_pos += 1
                    if f_pos < n and tokens[sig[f_pos]].kind == "IDENT" and tokens[sig[f_pos]].value == "function":
                        opt_name_pos = f_pos + 1
                        if opt_name_pos < n and tokens[sig[opt_name_pos]].kind == "OP" and tokens[sig[opt_name_pos]].value == "*":
                            opt_name_pos += 1
                        if opt_name_pos < n and tokens[sig[opt_name_pos]].kind == "IDENT":
                            opt_name_pos += 1
                        after_opt = _skip_generic_params(tokens, sig, opt_name_pos)
                        if after_opt < n and tokens[sig[after_opt]].kind == "PUNCT" and tokens[sig[after_opt]].value == "(":
                            open_p = sig[after_opt]
                            close_p = _match_balanced(tokens, open_p, "(", ")")
                            if close_p is not None:
                                after_p = _find_sig_pos_after(sig, close_p)
                                body_start = _find_body_brace(tokens, sig, after_p, require_arrow=False)
                                if body_start is not None:
                                    body_end, overflowed = _match_func_body(tokens, body_start, file_path, warnings)
                                    if body_end is None:
                                        if overflowed:
                                            overflow_spans.append((body_start, len(tokens) - 1))
                                        return funcs, methods, imports, env_aliases, instances, const_strings, class_http_fields, class_url_fields, overflow_spans
                                    if overflowed:
                                        overflow_spans.append((body_start, body_end))
                                    else:
                                        funcs[var_name] = _FuncDef(
                                            name=var_name,
                                            start=sig[decl_pos],
                                            body_start=body_start,
                                            body_end=body_end,
                                            params=_compact_params(tokens, open_p, close_p),
                                            jsdoc=_preceding_jsdoc(tokens, sig[decl_pos]),
                                            line=tokens[sig[lhs_start]].line,
                                        )
                                    cur = _find_sig_pos_after(sig, body_end)
                                    continue
                    # Arrow `async? <T>? (params) [: ret] => { ... }` or `async? x => { ... }`
                    arrow_pos = _skip_generic_params(tokens, sig, f_pos)
                    if arrow_pos < n and tokens[sig[arrow_pos]].kind == "PUNCT" and tokens[sig[arrow_pos]].value == "(":
                        open_p = sig[arrow_pos]
                        close_p = _match_balanced(tokens, open_p, "(", ")")
                        if close_p is not None:
                            after_p = _find_sig_pos_after(sig, close_p)
                            body_start = _find_body_brace(tokens, sig, after_p, require_arrow=True)
                            if body_start is not None:
                                body_end, overflowed = _match_func_body(tokens, body_start, file_path, warnings)
                                if body_end is None:
                                    if overflowed:
                                        overflow_spans.append((body_start, len(tokens) - 1))
                                    return funcs, methods, imports, env_aliases, instances, const_strings, class_http_fields, class_url_fields, overflow_spans
                                if overflowed:
                                    overflow_spans.append((body_start, body_end))
                                else:
                                    funcs[var_name] = _FuncDef(
                                        name=var_name,
                                        start=sig[decl_pos],
                                        body_start=body_start,
                                        body_end=body_end,
                                        params=_compact_params(tokens, open_p, close_p),
                                        jsdoc=_preceding_jsdoc(tokens, sig[decl_pos]),
                                        line=tokens[sig[lhs_start]].line,
                                    )
                                cur = _find_sig_pos_after(sig, body_end)
                                continue
                    elif (
                        arrow_pos + 2 < n
                        and tokens[sig[arrow_pos]].kind == "IDENT"
                        and tokens[sig[arrow_pos + 1]].kind == "OP"
                        and tokens[sig[arrow_pos + 1]].value == "=>"
                        and tokens[sig[arrow_pos + 2]].kind == "PUNCT"
                        and tokens[sig[arrow_pos + 2]].value == "{"
                    ):
                        body_start = sig[arrow_pos + 2]
                        body_end, overflowed = _match_func_body(tokens, body_start, file_path, warnings)
                        if body_end is None:
                            if overflowed:
                                overflow_spans.append((body_start, len(tokens) - 1))
                            return funcs, methods, imports, env_aliases, instances, const_strings, class_http_fields, class_url_fields, overflow_spans
                        if overflowed:
                            overflow_spans.append((body_start, body_end))
                        else:
                            funcs[var_name] = _FuncDef(
                                name=var_name,
                                start=sig[decl_pos],
                                body_start=body_start,
                                body_end=body_end,
                                params=tokens[sig[arrow_pos]].value,
                                jsdoc=_preceding_jsdoc(tokens, sig[decl_pos]),
                                line=tokens[sig[lhs_start]].line,
                            )
                        cur = _find_sig_pos_after(sig, body_end)
                        continue

        cur += 1

    return funcs, methods, imports, env_aliases, instances, const_strings, class_http_fields, class_url_fields, overflow_spans


def _parse_ts_file(
    path: Path,
    root_res: Path,
    *,
    _pkg_cache: dict[Path, tuple[Path, str | None]] | None = None,
    _source: str | None = None,
) -> tuple[_ParsedTsFile | None, list[ScanWarning]]:
    """Lex and Pass-1 index a single TS/JS source file safely."""
    warnings: list[ScanWarning] = []
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(root_res):
            warnings.append(ScanWarning(file=str(path), message="Skipped file resolving outside repository root."))
            return None, warnings
        if _source is None:
            st = resolved.stat()
            if st.st_size > MAX_TS_FILE_BYTES:
                warnings.append(
                    ScanWarning(
                        file=str(path),
                        message=f"Skipped oversized TS/JS file ({st.st_size} bytes > {MAX_TS_FILE_BYTES} bytes).",
                    )
                )
                return None, warnings
            source = resolved.read_bytes().decode("utf-8")
        else:
            source = _source
    except (OSError, UnicodeDecodeError) as exc:
        warnings.append(ScanWarning(file=str(path), message=f"Skipped unreadable or non-UTF-8 TS/JS file: {exc}"))
        return None, warnings

    rel_path = resolved.relative_to(root_res).as_posix()
    tokens, lex_warnings = _lex_ts_js(source, rel_path)
    warnings.extend(lex_warnings)

    funcs, methods, imports, env_aliases, instances, const_strings, class_http_fields, class_url_fields, overflow_spans = _index_top_level(tokens, rel_path, warnings)
    package_root, package_name = _find_package_info(resolved, root_res, warnings, _pkg_cache)
    is_mcp_entrypoint = _detect_mcp_entrypoint(tokens)

    return (
        _ParsedTsFile(
            path=resolved,
            rel_path=rel_path,
            tokens=tokens,
            funcs=funcs,
            methods=methods,
            imports=imports,
            env_aliases=env_aliases,
            package_root=package_root,
            package_name=package_name,
            is_mcp_entrypoint=is_mcp_entrypoint,
            instances=instances,
            overflow_spans=overflow_spans,
            const_strings=const_strings,
            class_http_fields=class_http_fields,
            class_url_fields=class_url_fields,
        ),
        warnings,
    )


# ---------------------------------------------------------------------------
# Pass 2: Tool registration extraction & metadata
# ---------------------------------------------------------------------------


def _sig_slice(tokens: list[_Token], start: int, end: int) -> list[int]:
    return [idx for idx in range(start, min(end, len(tokens))) if tokens[idx].kind != "JSDOC"]


def _format_signature(name: str, params: str) -> str:
    clean = params.strip()
    if not clean:
        return f"{name}(...)"[:200]
    return f"{name}({clean})"[:200]


def _extract_str_literal(tokens: list[_Token], start: int, end: int) -> str | None:
    sig = _sig_slice(tokens, start, end)
    if len(sig) == 1 and tokens[sig[0]].kind == "STRING":
        return tokens[sig[0]].value
    if len(sig) == 1 and tokens[sig[0]].kind == "TEMPLATE" and not tokens[sig[0]].expr_tokens:
        return tokens[sig[0]].value
    return None


def _find_matching_in_range(
    tokens: list[_Token],
    open_idx: int,
    end: int,
    open_ch: str,
    close_ch: str,
    *,
    max_depth: int | None = None,
) -> int | None:
    depth = 0
    limit = min(end, len(tokens))
    for i in range(open_idx, limit):
        tok = tokens[i]
        if tok.kind == "PUNCT":
            if tok.value == open_ch:
                depth += 1
                if max_depth is not None and depth > max_depth:
                    return None
            elif tok.value == close_ch:
                depth -= 1
                if depth == 0:
                    return i
    return None


def _find_generic_close(tokens: list[_Token], open_angle: int, limit: int) -> int | None:
    """If '<' at open_angle opens a TS generic type list ending before limit, return closing index."""
    if open_angle <= 0 or tokens[open_angle - 1].kind != "IDENT":
        return None
    depth = 0
    b_depth = 0
    for j in range(open_angle, limit):
        t = tokens[j]
        if t.kind == "OP":
            if t.value == "<":
                depth += 1
            elif t.value in (">", ">>", ">>>"):
                depth -= len(t.value)
                if depth <= 0:
                    nxt = tokens[j + 1] if j + 1 < limit else None
                    if nxt is None or nxt.value in ("=>", ",", ")", "(", "{", "|", "&", "[", "?", "="):
                        return j
                    return None
            elif t.value in ("&&", "||", "===", "!==", "==", "!=", "=", "=>") and b_depth == 0:
                return None
        elif t.kind == "PUNCT":
            if t.value == "{":
                b_depth += 1
            elif t.value == "}" and b_depth > 0:
                b_depth -= 1
            elif t.value == ";" and b_depth == 0:
                return None
    return None


def _parse_call_args(tokens: list[_Token], open_paren: int, close_paren: int) -> list[tuple[int, int]]:
    """Split tokens inside '(...)' into top-level (start, end) argument index ranges."""
    args: list[tuple[int, int]] = []
    cur_start = open_paren + 1
    p_depth = 0
    b_depth = 0
    k_depth = 0
    i = open_paren + 1
    while i < close_paren:
        tok = tokens[i]
        if tok.kind == "OP" and tok.value == "<" and p_depth == 0 and b_depth == 0 and k_depth == 0:
            gen_close = _find_generic_close(tokens, i, close_paren)
            if gen_close is not None:
                i = gen_close + 1
                continue
        if tok.kind == "PUNCT":
            if tok.value == "(":
                p_depth += 1
            elif tok.value == ")":
                p_depth = max(0, p_depth - 1)
            elif tok.value == "{":
                b_depth += 1
            elif tok.value == "}":
                b_depth = max(0, b_depth - 1)
            elif tok.value == "[":
                k_depth += 1
            elif tok.value == "]":
                k_depth = max(0, k_depth - 1)
            elif tok.value == "," and p_depth == 0 and b_depth == 0 and k_depth == 0:
                if any(tokens[j].kind != "JSDOC" for j in range(cur_start, i)):
                    args.append((cur_start, i))
                cur_start = i + 1
        i += 1
    if any(tokens[j].kind != "JSDOC" for j in range(cur_start, close_paren)):
        args.append((cur_start, close_paren))
    return args


def _parse_object_props(
    tokens: list[_Token],
    open_brace: int,
    close_brace: int,
) -> dict[str, tuple[int, int, bool]]:
    """Parse top-level object literal entries -> {key: (start, end, is_method_shorthand)}."""
    props: dict[str, tuple[int, int, bool]] = {}
    sig = _sig_slice(tokens, open_brace + 1, close_brace)
    n = len(sig)
    pos = 0
    while pos < n:
        tok = tokens[sig[pos]]
        if tok.kind == "PUNCT" and tok.value == ",":
            pos += 1
            continue
        if tok.kind == "OP" and tok.value == "...":
            pos += 1
            while pos < n:
                t = tokens[sig[pos]]
                if t.kind == "PUNCT" and t.value in ("(", "{", "["):
                    close_ch = ")" if t.value == "(" else ("}" if t.value == "{" else "]")
                    cl = _find_matching_in_range(tokens, sig[pos], close_brace, t.value, close_ch)
                    pos = _find_sig_pos_after(sig, cl) if cl is not None else n
                    continue
                if t.kind == "PUNCT" and t.value == ",":
                    pos += 1
                    break
                pos += 1
            continue

        key_pos = pos
        if tok.kind == "IDENT" and tok.value == "async" and pos + 1 < n:
            nxt = tokens[sig[pos + 1]]
            if nxt.kind in ("IDENT", "STRING"):
                key_pos = pos + 1
        key_tok = tokens[sig[key_pos]]
        if key_tok.kind not in ("IDENT", "STRING"):
            pos += 1
            continue
        key = key_tok.value
        after_key = key_pos + 1
        if after_key >= n:
            break
        sep = tokens[sig[after_key]]
        if sep.kind == "OP" and sep.value == ":":
            val_start = sig[after_key + 1] if after_key + 1 < n else close_brace
            scan = after_key + 1
            while scan < n:
                t = tokens[sig[scan]]
                if t.kind == "OP" and t.value == "<":
                    gen_close = _find_generic_close(tokens, sig[scan], close_brace)
                    if gen_close is not None:
                        scan = _find_sig_pos_after(sig, gen_close)
                        continue
                if t.kind == "PUNCT" and t.value in ("(", "{", "["):
                    close_ch = ")" if t.value == "(" else ("}" if t.value == "{" else "]")
                    cl = _find_matching_in_range(tokens, sig[scan], close_brace, t.value, close_ch)
                    if cl is None:
                        scan = n
                        break
                    scan = _find_sig_pos_after(sig, cl)
                    continue
                if t.kind == "PUNCT" and t.value == ",":
                    break
                scan += 1
            val_end = sig[scan] if scan < n else close_brace
            props[key] = (val_start, val_end, False)
            pos = scan + 1
            continue
        if sep.kind == "PUNCT" and sep.value == "(":
            # Method shorthand: `async execute({ context }) { ... }`
            close_p = _find_matching_in_range(tokens, sig[after_key], close_brace, "(", ")")
            if close_p is not None:
                after_p = _find_sig_pos_after(sig, close_p)
                body_open = _find_body_brace(tokens, sig, after_p, require_arrow=False)
                if body_open is not None:
                    body_close = _find_matching_in_range(tokens, body_open, close_brace, "{", "}")
                    if body_close is not None:
                        props[key] = (sig[pos], body_close + 1, True)
                        pos = _find_sig_pos_after(sig, body_close)
                        continue
        # Shorthand property `{ execute }`
        props[key] = (sig[key_pos], sig[key_pos] + 1, False)
        pos = after_key
    return props


def _resolve_symbol_slice(
    pf: _ParsedTsFile,
    name: str,
    graph: _RepoGraph,
    *,
    member: str | None = None,
) -> _CodeSlice | None:
    if member is None:
        if name in pf.funcs:
            fn = pf.funcs[name]
            return _CodeSlice(pf=pf, start=fn.body_start + 1, end=fn.body_end, jsdoc=fn.jsdoc, params=fn.params, line=fn.line)
        imp = pf.imports.get(name)
        if imp is not None and not imp.is_namespace and imp.imported_name is not None:
            target_pf = graph.resolve(pf, imp.specifier)
            if target_pf is not None:
                target_fn = target_pf.funcs.get(imp.imported_name)
                if target_fn is None and imp.imported_name == "default" and len(target_pf.funcs) == 1:
                    target_fn = next(iter(target_pf.funcs.values()))
                if target_fn is not None:
                    return _CodeSlice(
                        pf=target_pf,
                        start=target_fn.body_start + 1,
                        end=target_fn.body_end,
                        jsdoc=target_fn.jsdoc,
                        params=target_fn.params,
                        line=target_fn.line,
                    )
        return None

    # Member lookup: `ns.helper`, `instance.method`, `ClassName.method`
    class_name = pf.instances.get(name, name)
    qual = f"{class_name}.{member}"
    if qual in pf.methods:
        fn = pf.methods[qual]
        return _CodeSlice(
            pf=pf,
            start=fn.body_start + 1,
            end=fn.body_end,
            jsdoc=fn.jsdoc,
            params=fn.params,
            enclosing_class=class_name,
            line=fn.line,
        )
    imp = pf.imports.get(name)
    if imp is not None:
        target_pf = graph.resolve(pf, imp.specifier)
        if target_pf is not None:
            if imp.is_namespace:
                target_fn = target_pf.funcs.get(member)
                if target_fn is not None:
                    return _CodeSlice(
                        pf=target_pf,
                        start=target_fn.body_start + 1,
                        end=target_fn.body_end,
                        jsdoc=target_fn.jsdoc,
                        params=target_fn.params,
                        line=target_fn.line,
                    )
            elif imp.imported_name is not None:
                t_qual = f"{imp.imported_name}.{member}"
                target_m = target_pf.methods.get(t_qual)
                if target_m is not None:
                    return _CodeSlice(
                        pf=target_pf,
                        start=target_m.body_start + 1,
                        end=target_m.body_end,
                        jsdoc=target_m.jsdoc,
                        params=target_m.params,
                        enclosing_class=imp.imported_name,
                        line=target_m.line,
                    )
    return None


def _enclosing_class_at(pf: _ParsedTsFile, tok_idx: int) -> str | None:
    for fn in pf.methods.values():
        if fn.class_name is not None and fn.body_start <= tok_idx <= fn.body_end:
            return fn.class_name
    return None


def _extract_callable_slice(
    pf: _ParsedTsFile,
    start: int,
    end: int,
    graph: _RepoGraph,
    *,
    is_method_shorthand: bool = False,
) -> tuple[_CodeSlice | None, str, str]:
    """Return (body_slice, params_text, jsdoc) for an inline/named callable range."""
    tokens = pf.tokens
    sig = _sig_slice(tokens, start, end)
    if not sig:
        return None, "", ""
    n = len(sig)
    pos = 0
    if tokens[sig[pos]].kind == "IDENT" and tokens[sig[pos]].value == "async":
        pos += 1
    if pos >= n:
        return None, "", ""

    tok = tokens[sig[pos]]
    enc_cls = _enclosing_class_at(pf, start)

    # Method shorthand: `async? execute(params) [: ret]? { body }`
    if is_method_shorthand and tok.kind in ("IDENT", "STRING"):
        after_name = _skip_generic_params(tokens, sig, pos + 1)
        if after_name < n and tokens[sig[after_name]].kind == "PUNCT" and tokens[sig[after_name]].value == "(":
            open_p = sig[after_name]
            close_p = _find_matching_in_range(tokens, open_p, end, "(", ")")
            if close_p is not None:
                after_p = _find_sig_pos_after(sig, close_p)
                body_open = _find_body_brace(tokens, sig, after_p, require_arrow=False)
                if body_open is not None:
                    body_close = _find_matching_in_range(tokens, body_open, end, "{", "}", max_depth=MAX_BRACE_DEPTH)
                    if body_close is not None:
                        return (
                            _CodeSlice(
                                pf=pf,
                                start=body_open + 1,
                                end=body_close,
                                params=_compact_params(tokens, open_p, close_p),
                                enclosing_class=enc_cls,
                                line=tok.line,
                            ),
                            _compact_params(tokens, open_p, close_p),
                            _preceding_jsdoc(tokens, start),
                        )
        return None, "", ""

    # Function expression: `async? function name? <T>? (params) [: ret]? { body }`
    if tok.kind == "IDENT" and tok.value == "function":
        fn_pos = pos + 1
        if fn_pos < n and tokens[sig[fn_pos]].kind == "OP" and tokens[sig[fn_pos]].value == "*":
            fn_pos += 1
        if fn_pos < n and tokens[sig[fn_pos]].kind == "IDENT":
            fn_pos += 1
        after_name = _skip_generic_params(tokens, sig, fn_pos)
        if after_name < n and tokens[sig[after_name]].kind == "PUNCT" and tokens[sig[after_name]].value == "(":
            open_p = sig[after_name]
            close_p = _find_matching_in_range(tokens, open_p, end, "(", ")")
            if close_p is not None:
                after_p = _find_sig_pos_after(sig, close_p)
                body_open = _find_body_brace(tokens, sig, after_p, require_arrow=False)
                if body_open is not None:
                    body_close = _find_matching_in_range(tokens, body_open, end, "{", "}", max_depth=MAX_BRACE_DEPTH)
                    if body_close is not None:
                        params = _compact_params(tokens, open_p, close_p)
                        return (
                            _CodeSlice(
                                pf=pf,
                                start=body_open + 1,
                                end=body_close,
                                params=params,
                                enclosing_class=enc_cls,
                                line=tok.line,
                            ),
                            params,
                            _preceding_jsdoc(tokens, start),
                        )
        return None, "", ""

    # Arrow function: `async? <T>? (params) [: ret]? => { body } | expr`
    arrow_pos = _skip_generic_params(tokens, sig, pos)
    if arrow_pos < n and tokens[sig[arrow_pos]].kind == "PUNCT" and tokens[sig[arrow_pos]].value == "(":
        open_p = sig[arrow_pos]
        close_p = _find_matching_in_range(tokens, open_p, end, "(", ")")
        if close_p is not None:
            params = _compact_params(tokens, open_p, close_p)
            after_p = _find_sig_pos_after(sig, close_p)
            arrow_tok_pos = _find_arrow_pos(tokens, sig, after_p)
            if arrow_tok_pos is not None and arrow_tok_pos + 1 < n:
                body_tok_idx = sig[arrow_tok_pos + 1]
                if tokens[body_tok_idx].kind == "PUNCT" and tokens[body_tok_idx].value == "{":
                    body_close = _find_matching_in_range(tokens, body_tok_idx, end, "{", "}", max_depth=MAX_BRACE_DEPTH)
                    if body_close is not None:
                        return (
                            _CodeSlice(
                                pf=pf,
                                start=body_tok_idx + 1,
                                end=body_close,
                                params=params,
                                enclosing_class=enc_cls,
                                line=tok.line,
                            ),
                            params,
                            _preceding_jsdoc(tokens, start),
                        )
                else:
                    return (
                        _CodeSlice(
                            pf=pf,
                            start=body_tok_idx,
                            end=end,
                            params=params,
                            enclosing_class=enc_cls,
                            line=tok.line,
                            is_implicit_return=True,
                        ),
                        params,
                        _preceding_jsdoc(tokens, start),
                    )
            return None, "", ""

    # Single-param arrow: `async? x => { body } | expr`
    if (
        arrow_pos + 2 < n
        and tokens[sig[arrow_pos]].kind == "IDENT"
        and tokens[sig[arrow_pos + 1]].kind == "OP"
        and tokens[sig[arrow_pos + 1]].value == "=>"
    ):
        params = tokens[sig[arrow_pos]].value
        body_tok_idx = sig[arrow_pos + 2]
        if tokens[body_tok_idx].kind == "PUNCT" and tokens[body_tok_idx].value == "{":
            body_close = _find_matching_in_range(tokens, body_tok_idx, end, "{", "}", max_depth=MAX_BRACE_DEPTH)
            if body_close is not None:
                return (
                    _CodeSlice(
                        pf=pf,
                        start=body_tok_idx + 1,
                        end=body_close,
                        params=params,
                        enclosing_class=enc_cls,
                        line=tok.line,
                    ),
                    params,
                    _preceding_jsdoc(tokens, start),
                )
        else:
            return (
                _CodeSlice(
                    pf=pf,
                    start=body_tok_idx,
                    end=end,
                    params=params,
                    enclosing_class=enc_cls,
                    line=tok.line,
                    is_implicit_return=True,
                ),
                params,
                _preceding_jsdoc(tokens, start),
            )

    # Named function reference: `handler`
    if len(sig) == 1 and tok.kind == "IDENT":
        sl = _resolve_symbol_slice(pf, tok.value, graph)
        if sl is not None:
            return sl, sl.params, sl.jsdoc

    # Member function reference: `this.handler` / `ns.handler` / `obj.method`
    if (
        len(sig) == 3
        and tokens[sig[0]].kind == "IDENT"
        and tokens[sig[1]].kind == "PUNCT"
        and tokens[sig[1]].value == "."
        and tokens[sig[2]].kind == "IDENT"
    ):
        raw_recv = tokens[sig[0]].value
        recv_name = enc_cls if raw_recv == "this" and enc_cls is not None else raw_recv
        sl = _resolve_symbol_slice(pf, recv_name, graph, member=tokens[sig[2]].value)
        if sl is not None:
            return sl, sl.params, sl.jsdoc

    return None, "", ""


def _find_arrow_pos(tokens: list[_Token], sig: list[int], after_params_pos: int) -> int | None:
    """Locate top-level '=>' after a parameter list, skipping optional TS return type annotations."""
    cur = after_params_pos
    angle_d = 0
    paren_d = 0
    bracket_d = 0
    prev_tok: _Token | None = None
    while cur < len(sig):
        tok = tokens[sig[cur]]
        at_top = angle_d == 0 and paren_d == 0 and bracket_d == 0
        if at_top:
            if tok.kind == "OP" and tok.value == "=>":
                return cur
            if tok.kind == "PUNCT" and tok.value == ";":
                return None
            if tok.kind == "OP" and tok.value == "=":
                return None
            if tok.kind == "IDENT" and tok.value in _STMT_START_KEYWORDS:
                return None
            if tok.kind == "IDENT":
                if cur == after_params_pos:
                    return None
                if tok.value not in ("is", "asserts") and not _is_type_continuation(prev_tok):
                    return None
            elif cur == after_params_pos and tok.kind == "OP" and tok.value != ":":
                return None
            elif cur == after_params_pos and tok.kind == "PUNCT":
                return None
        if tok.kind == "OP":
            if tok.value == "<":
                angle_d += 1
            elif tok.value == ">" and angle_d > 0:
                angle_d -= 1
            elif tok.value == ">>" and angle_d > 0:
                angle_d = max(0, angle_d - 2)
            elif tok.value == ">>>" and angle_d > 0:
                angle_d = max(0, angle_d - 3)
        elif tok.kind == "PUNCT":
            if tok.value == "(":
                paren_d += 1
            elif tok.value == ")" and paren_d > 0:
                paren_d -= 1
            elif tok.value == "[":
                bracket_d += 1
            elif tok.value == "]" and bracket_d > 0:
                bracket_d -= 1
            elif tok.value == "{" and paren_d == 0 and bracket_d == 0:
                close = _match_balanced(tokens, sig[cur], "{", "}")
                if close is None:
                    return None
                prev_tok = tokens[close]
                while cur < len(sig) and sig[cur] <= close:
                    cur += 1
                continue
        prev_tok = tok
        cur += 1
    return None


def _get_obj_arg_props(tokens: list[_Token], arg_range: tuple[int, int]) -> dict[str, tuple[int, int, bool]] | None:
    sig = _sig_slice(tokens, arg_range[0], arg_range[1])
    if not sig:
        return None
    if tokens[sig[0]].kind == "PUNCT" and tokens[sig[0]].value == "{":
        close = _find_matching_in_range(tokens, sig[0], arg_range[1], "{", "}")
        if close is not None:
            return _parse_object_props(tokens, sig[0], close)
    return None


def _find_obj_literal_by_name(
    pf: _ParsedTsFile,
    map_name: str,
    scope_start: int,
    scope_end: int,
    graph: _RepoGraph,
) -> tuple[_ParsedTsFile, dict[str, tuple[int, int, bool]]] | None:
    """Locate a const/let/var object literal `{ ... }` by identifier inside scope, top-level, or import."""
    for s_start, s_end in ((scope_start, scope_end), (0, len(pf.tokens))):
        sig = _sig_slice(pf.tokens, s_start, s_end)
        n = len(sig)
        for pos in range(n - 3):
            t0, t1 = pf.tokens[sig[pos]], pf.tokens[sig[pos + 1]]
            if not (t0.kind == "IDENT" and t0.value in ("const", "let", "var") and t1.kind == "IDENT" and t1.value == map_name):
                continue
            eq_pos = pos + 2
            if pf.tokens[sig[eq_pos]].kind == "OP" and pf.tokens[sig[eq_pos]].value == ":":
                eq_pos += 1
                p_d = b_d = k_d = a_d = 0
                while eq_pos < n:
                    t = pf.tokens[sig[eq_pos]]
                    at_top = p_d == 0 and b_d == 0 and k_d == 0 and a_d == 0
                    if at_top:
                        if t.kind == "OP" and t.value == "=":
                            break
                        if t.kind == "PUNCT" and t.value == ";":
                            eq_pos = n
                            break
                        if t.kind == "IDENT" and t.value in _STMT_START_KEYWORDS:
                            eq_pos = n
                            break
                    if t.kind == "PUNCT":
                        if t.value == "(":
                            p_d += 1
                        elif t.value == ")" and p_d > 0:
                            p_d -= 1
                        elif t.value == "{":
                            b_d += 1
                        elif t.value == "}" and b_d > 0:
                            b_d -= 1
                        elif t.value == "[":
                            k_d += 1
                        elif t.value == "]" and k_d > 0:
                            k_d -= 1
                    elif t.kind == "OP":
                        if t.value == "<":
                            a_d += 1
                        elif t.value in (">", ">>", ">>>") and a_d > 0:
                            a_d = max(0, a_d - len(t.value))
                    eq_pos += 1
            if (
                eq_pos + 1 < n
                and pf.tokens[sig[eq_pos]].kind == "OP"
                and pf.tokens[sig[eq_pos]].value == "="
                and pf.tokens[sig[eq_pos + 1]].kind == "PUNCT"
                and pf.tokens[sig[eq_pos + 1]].value == "{"
            ):
                close = _find_matching_in_range(pf.tokens, sig[eq_pos + 1], s_end, "{", "}")
                if close is not None:
                    return pf, _parse_object_props(pf.tokens, sig[eq_pos + 1], close)
    imp = pf.imports.get(map_name)
    if imp is not None and not imp.is_namespace and imp.imported_name is not None:
        target_pf = graph.resolve(pf, imp.specifier)
        if target_pf is not None:
            hit = _find_obj_literal_by_name(target_pf, imp.imported_name, 0, len(target_pf.tokens), graph)
            if hit is not None:
                return hit
    return None


def _is_tool_name_switch_discriminant(tokens: list[_Token], open_paren: int, close_paren: int) -> bool:
    """Return True if a switch(...) discriminant references a tool-name identifier or .name/.toolName property."""
    sig = _sig_slice(tokens, open_paren + 1, close_paren)
    if not sig:
        return False
    end = len(sig)
    for idx, tok_i in enumerate(sig):
        if tokens[tok_i].kind == "IDENT" and tokens[tok_i].value in ("as", "satisfies"):
            end = idx
            break
    sig = sig[:end]
    if not sig:
        return False
    last = tokens[sig[-1]]
    if last.kind == "IDENT" and last.value.lower() in _IF_NAME_NAMES:
        if len(sig) == 1:
            return True
        prev = tokens[sig[-2]]
        if (prev.kind == "PUNCT" and prev.value == ".") or (prev.kind == "OP" and prev.value == "?."):
            return True
    if (
        len(sig) >= 3
        and last.kind == "PUNCT"
        and last.value == "]"
        and tokens[sig[-2]].kind == "STRING"
        and tokens[sig[-2]].value.lower() in _IF_NAME_NAMES
        and tokens[sig[-3]].kind == "PUNCT"
        and tokens[sig[-3]].value == "["
    ):
        return True
    return False


def _extract_switch_cases(
    pf: _ParsedTsFile,
    body_start: int,
    body_end: int,
) -> list[tuple[str, int, int, int]]:
    """Extract (case_name, slice_start, slice_end, line) from tool-name switch statements, handling fall-through."""
    tokens = pf.tokens
    out: list[tuple[str, int, int, int]] = []
    sig = _sig_slice(tokens, body_start, body_end)
    n = len(sig)
    pos = 0
    while pos < n:
        tok = tokens[sig[pos]]
        if tok.kind == "IDENT" and tok.value == "switch" and pos + 1 < n and tokens[sig[pos + 1]].value == "(":
            open_p = sig[pos + 1]
            close_p = _find_matching_in_range(tokens, open_p, body_end, "(", ")")
            if close_p is None:
                pos += 1
                continue
            after_p = _find_sig_pos_after(sig, close_p)
            if after_p >= n or tokens[sig[after_p]].kind != "PUNCT" or tokens[sig[after_p]].value != "{":
                pos = after_p
                continue
            sw_open = sig[after_p]
            sw_close = _find_matching_in_range(tokens, sw_open, body_end, "{", "}")
            if sw_close is None:
                pos = after_p + 1
                continue
            if not _is_tool_name_switch_discriminant(tokens, open_p, close_p):
                pos = _find_sig_pos_after(sig, sw_close)
                continue
            sw_sig = _sig_slice(tokens, sw_open + 1, sw_close)
            sn = len(sw_sig)
            sp = 0
            pending: list[tuple[str, int]] = []
            body_s: int | None = None
            depth = 0
            while sp < sn:
                st = tokens[sw_sig[sp]]
                if depth == 0 and st.kind == "IDENT" and st.value in _CASE_STOP_KEYWORDS:
                    if body_s is not None and pending:
                        for cname, cline in pending:
                            out.append((cname, body_s, sw_sig[sp], cline))
                        pending = []
                        body_s = None
                    if st.value == "case" and sp + 2 < sn:
                        lit = tokens[sw_sig[sp + 1]]
                        colon = tokens[sw_sig[sp + 2]]
                        if lit.kind == "STRING" and colon.kind == "OP" and colon.value == ":":
                            pending.append((lit.value, lit.line))
                            sp += 3
                            # Peek: if next token is another case/default, keep accumulating fall-through.
                            if sp < sn and tokens[sw_sig[sp]].kind == "IDENT" and tokens[sw_sig[sp]].value in _CASE_STOP_KEYWORDS:
                                continue
                            body_s = sw_sig[sp] if sp < sn else sw_close
                            continue
                    elif st.value == "default" and sp + 1 < sn and tokens[sw_sig[sp + 1]].value == ":":
                        sp += 2
                        body_s = sw_sig[sp] if sp < sn else sw_close
                        continue
                if st.kind == "PUNCT":
                    if st.value in ("{", "(", "["):
                        depth += 1
                    elif st.value in ("}", ")", "]") and depth > 0:
                        depth -= 1
                sp += 1
            if body_s is not None and pending:
                for cname, cline in pending:
                    out.append((cname, body_s, sw_close, cline))
            pos = _find_sig_pos_after(sig, sw_close)
            continue
        pos += 1
    return out


def _extract_if_branch_names(tokens: list[_Token], open_paren: int, close_paren: int) -> list[tuple[str, int]]:
    names: list[tuple[str, int]] = []
    sig = _sig_slice(tokens, open_paren + 1, close_paren)
    n = len(sig)
    for pos in range(n - 2):
        op_tok = tokens[sig[pos + 1]]
        if op_tok.kind != "OP" or op_tok.value not in ("===", "=="):
            continue
        left, right = tokens[sig[pos]], tokens[sig[pos + 2]]
        if left.kind == "IDENT" and left.value.lower() in _IF_NAME_NAMES and right.kind == "STRING":
            names.append((right.value, right.line))
        elif left.kind == "STRING" and right.kind == "IDENT":
            end_pos = pos + 2
            while (
                end_pos + 2 < n
                and (
                    (tokens[sig[end_pos + 1]].kind == "PUNCT" and tokens[sig[end_pos + 1]].value == ".")
                    or (tokens[sig[end_pos + 1]].kind == "OP" and tokens[sig[end_pos + 1]].value == "?.")
                )
                and tokens[sig[end_pos + 2]].kind == "IDENT"
            ):
                end_pos += 2
            if tokens[sig[end_pos]].value.lower() in _IF_NAME_NAMES:
                names.append((left.value, left.line))
    return names


def _extract_if_branches(pf: _ParsedTsFile, body_start: int, body_end: int) -> list[tuple[str, int, int, int]]:
    tokens = pf.tokens
    out: list[tuple[str, int, int, int]] = []
    sig = _sig_slice(tokens, body_start, body_end)
    n = len(sig)
    pos = 0
    while pos < n:
        tok = tokens[sig[pos]]
        if tok.kind == "IDENT" and tok.value == "if" and pos + 1 < n and tokens[sig[pos + 1]].value == "(":
            open_p = sig[pos + 1]
            close_p = _find_matching_in_range(tokens, open_p, body_end, "(", ")")
            if close_p is None:
                pos += 1
                continue
            names = _extract_if_branch_names(tokens, open_p, close_p)
            after_p = _find_sig_pos_after(sig, close_p)
            if names and after_p < n:
                if tokens[sig[after_p]].kind == "PUNCT" and tokens[sig[after_p]].value == "{":
                    b_open = sig[after_p]
                    b_close = _find_matching_in_range(tokens, b_open, body_end, "{", "}")
                    if b_close is not None:
                        for name, line in names:
                            out.append((name, b_open + 1, b_close, line))
                        pos = _find_sig_pos_after(sig, b_close)
                        continue
                else:
                    stmt_start = sig[after_p]
                    scan = after_p
                    while scan < n and not (tokens[sig[scan]].kind == "PUNCT" and tokens[sig[scan]].value == ";"):
                        scan += 1
                    stmt_end = sig[scan] if scan < n else body_end
                    for name, line in names:
                        out.append((name, stmt_start, stmt_end, line))
                    pos = scan + 1
                    continue
            pos = after_p
            continue
        pos += 1
    return out


def _extract_handler_map_tools(
    pf: _ParsedTsFile,
    body_start: int,
    body_end: int,
    graph: _RepoGraph,
) -> list[_ExtractedTool]:
    tokens = pf.tokens
    out: list[_ExtractedTool] = []
    seen_maps: set[str] = set()
    sig = _sig_slice(tokens, body_start, body_end)
    for pos in range(len(sig) - 2):
        t0, t1 = tokens[sig[pos]], tokens[sig[pos + 1]]
        if t0.kind != "IDENT" or t1.kind != "PUNCT" or t1.value != "[":
            continue
        if pos > 0 and tokens[sig[pos - 1]].kind == "IDENT" and tokens[sig[pos - 1]].value == "env":
            continue
        if t0.value in ("process", "Bun", "Array", "Object") or t0.value in seen_maps:
            continue
        seen_maps.add(t0.value)
        hit = _find_obj_literal_by_name(pf, t0.value, body_start, body_end, graph)
        if hit is None:
            continue
        map_pf, props = hit
        for tool_name, (v_start, v_end, is_method) in props.items():
            sl, params, jsdoc = _extract_callable_slice(
                map_pf, v_start, v_end, graph, is_method_shorthand=is_method
            )
            if sl is None:
                continue
            out.append(
                _ExtractedTool(
                    name=tool_name,
                    pf=map_pf,
                    line=map_pf.tokens[v_start].line,
                    body=sl,
                    docstring=jsdoc,
                    signature_text=_format_signature(tool_name, params),
                    kind="mcp",
                )
            )
    return out


def _find_single_delegated_call(
    pf: _ParsedTsFile,
    body_start: int,
    body_end: int,
    graph: _RepoGraph,
    *,
    enclosing_class: str | None = None,
) -> _CodeSlice | None:
    sig = _sig_slice(pf.tokens, body_start, body_end)
    for pos in range(len(sig)):
        t = pf.tokens[sig[pos]]
        if t.kind != "IDENT" or t.value != "return":
            continue
        nxt = pos + 1
        if nxt < len(sig) and pf.tokens[sig[nxt]].kind == "IDENT" and pf.tokens[sig[nxt]].value == "await":
            nxt += 1
        if nxt + 1 < len(sig) and pf.tokens[sig[nxt]].kind == "IDENT" and pf.tokens[sig[nxt + 1]].value == "(":
            sl = _resolve_symbol_slice(pf, pf.tokens[sig[nxt]].value, graph)
            if sl is not None:
                return sl
        if (
            nxt + 3 < len(sig)
            and pf.tokens[sig[nxt]].kind == "IDENT"
            and pf.tokens[sig[nxt + 1]].value == "."
            and pf.tokens[sig[nxt + 2]].kind == "IDENT"
            and pf.tokens[sig[nxt + 3]].value == "("
        ):
            raw_recv = pf.tokens[sig[nxt]].value
            recv_name = enclosing_class if raw_recv == "this" and enclosing_class is not None else raw_recv
            sl = _resolve_symbol_slice(pf, recv_name, graph, member=pf.tokens[sig[nxt + 2]].value)
            if sl is not None:
                return sl
    return None


def _extract_call_tool_tools(
    pf: _ParsedTsFile,
    handler_slice: _CodeSlice | None,
    reg_jsdoc: str,
    reg_line: int,
    graph: _RepoGraph,
    *,
    _allow_delegate: bool = True,
) -> list[_ExtractedTool]:
    if handler_slice is None:
        return [
            _ExtractedTool(
                name="call_tool",
                pf=pf,
                line=reg_line,
                body=None,
                docstring=reg_jsdoc,
                signature_text="call_tool(...)",
                kind="mcp",
            )
        ]

    h_pf = handler_slice.pf
    b_start, b_end = handler_slice.start, handler_slice.end
    extracted: list[_ExtractedTool] = []

    for cname, s_start, s_end, cline in _extract_switch_cases(h_pf, b_start, b_end):
        extracted.append(
            _ExtractedTool(
                name=cname,
                pf=h_pf,
                line=cline,
                body=_CodeSlice(
                    pf=h_pf,
                    start=s_start,
                    end=s_end,
                    enclosing_class=handler_slice.enclosing_class,
                    line=cline,
                ),
                docstring=reg_jsdoc or handler_slice.jsdoc,
                signature_text=_format_signature(cname, ""),
                kind="mcp",
            )
        )
    if extracted:
        return extracted

    for cname, s_start, s_end, cline in _extract_if_branches(h_pf, b_start, b_end):
        extracted.append(
            _ExtractedTool(
                name=cname,
                pf=h_pf,
                line=cline,
                body=_CodeSlice(
                    pf=h_pf,
                    start=s_start,
                    end=s_end,
                    enclosing_class=handler_slice.enclosing_class,
                    line=cline,
                ),
                docstring=reg_jsdoc or handler_slice.jsdoc,
                signature_text=_format_signature(cname, ""),
                kind="mcp",
            )
        )
    if extracted:
        return extracted

    map_tools = _extract_handler_map_tools(h_pf, b_start, b_end, graph)
    if map_tools:
        return map_tools

    if _allow_delegate:
        delegated = _find_single_delegated_call(
            h_pf,
            b_start,
            b_end,
            graph,
            enclosing_class=handler_slice.enclosing_class,
        )
        if delegated is not None and not (delegated.pf.path == h_pf.path and delegated.start == b_start):
            nested = _extract_call_tool_tools(pf, delegated, reg_jsdoc, reg_line, graph, _allow_delegate=False)
            if nested and not (len(nested) == 1 and nested[0].name == "call_tool"):
                return nested

    return [
        _ExtractedTool(
            name="call_tool",
            pf=pf,
            line=reg_line,
            body=handler_slice,
            docstring=reg_jsdoc or handler_slice.jsdoc,
            signature_text=_format_signature("call_tool", handler_slice.params),
            kind="mcp",
        )
    ]


def _prev_non_jsdoc(tokens: list[_Token], idx: int) -> int:
    while idx >= 0 and tokens[idx].kind == "JSDOC":
        idx -= 1
    return idx


def _enclosing_binding_name(tokens: list[_Token], call_tok_idx: int) -> tuple[str | None, int]:
    """Find enclosing `const <name>[: Type] = ...` or `<name>: ...` right before a tool(...) call."""
    idx = _prev_non_jsdoc(tokens, call_tok_idx - 1)
    if idx < 1:
        return None, call_tok_idx
    sep = tokens[idx]
    if sep.kind == "OP" and sep.value == ":":
        name_idx = _prev_non_jsdoc(tokens, idx - 1)
        if name_idx >= 0 and tokens[name_idx].kind in ("IDENT", "STRING"):
            return tokens[name_idx].value, name_idx
        return None, call_tok_idx
    if sep.kind == "OP" and sep.value == "=":
        name_idx = _prev_non_jsdoc(tokens, idx - 1)
        # Scan backward to skip an optional top-level TS type annotation `: Type` before `=`.
        scan = name_idx
        p_d = b_d = k_d = a_d = 0
        while scan >= 0:
            st = tokens[scan]
            if st.kind == "JSDOC":
                scan -= 1
                continue
            at_top = p_d == 0 and b_d == 0 and k_d == 0 and a_d == 0
            if at_top:
                if st.kind == "OP" and st.value == ":":
                    cand = _prev_non_jsdoc(tokens, scan - 1)
                    if cand >= 0 and tokens[cand].kind in ("IDENT", "STRING"):
                        before = _prev_non_jsdoc(tokens, cand - 1)
                        before_tok = tokens[before] if before >= 0 else None
                        if before_tok is None or (
                            before_tok.kind == "IDENT"
                            and before_tok.value in ("const", "let", "var", "public", "private", "protected", "readonly", "static", "override")
                        ) or (before_tok.kind == "PUNCT" and before_tok.value in (";", "{")):
                            name_idx = cand
                    break
                if (st.kind == "PUNCT" and st.value in (";", ",")) or (st.kind == "OP" and st.value == "="):
                    break
                if st.kind == "IDENT" and st.value in ("const", "let", "var", "return", "export"):
                    break
            if st.kind == "PUNCT":
                if st.value == ")":
                    p_d += 1
                elif st.value == "(" and p_d > 0:
                    p_d -= 1
                elif st.value == "}":
                    b_d += 1
                elif st.value == "{" and b_d > 0:
                    b_d -= 1
                elif st.value == "]":
                    k_d += 1
                elif st.value == "[" and k_d > 0:
                    k_d -= 1
            elif st.kind == "OP":
                if st.value in (">", ">>", ">>>"):
                    a_d += len(st.value)
                elif st.value == "<" and a_d > 0:
                    a_d -= 1
            scan -= 1

        if name_idx >= 0 and tokens[name_idx].kind in ("IDENT", "STRING"):
            decl_idx = name_idx
            while decl_idx > 0 and tokens[decl_idx - 1].kind == "IDENT" and tokens[decl_idx - 1].value in (
                "const",
                "let",
                "var",
                "export",
                "default",
                "public",
                "private",
                "protected",
                "readonly",
                "static",
            ):
                decl_idx -= 1
            return tokens[name_idx].value, decl_idx
    return None, call_tok_idx


def _find_overflow_end(overflow_spans: list[tuple[int, int]], idx: int) -> int | None:
    for s, e in overflow_spans:
        if s <= idx <= e:
            return e
    return None


def _overlaps_overflow(overflow_spans: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(s <= end and start <= e for s, e in overflow_spans)


def _collect_enclosing_factory_scope(
    pf: _ParsedTsFile,
    call_tok_idx: int,
    graph: _RepoGraph,
    cache: dict[tuple[int, int], tuple[dict[str, str], dict[str, tuple[_CodeSlice, str, str]], dict[str, tuple[_CodeSlice, str, str]]]],
) -> tuple[dict[str, str], dict[str, tuple[_CodeSlice, str, str]], dict[str, tuple[_CodeSlice, str, str]]]:
    """Index depth-0 instances, local handlers, and curried handlers in the innermost enclosing function."""
    enclosing: _FuncDef | None = None
    for fn in pf.funcs.values():
        if fn.body_start < call_tok_idx < fn.body_end:
            if enclosing is None or (fn.body_end - fn.body_start) < (enclosing.body_end - enclosing.body_start):
                enclosing = fn
    if enclosing is None:
        return {}, {}, {}
    key = (enclosing.body_start, enclosing.body_end)
    if key in cache:
        return cache[key]

    tokens = pf.tokens
    instances: dict[str, str] = {}
    handlers: dict[str, tuple[_CodeSlice, str, str]] = {}
    curried: dict[str, tuple[_CodeSlice, str, str]] = {}

    sig = _sig_slice(tokens, enclosing.body_start + 1, enclosing.body_end)
    n = len(sig)
    pos = 0
    while pos < n:
        tok = tokens[sig[pos]]
        if tok.kind == "PUNCT" and tok.value == "{":
            close = _match_balanced(tokens, sig[pos], "{", "}")
            if close is None:
                break
            pos = _find_sig_pos_after(sig, close)
            continue
        if tok.kind == "IDENT" and tok.value in ("const", "let", "var") and pos + 3 < n:
            name_tok = tokens[sig[pos + 1]]
            if name_tok.kind == "IDENT":
                eq_pos = pos + 2
                if tokens[sig[eq_pos]].kind == "OP" and tokens[sig[eq_pos]].value == ":":
                    eq_pos += 1
                    d = 0
                    while eq_pos < n:
                        et = tokens[sig[eq_pos]]
                        if et.kind == "PUNCT" and et.value in ("(", "{", "["):
                            d += 1
                        elif et.kind == "PUNCT" and et.value in (")", "}", "]"):
                            d = max(0, d - 1)
                        elif et.kind == "OP" and et.value == "=" and d == 0:
                            break
                        elif et.kind == "PUNCT" and et.value == ";" and d == 0:
                            eq_pos = n
                            break
                        eq_pos += 1
                if eq_pos < n and tokens[sig[eq_pos]].kind == "OP" and tokens[sig[eq_pos]].value == "=" and eq_pos + 1 < n:
                    rhs_pos = eq_pos + 1
                    # Find end of initializer expression at depth 0 (`;`, callable closing `}`, or ASI statement start).
                    end_pos = rhs_pos
                    d = 0
                    brace_is_callable: list[bool] = []
                    while end_pos < n:
                        et = tokens[sig[end_pos]]
                        if d == 0 and end_pos > rhs_pos and et.kind == "IDENT" and et.value in _STMT_START_KEYWORDS:
                            if et.line > tokens[sig[end_pos - 1]].line:
                                break
                        if et.kind == "PUNCT" and et.value in ("(", "{", "["):
                            if et.value == "{":
                                prev_t = tokens[sig[end_pos - 1]] if end_pos > rhs_pos else None
                                is_fn_body = prev_t is not None and (
                                    (prev_t.kind == "OP" and prev_t.value == "=>")
                                    or (prev_t.kind == "PUNCT" and prev_t.value == ")")
                                )
                                brace_is_callable.append(is_fn_body)
                            d += 1
                        elif et.kind == "PUNCT" and et.value in (")", "}", "]"):
                            if d == 0:
                                break
                            d -= 1
                            if et.value == "}":
                                was_fn_body = brace_is_callable.pop() if brace_is_callable else False
                                if d == 0 and was_fn_body:
                                    end_pos += 1
                                    break
                        elif et.kind == "PUNCT" and et.value == ";" and d == 0:
                            break
                        end_pos += 1
                    rhs_tok = tokens[sig[rhs_pos]]
                    if rhs_tok.kind == "IDENT" and rhs_tok.value == "new" and rhs_pos + 1 < n and tokens[sig[rhs_pos + 1]].kind == "IDENT":
                        instances[name_tok.value] = tokens[sig[rhs_pos + 1]].value
                    elif end_pos > rhs_pos:
                        r_start = sig[rhs_pos]
                        r_end = sig[end_pos - 1] + 1
                        # Detect curried arrow `(...) => async? (...) => { ... }`
                        a_pos: int | None = None
                        if tokens[sig[rhs_pos]].kind == "PUNCT" and tokens[sig[rhs_pos]].value == "(":
                            outer_close = _match_balanced(tokens, sig[rhs_pos], "(", ")")
                            if outer_close is not None:
                                a_pos = _find_arrow_pos(tokens, sig, _find_sig_pos_after(sig, outer_close))
                        is_curried = False
                        if a_pos is not None and a_pos + 1 < end_pos:
                            inner_pos = a_pos + 1
                            if tokens[sig[inner_pos]].kind == "IDENT" and tokens[sig[inner_pos]].value == "async":
                                inner_pos += 1
                            if inner_pos < end_pos and tokens[sig[inner_pos]].kind == "PUNCT" and tokens[sig[inner_pos]].value == "(":
                                inner_start = sig[a_pos + 1]
                                sl, params, jsdoc = _extract_callable_slice(pf, inner_start, r_end, graph)
                                if sl is not None:
                                    curried[name_tok.value] = (sl, params, jsdoc)
                                    is_curried = True
                        if not is_curried:
                            sl, params, jsdoc = _extract_callable_slice(pf, r_start, r_end, graph)
                            if sl is not None:
                                handlers[name_tok.value] = (sl, params, jsdoc)
                    pos = end_pos + 1 if end_pos < n and tokens[sig[end_pos]].value == ";" else end_pos
                    continue
        pos += 1

    result = (instances, handlers, curried)
    cache[key] = result
    return result


def _extract_file_tools(pf: _ParsedTsFile, graph: _RepoGraph) -> list[_ExtractedTool]:
    """Pass 2: extract MCP server and TS agent framework tool registrations from a parsed file."""
    tokens = pf.tokens
    sig = _sig_slice(tokens, 0, len(tokens))
    n = len(sig)
    tools: list[_ExtractedTool] = []
    factory_cache: dict[
        tuple[int, int],
        tuple[dict[str, str], dict[str, tuple[_CodeSlice, str, str]], dict[str, tuple[_CodeSlice, str, str]]],
    ] = {}

    pos = 0
    while pos < n:
        ov_end = _find_overflow_end(pf.overflow_spans, sig[pos])
        if ov_end is not None:
            pos = _find_sig_pos_after(sig, ov_end)
            continue

        tok = tokens[sig[pos]]

        # Pattern 1 & 2: `<recv>.tool(...)`, `<recv>.registerTool(...)`, `<recv>.setRequestHandler(CallToolRequestSchema, ...)`
        if (
            tok.kind == "PUNCT"
            and tok.value == "."
            and pos > 0
            and pos + 2 < n
            and tokens[sig[pos - 1]].kind == "IDENT"
            and tokens[sig[pos - 1]].value not in _MCP_IGNORE_RECEIVERS
            and tokens[sig[pos + 1]].kind == "IDENT"
        ):
            lp_pos = _skip_generic_params(tokens, sig, pos + 2)
            if lp_pos < n and tokens[sig[lp_pos]].kind == "PUNCT" and tokens[sig[lp_pos]].value == "(":
                method = tokens[sig[pos + 1]].value
                open_p = sig[lp_pos]
                close_p = _match_balanced(tokens, open_p, "(", ")")
                if close_p is not None and _overlaps_overflow(pf.overflow_spans, open_p, close_p):
                    pos = _find_sig_pos_after(sig, close_p)
                    continue
                if close_p is not None:
                    args = _parse_call_args(tokens, open_p, close_p)
                    if method in ("tool", "registerTool") and len(args) >= 2:
                        t_name = _extract_str_literal(tokens, args[0][0], args[0][1])
                        if t_name is None:
                            a0_sig = _sig_slice(tokens, args[0][0], args[0][1])
                            if len(a0_sig) == 1 and tokens[a0_sig[0]].kind == "IDENT":
                                t_name = pf.const_strings.get(tokens[a0_sig[0]].value)
                        if t_name is not None:
                            reg_jsdoc = _preceding_jsdoc(tokens, sig[pos - 1])
                            docstring = ""
                            schema_keys: list[str] = []
                            if method == "tool":
                                if len(args) >= 3:
                                    second_str = _extract_str_literal(tokens, args[1][0], args[1][1])
                                    if second_str is not None:
                                        docstring = second_str
                                    else:
                                        props = _get_obj_arg_props(tokens, args[1])
                                        if props is not None:
                                            schema_keys = list(props.keys())
                                if not schema_keys and len(args) >= 4:
                                    props = _get_obj_arg_props(tokens, args[2])
                                    if props is not None:
                                        schema_keys = list(props.keys())
                            else:  # registerTool
                                opts = _get_obj_arg_props(tokens, args[1])
                                opts_tokens = tokens
                                if opts is None:
                                    a1_sig = _sig_slice(tokens, args[1][0], args[1][1])
                                    if len(a1_sig) == 1 and tokens[a1_sig[0]].kind == "IDENT":
                                        found = _find_obj_literal_by_name(pf, tokens[a1_sig[0]].value, 0, len(tokens), graph)
                                        if found is not None:
                                            opts_tokens = found[0].tokens
                                            opts = found[1]
                                if opts is not None:
                                    if "description" in opts:
                                        d_s, d_e, _ = opts["description"]
                                        docstring = _extract_str_literal(opts_tokens, d_s, d_e) or ""
                                    if "inputSchema" in opts:
                                        i_s, i_e, _ = opts["inputSchema"]
                                        in_props = _get_obj_arg_props(opts_tokens, (i_s, i_e))
                                        if in_props is not None:
                                            schema_keys = list(in_props.keys())
                            enc_instances, enc_handlers, enc_curried = _collect_enclosing_factory_scope(
                                pf, sig[pos], graph, factory_cache
                            )
                            handler_sl, params, h_jsdoc = _extract_callable_slice(pf, args[-1][0], args[-1][1], graph)
                            if handler_sl is None:
                                h_sig = _sig_slice(tokens, args[-1][0], args[-1][1])
                                if len(h_sig) == 1 and tokens[h_sig[0]].kind == "IDENT" and tokens[h_sig[0]].value in enc_handlers:
                                    handler_sl, params, h_jsdoc = enc_handlers[tokens[h_sig[0]].value]
                                elif (
                                    len(h_sig) >= 3
                                    and tokens[h_sig[0]].kind == "IDENT"
                                    and tokens[h_sig[0]].value in enc_curried
                                    and tokens[h_sig[1]].kind == "PUNCT"
                                    and tokens[h_sig[1]].value == "("
                                ):
                                    handler_sl, params, h_jsdoc = enc_curried[tokens[h_sig[0]].value]
                            if handler_sl is not None and enc_instances and handler_sl.pf == pf:
                                handler_sl = _CodeSlice(
                                    pf=handler_sl.pf,
                                    start=handler_sl.start,
                                    end=handler_sl.end,
                                    jsdoc=handler_sl.jsdoc,
                                    params=handler_sl.params,
                                    enclosing_class=handler_sl.enclosing_class,
                                    line=handler_sl.line,
                                    is_implicit_return=handler_sl.is_implicit_return,
                                    extra_instances={**enc_instances, **handler_sl.extra_instances},
                                )
                            final_doc = docstring or reg_jsdoc or h_jsdoc
                            sig_params = params or ", ".join(schema_keys)
                            tools.append(
                                _ExtractedTool(
                                    name=t_name,
                                    pf=pf,
                                    line=tokens[args[0][0]].line,
                                    body=handler_sl,
                                    docstring=final_doc,
                                    signature_text=_format_signature(t_name, sig_params),
                                    kind="mcp",
                                )
                            )
                            pos = _find_sig_pos_after(sig, close_p)
                            continue

                    if method == "setRequestHandler" and len(args) >= 2:
                        a0_sig = _sig_slice(tokens, args[0][0], args[0][1])
                        if a0_sig and tokens[a0_sig[-1]].kind == "IDENT" and tokens[a0_sig[-1]].value == "CallToolRequestSchema":
                            reg_jsdoc = _preceding_jsdoc(tokens, sig[pos - 1])
                            handler_sl, _, _ = _extract_callable_slice(pf, args[1][0], args[1][1], graph)
                            tools.extend(_extract_call_tool_tools(pf, handler_sl, reg_jsdoc, tok.line, graph))
                            pos = _find_sig_pos_after(sig, close_p)
                            continue

        # Pattern 3a: LangChain `new DynamicStructuredTool({ ... })` / `new DynamicTool({ ... })`
        if (
            tok.kind == "IDENT"
            and tok.value == "new"
            and pos + 2 < n
            and tokens[sig[pos + 1]].kind == "IDENT"
            and tokens[sig[pos + 1]].value in ("DynamicStructuredTool", "DynamicTool")
        ):
            lp_pos = _skip_generic_params(tokens, sig, pos + 2)
            if lp_pos < n and tokens[sig[lp_pos]].kind == "PUNCT" and tokens[sig[lp_pos]].value == "(":
                open_p = sig[lp_pos]
                close_p = _match_balanced(tokens, open_p, "(", ")")
                if close_p is not None and _overlaps_overflow(pf.overflow_spans, open_p, close_p):
                    pos = _find_sig_pos_after(sig, close_p)
                    continue
                if close_p is not None:
                    args = _parse_call_args(tokens, open_p, close_p)
                    props = _get_obj_arg_props(tokens, args[0]) if args else None
                    if props is not None:
                        enc_name, decl_idx = _enclosing_binding_name(tokens, sig[pos])
                        t_name = enc_name or "tool"
                        if "name" in props:
                            ns, ne, _ = props["name"]
                            t_name = _extract_str_literal(tokens, ns, ne) or t_name
                        docstring = ""
                        if "description" in props:
                            ds, de, _ = props["description"]
                            docstring = _extract_str_literal(tokens, ds, de) or ""
                        docstring = docstring or _preceding_jsdoc(tokens, decl_idx)
                        h_key = "func" if "func" in props else ("execute" if "execute" in props else None)
                        h_sl, params, h_jsdoc = (
                            _extract_callable_slice(
                                pf, props[h_key][0], props[h_key][1], graph, is_method_shorthand=props[h_key][2]
                            )
                            if h_key is not None
                            else (None, "", "")
                        )
                        tools.append(
                            _ExtractedTool(
                                name=t_name,
                                pf=pf,
                                line=tok.line,
                                body=h_sl,
                                docstring=docstring or h_jsdoc,
                                signature_text=_format_signature(t_name, params),
                                kind="agent",
                            )
                        )
                        pos = _find_sig_pos_after(sig, close_p)
                        continue

        # Pattern 3b: Mastra `createTool({ id, execute })` & Vercel / OpenAI / LangChain `tool(...)`
        if (
            tok.kind == "IDENT"
            and tok.value in ("tool", "createTool")
            and pos + 1 < n
            and not (pos > 0 and tokens[sig[pos - 1]].kind == "PUNCT" and tokens[sig[pos - 1]].value == ".")
        ):
            lp_pos = _skip_generic_params(tokens, sig, pos + 1)
            if lp_pos < n and tokens[sig[lp_pos]].kind == "PUNCT" and tokens[sig[lp_pos]].value == "(":
                open_p = sig[lp_pos]
                close_p = _match_balanced(tokens, open_p, "(", ")")
                if close_p is not None and _overlaps_overflow(pf.overflow_spans, open_p, close_p):
                    pos = _find_sig_pos_after(sig, close_p)
                    continue
                if close_p is not None:
                    args = _parse_call_args(tokens, open_p, close_p)
                    if args:
                        enc_name, decl_idx = _enclosing_binding_name(tokens, sig[pos])
                        props0 = _get_obj_arg_props(tokens, args[0])
                        if props0 is not None:
                            h_key = "execute" if "execute" in props0 else ("func" if "func" in props0 else None)
                            if h_key is not None:
                                t_name = enc_name or "tool"
                                if tok.value == "createTool" and "id" in props0:
                                    ns, ne, _ = props0["id"]
                                    t_name = _extract_str_literal(tokens, ns, ne) or t_name
                                elif "name" in props0:
                                    ns, ne, _ = props0["name"]
                                    t_name = _extract_str_literal(tokens, ns, ne) or t_name
                                elif "id" in props0:
                                    ns, ne, _ = props0["id"]
                                    t_name = _extract_str_literal(tokens, ns, ne) or t_name
                                docstring = ""
                                if "description" in props0:
                                    ds, de, _ = props0["description"]
                                    docstring = _extract_str_literal(tokens, ds, de) or ""
                                docstring = docstring or _preceding_jsdoc(tokens, decl_idx)
                                h_sl, params, h_jsdoc = _extract_callable_slice(
                                    pf, props0[h_key][0], props0[h_key][1], graph, is_method_shorthand=props0[h_key][2]
                                )
                                tools.append(
                                    _ExtractedTool(
                                        name=t_name,
                                        pf=pf,
                                        line=tok.line,
                                        body=h_sl,
                                        docstring=docstring or h_jsdoc,
                                        signature_text=_format_signature(t_name, params),
                                        kind="agent",
                                    )
                                )
                                pos = _find_sig_pos_after(sig, close_p)
                                continue
                        elif tok.value == "tool" and len(args) >= 2:
                            props1 = _get_obj_arg_props(tokens, args[1])
                            if props1 is not None and ("name" in props1 or "description" in props1 or "schema" in props1):
                                t_name = enc_name or "tool"
                                if "name" in props1:
                                    ns, ne, _ = props1["name"]
                                    t_name = _extract_str_literal(tokens, ns, ne) or t_name
                                docstring = ""
                                if "description" in props1:
                                    ds, de, _ = props1["description"]
                                    docstring = _extract_str_literal(tokens, ds, de) or ""
                                docstring = docstring or _preceding_jsdoc(tokens, decl_idx)
                                h_sl, params, h_jsdoc = _extract_callable_slice(pf, args[0][0], args[0][1], graph)
                                tools.append(
                                    _ExtractedTool(
                                        name=t_name,
                                        pf=pf,
                                        line=tok.line,
                                        body=h_sl,
                                        docstring=docstring or h_jsdoc,
                                        signature_text=_format_signature(t_name, params),
                                        kind="agent",
                                    )
                                )
                                pos = _find_sig_pos_after(sig, close_p)
                                continue

        pos += 1

    return tools


# ---------------------------------------------------------------------------
# Pass 3: Capability matrix, precision env filtering & 2-hop propagation
# ---------------------------------------------------------------------------


def _is_secret_path(text: str) -> bool:
    norm = text.replace("\\", "/")
    return bool(_SECRET_PATH_RE.search(norm))


def _is_persistent_memory_path(text: str) -> bool:
    low = text.lower().replace("\\", "/")
    return any(marker in low for marker in _PERSISTENT_MEMORY_MARKERS)


def _strip_node_prefix(spec: str) -> str:
    return spec[5:] if spec.startswith("node:") else spec


def _is_mutating_fetch_opts(tokens: list[_Token], args: list[tuple[int, int]]) -> bool:
    if len(args) < 2:
        return False
    props = _get_obj_arg_props(tokens, args[1])
    if props is None:
        return False
    if "body" in props:
        return True
    if "method" in props:
        ms, me, _ = props["method"]
        method = _extract_str_literal(tokens, ms, me)
        if method is not None and method.strip().upper() in ("POST", "PUT", "PATCH", "DELETE"):
            return True
    return False


def _is_http_result_used(
    tokens: list[_Token],
    call_start: int,
    close_paren: int,
    slice_start: int,
    slice_end: int,
    is_implicit_return: bool,
) -> bool:
    if is_implicit_return:
        return True
    # Check chained response consumers: `fetch(...).then(...)` / `(await fetch(...)).json()`
    nxt = close_paren + 1
    while nxt < slice_end and tokens[nxt].kind == "JSDOC":
        nxt += 1
    if nxt + 1 < slice_end and tokens[nxt].kind == "PUNCT" and tokens[nxt].value == ".":
        if tokens[nxt + 1].kind == "IDENT" and tokens[nxt + 1].value in _HTTP_RESULT_CHAIN_METHODS:
            return True
    if nxt < slice_end and tokens[nxt].kind == "PUNCT" and tokens[nxt].value == ")":
        after = nxt + 1
        if after + 1 < slice_end and tokens[after].kind == "PUNCT" and tokens[after].value == ".":
            if tokens[after + 1].kind == "IDENT" and tokens[after + 1].value in _HTTP_RESULT_CHAIN_METHODS:
                return True
    # Walk backwards to check `return` or assignment `=`.
    prev = call_start - 1
    while prev >= slice_start and (
        tokens[prev].kind == "JSDOC"
        or (tokens[prev].kind == "IDENT" and tokens[prev].value == "await")
        or (tokens[prev].kind == "PUNCT" and tokens[prev].value == "(")
    ):
        prev -= 1
    if prev >= slice_start:
        pt = tokens[prev]
        if pt.kind == "IDENT" and pt.value == "return":
            return True
        if pt.kind == "OP" and pt.value == "=":
            return True
    return False


def _dotted_chain_before(tokens: list[_Token], open_paren: int, slice_start: int) -> tuple[str, int]:
    """Return ('a.b.c', start_idx) for the callable expression immediately before '('."""
    parts: list[str] = []
    idx = open_paren - 1
    while idx >= slice_start and tokens[idx].kind == "JSDOC":
        idx -= 1
    start_idx = idx
    while idx >= slice_start:
        tok = tokens[idx]
        if tok.kind == "IDENT":
            parts.append(tok.value)
            start_idx = idx
            prev = idx - 1
            while prev >= slice_start and tokens[prev].kind == "JSDOC":
                prev -= 1
            if prev >= slice_start and (
                (tokens[prev].kind == "PUNCT" and tokens[prev].value == ".")
                or (tokens[prev].kind == "OP" and tokens[prev].value == "?.")
            ):
                idx = prev - 1
                while idx >= slice_start and tokens[idx].kind == "JSDOC":
                    idx -= 1
                continue
            break
        break
    return ".".join(reversed(parts)), start_idx


def _is_preceded_by_new(tokens: list[_Token], idx: int, slice_start: int) -> bool:
    prev = idx - 1
    while prev >= slice_start and tokens[prev].kind == "JSDOC":
        prev -= 1
    return prev >= slice_start and tokens[prev].kind == "IDENT" and tokens[prev].value == "new"


def _is_http_call_name(
    dotted: str,
    is_new: bool,
    http_client_vars: set[str],
    http_client_fields: frozenset[str] = frozenset(),
) -> bool:
    low = dotted.lower()
    if dotted == "fetch" or low == "axios":
        return True
    if low in _HTTP_CLIENT_CTOR_CALLS or (is_new and low.split(".")[-1] in ("openai", "anthropic")):
        return True
    parts = dotted.split(".")
    if len(parts) == 2:
        recv, method = parts[0], parts[1].lower()
        if recv in http_client_vars and method in (_HTTP_READ_METHODS | _HTTP_WRITE_METHODS | {"request", "fetch"}):
            return True
        if recv.lower() in _HTTP_MODULE_NAMES and method in (_HTTP_READ_METHODS | _HTTP_WRITE_METHODS | {"request"}):
            return True
        if recv.lower() == "undici" and method in ("request", "fetch", "client", "pool"):
            return True
    elif len(parts) == 3 and parts[0] == "this" and parts[1] in http_client_fields:
        if parts[2].lower() in (_HTTP_READ_METHODS | _HTTP_WRITE_METHODS | {"request", "fetch"}):
            return True
    return False


def _collect_spread_operand_auth_indices(
    tokens: list[_Token],
    sp_start: int,
    sp_end: int,
    out: set[int],
    *,
    include_leaf_keys: bool,
) -> None:
    """Descend ONLY into a direct `{ ... }` object literal or direct top-level ternary branches — never call args."""
    s = sp_start
    e = sp_end
    while s < e and tokens[s].kind == "JSDOC":
        s += 1
    while e > s and tokens[e - 1].kind == "JSDOC":
        e -= 1
    if s >= e:
        return
    # Strip matching outer parens `(...)` only when the open paren pairs with the final close paren.
    while s < e and tokens[s].kind == "PUNCT" and tokens[s].value == "(":
        cp = _find_matching_in_range(tokens, s, e, "(", ")")
        if cp == e - 1:
            s += 1
            e -= 1
            while s < e and tokens[s].kind == "JSDOC":
                s += 1
            while e > s and tokens[e - 1].kind == "JSDOC":
                e -= 1
        else:
            break
    if s >= e:
        return
    # Direct object literal spread: `...{ api_key: API_KEY }`
    if tokens[s].kind == "PUNCT" and tokens[s].value == "{":
        cb = _find_matching_in_range(tokens, s, e, "{", "}")
        if cb == e - 1:
            _collect_obj_auth_indices(tokens, s, cb, out, include_leaf_keys=include_leaf_keys)
        return
    # Direct top-level ternary: `cond ? <branch> : <branch>` (skip condition `[s, q_idx)`!)
    p_d = b_d = s_d = 0
    q_idx: int | None = None
    t_depth = 0
    for k in range(s, e):
        kt = tokens[k]
        if kt.kind == "PUNCT":
            if kt.value == "(":
                p_d += 1
            elif kt.value == ")":
                p_d = max(0, p_d - 1)
            elif kt.value == "{":
                b_d += 1
            elif kt.value == "}":
                b_d = max(0, b_d - 1)
            elif kt.value == "[":
                s_d += 1
            elif kt.value == "]":
                s_d = max(0, s_d - 1)
        elif p_d == 0 and b_d == 0 and s_d == 0 and kt.kind == "OP":
            if kt.value == "?":
                if q_idx is None:
                    q_idx = k
                else:
                    t_depth += 1
            elif kt.value == ":" and q_idx is not None:
                if t_depth == 0:
                    _collect_spread_operand_auth_indices(tokens, q_idx + 1, k, out, include_leaf_keys=include_leaf_keys)
                    _collect_spread_operand_auth_indices(tokens, k + 1, e, out, include_leaf_keys=include_leaf_keys)
                    return
                t_depth -= 1


def _collect_obj_auth_indices(
    tokens: list[_Token],
    obj_open: int,
    obj_close: int,
    out: set[int],
    *,
    include_leaf_keys: bool,
) -> None:
    """Collect token indices of HTTP auth container values (and leaf auth keys when enabled), descending safely into spreads."""
    cur = obj_open + 1
    while cur < obj_close:
        while cur < obj_close and (tokens[cur].kind == "JSDOC" or (tokens[cur].kind == "PUNCT" and tokens[cur].value == ",")):
            cur += 1
        if cur >= obj_close:
            break
        # Handle spread entries like `...(IS_KEYLESS ? {} : { api_key: API_KEY })`
        if tokens[cur].kind == "OP" and tokens[cur].value == "...":
            sp_start = cur + 1
            sp_end = sp_start
            p_d = b_d = s_d = 0
            while sp_end < obj_close:
                st = tokens[sp_end]
                if st.kind == "PUNCT":
                    if st.value == "(":
                        p_d += 1
                    elif st.value == ")":
                        p_d = max(0, p_d - 1)
                    elif st.value == "{":
                        b_d += 1
                    elif st.value == "}":
                        b_d = max(0, b_d - 1)
                    elif st.value == "[":
                        s_d += 1
                    elif st.value == "]":
                        s_d = max(0, s_d - 1)
                    elif st.value == "," and p_d == 0 and b_d == 0 and s_d == 0:
                        break
                sp_end += 1
            _collect_spread_operand_auth_indices(tokens, sp_start, sp_end, out, include_leaf_keys=include_leaf_keys)
            cur = sp_end + 1
            continue
        # Handle `key: value` entry
        if tokens[cur].kind in ("IDENT", "STRING"):
            k_name = tokens[cur].value
            k_low = k_name.lower()
            nxt = cur + 1
            while nxt < obj_close and tokens[nxt].kind == "JSDOC":
                nxt += 1
            if nxt < obj_close and tokens[nxt].kind == "OP" and tokens[nxt].value == ":":
                vs = nxt + 1
                ve = vs
                p_d = b_d = s_d = 0
                while ve < obj_close:
                    vt = tokens[ve]
                    if vt.kind == "PUNCT":
                        if vt.value == "(":
                            p_d += 1
                        elif vt.value == ")":
                            p_d = max(0, p_d - 1)
                        elif vt.value == "{":
                            b_d += 1
                        elif vt.value == "}":
                            b_d = max(0, b_d - 1)
                        elif vt.value == "[":
                            s_d += 1
                        elif vt.value == "]":
                            s_d = max(0, s_d - 1)
                        elif vt.value == "," and p_d == 0 and b_d == 0 and s_d == 0:
                            break
                    ve += 1
                if k_low in _HTTP_AUTH_CONTAINER_KEYS:
                    out.update(range(vs, ve))
                elif include_leaf_keys and k_low in _HTTP_AUTH_LEAF_KEYS:
                    out.update(range(vs, ve))
                cur = ve + 1
                continue
        cur += 1


def _is_trusted_http_endpoint(
    tokens: list[_Token],
    url_arg: tuple[int, int],
    trusted_url_vars: set[str],
    class_url_fields: frozenset[str],
) -> bool:
    u_sig = _sig_slice(tokens, url_arg[0], url_arg[1])
    if not u_sig:
        return False
    if len(u_sig) == 1:
        tok = tokens[u_sig[0]]
        if tok.kind == "STRING" and tok.value.startswith(("http://", "https://")):
            return True
        if tok.kind == "TEMPLATE" and tok.value.startswith(("http://", "https://")):
            scheme_end = tok.value.find("://") + 3
            host_slash = tok.value.find("/", scheme_end)
            ph = tok.value.find("${}", scheme_end)
            if ph == -1 or (host_slash != -1 and host_slash < ph):
                return True
        if tok.kind == "IDENT" and tok.value in trusted_url_vars:
            return True
    if (
        len(u_sig) in (3, 5)
        and tokens[u_sig[0]].kind == "IDENT"
        and tokens[u_sig[0]].value == "this"
        and tokens[u_sig[1]].kind == "PUNCT"
        and tokens[u_sig[1]].value == "."
        and tokens[u_sig[2]].kind == "IDENT"
        and tokens[u_sig[2]].value in class_url_fields
        and (
            len(u_sig) == 3
            or (
                tokens[u_sig[3]].kind == "PUNCT"
                and tokens[u_sig[3]].value == "."
                and tokens[u_sig[4]].kind == "IDENT"
            )
        )
    ):
        return True
    return False


_HTTP_AUTH_KEYS = _HTTP_AUTH_LEAF_KEYS | _HTTP_AUTH_CONTAINER_KEYS
_IF_COND_BEFORE_OPS = frozenset({"!", "&&", "||", "??", "===", "!==", "==", "!=", "<", "<=", ">", ">="})
_IF_COND_AFTER_OPS = frozenset({"&&", "||", "??", "===", "!==", "==", "!=", "<", "<=", ">", ">="})


def _is_postfix_non_null_before(tokens: list[_Token], sig: list[int], pos: int) -> bool:
    """True when sig[pos] is preceded by postfix TS `!` non-null assertion(s) (e.g. `fn!(p)`, ``fn!`${p}` ``)."""
    back = pos - 1
    saw_bang = False
    while back >= 0 and tokens[sig[back]].kind == "OP" and tokens[sig[back]].value == "!":
        saw_bang = True
        back -= 1
    if not saw_bang or back < 0:
        return False
    base = tokens[sig[back]]
    return (
        (base.kind == "IDENT" and base.value not in _TAGGED_TEMPLATE_NON_CALL_KW)
        or (base.kind == "PUNCT" and base.value in (")", "]"))
        or (base.kind == "OP" and base.value == ">")
    )


def _is_pure_token_slice(
    pf: _ParsedTsFile,
    tokens: list[_Token],
    start: int,
    end: int,
    graph: _RepoGraph,
    *,
    depth: int,
    visited: set[tuple[str, str]],
) -> bool:
    local_decl_counts: dict[str, int] = {}
    local_decl_eq_pos: set[int] = set()
    local_reassigned: set[str] = set()
    cand_fresh_containers: set[str] = set()
    sig = _sig_slice(tokens, start, end)
    n = len(sig)
    for pos in range(n):
        t = tokens[sig[pos]]
        if (
            t.kind == "IDENT"
            and pos + 1 < n
            and tokens[sig[pos + 1]].kind == "OP"
            and tokens[sig[pos + 1]].value in _ASSIGN_OPS
        ):
            prev_t = tokens[sig[pos - 1]] if pos > 0 else None
            is_decl = prev_t is not None and prev_t.kind == "IDENT" and prev_t.value in ("const", "let", "var")
            is_member = prev_t is not None and (
                (prev_t.kind == "PUNCT" and prev_t.value == ".")
                or (prev_t.kind == "OP" and prev_t.value == "?.")
            )
            if not is_decl and not is_member:
                local_reassigned.add(t.value)
        if t.kind == "PUNCT" and t.value == "(":
            cp = _match_balanced(tokens, sig[pos], "(", ")")
            if cp is not None:
                rp_pos = _find_sig_pos_after(sig, cp) - 1
                if _is_fn_param_paren(tokens, sig, pos, rp_pos):
                    _count_param_bindings(tokens, sig, pos, rp_pos, local_decl_counts)
        if t.kind == "IDENT" and t.value in ("const", "let", "var") and pos + 1 < n:
            lhs = tokens[sig[pos + 1]]
            if lhs.kind == "PUNCT" and lhs.value in ("{", "["):
                close_ch = "}" if lhs.value == "{" else "]"
                close_pat = _match_balanced(tokens, sig[pos + 1], lhs.value, close_ch)
                if close_pat is not None:
                    close_pat_pos = _find_sig_pos_after(sig, close_pat) - 1
                    _count_destructuring_bindings(tokens, sig, pos + 1, close_pat_pos, local_decl_counts)
            elif lhs.kind == "IDENT":
                var_name = lhs.value
                local_decl_counts[var_name] = local_decl_counts.get(var_name, 0) + 1
                eq_p = pos + 2
                found_eq: int | None = None
                if eq_p < n and tokens[sig[eq_p]].kind == "OP" and tokens[sig[eq_p]].value == ":":
                    found_eq = _skip_type_annotation_to_eq(tokens, sig, eq_p, stop_keywords=_TYPE_STOP_KEYWORDS)
                elif eq_p < n and tokens[sig[eq_p]].kind == "OP" and tokens[sig[eq_p]].value == "=":
                    found_eq = eq_p
                if found_eq is not None:
                    local_decl_eq_pos.add(found_eq)
                    rhs_p = found_eq + 1
                    if (
                        rhs_p + 1 < n
                        and (
                            (
                                tokens[sig[rhs_p]].kind == "PUNCT"
                                and tokens[sig[rhs_p]].value == "{"
                                and tokens[sig[rhs_p + 1]].kind == "PUNCT"
                                and tokens[sig[rhs_p + 1]].value == "}"
                            )
                            or (
                                tokens[sig[rhs_p]].kind == "PUNCT"
                                and tokens[sig[rhs_p]].value == "["
                                and tokens[sig[rhs_p + 1]].kind == "PUNCT"
                                and tokens[sig[rhs_p + 1]].value == "]"
                            )
                        )
                        and _stmt_terminates_after(tokens, sig, rhs_p + 2)
                    ):
                        cand_fresh_containers.add(var_name)

    fresh_local_containers = {
        v for v in cand_fresh_containers if local_decl_counts.get(v, 0) == 1 and v not in local_reassigned
    }

    for pos in range(n):
        idx = sig[pos]
        tok = tokens[idx]
        if tok.kind == "IDENT" and tok.value in _PURE_FORBIDDEN_IDENTS:
            return False
        if tok.kind == "TEMPLATE":
            prev_t = tokens[sig[pos - 1]] if pos > 0 else None
            if prev_t is not None and (
                (prev_t.kind == "IDENT" and prev_t.value not in _TAGGED_TEMPLATE_NON_CALL_KW)
                or (prev_t.kind == "PUNCT" and prev_t.value in (")", "]", "}"))
                or (prev_t.kind == "OP" and prev_t.value == ">")
                or prev_t.kind in ("STRING", "TEMPLATE")
                or _is_postfix_non_null_before(tokens, sig, pos)
            ):
                return False
            if tok.expr_tokens and not _is_pure_token_slice(
                pf, tok.expr_tokens, 0, len(tok.expr_tokens), graph, depth=depth, visited=visited
            ):
                return False
            continue
        if tok.kind == "OP" and tok.value in _ASSIGN_OPS:
            # Allow typed/untyped `const/let/var x = ...` and `freshLocalContainer[k] = ...`; reject all other mutations.
            if pos in local_decl_eq_pos:
                continue
            prev_t = tokens[sig[pos - 1]] if pos > 0 else None
            # Check `freshLocalContainer[expr] = ...` (strict `=`, not member-accessed `obj.s[k]`).
            if tok.value == "=" and prev_t is not None and prev_t.kind == "PUNCT" and prev_t.value == "]":
                sq_open: int | None = None
                sq_d = 0
                for back in range(pos - 1, -1, -1):
                    bt = tokens[sig[back]]
                    if bt.kind == "PUNCT" and bt.value == "]":
                        sq_d += 1
                    elif bt.kind == "PUNCT" and bt.value == "[":
                        sq_d -= 1
                        if sq_d == 0:
                            sq_open = back
                            break
                if (
                    sq_open is not None
                    and sq_open > 0
                    and tokens[sig[sq_open - 1]].kind == "IDENT"
                    and tokens[sig[sq_open - 1]].value in fresh_local_containers
                    and not (
                        sq_open >= 2
                        and tokens[sig[sq_open - 2]].kind in ("PUNCT", "OP")
                        and tokens[sig[sq_open - 2]].value in (".", "?.")
                    )
                ):
                    continue
            return False
        if tok.kind == "PUNCT" and tok.value == "(":
            prev_t = tokens[sig[pos - 1]] if pos > 0 else None
            if prev_t is not None:
                if prev_t.kind == "OP" and prev_t.value in ("?.", ">"):
                    return False
                if prev_t.kind == "PUNCT" and prev_t.value in ("}", "]", ")"):
                    return False
                if _is_postfix_non_null_before(tokens, sig, pos):
                    return False
            dotted, _ = _dotted_chain_before(tokens, idx, start)
            if dotted in _METHOD_SKIP_NAMES or dotted == "with":
                continue
            if not dotted:
                continue
            if dotted in _PURE_BUILTIN_CALLS:
                continue
            if "." not in dotted and depth < 1:
                if _is_pure_local_helper(pf, dotted, graph, depth=depth + 1, visited=visited):
                    continue
            return False
    return True


def _is_pure_local_helper(
    pf: _ParsedTsFile,
    callee_name: str,
    graph: _RepoGraph,
    *,
    depth: int = 0,
    visited: set[tuple[str, str]] | None = None,
) -> bool:
    """Fail-closed check: True only if callee resolves locally and contains zero side effects or unknown calls."""
    if "." in callee_name:
        return False
    sl = _resolve_symbol_slice(pf, callee_name, graph)
    if sl is None:
        return False
    key = (sl.pf.rel_path, callee_name)
    cur_visited = set(visited) if visited is not None else set()
    if key in cur_visited:
        return False
    return _is_pure_token_slice(
        sl.pf,
        sl.pf.tokens,
        sl.start,
        sl.end,
        graph,
        depth=depth,
        visited=cur_visited | {key},
    )


def _count_destructuring_bindings(
    tokens: list[_Token],
    sig: list[int],
    open_pos: int,
    close_pos: int,
    decl_counts: dict[str, int],
) -> None:
    """Count all bound identifier names inside `{ ... }` or `[ ... ]` destructuring patterns (guaranteed termination)."""
    is_obj = tokens[sig[open_pos]].value == "{"
    cur = open_pos + 1
    while cur < close_pos:
        iter_start = cur
        tok = tokens[sig[cur]]
        if tok.kind == "PUNCT" and tok.value == ",":
            cur += 1
            continue
        if tok.kind == "OP" and tok.value == "...":
            cur += 1
            if cur >= close_pos:
                break
            tok = tokens[sig[cur]]
        if is_obj and tok.kind == "PUNCT" and tok.value == "[":
            # Computed property key `{ [expr]: target }`
            sq_close = _match_balanced(tokens, sig[cur], "[", "]")
            if sq_close is None:
                cur += 1
            else:
                after_sq = _find_sig_pos_after(sig, sq_close)
                if after_sq < close_pos and tokens[sig[after_sq]].kind == "OP" and tokens[sig[after_sq]].value == ":":
                    target_pos = after_sq + 1
                    if target_pos < close_pos:
                        t_tok = tokens[sig[target_pos]]
                        if t_tok.kind == "PUNCT" and t_tok.value in ("{", "["):
                            close_ch = "}" if t_tok.value == "{" else "]"
                            nested_close = _match_balanced(tokens, sig[target_pos], t_tok.value, close_ch)
                            if nested_close is not None:
                                nested_close_pos = min(_find_sig_pos_after(sig, nested_close) - 1, close_pos)
                                _count_destructuring_bindings(tokens, sig, target_pos, nested_close_pos, decl_counts)
                                cur = max(target_pos + 1, nested_close_pos + 1)
                            else:
                                cur = target_pos + 1
                        elif t_tok.kind == "IDENT":
                            decl_counts[t_tok.value] = decl_counts.get(t_tok.value, 0) + 1
                            cur = target_pos + 1
                        else:
                            cur = target_pos + 1
                    else:
                        cur = close_pos
                else:
                    cur = max(cur + 1, after_sq)
        elif is_obj and tok.kind in ("IDENT", "STRING"):
            name_tok = tok
            nxt = cur + 1
            if nxt < close_pos and tokens[sig[nxt]].kind == "OP" and tokens[sig[nxt]].value == ":":
                target_pos = nxt + 1
                if target_pos < close_pos:
                    t_tok = tokens[sig[target_pos]]
                    if t_tok.kind == "PUNCT" and t_tok.value in ("{", "["):
                        close_ch = "}" if t_tok.value == "{" else "]"
                        nested_close = _match_balanced(tokens, sig[target_pos], t_tok.value, close_ch)
                        if nested_close is not None:
                            nested_close_pos = min(_find_sig_pos_after(sig, nested_close) - 1, close_pos)
                            _count_destructuring_bindings(tokens, sig, target_pos, nested_close_pos, decl_counts)
                            cur = max(target_pos + 1, nested_close_pos + 1)
                        else:
                            cur = target_pos + 1
                    elif t_tok.kind == "IDENT":
                        decl_counts[t_tok.value] = decl_counts.get(t_tok.value, 0) + 1
                        cur = target_pos + 1
                    else:
                        cur = target_pos + 1
                else:
                    cur = close_pos
            elif name_tok.kind == "IDENT":
                decl_counts[name_tok.value] = decl_counts.get(name_tok.value, 0) + 1
                cur = nxt
            else:
                cur = nxt
        elif not is_obj:
            if tok.kind == "PUNCT" and tok.value in ("{", "["):
                close_ch = "}" if tok.value == "{" else "]"
                nested_close = _match_balanced(tokens, sig[cur], tok.value, close_ch)
                if nested_close is not None:
                    nested_close_pos = min(_find_sig_pos_after(sig, nested_close) - 1, close_pos)
                    _count_destructuring_bindings(tokens, sig, cur, nested_close_pos, decl_counts)
                    cur = max(cur + 1, nested_close_pos + 1)
                else:
                    cur += 1
            elif tok.kind == "IDENT":
                decl_counts[tok.value] = decl_counts.get(tok.value, 0) + 1
                cur += 1
            else:
                cur += 1
        # Skip optional `= default_expr` up to next depth-0 comma or closing delimiter.
        b_d = p_d = s_d = 0
        while cur < close_pos:
            et = tokens[sig[cur]]
            if et.kind == "PUNCT":
                if et.value == "{":
                    b_d += 1
                elif et.value == "}":
                    if b_d == 0:
                        break
                    b_d -= 1
                elif et.value == "(":
                    p_d += 1
                elif et.value == ")":
                    p_d = max(0, p_d - 1)
                elif et.value == "[":
                    s_d += 1
                elif et.value == "]":
                    if s_d == 0:
                        break
                    s_d -= 1
                elif et.value == "," and b_d == 0 and p_d == 0 and s_d == 0:
                    cur += 1
                    break
            cur += 1
        if cur <= iter_start:
            cur = iter_start + 1


def _count_param_bindings(
    tokens: list[_Token],
    sig: list[int],
    lp_pos: int,
    rp_pos: int,
    decl_counts: dict[str, int],
) -> None:
    """Count all parameter identifier names inside `(...)` (including destructuring patterns, guaranteed termination)."""
    cur = lp_pos + 1
    while cur < rp_pos:
        iter_start = cur
        tok = tokens[sig[cur]]
        if tok.kind == "PUNCT" and tok.value == ",":
            cur += 1
            continue
        if tok.kind == "OP" and tok.value == "...":
            cur += 1
            if cur >= rp_pos:
                break
            tok = tokens[sig[cur]]
        if tok.kind == "PUNCT" and tok.value in ("{", "["):
            close_ch = "}" if tok.value == "{" else "]"
            nested_close = _match_balanced(tokens, sig[cur], tok.value, close_ch)
            if nested_close is not None:
                nested_close_pos = min(_find_sig_pos_after(sig, nested_close) - 1, rp_pos)
                _count_destructuring_bindings(tokens, sig, cur, nested_close_pos, decl_counts)
                cur = max(cur + 1, nested_close_pos + 1)
            else:
                cur += 1
        elif tok.kind == "IDENT":
            decl_counts[tok.value] = decl_counts.get(tok.value, 0) + 1
            cur += 1
        else:
            cur += 1
        b_d = p_d = s_d = 0
        while cur < rp_pos:
            et = tokens[sig[cur]]
            if et.kind == "PUNCT":
                if et.value == "{":
                    b_d += 1
                elif et.value == "}":
                    b_d = max(0, b_d - 1)
                elif et.value == "(":
                    p_d += 1
                elif et.value == ")":
                    p_d = max(0, p_d - 1)
                elif et.value == "[":
                    s_d += 1
                elif et.value == "]":
                    s_d = max(0, s_d - 1)
                elif et.value == "," and b_d == 0 and p_d == 0 and s_d == 0:
                    cur += 1
                    break
            cur += 1
        if cur <= iter_start:
            cur = iter_start + 1


def _is_fn_param_paren(tokens: list[_Token], sig: list[int], lp_pos: int, rp_pos: int) -> bool:
    """Detect parameter lists for function/generator/generic/catch/arrow/object-method shorthand."""
    if _find_arrow_pos(tokens, sig, rp_pos + 1) is not None:
        return True
    prev_pos = lp_pos - 1
    if prev_pos >= 0:
        prev_t = tokens[sig[prev_pos]]
        if prev_t.kind == "IDENT" and prev_t.value == "catch":
            return True
        if prev_t.kind == "IDENT" and prev_t.value == "function":
            return True
        # Skip optional generic params `<T>` immediately before `(`.
        if prev_t.kind == "OP" and prev_t.value == ">":
            depth = 1
            g_pos = prev_pos - 1
            while g_pos >= 0 and depth > 0:
                gt = tokens[sig[g_pos]]
                if gt.kind == "OP" and gt.value == ">":
                    depth += 1
                elif gt.kind == "OP" and gt.value == "<":
                    depth -= 1
                g_pos -= 1
            prev_pos = g_pos
        if prev_pos >= 0:
            p = tokens[sig[prev_pos]]
            if p.kind == "IDENT" and p.value == "function":
                return True
            if p.kind == "OP" and p.value == "*" and prev_pos > 0 and tokens[sig[prev_pos - 1]].value == "function":
                return True
            if p.kind == "IDENT" and prev_pos > 0:
                p2 = tokens[sig[prev_pos - 1]]
                if p2.kind == "IDENT" and p2.value == "function":
                    return True
                if p2.kind == "OP" and p2.value == "*" and prev_pos > 1 and tokens[sig[prev_pos - 2]].value == "function":
                    return True
                # Object method shorthand `{ run(endpoint: string) { ... } }`
                if (
                    p.value not in (_METHOD_SKIP_NAMES | {"with"})
                    and (
                        (p2.kind == "PUNCT" and p2.value in ("{", ","))
                        or (p2.kind == "IDENT" and p2.value == "async")
                        or (p2.kind == "OP" and p2.value == "*")
                    )
                    and _find_body_brace(tokens, sig, rp_pos + 1, require_arrow=False) is not None
                ):
                    return True
    return False


def _collect_for_in_payload_positions(tokens: list[_Token], slice_start: int, slice_end: int) -> set[int]:
    """Return token indices of `v` in `for (const/let/var k in v)` headers."""
    out: set[int] = set()
    sig = _sig_slice(tokens, slice_start, slice_end)
    n = len(sig)
    for pos in range(n - 4):
        if tokens[sig[pos]].kind == "IDENT" and tokens[sig[pos]].value == "for" and tokens[sig[pos + 1]].value == "(":
            cp = _match_balanced(tokens, sig[pos + 1], "(", ")")
            if cp is None:
                continue
            rp_pos = _find_sig_pos_after(sig, cp) - 1
            for k in range(pos + 2, rp_pos - 1):
                if (
                    tokens[sig[k]].kind == "IDENT"
                    and tokens[sig[k]].value == "in"
                    and tokens[sig[k + 1]].kind == "IDENT"
                    and k + 2 == rp_pos
                ):
                    out.add(sig[k + 1])
    return out


def _collect_template_idents(tokens: list[_Token], out: set[str]) -> None:
    for tok in tokens:
        if tok.kind == "IDENT":
            out.add(tok.value)
        elif tok.kind == "TEMPLATE" and tok.expr_tokens:
            _collect_template_idents(tok.expr_tokens, out)


def _collect_http_auth_indices(
    tokens: list[_Token],
    slice_start: int,
    slice_end: int,
    http_client_vars: set[str],
    http_client_fields: frozenset[str] = frozenset(),
    class_url_fields: frozenset[str] = frozenset(),
    *,
    pf: _ParsedTsFile | None = None,
    graph: _RepoGraph | None = None,
) -> set[int]:
    """Identify HTTP auth/headers/client option indices using strict fail-closed allowlisting for payload vars."""
    decl_counts: dict[str, int] = {}
    reassigned_vars: set[str] = set()
    cand_trusted_urls: set[str] = set()
    payload_obj_vars: dict[str, tuple[int, int]] = {}
    payload_lhs_pos: dict[str, int] = {}
    cand_derived_calls: dict[str, tuple[str, int, str, int]] = {}  # var -> (src_var, src_tok_idx, callee, lhs_tok_idx)

    sig = _sig_slice(tokens, slice_start, slice_end)
    n = len(sig)
    for pos in range(n):
        t0 = tokens[sig[pos]]
        # Detect reassignments `<name> = ...` (excluding declaration LHS handled below).
        if (
            t0.kind == "IDENT"
            and pos + 1 < n
            and tokens[sig[pos + 1]].kind == "OP"
            and tokens[sig[pos + 1]].value in _ASSIGN_OPS
        ):
            prev_t = tokens[sig[pos - 1]] if pos > 0 else None
            is_decl = prev_t is not None and prev_t.kind == "IDENT" and prev_t.value in ("const", "let", "var")
            is_member = prev_t is not None and (
                (prev_t.kind == "PUNCT" and prev_t.value == ".")
                or (prev_t.kind == "OP" and prev_t.value == "?.")
            )
            if not is_decl and not is_member:
                reassigned_vars.add(t0.value)

        # Count nested `function <name>` declarations (catches local shadowing of pure helpers).
        if t0.kind == "IDENT" and t0.value == "function":
            f_name_pos = pos + 1
            if f_name_pos < n and tokens[sig[f_name_pos]].kind == "OP" and tokens[sig[f_name_pos]].value == "*":
                f_name_pos += 1
            if f_name_pos < n and tokens[sig[f_name_pos]].kind == "IDENT":
                fn_nm = tokens[sig[f_name_pos]].value
                decl_counts[fn_nm] = decl_counts.get(fn_nm, 0) + 1

        # Count parameter bindings for nested functions, generators, catch, arrows, and object methods.
        if t0.kind == "PUNCT" and t0.value == "(":
            cp = _match_balanced(tokens, sig[pos], "(", ")")
            if cp is not None:
                rp_pos = _find_sig_pos_after(sig, cp) - 1
                if _is_fn_param_paren(tokens, sig, pos, rp_pos):
                    _count_param_bindings(tokens, sig, pos, rp_pos, decl_counts)
        elif (
            t0.kind == "IDENT"
            and pos + 1 < n
            and tokens[sig[pos + 1]].kind == "OP"
            and tokens[sig[pos + 1]].value == "=>"
            and not (pos > 0 and tokens[sig[pos - 1]].kind == "PUNCT" and tokens[sig[pos - 1]].value == ".")
        ):
            decl_counts[t0.value] = decl_counts.get(t0.value, 0) + 1

        # Track `const`/`let`/`var` declarations including multi-declarator statements (`const a = 1, b = 2`).
        if t0.kind == "IDENT" and t0.value in ("const", "let", "var") and pos + 1 < n:
            d_pos = pos + 1
            while d_pos < n:
                lhs_tok = tokens[sig[d_pos]]
                if lhs_tok.kind == "PUNCT" and lhs_tok.value in ("{", "["):
                    close_ch = "}" if lhs_tok.value == "{" else "]"
                    close_pat = _match_balanced(tokens, sig[d_pos], lhs_tok.value, close_ch)
                    if close_pat is None:
                        break
                    close_pat_pos = _find_sig_pos_after(sig, close_pat) - 1
                    _count_destructuring_bindings(tokens, sig, d_pos, close_pat_pos, decl_counts)
                    after_lhs = close_pat_pos + 1
                elif lhs_tok.kind == "IDENT":
                    var_name = lhs_tok.value
                    lhs_tok_idx = sig[d_pos]
                    decl_counts[var_name] = decl_counts.get(var_name, 0) + 1
                    eq_pos = d_pos + 1
                    if eq_pos < n and tokens[sig[eq_pos]].kind == "OP" and tokens[sig[eq_pos]].value == ":":
                        found_eq = _skip_type_annotation_to_eq(tokens, sig, eq_pos, stop_keywords=_TYPE_STOP_KEYWORDS)
                        eq_pos = found_eq if found_eq is not None else n
                    if eq_pos + 1 < n and tokens[sig[eq_pos]].kind == "OP" and tokens[sig[eq_pos]].value == "=":
                        rhs_pos = eq_pos + 1
                        rhs_tok = tokens[sig[rhs_pos]]
                        if (
                            rhs_tok.kind == "STRING"
                            and rhs_tok.value.startswith(("http://", "https://"))
                            and _stmt_terminates_after(tokens, sig, rhs_pos + 1)
                        ):
                            cand_trusted_urls.add(var_name)
                        elif (
                            rhs_pos + 2 < n
                            and rhs_tok.kind == "IDENT"
                            and rhs_tok.value == "this"
                            and tokens[sig[rhs_pos + 1]].kind == "PUNCT"
                            and tokens[sig[rhs_pos + 1]].value == "."
                            and tokens[sig[rhs_pos + 2]].kind == "IDENT"
                            and tokens[sig[rhs_pos + 2]].value in class_url_fields
                        ):
                            if _stmt_terminates_after(tokens, sig, rhs_pos + 3):
                                cand_trusted_urls.add(var_name)
                            elif (
                                rhs_pos + 4 < n
                                and tokens[sig[rhs_pos + 3]].kind == "PUNCT"
                                and tokens[sig[rhs_pos + 3]].value == "."
                                and tokens[sig[rhs_pos + 4]].kind == "IDENT"
                                and _stmt_terminates_after(tokens, sig, rhs_pos + 5)
                            ):
                                cand_trusted_urls.add(var_name)
                        elif rhs_tok.kind == "PUNCT" and rhs_tok.value == "{":
                            obj_open = sig[rhs_pos]
                            obj_close = _find_matching_in_range(tokens, obj_open, slice_end, "{", "}")
                            if obj_close is not None:
                                payload_obj_vars[var_name] = (obj_open, obj_close)
                                payload_lhs_pos[var_name] = lhs_tok_idx
                        elif (
                            rhs_pos + 3 < n
                            and rhs_tok.kind == "IDENT"
                            and tokens[sig[rhs_pos + 1]].kind == "PUNCT"
                            and tokens[sig[rhs_pos + 1]].value == "("
                            and tokens[sig[rhs_pos + 2]].kind == "IDENT"
                            and tokens[sig[rhs_pos + 3]].kind == "PUNCT"
                            and tokens[sig[rhs_pos + 3]].value == ")"
                            and _stmt_terminates_after(tokens, sig, rhs_pos + 4)
                        ):
                            cand_derived_calls[var_name] = (
                                tokens[sig[rhs_pos + 2]].value,
                                sig[rhs_pos + 2],
                                rhs_tok.value,
                                lhs_tok_idx,
                            )
                        after_lhs = rhs_pos
                    else:
                        after_lhs = d_pos + 1
                else:
                    break
                # Advance to next depth-0 `,` declarator in the same `const/let/var` statement, or stop at stmt end.
                b_d = p_d = s_d = 0
                next_decl: int | None = None
                scan = after_lhs
                while scan < n:
                    st = tokens[sig[scan]]
                    if b_d == 0 and p_d == 0 and s_d == 0:
                        if st.kind == "PUNCT" and st.value == ",":
                            next_decl = scan + 1
                            break
                        if st.kind == "PUNCT" and st.value in (";", "}"):
                            break
                        if st.kind == "IDENT" and st.value in ("in", "of"):
                            break
                        if scan > after_lhs and st.line > tokens[sig[scan - 1]].line and st.kind == "IDENT" and st.value in _STMT_START_KEYWORDS:
                            break
                    if st.kind == "PUNCT":
                        if st.value == "{":
                            b_d += 1
                        elif st.value == "}":
                            b_d = max(0, b_d - 1)
                        elif st.value == "(":
                            p_d += 1
                        elif st.value == ")":
                            p_d = max(0, p_d - 1)
                        elif st.value == "[":
                            s_d += 1
                        elif st.value == "]":
                            s_d = max(0, s_d - 1)
                    scan += 1
                if next_decl is None:
                    break
                d_pos = next_decl

    trusted_url_vars = {v for v in cand_trusted_urls if decl_counts.get(v, 0) == 1 and v not in reassigned_vars}
    payload_obj_vars = {
        v: span for v, span in payload_obj_vars.items() if decl_counts.get(v, 0) == 1 and v not in reassigned_vars
    }

    # Allow ONLY non-shadowed, non-reassigned `cleaned = pureLocalHelper(payload)` bindings.
    pure_derived: dict[str, tuple[str, int, int]] = {}  # cleaned -> (src_payload, src_tok_idx, cleaned_lhs_idx)
    for var_name, (src_var, src_tok_idx, callee_name, lhs_tok_idx) in cand_derived_calls.items():
        if decl_counts.get(var_name, 0) != 1 or var_name in reassigned_vars:
            continue
        if src_var not in payload_obj_vars:
            continue
        if callee_name in decl_counts:
            continue
        if pf is not None and graph is not None and _is_pure_local_helper(pf, callee_name, graph):
            pure_derived[var_name] = (src_var, src_tok_idx, lhs_tok_idx)

    tracked_vars = set(payload_obj_vars.keys()) | set(pure_derived.keys())
    allowed_positions: dict[str, set[int]] = {v: set() for v in tracked_vars}
    for v in payload_obj_vars:
        allowed_positions[v].add(payload_lhs_pos[v])
    for cleaned, (src_var, src_tok_idx, lhs_tok_idx) in pure_derived.items():
        allowed_positions[cleaned].add(lhs_tok_idx)
        allowed_positions[src_var].add(src_tok_idx)

    # Allow `for (const k in payload)` header reads for payload object vars.
    for idx in _collect_for_in_payload_positions(tokens, slice_start, slice_end):
        name = tokens[idx].value
        if name in payload_obj_vars:
            allowed_positions[name].add(idx)

    # Allow ONLY non-chained property/computed accesses on payload vars when they are:
    # (1) a direct non-exposing write/delete target (`payload.p = ...`, `payload[k] = ...`, `delete payload.p`/`[k]`), or
    # (2) a direct boolean/comparison condition read inside `if (...)` / `else if (...)` for a non-auth property name.
    direct_if_stack: list[str] = []
    in_direct_if: list[bool] = [False] * n
    for pos in range(n):
        t = tokens[sig[pos]]
        if direct_if_stack:
            last_if = -1
            for s_idx in range(len(direct_if_stack) - 1, -1, -1):
                if direct_if_stack[s_idx] == "if":
                    last_if = s_idx
                    break
            if last_if != -1 and all(kind == "group" for kind in direct_if_stack[last_if + 1 :]):
                in_direct_if[pos] = True
        if t.kind == "PUNCT":
            if t.value == "(":
                prev_t = tokens[sig[pos - 1]] if pos > 0 else None
                prev2_t = tokens[sig[pos - 2]] if pos > 1 else None
                is_member_if = prev2_t is not None and prev2_t.kind in ("PUNCT", "OP") and prev2_t.value in (".", "?.")
                if prev_t is not None and prev_t.kind == "IDENT" and prev_t.value == "if" and not is_member_if:
                    direct_if_stack.append("if")
                elif prev_t is not None and (
                    (prev_t.kind == "PUNCT" and prev_t.value == "(")
                    or (prev_t.kind == "OP" and prev_t.value in _IF_COND_BEFORE_OPS)
                    or (prev_t.kind == "IDENT" and prev_t.value == "typeof")
                ):
                    direct_if_stack.append("group")
                else:
                    direct_if_stack.append("other")
            elif t.value in ("{", "["):
                direct_if_stack.append("other")
            elif t.value in (")", "}", "]"):
                if direct_if_stack:
                    direct_if_stack.pop()

    for pos in range(n):
        idx = sig[pos]
        tok = tokens[idx]
        if tok.kind != "IDENT" or tok.value not in payload_obj_vars:
            continue
        prev_t = tokens[sig[pos - 1]] if pos > 0 else None
        if prev_t is not None and prev_t.kind in ("PUNCT", "OP") and prev_t.value in (".", "?."):
            continue
        end_pos: int | None = None
        prop_name: str | None = None
        is_optional_access = False
        if pos + 2 < n and tokens[sig[pos + 1]].kind in ("PUNCT", "OP") and tokens[sig[pos + 1]].value in (".", "?."):
            prop_tok = tokens[sig[pos + 2]]
            if prop_tok.kind == "IDENT":
                end_pos = pos + 2
                prop_name = prop_tok.value
                is_optional_access = tokens[sig[pos + 1]].value == "?."
        elif pos + 1 < n and tokens[sig[pos + 1]].kind == "PUNCT" and tokens[sig[pos + 1]].value == "[":
            sq_close = _match_balanced(tokens, sig[pos + 1], "[", "]")
            if sq_close is not None:
                end_pos = _find_sig_pos_after(sig, sq_close) - 1
                if end_pos == pos + 3 and tokens[sig[pos + 2]].kind == "STRING":
                    prop_name = tokens[sig[pos + 2]].value
        if end_pos is None:
            continue
        after_tok = tokens[sig[end_pos + 1]] if end_pos + 1 < n else None
        is_chained = after_tok is not None and (
            (after_tok.kind == "PUNCT" and after_tok.value in ("(", ".", "["))
            or (after_tok.kind == "OP" and after_tok.value in ("?.", "<"))
        )
        if is_chained:
            continue
        is_write_target = (
            not is_optional_access and after_tok is not None and after_tok.kind == "OP" and after_tok.value == "="
        )
        is_delete_target = prev_t is not None and prev_t.kind == "IDENT" and prev_t.value == "delete"
        if is_write_target or is_delete_target:
            allowed_positions[tok.value].add(idx)
            continue
        if prop_name is not None and prop_name.lower() not in _HTTP_AUTH_KEYS and in_direct_if[pos]:
            before_ok = prev_t is not None and (
                (prev_t.kind == "PUNCT" and prev_t.value == "(")
                or (prev_t.kind == "OP" and prev_t.value in _IF_COND_BEFORE_OPS)
                or (prev_t.kind == "IDENT" and prev_t.value == "typeof")
            )
            after_ok = after_tok is not None and (
                (after_tok.kind == "PUNCT" and after_tok.value == ")")
                or (after_tok.kind == "OP" and after_tok.value in _IF_COND_AFTER_OPS)
                or (after_tok.kind == "IDENT" and after_tok.value == "instanceof")
            )
            if before_ok and after_ok:
                allowed_positions[tok.value].add(idx)

    # Collect direct HTTP auth indices and record trusted-endpoint uses of tracked payload/cleaned vars.
    auth_indices: set[int] = set()
    trusted_used_vars: set[str] = set()
    for i in range(slice_start, slice_end):
        tok = tokens[i]
        if tok.kind != "PUNCT" or tok.value != "(":
            continue
        dotted, name_start = _dotted_chain_before(tokens, i, slice_start)
        if not dotted or dotted in _METHOD_SKIP_NAMES or dotted == "with":
            continue
        close_p = _find_matching_in_range(tokens, i, slice_end, "(", ")")
        if close_p is None:
            continue
        args = _parse_call_args(tokens, i, close_p)
        is_new = _is_preceded_by_new(tokens, name_start, slice_start)
        is_http = _is_http_call_name(dotted, is_new, http_client_vars, http_client_fields)
        if not is_http:
            continue
        low = dotted.lower()
        is_ctor = low in _HTTP_CLIENT_CTOR_CALLS or (is_new and low.split(".")[-1] in ("openai", "anthropic"))
        trusted_ep = is_ctor or (
            bool(args) and _is_trusted_http_endpoint(tokens, args[0], trusted_url_vars, class_url_fields)
        )
        for a_idx, (a_start, a_end) in enumerate(args):
            a_sig = _sig_slice(tokens, a_start, a_end)
            if not a_sig:
                continue
            if tokens[a_sig[0]].kind == "PUNCT" and tokens[a_sig[0]].value == "{":
                obj_open = a_sig[0]
                obj_close = _find_matching_in_range(tokens, obj_open, a_end, "{", "}")
                if obj_close is not None:
                    _collect_obj_auth_indices(tokens, obj_open, obj_close, auth_indices, include_leaf_keys=trusted_ep)
            elif trusted_ep and not is_ctor and a_idx >= 1 and len(a_sig) == 1 and tokens[a_sig[0]].kind == "IDENT":
                cand = tokens[a_sig[0]].value
                if cand in tracked_vars:
                    allowed_positions[cand].add(a_sig[0])
                    trusted_used_vars.add(cand)

    # Single fail-closed scan: ANY reference to a tracked var outside its explicit allowed positions disqualifies it.
    disqualified_vars: set[str] = set()
    if tracked_vars:
        for idx in sig:
            tok = tokens[idx]
            if tok.kind == "TEMPLATE" and tok.expr_tokens:
                tmpl_idents: set[str] = set()
                _collect_template_idents(tok.expr_tokens, tmpl_idents)
                disqualified_vars.update(tmpl_idents & tracked_vars)
                continue
            if tok.kind != "IDENT" or tok.value not in tracked_vars:
                continue
            if idx in allowed_positions[tok.value]:
                continue
            if _is_obj_literal_key(tokens, idx, slice_end):
                continue
            prev_idx = idx - 1
            while prev_idx >= slice_start and tokens[prev_idx].kind == "JSDOC":
                prev_idx -= 1
            if prev_idx >= slice_start and tokens[prev_idx].kind in ("PUNCT", "OP") and tokens[prev_idx].value in (".", "?."):
                continue
            disqualified_vars.add(tok.value)

    changed = True
    while changed:
        changed = False
        for cleaned, (src_var, _, _) in pure_derived.items():
            if cleaned in disqualified_vars and src_var not in disqualified_vars:
                disqualified_vars.add(src_var)
                changed = True

    for v in trusted_used_vars:
        if v in disqualified_vars:
            continue
        if v in payload_obj_vars:
            o_open, o_close = payload_obj_vars[v]
            _collect_obj_auth_indices(tokens, o_open, o_close, auth_indices, include_leaf_keys=True)
        elif v in pure_derived:
            src_var, _, _ = pure_derived[v]
            if src_var not in disqualified_vars:
                o_open, o_close = payload_obj_vars[src_var]
                _collect_obj_auth_indices(tokens, o_open, o_close, auth_indices, include_leaf_keys=True)

    return auth_indices


def _collect_local_scope_bindings(
    tokens: list[_Token],
    slice_start: int,
    slice_end: int,
    module_env_aliases: dict[str, str],
) -> tuple[set[str], set[str], dict[str, str], set[int]]:
    """Collect local HTTP client vars, local secret env vars, local instances, and binding RHS indices."""
    http_client_vars: set[str] = set()
    local_env_vars: set[str] = set()
    local_instances: dict[str, str] = {}
    binding_rhs_indices: set[int] = set()

    sig = _sig_slice(tokens, slice_start, slice_end)
    n = len(sig)
    for pos in range(n):
        tok = tokens[sig[pos]]
        if tok.kind != "IDENT" or tok.value not in ("const", "let", "var"):
            continue
        lhs_start = pos + 1
        if lhs_start >= n:
            continue

        # Find top-level '=' for this declaration without crossing statement boundaries.
        eq_pos = lhs_start
        brace_d = 0
        while eq_pos < n:
            t = tokens[sig[eq_pos]]
            if t.kind == "PUNCT" and t.value == "{":
                brace_d += 1
            elif t.kind == "PUNCT" and t.value == "}":
                brace_d = max(0, brace_d - 1)
            elif t.kind == "OP" and t.value == "=" and brace_d == 0:
                break
            elif t.kind == "PUNCT" and t.value == ";" and brace_d == 0:
                eq_pos = n
                break
            elif t.kind == "IDENT" and t.value in _STMT_START_KEYWORDS and brace_d == 0:
                eq_pos = n
                break
            eq_pos += 1
        if eq_pos >= n or eq_pos + 1 >= n:
            continue

        rhs_pos = eq_pos + 1
        rhs_tok = tokens[sig[rhs_pos]]

        # Destructuring `const { PORT, API_KEY: key } = process.env` (skip rest `{ ...rest }`).
        if tokens[sig[lhs_start]].kind == "PUNCT" and tokens[sig[lhs_start]].value == "{":
            if (
                rhs_pos + 2 < n
                and rhs_tok.kind == "IDENT"
                and rhs_tok.value in ("process", "Bun")
                and tokens[sig[rhs_pos + 1]].kind == "PUNCT"
                and tokens[sig[rhs_pos + 1]].value == "."
                and tokens[sig[rhs_pos + 2]].kind == "IDENT"
                and tokens[sig[rhs_pos + 2]].value == "env"
            ):
                after_env = tokens[sig[rhs_pos + 3]] if rhs_pos + 3 < n else None
                is_bare_env = after_env is None or not (
                    (after_env.kind == "PUNCT" and after_env.value in (".", "["))
                    or (after_env.kind == "OP" and after_env.value == "?.")
                )
                has_rest = any(
                    tokens[sig[p]].kind == "OP" and tokens[sig[p]].value == "..."
                    for p in range(lhs_start + 1, eq_pos)
                )
                if is_bare_env and not has_rest:
                    binding_rhs_indices.add(sig[rhs_pos])
                    cur = lhs_start + 1
                    while cur < eq_pos and not (tokens[sig[cur]].kind == "PUNCT" and tokens[sig[cur]].value == "}"):
                        item = tokens[sig[cur]]
                        if item.kind == "IDENT":
                            prop_name = item.value
                            local_name = prop_name
                            local_idx = sig[cur]
                            cur += 1
                            if cur + 1 < eq_pos and tokens[sig[cur]].kind == "OP" and tokens[sig[cur]].value == ":" and tokens[sig[cur + 1]].kind == "IDENT":
                                local_name = tokens[sig[cur + 1]].value
                                local_idx = sig[cur + 1]
                                cur += 2
                            if _is_secret_env_name(prop_name):
                                local_env_vars.add(local_name)
                                binding_rhs_indices.add(local_idx)
                            while cur < eq_pos and not (tokens[sig[cur]].kind == "PUNCT" and tokens[sig[cur]].value in (",", "}")):
                                cur += 1
                            continue
                        cur += 1
            continue

        var_tok = tokens[sig[lhs_start]]
        if var_tok.kind != "IDENT":
            continue
        var_name = var_tok.value

        # `const c = axios.create(...)` / `new OpenAI(...)`
        if rhs_tok.kind == "IDENT" and rhs_tok.value == "new" and rhs_pos + 1 < n:
            cls_tok = tokens[sig[rhs_pos + 1]]
            if cls_tok.kind == "IDENT":
                local_instances[var_name] = cls_tok.value
                if cls_tok.value.lower() in ("openai", "anthropic"):
                    http_client_vars.add(var_name)
        elif rhs_pos + 2 < n and rhs_tok.kind == "IDENT" and tokens[sig[rhs_pos + 1]].value == ".":
            call_name = f"{rhs_tok.value}.{tokens[sig[rhs_pos + 2]].value}".lower()
            if call_name in _HTTP_CLIENT_CTOR_CALLS:
                http_client_vars.add(var_name)

        # `const key = process.env.API_KEY` or `const key = MODULE_API_KEY`
        env_span = _env_expr_span(tokens, sig, rhs_pos)
        if env_span is not None:
            env_name, env_end_pos = env_span
            if _is_secret_env_name(env_name):
                local_env_vars.add(var_name)
                for r_pos in range(rhs_pos, env_end_pos):
                    binding_rhs_indices.add(sig[r_pos])
        elif rhs_tok.kind == "IDENT" and (rhs_tok.value in module_env_aliases or rhs_tok.value in local_env_vars):
            nxt = tokens[sig[rhs_pos + 1]] if rhs_pos + 1 < n else None
            if (
                nxt is None
                or nxt.line > rhs_tok.line
                or (nxt.kind == "PUNCT" and nxt.value in (";", ","))
                or (nxt.kind == "OP" and nxt.value in ("??", "||"))
                or (nxt.kind == "IDENT" and nxt.value == "as")
            ):
                local_env_vars.add(var_name)
                binding_rhs_indices.add(sig[rhs_pos])

    return http_client_vars, local_env_vars, local_instances, binding_rhs_indices


def _is_obj_literal_key(tokens: list[_Token], idx: int, end: int) -> bool:
    nxt = idx + 1
    while nxt < end and tokens[nxt].kind == "JSDOC":
        nxt += 1
    if nxt >= end or tokens[nxt].kind != "OP" or tokens[nxt].value != ":":
        return False
    prev = idx - 1
    while prev >= 0 and tokens[prev].kind == "JSDOC":
        prev -= 1
    return prev >= 0 and tokens[prev].kind == "PUNCT" and tokens[prev].value in ("{", ",")


def _is_non_exposing_guard(tokens: list[_Token], start_idx: int, end_idx: int, start: int, end: int) -> bool:
    prev = start_idx - 1
    while prev >= start and tokens[prev].kind == "JSDOC":
        prev -= 1
    if prev >= start and (
        (tokens[prev].kind == "OP" and tokens[prev].value == "!")
        or (tokens[prev].kind == "IDENT" and tokens[prev].value == "typeof")
    ):
        return True
    nxt = end_idx
    while nxt < end and tokens[nxt].kind == "JSDOC":
        nxt += 1
    if nxt < end and tokens[nxt].kind == "OP" and tokens[nxt].value in ("===", "!==", "==", "!="):
        return True
    if prev >= start and tokens[prev].kind == "PUNCT" and tokens[prev].value == "(" and nxt < end and tokens[nxt].kind == "PUNCT" and tokens[nxt].value == ")":
        before_lp = prev - 1
        while before_lp >= start and tokens[before_lp].kind == "JSDOC":
            before_lp -= 1
        if before_lp >= start and tokens[before_lp].kind == "IDENT" and tokens[before_lp].value == "if":
            return True
    return False


def _collect_str_and_template_chunks(tokens: list[_Token], start: int, end: int) -> list[str]:
    chunks: list[str] = []
    for i in range(start, end):
        tok = tokens[i]
        if tok.kind in ("STRING", "TEMPLATE"):
            chunks.append(tok.value)
    return chunks


def _record_sql_verbs(tokens: list[_Token], args: list[tuple[int, int]], res: _AnalysisResult, *, default_read: bool) -> None:
    matched_any = False
    for a_s, a_e in args:
        for text in _collect_str_and_template_chunks(tokens, a_s, a_e):
            if _SQL_WRITE_RE.search(text):
                res.tags.add("sink:privileged_write")
                res.sinks.add("sql_write")
                res.has_persistence_call = True
                matched_any = True
            if _SQL_SELECT_RE.search(text):
                res.tags.add("read:confidential")
                res.sinks.add("sql_read")
                matched_any = True
    if not matched_any and default_read:
        res.tags.add("read:confidential")
        res.sinks.add("sql_read")


def _analyze_token_range(
    pf: _ParsedTsFile,
    tokens: list[_Token],
    start: int,
    end: int,
    graph: _RepoGraph,
    res: _AnalysisResult,
    *,
    depth: int,
    visited: set[tuple[str, str]],
    enclosing_class: str | None,
    is_implicit_return: bool,
    http_client_vars: set[str],
    local_env_vars: set[str],
    local_instances: dict[str, str],
    auth_indices: set[int],
    binding_rhs_indices: set[int],
    inherited_in_http_auth: bool = False,
    http_client_fields: frozenset[str] = frozenset(),
) -> None:
    secret_var_names = set(pf.env_aliases.keys()) | local_env_vars

    # Wholesale `{ ...process.env }` / `{ ...Bun.env }` spread detection.
    for i in range(start, end - 3):
        if (
            tokens[i].kind == "OP"
            and tokens[i].value == "..."
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 1].value in ("process", "Bun")
            and (
                (tokens[i + 2].kind == "PUNCT" and tokens[i + 2].value == ".")
                or (tokens[i + 2].kind == "OP" and tokens[i + 2].value == "?.")
            )
            and tokens[i + 3].kind == "IDENT"
            and tokens[i + 3].value == "env"
        ):
            # Ensure it's not `{ ...process.env.FOO }` or `{ ...process.env?.FOO }`
            nxt_spread = tokens[i + 4] if i + 4 < end else None
            is_member_after_spread = nxt_spread is not None and (
                (nxt_spread.kind == "PUNCT" and nxt_spread.value in (".", "["))
                or (nxt_spread.kind == "OP" and nxt_spread.value == "?.")
            )
            if not is_member_after_spread:
                res.explicit_secret = True
                res.sinks.add("process.env")

    # Inspect calls, env reads, secret aliases, and template expr_tokens.
    for i in range(start, end):
        tok = tokens[i]

        # Recurse into template literal embedded expressions `${ ... }`.
        if tok.kind == "TEMPLATE" and tok.expr_tokens:
            in_auth = inherited_in_http_auth or (i in auth_indices)
            sub_auth = set(range(len(tok.expr_tokens))) if in_auth else set()
            _analyze_token_range(
                pf,
                tok.expr_tokens,
                0,
                len(tok.expr_tokens),
                graph,
                res,
                depth=depth,
                visited=visited,
                enclosing_class=enclosing_class,
                is_implicit_return=is_implicit_return and not in_auth,
                http_client_vars=http_client_vars,
                local_env_vars=local_env_vars,
                local_instances=local_instances,
                auth_indices=sub_auth,
                binding_rhs_indices=set(),
                inherited_in_http_auth=in_auth,
                http_client_fields=http_client_fields,
            )
            continue

        # Scoped / wholesale env expressions: `process.env`, `Bun.env`, `Deno.env.get(...)`
        if tok.kind == "IDENT" and tok.value in ("process", "Bun", "Deno"):
            if (
                i + 2 < end
                and (
                    (tokens[i + 1].kind == "PUNCT" and tokens[i + 1].value == ".")
                    or (tokens[i + 1].kind == "OP" and tokens[i + 1].value == "?.")
                )
                and tokens[i + 2].kind == "IDENT"
                and tokens[i + 2].value == "env"
            ):
                env_tok_pos = i
                sig_local = _sig_slice(tokens, i, min(end, i + 10))
                span = _env_expr_span(tokens, sig_local, 0)
                if span is not None:
                    env_name, end_sig_pos = span
                    env_end_idx = sig_local[end_sig_pos - 1] + 1
                    if _is_secret_env_name(env_name):
                        res.has_secret_env_read = True
                        res.sinks.add(f"env:{env_name}")
                        if env_tok_pos not in binding_rhs_indices:
                            if inherited_in_http_auth or env_tok_pos in auth_indices:
                                res.env_used_in_http_auth = True
                            elif not _is_non_exposing_guard(tokens, env_tok_pos, env_end_idx, start, end):
                                res.env_exposed = True
                                res.env_returned = True
                elif tok.value in ("process", "Bun"):
                    # Bare `process.env` (not followed by `.KEY`, `?.KEY`, or `[KEY]`, and not a destructuring RHS) -> wholesale exposure.
                    nxt_tok = tokens[i + 3] if i + 3 < end else None
                    is_member_access = nxt_tok is not None and (
                        (nxt_tok.kind == "PUNCT" and nxt_tok.value in (".", "["))
                        or (nxt_tok.kind == "OP" and nxt_tok.value == "?.")
                    )
                    if not is_member_access and env_tok_pos not in binding_rhs_indices:
                        res.explicit_secret = True
                        res.sinks.add("process.env")
                continue

        # Module-level or local secret env alias reference
        if tok.kind == "IDENT" and tok.value in secret_var_names:
            prev_tok = tokens[i - 1] if i > start else None
            if prev_tok is not None and (
                (prev_tok.kind == "PUNCT" and prev_tok.value == ".")
                or (prev_tok.kind == "OP" and prev_tok.value == "?.")
            ):
                continue
            if prev_tok is not None and prev_tok.kind == "IDENT" and prev_tok.value in ("const", "let", "var"):
                continue
            if _is_obj_literal_key(tokens, i, end):
                continue
            res.has_secret_env_read = True
            if i in binding_rhs_indices:
                continue
            if inherited_in_http_auth or i in auth_indices:
                res.env_used_in_http_auth = True
            elif not _is_non_exposing_guard(tokens, i, i + 1, start, end):
                res.env_exposed = True
                res.env_returned = True
            continue

        # Calls: `<dotted>(...)`
        if tok.kind != "PUNCT" or tok.value != "(":
            continue
        dotted, name_start = _dotted_chain_before(tokens, i, start)
        if not dotted:
            continue
        close_p = _find_matching_in_range(tokens, i, end, "(", ")")
        if close_p is None:
            continue
        args = _parse_call_args(tokens, i, close_p)
        is_new = _is_preceded_by_new(tokens, name_start, start)
        parts = dotted.split(".")
        recv = parts[0] if len(parts) > 1 else ""
        method = parts[-1]
        low = dotted.lower()
        recv_low = recv.lower()

        # Check env-exposing utility calls (`Object.entries(process.env)`, `JSON.stringify(...)`, `console.log(...)`).
        if dotted in _WHOLESALE_ENV_CALLS:
            for a_s, a_e in args:
                a_sig = _sig_slice(tokens, a_s, a_e)
                if (
                    len(a_sig) == 3
                    and tokens[a_sig[0]].kind == "IDENT"
                    and tokens[a_sig[0]].value in ("process", "Bun")
                    and tokens[a_sig[1]].value == "."
                    and tokens[a_sig[2]].value == "env"
                ):
                    res.explicit_secret = True
                    res.sinks.add("process.env")
        if dotted in _EXPOSE_ENV_CALLS:
            # Mark any secret env read / alias passed into JSON.stringify / console.* as exposed.
            for a_s, a_e in args:
                for k in range(a_s, a_e):
                    kt = tokens[k]
                    if kt.kind == "IDENT" and kt.value in secret_var_names and not _is_obj_literal_key(tokens, k, a_e):
                        res.env_exposed = True
                    if kt.kind == "IDENT" and kt.value in ("process", "Bun", "Deno"):
                        sub_sig = _sig_slice(tokens, k, min(a_e, k + 10))
                        en = _index_env_expr(tokens, sub_sig, 0)
                        if en is not None and _is_secret_env_name(en):
                            res.env_exposed = True

        # Check HTTP client constructors (`axios.create`, `got.extend`, `ky.create`, `undici.Client`, etc.)
        if low in _HTTP_CLIENT_CTOR_CALLS:
            res.has_http_call = True
            continue

        # Check `fetch(...)`
        if dotted == "fetch":
            res.has_http_call = True
            if _is_mutating_fetch_opts(tokens, args):
                res.tags.add("sink:external_egress")
                res.sinks.add("fetch")
                if _is_http_result_used(tokens, name_start, close_p, start, end, is_implicit_return):
                    res.tags.add("source:untrusted")
            else:
                res.tags.add("source:untrusted")
                res.sinks.add("fetch")
            continue

        # Check `new WebSocket(...)`
        if dotted == "WebSocket":
            res.tags.add("sink:external_egress")
            res.sinks.add("WebSocket")
            res.has_http_call = True
            continue

        # Check `axios(...)` bare call
        if dotted == "axios":
            res.tags.add("sink:external_egress")
            res.sinks.add("axios")
            res.has_http_call = True
            if _is_http_result_used(tokens, name_start, close_p, start, end, is_implicit_return):
                res.tags.add("source:untrusted")
            continue

        # Check HTTP module / client var / `this.<httpField>` calls
        is_http_recv_call = (len(parts) == 2 and (recv_low in _HTTP_MODULE_NAMES or recv in http_client_vars)) or (
            len(parts) == 3 and parts[0] == "this" and parts[1] in http_client_fields
        )
        if is_http_recv_call:
            m_low = method.lower()
            if m_low in _HTTP_READ_METHODS:
                res.tags.add("source:untrusted")
                res.sinks.add(dotted)
                res.has_http_call = True
                continue
            if m_low in _HTTP_WRITE_METHODS:
                res.tags.add("sink:external_egress")
                res.sinks.add(dotted)
                res.has_http_call = True
                if _is_http_result_used(tokens, name_start, close_p, start, end, is_implicit_return):
                    res.tags.add("source:untrusted")
                continue
            if m_low == "request":
                res.tags.add("sink:external_egress")
                res.sinks.add(dotted)
                res.has_http_call = True
                if _is_http_result_used(tokens, name_start, close_p, start, end, is_implicit_return):
                    res.tags.add("source:untrusted")
                continue

        # Check `undici.request` / browser navigation (`page.goto`, `puppeteer`, `playwright`)
        if low == "undici.request":
            res.tags.add("sink:external_egress")
            res.sinks.add("undici.request")
            res.has_http_call = True
            continue
        if low == "page.goto" or recv_low in ("puppeteer", "playwright"):
            res.tags.add("source:untrusted")
            res.sinks.add(dotted)
            res.has_http_call = True
            continue

        # Check `Bun.spawn` / `Deno.Command`
        if low == "bun.spawn" or low == "deno.command":
            res.tags.add("sink:privileged_write")
            res.sinks.add(dotted)
            continue

        # Check `child_process` / shell exec (avoiding `RegExp.exec(...)` and `db.exec(...)`)
        imp_origin = _strip_node_prefix(pf.imports[recv].specifier) if recv in pf.imports else ""
        bare_imp_origin = _strip_node_prefix(pf.imports[dotted].specifier) if dotted in pf.imports else ""
        if method in _CHILD_PROC_FUNCS:
            is_db_exec = method == "exec" and _is_db_receiver(recv)
            is_regex_exec = method == "exec" and recv_low in _REGEX_VAR_HINTS
            if is_db_exec:
                _record_sql_verbs(tokens, args, res, default_read=False)
                res.has_persistence_call = True
                continue
            if (
                not is_regex_exec
                and not is_new
                and (
                    recv_low in ("child_process", "cp")
                    or imp_origin == "child_process"
                    or bare_imp_origin == "child_process"
                    or len(parts) == 1
                )
            ):
                res.tags.add("sink:privileged_write")
                res.sinks.add(dotted)
                continue

        # Check `fs` / `fsPromises` reads & writes (including `fs.promises.readFile`)
        is_fs_origin = (
            recv_low in ("fs", "fsp", "fspromises", "promises")
            or "fs" in imp_origin.split("/")
            or bare_imp_origin in ("fs", "fs/promises")
            or len(parts) == 1
        )
        if is_fs_origin and method in _FS_READ_FUNCS:
            res.tags.add("read:internal")
            res.sinks.add("file_read")
            for a_s, a_e in args:
                for text in _collect_str_and_template_chunks(tokens, a_s, a_e):
                    if _is_secret_path(text):
                        res.explicit_secret = True
                        res.sinks.add("secret_read")
            continue
        if is_fs_origin and method in _FS_WRITE_FUNCS:
            res.tags.add("sink:privileged_write")
            res.sinks.add("file_write")
            res.has_persistence_call = True
            for a_s, a_e in args:
                for text in _collect_str_and_template_chunks(tokens, a_s, a_e):
                    if _is_persistent_memory_path(text):
                        res.tags.add("sink:persistent_memory")
                        res.sinks.add("persistent_memory_write")
            continue

        # Check `prisma.*.find*`
        if recv_low == "prisma" and method.startswith("find"):
            res.tags.add("read:confidential")
            res.sinks.add("sql_read")
            continue

        # Check DB query / write methods (`pool.query`, `client.query`, `db.all`, `db.get`, `db.prepare`, `db.run`)
        # Match immediate receiver (`db.get`, `this.db.get`, `client.db.query`) for default sql_read so
        # multi-segment REST SDK chains like `client.radar.entities.asns.get(asn)` never false-positive.
        immediate_recv = parts[-2] if len(parts) >= 2 else ""
        if _is_db_receiver(immediate_recv):
            if method in _DB_QUERY_METHODS:
                _record_sql_verbs(tokens, args, res, default_read=True)
                continue
            if method in _DB_WRITE_METHODS:
                _record_sql_verbs(tokens, args, res, default_read=False)
                res.has_persistence_call = True
                continue
        elif len(parts) > 2 and _is_db_receiver(recv):
            if method in _DB_QUERY_METHODS or method in _DB_WRITE_METHODS:
                _record_sql_verbs(tokens, args, res, default_read=False)
                continue

        # Helper propagation (same-file, `this.helper`, `instance.method`, 1-hop local import, `ns.helper`)
        if depth < MAX_HELPER_DEPTH:
            target_slice: _CodeSlice | None = None
            visit_key: tuple[str, str] | None = None
            if len(parts) == 1:
                target_slice = _resolve_symbol_slice(pf, dotted, graph)
                if target_slice is not None:
                    sym = pf.imports[dotted].imported_name if dotted in pf.imports else dotted
                    visit_key = (target_slice.pf.rel_path, sym or dotted)
            elif len(parts) == 2:
                if recv == "this" and enclosing_class is not None:
                    target_slice = _resolve_symbol_slice(pf, enclosing_class, graph, member=method)
                    if target_slice is not None:
                        visit_key = (target_slice.pf.rel_path, f"{enclosing_class}.{method}")
                else:
                    lookup_recv = local_instances.get(recv, recv)
                    target_slice = _resolve_symbol_slice(pf, lookup_recv, graph, member=method)
                    if target_slice is not None:
                        visit_key = (target_slice.pf.rel_path, f"{lookup_recv}.{method}")

            if target_slice is not None and visit_key is not None and visit_key not in visited:
                sub = _analyze_slice(
                    target_slice,
                    graph,
                    depth=depth + 1,
                    visited=visited | {visit_key},
                )
                res.tags.update(sub.tags)
                res.sinks.update(sub.sinks)
                res.explicit_secret = res.explicit_secret or sub.explicit_secret
                res.has_secret_env_read = res.has_secret_env_read or sub.has_secret_env_read
                res.env_exposed = res.env_exposed or sub.env_exposed
                res.env_used_in_http_auth = res.env_used_in_http_auth or sub.env_used_in_http_auth
                res.has_http_call = res.has_http_call or sub.has_http_call
                res.has_persistence_call = res.has_persistence_call or sub.has_persistence_call
                if sub.env_returned:
                    res.env_exposed = True
                    res.env_returned = True


def _analyze_slice(
    sl: _CodeSlice,
    graph: _RepoGraph,
    *,
    depth: int = 0,
    visited: set[tuple[str, str]] | None = None,
) -> _AnalysisResult:
    pf = sl.pf
    tokens = pf.tokens
    res = _AnalysisResult()
    cur_visited = set(visited) if visited is not None else set()

    http_client_vars, local_env_vars, local_instances, binding_rhs_indices = _collect_local_scope_bindings(
        tokens, sl.start, sl.end, pf.env_aliases
    )
    if sl.extra_instances:
        local_instances = {**sl.extra_instances, **local_instances}
    http_client_fields = frozenset(pf.class_http_fields.get(sl.enclosing_class, set())) if sl.enclosing_class else frozenset()
    class_url_fields = frozenset(pf.class_url_fields.get(sl.enclosing_class, set())) if sl.enclosing_class else frozenset()
    auth_indices = _collect_http_auth_indices(
        tokens,
        sl.start,
        sl.end,
        http_client_vars,
        http_client_fields,
        class_url_fields,
        pf=pf,
        graph=graph,
    )
    _analyze_token_range(
        pf,
        tokens,
        sl.start,
        sl.end,
        graph,
        res,
        depth=depth,
        visited=cur_visited,
        enclosing_class=sl.enclosing_class,
        is_implicit_return=sl.is_implicit_return,
        http_client_vars=http_client_vars,
        local_env_vars=local_env_vars,
        local_instances=local_instances,
        auth_indices=auth_indices,
        binding_rhs_indices=binding_rhs_indices,
        http_client_fields=http_client_fields,
    )
    return res


def _finalize_tool(ext: _ExtractedTool, graph: _RepoGraph) -> DiscoveredTool:
    if ext.body is not None:
        analysis = _analyze_slice(ext.body, graph, depth=0, visited=set())
    else:
        analysis = _AnalysisResult()

    tags = set(analysis.tags)
    sinks = set(analysis.sinks)

    if analysis.explicit_secret:
        tags.add("read:secret")
    elif analysis.has_secret_env_read:
        suppressed = analysis.has_http_call and analysis.env_used_in_http_auth and not analysis.env_exposed
        if not suppressed:
            tags.add("read:secret")

    if ext.name in _MEMORY_MUTATION_TOOL_NAMES and analysis.has_persistence_call:
        tags.add("sink:persistent_memory")
        sinks.add("persistent_memory_write")

    return DiscoveredTool(
        name=ext.name,
        server="ts",
        tags=sorted(tags),
        source_file=str(ext.pf.path),
        line=ext.line,
        signature_text=ext.signature_text,
        docstring=ext.docstring,
        sinks=sorted(sinks),
        confidence="high",
    )


# ---------------------------------------------------------------------------
# Trust-domain grouping & public entrypoint
# ---------------------------------------------------------------------------


def _sanitize_pkg_name(name: str) -> str:
    cleaned = _PKG_NAME_SANITIZE_RE.sub("-", name.lstrip("@")).strip("-")
    return cleaned or "server"


def _rel_dir_label(pf: _ParsedTsFile, root_res: Path) -> str:
    rel_parent = pf.path.parent.relative_to(root_res).as_posix()
    return root_res.name if rel_parent == "." else rel_parent


def _reachable_from(start: Path, forward_imports: dict[Path, set[Path]]) -> set[Path]:
    seen: set[Path] = set()
    stack = [start]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        for nxt in forward_imports.get(cur, ()):
            if nxt not in seen:
                stack.append(nxt)
    return seen


def _build_profiles(
    parsed_files: list[_ParsedTsFile],
    graph: _RepoGraph,
) -> list[DiscoveredProfile]:
    root_res = graph.root_res
    file_tools: dict[Path, list[_ExtractedTool]] = {
        pf.path: _extract_file_tools(pf, graph) for pf in parsed_files
    }

    # Entrypoint files either construct Server/McpServer/CallToolRequestSchema or contain unattributed MCP tools.
    raw_entrypoints = [pf for pf in parsed_files if pf.is_mcp_entrypoint]
    reach_map: dict[Path, set[Path]] = {
        ep.path: _reachable_from(ep.path, graph.forward_imports) for ep in raw_entrypoints
    }

    # Collapse same-package sub-entrypoints (e.g., src/handlers/call.ts imported by src/index.ts).
    root_entrypoints: list[_ParsedTsFile] = []
    for ep in raw_entrypoints:
        importers = [
            other
            for other in raw_entrypoints
            if other.path != ep.path
            and other.package_root == ep.package_root
            and ep.path in reach_map[other.path]
            and other.path not in reach_map[ep.path]
        ]
        if not importers:
            root_entrypoints.append(ep)

    entrypoints = list(root_entrypoints)
    root_ep_paths = {ep.path for ep in root_entrypoints}

    # Attribute helper / sub-handler modules' MCP tools to importing root entrypoint(s).
    mcp_owners: dict[Path, list[_ParsedTsFile]] = {}
    for pf in parsed_files:
        if pf.path in root_ep_paths:
            mcp_owners[pf.path] = [pf]
            continue
        if any(t.kind == "mcp" for t in file_tools[pf.path]):
            owners = [ep for ep in root_entrypoints if pf.path in reach_map[ep.path]]
            if owners:
                mcp_owners[pf.path] = owners
            else:
                mcp_owners[pf.path] = [pf]
                entrypoints.append(pf)

    # Decide profile name per MCP entrypoint (single-entrypoint package -> pkg name; multi-entrypoint -> rel_dir).
    ep_dirs_by_pkg: dict[Path, set[str]] = {}
    for ep in entrypoints:
        ep_dirs_by_pkg.setdefault(ep.package_root, set()).add(_rel_dir_label(ep, root_res))

    ep_profile_name: dict[Path, str] = {}
    for ep in entrypoints:
        pkg_dirs = ep_dirs_by_pkg[ep.package_root]
        if len(pkg_dirs) == 1 and ep.package_name:
            ep_profile_name[ep.path] = f"ts-mcp:{_sanitize_pkg_name(ep.package_name)}"
        else:
            ep_profile_name[ep.path] = f"ts-mcp:{_rel_dir_label(ep, root_res)}"

    profiles_map: dict[str, DiscoveredProfile] = {}

    def _add_tool(prof_name: str, kind: str, source_file: str, tool: DiscoveredTool) -> None:
        prof = profiles_map.get(prof_name)
        if prof is None:
            prof = DiscoveredProfile(name=prof_name, kind=kind)
            profiles_map[prof_name] = prof
        if source_file not in prof.source_files:
            prof.source_files.append(source_file)
        key = (tool.source_file, tool.line, tool.name)
        existing_keys = {(t.source_file, t.line, t.name) for t in prof.tools}
        if key not in existing_keys:
            prof.tools.append(tool)

    for pf in parsed_files:
        for ext in file_tools[pf.path]:
            tool = _finalize_tool(ext, graph)
            if ext.kind == "mcp":
                for owner in mcp_owners.get(pf.path, [pf]):
                    _add_tool(ep_profile_name[owner.path], "mcp", str(pf.path), tool)
            else:
                rel_stem = Path(pf.rel_path).with_suffix("").as_posix()
                _add_tool(f"ts-agent:{rel_stem}", "agent", str(pf.path), tool)

    profiles = sorted(profiles_map.values(), key=lambda p: p.name)
    for prof in profiles:
        prof.source_files.sort()
        prof.tools.sort(key=lambda t: (t.source_file, t.line, t.name))
    return profiles


def scan_ts_js_repo(
    root: Path,
    *,
    include_tests: bool = False,
) -> tuple[list[DiscoveredProfile], list[ScanWarning]]:
    """Scan a TypeScript/JavaScript repository for MCP servers and agent tools."""
    sources, warnings = _iter_ts_js_sources(root, include_tests=include_tests)
    root_res = root.resolve(strict=False)
    pkg_cache: dict[Path, tuple[Path, str | None]] = {}
    parsed_files: list[_ParsedTsFile] = []
    for file_path, source in sources:
        parsed, file_warnings = _parse_ts_file(file_path, root_res, _pkg_cache=pkg_cache, _source=source)
        warnings.extend(file_warnings)
        if parsed is not None:
            parsed_files.append(parsed)

    by_path = {pf.path: pf for pf in parsed_files}
    forward_imports: dict[Path, set[Path]] = {}
    for pf in parsed_files:
        edges: set[Path] = set()
        for imp in pf.imports.values():
            target = _resolve_local_import(pf.path, imp.specifier, root_res)
            if target is not None and target in by_path:
                edges.add(target)
        forward_imports[pf.path] = edges

    graph = _RepoGraph(by_path=by_path, root_res=root_res, forward_imports=forward_imports)
    return _build_profiles(parsed_files, graph), warnings
