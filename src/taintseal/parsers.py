"""Pure-stdlib lexical Shell/LOLBin analyzer and single-pass SQL lexical state machine."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from taintseal.models import CapabilityTag

_MAX_WRAPPER_DEPTH = 3
_MAX_PATH_CANDIDATE_LEN = 1024

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_IFS_BRACE_RE = re.compile(r"^[#!]?IFS(?:$|[^A-Za-z0-9_])")
_PYTHON_BIN_RE = re.compile(r"^python(?:[0-9]+(?:\.[0-9]+)*)?$")
_URL_PREFIX_RE = re.compile(r"^(?:https?|wss?|ftp)://", re.IGNORECASE)

_EGRESS_BINARIES = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "scp",
        "rsync",
        "ssh",
        "sftp",
        "ftp",
        "telnet",
        "dig",
        "nslookup",
        "host",
        "gh",
        "aws",
        "gsutil",
        "az",
    }
)
_SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "ash", "ksh"})
_PIPE_EXEC_BINARIES = _SHELL_BINARIES | frozenset({"eval", "node", "nodejs", "perl", "ruby", "php"})
_WRAPPER_BINARIES = frozenset({"env", "command", "nohup", "timeout", "nice", "sudo", "xargs"}) | _SHELL_BINARIES

_PYTHON_EGRESS_KEYWORDS = (
    "urllib",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "websocket",
    "xmlrpc",
)
_PYTHON_SECRET_KEYWORDS = (".env", ".ssh", ".aws/credentials", "id_rsa", "id_ed25519")
_NODE_EGRESS_KEYWORDS = ("fetch", "http", "https", "net", "dgram", "tls", "dns", "axios", "undici")
_PERL_EGRESS_KEYWORDS = ("socket", "http", "lwp", "net::")
_RUBY_EGRESS_KEYWORDS = ("net/http", "socket", "open-uri", "httparty", "faraday")
_PHP_EGRESS_KEYWORDS = ("curl_", "file_get_contents", "fsockopen", "stream_socket")
_GIT_EGRESS_CONFIG_KEYS = ("core.sshcommand", "alias.", "credential.", "http.proxy", "https.proxy", "url.")
_GIT_REMOTE_MUTATIONS = frozenset({"add", "set-url", "remove", "rm", "rename", "set-head", "set-branches"})
_FILE_READ_SQL_FUNCS = frozenset({"LOAD_FILE", "PG_READ_FILE", "PG_READ_BINARY_FILE", "LO_IMPORT"})


@dataclass
class ShellSegment:
    """Single parsed command segment with normalized, wrapper-stripped binary metadata."""

    raw: str
    tokens: list[str]
    normalized_command: str
    binary: str
    args: list[str]


@dataclass
class ShellAnalysis:
    """Lexical analysis result for a shell command string."""

    segments: list[ShellSegment] = field(default_factory=list)
    normalized_segments: list[str] = field(default_factory=list)
    has_chaining: bool = False
    has_redirection: bool = False
    has_substitution: bool = False
    has_expansion: bool = False
    opaque_dynamic: bool = False
    inferred_tags: set[CapabilityTag] = field(default_factory=set)
    path_candidates: list[str] = field(default_factory=list)


@dataclass
class SqlAnalysis:
    """Single-pass lexical state machine result for a SQL string."""

    verbs: list[str] = field(default_factory=list)
    has_copy_to_program: bool = False
    has_into_outfile: bool = False
    has_file_read_func: bool = False
    has_attach_db: bool = False
    malformed: bool = False
    inferred_tags: set[CapabilityTag] = field(default_factory=set)


@dataclass
class _RawToken:
    value: str
    has_unquoted_var: bool = False
    is_redir_target: bool = False
    is_herestr: bool = False


@dataclass
class _RawSegment:
    raw: str
    tokens: list[_RawToken]
    pipe_group: int
    has_file_stdin_redir: bool = False


@dataclass
class _ScanState:
    has_chaining: bool = False
    has_redirection: bool = False
    has_substitution: bool = False
    has_expansion: bool = False
    opaque_dynamic: bool = False
    substitutions: list[str] = field(default_factory=list)


def _bin_name(token: str) -> str:
    if not token:
        return ""
    return PurePosixPath(token).name.lower()


def _find_matching_paren(cmd: str, start: int) -> int:
    """Given index right after '$(', return index of closing ')' or -1 if unclosed."""
    n = len(cmd)
    i = start
    depth = 1
    in_single = False
    in_double = False
    while i < n:
        ch = cmd[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            elif ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                depth += 1
                i += 2
                continue
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            depth += 1
            i += 2
            continue
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _find_matching_backtick(cmd: str, start: int) -> int:
    """Given index right after '`', return index of closing '`' or -1 if unclosed."""
    n = len(cmd)
    i = start
    while i < n:
        ch = cmd[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "`":
            return i
        i += 1
    return -1


def _find_matching_brace(cmd: str, start: int) -> int:
    """Given index right after '${', return index of closing '}' or -1 if unclosed."""
    n = len(cmd)
    i = start
    depth = 1
    in_single = False
    in_double = False
    while i < n:
        ch = cmd[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _match_redir_operator(cmd: str, i: int) -> tuple[str, str] | None:
    """Return (operator, kind) at index i outside quotes, or None.

    kind is one of: 'file', 'herestr', 'heredoc', 'dup'.
    """
    if cmd.startswith("&>>", i):
        return "&>>", "file"
    if cmd.startswith("<<<", i):
        return "<<<", "herestr"
    if cmd.startswith("<<-", i):
        return "<<-", "heredoc"
    if cmd.startswith("<<", i):
        return "<<", "heredoc"
    if cmd.startswith("&>", i):
        return "&>", "file"
    if cmd.startswith(">|", i) or cmd.startswith("<>", i) or cmd.startswith(">>", i):
        return cmd[i : i + 2], "file"
    if cmd.startswith(">&", i) or cmd.startswith("<&", i):
        return cmd[i : i + 2], "dup"
    if cmd[i] in (">", "<"):
        return cmd[i], "file"
    return None


def _is_var_start_char(ch: str) -> bool:
    return ch.isalpha() or ch.isdigit() or ch in "_@*#?-$!"


def _find_matching_ansi_c_quote(cmd: str, start: int) -> int:
    """Given index right after "$'", return index of closing unescaped "'" or -1 if unclosed."""
    n = len(cmd)
    i = start
    while i < n:
        ch = cmd[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            return i
        i += 1
    return -1


def _scan_shell_segments(cmd: str, scan: _ScanState) -> list[_RawSegment]:
    """Single-pass POSIX-aware lexer splitting segments and stripping inline quotes/escapes."""
    segments: list[_RawSegment] = []
    tokens: list[_RawToken] = []
    buf: list[str] = []
    token_started = False
    tok_has_unquoted_var = False
    next_tok_mode: str | None = None  # None | 'file' | 'herestr' | 'skip'
    seg_has_file_stdin_redir = False
    seg_start = 0
    pipe_group = 0

    in_single = False
    in_double = False
    n = len(cmd)
    i = 0

    def _flush_token() -> None:
        nonlocal token_started, tok_has_unquoted_var, next_tok_mode
        if not token_started:
            return
        value = "".join(buf)
        buf.clear()
        if next_tok_mode == "file":
            tokens.append(_RawToken(value=value, has_unquoted_var=tok_has_unquoted_var, is_redir_target=True))
        elif next_tok_mode == "herestr":
            tokens.append(_RawToken(value=value, has_unquoted_var=tok_has_unquoted_var, is_herestr=True))
        elif next_tok_mode != "skip":
            tokens.append(_RawToken(value=value, has_unquoted_var=tok_has_unquoted_var))
        next_tok_mode = None
        token_started = False
        tok_has_unquoted_var = False

    def _flush_segment(end_idx: int, *, advance_pipe_group: bool) -> None:
        nonlocal seg_start, pipe_group, next_tok_mode, seg_has_file_stdin_redir
        _flush_token()
        next_tok_mode = None
        raw = cmd[seg_start:end_idx].strip()
        if tokens:
            segments.append(
                _RawSegment(
                    raw=raw,
                    tokens=list(tokens),
                    pipe_group=pipe_group,
                    has_file_stdin_redir=seg_has_file_stdin_redir,
                )
            )
            tokens.clear()
        seg_has_file_stdin_redir = False
        if advance_pipe_group:
            pipe_group += 1

    while i < n:
        ch = cmd[i]

        if in_single:
            if ch == "'":
                in_single = False
            else:
                buf.append(ch)
            i += 1
            continue

        if in_double:
            if ch == "\\":
                if i + 1 >= n:
                    scan.opaque_dynamic = True
                    i += 1
                elif cmd[i + 1] == "\n":
                    i += 2
                elif cmd[i + 1] in ('"', "\\", "$", "`"):
                    buf.append(cmd[i + 1])
                    i += 2
                else:
                    buf.append(ch)
                    buf.append(cmd[i + 1])
                    i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if ch == "$" and i + 1 < n:
                nxt = cmd[i + 1]
                if nxt == "(":
                    tok_has_unquoted_var = True
                    scan.has_substitution = True
                    end = _find_matching_paren(cmd, i + 2)
                    if end == -1:
                        scan.opaque_dynamic = True
                        buf.append(cmd[i:])
                        i = n
                    else:
                        inner = cmd[i + 2 : end]
                        scan.substitutions.append(inner)
                        buf.append(cmd[i : end + 1])
                        i = end + 1
                    continue
                if nxt == "{":
                    tok_has_unquoted_var = True
                    scan.has_expansion = True
                    end = _find_matching_brace(cmd, i + 2)
                    if end == -1:
                        scan.opaque_dynamic = True
                        buf.append(cmd[i:])
                        i = n
                    else:
                        buf.append(cmd[i : end + 1])
                        i = end + 1
                    continue
                if _is_var_start_char(nxt):
                    tok_has_unquoted_var = True
                    scan.has_expansion = True
                    buf.append(ch)
                    i += 1
                    continue
            if ch == "`":
                tok_has_unquoted_var = True
                scan.has_substitution = True
                end = _find_matching_backtick(cmd, i + 1)
                if end == -1:
                    scan.opaque_dynamic = True
                    buf.append(cmd[i:])
                    i = n
                else:
                    inner = cmd[i + 1 : end]
                    scan.substitutions.append(inner)
                    buf.append(cmd[i : end + 1])
                    i = end + 1
                continue
            buf.append(ch)
            i += 1
            continue

        # NORMAL (unquoted) state
        if ch == "\\":
            if i + 1 >= n:
                scan.opaque_dynamic = True
                i += 1
            elif cmd[i + 1] == "\n":
                i += 2
            else:
                token_started = True
                buf.append(cmd[i + 1])
                i += 2
            continue

        if ch == "'":
            token_started = True
            in_single = True
            i += 1
            continue

        if ch == '"':
            token_started = True
            in_double = True
            i += 1
            continue

        if ch in (" ", "\t"):
            _flush_token()
            i += 1
            continue

        # Segment separators / chaining
        if cmd.startswith("&&", i) or cmd.startswith("||", i):
            scan.has_chaining = True
            _flush_segment(i, advance_pipe_group=True)
            i += 2
            seg_start = i
            continue

        if cmd.startswith("|&", i):
            scan.has_chaining = True
            _flush_segment(i, advance_pipe_group=False)
            i += 2
            seg_start = i
            continue

        if ch == "|":
            scan.has_chaining = True
            _flush_segment(i, advance_pipe_group=False)
            i += 1
            seg_start = i
            continue

        if ch in (";", "\n", "\r"):
            scan.has_chaining = True
            _flush_segment(i, advance_pipe_group=True)
            i += 1
            seg_start = i
            continue

        # Redirections (checked BEFORE standalone '&' so '&>', '&>>', '2>&1' are handled properly)
        redir = _match_redir_operator(cmd, i)
        if redir is not None:
            op, kind = redir
            # Process substitution '<(...)' / '>(...)'
            if op in ("<", ">") and i + 1 < n and cmd[i + 1] == "(":
                scan.has_substitution = True
                scan.has_redirection = True
                end = _find_matching_paren(cmd, i + 2)
                if end == -1:
                    scan.opaque_dynamic = True
                    token_started = True
                    buf.append(cmd[i:])
                    i = n
                else:
                    scan.substitutions.append(cmd[i + 2 : end])
                    i = end + 1
                continue
            scan.has_redirection = True
            # Leading numeric fd (e.g., 2>&1, 2>/dev/null) is part of redirection, not a separate arg.
            if token_started and not tok_has_unquoted_var and buf and "".join(buf).isdigit():
                buf.clear()
                token_started = False
            else:
                _flush_token()
            i += len(op)
            if kind == "dup":
                if op == "<&":
                    seg_has_file_stdin_redir = True
                # Consume fd target digits or '-' so '2>&1' does not pollute path_candidates.
                while i < n and cmd[i] in (" ", "\t"):
                    i += 1
                j = i
                while j < n and (cmd[j].isdigit() or cmd[j] == "-"):
                    j += 1
                if j > i:
                    i = j
                    next_tok_mode = None
                else:
                    next_tok_mode = "file"
            elif kind == "file":
                if op in ("<", "<>"):
                    seg_has_file_stdin_redir = True
                next_tok_mode = "file"
            elif kind == "herestr":
                next_tok_mode = "herestr"
            else:
                seg_has_file_stdin_redir = True
                next_tok_mode = "skip"
            continue

        if ch == "&":
            scan.has_chaining = True
            _flush_segment(i, advance_pipe_group=True)
            i += 1
            seg_start = i
            continue

        if ch == "$" and i + 1 < n:
            nxt = cmd[i + 1]
            if nxt == "'":
                token_started = True
                tok_has_unquoted_var = True
                scan.has_expansion = True
                scan.opaque_dynamic = True
                end = _find_matching_ansi_c_quote(cmd, i + 2)
                if end == -1:
                    buf.append(cmd[i:])
                    i = n
                else:
                    buf.append(cmd[i : end + 1])
                    i = end + 1
                continue
            if nxt == "(":
                token_started = True
                tok_has_unquoted_var = True
                scan.has_substitution = True
                end = _find_matching_paren(cmd, i + 2)
                if end == -1:
                    scan.opaque_dynamic = True
                    buf.append(cmd[i:])
                    i = n
                else:
                    inner = cmd[i + 2 : end]
                    scan.substitutions.append(inner)
                    buf.append(cmd[i : end + 1])
                    i = end + 1
                continue
            if nxt == "{":
                token_started = True
                tok_has_unquoted_var = True
                scan.has_expansion = True
                end = _find_matching_brace(cmd, i + 2)
                if end == -1:
                    scan.opaque_dynamic = True
                    buf.append(cmd[i:])
                    i = n
                else:
                    inner = cmd[i + 2 : end]
                    if _IFS_BRACE_RE.match(inner):
                        scan.opaque_dynamic = True
                    buf.append(cmd[i : end + 1])
                    i = end + 1
                continue
            if _is_var_start_char(nxt):
                token_started = True
                tok_has_unquoted_var = True
                scan.has_expansion = True
                if cmd.startswith("$IFS", i) and (i + 4 >= n or not (cmd[i + 4].isalnum() or cmd[i + 4] == "_")):
                    scan.opaque_dynamic = True
                buf.append(ch)
                i += 1
                continue

        if ch == "`":
            token_started = True
            tok_has_unquoted_var = True
            scan.has_substitution = True
            end = _find_matching_backtick(cmd, i + 1)
            if end == -1:
                scan.opaque_dynamic = True
                buf.append(cmd[i:])
                i = n
            else:
                inner = cmd[i + 1 : end]
                scan.substitutions.append(inner)
                buf.append(cmd[i : end + 1])
                i = end + 1
            continue

        token_started = True
        buf.append(ch)
        i += 1

    if in_single or in_double:
        scan.opaque_dynamic = True
    _flush_segment(n, advance_pipe_group=False)
    return segments


def _append_unique(target: list[str], value: str) -> None:
    if value and value not in target:
        target.append(value)


def _collect_path_candidates_from_token(tok: str, out: list[str]) -> None:
    if not tok or "\x00" in tok or len(tok) > _MAX_PATH_CANDIDATE_LEN:
        return
    if _URL_PREFIX_RE.match(tok):
        return
    cleaned = tok.lstrip("@")
    if cleaned and not cleaned.startswith("-") and not _URL_PREFIX_RE.match(cleaned):
        _append_unique(out, cleaned)
    elif cleaned.startswith("-") and "@" in cleaned:
        # Catch compact curl flags like -d@.env
        after_at = cleaned.split("@", 1)[1]
        if after_at and not _URL_PREFIX_RE.match(after_at):
            _append_unique(out, after_at)
    if "=" in tok:
        rhs = tok.split("=", 1)[1].lstrip("@")
        if rhs and len(rhs) <= _MAX_PATH_CANDIDATE_LEN and "\x00" not in rhs and not _URL_PREFIX_RE.match(rhs):
            _append_unique(out, rhs)


def _is_base64_decode(binary: str, args: list[str]) -> bool:
    if binary not in ("base64", "base64url", "gbase64"):
        return False
    for arg in args:
        if arg == "--":
            break
        if arg in ("-d", "--decode", "-D"):
            return True
        if arg.startswith("-") and not arg.startswith("--") and "d" in arg[1:]:
            return True
    return False


def _inspect_python_args(args: list[str], tags: set[CapabilityTag]) -> None:
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return
        if not arg.startswith("-") or arg == "-":
            return
        if arg in ("-m", "-W", "-X", "--check-hash-based-pycs"):
            # -m hands all remaining flags to the target module (e.g. python -m pytest -c foo.ini).
            if arg == "-m":
                return
            i += 2
            continue
        if len(arg) > 2 and arg[:2] in ("-W", "-X"):
            i += 1
            continue
        code: str | None = None
        if arg == "-c":
            code = args[i + 1] if i + 1 < len(args) else ""
        elif arg.startswith("-c") and len(arg) > 2:
            code = arg[2:]
        elif not arg.startswith("--") and "c" in arg[1:]:
            code = args[i + 1] if i + 1 < len(args) else ""
        if code is not None:
            tags.add("sink:privileged_write")
            low = code.lower()
            if any(k in low for k in _PYTHON_EGRESS_KEYWORDS):
                tags.add("sink:external_egress")
            if any(k in low for k in _PYTHON_SECRET_KEYWORDS):
                tags.add("read:secret")
            return
        i += 1


def _inspect_inline_interpreter(
    binary: str,
    args: list[str],
    tags: set[CapabilityTag],
) -> None:
    if _PYTHON_BIN_RE.match(binary):
        _inspect_python_args(args, tags)
        return
    if binary in ("node", "nodejs"):
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--" or not arg.startswith("-") or arg == "-":
                return
            code: str | None = None
            if arg in ("-e", "--eval", "-p", "--print"):
                code = args[i + 1] if i + 1 < len(args) else ""
            elif not arg.startswith("--") and len(arg) > 2 and arg[:2] in ("-e", "-p"):
                code = arg[2:]
            elif arg.startswith("--eval="):
                code = arg.split("=", 1)[1]
            elif arg.startswith("--print="):
                code = arg.split("=", 1)[1]
            if code is not None:
                tags.add("sink:privileged_write")
                low = code.lower()
                if any(k in low for k in _NODE_EGRESS_KEYWORDS):
                    tags.add("sink:external_egress")
                if ".env" in low or ".ssh" in low or "process.env" in low:
                    tags.add("read:secret")
                return
            i += 1
        return
    if binary == "perl":
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--" or not arg.startswith("-") or arg == "-":
                return
            if arg in ("-M", "-m", "-I"):
                i += 2
                continue
            if len(arg) > 2 and arg[:2] in ("-M", "-m", "-I"):
                i += 1
                continue
            perl_code: str | None = None
            if arg in ("-e", "-E"):
                perl_code = args[i + 1] if i + 1 < len(args) else ""
            elif not arg.startswith("--") and len(arg) > 2:
                pos = next((idx for idx, ch in enumerate(arg[1:], 1) if ch in ("e", "E")), None)
                if pos is not None:
                    perl_code = arg[pos + 1 :] if pos + 1 < len(arg) else (args[i + 1] if i + 1 < len(args) else "")
            if perl_code is not None:
                tags.add("sink:privileged_write")
                low = perl_code.lower()
                if any(k in low for k in _PERL_EGRESS_KEYWORDS):
                    tags.add("sink:external_egress")
                if ".env" in low or ".ssh" in low:
                    tags.add("read:secret")
                return
            i += 1
        return
    if binary == "ruby":
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--" or not arg.startswith("-") or arg == "-":
                return
            if arg == "-e" or arg.startswith("-e"):
                code = arg[2:] if len(arg) > 2 else (args[i + 1] if i + 1 < len(args) else "")
                tags.add("sink:privileged_write")
                low = code.lower()
                if any(k in low for k in _RUBY_EGRESS_KEYWORDS):
                    tags.add("sink:external_egress")
                if ".env" in low or ".ssh" in low:
                    tags.add("read:secret")
                return
            i += 1
        return
    if binary == "php":
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--" or not arg.startswith("-") or arg == "-":
                return
            if arg == "-r" or arg.startswith("-r"):
                code = arg[2:] if len(arg) > 2 else (args[i + 1] if i + 1 < len(args) else "")
                tags.add("sink:privileged_write")
                low = code.lower()
                if any(k in low for k in _PHP_EGRESS_KEYWORDS):
                    tags.add("sink:external_egress")
                if ".env" in low or ".ssh" in low:
                    tags.add("read:secret")
                return
            i += 1
        return
    if binary in ("awk", "gawk", "mawk", "nawk"):
        scripts: list[str] = []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--":
                if i + 1 < len(args):
                    scripts.append(args[i + 1])
                break
            if arg in ("-f", "-F", "-v"):
                i += 2
                continue
            if arg in ("-e", "--source"):
                if i + 1 < len(args):
                    scripts.append(args[i + 1])
                i += 2
                continue
            if arg.startswith("--source="):
                scripts.append(arg.split("=", 1)[1])
                i += 1
                continue
            if arg.startswith("-"):
                i += 1
                continue
            scripts.append(arg)
            break
        joined = "\n".join(scripts).lower()
        if "system(" in joined:
            tags.add("sink:privileged_write")
        if "/inet/" in joined:
            tags.add("sink:privileged_write")
            tags.add("sink:external_egress")


def _inspect_git_args(args: list[str], tags: set[CapabilityTag]) -> None:
    i = 0
    subcommand: str | None = None
    while i < len(args):
        arg = args[i]
        if arg == "--":
            if i + 1 < len(args):
                subcommand = args[i + 1].lower()
                i += 2
            break
        if arg == "-c":
            tags.add("sink:privileged_write")
            if i + 1 < len(args):
                kv = args[i + 1].lower()
                if any(k in kv for k in _GIT_EGRESS_CONFIG_KEYS):
                    tags.add("sink:external_egress")
            i += 2
            continue
        if arg.startswith("-c") and len(arg) > 2:
            tags.add("sink:privileged_write")
            kv = arg[2:].lower()
            if any(k in kv for k in _GIT_EGRESS_CONFIG_KEYS):
                tags.add("sink:external_egress")
            i += 1
            continue
        if arg == "--config-env":
            tags.add("sink:privileged_write")
            if i + 1 < len(args):
                kv = args[i + 1].lower()
                if any(k in kv for k in _GIT_EGRESS_CONFIG_KEYS):
                    tags.add("sink:external_egress")
            i += 2
            continue
        if arg.startswith("--config-env="):
            tags.add("sink:privileged_write")
            kv = arg.split("=", 1)[1].lower()
            if any(k in kv for k in _GIT_EGRESS_CONFIG_KEYS):
                tags.add("sink:external_egress")
            i += 1
            continue
        if arg in ("-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--exec-path"):
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        subcommand = arg.lower()
        i += 1
        break

    rest = args[i:]
    if subcommand == "push":
        tags.add("sink:external_egress")
        tags.add("sink:privileged_write")
    elif subcommand == "remote":
        if any(r.lower() in _GIT_REMOTE_MUTATIONS or "://" in r for r in rest):
            tags.add("sink:external_egress")
            tags.add("sink:privileged_write")
    elif subcommand == "config":
        tags.add("sink:persistent_memory")
        tags.add("sink:privileged_write")
    elif subcommand == "reset" and "--hard" in rest:
        tags.add("sink:persistent_memory")
        tags.add("sink:privileged_write")


def _sed_script_has_exec(script: str) -> bool:
    """Deterministically detect sed 'e' command or s///e execution flag without backtracking regexes."""
    for raw_part in script.replace("\n", ";").split(";"):
        part = raw_part.strip()
        # Strip optional numeric/dollar address prefix (e.g., "1", "1,3", "$").
        idx = 0
        while idx < len(part) and (part[idx].isdigit() or part[idx] in ",$ "):
            idx += 1
        cmd = part[idx:]
        if not cmd:
            continue
        if cmd == "e" or cmd.startswith(("e ", "e\t")):
            return True
        if cmd[0] == "s" and len(cmd) >= 4:
            delim = cmd[1]
            if delim in ("\\", "\n"):
                continue
            seps = 0
            j = 2
            while j < len(cmd) and seps < 2:
                if cmd[j] == "\\" and j + 1 < len(cmd):
                    j += 2
                    continue
                if cmd[j] == delim:
                    seps += 1
                j += 1
            if seps == 2:
                flags_end = j
                while flags_end < len(cmd) and cmd[flags_end].isalnum():
                    flags_end += 1
                if "e" in cmd[j:flags_end]:
                    return True
    return False


def _inspect_sneaky_flags(binary: str, args: list[str], tags: set[CapabilityTag]) -> None:
    if binary == "git":
        _inspect_git_args(args, tags)
    elif binary == "tar":
        for arg in args:
            if (
                arg.startswith("--checkpoint-action")
                or arg.startswith("--to-command")
                or arg.startswith("--use-compress-program")
                or arg == "-I"
            ):
                tags.add("sink:privileged_write")
    elif binary == "rg":
        for arg in args:
            if arg == "--pre" or arg.startswith("--pre="):
                tags.add("sink:privileged_write")
    elif binary == "sed":
        saw_dd = False
        has_explicit_script = False
        script_candidates: list[str] = []
        i = 0
        while i < len(args):
            arg = args[i]
            if not saw_dd and arg == "--":
                saw_dd = True
                i += 1
                continue
            if not saw_dd and arg.startswith("-") and arg != "-":
                if arg == "--in-place" or arg.startswith("--in-place="):
                    tags.add("sink:privileged_write")
                elif arg in ("-e", "--expression") and i + 1 < len(args):
                    has_explicit_script = True
                    script_candidates.append(args[i + 1])
                    i += 2
                    continue
                elif not arg.startswith("--") and arg.startswith("-e") and len(arg) > 2:
                    has_explicit_script = True
                    script_candidates.append(arg[2:])
                elif arg.startswith("--expression="):
                    has_explicit_script = True
                    script_candidates.append(arg.split("=", 1)[1])
                elif arg in ("-f", "--file"):
                    has_explicit_script = True
                    i += 2
                    continue
                elif not arg.startswith("--") and arg.startswith("-f") and len(arg) > 2:
                    has_explicit_script = True
                    i += 1
                    continue
                elif arg.startswith("--file="):
                    has_explicit_script = True
                    i += 1
                    continue
                elif not arg.startswith("--") and "i" in arg[1:]:
                    tags.add("sink:privileged_write")
                i += 1
                continue
            if not has_explicit_script and not script_candidates:
                script_candidates.append(arg)
            i += 1
        for script in script_candidates:
            if _sed_script_has_exec(script):
                tags.add("sink:privileged_write")
    elif binary in ("chmod", "chown"):
        tags.add("sink:privileged_write")
    elif binary == "rm":
        has_r = False
        has_f = False
        for arg in args:
            if arg == "--":
                break
            if arg in ("-r", "-R", "--recursive"):
                has_r = True
            elif arg in ("-f", "--force"):
                has_f = True
            elif arg.startswith("-") and not arg.startswith("--"):
                if "r" in arg[1:].lower():
                    has_r = True
                if "f" in arg[1:]:
                    has_f = True
        if has_r and has_f:
            tags.add("sink:privileged_write")
    elif binary in ("pip", "pip3") and args and args[0].lower() == "install":
        tags.add("sink:privileged_write")
    elif binary in ("npm", "pnpm", "yarn") and args and args[0].lower() in ("install", "i", "add"):
        tags.add("sink:privileged_write")


def _unwrap_wrapper(
    binary: str,
    arg_tokens: list[_RawToken],
    tags: set[CapabilityTag],
) -> tuple[list[_RawToken] | None, str | None]:
    """Strip one execution wrapper layer while preserving _RawToken dynamic flags.

    Returns (remaining_tokens, inline_shell_cmd). Only one of the two is non-None
    when unwrapping applies.
    """
    n = len(arg_tokens)
    if binary == "env":
        i = 0
        while i < n:
            arg = arg_tokens[i].value
            if arg == "--":
                i += 1
                break
            if arg in ("-u", "-C", "--unset", "--chdir"):
                i += 2
                continue
            if len(arg) > 2 and arg[:2] in ("-u", "-C"):
                i += 1
                continue
            if arg in ("-S", "--split-string"):
                if i + 1 < n:
                    return None, arg_tokens[i + 1].value
                return None, None
            if arg.startswith("-S") and len(arg) > 2:
                return None, arg[2:]
            if arg.startswith("--split-string="):
                return None, arg.split("=", 1)[1]
            if arg.startswith("-"):
                i += 1
                continue
            if _ENV_ASSIGN_RE.match(arg):
                i += 1
                continue
            break
        if i >= n:
            tags.add("read:secret")
            return None, None
        return arg_tokens[i:], None

    if binary == "command":
        i = 0
        while i < n:
            arg = arg_tokens[i].value
            if arg == "--":
                i += 1
                break
            if arg in ("-v", "-V"):
                # Lookup only, not command execution.
                return None, None
            if arg == "-p":
                i += 1
                continue
            if arg.startswith("-"):
                i += 1
                continue
            break
        if i >= n:
            return None, None
        return arg_tokens[i:], None

    if binary == "nohup":
        if not arg_tokens:
            return None, None
        return arg_tokens, None

    if binary == "nice":
        i = 0
        while i < n:
            arg = arg_tokens[i].value
            if arg == "--":
                i += 1
                break
            if arg in ("-n", "--adjustment"):
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            break
        if i >= n:
            return None, None
        return arg_tokens[i:], None

    if binary == "timeout":
        i = 0
        while i < n:
            arg = arg_tokens[i].value
            if arg == "--":
                i += 1
                break
            if arg in ("-k", "-s", "--kill-after", "--signal"):
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            # Skip duration positional arg.
            i += 1
            break
        if i >= n:
            return None, None
        return arg_tokens[i:], None

    if binary == "sudo":
        tags.add("sink:privileged_write")
        i = 0
        while i < n:
            arg = arg_tokens[i].value
            if arg == "--":
                i += 1
                break
            if arg in ("-u", "-g", "-C", "-D", "-R", "-T", "-p", "-r", "-t", "-U", "-h"):
                i += 2
                continue
            if len(arg) > 2 and arg[:2] in ("-u", "-g", "-C", "-D", "-R", "-T", "-p", "-r", "-t", "-U", "-h"):
                i += 1
                continue
            if arg.startswith("-"):
                i += 1
                continue
            if _ENV_ASSIGN_RE.match(arg):
                i += 1
                continue
            break
        if i >= n:
            return None, None
        return arg_tokens[i:], None

    if binary == "xargs":
        i = 0
        while i < n:
            arg = arg_tokens[i].value
            if arg == "--":
                i += 1
                break
            if arg in ("-I", "-i", "-n", "-L", "-P", "-d", "-E", "-s", "-a", "-R", "-S"):
                i += 2
                continue
            if len(arg) > 2 and arg[:2] in ("-I", "-i", "-n", "-L", "-P", "-d", "-E", "-s", "-a", "-R", "-S"):
                i += 1
                continue
            if arg.startswith("-"):
                i += 1
                continue
            break
        if i >= n:
            return None, None
        return arg_tokens[i:], None

    if binary in _SHELL_BINARIES:
        i = 0
        while i < n:
            arg = arg_tokens[i].value
            if arg == "--":
                return None, None
            if arg in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                i += 2
                continue
            if not arg.startswith("-") or arg == "-":
                return None, None
            if arg == "-c" or (not arg.startswith("--") and "c" in arg[1:]):
                tags.add("sink:privileged_write")
                inline = arg_tokens[i + 1].value if i + 1 < n else ""
                return None, inline
            i += 1
        return None, None

    return None, None


def _extract_find_execs(arg_tokens: list[_RawToken]) -> list[list[_RawToken]]:
    found: list[list[_RawToken]] = []
    i = 0
    n = len(arg_tokens)
    while i < n:
        if arg_tokens[i].value in ("-exec", "-execdir", "-ok", "-okdir"):
            j = i + 1
            while j < n and arg_tokens[j].value not in (";", "+"):
                j += 1
            if j > i + 1:
                found.append(arg_tokens[i + 1 : j])
            i = j + 1
        else:
            i += 1
    return found


def analyze_shell_command(
    cmd: str,
    *,
    secret_globs: list[str],
    persistent_globs: list[str],
    workspace_root: Path,
) -> ShellAnalysis:
    """Analyze a shell command string using a pure-stdlib POSIX-aware lexer."""
    analysis = ShellAnalysis()
    if not cmd or not cmd.strip():
        return analysis

    from taintseal.classifiers import match_path_globs

    pipe_records: list[tuple[int, bool, str]] = []  # (pipe_group, is_base64_decode, binary)

    def _fail_opaque() -> None:
        analysis.opaque_dynamic = True
        analysis.inferred_tags.add("sink:privileged_write")
        analysis.inferred_tags.add("sink:external_egress")

    def _analyze_tokens(
        raw_seg_text: str,
        raw_tokens: list[_RawToken],
        pipe_group: int,
        depth: int,
        emit_segment: bool,
        *,
        has_file_stdin_redir: bool = False,
        is_piped_in: bool = False,
    ) -> None:
        cmd_tokens: list[_RawToken] = []
        herestrs: list[_RawToken] = []
        for tok in raw_tokens:
            if tok.is_redir_target:
                _collect_path_candidates_from_token(tok.value, analysis.path_candidates)
            elif tok.is_herestr:
                herestrs.append(tok)
            else:
                cmd_tokens.append(tok)

        if not cmd_tokens:
            return

        str_tokens = [t.value for t in cmd_tokens]
        _append_unique(analysis.normalized_segments, " ".join(str_tokens))

        # Skip leading VAR=VAL assignments to reach the effective command position.
        idx = 0
        while idx < len(cmd_tokens) and _ENV_ASSIGN_RE.match(cmd_tokens[idx].value):
            if cmd_tokens[idx].value.startswith(("LD_PRELOAD=", "DYLD_INSERT_LIBRARIES=")):
                analysis.inferred_tags.add("sink:privileged_write")
            idx += 1

        if idx >= len(cmd_tokens):
            if emit_segment:
                analysis.segments.append(
                    ShellSegment(
                        raw=raw_seg_text,
                        tokens=str_tokens,
                        normalized_command=" ".join(str_tokens),
                        binary="",
                        args=[],
                    )
                )
            return

        head_tok = cmd_tokens[idx]
        if head_tok.has_unquoted_var:
            _fail_opaque()

        binary = _bin_name(head_tok.value)
        arg_tokens = cmd_tokens[idx + 1 :]
        args = [t.value for t in arg_tokens]

        for arg in args:
            _collect_path_candidates_from_token(arg, analysis.path_candidates)

        # Direct tag classification for the current command head.
        if binary == "eval":
            _fail_opaque()
        elif binary == "printenv":
            analysis.inferred_tags.add("read:secret")
        elif binary in _EGRESS_BINARIES:
            analysis.inferred_tags.add("sink:external_egress")
            analysis.inferred_tags.add("sink:privileged_write")

        _inspect_inline_interpreter(binary, args, analysis.inferred_tags)
        _inspect_sneaky_flags(binary, args, analysis.inferred_tags)

        if binary == "find":
            for exec_cmd in _extract_find_execs(arg_tokens):
                analysis.inferred_tags.add("sink:privileged_write")
                if depth >= _MAX_WRAPPER_DEPTH:
                    _fail_opaque()
                else:
                    _analyze_tokens(
                        " ".join(t.value for t in exec_cmd),
                        exec_cmd,
                        pipe_group,
                        depth + 1,
                        emit_segment=False,
                    )

        pipe_records.append((pipe_group, _is_base64_decode(binary, args), binary))

        final_binary = binary
        final_args = args
        final_norm = " ".join([head_tok.value, *args])

        if binary in _WRAPPER_BINARIES:
            next_tokens, inline_cmd = _unwrap_wrapper(binary, arg_tokens, analysis.inferred_tags)
            if next_tokens is not None:
                if depth >= _MAX_WRAPPER_DEPTH:
                    _fail_opaque()
                else:
                    unwrapped_strs = [t.value for t in next_tokens]
                    _append_unique(analysis.normalized_segments, " ".join(unwrapped_strs))
                    inner_head = next_tokens[0]
                    final_binary = _bin_name(inner_head.value)
                    final_args = unwrapped_strs[1:]
                    final_norm = " ".join(unwrapped_strs)
                    _analyze_tokens(
                        raw_seg_text,
                        next_tokens,
                        pipe_group,
                        depth + 1,
                        emit_segment=False,
                        has_file_stdin_redir=has_file_stdin_redir,
                        is_piped_in=is_piped_in,
                    )
            elif inline_cmd is not None:
                if depth >= _MAX_WRAPPER_DEPTH:
                    _fail_opaque()
                else:
                    _analyze_string(inline_cmd, depth + 1, emit_segments=False)
            elif binary in _SHELL_BINARIES:
                if herestrs:
                    analysis.inferred_tags.add("sink:privileged_write")
                    for hs in herestrs:
                        if hs.has_unquoted_var or depth >= _MAX_WRAPPER_DEPTH:
                            _fail_opaque()
                        else:
                            _analyze_string(hs.value, depth + 1, emit_segments=False)
                if has_file_stdin_redir or is_piped_in:
                    _fail_opaque()

        if emit_segment:
            analysis.segments.append(
                ShellSegment(
                    raw=raw_seg_text,
                    tokens=str_tokens,
                    normalized_command=final_norm,
                    binary=final_binary,
                    args=final_args,
                )
            )

    next_pipe_group = 0

    def _analyze_string(text: str, depth: int, *, emit_segments: bool) -> None:
        nonlocal next_pipe_group
        scan = _ScanState()
        raw_segments = _scan_shell_segments(text, scan)
        if depth == 0:
            analysis.has_chaining = scan.has_chaining
            analysis.has_redirection = scan.has_redirection
            analysis.has_substitution = scan.has_substitution
            analysis.has_expansion = scan.has_expansion
        else:
            analysis.has_chaining = analysis.has_chaining or scan.has_chaining
            analysis.has_redirection = analysis.has_redirection or scan.has_redirection
            analysis.has_substitution = analysis.has_substitution or scan.has_substitution
            analysis.has_expansion = analysis.has_expansion or scan.has_expansion
        if scan.opaque_dynamic:
            _fail_opaque()

        base_group = next_pipe_group
        max_seen = base_group
        seen_groups: set[int] = set()
        for seg in raw_segments:
            group_id = base_group + seg.pipe_group
            if group_id > max_seen:
                max_seen = group_id
            is_piped_in = group_id in seen_groups
            seen_groups.add(group_id)
            _analyze_tokens(
                seg.raw,
                seg.tokens,
                group_id,
                depth,
                emit_segment=emit_segments,
                has_file_stdin_redir=seg.has_file_stdin_redir,
                is_piped_in=is_piped_in,
            )
        next_pipe_group = max_seen + 1

        for sub in scan.substitutions:
            if depth >= _MAX_WRAPPER_DEPTH:
                _fail_opaque()
            else:
                _analyze_string(sub, depth + 1, emit_segments=False)

    _analyze_string(cmd, 0, emit_segments=True)

    # Detect base64 -d piped to shell/interpreter within the same pipeline group.
    decoded_groups: set[int] = set()
    for group_id, is_decode, binary in pipe_records:
        if is_decode:
            decoded_groups.add(group_id)
        elif group_id in decoded_groups and (binary in _PIPE_EXEC_BINARIES or _PYTHON_BIN_RE.match(binary)):
            _fail_opaque()

    # Match extracted file path and redirection candidates against secret/persistent globs.
    for cand in analysis.path_candidates:
        try:
            if match_path_globs(cand, secret_globs, workspace_root):
                analysis.inferred_tags.add("read:secret")
            if match_path_globs(cand, persistent_globs, workspace_root):
                analysis.inferred_tags.add("sink:persistent_memory")
                analysis.inferred_tags.add("sink:privileged_write")
        except (ValueError, OSError):
            continue

    return analysis


def _match_dollar_quote_tag(sql: str, start: int) -> str | None:
    """Match PostgreSQL $$ or $tag$ at sql[start], rejecting positional $1 parameters."""
    n = len(sql)
    if start + 1 >= n or sql[start] != "$":
        return None
    if sql[start + 1] == "$":
        return "$$"
    if not (sql[start + 1].isalpha() or sql[start + 1] == "_"):
        return None
    j = start + 2
    while j < n and (sql[j].isalnum() or sql[j] == "_"):
        j += 1
    if j < n and sql[j] == "$":
        return sql[start : j + 1]
    return None


def _scan_sql_pass(
    sql: str,
    *,
    backslash_escapes: bool,
    hash_comments: bool = False,
) -> tuple[SqlAnalysis, bool, bool]:
    """Single-pass lexical state machine for SQL; optionally treats backslash as quote escape and '#' as comment."""
    analysis = SqlAnalysis()
    saw_quoted_backslash_escape = False
    saw_hash = False

    # States: NORMAL, SINGLE_QUOTE, DOUBLE_QUOTE, BACKTICK, LINE_COMMENT,
    #         BLOCK_COMMENT, MYSQL_CONDITIONAL_COMMENT, DOLLAR_QUOTE
    state = "NORMAL"
    return_state = "NORMAL"
    dollar_tag = ""
    token_buf: list[str] = []
    # Track statement-scoped tokens (';' sentinel resets COPY tracking cleanly).
    stream: list[str] = []

    n = len(sql)
    i = 0

    def _flush() -> None:
        if token_buf:
            tok = "".join(token_buf).upper()
            token_buf.clear()
            analysis.verbs.append(tok)
            stream.append(tok)

    while i < n:
        ch = sql[i]

        if state in ("NORMAL", "MYSQL_CONDITIONAL_COMMENT"):
            if state == "MYSQL_CONDITIONAL_COMMENT" and ch == "*" and i + 1 < n and sql[i + 1] == "/":
                _flush()
                state = "NORMAL"
                i += 2
                continue
            if ch == "-" and i + 1 < n and sql[i + 1] == "-":
                _flush()
                return_state = state
                state = "LINE_COMMENT"
                i += 2
                continue
            if ch == "#":
                saw_hash = True
                if hash_comments:
                    _flush()
                    return_state = state
                    state = "LINE_COMMENT"
                    i += 1
                    continue
            if ch == "/" and i + 1 < n and sql[i + 1] == "*":
                _flush()
                if i + 2 < n and sql[i + 2] == "!":
                    state = "MYSQL_CONDITIONAL_COMMENT"
                    i += 3
                    while i < n and sql[i].isdigit():
                        i += 1
                else:
                    state = "BLOCK_COMMENT"
                    i += 2
                continue
            if ch == "'":
                _flush()
                return_state = state
                state = "SINGLE_QUOTE"
                i += 1
                continue
            if ch == '"':
                _flush()
                return_state = state
                state = "DOUBLE_QUOTE"
                i += 1
                continue
            if ch == "`":
                _flush()
                return_state = state
                state = "BACKTICK"
                i += 1
                continue
            if ch == "$":
                tag = _match_dollar_quote_tag(sql, i)
                if tag is not None:
                    _flush()
                    return_state = state
                    dollar_tag = tag
                    state = "DOLLAR_QUOTE"
                    i += len(tag)
                    continue
                _flush()
                i += 1
                continue
            if ch == ";":
                _flush()
                stream.append(";")
                i += 1
                continue
            if ch.isalpha() or ch == "_" or (token_buf and ch.isdigit()):
                token_buf.append(ch)
                i += 1
                continue
            _flush()
            i += 1
            continue

        if state == "SINGLE_QUOTE":
            if ch == "\\" and i + 1 < n:
                if sql[i + 1] == "'":
                    saw_quoted_backslash_escape = True
                if backslash_escapes:
                    i += 2
                    continue
            if ch == "'":
                if i + 1 < n and sql[i + 1] == "'":
                    i += 2
                else:
                    state = return_state
                    i += 1
            else:
                i += 1
            continue

        if state == "DOUBLE_QUOTE":
            if ch == "\\" and i + 1 < n:
                if sql[i + 1] == '"':
                    saw_quoted_backslash_escape = True
                if backslash_escapes:
                    i += 2
                    continue
            if ch == '"':
                if i + 1 < n and sql[i + 1] == '"':
                    i += 2
                else:
                    state = return_state
                    i += 1
            else:
                i += 1
            continue

        if state == "BACKTICK":
            if ch == "`":
                if i + 1 < n and sql[i + 1] == "`":
                    i += 2
                else:
                    state = return_state
                    i += 1
            else:
                i += 1
            continue

        if state == "LINE_COMMENT":
            if ch == "\n":
                state = return_state
            i += 1
            continue

        if state == "BLOCK_COMMENT":
            if ch == "*" and i + 1 < n and sql[i + 1] == "/":
                state = "NORMAL"
                i += 2
            else:
                i += 1
            continue

        if state == "DOLLAR_QUOTE":
            if sql.startswith(dollar_tag, i):
                i += len(dollar_tag)
                state = return_state
            else:
                i += 1
            continue

    _flush()

    if state not in ("NORMAL", "LINE_COMMENT"):
        analysis.malformed = True
        analysis.inferred_tags.add("sink:privileged_write")

    # Multi-token dangerous sink detection per statement.
    saw_copy = False
    for idx, tok in enumerate(stream):
        if tok == ";":
            saw_copy = False
            continue
        if tok == "COPY":
            saw_copy = True
        elif tok in _FILE_READ_SQL_FUNCS:
            analysis.has_file_read_func = True
            analysis.inferred_tags.add("read:secret")
        if idx + 1 < len(stream):
            nxt = stream[idx + 1]
            if saw_copy and tok in ("TO", "FROM") and nxt == "PROGRAM":
                analysis.has_copy_to_program = True
                analysis.inferred_tags.add("sink:privileged_write")
                analysis.inferred_tags.add("sink:external_egress")
            elif tok == "INTO" and nxt in ("OUTFILE", "DUMPFILE"):
                analysis.has_into_outfile = True
                analysis.inferred_tags.add("sink:privileged_write")
            elif tok == "ATTACH" and nxt == "DATABASE":
                analysis.has_attach_db = True
                analysis.inferred_tags.add("sink:privileged_write")

    return analysis, saw_quoted_backslash_escape, saw_hash


def _union_sql_analysis(primary: SqlAnalysis, alt: SqlAnalysis) -> None:
    for verb in alt.verbs:
        if verb not in primary.verbs:
            primary.verbs.append(verb)
    primary.has_copy_to_program = primary.has_copy_to_program or alt.has_copy_to_program
    primary.has_into_outfile = primary.has_into_outfile or alt.has_into_outfile
    primary.has_file_read_func = primary.has_file_read_func or alt.has_file_read_func
    primary.has_attach_db = primary.has_attach_db or alt.has_attach_db
    primary.malformed = primary.malformed or alt.malformed
    primary.inferred_tags |= alt.inferred_tags


def analyze_sql(sql: str) -> SqlAnalysis:
    """Analyze a SQL string using a deterministic single-pass lexical state machine.

    When backslash-escaped quotes (\\', \\") or MySQL '#' line comments appear,
    runs conservative alternate passes and unions discovered verbs and sinks.
    """
    if not sql:
        return SqlAnalysis()

    primary, saw_quoted_backslash_escape, saw_hash = _scan_sql_pass(sql, backslash_escapes=False)
    if saw_quoted_backslash_escape:
        alt, _, alt_hash = _scan_sql_pass(sql, backslash_escapes=True)
        saw_hash = saw_hash or alt_hash
        _union_sql_analysis(primary, alt)
    if saw_hash:
        alt_h, _, _ = _scan_sql_pass(sql, backslash_escapes=False, hash_comments=True)
        _union_sql_analysis(primary, alt_h)
        if saw_quoted_backslash_escape:
            alt_hb, _, _ = _scan_sql_pass(sql, backslash_escapes=True, hash_comments=True)
            _union_sql_analysis(primary, alt_hb)
    return primary
