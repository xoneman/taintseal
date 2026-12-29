"""Pure-stdlib remote MCP transport (Streamable HTTP & Legacy HTTP+SSE) with zero daemon."""

from __future__ import annotations

import codecs
import http.client
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

from taintseal.proxy import _MAX_FRAME_BYTES

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RESERVED_HEADERS = frozenset(
    {"host", "content-length", "transfer-encoding", "connection", "te", "upgrade"}
)
_WWW_AUTH_PARAM_RE = re.compile(r'([A-Za-z0-9_-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^\s,]+))')


class FrameTooLargeError(ValueError):
    """Raised when an HTTP response body or SSE line/event exceeds max_bytes."""


class RemoteTransportError(RuntimeError):
    """Sanitized remote MCP transport or security boundary error (never contains secrets)."""


@dataclass(frozen=True)
class SSEEvent:
    """Single parsed Server-Sent Events (SSE) message."""

    event: str = "message"
    data: str = ""
    event_id: str | None = None


def sanitize_url(url: str) -> str:
    """Strip userinfo, query string, and fragment from a URL before logging or persistence."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        base = url.split("#", 1)[0].split("?", 1)[0]
        if "://" in base:
            scheme, rest = base.split("://", 1)
            if "/" in rest:
                authority, path = rest.split("/", 1)
                return f"{scheme}://{authority.rsplit('@', 1)[-1]}/{path}"
            return f"{scheme}://{rest.rsplit('@', 1)[-1]}"
        return base

    netloc = ""
    if parsed.netloc:
        try:
            host = parsed.hostname
            port = parsed.port
        except ValueError:
            netloc = parsed.netloc.rsplit("@", 1)[-1]
        else:
            if host is not None:
                formatted_host = f"[{host}]" if ":" in host else host
                netloc = f"{formatted_host}:{port}" if port is not None else formatted_host
            else:
                netloc = parsed.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


def validate_remote_url(url: str) -> str:
    """Validate an http/https remote MCP URL; fail closed on invalid schemes, hosts, or control chars."""
    if not isinstance(url, str) or not url:
        raise RemoteTransportError("Remote MCP URL must be a non-empty string.")
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise RemoteTransportError("Remote MCP URL contains forbidden control characters.")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise RemoteTransportError(f"Invalid remote MCP URL: {sanitize_url(url)}") from exc
    if parsed.scheme.lower() not in ("http", "https"):
        raise RemoteTransportError(
            f"Unsupported remote MCP URL scheme '{parsed.scheme}'; only http/https are allowed."
        )
    if not parsed.hostname:
        raise RemoteTransportError("Remote MCP URL must include a hostname.")
    if port is not None and not (1 <= port <= 65535):
        raise RemoteTransportError("Remote MCP URL port is out of range.")
    return url


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise RemoteTransportError(f"Unsupported scheme '{scheme}' in URL.")
    host = (parsed.hostname or "").lower()
    if not host:
        raise RemoteTransportError("URL missing hostname.")
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def assert_same_origin(base_url: str, candidate_url: str) -> str:
    """Resolve candidate_url against base_url and enforce exact same-origin without embedded userinfo."""
    if not isinstance(candidate_url, str) or not candidate_url.strip():
        raise RemoteTransportError("Remote endpoint URL must be non-empty.")
    if any(ch in candidate_url for ch in ("\r", "\n", "\x00")):
        raise RemoteTransportError("Remote endpoint URL contains forbidden control characters.")
    validate_remote_url(base_url)
    resolved = urljoin(base_url, candidate_url.strip())
    validate_remote_url(resolved)
    parsed = urlsplit(resolved)
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise RemoteTransportError(
            f"Rejected remote endpoint containing embedded credentials: {sanitize_url(resolved)}"
        )
    if _origin_tuple(base_url) != _origin_tuple(resolved):
        raise RemoteTransportError(
            f"Rejected cross-origin remote endpoint: {sanitize_url(resolved)}"
        )
    return resolved


def resolve_header_envs(
    specs: list[str],
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Resolve HEADER=ENV_VAR specs strictly from environment variables without ever leaking secret values."""
    env = os.environ if environ is None else environ
    resolved: dict[str, str] = {}
    for spec in specs:
        if "=" not in spec:
            raise RemoteTransportError("Invalid --header-env format (expected HEADER=ENV_VAR).")
        header_name, env_var = spec.split("=", 1)
        header_name = header_name.strip()
        env_var = env_var.strip()
        if not _HEADER_NAME_RE.match(header_name):
            raise RemoteTransportError("Invalid HTTP header name in --header-env.")
        if header_name.lower() in _RESERVED_HEADERS:
            raise RemoteTransportError(
                f"Header '{header_name}' is reserved and cannot be set via --header-env."
            )
        if not _ENV_VAR_NAME_RE.match(env_var):
            raise RemoteTransportError(f"Invalid environment variable name '{env_var}' in --header-env.")
        if env_var not in env or env[env_var] == "":
            raise RemoteTransportError(
                f"Environment variable '{env_var}' required by --header-env for header '{header_name}' is not set or empty."
            )
        val = env[env_var]
        if any(ch in val for ch in ("\r", "\n", "\x00")):
            raise RemoteTransportError(
                f"Value of environment variable '{env_var}' for header '{header_name}' contains forbidden control characters."
            )
        resolved[header_name] = val
    return resolved


def parse_www_authenticate(header_val: str | None) -> dict[str, str]:
    """Parse WWW-Authenticate header while sanitizing resource_metadata URLs."""
    if not header_val or not header_val.strip():
        return {}
    stripped = header_val.strip()
    parts = stripped.split(None, 1)
    out: dict[str, str] = {"scheme": parts[0]}
    params_str = parts[1] if len(parts) > 1 else ""
    for match in _WWW_AUTH_PARAM_RE.finditer(params_str):
        key = match.group(1).lower()
        raw_val = match.group(2) if match.group(2) is not None else match.group(3)
        if raw_val is None:
            continue
        val = re.sub(r"\\(.)", r"\1", raw_val)
        if key == "resource_metadata":
            val = sanitize_url(val)
        out[key] = val
    return out


class SSEParser:
    """Incremental UTF-8-safe Server-Sent Events parser with strict per-line and per-event byte caps."""

    def __init__(self, max_event_bytes: int = _MAX_FRAME_BYTES) -> None:
        self.max_event_bytes = max_event_bytes
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._line_buf = ""
        self._line_bytes = 0
        self._pending_cr = False
        self._event_type = "message"
        self._data_lines: list[str] = []
        self._event_id: str | None = None
        self._event_bytes = 0

    def _emit_event(self) -> SSEEvent | None:
        if not self._data_lines and self._event_type == "message" and self._event_id is None:
            return None
        ev = SSEEvent(
            event=self._event_type,
            data="\n".join(self._data_lines),
            event_id=self._event_id,
        )
        self._event_type = "message"
        self._data_lines = []
        self._event_id = None
        self._event_bytes = 0
        return ev

    def _process_line(self, line: str) -> SSEEvent | None:
        self._line_bytes = 0
        if line == "":
            return self._emit_event()
        if line.startswith(":"):
            return None
        if ":" in line:
            field_name, field_val = line.split(":", 1)
            if field_val.startswith(" "):
                field_val = field_val[1:]
        else:
            field_name, field_val = line, ""

        if field_name == "data":
            added = len(field_val.encode("utf-8")) + 1
            if self._event_bytes + added > self.max_event_bytes:
                raise FrameTooLargeError(
                    f"SSE event exceeded maximum allowed size of {self.max_event_bytes} bytes."
                )
            self._event_bytes += added
            self._data_lines.append(field_val)
        elif field_name == "event":
            added = len(field_val.encode("utf-8"))
            if self._event_bytes + added > self.max_event_bytes:
                raise FrameTooLargeError(
                    f"SSE event exceeded maximum allowed size of {self.max_event_bytes} bytes."
                )
            self._event_bytes += added
            self._event_type = field_val or "message"
        elif field_name == "id":
            if "\x00" not in field_val:
                self._event_id = field_val
        return None

    def _consume_text(self, text: str) -> list[SSEEvent]:
        events: list[SSEEvent] = []
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if self._pending_cr:
                self._pending_cr = False
                if ch == "\n":
                    i += 1
                    continue
            if ch == "\r":
                ev = self._process_line(self._line_buf)
                self._line_buf = ""
                if ev is not None:
                    events.append(ev)
                self._pending_cr = True
                i += 1
                continue
            if ch == "\n":
                ev = self._process_line(self._line_buf)
                self._line_buf = ""
                if ev is not None:
                    events.append(ev)
                i += 1
                continue
            self._line_buf += ch
            self._line_bytes += len(ch.encode("utf-8"))
            if self._line_bytes > self.max_event_bytes:
                raise FrameTooLargeError(
                    f"SSE line exceeded maximum allowed size of {self.max_event_bytes} bytes."
                )
            i += 1
        return events

    def feed(self, chunk: bytes) -> list[SSEEvent]:
        if not chunk:
            return []
        text = self._decoder.decode(chunk, final=False)
        return self._consume_text(text)

    def flush(self) -> list[SSEEvent]:
        events: list[SSEEvent] = []
        tail = self._decoder.decode(b"", final=True)
        if tail:
            events.extend(self._consume_text(tail))
        if self._line_buf:
            ev = self._process_line(self._line_buf)
            self._line_buf = ""
            if ev is not None:
                events.append(ev)
        ev = self._emit_event()
        if ev is not None:
            events.append(ev)
        return events


def _read_bounded(
    resp: http.client.HTTPResponse,
    max_bytes: int = _MAX_FRAME_BYTES,
) -> bytes:
    """Read an HTTP response body while strictly enforcing max_bytes (handles chunked responses too)."""
    raw_cl = resp.getheader("Content-Length")
    if raw_cl is not None:
        try:
            cl = int(raw_cl.strip())
        except ValueError:
            raise RemoteTransportError("Invalid Content-Length header from remote MCP server.")
        if cl < 0:
            raise RemoteTransportError("Negative Content-Length header from remote MCP server.")
        if cl > max_bytes:
            raise FrameTooLargeError(
                f"Remote MCP response Content-Length ({cl}) exceeds maximum of {max_bytes} bytes."
            )
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise FrameTooLargeError(
                f"Remote MCP response exceeded maximum allowed size of {max_bytes} bytes."
            )
        chunks.append(chunk)
    return b"".join(chunks)
