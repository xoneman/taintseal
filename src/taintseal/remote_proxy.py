"""Pure-stdlib remote MCP transport (Streamable HTTP & Legacy HTTP+SSE) with zero daemon."""

from __future__ import annotations

import asyncio
import codecs
import http.client
import json
import math
import os
import re
import socket
import ssl
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit, urlunsplit

if TYPE_CHECKING:
    from taintseal.oauth import OAuthTokenStore

from taintseal.engine import PolicyEngine
from taintseal.proxy import (
    _MAX_FRAME_BYTES,
    InterceptorActions,
    MCPMessageInterceptor,
    _json_line,
    _log_stderr,
)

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


def _is_safe_header_value(val: str) -> bool:
    """Return True iff val is non-empty latin-1 without ASCII CTLs (0x00-0x1F, 0x7F)."""
    return bool(val) and all(0x20 <= ord(ch) <= 0xFF and ord(ch) != 0x7F for ch in val)


def validate_remote_url(url: str) -> str:
    """Validate an http/https remote MCP URL; fail closed on invalid schemes, hosts, whitespace, CTLs, or userinfo."""
    if not isinstance(url, str) or not url:
        raise RemoteTransportError("Remote MCP URL must be a non-empty string.")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise RemoteTransportError("Remote MCP URL contains forbidden whitespace or control characters.")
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
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise RemoteTransportError(
            f"Remote MCP URL must not contain embedded credentials: {sanitize_url(url)}"
        )
    if "\\" in url.split("?", 1)[0].split("#", 1)[0]:
        raise RemoteTransportError(
            f"Remote MCP URL contains forbidden backslash in authority/path: {sanitize_url(url)}"
        )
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
    try:
        resolved = urljoin(base_url, candidate_url.strip())
    except ValueError as exc:
        raise RemoteTransportError("Malformed remote endpoint URL.") from exc
    validate_remote_url(resolved)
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
    seen_lower: set[str] = set()
    for spec in specs:
        if "=" not in spec:
            raise RemoteTransportError("Invalid --header-env format (expected HEADER=ENV_VAR).")
        header_name, env_var = spec.split("=", 1)
        header_name = header_name.strip()
        env_var = env_var.strip()
        if not _HEADER_NAME_RE.match(header_name):
            raise RemoteTransportError("Invalid HTTP header name in --header-env.")
        hdr_low = header_name.lower()
        if hdr_low in _RESERVED_HEADERS:
            raise RemoteTransportError(
                f"Header '{header_name}' is reserved and cannot be set via --header-env."
            )
        if hdr_low in seen_lower:
            raise RemoteTransportError(
                f"Duplicate HTTP header '{header_name}' (case-insensitive) in --header-env."
            )
        if not _ENV_VAR_NAME_RE.match(env_var):
            raise RemoteTransportError(f"Invalid environment variable name '{env_var}' in --header-env.")
        if env_var not in env or env[env_var] == "":
            raise RemoteTransportError(
                f"Environment variable '{env_var}' required by --header-env for header '{header_name}' is not set or empty."
            )
        val = env[env_var]
        if not _is_safe_header_value(val):
            raise RemoteTransportError(
                f"Value of environment variable '{env_var}' for header '{header_name}' contains forbidden control or non-latin-1 characters."
            )
        seen_lower.add(hdr_low)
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
            if self._pending_cr:
                self._pending_cr = False
                if text[i] == "\n":
                    i += 1
                    continue
            pos_r = text.find("\r", i)
            pos_n = text.find("\n", i)
            if pos_r == -1 and pos_n == -1:
                seg = text[i:]
                self._line_buf += seg
                self._line_bytes += len(seg.encode("utf-8"))
                if self._line_bytes > self.max_event_bytes:
                    raise FrameTooLargeError(
                        f"SSE line exceeded maximum allowed size of {self.max_event_bytes} bytes."
                    )
                break
            if pos_r == -1:
                end = pos_n
                is_cr = False
            elif pos_n == -1:
                end = pos_r
                is_cr = True
            elif pos_r < pos_n:
                end = pos_r
                is_cr = True
            else:
                end = pos_n
                is_cr = False
            if end > i:
                seg = text[i:end]
                self._line_buf += seg
                self._line_bytes += len(seg.encode("utf-8"))
                if self._line_bytes > self.max_event_bytes:
                    raise FrameTooLargeError(
                        f"SSE line exceeded maximum allowed size of {self.max_event_bytes} bytes."
                    )
            ev = self._process_line(self._line_buf)
            self._line_buf = ""
            if ev is not None:
                events.append(ev)
            self._pending_cr = is_cr
            i = end + 1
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


_VALID_TRANSPORTS = frozenset({"auto", "streamable-http", "sse"})
_VALID_AUTH_MODES = frozenset({"auto", "oauth", "none"})
_SENTINEL_FALLBACK_SSE = object()
_SENTINEL_STREAM_EOF = object()


def _make_connection(
    url: str,
    timeout: float,
    ssl_context: ssl.SSLContext,
) -> tuple[http.client.HTTPConnection, str]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    if not host:
        raise RemoteTransportError("Remote MCP URL missing hostname.")
    port = parsed.port
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    if scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host,
            port=port if port is not None else 443,
            timeout=timeout,
            context=ssl_context,
        )
    elif scheme == "http":
        conn = http.client.HTTPConnection(
            host,
            port=port if port is not None else 80,
            timeout=timeout,
        )
    else:
        raise RemoteTransportError(f"Unsupported remote MCP URL scheme '{scheme}'.")
    return conn, target


def _safe_call(loop: asyncio.AbstractEventLoop, fn: Any, *args: Any) -> None:
    try:
        loop.call_soon_threadsafe(fn, *args)
    except RuntimeError:
        # Event loop already closed during teardown.
        pass


def _describe_redirect(base_url: str, location: str | None) -> str:
    if not location:
        return (
            f"[TaintSeal] Remote MCP server returned redirect without Location header; "
            f"refused without forwarding credentials ({sanitize_url(base_url)})."
        )
    try:
        resolved = assert_same_origin(base_url, location)
    except RemoteTransportError:
        try:
            joined = urljoin(base_url, location.strip())
            safe_loc = sanitize_url(joined)
        except ValueError:
            safe_loc = "<malformed>"
        return (
            f"[TaintSeal] Refused cross-origin redirect from '{sanitize_url(base_url)}' "
            f"to '{safe_loc}'; credentials were NOT forwarded."
        )
    return (
        f"[TaintSeal] Refused HTTP redirect from '{sanitize_url(base_url)}' "
        f"to '{sanitize_url(resolved)}'; redirects are disabled for safety."
    )


def _format_auth_error(status: int, url: str, www_auth: str | None) -> str:
    meta = parse_www_authenticate(www_auth)
    parts = [
        f"[TaintSeal] Remote MCP server '{sanitize_url(url)}' returned HTTP {status}."
    ]
    if meta.get("realm"):
        parts.append(f"realm={meta['realm']}.")
    if meta.get("error"):
        parts.append(f"error={meta['error']}.")
    if meta.get("resource_metadata"):
        parts.append(f"OAuth resource_metadata={meta['resource_metadata']}.")
    parts.append(
        f"Run 'taintseal auth login --url {sanitize_url(url)}' for OAuth 2.1 "
        "or configure static credentials via --header-env HEADER=ENV_VAR."
    )
    return " ".join(parts)


class MCPRemoteProxy:
    """Zero-daemon stdio <-> Remote HTTP/SSE MCP proxy sharing MCPMessageInterceptor."""

    def __init__(
        self,
        server_name: str,
        url: str,
        engine: PolicyEngine,
        profile: str,
        session_key: str,
        *,
        transport: str = "auto",
        headers: dict[str, str] | None = None,
        timeout: float = 30.0,
        ssl_context: ssl.SSLContext | None = None,
        auth_mode: str = "auto",
        token_store: OAuthTokenStore | None = None,
    ) -> None:
        if transport not in _VALID_TRANSPORTS:
            raise RemoteTransportError(
                f"Invalid transport '{transport}' (expected one of: auto, streamable-http, sse)."
            )
        if auth_mode not in _VALID_AUTH_MODES:
            raise RemoteTransportError(
                f"Invalid auth mode '{auth_mode}' (expected one of: auto, oauth, none)."
            )
        if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise RemoteTransportError("Timeout must be a finite positive number.")
        validate_remote_url(url)

        self._headers = dict(headers) if headers else {}
        self._has_static_auth = any(k.lower() == "authorization" for k in self._headers)
        if auth_mode == "oauth" and self._has_static_auth:
            raise RemoteTransportError("Cannot combine --auth oauth with static Authorization header.")
        if auth_mode == "oauth" and token_store is None:
            raise RemoteTransportError("OAuth token store is required when auth_mode='oauth'.")

        from taintseal.oauth import (
            OAuthError,
            canonicalize_resource_url,
            is_loopback_host,
            validate_oauth_endpoint_url,
        )

        canonical_res = canonicalize_resource_url(url)
        if auth_mode == "oauth":
            target_lb = is_loopback_host(urlsplit(canonical_res).hostname or "")
            try:
                validate_oauth_endpoint_url(
                    canonical_res,
                    allow_http_loopback=target_lb,
                    allow_loopback_host=target_lb,
                )
            except OAuthError as exc:
                raise RemoteTransportError(str(exc)) from exc

        self.server_name = server_name
        self.url = url
        self.engine = engine
        self.profile = profile
        self.session_key = session_key
        self.transport = transport
        self.auth_mode = auth_mode
        self.timeout = float(timeout)
        self._token_store = token_store
        self._canonical_resource = canonical_res
        self._oauth_lock = threading.Lock()
        self._oauth_token: str | None = None
        self._ssl_context = ssl_context if ssl_context is not None else ssl.create_default_context()

        self._interceptor = MCPMessageInterceptor(server_name, engine, profile, session_key)
        self._write_lock = asyncio.Lock()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._post_semaphore = asyncio.Semaphore(64)
        self._stop_event = threading.Event()
        self._init_lock = asyncio.Lock()
        self._sse_start_lock = asyncio.Lock()

        self._active_mode: str = "sse" if transport == "sse" else "streamable-http"
        self._mcp_session_id: str | None = None
        self._protocol_version: str | None = None
        self._sse_post_url: str | None = None
        self._sse_started = False
        self._sse_failed_reason: str | None = None
        self._sse_thread: threading.Thread | None = None
        self._sse_sock: socket.socket | None = None
        self._sse_sock_lock = threading.Lock()

    def _ensure_oauth_token_sync(
        self,
        *,
        force_refresh: bool = False,
        failed_token: str | None = None,
    ) -> str | None:
        """Load cached OAuth token and perform at most one coalesced silent refresh (never opens browser)."""
        if self.auth_mode == "none" or self._has_static_auth or self._token_store is None:
            return None
        from taintseal.oauth import (
            OAuthError,
            OAuthRequiredError,
            OAuthStoreError,
            is_loopback_host,
            refresh_oauth_token,
            validate_oauth_endpoint_url,
        )

        safe_url = sanitize_url(self.url)
        with self._oauth_lock:
            try:
                rec = self._token_store.get(self._canonical_resource)
            except OAuthStoreError as exc:
                self._oauth_token = None
                raise OAuthRequiredError(
                    f"[TaintSeal] OAuth token store error for '{safe_url}': {exc} "
                    f"Run: taintseal auth login --url {safe_url}"
                ) from exc
            if rec is None:
                self._oauth_token = None
                if self.auth_mode == "oauth":
                    raise OAuthRequiredError(
                        f"[TaintSeal] OAuth authentication required for '{safe_url}'. "
                        f"Run: taintseal auth login --url {safe_url}"
                    )
                return None
            target_lb = is_loopback_host(urlsplit(self._canonical_resource).hostname or "")
            try:
                validate_oauth_endpoint_url(
                    self._canonical_resource,
                    allow_http_loopback=target_lb,
                    allow_loopback_host=target_lb,
                )
            except OAuthError as exc:
                self._oauth_token = None
                raise OAuthRequiredError(
                    f"[TaintSeal] Refusing to send OAuth Bearer token over insecure URL '{safe_url}': {exc}"
                ) from exc
            if (
                force_refresh
                and failed_token is not None
                and rec.access_token != failed_token
                and not rec.is_expired(skew_seconds=0.0)
            ):
                self._oauth_token = rec.access_token
                return rec.access_token
            if force_refresh or rec.is_expired(skew_seconds=60.0):
                try:
                    rec = refresh_oauth_token(
                        rec,
                        self._token_store,
                        timeout=self.timeout,
                        ssl_context=self._ssl_context,
                    )
                except OAuthError as exc:
                    self._oauth_token = None
                    raise OAuthRequiredError(
                        f"[TaintSeal] OAuth token refresh failed for '{safe_url}' ({exc}). "
                        f"Run: taintseal auth login --url {safe_url}"
                    ) from exc
            self._oauth_token = rec.access_token
            return rec.access_token

    def _request_headers(
        self,
        *,
        accept: str,
        content_type: str | None = None,
        bearer_token: str | None = None,
    ) -> dict[str, str]:
        """Build outbound headers (single hook point for V1.4b OAuth 2.1 token injection)."""
        hdrs: dict[str, str] = {"Accept": accept}
        if content_type is not None:
            hdrs["Content-Type"] = content_type
        hdrs.update(self._headers)
        if not self._has_static_auth:
            tok = bearer_token if bearer_token is not None else self._oauth_token
            if tok:
                hdrs["Authorization"] = f"Bearer {tok}"
        sid = self._mcp_session_id
        if sid:
            hdrs["Mcp-Session-Id"] = sid
        pver = self._protocol_version
        if pver:
            hdrs["MCP-Protocol-Version"] = pver
        return hdrs

    def _spawn_bg(self, coro: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)
        return task

    async def _write_host(self, host_stdout: Any, obj: dict[str, Any]) -> None:
        async with self._write_lock:
            host_stdout.write(_json_line(obj))
            drain = getattr(host_stdout, "drain", None)
            if drain is not None:
                await drain()

    async def _dispatch_actions(
        self,
        actions: InterceptorActions,
        host_stdout: Any,
        *,
        concurrent_server: bool = False,
    ) -> None:
        for text in actions.stderr_logs:
            _log_stderr(text)
        for obj in actions.to_host:
            await self._write_host(host_stdout, obj)
        for obj in actions.to_server:
            if concurrent_server:
                self._spawn_bg(self._send_to_server(obj, host_stdout))
            else:
                await self._send_to_server(obj, host_stdout)

    async def _fail_all_pending(self, host_stdout: Any, message: str) -> None:
        ids: list[Any] = [
            *list(self._interceptor._pending_requests.keys()),
            *list(self._interceptor._internal_ids),
        ]
        for msg_id in ids:
            await self._dispatch_actions(
                self._interceptor.fail_pending_request(msg_id, -32001, message),
                host_stdout,
            )

    def _record_init_metadata(self, payload: Any, resp_headers: Mapping[str, str] | None = None) -> None:
        if resp_headers:
            sid = resp_headers.get("Mcp-Session-Id") or resp_headers.get("mcp-session-id")
            if sid is not None and _is_safe_header_value(sid):
                sid_s = sid.strip(" ")
                if sid_s:
                    self._mcp_session_id = sid_s
            pver = resp_headers.get("MCP-Protocol-Version") or resp_headers.get("mcp-protocol-version")
            if pver is not None and _is_safe_header_value(pver):
                pver_s = pver.strip(" ")
                if pver_s:
                    self._protocol_version = pver_s
        if isinstance(payload, dict):
            result = payload.get("result")
            if isinstance(result, dict) and isinstance(result.get("protocolVersion"), str):
                raw_pv = result["protocolVersion"]
                if _is_safe_header_value(raw_pv):
                    pv = raw_pv.strip(" ")
                    if pv:
                        self._protocol_version = pv

    async def _handle_sse_event_data(
        self,
        ev: SSEEvent,
        host_stdout: Any,
        *,
        pending_req_id: Any = None,
    ) -> bool:
        if ev.event != "message":
            return False
        data = ev.data.strip()
        if not data:
            return False
        try:
            payload = json.loads(data)
        except json.JSONDecodeError:
            _log_stderr(f"Dropped malformed SSE JSON event from '{self.server_name}'.")
            return False
        self._record_init_metadata(payload)
        delivered = (
            pending_req_id is not None
            and isinstance(payload, dict)
            and payload.get("id") == pending_req_id
            and ("result" in payload or "error" in payload)
        )
        await self._dispatch_actions(
            self._interceptor.handle_server_payload(payload, pending_req_id=pending_req_id),
            host_stdout,
            concurrent_server=True,
        )
        return delivered

    async def _start_legacy_sse(self, host_stdout: Any) -> str | None:
        """Open Legacy HTTP+SSE GET stream and wait for same-origin event: endpoint."""
        async with self._sse_start_lock:
            return await self._start_legacy_sse_locked(host_stdout)

    async def _start_legacy_sse_locked(self, host_stdout: Any) -> str | None:
        if self._sse_started and self._sse_post_url is not None:
            return None
        if self._sse_failed_reason is not None:
            return self._sse_failed_reason

        loop = asyncio.get_running_loop()
        ready_fut: asyncio.Future[str | None] = loop.create_future()
        event_queue: asyncio.Queue[Any] = asyncio.Queue()

        def _sse_worker() -> None:
            conn: http.client.HTTPConnection | None = None
            resp: http.client.HTTPResponse | None = None
            parser = SSEParser(max_event_bytes=_MAX_FRAME_BYTES)
            endpoint_resolved = False

            def _fail_ready(reason: str) -> None:
                if not endpoint_resolved:
                    _safe_call(
                        loop,
                        lambda: None if ready_fut.done() else ready_fut.set_result(reason),
                    )

            try:
                from taintseal.oauth import OAuthRequiredError

                try:
                    bearer = self._ensure_oauth_token_sync(force_refresh=False)
                except OAuthRequiredError as exc:
                    _fail_ready(str(exc))
                    return

                for attempt in range(2):
                    conn, target = _make_connection(self.url, self.timeout, self._ssl_context)
                    hdrs = self._request_headers(accept="text/event-stream", bearer_token=bearer)
                    conn.request("GET", target, headers=hdrs)
                    resp = conn.getresponse()
                    status = resp.status
                    if 300 <= status < 400:
                        loc = resp.getheader("Location")
                        _fail_ready(_describe_redirect(self.url, loc))
                        return
                    if status == 401 and bearer is not None and attempt == 0:
                        try:
                            resp.close()
                        except Exception:
                            pass
                        resp = None
                        try:
                            conn.close()
                        except Exception:
                            pass
                        conn = None
                        try:
                            bearer = self._ensure_oauth_token_sync(force_refresh=True, failed_token=bearer)
                        except OAuthRequiredError as exc:
                            _fail_ready(str(exc))
                            return
                        continue
                    if status in (401, 403):
                        _fail_ready(_format_auth_error(status, self.url, resp.getheader("WWW-Authenticate")))
                        return
                    if status != 200:
                        _fail_ready(
                            f"[TaintSeal] Legacy SSE endpoint '{sanitize_url(self.url)}' returned HTTP {status}."
                        )
                        return
                    break
                if resp is None or conn is None:
                    raise RuntimeError("Legacy SSE HTTP response unavailable.")

                # Wait for event: endpoint with initial timeout; then switch to blocking read.
                while not self._stop_event.is_set():
                    chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                    if not chunk:
                        break
                    for ev in parser.feed(chunk):
                        if not endpoint_resolved and ev.event == "endpoint":
                            try:
                                post_url = assert_same_origin(self.url, ev.data)
                            except RemoteTransportError as exc:
                                _fail_ready(f"[TaintSeal] {exc}")
                                return
                            self._sse_post_url = post_url
                            endpoint_resolved = True
                            # Switch socket to blocking (no timeout) so idle SSE streams never
                            # poison SocketIO._timeout_occurred; shutdown unblocks via sock.shutdown().
                            raw_sock = getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
                            active_sock = raw_sock or conn.sock
                            if active_sock is not None:
                                try:
                                    active_sock.settimeout(None)
                                except OSError:
                                    pass
                                with self._sse_sock_lock:
                                    self._sse_sock = active_sock
                            _safe_call(
                                loop,
                                lambda: None if ready_fut.done() else ready_fut.set_result(None),
                            )
                        elif endpoint_resolved:
                            _safe_call(loop, event_queue.put_nowait, ev)
                    if endpoint_resolved:
                        break

                if not endpoint_resolved:
                    _fail_ready(
                        f"[TaintSeal] Legacy SSE stream '{sanitize_url(self.url)}' closed before sending event: endpoint."
                    )
                    return

                while not self._stop_event.is_set():
                    chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                    if not chunk:
                        break
                    for ev in parser.feed(chunk):
                        _safe_call(loop, event_queue.put_nowait, ev)

                if not self._stop_event.is_set():
                    for ev in parser.flush():
                        _safe_call(loop, event_queue.put_nowait, ev)
            except FrameTooLargeError:
                msg = f"[TaintSeal] Legacy SSE frame exceeded maximum of {_MAX_FRAME_BYTES} bytes."
                if not endpoint_resolved:
                    _fail_ready(msg)
                else:
                    _safe_call(loop, event_queue.put_nowait, RemoteTransportError(msg))
            except ssl.SSLCertVerificationError:
                msg = (
                    f"[TaintSeal] TLS certificate verification failed for '{sanitize_url(self.url)}'."
                )
                if not endpoint_resolved:
                    _fail_ready(msg)
                else:
                    _safe_call(loop, event_queue.put_nowait, RemoteTransportError(msg))
            except RemoteTransportError as exc:
                msg = f"[TaintSeal] {exc}"
                if not endpoint_resolved:
                    _fail_ready(msg)
                else:
                    _safe_call(loop, event_queue.put_nowait, RemoteTransportError(msg))
            except Exception as exc:
                msg = f"[TaintSeal] Legacy SSE connection error on '{sanitize_url(self.url)}': {type(exc).__name__}."
                if not endpoint_resolved:
                    _fail_ready(msg)
                else:
                    _safe_call(loop, event_queue.put_nowait, RemoteTransportError(msg))
            finally:
                with self._sse_sock_lock:
                    self._sse_sock = None
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                _safe_call(loop, event_queue.put_nowait, _SENTINEL_STREAM_EOF)

        async def _consume_sse_events() -> None:
            while True:
                item = await event_queue.get()
                if item is _SENTINEL_STREAM_EOF:
                    if not self._stop_event.is_set():
                        self._sse_failed_reason = (
                            f"[TaintSeal] Legacy SSE stream '{sanitize_url(self.url)}' disconnected unexpectedly."
                        )
                        await self._fail_all_pending(host_stdout, self._sse_failed_reason)
                    return
                if isinstance(item, RemoteTransportError):
                    self._sse_failed_reason = str(item)
                    await self._fail_all_pending(host_stdout, str(item))
                    return
                await self._handle_sse_event_data(item, host_stdout)

        self._sse_thread = threading.Thread(target=_sse_worker, daemon=True)
        self._sse_thread.start()
        err = await ready_fut
        if err is not None:
            self._sse_failed_reason = err
            return err
        self._sse_started = True
        self._spawn_bg(_consume_sse_events())
        return None

    async def _post_json(
        self,
        target_url: str,
        msg: dict[str, Any],
        host_stdout: Any,
        *,
        allow_auto_fallback: bool = False,
    ) -> Any:
        async with self._post_semaphore:
            return await self._post_json_inner(target_url, msg, host_stdout, allow_auto_fallback=allow_auto_fallback)

    async def _post_json_inner(
        self,
        target_url: str,
        msg: dict[str, Any],
        host_stdout: Any,
        *,
        allow_auto_fallback: bool = False,
    ) -> Any:
        """Send one JSON-RPC POST and stream JSON or SSE responses back to the event loop."""
        req_id = msg.get("id")
        expects_response = isinstance(msg.get("method"), str) and req_id is not None
        body_bytes = json.dumps(msg, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[Any] = asyncio.Queue()

        def _worker() -> None:
            conn: http.client.HTTPConnection | None = None
            resp: http.client.HTTPResponse | None = None
            try:
                from taintseal.oauth import OAuthRequiredError

                try:
                    bearer = self._ensure_oauth_token_sync(force_refresh=False)
                except OAuthRequiredError as exc:
                    _safe_call(loop, q.put_nowait, ("error", str(exc)))
                    return

                resp_hdrs: dict[str, str] = {}
                status = 0
                for attempt in range(2):
                    conn, target = _make_connection(target_url, self.timeout, self._ssl_context)
                    hdrs = self._request_headers(
                        accept="application/json, text/event-stream",
                        content_type="application/json",
                        bearer_token=bearer,
                    )
                    conn.request("POST", target, body=body_bytes, headers=hdrs)
                    resp = conn.getresponse()
                    status = resp.status
                    resp_hdrs = {k: v for k, v in resp.getheaders()}

                    if 300 <= status < 400:
                        _safe_call(
                            loop,
                            q.put_nowait,
                            ("error", _describe_redirect(target_url, resp.getheader("Location"))),
                        )
                        return

                    if status == 401 and bearer is not None and attempt == 0:
                        try:
                            resp.close()
                        except Exception:
                            pass
                        resp = None
                        try:
                            conn.close()
                        except Exception:
                            pass
                        conn = None
                        try:
                            bearer = self._ensure_oauth_token_sync(force_refresh=True, failed_token=bearer)
                        except OAuthRequiredError as exc:
                            _safe_call(loop, q.put_nowait, ("error", str(exc)))
                            return
                        continue

                    if status in (401, 403):
                        _safe_call(
                            loop,
                            q.put_nowait,
                            ("error", _format_auth_error(status, target_url, resp.getheader("WWW-Authenticate"))),
                        )
                        return
                    break
                if resp is None or conn is None:
                    raise RuntimeError("Streamable HTTP response unavailable.")

                if allow_auto_fallback and status in (405, 404, 400):
                    _safe_call(loop, q.put_nowait, ("fallback", None))
                    return

                if status == 404 and self._mcp_session_id:
                    _safe_call(loop, q.put_nowait, ("session_expired", None))
                    return

                if status in (202, 204):
                    _safe_call(loop, q.put_nowait, ("headers", resp_hdrs))
                    return

                if not (200 <= status < 300):
                    _safe_call(
                        loop,
                        q.put_nowait,
                        (
                            "error",
                            f"[TaintSeal] Remote MCP server '{sanitize_url(target_url)}' returned HTTP {status}.",
                        ),
                    )
                    return

                _safe_call(loop, q.put_nowait, ("headers", resp_hdrs))
                ctype = (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
                if ctype == "text/event-stream":
                    parser = SSEParser(max_event_bytes=_MAX_FRAME_BYTES)
                    while not self._stop_event.is_set():
                        chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                        if not chunk:
                            break
                        for ev in parser.feed(chunk):
                            _safe_call(loop, q.put_nowait, ("sse", ev))
                    for ev in parser.flush():
                        _safe_call(loop, q.put_nowait, ("sse", ev))
                    return

                raw = _read_bounded(resp, max_bytes=_MAX_FRAME_BYTES)
                if not raw.strip():
                    return
                try:
                    payload = json.loads(raw.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    _safe_call(
                        loop,
                        q.put_nowait,
                        (
                            "error",
                            f"[TaintSeal] Remote MCP server '{sanitize_url(target_url)}' returned malformed JSON.",
                        ),
                    )
                    return
                _safe_call(loop, q.put_nowait, ("json", payload))
            except FrameTooLargeError:
                _safe_call(
                    loop,
                    q.put_nowait,
                    (
                        "error",
                        f"[TaintSeal] Remote MCP response exceeded maximum allowed size of {_MAX_FRAME_BYTES} bytes.",
                    ),
                )
            except ssl.SSLCertVerificationError:
                _safe_call(
                    loop,
                    q.put_nowait,
                    (
                        "error",
                        f"[TaintSeal] TLS certificate verification failed for '{sanitize_url(target_url)}'.",
                    ),
                )
            except RemoteTransportError as exc:
                _safe_call(loop, q.put_nowait, ("error", f"[TaintSeal] {exc}"))
            except Exception as exc:
                _safe_call(
                    loop,
                    q.put_nowait,
                    (
                        "error",
                        f"[TaintSeal] Remote MCP request error on '{sanitize_url(target_url)}': {type(exc).__name__}.",
                    ),
                )
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                _safe_call(loop, q.put_nowait, ("done", None))

        threading.Thread(target=_worker, daemon=True).start()

        response_delivered = False
        error_emitted = False
        while True:
            kind, value = await q.get()
            if kind == "done":
                if (
                    self._active_mode == "streamable-http"
                    and expects_response
                    and not response_delivered
                    and not error_emitted
                ):
                    await self._dispatch_actions(
                        self._interceptor.fail_pending_request(
                            req_id,
                            -32001,
                            f"[TaintSeal] Remote MCP server '{sanitize_url(target_url)}' ended request without a matching JSON-RPC response.",
                        ),
                        host_stdout,
                    )
                return None
            if kind == "fallback":
                return _SENTINEL_FALLBACK_SSE
            if kind == "headers":
                self._record_init_metadata(None, value)
                continue
            if kind == "session_expired":
                error_emitted = True
                self._mcp_session_id = None
                await self._dispatch_actions(
                    self._interceptor.fail_pending_request(
                        req_id,
                        -32001,
                        f"[TaintSeal] Remote MCP session expired on '{sanitize_url(target_url)}'.",
                    ),
                    host_stdout,
                )
                continue
            if kind == "error":
                error_emitted = True
                await self._dispatch_actions(
                    self._interceptor.fail_pending_request(req_id, -32001, str(value)),
                    host_stdout,
                )
                continue
            if kind == "sse":
                if await self._handle_sse_event_data(value, host_stdout, pending_req_id=req_id):
                    response_delivered = True
                continue
            if kind == "json":
                self._record_init_metadata(value)
                if (
                    req_id is not None
                    and isinstance(value, dict)
                    and value.get("id") == req_id
                    and ("result" in value or "error" in value)
                ):
                    response_delivered = True
                await self._dispatch_actions(
                    self._interceptor.handle_server_payload(value, pending_req_id=req_id),
                    host_stdout,
                    concurrent_server=True,
                )

    async def _send_to_server(self, msg: dict[str, Any], host_stdout: Any) -> None:
        req_id = msg.get("id")
        is_init = msg.get("method") == "initialize"

        if self._active_mode == "sse":
            err = await self._start_legacy_sse(host_stdout)
            if err is not None:
                await self._dispatch_actions(
                    self._interceptor.fail_pending_request(req_id, -32001, err),
                    host_stdout,
                )
                return
            if self._sse_post_url is None:
                raise RuntimeError("Legacy SSE endpoint URL was not resolved.")
            await self._post_json(self._sse_post_url, msg, host_stdout, allow_auto_fallback=False)
            return

        if is_init:
            async with self._init_lock:
                allow_fb = self.transport == "auto" and not self._mcp_session_id
                res = await self._post_json(self.url, msg, host_stdout, allow_auto_fallback=allow_fb)
                if res is _SENTINEL_FALLBACK_SSE:
                    self._active_mode = "sse"
                    err = await self._start_legacy_sse(host_stdout)
                    if err is not None:
                        await self._dispatch_actions(
                            self._interceptor.fail_pending_request(req_id, -32001, err),
                            host_stdout,
                        )
                        return
                    if self._sse_post_url is None:
                        raise RuntimeError("Legacy SSE endpoint URL was not resolved.")
                    await self._post_json(self._sse_post_url, msg, host_stdout, allow_auto_fallback=False)
            return

        await self._post_json(self.url, msg, host_stdout, allow_auto_fallback=False)

    def _send_session_delete_sync(self) -> None:
        sid = self._mcp_session_id
        if not sid or self._active_mode != "streamable-http":
            return
        conn: http.client.HTTPConnection | None = None
        try:
            conn, target = _make_connection(self.url, min(self.timeout, 2.0), self._ssl_context)
            hdrs = self._request_headers(accept="*/*")
            conn.request("DELETE", target, headers=hdrs)
            resp = conn.getresponse()
            resp.read(1024)
            resp.close()
        except Exception:
            # Shutdown session cleanup is strictly best-effort.
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    async def run(self, host_stdin: asyncio.StreamReader, host_stdout: Any) -> int:
        try:
            while True:
                raw = await host_stdin.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace")
                actions = self._interceptor.handle_host_raw(line)
                for text in actions.stderr_logs:
                    _log_stderr(text)
                for obj in actions.to_host:
                    await self._write_host(host_stdout, obj)
                for obj in actions.to_server:
                    # Handle initialize directly so subsequent requests see session id / auto-fallback mode.
                    if obj.get("method") == "initialize":
                        await self._send_to_server(obj, host_stdout)
                    else:
                        self._spawn_bg(self._send_to_server(obj, host_stdout))

            # Drain in-flight HTTP/SSE requests briefly on normal host EOF.
            pending = [t for t in list(self._bg_tasks) if not t.done()]
            if pending and self._active_mode != "sse":
                await asyncio.wait(pending, timeout=min(self.timeout, 5.0))
            elif pending and self._active_mode == "sse":
                # Give short-lived POSTs a moment, then stop the background SSE reader.
                await asyncio.sleep(0.05)
        finally:
            self._stop_event.set()
            with self._sse_sock_lock:
                sse_sock = self._sse_sock
            if sse_sock is not None:
                try:
                    sse_sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            for t in list(self._bg_tasks):
                if not t.done():
                    t.cancel()
            if self._bg_tasks:
                await asyncio.gather(*list(self._bg_tasks), return_exceptions=True)
            if self._sse_thread is not None and self._sse_thread.is_alive():
                self._sse_thread.join(timeout=1.5)
            await asyncio.to_thread(self._send_session_delete_sync)
        return 0

