"""Unit and local E2E tests for pure-stdlib MCPRemoteProxy and SSEParser."""

from __future__ import annotations

import pytest

from taintseal.remote_proxy import (
    FrameTooLargeError,
    RemoteTransportError,
    SSEEvent,
    SSEParser,
    _read_bounded,
    assert_same_origin,
    parse_www_authenticate,
    resolve_header_envs,
    sanitize_url,
    validate_remote_url,
)


def test_sanitize_and_validate_remote_url() -> None:
    assert sanitize_url("https://user:pass@mcp.example.com:8443/v1/mcp?token=abc#frag") == (
        "https://mcp.example.com:8443/v1/mcp"
    )
    assert sanitize_url("http://127.0.0.1:9000/sse?api_key=xyz") == "http://127.0.0.1:9000/sse"
    assert sanitize_url("https://[::1]:8443/mcp?secret=1#x") == "https://[::1]:8443/mcp"

    assert validate_remote_url("https://mcp.example.com/mcp") == "https://mcp.example.com/mcp"
    assert validate_remote_url("http://127.0.0.1:8080/sse") == "http://127.0.0.1:8080/sse"

    for bad in (
        "",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "gopher://127.0.0.1:6379/",
        "https:///no-host",
        "https://example.com/mcp\r\nX-Injected: 1",
        "https://example.com/mcp\x00",
        "https://example.com:99999/mcp",
    ):
        with pytest.raises(RemoteTransportError):
            validate_remote_url(bad)


def test_assert_same_origin_accepts_relative_and_rejects_cross_origin_and_userinfo() -> None:
    base = "https://mcp.example.com/sse"
    assert assert_same_origin(base, "/messages?session=1") == "https://mcp.example.com/messages?session=1"
    assert (
        assert_same_origin(base, "https://mcp.example.com:443/messages")
        == "https://mcp.example.com:443/messages"
    )
    assert assert_same_origin("http://127.0.0.1:8000/sse", "http://127.0.0.1:8000/msg") == (
        "http://127.0.0.1:8000/msg"
    )
    assert assert_same_origin("http://example.com:80/sse", "/msg") == "http://example.com:80/msg"

    for bad in (
        "https://evil.example.com/messages",
        "http://mcp.example.com/messages",
        "https://mcp.example.com:8443/messages",
        "http://169.254.169.254/latest/meta-data/",
        "https://user:pass@mcp.example.com/messages",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://mcp.example.com/msg\r\nInject: 1",
    ):
        with pytest.raises(RemoteTransportError):
            assert_same_origin(base, bad)


def test_resolve_header_envs_validates_and_never_leaks_secrets() -> None:
    secret_val = "sk-super-secret-value-999"
    resolved = resolve_header_envs(
        ["Authorization=MCP_AUTH_TOKEN", "X-Tenant-Id=TENANT"],
        environ={"MCP_AUTH_TOKEN": f"Bearer {secret_val}", "TENANT": "acme"},
    )
    assert resolved == {"Authorization": f"Bearer {secret_val}", "X-Tenant-Id": "acme"}

    # Missing env var
    with pytest.raises(RemoteTransportError) as exc_miss:
        resolve_header_envs(["Authorization=MISSING_VAR"], environ={})
    assert "MISSING_VAR" in str(exc_miss.value)

    # Empty env var
    with pytest.raises(RemoteTransportError):
        resolve_header_envs(["Authorization=EMPTY_VAR"], environ={"EMPTY_VAR": ""})

    # Malformed spec
    for bad_spec in ("NoEqualsSign", "=ENV", "Authorization=", "Bad Header=OK", "Authorization=123BAD"):
        with pytest.raises(RemoteTransportError):
            resolve_header_envs([bad_spec], environ={"OK": "v", "123BAD": "v"})

    # CRLF injection in env value must NEVER echo the secret
    crlf_secret = "tok-secret-never-echo\r\nX-Evil: 1"
    with pytest.raises(RemoteTransportError) as exc_crlf:
        resolve_header_envs(["Authorization=BAD_TOK"], environ={"BAD_TOK": crlf_secret})
    assert "tok-secret-never-echo" not in str(exc_crlf.value)
    assert "X-Evil" not in str(exc_crlf.value)

    # Smuggling / reserved headers rejected
    for reserved in ("Host", "Content-Length", "Transfer-Encoding", "Connection", "TE", "Upgrade", "host"):
        with pytest.raises(RemoteTransportError):
            resolve_header_envs([f"{reserved}=OK"], environ={"OK": "val"})


def test_parse_www_authenticate_sanitizes_resource_metadata() -> None:
    assert parse_www_authenticate(None) == {}
    assert parse_www_authenticate("") == {}

    parsed = parse_www_authenticate(
        'Bearer realm="mcp", error="invalid_token", '
        'resource_metadata="https://user:pw@saas.example/.well-known/oauth-protected-resource?tok=secret#f"'
    )
    assert parsed["scheme"] == "Bearer"
    assert parsed["realm"] == "mcp"
    assert parsed["error"] == "invalid_token"
    assert parsed["resource_metadata"] == "https://saas.example/.well-known/oauth-protected-resource"
    assert "secret" not in parsed["resource_metadata"]
    assert "user:pw" not in parsed["resource_metadata"]


def test_sse_parser_split_utf8_multiline_and_crlf() -> None:
    parser = SSEParser()
    text = (
        ": keepalive comment\r\n"
        "event: endpoint\r\n"
        "data: /messages?session=1\r\n"
        "\r\n"
        "id: 42\r"
        "event: message\n"
        "data: {\"line1\":\"安全拦截\"}\r\n"
        "data: 🛡️\r\n"
        "\n"
    )
    raw = text.encode("utf-8")
    events: list[SSEEvent] = []
    # Split every byte to guarantee mid-codepoint UTF-8 and mid-\r\n boundary handling.
    for i in range(len(raw)):
        events.extend(parser.feed(raw[i : i + 1]))
    events.extend(parser.flush())

    assert len(events) == 2
    assert events[0] == SSEEvent(event="endpoint", data="/messages?session=1", event_id=None)
    assert events[1] == SSEEvent(
        event="message",
        data='{"line1":"安全拦截"}\n🛡️',
        event_id="42",
    )


class _ChunkedFakeResp:
    def __init__(self, chunks: list[bytes], content_length: str | None = None) -> None:
        self._chunks = list(chunks)
        self.headers = {"Content-Length": content_length} if content_length is not None else {}

    def getheader(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name, default)

    def read(self, n: int = -1) -> bytes:
        if not self._chunks:
            return b""
        return self._chunks.pop(0)


def test_sse_parser_and_read_bounded_reject_oversize() -> None:
    # (a) Single SSE line with no newline exceeding max_event_bytes
    parser_line = SSEParser(max_event_bytes=32)
    with pytest.raises(FrameTooLargeError):
        parser_line.feed(b"data: " + b"x" * 64)

    # (b) Multi-line SSE event whose cumulative payload exceeds max_event_bytes
    parser_multi = SSEParser(max_event_bytes=32)
    parser_multi.feed(b"data: " + b"a" * 20 + b"\n")
    with pytest.raises(FrameTooLargeError):
        parser_multi.feed(b"data: " + b"b" * 20 + b"\n")

    # (c) Content-Length header exceeds max_bytes (rejected upfront without reading body)
    resp_cl = _ChunkedFakeResp([b"small"], content_length="100")
    with pytest.raises(FrameTooLargeError):
        _read_bounded(resp_cl, max_bytes=32)  # type: ignore[arg-type]

    # (d) Chunked response with no Content-Length exceeds max_bytes
    resp_chunked = _ChunkedFakeResp([b"a" * 20, b"b" * 20])
    with pytest.raises(FrameTooLargeError):
        _read_bounded(resp_chunked, max_bytes=32)  # type: ignore[arg-type]

    # Benign response within cap succeeds
    resp_ok = _ChunkedFakeResp([b"hello ", b"world"])
    assert _read_bounded(resp_ok, max_bytes=32) == b"hello world"  # type: ignore[arg-type]
