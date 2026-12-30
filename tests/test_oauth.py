"""Tests for pure-stdlib MCP OAuth 2.1 PKCE core and 0600 atomic token store."""

from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import json
import os
import stat
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from taintseal.oauth import (
    OAuthError,
    OAuthStoreError,
    OAuthTokenRecord,
    OAuthTokenStore,
    canonicalize_resource_url,
    discover_authorization_server_metadata,
    discover_protected_resource_metadata,
    generate_pkce_pair,
    login_oauth,
    refresh_oauth_token,
    validate_oauth_endpoint_url,
)


class _ReusableThreadingServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _start_server(handler_cls: type[http.server.BaseHTTPRequestHandler]) -> tuple[http.server.ThreadingHTTPServer, str]:
    srv = _ReusableThreadingServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def _http_get(url: str) -> tuple[int, str]:
    parsed = urlsplit(url)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=5)
    try:
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()


def test_token_store_permissions_atomic_write_and_redaction(tmp_path: Path) -> None:
    store_path = tmp_path / "secure_dir" / "oauth_tokens.json"
    store = OAuthTokenStore(store_path)

    # Absent store: read-only ops and delete/clear create ZERO files/dirs.
    assert not store_path.parent.exists()
    assert store.get("https://API.Example.com:443/mcp?foo=bar#frag") is None
    assert store.has_token("https://api.example.com/mcp") is False
    assert store.list_entries() == []
    assert store.delete("https://api.example.com/mcp") is False
    assert store.clear() == 0
    assert not store_path.parent.exists()

    # Canonicalization invariants
    assert canonicalize_resource_url("HTTPS://API.Example.COM:443/") == "https://api.example.com"
    assert canonicalize_resource_url("https://api.example.com:443/mcp?a=1#b") == "https://api.example.com/mcp"
    assert canonicalize_resource_url("http://127.0.0.1:80/sse") == "http://127.0.0.1/sse"
    assert canonicalize_resource_url("http://[::1]:8080/mcp") == "http://[::1]:8080/mcp"

    rec = OAuthTokenRecord(
        resource="https://API.Example.COM:443/mcp?ignored=1",
        issuer="https://auth.example.com",
        token_endpoint="https://auth.example.com/token",
        client_id="cid-123",
        access_token="at-super-secret-xyz",
        refresh_token="rt-super-secret-999",
        client_secret="cs-super-secret-888",
        token_type="Bearer",
        scope="mcp:read",
        expires_at=time.time() + 3600,
        updated_at=time.time(),
    )
    saved = store.save(rec)
    assert saved.resource == "https://api.example.com/mcp"
    assert store_path.exists()

    dir_mode = stat.S_IMODE(os.stat(store_path.parent).st_mode)
    file_mode = stat.S_IMODE(os.stat(store_path).st_mode)
    assert dir_mode == 0o700
    assert file_mode == 0o600

    # No stray temp files left behind (only store JSON and sibling lockfile allowed)
    entries_names = {p.name for p in store_path.parent.iterdir()}
    assert entries_names <= {"oauth_tokens.json", ".oauth_tokens.json.lock"}
    assert "oauth_tokens.json" in entries_names

    loaded = store.get("https://api.example.com/mcp")
    assert loaded is not None
    assert loaded.access_token == "at-super-secret-xyz"
    assert loaded.refresh_token == "rt-super-secret-999"
    assert store.has_token("https://api.example.com/mcp") is True

    # Redaction in repr and safe_summary
    rep = repr(loaded)
    summary = loaded.safe_summary()
    summary_text = json.dumps(summary)
    for secret in ("at-super-secret-xyz", "rt-super-secret-999", "cs-super-secret-888"):
        assert secret not in rep
        assert secret not in summary_text
    assert summary["has_refresh_token"] is True
    assert summary["resource"] == "https://api.example.com/mcp"

    # Reject CRLF access_token on save AND on load (tampered file)
    bad_rec = OAuthTokenRecord(
        resource="https://api.example.com/mcp",
        issuer="https://auth.example.com",
        token_endpoint="https://auth.example.com/token",
        client_id="cid-123",
        access_token="evil\r\nX-Injected: 1",
    )
    with pytest.raises(OAuthStoreError):
        store.save(bad_rec)

    raw_data = json.loads(store_path.read_text(encoding="utf-8"))
    raw_data["entries"]["https://api.example.com/mcp"]["access_token"] = "evil\r\nX-Injected: 1"
    store_path.write_text(json.dumps(raw_data), encoding="utf-8")
    with pytest.raises(OAuthStoreError):
        store.get("https://api.example.com/mcp")

    # Reject corrupt JSON fail-closed without wiping file
    store_path.write_text("{corrupt-json", encoding="utf-8")
    with pytest.raises(OAuthStoreError):
        store.get("https://api.example.com/mcp")
    assert store_path.read_text(encoding="utf-8") == "{corrupt-json"

    # Rebuild cleanly and test delete/clear
    store_path.unlink()
    store.save(rec)
    assert store.delete("https://api.example.com/mcp") is True
    assert store.delete("https://api.example.com/mcp") is False
    store.save(rec)
    assert store.clear() == 1
    assert store.list_entries() == []


def test_oauth_discovery_dcr_pkce_login_roundtrip(tmp_path: Path) -> None:
    events: dict[str, Any] = {
        "dcr_bodies": [],
        "token_bodies": [],
        "auth_queries": [],
        "refresh_count": 0,
    }
    issued_codes: dict[str, dict[str, str]] = {}
    as_holder: dict[str, str] = {}
    rs_holder: dict[str, str] = {}

    class MockOAuthHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            if self.path == "/mcp":
                self.send_response(401)
                self.send_header(
                    "WWW-Authenticate",
                    f'Bearer realm="demo", resource_metadata="{rs_holder["url"]}/.well-known/oauth-protected-resource/mcp", scope="mcp:tools"',
                )
                self.end_headers()
                return
            if self.path == "/register":
                body = json.loads(raw)
                events["dcr_bodies"].append(body)
                self._send_json(201, {"client_id": "dcr-client-1"})
                return
            if self.path == "/token":
                form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
                events["token_bodies"].append(form)
                grant = form.get("grant_type")
                if grant == "authorization_code":
                    code = form.get("code", "")
                    meta = issued_codes.pop(code, None)
                    assert meta is not None
                    assert _s256(form["code_verifier"]) == meta["code_challenge"]
                    assert form["resource"] == f"{rs_holder['url']}/mcp"
                    assert form["client_id"] == meta["client_id"]
                    assert form["redirect_uri"] == meta["redirect_uri"]
                    self._send_json(
                        200,
                        {
                            "access_token": "tok-access-v1",
                            "refresh_token": "tok-refresh-v1",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "scope": "mcp:tools",
                        },
                    )
                    return
                if grant == "refresh_token":
                    events["refresh_count"] += 1
                    assert form["refresh_token"] == "tok-refresh-v1"
                    assert form["resource"] == f"{rs_holder['url']}/mcp"
                    assert form["client_id"] == "dcr-client-1"
                    self._send_json(
                        200,
                        {
                            "access_token": "tok-access-v2",
                            "refresh_token": "tok-refresh-v2",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                        },
                    )
                    return
            self._send_json(404, {"error": "not_found"})

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            if parsed.path == "/.well-known/oauth-protected-resource/mcp":
                self._send_json(
                    200,
                    {
                        "resource": f"{rs_holder['url']}/mcp",
                        "authorization_servers": [as_holder["url"]],
                        "scopes_supported": ["mcp:tools"],
                    },
                )
                return
            if parsed.path == "/.well-known/oauth-authorization-server":
                self._send_json(
                    200,
                    {
                        "issuer": as_holder["url"],
                        "authorization_endpoint": f"{as_holder['url']}/authorize",
                        "token_endpoint": f"{as_holder['url']}/token",
                        "registration_endpoint": f"{as_holder['url']}/register",
                        "code_challenge_methods_supported": ["S256"],
                    },
                )
                return
            self._send_json(404, {"error": "not_found"})

    srv, base_url = _start_server(MockOAuthHandler)
    as_holder["url"] = base_url
    rs_holder["url"] = base_url
    store = OAuthTokenStore(tmp_path / "tokens.json")
    callback_port_holder: dict[str, int] = {}

    def _simulate_browser(auth_url: str) -> None:
        parsed = urlsplit(auth_url)
        q = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        events["auth_queries"].append(q)
        assert q["response_type"] == "code"
        assert q["code_challenge_method"] == "S256"
        assert q["resource"] == f"{base_url}/mcp"
        assert q["scope"] == "mcp:tools"
        code = "auth-code-001"
        issued_codes[code] = {
            "code_challenge": q["code_challenge"],
            "client_id": q["client_id"],
            "redirect_uri": q["redirect_uri"],
        }
        cb_parsed = urlsplit(q["redirect_uri"])
        callback_port_holder["port"] = cb_parsed.port or 0

        def _hit() -> None:
            # First hit /favicon.ico noise -> must get 404 and keep waiting!
            st_fav, _ = _http_get(f"http://127.0.0.1:{cb_parsed.port}/favicon.ico")
            assert st_fav == 404
            st_cb, body_cb = _http_get(f"{q['redirect_uri']}?code={code}&state={q['state']}")
            assert st_cb == 200
            assert "complete" in body_cb.lower() or "success" in body_cb.lower()

        threading.Thread(target=_hit, daemon=True).start()

    try:
        rec = login_oauth(
            f"{base_url}/mcp",
            store,
            open_browser=False,
            login_timeout=10.0,
            on_authorize_url=_simulate_browser,
        )
        assert rec.access_token == "tok-access-v1"
        assert rec.refresh_token == "tok-refresh-v1"
        assert rec.client_id == "dcr-client-1"
        assert len(events["dcr_bodies"]) == 1
        assert events["dcr_bodies"][0]["token_endpoint_auth_method"] == "none"

        # Verify ephemeral loopback callback server is closed immediately.
        import socket

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            with pytest.raises(OSError):
                s.connect(("127.0.0.1", callback_port_holder["port"]))

        # Verify refresh rotates both access & refresh tokens with RFC 8707 resource
        refreshed = refresh_oauth_token(rec, store, timeout=5.0)
        assert refreshed.access_token == "tok-access-v2"
        assert refreshed.refresh_token == "tok-refresh-v2"
        assert events["refresh_count"] == 1
        assert store.get(f"{base_url}/mcp").access_token == "tok-access-v2"
    finally:
        srv.shutdown()
        srv.server_close()


def test_oauth_rejects_missing_s256_and_state_mismatch(tmp_path: Path) -> None:
    token_hits = 0
    dcr_hits = 0
    s256_enabled = False
    base_holder: dict[str, str] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/.well-known/oauth-protected-resource/mcp":
                self._send_json(
                    200,
                    {"resource": f"{base_holder['url']}/mcp", "authorization_servers": [base_holder["url"]]},
                )
                return
            if self.path == "/.well-known/oauth-authorization-server":
                methods = ["S256"] if s256_enabled else ["plain"]
                self._send_json(
                    200,
                    {
                        "issuer": base_holder["url"],
                        "authorization_endpoint": f"{base_holder['url']}/authorize",
                        "token_endpoint": f"{base_holder['url']}/token",
                        "registration_endpoint": f"{base_holder['url']}/register",
                        "code_challenge_methods_supported": methods,
                    },
                )
                return
            self._send_json(404, {})

        def do_POST(self) -> None:
            nonlocal token_hits, dcr_hits
            if self.path == "/register":
                dcr_hits += 1
            if self.path == "/token":
                token_hits += 1
            self._send_json(404, {})

    srv, base_url = _start_server(Handler)
    base_holder["url"] = base_url
    store = OAuthTokenStore(tmp_path / "tokens.json")
    try:
        # 1) Missing S256 -> fail closed before callback/DCR
        browser_called = False

        def _on_auth(_: str) -> None:
            nonlocal browser_called
            browser_called = True

        with pytest.raises(OAuthError, match="S256"):
            login_oauth(f"{base_url}/mcp", store, open_browser=False, on_authorize_url=_on_auth)
        assert browser_called is False
        assert dcr_hits == 0

        # 2) Pre-registered client_id skips DCR, wrong state returns 400 and NEVER calls token_endpoint
        s256_enabled = True

        def _forged_state(auth_url: str) -> None:
            q = {k: v[0] for k, v in parse_qs(urlsplit(auth_url).query).items()}
            assert q["client_id"] == "pre-reg-client"

            def _hit() -> None:
                st, _ = _http_get(f"{q['redirect_uri']}?code=stolen&state=wrong-state")
                assert st == 400

            threading.Thread(target=_hit, daemon=True).start()

        with pytest.raises(OAuthError, match="state"):
            login_oauth(
                f"{base_url}/mcp",
                store,
                client_id="pre-reg-client",
                open_browser=False,
                login_timeout=5.0,
                on_authorize_url=_forged_state,
            )
        assert dcr_hits == 0
        assert token_hits == 0
        assert not (tmp_path / "tokens.json").exists()
    finally:
        srv.shutdown()
        srv.server_close()


def test_oauth_rejects_http_non_loopback_redirects_and_ssrf_endpoints() -> None:
    # 1) Endpoint validator rejects http downgrade, loopback SSRF, and fragments for non-loopback targets
    with pytest.raises(OAuthError):
        validate_oauth_endpoint_url("http://auth.example.com/token", allow_http_loopback=False, allow_loopback_host=False)
    with pytest.raises(OAuthError):
        validate_oauth_endpoint_url("https://127.0.0.1/token", allow_http_loopback=False, allow_loopback_host=False)
    with pytest.raises(OAuthError):
        validate_oauth_endpoint_url("https://localhost:8443/token", allow_http_loopback=False, allow_loopback_host=False)
    with pytest.raises(OAuthError):
        validate_oauth_endpoint_url("https://auth.example.com/token#frag", allow_http_loopback=False, allow_loopback_host=False)
    assert validate_oauth_endpoint_url("https://auth.example.com/token") == "https://auth.example.com/token"
    assert validate_oauth_endpoint_url("http://127.0.0.1:9000/token", allow_http_loopback=True, allow_loopback_host=True)

    # 2) Cross-origin resource_metadata header rejected fail-closed
    with pytest.raises(OAuthError):
        discover_protected_resource_metadata(
            "https://api.example.com/mcp",
            www_authenticate='Bearer resource_metadata="https://evil.example.com/.well-known/oauth-protected-resource"',
        )

    # 3) Mismatched issuer, 302 redirect, and >1 MiB response rejected fail-closed
    mode = {"case": "mismatch"}
    base_holder: dict[str, str] = {}

    class BadASHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if mode["case"] == "mismatch":
                body = json.dumps(
                    {
                        "issuer": "https://other-issuer.example.com",
                        "authorization_endpoint": f"{base_holder['url']}/authorize",
                        "token_endpoint": f"{base_holder['url']}/token",
                        "code_challenge_methods_supported": ["S256"],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if mode["case"] == "redirect":
                self.send_response(302)
                self.send_header("Location", "https://evil.example.com/meta")
                self.end_headers()
                return
            if mode["case"] == "oversized":
                body = b"{" + b"a" * (1_048_576 + 1024) + b"}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

    srv, base_url = _start_server(BadASHandler)
    base_holder["url"] = base_url
    try:
        for case in ("mismatch", "redirect", "oversized"):
            mode["case"] = case
            with pytest.raises(OAuthError):
                discover_authorization_server_metadata(
                    base_url,
                    allow_http_loopback=True,
                    allow_loopback_host=True,
                    timeout=5.0,
                )
    finally:
        srv.shutdown()
        srv.server_close()

    # 4) PKCE pair format invariant
    verifier, challenge = generate_pkce_pair()
    assert 43 <= len(verifier) <= 128
    assert "=" not in challenge
    assert challenge == _s256(verifier)


def test_gate2_fixes_non_loopback_http_ssrf_metadata_and_non_ascii_state(tmp_path: Path) -> None:
    # Critical #1: plaintext non-loopback http:// MCP resource URL rejected before network I/O
    store = OAuthTokenStore(tmp_path / "tokens.json")
    with pytest.raises(OAuthError, match="HTTPS"):
        discover_protected_resource_metadata("http://remote.example.com/mcp")
    with pytest.raises(OAuthError, match="HTTPS"):
        login_oauth("http://remote.example.com/mcp", store, open_browser=False)

    # Critical #2: equivalent loopback / unspecified / non-canonical numeric IPv4 SSRF forms blocked
    ssrf_urls = [
        "https://127.0.0.2/token",
        "https://0.0.0.0/token",
        "https://[::ffff:127.0.0.1]/token",
        "https://[0:0:0:0:0:0:0:1]/token",
        "https://localhost./token",
        "https://sub.localhost/token",
        "https://2130706433/token",
        "https://0x7f000001/token",
        "https://0177.0.0.1/token",
        "https://127.1/token",
        "https://auth.example.com/tenant?x=1",  # Important #3: query string rejected on issuer
    ]
    for bad in ssrf_urls:
        if "?x=1" in bad:
            with pytest.raises(OAuthError):
                discover_authorization_server_metadata(bad, timeout=1.0)
        else:
            with pytest.raises(OAuthError, match="loopback|HTTPS|numeric|invalid|canonical"):
                validate_oauth_endpoint_url(bad, allow_http_loopback=False, allow_loopback_host=False)

    # Important #3: missing/empty/non-string issuer or resource rejected fail-closed
    mode = {"case": "no_issuer"}
    base_holder: dict[str, str] = {}

    class MissingFieldsHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if mode["case"] == "no_issuer":
                body = json.dumps(
                    {
                        "authorization_endpoint": f"{base_holder['url']}/authorize",
                        "token_endpoint": f"{base_holder['url']}/token",
                        "code_challenge_methods_supported": ["S256"],
                    }
                ).encode("utf-8")
            elif mode["case"] == "bad_issuer_type":
                body = json.dumps(
                    {
                        "issuer": 123,
                        "authorization_endpoint": f"{base_holder['url']}/authorize",
                        "token_endpoint": f"{base_holder['url']}/token",
                        "code_challenge_methods_supported": ["S256"],
                    }
                ).encode("utf-8")
            elif mode["case"] == "no_resource":
                body = json.dumps({"authorization_servers": [base_holder["url"]]}).encode("utf-8")
            else:
                body = json.dumps(
                    {
                        "resource": f"{base_holder['url']}/mcp",
                        "authorization_servers": [base_holder["url"]],
                    }
                ).encode("utf-8")
                if self.path.endswith("oauth-authorization-server"):
                    body = json.dumps(
                        {
                            "issuer": base_holder["url"],
                            "authorization_endpoint": f"{base_holder['url']}/authorize",
                            "token_endpoint": f"{base_holder['url']}/token",
                            "code_challenge_methods_supported": ["S256"],
                        }
                    ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv, base_url = _start_server(MissingFieldsHandler)
    base_holder["url"] = base_url
    try:
        for case in ("no_issuer", "bad_issuer_type"):
            mode["case"] = case
            with pytest.raises(OAuthError, match="issuer"):
                discover_authorization_server_metadata(
                    base_url, allow_http_loopback=True, allow_loopback_host=True, timeout=3.0
                )
        mode["case"] = "no_resource"
        with pytest.raises(OAuthError, match="resource"):
            discover_protected_resource_metadata(f"{base_url}/mcp", timeout=3.0)

        # Important #6: non-ASCII state param returns 400 and fails closed immediately (no TypeError hang)
        # AND an idle TCP socket must NOT block /callback!
        import socket

        mode["case"] = "good"
        idle_sock_holder: list[socket.socket] = []

        def _non_ascii_state_cb(auth_url: str) -> None:
            q = {k: v[0] for k, v in parse_qs(urlsplit(auth_url).query).items()}
            cb = urlsplit(q["redirect_uri"])
            # Open an idle TCP connection first to prove ThreadingHTTPServer doesn't stall.
            s = socket.create_connection((cb.hostname or "127.0.0.1", cb.port or 80), timeout=3.0)
            idle_sock_holder.append(s)

            def _hit() -> None:
                st, _ = _http_get(f"{q['redirect_uri']}?code=abc&state=%C3%A9")
                assert st == 400

            threading.Thread(target=_hit, daemon=True).start()

        try:
            with pytest.raises(OAuthError, match="state"):
                login_oauth(
                    f"{base_url}/mcp",
                    store,
                    client_id="cid-nonascii",
                    open_browser=False,
                    login_timeout=5.0,
                    on_authorize_url=_non_ascii_state_cb,
                )
        finally:
            for s in idle_sock_holder:
                s.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_gate2_fixes_token_store_symlink_flock_and_parent_chmod(tmp_path: Path) -> None:
    # Important #9: symlink rejected fail-closed on read
    secret_file = tmp_path / "secret.json"
    secret_file.write_text('{"version":1,"entries":{}}', encoding="utf-8")
    link_path = tmp_path / "oauth_tokens.json"
    os.symlink(secret_file, link_path)
    store_link = OAuthTokenStore(link_path)
    with pytest.raises(OAuthStoreError, match="symlink|regular"):
        store_link.get("https://api.example.com/mcp")

    # Important #9: existing shared parent directory permissions MUST NOT be altered to 0700
    shared_dir = tmp_path / "shared_dir"
    shared_dir.mkdir()
    os.chmod(shared_dir, 0o755)
    store_shared = OAuthTokenStore(shared_dir / "oauth_tokens.json")
    store_shared.save(
        OAuthTokenRecord(
            resource="https://api.example.com/mcp",
            issuer="https://auth.example.com",
            token_endpoint="https://auth.example.com/token",
            client_id="cid",
            access_token="tok-shared-1",
        )
    )
    assert stat.S_IMODE(os.stat(shared_dir).st_mode) == 0o755
    assert stat.S_IMODE(os.stat(shared_dir / "oauth_tokens.json").st_mode) == 0o600

    # Important #4: cross-process concurrent saves preserve all entries (flock RMW)
    import multiprocessing

    mp_store_path = tmp_path / "mp_dir" / "oauth_tokens.json"

    def _worker_save(path_str: str, idx: int) -> None:
        s = OAuthTokenStore(Path(path_str))
        s.save(
            OAuthTokenRecord(
                resource=f"https://srv-{idx}.example.com/mcp",
                issuer="https://auth.example.com",
                token_endpoint="https://auth.example.com/token",
                client_id=f"cid-{idx}",
                access_token=f"tok-mp-{idx}",
            )
        )

    procs = [
        multiprocessing.get_context("fork").Process(target=_worker_save, args=(str(mp_store_path), i))
        for i in range(6)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=10)
        assert p.exitcode == 0

    mp_store = OAuthTokenStore(mp_store_path)
    entries = mp_store.list_entries()
    assert {e.resource for e in entries} == {f"https://srv-{i}.example.com/mcp" for i in range(6)}


def test_v1_4b_minors_raw_prm_userinfo_field_strictness_dup_callback_and_error_sanitization(
    tmp_path: Path,
) -> None:
    # Minor #10: userinfo-spoofed resource_metadata must fail closed BEFORE sanitize_url strips userinfo
    with pytest.raises(OAuthError):
        discover_protected_resource_metadata(
            "https://api.example.com/mcp",
            www_authenticate='Bearer resource_metadata="https://evil.example.com@api.example.com/.well-known/oauth-protected-resource"',
        )

    # Minor #11: expires_at=True, updated_at=True, non-finite updated_at, CTL in refresh_token/client_id/client_secret
    store = OAuthTokenStore(tmp_path / "strict_tokens.json")
    base_kwargs: dict[str, Any] = {
        "resource": "https://api.example.com/mcp",
        "issuer": "https://auth.example.com",
        "token_endpoint": "https://auth.example.com/token",
        "client_id": "cid-ok",
        "access_token": "at-ok",
    }
    bad_records = [
        OAuthTokenRecord(**{**base_kwargs, "expires_at": True}),
        OAuthTokenRecord(**{**base_kwargs, "updated_at": True}),
        OAuthTokenRecord(**{**base_kwargs, "updated_at": float("inf")}),
        OAuthTokenRecord(**{**base_kwargs, "refresh_token": "rt\r\nX-Injected: 1"}),
        OAuthTokenRecord(**{**base_kwargs, "client_secret": "cs\x00bad"}),
        OAuthTokenRecord(**{**base_kwargs, "client_id": "cid\nbad"}),
        OAuthTokenRecord(**{**base_kwargs, "scope": 123}),  # type: ignore[arg-type]
    ]
    for rec in bad_records:
        with pytest.raises(OAuthStoreError):
            store.save(rec)
    assert not (tmp_path / "strict_tokens.json").exists()

    # Minor #12 & #14: ANSI/CTL error code sanitization + duplicate callback query parameters rejected
    base_holder: dict[str, str] = {}
    mode = {"case": "ansi_token"}

    class EdgeHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path.endswith("oauth-protected-resource/mcp"):
                body = json.dumps({"resource": f"{base_holder['url']}/mcp", "authorization_servers": [base_holder["url"]]}).encode("utf-8")
            else:
                body = json.dumps(
                    {
                        "issuer": base_holder["url"],
                        "authorization_endpoint": f"{base_holder['url']}/authorize",
                        "token_endpoint": f"{base_holder['url']}/token",
                        "code_challenge_methods_supported": ["S256"],
                    }
                ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = json.dumps({"error": "bad\x1b[31m_code"}).encode("utf-8")
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv, base_url = _start_server(EdgeHandler)
    base_holder["url"] = base_url
    try:
        # ANSI escape in token endpoint error must NOT survive in raised OAuthError message
        rec = OAuthTokenRecord(
            resource=f"{base_url}/mcp",
            issuer=base_url,
            token_endpoint=f"{base_url}/token",
            client_id="cid",
            access_token="at-old",
            refresh_token="rt-old",
        )
        with pytest.raises(OAuthError) as exc_info:
            refresh_oauth_token(rec, store, timeout=3.0)
        assert "\x1b" not in str(exc_info.value)

        # Duplicate state parameter on callback -> 400 and fail closed
        def _dup_cb(auth_url: str) -> None:
            q = {k: v[0] for k, v in parse_qs(urlsplit(auth_url).query).items()}

            def _hit() -> None:
                st, _ = _http_get(f"{q['redirect_uri']}?code=c1&state={q['state']}&state=evil")
                assert st == 400

            threading.Thread(target=_hit, daemon=True).start()

        with pytest.raises(OAuthError, match="duplicate|state"):
            login_oauth(
                f"{base_url}/mcp",
                store,
                client_id="cid-dup",
                open_browser=False,
                login_timeout=5.0,
                on_authorize_url=_dup_cb,
            )

        # ANSI escape in callback error query param must be sanitized
        def _ansi_cb(auth_url: str) -> None:
            q = {k: v[0] for k, v in parse_qs(urlsplit(auth_url).query).items()}

            def _hit() -> None:
                st, _ = _http_get(f"{q['redirect_uri']}?state={q['state']}&error=access_denied%1b%5b31m")
                assert st == 400

            threading.Thread(target=_hit, daemon=True).start()

        with pytest.raises(OAuthError) as cb_exc:
            login_oauth(
                f"{base_url}/mcp",
                store,
                client_id="cid-ansi",
                open_browser=False,
                login_timeout=5.0,
                on_authorize_url=_ansi_cb,
            )
        assert "\x1b" not in str(cb_exc.value)
    finally:
        srv.shutdown()
        srv.server_close()
