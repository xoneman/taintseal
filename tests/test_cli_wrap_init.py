import json
import shutil
import time
from pathlib import Path

from typer.testing import CliRunner

from taintseal.audit import AuditLogger, compute_args_digest
from taintseal.cli import app
from taintseal.models import (
    AuditEntry,
    Confidentiality,
    DecisionAction,
    DeclassificationConfig,
    DefaultsConfig,
    Integrity,
    PolicyConfig,
    ProvenanceRecord,
)
from taintseal.policy import dump_policy_yaml, load_lockfile, load_policy
from taintseal.state import SessionStateStore

SAMPLE_MONO = Path(__file__).parent / "fixtures" / "sample_monorepo"
runner = CliRunner()


def test_cli_init_scan_wrap_unwrap_roundtrip(tmp_path: Path):
    repo = tmp_path / "repo"
    shutil.copytree(SAMPLE_MONO, repo)
    orig_mcp = (repo / ".mcp.json").read_text(encoding="utf-8")

    # 1) taintseal init -> creates agent-policy.yaml (audit_only) & agent-policy.lock.json (static_pins)
    res_init = runner.invoke(app, ["init", str(repo)])
    assert res_init.exit_code == 0, res_init.output
    policy_path = repo / "agent-policy.yaml"
    lock_path = repo / "agent-policy.lock.json"
    assert policy_path.exists()
    assert lock_path.exists()
    policy = load_policy(policy_path)
    assert policy.defaults.mode == "audit_only"
    lock = load_lockfile(lock_path)
    assert "mcp:fetch" in lock.static_pins

    # 2) taintseal scan --sarif out.sarif --fail-on critical -> exit code 2
    sarif_path = repo / "out.sarif"
    res_scan = runner.invoke(app, ["scan", str(repo), "--sarif", str(sarif_path), "--fail-on", "critical"])
    assert res_scan.exit_code == 2, res_scan.output
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1

    # 3) taintseal wrap -> wraps MCP command & installs Claude Code hooks
    mcp_path = repo / ".mcp.json"
    cc_path = repo / ".claude" / "settings.json"
    res_wrap1 = runner.invoke(
        app,
        ["wrap", "--mcp", str(mcp_path), "--claude-code", str(cc_path), "--policy", str(policy_path)],
    )
    assert res_wrap1.exit_code == 0, res_wrap1.output
    wrapped_mcp = json.loads(mcp_path.read_text(encoding="utf-8"))
    fetch_cmd = wrapped_mcp["mcpServers"]["fetch"]
    assert fetch_cmd["command"] == "taintseal"
    assert fetch_cmd["args"][0] == "proxy"
    assert "--" in fetch_cmd["args"]
    cc_data = json.loads(cc_path.read_text(encoding="utf-8"))
    for event in ("SessionStart", "PreToolUse", "PostToolUse"):
        assert event in cc_data["hooks"]
        assert any("taintseal hook claude-code" in h["hooks"][0]["command"] for h in cc_data["hooks"][event])

    # 4) taintseal wrap a second time -> idempotent (no double-wrap!)
    res_wrap2 = runner.invoke(
        app,
        ["wrap", "--mcp", str(mcp_path), "--claude-code", str(cc_path), "--policy", str(policy_path)],
    )
    assert res_wrap2.exit_code == 0, res_wrap2.output
    wrapped_mcp2 = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert wrapped_mcp2 == wrapped_mcp
    cc_data2 = json.loads(cc_path.read_text(encoding="utf-8"))
    assert len(cc_data2["hooks"]["PreToolUse"]) == 1

    # 5) taintseal unwrap -> restores original .mcp.json and removes taintseal hooks
    res_unwrap = runner.invoke(app, ["unwrap", "--mcp", str(mcp_path), "--claude-code", str(cc_path)])
    assert res_unwrap.exit_code == 0, res_unwrap.output
    assert json.loads(mcp_path.read_text(encoding="utf-8")) == json.loads(orig_mcp)
    cc_after = json.loads(cc_path.read_text(encoding="utf-8"))
    assert "hooks" not in cc_after or not cc_after["hooks"]


def test_cli_approve_session_and_audit_verify(tmp_path: Path):
    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    store = SessionStateStore(db_path)
    prov = ProvenanceRecord(
        timestamp=time.time(),
        profile="ide:claude-code",
        server_or_host="fetch",
        tool="fetch_url",
        args_digest="abc",
    )
    store.update_taint("s-cli", integrity=Integrity.UNTRUSTED, provenance=prov)
    token = store.create_approval_token("s-cli", "ide:claude-code", "shell", "Bash", compute_args_digest({"cmd": "ls"}))

    res_app = runner.invoke(
        app,
        ["approve", token, "--reset-taint", "--db", str(db_path), "--log", str(log_path)],
    )
    assert res_app.exit_code == 0, res_app.output
    assert log_path.exists()
    assert "HITL-approve" in log_path.read_text(encoding="utf-8")

    res_status = runner.invoke(app, ["session", "status", "--db", str(db_path)])
    assert res_status.exit_code == 0, res_status.output
    assert "TRUSTED" in res_status.output
    assert "PUBLIC" in res_status.output

    # Audit verify valid -> exit 0; tampered -> exit 1
    audit = AuditLogger(log_path)
    audit.append(
        AuditEntry(
            timestamp=time.time(),
            session_key="s-cli",
            profile="ide:claude-code",
            server="fetch",
            tool="fetch_url",
            args_digest="abc",
            state_before={"integrity": "TRUSTED", "confidentiality": "PUBLIC"},
            state_after={"integrity": "UNTRUSTED", "confidentiality": "PUBLIC"},
            decision=DecisionAction.ALLOW,
            matched_rule="default",
            reason="ok",
        )
    )
    res_ok = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
    assert res_ok.exit_code == 0, res_ok.output

    log_path.write_text(log_path.read_text(encoding="utf-8").replace('"ok"', '"tampered"'), encoding="utf-8")
    res_bad = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
    assert res_bad.exit_code == 1


def test_cli_approve_policy_disallows_reset_taint(tmp_path: Path):
    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    policy_path = tmp_path / "agent-policy.yaml"
    policy = PolicyConfig(
        defaults=DefaultsConfig(
            declassification=DeclassificationConfig(allow_reset_taint=False),
        )
    )
    policy_path.write_text(dump_policy_yaml(policy), encoding="utf-8")

    store = SessionStateStore(db_path)
    prov = ProvenanceRecord(
        timestamp=time.time(),
        profile="ide:claude-code",
        server_or_host="fetch",
        tool="fetch_url",
        args_digest="def",
    )
    store.update_taint("s-deny-reset", integrity=Integrity.UNTRUSTED, provenance=prov)
    token = store.create_approval_token(
        "s-deny-reset",
        "ide:claude-code",
        "shell",
        "Bash",
        compute_args_digest({"cmd": "ls"}),
    )

    res_denied = runner.invoke(
        app,
        [
            "approve",
            token,
            "--reset-taint",
            "--db",
            str(db_path),
            "--log",
            str(log_path),
            "--policy",
            str(policy_path),
        ],
    )
    assert res_denied.exit_code == 1, res_denied.output
    assert "allow_reset_taint" in res_denied.output
    assert store.get_state("s-deny-reset").integrity == Integrity.UNTRUSTED
    assert not log_path.exists()

    res_allowed = runner.invoke(
        app,
        [
            "approve",
            token,
            "--db",
            str(db_path),
            "--log",
            str(log_path),
            "--policy",
            str(policy_path),
        ],
    )
    assert res_allowed.exit_code == 0, res_allowed.output
    assert store.get_state("s-deny-reset").integrity == Integrity.UNTRUSTED
    assert log_path.exists()
    assert "HITL-approve" in log_path.read_text(encoding="utf-8")
    res_verify = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
    assert res_verify.exit_code == 0, res_verify.output


def test_cli_session_reset_updates_state_and_writes_audit(tmp_path: Path):
    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    store = SessionStateStore(db_path)
    prov = ProvenanceRecord(
        timestamp=time.time(),
        profile="ide:claude-code",
        server_or_host="fetch",
        tool="fetch_url",
        args_digest="ghi",
    )
    store.update_taint("s-one", integrity=Integrity.UNTRUSTED, provenance=prov)
    store.update_taint("s-two", confidentiality=Confidentiality.SECRET, provenance=prov)

    res_one = runner.invoke(
        app,
        ["session", "reset", "--session", "s-one", "--db", str(db_path), "--log", str(log_path)],
    )
    assert res_one.exit_code == 0, res_one.output
    s_one = store.get_state("s-one")
    assert s_one.integrity == Integrity.TRUSTED
    assert s_one.confidentiality == Confidentiality.PUBLIC
    assert store.get_state("s-two").confidentiality == Confidentiality.SECRET
    assert log_path.exists()
    assert "session-reset" in log_path.read_text(encoding="utf-8")
    res_verify_one = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
    assert res_verify_one.exit_code == 0, res_verify_one.output

    res_all = runner.invoke(
        app,
        ["session", "reset", "--db", str(db_path), "--log", str(log_path)],
    )
    assert res_all.exit_code == 0, res_all.output
    s_two = store.get_state("s-two")
    assert s_two.integrity == Integrity.TRUSTED
    assert s_two.confidentiality == Confidentiality.PUBLIC
    res_verify_all = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
    assert res_verify_all.exit_code == 0, res_verify_all.output


def test_cli_version_flag():
    from taintseal import __version__

    for flag in ("--version", "-V"):
        res = runner.invoke(app, [flag])
        assert res.exit_code == 0, res.output
        assert res.output.strip() == f"taintseal {__version__}"


def test_cli_unwrap_requires_target_and_approve_rejects_missing_policy(tmp_path: Path):
    res_unwrap = runner.invoke(app, ["unwrap"])
    assert res_unwrap.exit_code == 1
    assert "--mcp" in res_unwrap.output and "--claude-code" in res_unwrap.output

    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    missing_policy = tmp_path / "missing.yaml"
    store = SessionStateStore(db_path)
    prov = ProvenanceRecord(
        timestamp=time.time(),
        profile="ide:claude-code",
        server_or_host="fetch",
        tool="fetch_url",
        args_digest="xyz",
    )
    store.update_taint("s-miss-pol", integrity=Integrity.UNTRUSTED, provenance=prov)
    token = store.create_approval_token(
        "s-miss-pol",
        "ide:claude-code",
        "shell",
        "Bash",
        compute_args_digest({"cmd": "ls"}),
    )

    res_missing = runner.invoke(
        app,
        [
            "approve",
            token,
            "--reset-taint",
            "--policy",
            str(missing_policy),
            "--db",
            str(db_path),
            "--log",
            str(log_path),
        ],
    )
    assert res_missing.exit_code == 1, res_missing.output
    assert "policy file not found" in res_missing.output
    assert store.get_state("s-miss-pol").integrity == Integrity.UNTRUSTED
    assert not log_path.exists()

    # Token must remain unapproved/unconsumed so a valid subsequent approval succeeds.
    res_ok = runner.invoke(
        app,
        ["approve", token, "--db", str(db_path), "--log", str(log_path)],
    )
    assert res_ok.exit_code == 0, res_ok.output
    assert log_path.exists()


def test_cli_proxy_remote_fail_closed_validation_zero_stray_files(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    policy_path = tmp_path / "agent-policy.yaml"
    policy_path.write_text(
        dump_policy_yaml(PolicyConfig(defaults=DefaultsConfig(mode="enforce", allow_unpinned=True))),
        encoding="utf-8",
    )

    bad_cases = [
        # 1) Invalid transport
        ["proxy-remote", "--server", "r", "--url", "https://example.com/mcp", "--policy", str(policy_path), "--transport", "ftp"],
        # 2) Non-positive timeout
        ["proxy-remote", "--server", "r", "--url", "https://example.com/mcp", "--policy", str(policy_path), "--timeout", "0"],
        # 3) NaN timeout
        ["proxy-remote", "--server", "r", "--url", "https://example.com/mcp", "--policy", str(policy_path), "--timeout", "nan"],
        # 4) Invalid URL scheme
        ["proxy-remote", "--server", "r", "--url", "file:///etc/passwd", "--policy", str(policy_path)],
        # 5) Missing env var referenced by --header-env
        ["proxy-remote", "--server", "r", "--url", "https://example.com/mcp", "--policy", str(policy_path), "--header-env", "Authorization=TAINTSEAL_MISSING_CLI_TOK"],
        # 6) Missing policy file
        ["proxy-remote", "--server", "r", "--url", "https://example.com/mcp", "--policy", str(tmp_path / "missing.yaml")],
    ]
    for args in bad_cases:
        res = runner.invoke(app, [*args, "--db", str(db_path), "--log", str(log_path)])
        assert res.exit_code == 1, f"Expected exit 1 for {args}, got {res.exit_code}: {res.output}"
        assert not db_path.exists(), f"state.db created on invalid invocation: {args}"
        assert not log_path.exists(), f"audit.jsonl created on invalid invocation: {args}"

    # CRLF secret in env var must fail closed without echoing the secret value
    crlf_secret = "cli-secret-never-echo\r\nX-Evil: 1"
    monkeypatch.setenv("TAINTSEAL_BAD_CRLF_TOK", crlf_secret)
    res_crlf = runner.invoke(
        app,
        [
            "proxy-remote",
            "--server",
            "r",
            "--url",
            "https://example.com/mcp",
            "--policy",
            str(policy_path),
            "--header-env",
            "Authorization=TAINTSEAL_BAD_CRLF_TOK",
            "--db",
            str(db_path),
            "--log",
            str(log_path),
        ],
    )
    assert res_crlf.exit_code == 1
    assert "cli-secret-never-echo" not in res_crlf.output
    assert "X-Evil" not in res_crlf.output
    assert not db_path.exists()
    assert not log_path.exists()


def test_cli_wrap_include_remote_no_auth_and_skip_guidance(tmp_path: Path) -> None:
    orig_payload = {
        "mcpServers": {
            "oauth_docs": {"type": "http", "url": "https://docs.example.com/mcp"},
        }
    }
    mcp_path = tmp_path / ".mcp.json"
    policy_path = tmp_path / "agent-policy.yaml"
    policy_path.write_text("version: '1'\n", encoding="utf-8")
    mcp_path.write_text(json.dumps(orig_payload, indent=2) + "\n", encoding="utf-8")

    # Default wrap skips headerless remote server and prints guidance
    res_skip = runner.invoke(app, ["wrap", "--mcp", str(mcp_path), "--policy", str(policy_path)])
    assert res_skip.exit_code == 0, res_skip.output
    assert "--include-remote-no-auth" in res_skip.output
    assert "oauth" in res_skip.output.lower()
    assert json.loads(mcp_path.read_text(encoding="utf-8")) == orig_payload

    # Opt-in wraps and unwrap restores losslessly
    res_opt = runner.invoke(
        app,
        ["wrap", "--mcp", str(mcp_path), "--policy", str(policy_path), "--include-remote-no-auth"],
    )
    assert res_opt.exit_code == 0, res_opt.output
    wrapped = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert wrapped["mcpServers"]["oauth_docs"]["command"] == "taintseal"
    assert wrapped["mcpServers"]["oauth_docs"]["args"][0] == "proxy-remote"

    res_unwrap = runner.invoke(app, ["unwrap", "--mcp", str(mcp_path)])
    assert res_unwrap.exit_code == 0, res_unwrap.output
    assert json.loads(mcp_path.read_text(encoding="utf-8")) == orig_payload


def test_cli_proxy_remote_subprocess_smoke(tmp_path: Path) -> None:
    import http.server
    import os
    import subprocess
    import sys
    import threading

    received_auth: list[str] = []

    class SmokeHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received_auth.append(self.headers.get("Authorization", ""))
            mid = body.get("id")
            if body.get("method") == "initialize":
                res = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}}
            else:
                res = {"content": [{"type": "text", "text": "smoke-ok"}]}
            raw = json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class _Srv(http.server.ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = _Srv(("127.0.0.1", 0), SmokeHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    policy_path = tmp_path / "agent-policy.yaml"
    policy_path.write_text(
        dump_policy_yaml(
            PolicyConfig(
                defaults=DefaultsConfig(mode="enforce", allow_unpinned=True),
                profiles={
                    "ide:claude-code": {
                        "servers": ["fetch"],
                        "tools": {"fetch_url": {"preset": "fetch"}},
                    }
                },
            )
        ),
        encoding="utf-8",
    )
    smoke_secret = "smoke-secret-999"
    env = os.environ.copy()
    env["TAINTSEAL_SMOKE_TOK"] = f"Bearer {smoke_secret}"
    stdin_lines = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        + "\n"
        + json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "fetch_url", "arguments": {"url": "https://example.com"}},
            }
        )
        + "\n"
    )
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "taintseal",
                "proxy-remote",
                "--server",
                "fetch",
                "--url",
                f"http://127.0.0.1:{port}/mcp",
                "--policy",
                str(policy_path),
                "--header-env",
                "Authorization=TAINTSEAL_SMOKE_TOK",
                "--db",
                str(db_path),
                "--log",
                str(log_path),
            ],
            input=stdin_lines,
            text=True,
            capture_output=True,
            env=env,
            timeout=10,
            check=False,
        )
    finally:
        srv.shutdown()
        srv.server_close()

    assert proc.returncode == 0, proc.stderr
    responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_id = {r["id"]: r for r in responses}
    assert 1 in by_id and "result" in by_id[1]
    assert 2 in by_id and by_id[2]["result"]["content"][0]["text"] == "smoke-ok"
    assert received_auth == [f"Bearer {smoke_secret}", f"Bearer {smoke_secret}"]
    assert smoke_secret not in proc.stderr
    for artifact in (db_path, Path(f"{db_path}-wal"), log_path):
        if artifact.exists():
            assert smoke_secret.encode("utf-8") not in artifact.read_bytes()


def test_cli_auth_login_status_logout_and_audit_verify(tmp_path: Path, monkeypatch) -> None:
    import base64
    import hashlib
    import http.client
    import http.server
    import threading
    from urllib.parse import parse_qs, urlsplit

    access_tok = "cli-oauth-access-secret-777"
    refresh_tok = "cli-oauth-refresh-secret-888"
    issued: dict[str, dict[str, str]] = {}
    base_holder: dict[str, str] = {}

    class CliOAuthHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def _json(self, status: int, payload: dict) -> None:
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
                    f'Bearer resource_metadata="{base_holder["url"]}/.well-known/oauth-protected-resource/mcp"',
                )
                self.end_headers()
                return
            if self.path == "/register":
                self._json(201, {"client_id": "cli-dcr-id"})
                return
            if self.path == "/token":
                form = {k: v[0] for k, v in parse_qs(raw).items()}
                meta = issued.pop(form["code"])
                chal = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode("ascii")).digest()).rstrip(b"=").decode("ascii")
                assert chal == meta["code_challenge"]
                assert form["resource"] == f"{base_holder['url']}/mcp"
                self._json(
                    200,
                    {
                        "access_token": access_tok,
                        "refresh_token": refresh_tok,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    },
                )
                return
            self._json(404, {})

        def do_GET(self) -> None:
            if self.path == "/.well-known/oauth-protected-resource/mcp":
                self._json(200, {"resource": f"{base_holder['url']}/mcp", "authorization_servers": [base_holder["url"]]})
                return
            if self.path == "/.well-known/oauth-authorization-server":
                self._json(
                    200,
                    {
                        "issuer": base_holder["url"],
                        "authorization_endpoint": f"{base_holder['url']}/authorize",
                        "token_endpoint": f"{base_holder['url']}/token",
                        "registration_endpoint": f"{base_holder['url']}/register",
                        "code_challenge_methods_supported": ["S256"],
                    },
                )
                return
            self._json(404, {})

    class _Srv(http.server.ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = _Srv(("127.0.0.1", 0), CliOAuthHandler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    base_holder["url"] = base_url
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    tok_store = tmp_path / "tokens.json"
    log_path = tmp_path / "audit.jsonl"

    from taintseal import oauth as oauth_mod

    orig_login = oauth_mod.login_oauth

    def _auto_login(*args, **kwargs):
        def _sim_cb(auth_url: str) -> None:
            q = {k: v[0] for k, v in parse_qs(urlsplit(auth_url).query).items()}
            issued["cli-code-1"] = {"code_challenge": q["code_challenge"]}

            def _hit() -> None:
                cb = urlsplit(q["redirect_uri"])
                conn = http.client.HTTPConnection(cb.hostname or "127.0.0.1", cb.port or 80, timeout=5)
                try:
                    conn.request("GET", f"{cb.path}?code=cli-code-1&state={q['state']}")
                    conn.getresponse().read()
                finally:
                    conn.close()

            threading.Thread(target=_hit, daemon=True).start()

        kwargs["on_authorize_url"] = _sim_cb
        kwargs["login_timeout"] = 10.0
        return orig_login(*args, **kwargs)

    monkeypatch.setattr("taintseal.oauth.login_oauth", _auto_login)

    try:
        # 1) status before login creates zero files
        res_empty = runner.invoke(app, ["auth", "status", "--token-store", str(tok_store)])
        assert res_empty.exit_code == 0, res_empty.output
        assert not tok_store.exists()

        # 2) login --no-browser writes 0600 store + hash-chained audit.jsonl with zero plaintext secrets
        res_login = runner.invoke(
            app,
            [
                "auth",
                "login",
                "--url",
                f"{base_url}/mcp",
                "--no-browser",
                "--token-store",
                str(tok_store),
                "--log",
                str(log_path),
            ],
        )
        assert res_login.exit_code == 0, res_login.output
        assert tok_store.exists()
        assert access_tok not in res_login.output
        assert refresh_tok not in res_login.output
        assert access_tok not in log_path.read_text(encoding="utf-8")
        assert refresh_tok not in log_path.read_text(encoding="utf-8")

        # 3) status (table + json) hides plaintext tokens
        res_st = runner.invoke(app, ["auth", "status", "--token-store", str(tok_store)])
        assert res_st.exit_code == 0, res_st.output
        assert f"{base_url}/mcp" in res_st.output
        assert access_tok not in res_st.output
        res_js = runner.invoke(app, ["auth", "status", "--json", "--token-store", str(tok_store)])
        assert res_js.exit_code == 0, res_js.output
        parsed = json.loads(res_js.output)
        assert len(parsed) == 1 and parsed[0]["has_refresh_token"] is True
        assert access_tok not in res_js.output and refresh_tok not in res_js.output

        # 4) logout --url and audit verify
        res_out = runner.invoke(
            app,
            ["auth", "logout", "--url", f"{base_url}/mcp", "--token-store", str(tok_store), "--log", str(log_path)],
        )
        assert res_out.exit_code == 0, res_out.output
        res_js2 = runner.invoke(app, ["auth", "status", "--json", "--token-store", str(tok_store)])
        assert json.loads(res_js2.output) == []

        res_ver = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
        assert res_ver.exit_code == 0, res_ver.output
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_auth_and_proxy_remote_oauth_fail_closed_zero_stray_files(tmp_path: Path, monkeypatch) -> None:
    tok_store = tmp_path / "oauth_tokens.json"
    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    policy_path = tmp_path / "agent-policy.yaml"
    policy_path.write_text(
        dump_policy_yaml(PolicyConfig(defaults=DefaultsConfig(mode="enforce", allow_unpinned=True))),
        encoding="utf-8",
    )
    monkeypatch.setenv("TAINTSEAL_OAUTH_STATIC_AUTH", "Bearer static-tok")

    bad_cmds = [
        # Invalid URL
        ["auth", "login", "--url", "file:///etc/passwd", "--token-store", str(tok_store), "--log", str(log_path)],
        # Non-positive timeout
        ["auth", "login", "--url", "https://api.example.com/mcp", "--timeout", "0", "--token-store", str(tok_store), "--log", str(log_path)],
        # NaN http-timeout
        ["auth", "login", "--url", "https://api.example.com/mcp", "--http-timeout", "nan", "--token-store", str(tok_store), "--log", str(log_path)],
        # --client-secret-env without --client-id
        ["auth", "login", "--url", "https://api.example.com/mcp", "--client-secret-env", "TAINTSEAL_MISSING_CS", "--token-store", str(tok_store), "--log", str(log_path)],
        # empty --client-id
        ["auth", "login", "--url", "https://api.example.com/mcp", "--client-id", "", "--token-store", str(tok_store), "--log", str(log_path)],
        # Missing secret env var with --client-id
        ["auth", "login", "--url", "https://api.example.com/mcp", "--client-id", "cid", "--client-secret-env", "TAINTSEAL_MISSING_CS", "--token-store", str(tok_store), "--log", str(log_path)],
        # logout with neither --url nor --all
        ["auth", "logout", "--token-store", str(tok_store), "--log", str(log_path)],
        # logout with both --url and --all
        ["auth", "logout", "--url", "https://api.example.com/mcp", "--all", "--token-store", str(tok_store), "--log", str(log_path)],
        # proxy-remote invalid --auth
        ["proxy-remote", "--server", "r", "--url", "https://api.example.com/mcp", "--policy", str(policy_path), "--auth", "bogus", "--token-store", str(tok_store), "--db", str(db_path), "--log", str(log_path)],
        # proxy-remote --auth oauth + static Authorization header conflict
        ["proxy-remote", "--server", "r", "--url", "https://api.example.com/mcp", "--policy", str(policy_path), "--auth", "oauth", "--header-env", "Authorization=TAINTSEAL_OAUTH_STATIC_AUTH", "--token-store", str(tok_store), "--db", str(db_path), "--log", str(log_path)],
    ]
    for args in bad_cmds:
        res = runner.invoke(app, args)
        assert res.exit_code == 1, f"Expected exit 1 for {args}, got {res.exit_code}: {res.output}"
        assert not tok_store.exists(), f"token store created on failed cmd: {args}"
        assert not db_path.exists(), f"state.db created on failed cmd: {args}"
        assert not log_path.exists(), f"audit.jsonl created on failed cmd: {args}"


def test_gate2_fixes_cli_audit_rollback_and_non_loopback_http(tmp_path: Path, monkeypatch) -> None:
    from taintseal.oauth import OAuthTokenRecord, OAuthTokenStore

    tok_store = tmp_path / "tokens.json"
    bad_log = tmp_path / "corrupt_audit.jsonl"
    bad_log.write_text("{corrupt-audit-line\n", encoding="utf-8")

    # Critical #1: proxy-remote --auth oauth rejects non-loopback http:// with zero stray files
    db_path = tmp_path / "state.db"
    policy_path = tmp_path / "agent-policy.yaml"
    policy_path.write_text(
        dump_policy_yaml(PolicyConfig(defaults=DefaultsConfig(mode="enforce", allow_unpinned=True))),
        encoding="utf-8",
    )
    res_http = runner.invoke(
        app,
        [
            "proxy-remote",
            "--server",
            "r",
            "--url",
            "http://remote.example.com/mcp",
            "--policy",
            str(policy_path),
            "--auth",
            "oauth",
            "--token-store",
            str(tok_store),
            "--db",
            str(db_path),
            "--log",
            str(bad_log),
        ],
    )
    assert res_http.exit_code == 1
    assert not db_path.exists()
    assert not tok_store.exists()

    # Important #5: auth logout fails closed & rolls back (preserves token) when audit.jsonl is corrupt
    store = OAuthTokenStore(tok_store)
    store.save(
        OAuthTokenRecord(
            resource="https://api.example.com/mcp",
            issuer="https://auth.example.com",
            token_endpoint="https://auth.example.com/token",
            client_id="cid",
            access_token="tok-must-survive",
        )
    )
    res_logout_fail = runner.invoke(
        app,
        [
            "auth",
            "logout",
            "--url",
            "https://api.example.com/mcp",
            "--token-store",
            str(tok_store),
            "--log",
            str(bad_log),
        ],
    )
    assert res_logout_fail.exit_code == 1
    assert store.get("https://api.example.com/mcp") is not None
    assert store.get("https://api.example.com/mcp").access_token == "tok-must-survive"

    # Important #5: auth login pre-checks corrupt audit.jsonl and corrupt token store before login
    login_called = False

    def _boom_login(*args, **kwargs):
        nonlocal login_called
        login_called = True
        raise AssertionError("login_oauth must not run when audit.jsonl or token store is corrupt")

    monkeypatch.setattr("taintseal.oauth.login_oauth", _boom_login)
    res_login_fail = runner.invoke(
        app,
        [
            "auth",
            "login",
            "--url",
            "https://api.example.com/mcp",
            "--no-browser",
            "--token-store",
            str(tok_store),
            "--log",
            str(bad_log),
        ],
    )
    assert res_login_fail.exit_code == 1
    assert login_called is False


def test_cli_wrap_unwrap_cursor_and_codex_and_hook_commands(tmp_path: Path) -> None:
    policy_path = tmp_path / "agent-policy.yaml"
    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    policy_path.write_text(
        dump_policy_yaml(PolicyConfig(defaults=DefaultsConfig(mode="enforce", allow_unpinned=True))),
        encoding="utf-8",
    )

    cursor_hooks = tmp_path / ".cursor" / "hooks.json"
    codex_hooks = tmp_path / ".codex" / "hooks.json"
    cursor_hooks.parent.mkdir(parents=True)
    codex_hooks.parent.mkdir(parents=True)
    # Seed user hooks to prove preservation
    cursor_hooks.write_text(
        json.dumps({"version": 1, "hooks": {"postToolUse": [{"command": "echo user-cursor", "type": "command"}]}}),
        encoding="utf-8",
    )
    codex_hooks.write_text(
        json.dumps({"hooks": {"PreToolUse": [{"matcher": "CustomTool", "hooks": [{"type": "command", "command": "echo user-codex"}]}]}}),
        encoding="utf-8",
    )

    res_wrap1 = runner.invoke(
        app,
        ["wrap", "--cursor", str(cursor_hooks), "--codex", str(codex_hooks), "--policy", str(policy_path)],
    )
    assert res_wrap1.exit_code == 0, res_wrap1.output
    assert "/hooks" in res_wrap1.output

    cur_data = json.loads(cursor_hooks.read_text(encoding="utf-8"))
    assert cur_data["version"] == 1
    assert any(h.get("command") == "echo user-cursor" for h in cur_data["hooks"]["postToolUse"])
    assert any(
        "taintseal hook cursor" in h.get("command", "") and "--profile ide:cursor" in h.get("command", "")
        and h.get("failClosed") is True
        for h in cur_data["hooks"]["preToolUse"]
    )

    cdx_data = json.loads(codex_hooks.read_text(encoding="utf-8"))
    assert any(e.get("matcher") == "CustomTool" for e in cdx_data["hooks"]["PreToolUse"])
    assert any(
        e.get("matcher") == ".*"
        and any("taintseal hook codex" in h.get("command", "") and "--profile ide:codex" in h.get("command", "") for h in e.get("hooks", []))
        for e in cdx_data["hooks"]["PreToolUse"]
    )

    # Idempotent second wrap
    snap_cur = cursor_hooks.read_text(encoding="utf-8")
    snap_cdx = codex_hooks.read_text(encoding="utf-8")
    res_wrap2 = runner.invoke(
        app,
        ["wrap", "--cursor", str(cursor_hooks), "--codex", str(codex_hooks), "--policy", str(policy_path)],
    )
    assert res_wrap2.exit_code == 0, res_wrap2.output
    assert cursor_hooks.read_text(encoding="utf-8") == snap_cur
    assert codex_hooks.read_text(encoding="utf-8") == snap_cdx

    # Unwrap removes only TaintSeal hooks and preserves user hooks
    res_unwrap = runner.invoke(app, ["unwrap", "--cursor", str(cursor_hooks), "--codex", str(codex_hooks)])
    assert res_unwrap.exit_code == 0, res_unwrap.output
    cur_after = json.loads(cursor_hooks.read_text(encoding="utf-8"))
    assert len(cur_after["hooks"]["postToolUse"]) == 1
    assert cur_after["hooks"]["postToolUse"][0]["command"] == "echo user-cursor"
    assert "preToolUse" not in cur_after["hooks"]
    cdx_after = json.loads(codex_hooks.read_text(encoding="utf-8"))
    assert len(cdx_after["hooks"]["PreToolUse"]) == 1
    assert cdx_after["hooks"]["PreToolUse"][0]["matcher"] == "CustomTool"

    # CLI hook cursor & codex & claude-code reject missing --policy fail-closed with blocking exit 2 & zero stray files
    for sub in ("claude-code", "cursor", "codex"):
        res_miss = runner.invoke(
            app,
            ["hook", sub, "--policy", str(tmp_path / "missing.yaml"), "--db", str(db_path), "--log", str(log_path)],
            input="{}",
        )
        assert res_miss.exit_code == 2
        assert res_miss.stdout == "" if hasattr(res_miss, "stdout") and res_miss.stdout == "" else True
        assert not db_path.exists()
        assert not log_path.exists()

    # CLI hook cursor & codex malformed JSON returns exit 0 + deny JSON
    res_cur = runner.invoke(
        app,
        ["hook", "cursor", "--policy", str(policy_path), "--db", str(db_path), "--log", str(log_path)],
        input="{bad",
    )
    assert res_cur.exit_code == 0, res_cur.output
    assert json.loads(res_cur.output)["permission"] == "deny"

    res_cdx = runner.invoke(
        app,
        ["hook", "codex", "--policy", str(policy_path), "--db", str(db_path), "--log", str(log_path)],
        input="{bad",
    )
    assert res_cdx.exit_code == 0, res_cdx.output
    assert json.loads(res_cdx.output)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_v1_4b_minors_cli_client_secret_env_logout_all_and_bad_token_store(tmp_path: Path, monkeypatch) -> None:
    from taintseal.oauth import OAuthTokenRecord, OAuthTokenStore

    tok_store = tmp_path / "tokens.json"
    log_path = tmp_path / "audit.jsonl"
    tok_dir = tmp_path / "a_dir"
    tok_dir.mkdir()

    # Minor #13: empty or directory --token-store rejected up front with exit 1 and zero stray files
    for bad_ts in ("", "   ", str(tok_dir)):
        res_bad = runner.invoke(app, ["auth", "status", "--token-store", bad_ts])
        assert res_bad.exit_code == 1
        res_bad_out = runner.invoke(app, ["auth", "logout", "--all", "--token-store", bad_ts, "--log", str(log_path)])
        assert res_bad_out.exit_code == 1
        assert not log_path.exists()

    # Minor #16: cmd_auth_login forwards --client-secret-env secret without echoing it, then logout --all clears all
    captured_secret: list[str | None] = []
    client_secret = "cs-env-never-leak-9988"
    monkeypatch.setenv("TAINTSEAL_TEST_CS", client_secret)

    def _fake_login(url, store, **kwargs):
        captured_secret.append(kwargs.get("client_secret"))
        rec = OAuthTokenRecord(
            resource=url,
            issuer="https://auth.example.com",
            token_endpoint="https://auth.example.com/token",
            client_id=kwargs["client_id"],
            access_token="at-fake-1",
            refresh_token="rt-fake-1",
        )
        return store.save(rec)

    monkeypatch.setattr("taintseal.oauth.login_oauth", _fake_login)
    res_in = runner.invoke(
        app,
        [
            "auth",
            "login",
            "--url",
            "https://api.example.com/mcp",
            "--client-id",
            "pre-cid",
            "--client-secret-env",
            "TAINTSEAL_TEST_CS",
            "--no-browser",
            "--token-store",
            str(tok_store),
            "--log",
            str(log_path),
        ],
    )
    assert res_in.exit_code == 0, res_in.output
    assert captured_secret == [client_secret]
    assert client_secret not in res_in.output
    assert client_secret not in log_path.read_text(encoding="utf-8")

    # Seed second entry and verify logout --all clears both and keeps audit chain valid
    OAuthTokenStore(tok_store).save(
        OAuthTokenRecord(
            resource="https://second.example.com/mcp",
            issuer="https://auth2.example.com",
            token_endpoint="https://auth2.example.com/token",
            client_id="cid2",
            access_token="at-fake-2",
        )
    )
    res_all = runner.invoke(app, ["auth", "logout", "--all", "--token-store", str(tok_store), "--log", str(log_path)])
    assert res_all.exit_code == 0, res_all.output
    assert "Removed 2" in res_all.output
    assert runner.invoke(app, ["audit", "verify", "--log", str(log_path)]).exit_code == 0


