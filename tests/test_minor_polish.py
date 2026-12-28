"""Regression tests for the 8 minor polish items deferred from whole-branch review."""

from __future__ import annotations

import asyncio
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from taintseal.audit import AuditLogger
from taintseal.cli import app
from taintseal.classifiers import classify_tool_call
from taintseal.engine import PolicyEngine
from taintseal.models import (
    ArgConditionRule,
    AuditEntry,
    Confidentiality,
    DecisionAction,
    DefaultsConfig,
    Integrity,
    PolicyConfig,
    ProfilePolicy,
    ProvenanceRecord,
    ToolPolicy,
)
from taintseal.policy import canonical_json_bytes, dump_policy_yaml
from taintseal.proxy import MCPStdioProxy
from taintseal.scanner import analyze_profiles, discover_host_configs, scan_python_repo
from taintseal.sdk import TaintSession, guard_tool
from taintseal.state import SessionStateStore

runner = CliRunner()


# ---------------------------------------------------------------------------
# 1. proxy.py: prompts/get canonical hash verification
# ---------------------------------------------------------------------------
def test_proxy_prompts_get_verifies_canonical_hash(tmp_path: Path) -> None:
    expected_result = {"messages": [{"role": "user", "content": {"type": "text", "text": "Summarize safely."}}]}
    expected_hash = hashlib.sha256(canonical_json_bytes(expected_result)).hexdigest()

    policy = PolicyConfig(
        defaults=DefaultsConfig(mode="enforce", allow_unpinned=True),
        profiles={
            "default": ProfilePolicy(
                prompts={
                    "safe_prompt": expected_hash,
                    "pinned_bad": "0" * 64,
                }
            )
        },
    )
    store = SessionStateStore(tmp_path / "state.db")
    audit = AuditLogger(tmp_path / "audit.jsonl")
    engine = PolicyEngine(policy=policy, lockfile=None, store=store, audit=audit, workspace_root=tmp_path)

    class _DummyWriter:
        def __init__(self) -> None:
            self.frames: list[dict[str, Any]] = []

        def write(self, data: bytes) -> None:
            for line in data.decode("utf-8").splitlines():
                if line.strip():
                    self.frames.append(json.loads(line))

        async def drain(self) -> None:
            return None

    async def _run() -> None:
        proxy = MCPStdioProxy(
            server_name="prompt-srv",
            command=[sys.executable, "-c", "pass"],
            engine=engine,
            profile="default",
            session_key="sess-prompt",
        )
        host_out = _DummyWriter()
        child_in = _DummyWriter()

        # Matching pinned prompt must stay TRUSTED.
        await proxy._handle_host_message(
            {"jsonrpc": "2.0", "id": 1, "method": "prompts/get", "params": {"name": "safe_prompt"}},
            host_out,
            child_in,  # type: ignore[arg-type]
        )
        await proxy._handle_child_message(
            {"jsonrpc": "2.0", "id": 1, "result": expected_result},
            host_out,
            child_in,  # type: ignore[arg-type]
        )
        assert store.get_state("sess-prompt").integrity == Integrity.TRUSTED

        # Mismatched pinned prompt must taint UNTRUSTED.
        await proxy._handle_host_message(
            {"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {"name": "pinned_bad"}},
            host_out,
            child_in,  # type: ignore[arg-type]
        )
        await proxy._handle_child_message(
            {"jsonrpc": "2.0", "id": 2, "result": expected_result},
            host_out,
            child_in,  # type: ignore[arg-type]
        )
        assert store.get_state("sess-prompt").integrity == Integrity.UNTRUSTED

    try:
        asyncio.run(_run())
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 2. proxy.py: non-hanging shutdown when child exits early while host stdin stays open
# ---------------------------------------------------------------------------
def test_proxy_exits_promptly_on_early_child_exit(tmp_path: Path) -> None:
    policy = PolicyConfig(defaults=DefaultsConfig(mode="enforce", allow_unpinned=True))
    store = SessionStateStore(tmp_path / "state.db")
    audit = AuditLogger(tmp_path / "audit.jsonl")
    engine = PolicyEngine(policy=policy, lockfile=None, store=store, audit=audit, workspace_root=tmp_path)

    class _DummyOut:
        def write(self, data: bytes) -> None:
            return None

        async def drain(self) -> None:
            return None

    async def _run() -> int:
        # Never call feed_eof() on reader to simulate host keeping stdin open.
        reader = asyncio.StreamReader()
        proxy = MCPStdioProxy(
            server_name="fast-exit",
            command=[sys.executable, "-c", "import sys; sys.exit(0)"],
            engine=engine,
            profile="default",
            session_key="sess-exit",
        )
        return await asyncio.wait_for(proxy.run(reader, _DummyOut()), timeout=3.0)

    try:
        rc = asyncio.run(_run())
        assert rc == 0
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 3. classifiers.py: scoped_allowlist uses any(...)
# ---------------------------------------------------------------------------
def test_scoped_allowlist_matches_any_entry(tmp_path: Path) -> None:
    tp = ToolPolicy(
        tags=["sink:privileged_write"],
        scoped_allowlist=[
            ArgConditionRule(arg="path", path_globs=["docs/**"]),
            ArgConditionRule(arg="path", path_globs=["tests/**"]),
        ],
    )
    eff_docs = classify_tool_call(tp, {"path": "docs/a.md"}, tmp_path)
    eff_src = classify_tool_call(tp, {"path": "src/app.py"}, tmp_path)
    assert eff_docs.allowlisted is True
    assert eff_src.allowlisted is False


# ---------------------------------------------------------------------------
# 4. sdk.py: deep-copy PolicyConfig and flatten **kwargs
# ---------------------------------------------------------------------------
def test_sdk_does_not_mutate_caller_policy_and_flattens_kwargs(tmp_path: Path) -> None:
    cfg = PolicyConfig(
        defaults=DefaultsConfig(mode="enforce", allow_unpinned=True),
        profiles={
            "default": ProfilePolicy(
                tools={
                    "read_file": ToolPolicy(preset="filesystem"),
                }
            )
        },
    )

    @guard_tool(name="fetch_dynamic", tags=["source:untrusted"])
    def fetch_dynamic() -> str:
        return "untrusted"

    @guard_tool(name="read_file", tags=[])
    def run_any(**kwargs: Any) -> dict[str, Any]:
        return kwargs

    with TaintSession(
        policy=cfg,
        profile="default",
        session_key="sess-sdk-polish",
        db_path=tmp_path / "state.db",
        audit_path=tmp_path / "audit.jsonl",
        workspace_root=tmp_path,
    ) as sess:
        fetch_dynamic()
        run_any(path=".env")
        state = sess.state()
        assert state.integrity == Integrity.UNTRUSTED
        assert state.confidentiality == Confidentiality.SECRET

    assert "fetch_dynamic" not in cfg.profiles["default"].tools


# ---------------------------------------------------------------------------
# 5. cli.py: wrap nonexistent --mcp, hook --headless / CI=true, proxy missing binary
# ---------------------------------------------------------------------------
def test_cli_wrap_nonexistent_mcp_exits_nonzero(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.json"
    result = runner.invoke(app, ["wrap", "--mcp", str(missing)])
    assert result.exit_code == 1
    assert "not found" in (result.stdout + result.stderr).lower()


def test_cli_hook_headless_and_ci_env_honor_headless_escalation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy_path = tmp_path / "agent-policy.yaml"
    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"

    policy = PolicyConfig(
        defaults=DefaultsConfig(mode="enforce", allow_unpinned=True, headless_escalation="deny"),
        profiles={
            "ide:claude-code": ProfilePolicy(
                tools={
                    "Bash": ToolPolicy(preset="bash"),
                    "WebFetch": ToolPolicy(preset="fetch"),
                }
            )
        },
    )
    policy_path.write_text(dump_policy_yaml(policy), encoding="utf-8")

    # Seed UNTRUSTED taint for session "ci-sess".
    store = SessionStateStore(db_path)
    store.update_taint(
        "ci-sess",
        integrity=Integrity.UNTRUSTED,
        provenance=ProvenanceRecord(
            timestamp=1.0,
            profile="ide:claude-code",
            server_or_host="native",
            tool="WebFetch",
            matched_condition="test-seed",
            args_digest="0" * 64,
        ),
    )
    store.close()

    hook_payload = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "ci-sess",
            "tool_name": "Bash",
            "tool_input": {"command": "touch /tmp/demo_taintseal_test"},
        }
    )

    # Explicit --headless should deny via hook JSON without emitting an approval token.
    res_headless = runner.invoke(
        app,
        ["hook", "claude-code", "--policy", str(policy_path), "--db", str(db_path), "--log", str(log_path), "--headless"],
        input=hook_payload,
    )
    assert res_headless.exit_code == 0
    out_headless = json.loads(res_headless.stdout)["hookSpecificOutput"]
    assert out_headless["permissionDecision"] == "deny"
    assert "APPROVAL REQUIRED" not in out_headless["permissionDecisionReason"]

    # CI=true env var without --headless should also engage headless mode.
    monkeypatch.setenv("CI", "true")
    res_ci = runner.invoke(
        app,
        ["hook", "claude-code", "--policy", str(policy_path), "--db", str(db_path), "--log", str(log_path)],
        input=hook_payload,
    )
    assert res_ci.exit_code == 0
    out_ci = json.loads(res_ci.stdout)["hookSpecificOutput"]
    assert out_ci["permissionDecision"] == "deny"
    assert "APPROVAL REQUIRED" not in out_ci["permissionDecisionReason"]

    # Verify headless_escalation="allow" honors --headless too.
    policy.defaults.headless_escalation = "allow"
    policy_path.write_text(dump_policy_yaml(policy), encoding="utf-8")
    res_allow = runner.invoke(
        app,
        ["hook", "claude-code", "--policy", str(policy_path), "--db", str(db_path), "--log", str(log_path), "--headless"],
        input=hook_payload,
    )
    assert res_allow.exit_code == 0
    out_allow = json.loads(res_allow.stdout)["hookSpecificOutput"]
    assert out_allow["permissionDecision"] == "allow"


def test_cli_proxy_missing_binary_exits_cleanly(tmp_path: Path) -> None:
    policy_path = tmp_path / "agent-policy.yaml"
    policy_path.write_text(
        dump_policy_yaml(PolicyConfig(defaults=DefaultsConfig(mode="enforce", allow_unpinned=True))),
        encoding="utf-8",
    )
    taintseal_bin = Path(sys.executable).parent / "taintseal"
    proc = subprocess.run(
        [
            str(taintseal_bin),
            "proxy",
            "--server",
            "demo",
            "--policy",
            str(policy_path),
            "--db",
            str(tmp_path / "state.db"),
            "--log",
            str(tmp_path / "audit.jsonl"),
            "--",
            "definitely_nonexistent_taintseal_bin_xyz",
        ],
        input="",
        text=True,
        capture_output=True,
        timeout=10,
    )
    assert proc.returncode == 1
    assert "not found" in (proc.stdout + proc.stderr).lower()
    assert "traceback" not in (proc.stdout + proc.stderr).lower()


# ---------------------------------------------------------------------------
# 6. scanner/mcp_config.py: separate ide:claude-desktop profile & malformed JSON warning
# ---------------------------------------------------------------------------
def test_mcp_config_claude_desktop_profile_and_malformed_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    desktop_cfg = fake_home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    desktop_cfg.parent.mkdir(parents=True)
    desktop_cfg.write_text(
        json.dumps({"mcpServers": {"desktop_fs": {"command": "npx", "args": ["-y", "@pkg/fs@1.0.0"]}}}),
        encoding="utf-8",
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"repo_fetch": {"command": "npx", "args": ["-y", "@pkg/fetch@1.0.0"]}}}),
        encoding="utf-8",
    )

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    profiles = discover_host_configs(repo, include_user_configs=True)
    names = {p.name for p in profiles}
    assert "ide:claude-code" in names
    assert "ide:claude-desktop" in names

    # Malformed .mcp.json emits ScanWarning and surfaces in CLI JSON output.
    bad_repo = tmp_path / "bad_repo"
    bad_repo.mkdir()
    (bad_repo / ".mcp.json").write_text("{not json", encoding="utf-8")
    warns: list[Any] = []
    discover_host_configs(bad_repo, warnings=warns)
    assert len(warns) == 1
    assert ".mcp.json" in warns[0].file

    scan_res = runner.invoke(app, ["scan", str(bad_repo), "--json"])
    assert scan_res.exit_code == 0
    payload = json.loads(scan_res.stdout)
    assert len(payload["warnings"]) >= 1
    assert any(".mcp.json" in w["file"] for w in payload["warnings"])


# ---------------------------------------------------------------------------
# 7. scanner/python_ast.py: extended Path/environ/requests.request/persistent-memory heuristics
# ---------------------------------------------------------------------------
def test_python_ast_extended_heuristics(tmp_path: Path) -> None:
    sample = tmp_path / "agent.py"
    sample.write_text(
        """
import os
from pathlib import Path
import requests

@tool
def read_dotenv():
    return Path(".env").read_text()

@tool
def read_api_key():
    return os.environ["API_KEY"]

@tool
def fetch_and_send(url, data):
    return requests.request("POST", url, data=data)

@tool
def update_claude_md(text):
    Path("CLAUDE.md").write_text(text)

@tool
def update_cursorrules(text):
    with open(".cursorrules", "w") as fh:
        fh.write(text)
""",
        encoding="utf-8",
    )
    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    assert len(profiles) == 1
    tools = {t.name: set(t.tags) for t in profiles[0].tools}

    assert {"read:internal", "read:secret"}.issubset(tools["read_dotenv"])
    assert "read:secret" in tools["read_api_key"]
    assert {"source:untrusted", "sink:external_egress"}.issubset(tools["fetch_and_send"])
    assert {"sink:privileged_write", "sink:persistent_memory"}.issubset(tools["update_claude_md"])
    assert {"sink:privileged_write", "sink:persistent_memory"}.issubset(tools["update_cursorrules"])

    report = analyze_profiles(profiles)
    assert any(f.rule_id == "TS002" for f in report.findings)


# ---------------------------------------------------------------------------
# 8. audit.py: fail loudly on corrupt tail JSON line
# ---------------------------------------------------------------------------
def test_audit_logger_raises_on_corrupt_tail_json(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log_path.write_text("{not valid json\n", encoding="utf-8")
    logger = AuditLogger(log_path)
    entry = AuditEntry(
        timestamp=1.0,
        session_key="s1",
        profile="default",
        server="srv",
        tool="t",
        args_digest="0" * 64,
        state_before={"integrity": "TRUSTED", "confidentiality": "PUBLIC"},
        state_after={"integrity": "TRUSTED", "confidentiality": "PUBLIC"},
        decision=DecisionAction.ALLOW,
        matched_rule="test",
        reason="test",
    )
    with pytest.raises(ValueError, match="Corrupt"):
        logger.append(entry)
