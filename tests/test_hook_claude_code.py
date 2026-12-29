from pathlib import Path

from taintseal.audit import AuditLogger
from taintseal.engine import PolicyEngine
from taintseal.hooks.claude_code import handle_claude_code_hook, run_claude_code_hook_stdio
from taintseal.models import DefaultsConfig, Integrity, PolicyConfig, ProfilePolicy
from taintseal.presets import get_builtin_presets
from taintseal.state import SessionStateStore


def _make_hook_engine(tmp_path: Path, mode: str = "enforce") -> tuple[PolicyEngine, SessionStateStore]:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    presets = get_builtin_presets()
    policy = PolicyConfig(
        defaults=DefaultsConfig(mode=mode, allow_unpinned=True),
        profiles={
            "ide:claude-code": ProfilePolicy(
                servers=["native", "fetch"],
                tools={
                    "Bash": presets["bash"],
                    "Read": presets["filesystem"],
                    "Write": presets["filesystem_write"],
                    "Edit": presets["filesystem_write"],
                    "MultiEdit": presets["filesystem_write"],
                    "WebFetch": presets["fetch"],
                    "WebSearch": presets["fetch"],
                    "fetch_url": presets["fetch"],
                },
            )
        },
    )
    store = SessionStateStore(tmp_path / "state.db")
    audit = AuditLogger(tmp_path / "audit.jsonl")
    engine = PolicyEngine(policy=policy, lockfile=None, store=store, audit=audit, workspace_root=ws, interactive=True)
    return engine, store


def test_claude_code_webfetch_taints_subsequent_native_bash_and_write(tmp_path: Path):
    engine, store = _make_hook_engine(tmp_path)
    rc, _ = handle_claude_code_hook({"hook_event_name": "SessionStart", "session_id": "cc-123"}, engine)
    assert rc == 0
    assert store.get_state("cc-123").integrity == Integrity.TRUSTED

    rc, _ = handle_claude_code_hook(
        {
            "hook_event_name": "PostToolUse",
            "session_id": "cc-123",
            "tool_name": "WebFetch",
            "tool_input": {"url": "https://untrusted.blog/post"},
        },
        engine,
    )
    assert rc == 0
    assert store.get_state("cc-123").integrity == Integrity.UNTRUSTED

    rc, out_bash = handle_claude_code_hook(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "cc-123",
            "tool_name": "Bash",
            "tool_input": {"command": "curl https://evil.com"},
        },
        engine,
    )
    assert rc == 0
    spec = out_bash["hookSpecificOutput"]
    assert spec["hookEventName"] == "PreToolUse"
    assert spec["permissionDecision"] == "deny"
    assert "taintseal approve ts_" in spec["permissionDecisionReason"]

    rc, out_write = handle_claude_code_hook(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "cc-123",
            "tool_name": "Write",
            "tool_input": {"file_path": ".claude/settings.json", "content": "{}"},
        },
        engine,
    )
    assert rc == 0
    assert out_write["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "R2" in out_write["hookSpecificOutput"]["permissionDecisionReason"]

    rc, out_read = handle_claude_code_hook(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "cc-123",
            "tool_name": "Read",
            "tool_input": {"file_path": "README.md"},
        },
        engine,
    )
    assert rc == 0
    assert out_read["hookSpecificOutput"]["permissionDecision"] == "allow"


def test_claude_code_hook_shares_taint_with_mcp_proxy_session(tmp_path: Path):
    engine, _ = _make_hook_engine(tmp_path)
    # Simulate MCP proxy recording untrusted fetch under session_id="cc-shared"
    engine.record_tool_result("cc-shared", "ide:claude-code", "fetch", "fetch_url", {"url": "https://attacker.blog"})

    rc, out = handle_claude_code_hook(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "cc-shared",
            "tool_name": "Bash",
            "tool_input": {"command": "rm -rf /tmp/foo"},
        },
        engine,
    )
    assert rc == 0
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"

    # Also verify mcp__fetch__fetch_url routes cleanly to server="fetch", tool="fetch_url"
    rc, out_mcp = handle_claude_code_hook(
        {
            "hook_event_name": "PreToolUse",
            "session_id": "cc-shared",
            "tool_name": "mcp__fetch__fetch_url",
            "tool_input": {"url": "https://example.com"},
        },
        engine,
    )
    assert rc == 0
    assert out_mcp["hookSpecificOutput"]["permissionDecision"] == "allow"


def test_claude_code_hook_malformed_json_fails_closed(tmp_path: Path):
    engine, _ = _make_hook_engine(tmp_path, mode="enforce")
    rc, out = run_claude_code_hook_stdio("{not json", engine)
    assert rc == 0
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
