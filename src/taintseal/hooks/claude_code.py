"""Claude Code native hook adapter (SessionStart / PreToolUse / PostToolUse)."""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

from taintseal.audit import compute_args_digest
from taintseal.engine import PolicyEngine
from taintseal.models import AuditEntry, DecisionAction
from taintseal.remote_proxy import RemoteTransportError, validate_remote_url
from taintseal.state import SessionStateStore

_REMOTE_VALUE_FLAGS = frozenset(
    {
        "--server",
        "--url",
        "--policy",
        "--transport",
        "--auth",
        "--token-store",
        "--header-env",
        "--profile",
        "--session",
        "--db",
        "--log",
        "--timeout",
        "--url-key",
        "--orig-type",
    }
)
_REMOTE_BOOL_FLAGS = frozenset({"--headless", "--orig-empty-headers", "--orig-had-env"})


def _is_trusted_taintseal_cmd(cmd: str) -> bool:
    """Allow bare 'taintseal'/'taintseal.exe' or exact resolved match with PATH binary (never relative spoof paths)."""
    if cmd in ("taintseal", "taintseal.exe"):
        return True
    if os.path.isabs(cmd):
        resolved = shutil.which("taintseal")
        if resolved is not None:
            try:
                return Path(cmd).resolve(strict=False) == Path(resolved).resolve(strict=False)
            except OSError:
                return False
    return False


def _validate_proxy_remote_args(args: list[str]) -> bool:
    """Strictly validate taintseal proxy-remote CLI arguments before deferring Hook enforcement."""
    if not args or args[0] != "proxy-remote":
        return False
    url_val: str | None = None
    policy_val: str | None = None
    auth_val: str | None = None
    token_store_val: str | None = None
    has_static_auth_header = False
    i = 1
    while i < len(args):
        tok = args[i]
        if tok in _REMOTE_BOOL_FLAGS:
            i += 1
            continue
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag not in _REMOTE_VALUE_FLAGS:
                return False
            i += 1
        elif tok in _REMOTE_VALUE_FLAGS:
            if i + 1 >= len(args):
                return False
            flag = tok
            val = args[i + 1]
            i += 2
        else:
            return False

        if flag == "--url":
            if url_val is not None:
                return False
            url_val = val
        elif flag == "--policy":
            if policy_val is not None:
                return False
            policy_val = val
        elif flag == "--auth":
            if auth_val is not None or val not in ("auto", "oauth", "none"):
                return False
            auth_val = val
        elif flag == "--token-store":
            if token_store_val is not None or not val.strip():
                return False
            token_store_val = val
        elif flag == "--header-env":
            if "=" not in val:
                return False
            hdr_name = val.split("=", 1)[0].strip().lower()
            if hdr_name == "authorization":
                has_static_auth_header = True

    if not url_val or not policy_val or not policy_val.strip():
        return False
    try:
        validate_remote_url(url_val)
    except RemoteTransportError:
        return False
    if auth_val == "oauth":
        if has_static_auth_header:
            return False
        from urllib.parse import urlsplit

        from taintseal.oauth import OAuthError, is_loopback_host, validate_oauth_endpoint_url

        lb = is_loopback_host(urlsplit(url_val).hostname or "")
        try:
            validate_oauth_endpoint_url(url_val, allow_http_loopback=lb, allow_loopback_host=lb)
        except OAuthError:
            return False
    return True


def _parse_tool_name(raw_name: str) -> tuple[str, str]:
    """Map Claude Code native tool names and mcp__<server>__<tool> names."""
    if raw_name.startswith("mcp__"):
        parts = raw_name.split("__", 2)
        if len(parts) == 3:
            return parts[1], parts[2]
    return "native", raw_name


def _is_mcp_server_wrapped(workspace_root: Path, server_name: str) -> bool:
    """Return True if workspace .mcp.json wraps server_name with taintseal proxy or strictly valid proxy-remote."""
    mcp_path = workspace_root / ".mcp.json"
    if not mcp_path.exists():
        return False
    try:
        data = json.loads(mcp_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return False
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return False
    spec = servers.get(server_name)
    if not isinstance(spec, dict):
        return False
    cmd = spec.get("command")
    if not isinstance(cmd, str) or not _is_trusted_taintseal_cmd(cmd):
        return False
    raw_args = spec.get("args")
    if not isinstance(raw_args, list):
        return False
    args = [str(a) for a in raw_args]
    if not args:
        return False
    if args[0] == "proxy" and "--" in args:
        return True
    if args[0] == "proxy-remote":
        return _validate_proxy_remote_args(args)
    return False


def _pre_tool_response(permission_decision: str, reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": permission_decision,
            "permissionDecisionReason": reason,
        }
    }


def handle_claude_code_hook(
    payload: dict[str, Any],
    engine: PolicyEngine,
    profile: str = "ide:claude-code",
) -> tuple[int, dict[str, Any]]:
    """Handle one Claude Code hook event and return (exit_code, json_output)."""
    event = str(payload.get("hook_event_name", ""))
    explicit_env = os.environ.get("TAINTSEAL_SESSION_ID")
    payload_sid = payload.get("session_id")
    session_key = explicit_env or (str(payload_sid) if payload_sid else None) or SessionStateStore.derive_session_key(
        engine.workspace_root
    )

    if event == "SessionStart":
        source = payload.get("source")
        # Never wipe taint on context compaction or resume (untrusted content remains in context).
        if source in (None, "startup", "clear"):
            before = engine.store.get_state(session_key)
            after = engine.store.reset_session(session_key, f"claude-code SessionStart:{source or 'startup'}")
            engine.audit.append(
                AuditEntry(
                    timestamp=time.time(),
                    session_key=session_key,
                    profile=profile,
                    server="native",
                    tool="SessionStart",
                    args_digest=compute_args_digest({"source": source or "startup"}),
                    state_before={
                        "integrity": before.integrity.name,
                        "confidentiality": before.confidentiality.name,
                    },
                    state_after={
                        "integrity": after.integrity.name,
                        "confidentiality": after.confidentiality.name,
                    },
                    decision=DecisionAction.ALLOW,
                    matched_rule="session-start-reset",
                    reason=f"Session reset on SessionStart (source={source or 'startup'}).",
                )
            )
        return 0, {}

    raw_tool = str(payload.get("tool_name", ""))
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    server, tool = _parse_tool_name(raw_tool)

    if event == "PreToolUse":
        # Avoid double-consuming one-time HITL approval tokens when MCP proxy already wraps this server.
        if server != "native" and _is_mcp_server_wrapped(engine.workspace_root, server):
            return 0, _pre_tool_response(
                "allow",
                f"Deferred enforcement for wrapped MCP server '{server}' to TaintSeal MCP proxy.",
            )
        decision = engine.evaluate_tool_call(
            session_key=session_key,
            profile=profile,
            server=server,
            tool=tool,
            arguments=tool_input,
            active_pid=None,
        )
        if decision.action in (DecisionAction.DENY, DecisionAction.REQUIRE_APPROVAL):
            return 0, _pre_tool_response("deny", decision.reason)
        return 0, _pre_tool_response("allow", decision.reason)

    if event == "PostToolUse":
        engine.record_tool_result(
            session_key=session_key,
            profile=profile,
            server=server,
            tool=tool,
            arguments=tool_input,
            active_pid=None,
        )
        return 0, {}

    return 0, {}


def run_claude_code_hook_stdio(
    raw_stdin: str,
    engine: PolicyEngine,
    profile: str = "ide:claude-code",
) -> tuple[int, dict[str, Any]]:
    """Parse raw JSON stdin for a Claude Code hook invocation, failing closed on malformed input in enforce mode."""
    try:
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
    except json.JSONDecodeError as exc:
        if engine.policy.defaults.mode == "enforce":
            return 0, _pre_tool_response("deny", f"[TaintSeal] Malformed hook JSON payload (fail-closed): {exc}")
        return 0, {}
    if not isinstance(payload, dict):
        if engine.policy.defaults.mode == "enforce":
            return 0, _pre_tool_response("deny", "[TaintSeal] Hook payload must be a JSON object (fail-closed).")
        return 0, {}
    return handle_claude_code_hook(payload, engine, profile=profile)
