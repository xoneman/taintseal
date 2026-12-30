"""Claude Code native hook adapter (SessionStart / PreToolUse / PostToolUse)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from taintseal.engine import PolicyEngine
from taintseal.hooks._common import (
    derive_hook_session_key,
    handle_session_start,
    is_mcp_server_wrapped,
    is_trusted_taintseal_cmd,
    parse_mcp_tool_name,
    validate_proxy_remote_args,
)
from taintseal.models import DecisionAction


def _is_trusted_taintseal_cmd(cmd: str) -> bool:
    return is_trusted_taintseal_cmd(cmd)


def _validate_proxy_remote_args(args: list[str], *, expected_server: str | None = None) -> bool:
    return validate_proxy_remote_args(args, expected_server=expected_server)


def _parse_tool_name(raw_name: str) -> tuple[str, str]:
    """Map Claude Code native tool names and mcp__<server>__<tool> names."""
    return parse_mcp_tool_name(raw_name)


def _is_mcp_server_wrapped(
    workspace_root: Path,
    server_name: str,
    *,
    expected_policy: Path | None = None,
    expected_profile: str | None = None,
) -> bool:
    """Return True if workspace .mcp.json wraps server_name with strictly valid proxy or proxy-remote."""
    return is_mcp_server_wrapped(
        workspace_root,
        server_name,
        config_candidates=(workspace_root / ".mcp.json",),
        expected_policy=expected_policy,
        expected_profile=expected_profile,
    )


def _pre_tool_response(permission_decision: str, reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": permission_decision,
            "permissionDecisionReason": reason,
        }
    }


def _extract_result_meta(payload: dict[str, Any]) -> Any:
    for key in ("tool_response", "tool_output"):
        val = payload.get(key)
        if val not in (None, ""):
            return val
    return None


def handle_claude_code_hook(
    payload: dict[str, Any],
    engine: PolicyEngine,
    profile: str = "ide:claude-code",
    *,
    policy_path: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Handle one Claude Code hook event and return (exit_code, json_output)."""
    event = str(payload.get("hook_event_name", ""))
    session_key = derive_hook_session_key(payload, engine, id_fields=("session_id",))

    if event == "SessionStart":
        handle_session_start(engine, session_key, profile, "claude-code", payload.get("source"))
        return 0, {}

    raw_tool = str(payload.get("tool_name", ""))
    raw_input = payload.get("tool_input")
    if event == "PreToolUse" and raw_input is not None and not isinstance(raw_input, dict):
        if engine.policy.defaults.mode == "enforce":
            return 0, _pre_tool_response("deny", "[TaintSeal] Hook tool_input must be a JSON object (fail-closed).")
        tool_input: dict[str, Any] = {}
    else:
        tool_input = raw_input if isinstance(raw_input, dict) else {}
    server, tool = _parse_tool_name(raw_tool)

    if event == "PreToolUse":
        # Avoid double-consuming one-time HITL approval tokens when MCP proxy already wraps this server.
        if server != "native" and _is_mcp_server_wrapped(
            engine.workspace_root,
            server,
            expected_policy=policy_path,
            expected_profile=profile,
        ):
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
            result_meta=_extract_result_meta(payload),
            active_pid=None,
        )
        return 0, {}

    return 0, {}


def run_claude_code_hook_stdio(
    raw_stdin: str,
    engine: PolicyEngine,
    profile: str = "ide:claude-code",
    *,
    policy_path: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Parse raw JSON stdin for a Claude Code hook invocation, failing closed on malformed input in enforce mode."""
    try:
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
    except (json.JSONDecodeError, RecursionError) as exc:
        if engine.policy.defaults.mode == "enforce":
            return 0, _pre_tool_response("deny", f"[TaintSeal] Malformed hook JSON payload (fail-closed): {exc}")
        return 0, {}
    if not isinstance(payload, dict):
        if engine.policy.defaults.mode == "enforce":
            return 0, _pre_tool_response("deny", "[TaintSeal] Hook payload must be a JSON object (fail-closed).")
        return 0, {}
    return handle_claude_code_hook(payload, engine, profile=profile, policy_path=policy_path)
