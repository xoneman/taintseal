"""Cursor native hook adapter (.cursor/hooks.json: sessionStart / preToolUse / postToolUse + legacy events)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from taintseal.engine import PolicyEngine
from taintseal.hooks._common import (
    derive_hook_session_key,
    handle_session_start,
    is_mcp_server_wrapped,
    parse_mcp_tool_name,
    resolve_native_tool_alias,
)
from taintseal.models import DecisionAction

CURSOR_NATIVE_ALIASES: dict[str, str] = {
    "Shell": "Bash",
    "RunTerminalCmd": "Bash",
    "StrReplace": "Edit",
    "Delete": "Write",
    "Grep": "Read",
    "Glob": "Read",
    "LS": "Read",
    "Search": "Read",
}

_PRE_EVENTS = frozenset({"preToolUse", "beforeShellExecution", "beforeMCPExecution"})
_POST_EVENTS = frozenset({"postToolUse", "afterShellExecution", "afterMCPExecution"})


def _cursor_allow() -> dict[str, Any]:
    return {"permission": "allow"}


def _cursor_deny(reason: str) -> dict[str, Any]:
    return {
        "permission": "deny",
        "user_message": reason,
        "agent_message": reason,
    }


def _extract_result_meta(payload: dict[str, Any]) -> Any:
    for key in ("tool_response", "tool_output", "result", "output", "stdout"):
        val = payload.get(key)
        if val not in (None, ""):
            return val
    return None


def _extract_call(payload: dict[str, Any], event: str) -> tuple[str, str, dict[str, Any], bool]:
    """Return (server, raw_tool, tool_input, input_invalid)."""
    raw_input = payload.get("tool_input")
    if event in ("beforeShellExecution", "afterShellExecution"):
        raw_cmd = payload.get("command")
        if raw_input is not None and not isinstance(raw_input, dict):
            return "native", "Shell", {}, True
        tool_input = dict(raw_input) if isinstance(raw_input, dict) else {}
        # Always prefer top-level Cursor 'command' so tool_input.command cannot shadow it.
        if isinstance(raw_cmd, str):
            tool_input["command"] = raw_cmd
        return "native", "Shell", tool_input, False

    raw_tool = str(payload.get("tool_name", ""))
    explicit_server = payload.get("mcp_server_name") if isinstance(payload.get("mcp_server_name"), str) else None
    if raw_input is not None and not isinstance(raw_input, dict):
        server, tool = parse_mcp_tool_name(raw_tool, explicit_server=explicit_server)
        return server, tool, {}, True
    tool_input = raw_input if isinstance(raw_input, dict) else {}
    server, tool = parse_mcp_tool_name(raw_tool, explicit_server=explicit_server)
    return server, tool, tool_input, False


def handle_cursor_hook(
    payload: dict[str, Any],
    engine: PolicyEngine,
    profile: str = "ide:cursor",
    *,
    policy_path: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Handle one Cursor hook event and return (exit_code=0, cursor_json_output)."""
    event = str(payload.get("hook_event_name", ""))
    session_key = derive_hook_session_key(payload, engine, id_fields=("conversation_id", "session_id"))

    if event == "sessionStart":
        handle_session_start(engine, session_key, profile, "cursor", payload.get("source"))
        return 0, {}

    if event not in _PRE_EVENTS and event not in _POST_EVENTS:
        return 0, {}

    server, raw_tool, tool_input, input_invalid = _extract_call(payload, event)
    if event in _PRE_EVENTS and input_invalid and engine.policy.defaults.mode == "enforce":
        return 0, _cursor_deny("[TaintSeal] Cursor hook tool_input must be a JSON object (fail-closed).")
    tool = resolve_native_tool_alias(engine, profile, server, raw_tool, CURSOR_NATIVE_ALIASES)

    if event in _PRE_EVENTS:
        candidates = (engine.workspace_root / ".cursor" / "mcp.json", engine.workspace_root / ".mcp.json")
        if server != "native" and is_mcp_server_wrapped(
            engine.workspace_root,
            server,
            config_candidates=candidates,
            expected_policy=policy_path,
            expected_profile=profile,
        ):
            return 0, _cursor_allow()
        decision = engine.evaluate_tool_call(
            session_key=session_key,
            profile=profile,
            server=server,
            tool=tool,
            arguments=tool_input,
            active_pid=None,
        )
        if decision.action in (DecisionAction.DENY, DecisionAction.REQUIRE_APPROVAL):
            return 0, _cursor_deny(decision.reason)
        return 0, _cursor_allow()

    result_meta = _extract_result_meta(payload)
    engine.record_tool_result(
        session_key=session_key,
        profile=profile,
        server=server,
        tool=tool,
        arguments=tool_input,
        result_meta=result_meta,
        active_pid=None,
    )
    return 0, {}


def run_cursor_hook_stdio(
    raw_stdin: str,
    engine: PolicyEngine,
    profile: str = "ide:cursor",
    *,
    policy_path: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Parse raw JSON stdin for a Cursor hook invocation, failing closed on malformed input in enforce mode."""
    try:
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
    except (json.JSONDecodeError, RecursionError) as exc:
        if engine.policy.defaults.mode == "enforce":
            return 0, _cursor_deny(f"[TaintSeal] Malformed Cursor hook JSON payload (fail-closed): {exc}")
        return 0, {}
    if not isinstance(payload, dict):
        if engine.policy.defaults.mode == "enforce":
            return 0, _cursor_deny("[TaintSeal] Cursor hook payload must be a JSON object (fail-closed).")
        return 0, {}
    return handle_cursor_hook(payload, engine, profile=profile, policy_path=policy_path)
