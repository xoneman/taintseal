"""OpenAI Codex CLI native hook adapter (.codex/hooks.json: SessionStart / PreToolUse / PostToolUse)."""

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

CODEX_NATIVE_ALIASES: dict[str, str] = {
    "shell": "Bash",
    "shell_command": "Bash",
    "exec_command": "Bash",
    "local_shell": "Bash",
    "read_file": "Read",
    "write_file": "Write",
    "apply_patch": "Write",
    "edit_file": "Edit",
    "web_fetch": "WebFetch",
    "web_search": "WebSearch",
}


def _codex_pre_tool_response(permission_decision: str, reason: str) -> dict[str, Any]:
    """Emit strict Codex CLI PreToolUse JSON schema (additionalProperties: false, exit 0)."""
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": permission_decision,
            "permissionDecisionReason": reason,
        }
    }


def _extract_result_meta(payload: dict[str, Any]) -> Any:
    for key in ("tool_output", "tool_response"):
        val = payload.get(key)
        if val not in (None, ""):
            return val
    return None


def handle_codex_hook(
    payload: dict[str, Any],
    engine: PolicyEngine,
    profile: str = "ide:codex",
    *,
    policy_path: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Handle one OpenAI Codex CLI hook event and return (exit_code=0, strict_codex_json)."""
    event = str(payload.get("hook_event_name", ""))
    session_key = derive_hook_session_key(payload, engine, id_fields=("session_id",))

    if event == "SessionStart":
        handle_session_start(engine, session_key, profile, "codex", payload.get("source"))
        return 0, {}

    raw_tool = str(payload.get("tool_name", ""))
    raw_input = payload.get("tool_input")
    if event == "PreToolUse" and raw_input is not None and not isinstance(raw_input, dict):
        if engine.policy.defaults.mode == "enforce":
            return 0, _codex_pre_tool_response(
                "deny", "[TaintSeal] Codex hook tool_input must be a JSON object (fail-closed)."
            )
        tool_input: dict[str, Any] = {}
    else:
        tool_input = raw_input if isinstance(raw_input, dict) else {}
    server, raw_t = parse_mcp_tool_name(raw_tool)
    tool = resolve_native_tool_alias(engine, profile, server, raw_t, CODEX_NATIVE_ALIASES)

    if event == "PreToolUse":
        candidates = (engine.workspace_root / ".codex" / "mcp.json", engine.workspace_root / ".mcp.json")
        if server != "native" and is_mcp_server_wrapped(
            engine.workspace_root,
            server,
            config_candidates=candidates,
            expected_policy=policy_path,
            expected_profile=profile,
        ):
            return 0, _codex_pre_tool_response(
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
            return 0, _codex_pre_tool_response("deny", decision.reason)
        return 0, _codex_pre_tool_response("allow", decision.reason)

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


def run_codex_hook_stdio(
    raw_stdin: str,
    engine: PolicyEngine,
    profile: str = "ide:codex",
    *,
    policy_path: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Parse raw JSON stdin for a Codex CLI hook invocation, failing closed on malformed input in enforce mode."""
    try:
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
    except (json.JSONDecodeError, RecursionError) as exc:
        if engine.policy.defaults.mode == "enforce":
            return 0, _codex_pre_tool_response(
                "deny", f"[TaintSeal] Malformed Codex hook JSON payload (fail-closed): {exc}"
            )
        return 0, {}
    if not isinstance(payload, dict):
        if engine.policy.defaults.mode == "enforce":
            return 0, _codex_pre_tool_response(
                "deny", "[TaintSeal] Codex hook payload must be a JSON object (fail-closed)."
            )
        return 0, {}
    return handle_codex_hook(payload, engine, profile=profile, policy_path=policy_path)
