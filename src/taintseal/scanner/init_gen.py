"""Starter policy/lockfile generator and idempotent MCP / Claude Code config wrappers."""

from __future__ import annotations

import json
import shlex
import shutil
from pathlib import Path
from typing import Any

from taintseal.models import (
    DefaultsConfig,
    Lockfile,
    PolicyConfig,
    ProfilePolicy,
    ToolPolicy,
)
from taintseal.policy import canonical_tool_schema_hash
from taintseal.scanner.graph import ScanReport, extract_static_pins
from taintseal.scanner.mcp_config import introspect_mcp_server

_HOOK_MARKER = "taintseal hook claude-code"
_CLAUDE_HOOK_EVENTS = ("SessionStart", "PreToolUse", "PostToolUse")


def generate_starter_policy_and_lock(
    report: ScanReport,
    root: Path | None = None,
    *,
    introspect: bool = False,
    mode: str = "audit_only",
) -> tuple[PolicyConfig, Lockfile]:
    """Build starter multi-profile PolicyConfig and dual-layer Lockfile from a ScanReport."""
    profiles: dict[str, ProfilePolicy] = {}
    runtime_pins: dict[str, dict[str, str]] = {}

    for prof in report.profiles:
        tools: dict[str, ToolPolicy] = {}
        for tool in prof.tools:
            if tool.preset:
                tools[tool.name] = ToolPolicy(preset=tool.preset, description=f"Derived from {tool.source_file}")
            else:
                tools[tool.name] = ToolPolicy(tags=list(tool.tags), description=f"Derived from {tool.source_file}")

        if introspect:
            for srv in prof.servers:
                if srv.transport != "stdio":
                    continue
                live_tools = introspect_mcp_server(srv.command, env=srv.env or None)
                if live_tools:
                    runtime_pins[srv.name] = {
                        str(t["name"]): canonical_tool_schema_hash(t) for t in live_tools if "name" in t
                    }
                    # Preserve server's inferred preset/tags when expanding introspected tool names.
                    wildcard = f"{srv.name}:*"
                    server_base = tools.pop(wildcard, None)
                    for t in live_tools:
                        tname = str(t.get("name", ""))
                        if not tname or tname in tools:
                            continue
                        if server_base and server_base.preset:
                            tools[tname] = ToolPolicy(
                                preset=server_base.preset,
                                description=f"Introspected from MCP server '{srv.name}'",
                            )
                        elif server_base and server_base.tags:
                            tools[tname] = ToolPolicy(
                                tags=list(server_base.tags),
                                description=f"Introspected from MCP server '{srv.name}'",
                            )
                        else:
                            tools[tname] = ToolPolicy(
                                tags=["source:untrusted"],
                                description=f"Introspected from MCP server '{srv.name}'",
                            )

        profiles[prof.name] = ProfilePolicy(
            description=f"Auto-discovered {prof.kind} profile (confidence: {prof.confidence})",
            servers=[s.name for s in prof.servers],
            tools=tools,
        )

    policy = PolicyConfig(
        version="1",
        defaults=DefaultsConfig(mode=mode),  # type: ignore[arg-type]
        profiles=profiles,
    )
    base_root = root if root is not None else Path.cwd()
    static_pins = extract_static_pins(base_root, report.profiles)
    lock = Lockfile(version="1", static_pins=static_pins, runtime_schema_pins=runtime_pins)
    return policy, lock


def _is_wrapped_spec(spec: dict[str, Any]) -> bool:
    cmd = str(spec.get("command", ""))
    args = [str(a) for a in (spec.get("args") or [])]
    return Path(cmd).name == "taintseal" and len(args) >= 1 and args[0] == "proxy" and "--" in args


def wrap_mcp_config(config_path: Path, policy_path: Path, profile: str = "ide:claude-code") -> Path:
    """Idempotently wrap every MCP server command in config_path with 'taintseal proxy'."""
    backup_path = config_path.with_suffix(config_path.suffix + ".bak")
    if not backup_path.exists():
        shutil.copy2(config_path, backup_path)

    data = json.loads(config_path.read_text(encoding="utf-8"))
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return config_path

    changed = False
    for name, spec in servers.items():
        if not isinstance(spec, dict) or _is_wrapped_spec(spec):
            continue
        orig_cmd = spec.get("command")
        if not isinstance(orig_cmd, str):
            continue
        orig_args = [str(a) for a in (spec.get("args") or [])]
        spec["command"] = "taintseal"
        spec["args"] = [
            "proxy",
            "--server",
            str(name),
            "--policy",
            str(policy_path.resolve(strict=False)),
            "--profile",
            profile,
            "--",
            orig_cmd,
            *orig_args,
        ]
        changed = True

    if changed:
        config_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return config_path


def unwrap_mcp_config(config_path: Path) -> None:
    """Remove 'taintseal proxy' wrappers and restore original MCP server commands."""
    if not config_path.exists():
        return
    data = json.loads(config_path.read_text(encoding="utf-8"))
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return

    changed = False
    for spec in servers.values():
        if not isinstance(spec, dict) or not _is_wrapped_spec(spec):
            continue
        args = [str(a) for a in spec["args"]]
        sep = args.index("--")
        orig = args[sep + 1 :]
        if orig:
            spec["command"] = orig[0]
            spec["args"] = orig[1:]
            changed = True

    if changed:
        config_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _entry_is_taintseal_hook(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    inner = entry.get("hooks")
    if not isinstance(inner, list):
        return False
    return any(isinstance(h, dict) and _HOOK_MARKER in str(h.get("command", "")) for h in inner)


def install_claude_code_hooks(
    settings_path: Path,
    policy_path: Path,
    profile: str = "ide:claude-code",
) -> None:
    """Idempotently install SessionStart / PreToolUse / PostToolUse hooks in Claude Code settings."""
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    if settings_path.exists():
        backup_path = settings_path.with_suffix(settings_path.suffix + ".bak")
        if not backup_path.exists():
            shutil.copy2(settings_path, backup_path)
        data = json.loads(settings_path.read_text(encoding="utf-8"))
    else:
        data = {}

    hooks_root = data.setdefault("hooks", {})
    resolved_policy = str(policy_path.resolve(strict=False))
    hook_cmd = f"taintseal hook claude-code --policy {shlex.quote(resolved_policy)} --profile {shlex.quote(profile)}"

    for event in _CLAUDE_HOOK_EVENTS:
        entries = hooks_root.setdefault(event, [])
        if not any(_entry_is_taintseal_hook(e) for e in entries):
            entries.append({"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd}]})

    settings_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def uninstall_claude_code_hooks(settings_path: Path) -> None:
    """Remove TaintSeal hook entries from Claude Code settings while preserving user hooks."""
    if not settings_path.exists():
        return
    data = json.loads(settings_path.read_text(encoding="utf-8"))
    hooks_root = data.get("hooks")
    if not isinstance(hooks_root, dict):
        return

    for event in list(hooks_root.keys()):
        entries = hooks_root[event]
        if isinstance(entries, list):
            filtered = [e for e in entries if not _entry_is_taintseal_hook(e)]
            if filtered:
                hooks_root[event] = filtered
            else:
                del hooks_root[event]

    if not hooks_root:
        del data["hooks"]

    settings_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
