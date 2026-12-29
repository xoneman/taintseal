"""Starter policy/lockfile generator and idempotent MCP / Claude Code config wrappers."""

from __future__ import annotations

import hashlib
import json
import re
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


_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_RESERVED_HEADER_NAMES = frozenset(
    {"host", "content-length", "transfer-encoding", "connection", "te", "upgrade"}
)


def _is_stdio_wrapped_spec(spec: dict[str, Any]) -> bool:
    cmd = str(spec.get("command", ""))
    args = [str(a) for a in (spec.get("args") or [])] if isinstance(spec.get("args"), list) else []
    return Path(cmd).name in ("taintseal", "taintseal.exe") and len(args) >= 1 and args[0] == "proxy" and "--" in args


def _is_remote_wrapped_spec(spec: dict[str, Any]) -> bool:
    cmd = str(spec.get("command", ""))
    args = [str(a) for a in (spec.get("args") or [])] if isinstance(spec.get("args"), list) else []
    return (
        Path(cmd).name in ("taintseal", "taintseal.exe")
        and len(args) >= 3
        and args[0] == "proxy-remote"
        and "--url" in args
    )


def _is_wrapped_spec(spec: dict[str, Any]) -> bool:
    return _is_stdio_wrapped_spec(spec) or _is_remote_wrapped_spec(spec)


def _make_header_env_var(server_name: str, header_name: str, existing_keys: set[str]) -> str:
    sanitized = re.sub(r"[^A-Za-z0-9]+", "_", header_name).strip("_").upper() or "HEADER"
    digest = hashlib.sha256(f"{server_name}\0{header_name}".encode("utf-8")).hexdigest()[:8].upper()
    base = f"TAINTSEAL_HDR_{sanitized}_{digest}"
    candidate = base
    suffix = 2
    while candidate in existing_keys:
        candidate = f"{base}_{suffix}"
        suffix += 1
    existing_keys.add(candidate)
    return candidate


def _extract_remote_url_key(spec: dict[str, Any]) -> tuple[str, str] | None:
    if isinstance(spec.get("url"), str) and spec["url"].strip():
        return "url", spec["url"].strip()
    if isinstance(spec.get("serverUrl"), str) and spec["serverUrl"].strip():
        return "serverUrl", spec["serverUrl"].strip()
    return None


def _parse_proxy_remote_args(args: list[str]) -> dict[str, Any] | None:
    """Parse flags from a taintseal proxy-remote args list for lossless unwrap."""
    if not args or args[0] != "proxy-remote":
        return None
    meta: dict[str, Any] = {
        "url": None,
        "url_key": "url",
        "orig_type": None,
        "orig_empty_headers": False,
        "orig_had_env": False,
        "header_envs": [],
    }
    i = 1
    while i < len(args):
        tok = args[i]
        if tok == "--orig-empty-headers":
            meta["orig_empty_headers"] = True
            i += 1
            continue
        if tok == "--orig-had-env":
            meta["orig_had_env"] = True
            i += 1
            continue
        if tok in ("--url", "--url-key", "--orig-type", "--header-env"):
            if i + 1 >= len(args):
                return None
            val = args[i + 1]
            if tok == "--url":
                meta["url"] = val
            elif tok == "--url-key":
                if val not in ("url", "serverUrl"):
                    return None
                meta["url_key"] = val
            elif tok == "--orig-type":
                meta["orig_type"] = val
            elif tok == "--header-env":
                if "=" not in val:
                    return None
                hdr_name, env_var = val.split("=", 1)
                meta["header_envs"].append((hdr_name, env_var))
            i += 2
            continue
        if tok.startswith("--") and i + 1 < len(args) and tok not in ("--headless",):
            i += 2
            continue
        i += 1
    if not isinstance(meta["url"], str) or not meta["url"]:
        return None
    return meta


def wrap_mcp_config(
    config_path: Path,
    policy_path: Path,
    profile: str = "ide:claude-code",
    *,
    include_remote_no_auth: bool = False,
    skipped_remote: list[str] | None = None,
) -> Path:
    """Idempotently wrap stdio and (optionally headerless) remote MCP server entries."""
    data = json.loads(config_path.read_text(encoding="utf-8"))
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return config_path

    resolved_policy = str(policy_path.resolve(strict=False))
    # Phase 1: Validate all candidate remote headers before mutating anything (atomic failure).
    pending_remote_wraps: list[tuple[str, dict[str, Any], str, str, dict[str, str], bool]] = []
    for name, spec in servers.items():
        if not isinstance(spec, dict) or _is_wrapped_spec(spec):
            continue
        if isinstance(spec.get("command"), str):
            continue
        url_info = _extract_remote_url_key(spec)
        if url_info is None:
            continue
        url_key, raw_url = url_info
        if any(ch in raw_url for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"Remote MCP server '{name}' URL contains forbidden control characters.")
        raw_headers = spec.get("headers")
        has_headers = isinstance(raw_headers, dict) and len(raw_headers) > 0
        orig_empty_headers = isinstance(raw_headers, dict) and len(raw_headers) == 0
        if not has_headers:
            if not include_remote_no_auth:
                if skipped_remote is not None:
                    skipped_remote.append(str(name))
                continue
            hdrs: dict[str, str] = {}
        else:
            hdrs = {}
            for hk, hv in raw_headers.items():
                hk_s = str(hk)
                hv_s = str(hv)
                if not _HEADER_NAME_RE.match(hk_s):
                    raise ValueError(f"Remote MCP server '{name}' contains an invalid HTTP header name.")
                if hk_s.lower() in _RESERVED_HEADER_NAMES:
                    raise ValueError(f"Remote MCP server '{name}' uses reserved HTTP header '{hk_s}'.")
                if any(ch in hv_s for ch in ("\r", "\n", "\x00")):
                    raise ValueError(
                        f"Remote MCP server '{name}' header '{hk_s}' contains forbidden control characters."
                    )
                hdrs[hk_s] = hv_s
        pending_remote_wraps.append((str(name), spec, url_key, raw_url, hdrs, orig_empty_headers))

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
            resolved_policy,
            "--profile",
            profile,
            "--",
            orig_cmd,
            *orig_args,
        ]
        changed = True

    for name, spec, url_key, raw_url, hdrs, orig_empty_headers in pending_remote_wraps:
        had_env_field = "env" in spec
        raw_env = spec.get("env")
        env_map: dict[str, str] = (
            {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
        )
        existing_keys = set(env_map.keys())
        orig_type = spec.get("type") if isinstance(spec.get("type"), str) else None
        norm_type = orig_type.strip().lower().replace("_", "-") if orig_type else ""
        if norm_type == "sse":
            inferred_transport = "sse"
        elif norm_type in ("http", "streamable-http"):
            inferred_transport = "streamable-http"
        else:
            inferred_transport = "auto"

        proxy_args = [
            "proxy-remote",
            "--server",
            name,
            "--url",
            raw_url,
            "--policy",
            resolved_policy,
            "--profile",
            profile,
            "--transport",
            inferred_transport,
        ]
        if url_key != "url":
            proxy_args.extend(["--url-key", url_key])
        if orig_type is not None:
            proxy_args.extend(["--orig-type", orig_type])
        if orig_empty_headers:
            proxy_args.append("--orig-empty-headers")
        if had_env_field and len(env_map) == 0:
            proxy_args.append("--orig-had-env")
        for hk, hv in hdrs.items():
            env_key = _make_header_env_var(name, hk, existing_keys)
            env_map[env_key] = hv
            proxy_args.extend(["--header-env", f"{hk}={env_key}"])

        spec.pop("url", None)
        spec.pop("serverUrl", None)
        spec.pop("type", None)
        spec.pop("headers", None)
        spec["command"] = "taintseal"
        spec["args"] = proxy_args
        if env_map or had_env_field:
            spec["env"] = env_map
        changed = True

    if changed:
        backup_path = config_path.with_suffix(config_path.suffix + ".bak")
        if not backup_path.exists():
            shutil.copy2(config_path, backup_path)
        config_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return config_path


def unwrap_mcp_config(config_path: Path) -> None:
    """Remove 'taintseal proxy' / 'taintseal proxy-remote' wrappers losslessly."""
    if not config_path.exists():
        return
    data = json.loads(config_path.read_text(encoding="utf-8"))
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return

    changed = False
    for spec in servers.values():
        if not isinstance(spec, dict):
            continue
        if _is_stdio_wrapped_spec(spec):
            args = [str(a) for a in spec["args"]]
            sep = args.index("--")
            orig = args[sep + 1 :]
            if orig:
                spec["command"] = orig[0]
                spec["args"] = orig[1:]
                changed = True
            continue
        if _is_remote_wrapped_spec(spec):
            args = [str(a) for a in spec["args"]]
            meta = _parse_proxy_remote_args(args)
            if meta is None:
                continue
            raw_env = spec.get("env")
            env_map: dict[str, Any] = dict(raw_env) if isinstance(raw_env, dict) else {}
            # Atomic check: verify every referenced header env var exists before mutating spec.
            if any(env_var not in env_map for _, env_var in meta["header_envs"]):
                continue
            restored_headers: dict[str, str] = {}
            for hdr_name, env_var in meta["header_envs"]:
                restored_headers[hdr_name] = str(env_map.pop(env_var))
            spec.pop("command", None)
            spec.pop("args", None)
            spec[meta["url_key"]] = meta["url"]
            if meta["orig_type"] is not None:
                spec["type"] = meta["orig_type"]
            if restored_headers:
                spec["headers"] = restored_headers
            elif meta["orig_empty_headers"]:
                spec["headers"] = {}
            if env_map or meta["orig_had_env"]:
                spec["env"] = env_map
            else:
                spec.pop("env", None)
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
