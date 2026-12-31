"""Starter policy/lockfile generator and idempotent MCP / Claude Code config wrappers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import tempfile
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
from taintseal.remote_proxy import RemoteTransportError, _is_safe_header_value, validate_remote_url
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
    if Path(cmd).name not in ("taintseal", "taintseal.exe") or not args or args[0] != "proxy-remote":
        return False
    return _parse_proxy_remote_args(args) is not None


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
    has_url = "url" in spec
    has_server_url = "serverUrl" in spec
    if has_url and has_server_url:
        raise ValueError("Remote MCP server entry specifies both 'url' and 'serverUrl' (ambiguous).")
    if isinstance(spec.get("url"), str) and spec["url"].strip():
        return "url", spec["url"]
    if isinstance(spec.get("serverUrl"), str) and spec["serverUrl"].strip():
        return "serverUrl", spec["serverUrl"]
    return None


def _parse_proxy_remote_args(args: list[str]) -> dict[str, Any] | None:
    """Parse flags from a taintseal proxy-remote args list for lossless unwrap (supports --flag val and --flag=val)."""
    if not args or args[0] != "proxy-remote":
        return None
    meta: dict[str, Any] = {
        "url": None,
        "url_key": "url",
        "orig_type": None,
        "orig_empty_headers": False,
        "orig_had_env": False,
        "header_envs": [],
        "auth": None,
        "token_store": None,
    }
    seen_header_lower: set[str] = set()
    seen_env_vars: set[str] = set()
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
        if tok == "--headless":
            i += 1
            continue
        flag: str | None = None
        val: str | None = None
        if "=" in tok and tok.startswith("--"):
            flag, val = tok.split("=", 1)
            i += 1
        elif tok in (
            "--url",
            "--url-key",
            "--orig-type",
            "--header-env",
            "--server",
            "--policy",
            "--profile",
            "--transport",
            "--auth",
            "--token-store",
            "--session",
            "--db",
            "--log",
            "--timeout",
        ):
            if i + 1 >= len(args):
                return None
            flag = tok
            val = args[i + 1]
            i += 2
        else:
            i += 1
            continue

        if flag == "--url":
            if meta["url"] is not None:
                return None
            meta["url"] = val
        elif flag == "--url-key":
            if val not in ("url", "serverUrl"):
                return None
            meta["url_key"] = val
        elif flag == "--orig-type":
            meta["orig_type"] = val
        elif flag == "--auth":
            if meta["auth"] is not None or val not in ("auto", "oauth", "none"):
                return None
            meta["auth"] = val
        elif flag == "--token-store":
            if meta["token_store"] is not None or not val or not val.strip():
                return None
            meta["token_store"] = val
        elif flag == "--header-env":
            if val is None or "=" not in val:
                return None
            hdr_name, env_var = val.split("=", 1)
            hdr_low = hdr_name.lower()
            if hdr_low in seen_header_lower or env_var in seen_env_vars:
                return None
            seen_header_lower.add(hdr_low)
            seen_env_vars.add(env_var)
            meta["header_envs"].append((hdr_name, env_var))
    if not isinstance(meta["url"], str) or not meta["url"]:
        return None
    return meta


def wrap_mcp_config(
    config_path: Path,
    policy_path: Path,
    profile: str = "ide:claude-code",
    *,
    include_remote_no_auth: bool = False,
    include_remote_oauth: bool = False,
    token_store: Path | None = None,
    skipped_remote: list[str] | None = None,
) -> Path:
    """Idempotently wrap stdio and (optionally headerless/OAuth) remote MCP server entries."""
    from taintseal.oauth import OAuthTokenStore

    data = json.loads(config_path.read_text(encoding="utf-8"))
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return config_path

    oauth_store = OAuthTokenStore(token_store)
    resolved_policy = str(policy_path.resolve(strict=False))
    # Phase 1: Validate all candidate remote entries before mutating anything (atomic failure).
    pending_remote_wraps: list[tuple[str, dict[str, Any], str, str, dict[str, str], bool, str | None]] = []
    for name, spec in servers.items():
        if not isinstance(spec, dict) or _is_wrapped_spec(spec):
            continue
        if isinstance(spec.get("command"), str):
            continue
        url_info = _extract_remote_url_key(spec)
        if url_info is None:
            continue
        url_key, raw_url = url_info
        try:
            validate_remote_url(raw_url)
        except RemoteTransportError as exc:
            raise ValueError(f"Remote MCP server '{name}': {exc}") from exc
        if "type" in spec and not isinstance(spec["type"], str):
            raise ValueError(f"Remote MCP server '{name}' has non-string 'type' field.")
        if "headers" in spec and spec["headers"] is not None and not isinstance(spec["headers"], dict):
            raise ValueError(f"Remote MCP server '{name}' has non-object 'headers' field.")
        raw_headers = spec.get("headers")
        has_headers = isinstance(raw_headers, dict) and len(raw_headers) > 0
        orig_empty_headers = isinstance(raw_headers, dict) and len(raw_headers) == 0
        auth_flag: str | None = None
        if not has_headers:
            cached_oauth = oauth_store.has_token(raw_url)
            if include_remote_oauth or cached_oauth:
                from urllib.parse import urlsplit

                from taintseal.oauth import (
                    OAuthError,
                    canonicalize_resource_url,
                    is_loopback_host,
                    validate_oauth_endpoint_url,
                )

                try:
                    canon_u = canonicalize_resource_url(raw_url)
                    lb = is_loopback_host(urlsplit(canon_u).hostname or "")
                    validate_oauth_endpoint_url(canon_u, allow_http_loopback=lb, allow_loopback_host=lb)
                except OAuthError as exc:
                    raise ValueError(f"Remote MCP server '{name}': {exc}") from exc
                auth_flag = "oauth"
                hdrs: dict[str, str] = {}
            elif include_remote_no_auth:
                hdrs = {}
            else:
                if skipped_remote is not None:
                    skipped_remote.append(str(name))
                continue
        elif isinstance(raw_headers, dict):
            hdrs = {}
            seen_low: set[str] = set()
            for hk, hv in raw_headers.items():
                hk_s = str(hk)
                hv_s = str(hv)
                if not _HEADER_NAME_RE.fullmatch(hk_s):
                    raise ValueError(f"Remote MCP server '{name}' contains an invalid HTTP header name.")
                if hk_s.lower() in _RESERVED_HEADER_NAMES:
                    raise ValueError(f"Remote MCP server '{name}' uses reserved HTTP header '{hk_s}'.")
                if hk_s.lower() in seen_low:
                    raise ValueError(f"Remote MCP server '{name}' has duplicate HTTP header '{hk_s}'.")
                if not _is_safe_header_value(hv_s):
                    raise ValueError(
                        f"Remote MCP server '{name}' header '{hk_s}' contains forbidden control or non-latin-1 characters."
                    )
                seen_low.add(hk_s.lower())
                hdrs[hk_s] = hv_s
        pending_remote_wraps.append((str(name), spec, url_key, raw_url, hdrs, orig_empty_headers, auth_flag))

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

    for name, spec, url_key, raw_url, hdrs, orig_empty_headers, auth_flag in pending_remote_wraps:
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
        if auth_flag is not None:
            proxy_args.extend(["--auth", auth_flag])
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


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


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
    data = _load_hook_json_or_empty(settings_path)
    hooks_root = data.get("hooks")
    if hooks_root is None:
        hooks_root = {}
        data["hooks"] = hooks_root
    if not isinstance(hooks_root, dict):
        raise ValueError(f"Claude Code settings 'hooks' field must be an object: {settings_path}")
    resolved_policy = str(policy_path.resolve(strict=False))
    hook_cmd = f"taintseal hook claude-code --policy {shlex.quote(resolved_policy)} --profile {shlex.quote(profile)}"

    for event in _CLAUDE_HOOK_EVENTS:
        entries = hooks_root.setdefault(event, [])
        if not isinstance(entries, list):
            raise ValueError(f"Claude Code settings event '{event}' must be a list: {settings_path}")
        if not any(_entry_is_taintseal_hook(e) for e in entries):
            entries.append({"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd}]})

    settings_path.parent.mkdir(parents=True, exist_ok=True)
    _backup_once(settings_path)
    _write_json_atomic(settings_path, data)


def uninstall_claude_code_hooks(settings_path: Path) -> None:
    """Remove TaintSeal hook entries from Claude Code settings while preserving user hooks."""
    if not settings_path.exists():
        return
    data = _load_hook_json_or_empty(settings_path)
    hooks_root = data.get("hooks")
    if hooks_root is None:
        return
    if not isinstance(hooks_root, dict):
        raise ValueError(f"Claude Code settings 'hooks' field must be an object: {settings_path}")

    changed = False
    for event in list(hooks_root.keys()):
        entries = hooks_root[event]
        if isinstance(entries, list):
            filtered = [e for e in entries if not _entry_is_taintseal_hook(e)]
            if len(filtered) != len(entries):
                changed = True
                if filtered:
                    hooks_root[event] = filtered
                else:
                    del hooks_root[event]

    if not changed:
        return
    if not hooks_root:
        del data["hooks"]

    _write_json_atomic(settings_path, data)


_CURSOR_HOOK_EVENTS = ("sessionStart", "preToolUse", "postToolUse")
_CODEX_HOOK_EVENTS = (
    ("SessionStart", "startup|clear|resume"),
    ("PreToolUse", ".*"),
    ("PostToolUse", ".*"),
)


def _is_taintseal_hook_command(cmd: Any, subcmd: str) -> bool:
    """Match genuine 'taintseal hook <subcmd>' command via shlex argv parsing (never substring match)."""
    if not isinstance(cmd, str) or not cmd.strip():
        return False
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return False
    if len(tokens) < 3:
        return False
    if Path(tokens[0]).name not in ("taintseal", "taintseal.exe"):
        return False
    return tokens[1] == "hook" and tokens[2] == subcmd


def _load_hook_json_or_empty(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Hook config must be a JSON object: {path}")
    return raw


def _backup_once(path: Path) -> None:
    if path.exists():
        backup_path = path.with_suffix(path.suffix + ".bak")
        if not backup_path.exists():
            shutil.copy2(path, backup_path)


def _cursor_entry_is_taintseal(entry: Any) -> bool:
    return isinstance(entry, dict) and _is_taintseal_hook_command(entry.get("command"), "cursor")


def install_cursor_hooks(
    hooks_path: Path,
    policy_path: Path,
    profile: str = "ide:cursor",
) -> None:
    """Idempotently install/upgrade sessionStart / preToolUse (failClosed=true) / postToolUse in .cursor/hooks.json."""
    data = _load_hook_json_or_empty(hooks_path)
    data.setdefault("version", 1)
    hooks_root = data.get("hooks")
    if hooks_root is None:
        hooks_root = {}
        data["hooks"] = hooks_root
    if not isinstance(hooks_root, dict):
        raise ValueError(f"Cursor hooks.json 'hooks' field must be an object: {hooks_path}")

    resolved_policy = str(policy_path.resolve(strict=False))
    hook_cmd = f"taintseal hook cursor --policy {shlex.quote(resolved_policy)} --profile {shlex.quote(profile)}"

    for event in _CURSOR_HOOK_EVENTS:
        entries = hooks_root.setdefault(event, [])
        if not isinstance(entries, list):
            raise ValueError(f"Cursor hooks.json event '{event}' must be a list: {hooks_path}")
        existing = next((e for e in entries if _cursor_entry_is_taintseal(e)), None)
        if existing is None:
            handler: dict[str, Any] = {"type": "command", "command": hook_cmd}
            if event == "preToolUse":
                handler["failClosed"] = True
            entries.append(handler)
        else:
            existing["type"] = "command"
            existing["command"] = hook_cmd
            if event == "preToolUse":
                existing["failClosed"] = True

    hooks_path.parent.mkdir(parents=True, exist_ok=True)
    _backup_once(hooks_path)
    _write_json_atomic(hooks_path, data)


def uninstall_cursor_hooks(hooks_path: Path) -> None:
    """Remove TaintSeal Cursor hook entries while preserving user hooks."""
    if not hooks_path.exists():
        return
    data = _load_hook_json_or_empty(hooks_path)
    hooks_root = data.get("hooks")
    if hooks_root is None:
        return
    if not isinstance(hooks_root, dict):
        raise ValueError(f"Cursor hooks.json 'hooks' field must be an object: {hooks_path}")

    changed = False
    for event in list(hooks_root.keys()):
        entries = hooks_root[event]
        if isinstance(entries, list):
            filtered = [e for e in entries if not _cursor_entry_is_taintseal(e)]
            if len(filtered) != len(entries):
                changed = True
                if filtered:
                    hooks_root[event] = filtered
                else:
                    del hooks_root[event]

    if not changed:
        return
    if not hooks_root:
        del data["hooks"]

    _write_json_atomic(hooks_path, data)


def _codex_hook_is_taintseal(hook_obj: Any) -> bool:
    return isinstance(hook_obj, dict) and _is_taintseal_hook_command(hook_obj.get("command"), "codex")


def _codex_entry_has_taintseal(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    inner = entry.get("hooks")
    if not isinstance(inner, list):
        return False
    return any(_codex_hook_is_taintseal(h) for h in inner)


def install_codex_hooks(
    hooks_path: Path,
    policy_path: Path,
    profile: str = "ide:codex",
) -> None:
    """Idempotently install/upgrade SessionStart / PreToolUse / PostToolUse hooks in .codex/hooks.json."""
    data = _load_hook_json_or_empty(hooks_path)
    hooks_root = data.get("hooks")
    if hooks_root is None:
        hooks_root = {}
        data["hooks"] = hooks_root
    if not isinstance(hooks_root, dict):
        raise ValueError(f"Codex hooks.json 'hooks' field must be an object: {hooks_path}")

    resolved_policy = str(policy_path.resolve(strict=False))
    hook_cmd = f"taintseal hook codex --policy {shlex.quote(resolved_policy)} --profile {shlex.quote(profile)}"

    for event, matcher in _CODEX_HOOK_EVENTS:
        entries = hooks_root.setdefault(event, [])
        if not isinstance(entries, list):
            raise ValueError(f"Codex hooks.json event '{event}' must be a list: {hooks_path}")
        existing_entry = next((e for e in entries if _codex_entry_has_taintseal(e)), None)
        if existing_entry is None:
            entries.append({"matcher": matcher, "hooks": [{"type": "command", "command": hook_cmd}]})
        else:
            if existing_entry.get("matcher") != matcher:
                existing_entry["matcher"] = matcher
            for h in existing_entry["hooks"]:
                if _codex_hook_is_taintseal(h):
                    h["type"] = "command"
                    h["command"] = hook_cmd

    hooks_path.parent.mkdir(parents=True, exist_ok=True)
    _backup_once(hooks_path)
    _write_json_atomic(hooks_path, data)


def uninstall_codex_hooks(hooks_path: Path) -> None:
    """Remove only TaintSeal Codex CLI commands while preserving co-located user hooks."""
    if not hooks_path.exists():
        return
    data = _load_hook_json_or_empty(hooks_path)
    hooks_root = data.get("hooks")
    if hooks_root is None:
        return
    if not isinstance(hooks_root, dict):
        raise ValueError(f"Codex hooks.json 'hooks' field must be an object: {hooks_path}")

    changed = False
    for event in list(hooks_root.keys()):
        entries = hooks_root[event]
        if not isinstance(entries, list):
            continue
        new_entries: list[Any] = []
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("hooks"), list):
                kept = [h for h in entry["hooks"] if not _codex_hook_is_taintseal(h)]
                if len(kept) != len(entry["hooks"]):
                    changed = True
                    if kept:
                        updated = dict(entry)
                        updated["hooks"] = kept
                        new_entries.append(updated)
                    continue
            new_entries.append(entry)
        if new_entries:
            hooks_root[event] = new_entries
        else:
            del hooks_root[event]

    if not changed:
        return
    if not hooks_root:
        del data["hooks"]

    _write_json_atomic(hooks_path, data)
