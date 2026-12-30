"""Shared fail-closed MCP deferral validator and hook lifecycle helpers."""

from __future__ import annotations

import json
import math
import os
import shutil
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from taintseal.audit import compute_args_digest
from taintseal.engine import PolicyEngine
from taintseal.models import AuditEntry, DecisionAction
from taintseal.remote_proxy import (
    _ENV_VAR_NAME_RE,
    _HEADER_NAME_RE,
    _RESERVED_HEADERS,
    RemoteTransportError,
    validate_remote_url,
)
from taintseal.state import SessionStateStore

_STDIO_VALUE_FLAGS = frozenset({"--server", "--policy", "--profile", "--session", "--db", "--log"})
_STDIO_BOOL_FLAGS = frozenset({"--headless"})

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
_VALID_TRANSPORTS = frozenset({"auto", "streamable-http", "sse"})
_VALID_AUTH_MODES = frozenset({"auto", "oauth", "none"})
_FORBIDDEN_ENV_KEYS = frozenset({"PATH", "HOME", "PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"})
_FORBIDDEN_ENV_PREFIXES = ("LD_", "DYLD_")


def _is_env_hijack_safe(spec: Mapping[str, Any]) -> bool:
    """Reject wrapper env dicts that could hijack binary resolution, Python imports, or TaintSeal state."""
    if "env" not in spec or spec["env"] is None:
        return True
    raw_env = spec["env"]
    if not isinstance(raw_env, dict):
        return False
    for k, v in raw_env.items():
        if not isinstance(k, str) or not isinstance(v, str):
            return False
        ku = k.upper()
        if ku in _FORBIDDEN_ENV_KEYS or ku.startswith(_FORBIDDEN_ENV_PREFIXES):
            return False
        if ku.startswith("TAINTSEAL_") and not ku.startswith("TAINTSEAL_HDR_"):
            return False
    return True


def is_trusted_taintseal_cmd(cmd: str) -> bool:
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


def _policy_matches(found_policy: str, expected_policy: Path | None) -> bool:
    if expected_policy is None:
        return True
    try:
        return Path(found_policy).resolve(strict=False) == expected_policy.resolve(strict=False)
    except OSError:
        return False


def validate_proxy_stdio_args(
    args: list[str],
    *,
    expected_server: str | None = None,
    expected_policy: Path | None = None,
    expected_profile: str | None = None,
) -> bool:
    """Strictly validate 'taintseal proxy ... -- <cmd...>' CLI arguments before deferring Hook enforcement."""
    if not args or args[0] != "proxy" or "--" not in args:
        return False
    sep = args.index("--")
    opt_tokens = args[1:sep]
    downstream = args[sep + 1 :]
    if not downstream or not isinstance(downstream[0], str) or not downstream[0].strip() or downstream[0] == "--":
        return False

    seen: dict[str, str] = {}
    seen_bools: set[str] = set()
    i = 0
    while i < len(opt_tokens):
        tok = opt_tokens[i]
        if tok in _STDIO_BOOL_FLAGS:
            if tok in seen_bools:
                return False
            seen_bools.add(tok)
            i += 1
            continue
        if "=" in tok and tok.startswith("--"):
            flag, val = tok.split("=", 1)
            if flag not in _STDIO_VALUE_FLAGS:
                return False
            i += 1
        elif tok in _STDIO_VALUE_FLAGS:
            if i + 1 >= len(opt_tokens):
                return False
            flag = tok
            val = opt_tokens[i + 1]
            i += 2
        else:
            return False

        if flag in seen or not val.strip():
            return False
        seen[flag] = val

    # Reject state/audit/session redirection overrides on deferred wrappers.
    if "--db" in seen or "--log" in seen or "--session" in seen:
        return False

    server_val = seen.get("--server")
    policy_val = seen.get("--policy")
    if not server_val or not policy_val:
        return False
    if expected_server is not None and server_val != expected_server:
        return False
    if not _policy_matches(policy_val, expected_policy):
        return False
    if expected_profile is not None and "--profile" in seen and seen["--profile"] != expected_profile:
        return False
    return True


def validate_proxy_remote_args(
    args: list[str],
    *,
    expected_server: str | None = None,
    expected_policy: Path | None = None,
    expected_profile: str | None = None,
) -> bool:
    """Strictly validate 'taintseal proxy-remote' CLI arguments before deferring Hook enforcement."""
    if not args or args[0] != "proxy-remote":
        return False

    seen: dict[str, str] = {}
    seen_bools: set[str] = set()
    seen_header_lower: set[str] = set()
    seen_env_vars: set[str] = set()
    has_static_auth_header = False

    i = 1
    while i < len(args):
        tok = args[i]
        if tok in _REMOTE_BOOL_FLAGS:
            if tok in seen_bools:
                return False
            seen_bools.add(tok)
            i += 1
            continue
        if "=" in tok and tok.startswith("--"):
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

        if flag == "--header-env":
            if "=" not in val:
                return False
            hdr_name, env_var = val.split("=", 1)
            hdr_name = hdr_name.strip()
            env_var = env_var.strip()
            if not _HEADER_NAME_RE.fullmatch(hdr_name):
                return False
            hdr_low = hdr_name.lower()
            if hdr_low in _RESERVED_HEADERS or hdr_low in seen_header_lower:
                return False
            if not _ENV_VAR_NAME_RE.fullmatch(env_var) or env_var in seen_env_vars:
                return False
            seen_header_lower.add(hdr_low)
            seen_env_vars.add(env_var)
            if hdr_low == "authorization":
                has_static_auth_header = True
            continue

        if flag in seen or not val.strip():
            return False
        seen[flag] = val

    # Reject state/audit/session redirection overrides on deferred wrappers.
    if "--db" in seen or "--log" in seen or "--session" in seen:
        return False

    server_val = seen.get("--server")
    url_val = seen.get("--url")
    policy_val = seen.get("--policy")
    if not server_val or not url_val or not policy_val:
        return False
    if expected_server is not None and server_val != expected_server:
        return False
    if not _policy_matches(policy_val, expected_policy):
        return False
    if expected_profile is not None and "--profile" in seen and seen["--profile"] != expected_profile:
        return False

    url_key = seen.get("--url-key")
    if url_key is not None and url_key not in ("url", "serverUrl"):
        return False

    transport_val = seen.get("--transport")
    if transport_val is not None and transport_val.strip().lower() not in _VALID_TRANSPORTS:
        return False

    timeout_val = seen.get("--timeout")
    if timeout_val is not None:
        try:
            t_num = float(timeout_val)
        except ValueError:
            return False
        if not math.isfinite(t_num) or t_num <= 0:
            return False

    auth_val = seen.get("--auth")
    if auth_val is not None and auth_val not in _VALID_AUTH_MODES:
        return False

    try:
        validate_remote_url(url_val)
    except RemoteTransportError:
        return False

    if auth_val == "oauth":
        if has_static_auth_header:
            return False
        from taintseal.oauth import OAuthError, is_loopback_host, validate_oauth_endpoint_url

        lb = is_loopback_host(urlsplit(url_val).hostname or "")
        try:
            validate_oauth_endpoint_url(url_val, allow_http_loopback=lb, allow_loopback_host=lb)
        except OAuthError:
            return False

    return True


def is_mcp_server_wrapped(
    workspace_root: Path,
    server_name: str,
    *,
    config_candidates: Sequence[Path] | None = None,
    expected_policy: Path | None = None,
    expected_profile: str | None = None,
) -> bool:
    """Return True iff the highest-priority MCP config defining server_name wraps it validly.

    Fail-closed rules:
    - If a higher-priority config exists (including broken symlink) and is malformed/unreadable -> False.
    - If 'mcpServers' is explicitly present and not a dict (including null) -> False.
    - If server_name exists in a higher-priority config's mcpServers -> decide strictly from that entry.
    - Reject non-string args elements, dangerous env hijack overrides, and --db/--log/--session overrides.
    """
    candidates = tuple(config_candidates) if config_candidates is not None else (workspace_root / ".mcp.json",)
    for mcp_path in candidates:
        if not mcp_path.exists() and not mcp_path.is_symlink():
            continue
        try:
            data = json.loads(mcp_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError, RecursionError):
            return False
        if not isinstance(data, dict):
            return False
        if "mcpServers" not in data:
            continue
        servers = data["mcpServers"]
        if not isinstance(servers, dict):
            return False
        if server_name not in servers:
            continue
        spec = servers.get(server_name)
        if not isinstance(spec, dict):
            return False
        if not _is_env_hijack_safe(spec):
            return False
        cmd = spec.get("command")
        if not isinstance(cmd, str) or not is_trusted_taintseal_cmd(cmd):
            return False
        raw_args = spec.get("args")
        if not isinstance(raw_args, list) or not all(isinstance(a, str) for a in raw_args):
            return False
        if not raw_args:
            return False
        if raw_args[0] == "proxy":
            return validate_proxy_stdio_args(
                raw_args,
                expected_server=server_name,
                expected_policy=expected_policy,
                expected_profile=expected_profile,
            )
        if raw_args[0] == "proxy-remote":
            return validate_proxy_remote_args(
                raw_args,
                expected_server=server_name,
                expected_policy=expected_policy,
                expected_profile=expected_profile,
            )
        return False
    return False


def parse_mcp_tool_name(raw_name: str, explicit_server: str | None = None) -> tuple[str, str]:
    """Map native or MCP tool names (mcp__<srv>__<tool>, MCP:<srv>:<tool>, or explicit server)."""
    if isinstance(explicit_server, str) and explicit_server.strip():
        srv = explicit_server.strip()
        if raw_name.startswith(f"mcp__{srv}__"):
            return srv, raw_name[len(f"mcp__{srv}__") :]
        if raw_name.startswith(f"MCP:{srv}:"):
            return srv, raw_name[len(f"MCP:{srv}:") :]
        return srv, raw_name
    if raw_name.startswith("mcp__"):
        parts = raw_name.split("__", 2)
        if len(parts) == 3 and parts[1] and parts[2]:
            return parts[1], parts[2]
    if raw_name.startswith("MCP:"):
        parts = raw_name.split(":", 2)
        if len(parts) == 3 and parts[1] and parts[2]:
            return parts[1], parts[2]
    return "native", raw_name


def resolve_native_tool_alias(
    engine: PolicyEngine,
    profile: str,
    server: str,
    tool: str,
    aliases: Mapping[str, str],
) -> str:
    """Apply host native tool alias only when EXACT policy rule is absent for server == 'native' (ignores wildcards)."""
    if server != "native":
        return tool
    alias = aliases.get(tool)
    if not alias:
        return tool
    prof = engine._get_profile(profile)
    if prof is None:
        return tool
    if f"{server}:{tool}" in prof.tools or tool in prof.tools:
        return tool
    if f"{server}:{alias}" in prof.tools or alias in prof.tools:
        return alias
    return tool


def derive_hook_session_key(
    payload: Mapping[str, Any],
    engine: PolicyEngine,
    *,
    id_fields: Sequence[str] = ("session_id",),
) -> str:
    """Derive cross-process session key (TAINTSEAL_SESSION_ID env > payload id > workspace default)."""
    explicit_env = os.environ.get("TAINTSEAL_SESSION_ID")
    if explicit_env:
        return explicit_env
    for field in id_fields:
        val = payload.get(field)
        if val is not None and str(val).strip():
            return str(val).strip()
    return SessionStateStore.derive_session_key(engine.workspace_root)


def handle_session_start(
    engine: PolicyEngine,
    session_key: str,
    profile: str,
    host_label: str,
    source: Any,
) -> None:
    """Reset session taint ONLY on fresh startup/clear (never on context compaction or resume)."""
    if source in (None, "startup", "clear"):
        before = engine.store.get_state(session_key)
        after = engine.store.reset_session(session_key, f"{host_label} SessionStart:{source or 'startup'}")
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
                reason=f"Session reset on {host_label} SessionStart (source={source or 'startup'}).",
            )
        )
