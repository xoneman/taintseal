"""MCP and IDE host config discovery plus local-only read-only tools/list introspection."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from taintseal import __version__
from taintseal.models import CapabilityTag

_VERSION_PIN_RE = re.compile(r"(@[0-9]+\.[0-9]+(\.[0-9]+)?|==[0-9]+(\.[0-9]+)*|@[0-9a-f]{7,40})")
_NESTED_MCP_FILENAMES = {
    ".mcp.json",
    "mcp_config.json",
    "mcp_servers_config.json",
    "mcp_sse_config.json",
    "mcp.json",
}
_IGNORED_SCAN_DIRS = {
    ".venv",
    "venv",
    ".git",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".taintseal",
}
_TEST_SCAN_DIRS = {"tests", "test", "__tests__", "templates"}
_MAX_NESTED_MCP_DEPTH = 6
_MAX_CONFIG_BYTES = 1_048_576


def _safe_read_config_text(path: Path, *, root_res: Path | None = None) -> str | None:
    """Read a regular config file safely within root_res (if specified) and size cap."""
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return None
    if root_res is not None and not resolved.is_relative_to(root_res):
        return None
    try:
        st = resolved.stat()
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_CONFIG_BYTES:
        return None
    try:
        return resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


@dataclass
class ScanWarning:
    file: str
    message: str


@dataclass
class DiscoveredTool:
    name: str
    server: str
    tags: list[CapabilityTag] = field(default_factory=list)
    preset: str | None = None
    source_file: str = ""
    line: int = 1
    signature_text: str = ""
    docstring: str = ""
    sinks: list[str] = field(default_factory=list)
    confidence: str = "high"


@dataclass
class DiscoveredServer:
    name: str
    command: list[str]
    env: dict[str, str] = field(default_factory=dict)
    source_file: str = ""
    pinned: bool = False
    version: str | None = None
    transport: str = "stdio"  # "stdio" | "http" | "sse" | "streamable-http"
    url: str | None = None


@dataclass
class DiscoveredProfile:
    name: str
    kind: str  # "ide" | "agent"
    source_files: list[str] = field(default_factory=list)
    servers: list[DiscoveredServer] = field(default_factory=list)
    tools: list[DiscoveredTool] = field(default_factory=list)
    confidence: str = "high"


def _unwrap_proxy_command(cmd_parts: list[str]) -> list[str]:
    """If an MCP command is already wrapped by 'taintseal proxy ... -- <orig>', return <orig>."""
    if len(cmd_parts) >= 3 and "taintseal" in Path(cmd_parts[0]).name and cmd_parts[1] == "proxy":
        if "--" in cmd_parts:
            idx = cmd_parts.index("--")
            return cmd_parts[idx + 1 :]
    return cmd_parts


def _unwrap_remote_proxy_command(cmd_parts: list[str]) -> tuple[str, str] | None:
    """If an MCP command is wrapped by 'taintseal proxy-remote', return (transport, url)."""
    if len(cmd_parts) < 3 or Path(cmd_parts[0]).name not in ("taintseal", "taintseal.exe"):
        return None
    if cmd_parts[1] != "proxy-remote":
        return None
    url: str | None = None
    orig_type: str | None = None
    cli_transport: str | None = None
    i = 2
    while i < len(cmd_parts):
        tok = cmd_parts[i]
        flag: str | None = None
        val: str | None = None
        if "=" in tok and tok.startswith("--"):
            flag, raw_v = tok.split("=", 1)
            val = raw_v.strip()
            i += 1
        elif (
            tok
            in (
                "--url",
                "--orig-type",
                "--transport",
                "--auth",
                "--token-store",
                "--server",
                "--policy",
                "--profile",
                "--header-env",
                "--session",
                "--db",
                "--log",
                "--timeout",
                "--url-key",
            )
            and i + 1 < len(cmd_parts)
        ):
            flag = tok
            val = cmd_parts[i + 1].strip()
            i += 2
        else:
            i += 1
            continue
        if flag == "--url" and val:
            url = val
        elif flag == "--orig-type" and val:
            orig_type = val.lower().replace("_", "-")
        elif flag == "--transport" and val:
            cli_transport = val.lower().replace("_", "-")
    if not url:
        return None
    if orig_type in {"http", "sse", "streamable-http"}:
        transport = orig_type
    elif cli_transport in {"http", "sse", "streamable-http"}:
        transport = cli_transport
    elif "/sse" in url.lower():
        transport = "sse"
    else:
        transport = "http"
    return transport, url


def _detect_server_pin(cmd_parts: list[str]) -> tuple[bool, str | None]:
    joined = " ".join(cmd_parts)
    if not cmd_parts:
        return False, None
    exe = Path(cmd_parts[0]).name
    if exe in ("npx", "uvx", "bunx", "pnpx", "pipx"):
        m = _VERSION_PIN_RE.search(joined)
        if m:
            return True, m.group(0).lstrip("@=")
        return False, None
    if exe == "uv" and len(cmd_parts) >= 3 and cmd_parts[1] == "tool" and cmd_parts[2] == "run":
        m = _VERSION_PIN_RE.search(joined)
        return (True, m.group(0).lstrip("@=")) if m else (False, None)
    if exe == "docker":
        if "@sha256:" in joined:
            return True, "digest"
        if ":latest" in joined:
            return False, None
        m = re.search(r":[0-9]+\.[0-9]+(\.[0-9]+)?", joined)
        return (True, m.group(0).lstrip(":")) if m else (False, None)
    return True, None


def _preset_for_server(server_name: str, cmd_parts: list[str]) -> tuple[str | None, list[CapabilityTag]]:
    hint = (server_name + " " + " ".join(cmd_parts)).lower()
    if any(k in hint for k in ("fetch", "browser", "playwright", "puppeteer", "firecrawl", "scrape", "crawl")):
        return "fetch", ["source:untrusted", "sink:external_egress"]
    if "filesystem" in hint or "fs" == server_name.lower():
        return "filesystem", ["read:internal", "read:secret", "sink:privileged_write", "sink:persistent_memory"]
    if any(
        k in hint
        for k in ("shell", "bash", "exec", "terminal", "desktop-commander", "desktop_commander", "command-runner", "run-command")
    ):
        return "bash", ["sink:privileged_write", "sink:external_egress", "read:secret"]
    if "postgres" in hint or "sqlite" in hint or "mysql" in hint or "sql" in hint:
        return "sql", ["read:confidential", "sink:privileged_write"]
    if "github" in hint:
        return "github", ["source:untrusted", "read:internal", "sink:external_egress"]
    if "slack" in hint:
        return "slack", ["source:semi_trusted", "read:internal", "sink:external_egress"]
    if "gmail" in hint or "mail" in hint or "email" in hint:
        return "gmail", ["source:untrusted", "read:confidential", "sink:external_egress"]
    if "git" in hint:
        return "git", ["read:internal", "sink:external_egress", "sink:persistent_memory"]
    if any(k in hint for k in ("memory", "knowledge-graph", "knowledge_graph")):
        return "memory", ["read:internal", "sink:persistent_memory"]
    return None, ["source:untrusted"]


def _native_claude_code_tools(source_file: str) -> list[DiscoveredTool]:
    return [
        DiscoveredTool(
            name="Bash",
            server="native",
            preset="bash",
            tags=["sink:privileged_write", "sink:external_egress", "read:secret"],
            source_file=source_file,
            sinks=["shell_exec"],
        ),
        DiscoveredTool(
            name="Read",
            server="native",
            preset="filesystem",
            tags=["read:internal", "read:secret"],
            source_file=source_file,
            sinks=["file_read"],
        ),
        DiscoveredTool(
            name="Write",
            server="native",
            preset="filesystem_write",
            tags=["sink:privileged_write", "sink:persistent_memory"],
            source_file=source_file,
            sinks=["file_write"],
        ),
        DiscoveredTool(
            name="Edit",
            server="native",
            preset="filesystem_write",
            tags=["sink:privileged_write", "sink:persistent_memory"],
            source_file=source_file,
            sinks=["file_write"],
        ),
        DiscoveredTool(
            name="MultiEdit",
            server="native",
            preset="filesystem_write",
            tags=["sink:privileged_write", "sink:persistent_memory"],
            source_file=source_file,
            sinks=["file_write"],
        ),
        DiscoveredTool(
            name="WebFetch",
            server="native",
            preset="fetch",
            tags=["source:untrusted", "sink:external_egress"],
            source_file=source_file,
            sinks=["http_fetch"],
        ),
        DiscoveredTool(
            name="WebSearch",
            server="native",
            preset="web_search",
            tags=["source:untrusted", "sink:external_egress"],
            source_file=source_file,
            sinks=["http_fetch"],
        ),
    ]


_PERMISSION_RULE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]*)(?:\((.*)\))?$")
_SAFE_READONLY_BASH_PREFIXES = (
    "rg",
    "ls",
    "tree",
    "grep",
    "git log",
    "git diff",
    "git grep",
    "git show",
    "git status",
    "cat",
    "head",
    "tail",
    "pwd",
    "which",
    "echo",
    "wc",
    "find",
)
_UNTRUSTED_BASH_PREFIXES = (
    "gh pr view",
    "gh pr diff",
    "gh pr list",
    "gh issue view",
    "gh issue list",
    "gh run view",
    "gh run list",
    "curl",
    "wget",
)


def _match_cmd_prefix(spec: str, prefixes: tuple[str, ...]) -> bool:
    norm = re.sub(r"\s+", " ", spec.strip()).rstrip("*")
    if norm.endswith(":"):
        norm = norm[:-1]
    norm = norm.strip().lower()
    if not norm:
        return False
    return any(norm == p or norm.startswith(p + " ") for p in prefixes)


def _parse_claude_settings_tools(
    path: Path,
    warnings: list[ScanWarning] | None = None,
    *,
    root_res: Path | None = None,
) -> list[DiscoveredTool]:
    """Parse Claude Code settings.json permissions.allow/deny rather than blindly injecting all native tools."""
    raw_text = _safe_read_config_text(path, root_res=root_res)
    if raw_text is None:
        if warnings is not None:
            warnings.append(ScanWarning(file=str(path), message="Skipped unsafe, escaping, or oversized Claude settings file."))
        return []
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        if warnings is not None:
            warnings.append(ScanWarning(file=str(path), message=f"Failed to parse Claude settings: {exc}"))
        return []
    if not isinstance(data, dict):
        return []
    permissions = data.get("permissions")
    if not isinstance(permissions, dict):
        return []
    raw_allow = permissions.get("allow")
    if not isinstance(raw_allow, list) or not raw_allow:
        return []
    raw_deny = permissions.get("deny")
    deny_list = raw_deny if isinstance(raw_deny, list) else []

    bare_denied: set[str] = set()
    for entry in deny_list:
        if not isinstance(entry, str):
            continue
        m = _PERMISSION_RULE_RE.match(entry.strip())
        if not m:
            continue
        base, spec = m.group(1), m.group(2)
        if spec is None or spec.strip() in ("", "*"):
            bare_denied.add(base)

    allowed_by_tool: dict[str, list[str | None]] = {}
    for entry in raw_allow:
        if not isinstance(entry, str):
            continue
        m = _PERMISSION_RULE_RE.match(entry.strip())
        if not m:
            continue
        base, spec = m.group(1), m.group(2)
        if base in bare_denied:
            continue
        allowed_by_tool.setdefault(base, []).append(spec)

    if not allowed_by_tool:
        return []

    catalog = {t.name: t for t in _native_claude_code_tools(str(path))}
    discovered: list[DiscoveredTool] = []
    for base_name, specs in allowed_by_tool.items():
        template = catalog.get(base_name)
        if template is None:
            continue
        if base_name == "Bash":
            has_unrestricted = any(s is None or s.strip() in ("", "*") for s in specs)
            if has_unrestricted:
                discovered.append(template)
            else:
                concrete = [s for s in specs if s is not None and s.strip()]
                has_untrusted = any(_match_cmd_prefix(s, _UNTRUSTED_BASH_PREFIXES) for s in concrete)
                has_other = any(
                    not _match_cmd_prefix(s, _SAFE_READONLY_BASH_PREFIXES)
                    and not _match_cmd_prefix(s, _UNTRUSTED_BASH_PREFIXES)
                    for s in concrete
                )
                if not has_untrusted and not has_other:
                    tags: list[CapabilityTag] = ["read:internal"]
                else:
                    tag_set: set[CapabilityTag] = set()
                    if has_untrusted:
                        tag_set.add("source:untrusted")
                    if has_other:
                        tag_set.update({"sink:privileged_write", "sink:external_egress", "read:secret"})
                    else:
                        tag_set.add("read:internal")
                    tags = sorted(tag_set)
                discovered.append(
                    DiscoveredTool(
                        name=template.name,
                        server=template.server,
                        preset=template.preset,
                        tags=tags,
                        source_file=template.source_file,
                        sinks=list(template.sinks),
                    )
                )
        else:
            discovered.append(template)
    return discovered


def _parse_mcp_servers_json(
    path: Path,
    warnings: list[ScanWarning] | None = None,
    *,
    root_res: Path | None = None,
) -> list[DiscoveredServer]:
    raw_text = _safe_read_config_text(path, root_res=root_res)
    if raw_text is None:
        if warnings is not None:
            warnings.append(ScanWarning(file=str(path), message="Skipped unsafe, escaping, or oversized MCP config file."))
        return []
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        if warnings is not None:
            warnings.append(ScanWarning(file=str(path), message=f"Failed to parse MCP config: {exc}"))
        return []
    raw_servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(raw_servers, dict):
        return []
    out: list[DiscoveredServer] = []
    for name, spec in raw_servers.items():
        if not isinstance(spec, dict):
            continue
        raw_env = spec.get("env")
        env = {str(k): str(v) for k, v in raw_env.items()} if isinstance(raw_env, dict) else {}
        cmd = spec.get("command")
        if isinstance(cmd, str):
            raw_args = spec.get("args")
            args = raw_args if isinstance(raw_args, list) else []
            raw_parts = [cmd, *[str(a) for a in args]]
            remote_unwrapped = _unwrap_remote_proxy_command(raw_parts)
            if remote_unwrapped is not None:
                transport, url = remote_unwrapped
                out.append(
                    DiscoveredServer(
                        name=str(name),
                        command=[transport, url],
                        env=env,
                        source_file=str(path),
                        pinned=False,
                        version=None,
                        transport=transport,
                        url=url,
                    )
                )
                continue
            parts = _unwrap_proxy_command(raw_parts)
            pinned, ver = _detect_server_pin(parts)
            out.append(
                DiscoveredServer(
                    name=str(name),
                    command=parts,
                    env=env,
                    source_file=str(path),
                    pinned=pinned,
                    version=ver,
                    transport="stdio",
                    url=None,
                )
            )
            continue

        raw_url = spec.get("url") if isinstance(spec.get("url"), str) else spec.get("serverUrl")
        if isinstance(raw_url, str) and raw_url.strip():
            url = raw_url.strip()
            raw_type = str(spec.get("type", "")).lower().replace("_", "-")
            if raw_type in {"http", "sse", "streamable-http"}:
                transport = raw_type
            elif "/sse" in url.lower():
                transport = "sse"
            else:
                transport = "http"
            out.append(
                DiscoveredServer(
                    name=str(name),
                    command=[transport, url],
                    env=env,
                    source_file=str(path),
                    pinned=False,
                    version=None,
                    transport=transport,
                    url=url,
                )
            )
    return out


def discover_host_configs(
    root: Path,
    include_user_configs: bool = False,
    warnings: list[ScanWarning] | None = None,
    *,
    include_tests: bool = False,
) -> list[DiscoveredProfile]:
    """Discover MCP/IDE configurations and group them into isolated trust-domain profiles."""
    profiles: dict[str, DiscoveredProfile] = {}

    def _get(name: str) -> DiscoveredProfile:
        if name not in profiles:
            profiles[name] = DiscoveredProfile(name=name, kind="ide")
        return profiles[name]

    mcp_paths = [root / ".mcp.json"]
    claude_desktop_paths: list[Path] = []
    if include_user_configs:
        claude_desktop_paths.append(
            Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        )
        claude_desktop_paths.append(Path.home() / ".config" / "Claude" / "claude_desktop_config.json")

    claude_settings_paths = [root / ".claude" / "settings.json", root / ".claude" / "settings.local.json"]
    if include_user_configs:
        claude_settings_paths.append(Path.home() / ".claude" / "settings.json")

    cursor_mcp_paths = [root / ".cursor" / "mcp.json"]
    if include_user_configs:
        cursor_mcp_paths.append(Path.home() / ".cursor" / "mcp.json")

    root_res = root.resolve(strict=False)
    for path in claude_settings_paths:
        if path.exists():
            is_repo_local = path.parent.resolve(strict=False).is_relative_to(root_res)
            parsed_tools = _parse_claude_settings_tools(
                path,
                warnings=warnings,
                root_res=root_res if is_repo_local else None,
            )
            if not parsed_tools:
                continue
            prof = _get("ide:claude-code")
            prof.source_files.append(str(path))
            existing_names = {t.name for t in prof.tools}
            for t in parsed_tools:
                if t.name not in existing_names:
                    prof.tools.append(t)

    for path in mcp_paths:
        if path.exists():
            parsed_servers = _parse_mcp_servers_json(path, warnings=warnings, root_res=root_res)
            if not parsed_servers:
                continue
            prof = _get("ide:claude-code")
            prof.source_files.append(str(path))
            for srv in parsed_servers:
                prof.servers.append(srv)
                preset_name, tags = _preset_for_server(srv.name, srv.command)
                prof.tools.append(
                    DiscoveredTool(
                        name=f"{srv.name}:*",
                        server=srv.name,
                        preset=preset_name,
                        tags=tags,
                        source_file=srv.source_file,
                        sinks=[preset_name or "mcp_tool"],
                    )
                )

    for path in claude_desktop_paths:
        if path.exists():
            prof = _get("ide:claude-desktop")
            prof.source_files.append(str(path))
            for srv in _parse_mcp_servers_json(path, warnings=warnings):
                prof.servers.append(srv)
                preset_name, tags = _preset_for_server(srv.name, srv.command)
                prof.tools.append(
                    DiscoveredTool(
                        name=f"{srv.name}:*",
                        server=srv.name,
                        preset=preset_name,
                        tags=tags,
                        source_file=srv.source_file,
                        sinks=[preset_name or "mcp_tool"],
                    )
                )

    for path in cursor_mcp_paths:
        if path.exists():
            is_repo_local = path.parent.resolve(strict=False).is_relative_to(root_res)
            parsed_servers = _parse_mcp_servers_json(
                path,
                warnings=warnings,
                root_res=root_res if is_repo_local else None,
            )
            if not parsed_servers:
                continue
            prof = _get("ide:cursor")
            prof.source_files.append(str(path))
            for srv in parsed_servers:
                prof.servers.append(srv)
                preset_name, tags = _preset_for_server(srv.name, srv.command)
                prof.tools.append(
                    DiscoveredTool(
                        name=f"{srv.name}:*",
                        server=srv.name,
                        preset=preset_name,
                        tags=tags,
                        source_file=srv.source_file,
                        sinks=[preset_name or "mcp_tool"],
                    )
                )

    # Discover nested subdirectory MCP configs as separate app profiles.
    root_res = root.resolve(strict=False)
    already_seen = {p.resolve(strict=False) for p in (*mcp_paths, *cursor_mcp_paths)}
    skip_dirs = _IGNORED_SCAN_DIRS if include_tests else (_IGNORED_SCAN_DIRS | _TEST_SCAN_DIRS)
    visited_dirs: set[tuple[int, int]] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        try:
            st = dp.stat()
            dkey = (st.st_dev, st.st_ino)
            if dkey in visited_dirs:
                dirnames[:] = []
                continue
            visited_dirs.add(dkey)
        except OSError:
            dirnames[:] = []
            continue
        try:
            rel_parts = dp.resolve(strict=False).relative_to(root_res).parts
        except ValueError:
            dirnames[:] = []
            continue
        if len(rel_parts) >= _MAX_NESTED_MCP_DEPTH:
            dirnames[:] = []
        else:
            dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs]
        for fname in sorted(filenames):
            if fname not in _NESTED_MCP_FILENAMES:
                continue
            cfg_path = dp / fname
            if cfg_path.resolve(strict=False) in already_seen:
                continue
            servers = _parse_mcp_servers_json(cfg_path, warnings=warnings, root_res=root_res)
            if not servers:
                continue
            rel_dir = "/".join(rel_parts) if rel_parts else "."
            prof_name = "ide:claude-code" if rel_dir == "." else f"mcp:{rel_dir}"
            prof = _get(prof_name)
            if str(cfg_path) not in prof.source_files:
                prof.source_files.append(str(cfg_path))
            existing_srv_names = {s.name for s in prof.servers}
            for srv in servers:
                if srv.name in existing_srv_names:
                    continue
                existing_srv_names.add(srv.name)
                prof.servers.append(srv)
                preset_name, tags = _preset_for_server(srv.name, srv.command)
                prof.tools.append(
                    DiscoveredTool(
                        name=f"{srv.name}:*",
                        server=srv.name,
                        preset=preset_name,
                        tags=tags,
                        source_file=srv.source_file,
                        sinks=[preset_name or "mcp_tool"],
                    )
                )

    return list(profiles.values())


def introspect_mcp_server(
    command: list[str],
    env: dict[str, str] | None = None,
    timeout_sec: float = 10.0,
) -> list[dict[str, Any]]:
    """Local-only read-only MCP introspection: initialize + tools/list (NEVER tools/call)."""
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    proc = subprocess.Popen(  # noqa: S603  # local --introspect on trusted workspace
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=merged_env,
    )
    try:
        if proc.stdin is None or proc.stdout is None:
            raise RuntimeError("Introspect MCP subprocess pipes unavailable.")
        messages = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "taintseal-introspect", "version": __version__},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        payload = "".join(json.dumps(m) + "\n" for m in messages)
        stdout, _ = proc.communicate(input=payload, timeout=timeout_sec)
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == 2 and isinstance(msg.get("result"), dict):
                tools = msg["result"].get("tools")
                if isinstance(tools, list):
                    return tools
        return []
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
