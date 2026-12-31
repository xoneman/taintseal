"""Typer CLI entrypoint for TaintSeal."""

from __future__ import annotations

import asyncio
import json
import math
import os
import sys
import time
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from taintseal import __version__
from taintseal.audit import AuditLogger, compute_args_digest, verify_audit_log
from taintseal.engine import PolicyEngine
from taintseal.hooks.claude_code import run_claude_code_hook_stdio
from taintseal.hooks.codex import run_codex_hook_stdio
from taintseal.hooks.cursor import run_cursor_hook_stdio
from taintseal.models import AuditEntry, DecisionAction
from taintseal.oauth import (
    OAuthError,
    OAuthStoreError,
    OAuthTokenStore,
    canonicalize_resource_url,
    is_loopback_host,
    validate_oauth_endpoint_url,
)
from taintseal.policy import dump_policy_yaml, load_lockfile, load_policy, save_lockfile
from taintseal.proxy import MCPStdioProxy
from taintseal.remote_proxy import (
    MCPRemoteProxy,
    RemoteTransportError,
    _ENV_VAR_NAME_RE,
    _is_safe_header_value,
    resolve_header_envs,
    sanitize_url,
    validate_remote_url,
)
from taintseal.scanner import (
    analyze_profiles,
    discover_host_configs,
    render_mermaid,
    render_sarif,
    scan_python_repo,
    scan_ts_js_repo,
)
from taintseal.scanner.mcp_config import ScanWarning
from taintseal.scanner.init_gen import (
    generate_starter_policy_and_lock,
    install_claude_code_hooks,
    install_codex_hooks,
    install_cursor_hooks,
    uninstall_claude_code_hooks,
    uninstall_codex_hooks,
    uninstall_cursor_hooks,
    unwrap_mcp_config,
    wrap_mcp_config,
)
from taintseal.state import SessionStateStore

app = typer.Typer(name="taintseal", help="Deterministic Information-Flow Control for AI agents and MCP.", no_args_is_help=True)
hook_app = typer.Typer(help="Host-native hook adapters.")
session_app = typer.Typer(help="Inspect and reset cross-process session taint states.")
audit_app = typer.Typer(help="Inspect and verify SHA-256 hash-chained audit logs.")
auth_app = typer.Typer(help="Authenticate with OAuth 2.1 remote MCP servers.")
app.add_typer(hook_app, name="hook")
app.add_typer(session_app, name="session")
app.add_typer(audit_app, name="audit")
app.add_typer(auth_app, name="auth")

console = Console()
_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"taintseal {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show TaintSeal version and exit.",
    ),
) -> None:
    """Deterministic Information-Flow Control for AI agents and MCP."""


def _default_db() -> Path:
    return Path(os.environ.get("TAINTSEAL_STATE_DB", str(Path.home() / ".taintseal" / "state.db")))


def _default_log() -> Path:
    return Path(os.environ.get("TAINTSEAL_AUDIT_LOG", str(Path.home() / ".taintseal" / "audit.jsonl")))


def _is_interactive(headless: bool) -> bool:
    return not (headless or os.environ.get("CI", "").lower() in {"1", "true", "yes"})


def _load_engine(policy_path: Path, db_path: Path | None, log_path: Path | None, interactive: bool) -> PolicyEngine:
    policy = load_policy(policy_path)
    lock_path = policy_path.with_name("agent-policy.lock.json")
    lockfile = load_lockfile(lock_path) if lock_path.exists() else None
    store = SessionStateStore(db_path or _default_db())
    audit = AuditLogger(log_path or _default_log())
    return PolicyEngine(
        policy=policy,
        lockfile=lockfile,
        store=store,
        audit=audit,
        workspace_root=policy_path.parent.resolve(strict=False),
        interactive=interactive,
    )


@app.command("scan")
def cmd_scan(
    path: Path = typer.Argument(Path("."), help="Repository or directory to scan."),
    sarif: Optional[Path] = typer.Option(None, "--sarif", help="Write SARIF 2.1.0 report to file."),
    mermaid: bool = typer.Option(False, "--mermaid", help="Print Mermaid capability graph."),
    as_json: bool = typer.Option(False, "--json", help="Print findings as JSON."),
    fail_on: Optional[str] = typer.Option(None, "--fail-on", help="Exit 2 on findings at/above severity (high|critical)."),
    include_user_configs: bool = typer.Option(False, "--include-user-configs", help="Also scan user-level IDE MCP configs."),
    include_tests: bool = typer.Option(False, "--include-tests", help="Also scan tests/, templates/, and test_*.py files."),
) -> None:
    """Scan Python/TypeScript/JS agent code and MCP/IDE configs for Toxic Flows and blast radius."""
    root = path.resolve(strict=False)
    host_warnings: list[ScanWarning] = []
    host_profiles = discover_host_configs(
        root,
        include_user_configs=include_user_configs,
        warnings=host_warnings,
        include_tests=include_tests,
    )
    py_profiles, py_warnings = scan_python_repo(root, include_tests=include_tests)
    ts_profiles, ts_warnings = scan_ts_js_repo(root, include_tests=include_tests)
    warnings = [*host_warnings, *py_warnings, *ts_warnings]
    report = analyze_profiles([*host_profiles, *py_profiles, *ts_profiles])

    if sarif is not None:
        sarif.parent.mkdir(parents=True, exist_ok=True)
        sarif.write_text(json.dumps(render_sarif(report, root=root), indent=2) + "\n", encoding="utf-8")

    if as_json:
        payload = {
            "profiles": [p.name for p in report.profiles],
            "blast_radius_scores": report.blast_radius_scores,
            "findings": [f.__dict__ for f in report.findings],
            "warnings": [w.__dict__ for w in warnings],
        }
        typer.echo(json.dumps(payload, indent=2))
    elif mermaid:
        typer.echo(render_mermaid(report))
    else:
        table = Table(title="TaintSeal Capability & Toxic-Flow Scan")
        table.add_column("Rule")
        table.add_column("Severity")
        table.add_column("Profile")
        table.add_column("Finding")
        for f in report.findings:
            table.add_row(f.rule_id, f.severity, Text(_strip_ctl(f.profile)), Text(_strip_ctl(f.message)))
        if report.findings:
            console.print(table)
        else:
            console.print(f"[green]Clean:[/green] 0 toxic flows across {len(report.profiles)} profile(s).")
        for w in warnings:
            console.print(Text(f"Warning { _strip_ctl(w.file) }: { _strip_ctl(w.message) }", style="yellow"))

    if fail_on:
        threshold = _SEVERITY_RANK.get(fail_on.lower())
        if threshold is None:
            console.print(f"[red]Invalid --fail-on value:[/red] {fail_on}")
            raise typer.Exit(code=1)
        if any(_SEVERITY_RANK.get(f.severity.lower(), 0) >= threshold for f in report.findings):
            raise typer.Exit(code=2)


@app.command("init")
def cmd_init(
    path: Path = typer.Argument(Path("."), help="Target repository directory."),
    introspect: bool = typer.Option(False, "--introspect", help="Run local read-only MCP tools/list introspection."),
    enforce: bool = typer.Option(False, "--enforce", help="Emit mode=enforce instead of default audit_only."),
) -> None:
    """Generate starter agent-policy.yaml and dual-layer agent-policy.lock.json."""
    root = path.resolve(strict=False)
    host_profiles = discover_host_configs(root, include_user_configs=False)
    py_profiles, _ = scan_python_repo(root)
    ts_profiles, _ = scan_ts_js_repo(root)
    report = analyze_profiles([*host_profiles, *py_profiles, *ts_profiles])

    mode = "enforce" if enforce else "audit_only"
    policy, lock = generate_starter_policy_and_lock(report, root=root, introspect=introspect, mode=mode)
    policy_path = root / "agent-policy.yaml"
    lock_path = root / "agent-policy.lock.json"
    policy_path.write_text(dump_policy_yaml(policy), encoding="utf-8")
    save_lockfile(lock, lock_path)
    console.print(f"Wrote {policy_path} (mode={mode}) and {lock_path} ({len(lock.static_pins)} static pins).")


def _strip_ctl(value: str) -> str:
    return "".join(ch if (ord(ch) >= 0x20 and ord(ch) != 0x7F) else " " for ch in value)


def _precheck_hook_json_targets(paths: list[Path | None]) -> None:
    for p in paths:
        if p is None or not p.exists():
            continue
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Hook config must be a JSON object: {p}")
        hooks = raw.get("hooks")
        if hooks is not None and not isinstance(hooks, dict):
            raise ValueError(f"Hook config 'hooks' field must be an object: {p}")


@app.command("wrap")
def cmd_wrap(
    mcp: Optional[Path] = typer.Option(None, "--mcp", help="Path to .mcp.json to wrap."),
    claude_code: Optional[Path] = typer.Option(None, "--claude-code", help="Path to .claude/settings.json."),
    cursor: Optional[Path] = typer.Option(None, "--cursor", help="Path to .cursor/hooks.json."),
    codex: Optional[Path] = typer.Option(None, "--codex", help="Path to .codex/hooks.json."),
    policy: Path = typer.Option(Path("agent-policy.yaml"), "--policy", help="Path to agent-policy.yaml."),
    profile: Optional[str] = typer.Option(
        None,
        "--profile",
        help="Policy profile override (defaults to ide:claude-code / ide:cursor / ide:codex per host).",
    ),
    include_remote_no_auth: bool = typer.Option(
        False,
        "--include-remote-no-auth",
        help="Also wrap remote HTTP/SSE MCP servers without static headers (may override host native OAuth).",
    ),
    include_remote_oauth: bool = typer.Option(
        False,
        "--include-remote-oauth",
        help="Wrap headerless remote HTTP/SSE MCP servers with 'proxy-remote --auth oauth'.",
    ),
    token_store: Optional[Path] = typer.Option(
        None,
        "--token-store",
        help="Custom OAuth token store path (read-only check for auto-wrapping logged-in remotes).",
    ),
) -> None:
    """Idempotently wrap MCP configs and/or install Claude Code, Cursor, or Codex CLI native hooks."""
    if mcp is None and claude_code is None and cursor is None and codex is None:
        typer.echo("Error: specify at least one of --mcp, --claude-code, --cursor, or --codex.", err=True)
        raise typer.Exit(code=1)
    # Atomic pre-validation phase: verify all target files parse cleanly BEFORE mutating any file or backup.
    try:
        if mcp is not None:
            _validate_token_store_option(token_store)
            if not mcp.exists():
                raise ValueError(f"MCP config file not found: {mcp}")
            mcp_data = json.loads(mcp.read_text(encoding="utf-8"))
            if not isinstance(mcp_data, dict):
                raise ValueError(f"MCP config must be a JSON object: {mcp}")
        _precheck_hook_json_targets([claude_code, cursor, codex])
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)
    if mcp is not None:
        skipped_remote: list[str] = []
        try:
            wrap_mcp_config(
                mcp,
                policy,
                profile=profile or "ide:claude-code",
                include_remote_no_auth=include_remote_no_auth,
                include_remote_oauth=include_remote_oauth,
                token_store=token_store,
                skipped_remote=skipped_remote,
            )
        except (ValueError, json.JSONDecodeError, OAuthError, OSError) as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1)
        console.print(Text(f"Wrapped MCP servers in {mcp}."))
        if skipped_remote:
            joined = ", ".join(_strip_ctl(s) for s in skipped_remote)
            console.print(
                Text(
                    f"Skipped remote MCP server(s) without static headers: {joined}. "
                    "Left untouched to preserve native host OAuth login (host hooks remain active). "
                    "Run 'taintseal auth login --url <URL>' first, or re-run with --include-remote-oauth "
                    "(or --include-remote-no-auth) to wrap them explicitly.",
                    style="yellow",
                )
            )
    try:
        if claude_code is not None:
            install_claude_code_hooks(claude_code, policy, profile=profile or "ide:claude-code")
            console.print(Text(f"Installed Claude Code hooks in {claude_code}."))
        if cursor is not None:
            install_cursor_hooks(cursor, policy, profile=profile or "ide:cursor")
            console.print(Text(f"Installed Cursor hooks in {cursor} (preToolUse failClosed=true)."))
        if codex is not None:
            install_codex_hooks(codex, policy, profile=profile or "ide:codex")
            console.print(
                Text(
                    f"Installed Codex CLI hooks in {codex}. "
                    "Run /hooks inside Codex CLI to review and trust the updated hook configuration."
                )
            )
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)


@app.command("unwrap")
def cmd_unwrap(
    mcp: Optional[Path] = typer.Option(None, "--mcp", help="Path to .mcp.json to unwrap."),
    claude_code: Optional[Path] = typer.Option(None, "--claude-code", help="Path to .claude/settings.json."),
    cursor: Optional[Path] = typer.Option(None, "--cursor", help="Path to .cursor/hooks.json."),
    codex: Optional[Path] = typer.Option(None, "--codex", help="Path to .codex/hooks.json."),
) -> None:
    """Remove TaintSeal wrappers from MCP configs and Claude Code, Cursor, or Codex CLI hooks."""
    if mcp is None and claude_code is None and cursor is None and codex is None:
        typer.echo("Error: specify at least one of --mcp, --claude-code, --cursor, or --codex.", err=True)
        raise typer.Exit(code=1)
    try:
        if mcp is not None and mcp.exists():
            raw_mcp = json.loads(mcp.read_text(encoding="utf-8"))
            if not isinstance(raw_mcp, dict):
                raise ValueError(f"MCP config must be a JSON object: {mcp}")
        _precheck_hook_json_targets([claude_code, cursor, codex])
        if mcp is not None and mcp.exists():
            unwrap_mcp_config(mcp)
            console.print(Text(f"Unwrapped MCP servers in {mcp}."))
        if claude_code is not None and claude_code.exists():
            uninstall_claude_code_hooks(claude_code)
            console.print(Text(f"Removed Claude Code hooks from {claude_code}."))
        if cursor is not None and cursor.exists():
            uninstall_cursor_hooks(cursor)
            console.print(Text(f"Removed Cursor hooks from {cursor}."))
        if codex is not None and codex.exists():
            uninstall_codex_hooks(codex)
            console.print(Text(f"Removed Codex CLI hooks from {codex}."))
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)


@app.command("proxy", context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def cmd_proxy(
    ctx: typer.Context,
    server: str = typer.Option(..., "--server", help="Logical MCP server name."),
    policy: Path = typer.Option(..., "--policy", help="Path to agent-policy.yaml."),
    profile: str = typer.Option("ide:claude-code", "--profile", help="Policy profile name."),
    session: Optional[str] = typer.Option(None, "--session", help="Explicit session key override."),
    db: Optional[Path] = typer.Option(None, "--db", help="Custom SQLite state DB path."),
    log: Optional[Path] = typer.Option(None, "--log", help="Custom audit.jsonl path."),
    headless: bool = typer.Option(False, "--headless", help="Disable interactive HITL approval tokens (also auto-enabled when CI=true)."),
) -> None:
    """Run transparent MCP stdio proxy enforcing deterministic IFC policies."""
    cmd = list(ctx.args)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        typer.echo("Error: missing downstream MCP server command after '--'.", err=True)
        raise typer.Exit(code=1)

    engine = _load_engine(policy, db, log, interactive=_is_interactive(headless))
    session_key = SessionStateStore.derive_session_key(
        policy.parent.resolve(strict=False),
        explicit_id=session or os.environ.get("TAINTSEAL_SESSION_ID"),
    )
    proxy = MCPStdioProxy(server_name=server, command=cmd, engine=engine, profile=profile, session_key=session_key)

    async def _run() -> int:
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=16 * 1024 * 1024)
        protocol = asyncio.StreamReaderProtocol(reader)
        await loop.connect_read_pipe(lambda: protocol, sys.stdin)

        class _RawStdout:
            def write(self, data: bytes) -> None:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()

            async def drain(self) -> None:
                return None

        return await proxy.run(reader, _RawStdout())

    try:
        rc = asyncio.run(_run())
    except FileNotFoundError:
        typer.echo(f"Error: downstream MCP server executable not found: {cmd[0]}", err=True)
        raise typer.Exit(code=1)
    raise typer.Exit(code=rc)


@app.command("proxy-remote")
def cmd_proxy_remote(
    server: str = typer.Option(..., "--server", help="Logical MCP server name."),
    url: str = typer.Option(..., "--url", help="Upstream remote MCP HTTP/HTTPS URL."),
    policy: Path = typer.Option(..., "--policy", help="Path to agent-policy.yaml."),
    transport: str = typer.Option(
        "auto",
        "--transport",
        help="Remote MCP transport (auto|streamable-http|sse).",
    ),
    auth: str = typer.Option(
        "auto",
        "--auth",
        help="Remote authentication mode (auto|oauth|none).",
    ),
    token_store: Optional[Path] = typer.Option(
        None,
        "--token-store",
        help="Custom OAuth token store path (default ~/.taintseal/oauth_tokens.json).",
    ),
    header_env: Optional[list[str]] = typer.Option(
        None,
        "--header-env",
        help="Repeatable HEADER=ENV_VAR mapping (never pass secret values on CLI).",
    ),
    profile: str = typer.Option("ide:claude-code", "--profile", help="Policy profile name."),
    session: Optional[str] = typer.Option(None, "--session", help="Explicit session key override."),
    db: Optional[Path] = typer.Option(None, "--db", help="Custom SQLite state DB path."),
    log: Optional[Path] = typer.Option(None, "--log", help="Custom audit.jsonl path."),
    headless: bool = typer.Option(
        False,
        "--headless",
        help="Disable interactive HITL approval tokens (also auto-enabled when CI=true).",
    ),
    timeout: float = typer.Option(30.0, "--timeout", help="HTTP request/handshake timeout in seconds."),
    url_key: str = typer.Option("url", "--url-key", hidden=True),
    orig_type: Optional[str] = typer.Option(None, "--orig-type", hidden=True),
    orig_empty_headers: bool = typer.Option(False, "--orig-empty-headers", hidden=True),
    orig_had_env: bool = typer.Option(False, "--orig-had-env", hidden=True),
) -> None:
    """Run zero-daemon stdio <-> Remote HTTP/SSE MCP proxy enforcing deterministic IFC policies."""
    _ = (url_key, orig_type, orig_empty_headers, orig_had_env)
    norm_transport = transport.strip().lower()
    if norm_transport not in ("auto", "streamable-http", "sse"):
        typer.echo(
            f"Error: invalid --transport '{transport}' (expected auto, streamable-http, or sse).",
            err=True,
        )
        raise typer.Exit(code=1)
    norm_auth = auth.strip().lower()
    if norm_auth not in ("auto", "oauth", "none"):
        typer.echo(
            f"Error: invalid --auth '{auth}' (expected auto, oauth, or none).",
            err=True,
        )
        raise typer.Exit(code=1)
    _validate_token_store_option(token_store)
    if not math.isfinite(timeout) or timeout <= 0:
        typer.echo("Error: --timeout must be a finite positive number.", err=True)
        raise typer.Exit(code=1)
    try:
        validate_remote_url(url)
        headers = resolve_header_envs(list(header_env or []))
    except RemoteTransportError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)
    if norm_auth == "oauth" and any(k.lower() == "authorization" for k in headers):
        typer.echo("Error: cannot combine --auth oauth with static Authorization header via --header-env.", err=True)
        raise typer.Exit(code=1)
    if norm_auth == "oauth":
        from urllib.parse import urlsplit

        try:
            canon_u = canonicalize_resource_url(url)
            lb = is_loopback_host(urlsplit(canon_u).hostname or "")
            validate_oauth_endpoint_url(canon_u, allow_http_loopback=lb, allow_loopback_host=lb)
        except OAuthError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1)
    if not policy.exists():
        typer.echo(f"Error: policy file not found: {policy}", err=True)
        raise typer.Exit(code=1)

    engine = _load_engine(policy, db, log, interactive=_is_interactive(headless))
    session_key = SessionStateStore.derive_session_key(
        policy.parent.resolve(strict=False),
        explicit_id=session or os.environ.get("TAINTSEAL_SESSION_ID"),
    )
    tok_store = None if norm_auth == "none" else OAuthTokenStore(token_store)
    proxy = MCPRemoteProxy(
        server_name=server,
        url=url,
        engine=engine,
        profile=profile,
        session_key=session_key,
        transport=norm_transport,
        headers=headers,
        timeout=timeout,
        auth_mode=norm_auth,
        token_store=tok_store,
    )

    async def _run() -> int:
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=16 * 1024 * 1024)
        protocol = asyncio.StreamReaderProtocol(reader)
        await loop.connect_read_pipe(lambda: protocol, sys.stdin)

        class _RawStdout:
            def write(self, data: bytes) -> None:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()

            async def drain(self) -> None:
                return None

        return await proxy.run(reader, _RawStdout())

    try:
        rc = asyncio.run(_run())
    finally:
        engine.store.close()
    raise typer.Exit(code=rc)


@hook_app.command("claude-code")
def cmd_hook_claude_code(
    policy: Path = typer.Option(..., "--policy", help="Path to agent-policy.yaml."),
    profile: str = typer.Option("ide:claude-code", "--profile", help="Policy profile name."),
    db: Optional[Path] = typer.Option(None, "--db", help="Custom SQLite state DB path."),
    log: Optional[Path] = typer.Option(None, "--log", help="Custom audit.jsonl path."),
    headless: bool = typer.Option(False, "--headless", help="Disable interactive HITL approval tokens (also auto-enabled when CI=true)."),
) -> None:
    """Handle Claude Code SessionStart / PreToolUse / PostToolUse JSON hook events."""
    if not policy.exists() or policy.is_dir():
        typer.echo(f"Error: policy file not found: {policy}", err=True)
        raise typer.Exit(code=2)
    engine: PolicyEngine | None = None
    try:
        engine = _load_engine(policy, db, log, interactive=_is_interactive(headless))
        raw = sys.stdin.read()
        rc, output = run_claude_code_hook_stdio(raw, engine, profile=profile, policy_path=policy)
    except Exception as exc:
        typer.echo(f"Error: hook execution failed (fail-closed): {exc}", err=True)
        raise typer.Exit(code=2)
    finally:
        if engine is not None:
            engine.store.close()
    if output:
        sys.stdout.write(json.dumps(output) + "\n")
        sys.stdout.flush()
    raise typer.Exit(code=rc)


@hook_app.command("cursor")
def cmd_hook_cursor(
    policy: Path = typer.Option(..., "--policy", help="Path to agent-policy.yaml."),
    profile: str = typer.Option("ide:cursor", "--profile", help="Policy profile name."),
    db: Optional[Path] = typer.Option(None, "--db", help="Custom SQLite state DB path."),
    log: Optional[Path] = typer.Option(None, "--log", help="Custom audit.jsonl path."),
    headless: bool = typer.Option(False, "--headless", help="Disable interactive HITL approval tokens (also auto-enabled when CI=true)."),
) -> None:
    """Handle Cursor sessionStart / preToolUse / postToolUse (+ legacy) JSON hook events."""
    if not policy.exists() or policy.is_dir():
        typer.echo(f"Error: policy file not found: {policy}", err=True)
        raise typer.Exit(code=2)
    engine: PolicyEngine | None = None
    try:
        engine = _load_engine(policy, db, log, interactive=_is_interactive(headless))
        raw = sys.stdin.read()
        rc, output = run_cursor_hook_stdio(raw, engine, profile=profile, policy_path=policy)
    except Exception as exc:
        typer.echo(f"Error: hook execution failed (fail-closed): {exc}", err=True)
        raise typer.Exit(code=2)
    finally:
        if engine is not None:
            engine.store.close()
    if output:
        sys.stdout.write(json.dumps(output) + "\n")
        sys.stdout.flush()
    raise typer.Exit(code=rc)


@hook_app.command("codex")
def cmd_hook_codex(
    policy: Path = typer.Option(..., "--policy", help="Path to agent-policy.yaml."),
    profile: str = typer.Option("ide:codex", "--profile", help="Policy profile name."),
    db: Optional[Path] = typer.Option(None, "--db", help="Custom SQLite state DB path."),
    log: Optional[Path] = typer.Option(None, "--log", help="Custom audit.jsonl path."),
    headless: bool = typer.Option(False, "--headless", help="Disable interactive HITL approval tokens (also auto-enabled when CI=true)."),
) -> None:
    """Handle OpenAI Codex CLI SessionStart / PreToolUse / PostToolUse JSON hook events."""
    if not policy.exists() or policy.is_dir():
        typer.echo(f"Error: policy file not found: {policy}", err=True)
        raise typer.Exit(code=2)
    engine: PolicyEngine | None = None
    try:
        engine = _load_engine(policy, db, log, interactive=_is_interactive(headless))
        raw = sys.stdin.read()
        rc, output = run_codex_hook_stdio(raw, engine, profile=profile, policy_path=policy)
    except Exception as exc:
        typer.echo(f"Error: hook execution failed (fail-closed): {exc}", err=True)
        raise typer.Exit(code=2)
    finally:
        if engine is not None:
            engine.store.close()
    if output:
        sys.stdout.write(json.dumps(output) + "\n")
        sys.stdout.flush()
    raise typer.Exit(code=rc)


@app.command("approve")
def cmd_approve(
    token_id: str = typer.Argument(..., help="Approval token ID (e.g. ts_a1b2c3d4)."),
    reset_taint: bool = typer.Option(False, "--reset-taint", help="Also reset session taint to TRUSTED / PUBLIC."),
    db: Optional[Path] = typer.Option(None, "--db", help="Custom SQLite state DB path."),
    log: Optional[Path] = typer.Option(None, "--log", help="Custom audit.jsonl path."),
    policy: Optional[Path] = typer.Option(None, "--policy", help="Optional policy path to check allow_reset_taint."),
) -> None:
    """Approve a pending one-time HITL tool call token."""
    if policy is not None and not policy.exists():
        console.print(f"[red]Approval failed:[/red] policy file not found: {policy}")
        raise typer.Exit(code=1)
    if reset_taint and policy is not None:
        cfg = load_policy(policy)
        if not cfg.defaults.declassification.allow_reset_taint:
            console.print("[red]Approval failed:[/red] allow_reset_taint is disabled by policy.")
            raise typer.Exit(code=1)
    db_path = db or _default_db()
    log_path = log or _default_log()
    try:
        _precheck_audit_log_path(log_path)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Approval failed:[/red] {exc}")
        raise typer.Exit(code=1)
    if not db_path.exists():
        console.print(f"[red]Approval failed:[/red] state database not found: {db_path}")
        raise typer.Exit(code=1)
    store = SessionStateStore(db_path)
    try:
        audit = AuditLogger(log_path)
        try:
            # Reset taint at most once (here, immediately) so retry cannot double-reset later.
            rec = store.approve_token(token_id, reset_taint=False)
        except (KeyError, ValueError) as exc:
            console.print(f"[red]Approval failed:[/red] {exc}")
            raise typer.Exit(code=1)
        before = store.get_state(rec.session_key)
        after = store.reset_session(rec.session_key, f"cli-approve:{token_id}") if reset_taint else before
        audit.append(
            AuditEntry(
                timestamp=time.time(),
                session_key=rec.session_key,
                profile=rec.profile,
                server=rec.server,
                tool=rec.tool,
                args_digest=rec.args_digest,
                state_before={"integrity": before.integrity.name, "confidentiality": before.confidentiality.name},
                state_after={"integrity": after.integrity.name, "confidentiality": after.confidentiality.name},
                decision=DecisionAction.ALLOW,
                matched_rule="HITL-approve",
                reason=f"Approved token {rec.token_id} (reset_taint={reset_taint}).",
            )
        )
        console.print(f"Approved token {rec.token_id} for {rec.server}.{rec.tool} (one-time use).")
    finally:
        store.close()


@session_app.command("status")
def cmd_session_status(
    db: Optional[Path] = typer.Option(None, "--db", help="Custom SQLite state DB path."),
) -> None:
    """Display active session taint levels."""
    store = SessionStateStore(db or _default_db())
    sessions = store.list_sessions()
    if not sessions:
        console.print("No tracked sessions.")
        return
    table = Table(title="TaintSeal Sessions")
    table.add_column("Session")
    table.add_column("Integrity")
    table.add_column("Confidentiality")
    table.add_column("Provenance Count")
    for s in sessions:
        table.add_row(s.session_key, s.integrity.name, s.confidentiality.name, str(len(s.provenance)))
    console.print(table)


@session_app.command("reset")
def cmd_session_reset(
    session: Optional[str] = typer.Option(None, "--session", help="Specific session key to reset (all if omitted)."),
    db: Optional[Path] = typer.Option(None, "--db", help="Custom SQLite state DB path."),
    log: Optional[Path] = typer.Option(None, "--log", help="Custom audit.jsonl path."),
) -> None:
    """Reset session taint back to TRUSTED / PUBLIC."""
    log_path = log or _default_log()
    try:
        _precheck_audit_log_path(log_path)
    except (OSError, ValueError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)
    store = SessionStateStore(db or _default_db())
    try:
        audit = AuditLogger(log_path)
        targets = [session] if session else [s.session_key for s in store.list_sessions()]
        for key in targets:
            before = store.get_state(key)
            after = store.reset_session(key, "cli-manual-reset")
            audit.append(
                AuditEntry(
                    timestamp=time.time(),
                    session_key=key,
                    profile="system",
                    server="taintseal",
                    tool="session.reset",
                    args_digest=compute_args_digest({"session": key}),
                    state_before={"integrity": before.integrity.name, "confidentiality": before.confidentiality.name},
                    state_after={"integrity": after.integrity.name, "confidentiality": after.confidentiality.name},
                    decision=DecisionAction.ALLOW,
                    matched_rule="session-reset",
                    reason="Manual CLI session taint reset.",
                )
            )
        console.print(f"Reset {len(targets)} session(s).")
    finally:
        store.close()


@audit_app.command("verify")
def cmd_audit_verify(
    log: Optional[Path] = typer.Option(None, "--log", help="Path to audit.jsonl."),
) -> None:
    """Verify SHA-256 hash-chain integrity of audit.jsonl."""
    log_path = log or _default_log()
    ok, err = verify_audit_log(log_path)
    if ok:
        console.print(f"[green]OK:[/green] audit log {log_path} hash chain is valid.")
        raise typer.Exit(code=0)
    console.print(f"[red]TAMPERED:[/red] {err}")
    raise typer.Exit(code=1)


def _validate_token_store_option(token_store: Path | None) -> Path | None:
    if token_store is None:
        return None
    raw = str(token_store)
    if not raw or not raw.strip():
        typer.echo("Error: --token-store must be a non-empty file path.", err=True)
        raise typer.Exit(code=1)
    if token_store.exists() and token_store.is_dir():
        typer.echo(f"Error: --token-store path is a directory, expected a file: {token_store}", err=True)
        raise typer.Exit(code=1)
    return token_store


def _precheck_audit_log_path(log_path: Path) -> None:
    """Validate existing audit.jsonl tail integrity without creating any new files."""
    if log_path.exists():
        with open(log_path, "rb") as fh:
            AuditLogger._read_last_hash(fh)
    elif log_path.parent.exists() and not os.access(log_path.parent, os.W_OK):
        raise OSError(f"Audit log directory is not writable: {log_path.parent}")


@auth_app.command("login")
def cmd_auth_login(
    url: str = typer.Option(..., "--url", help="Remote MCP server URL to authenticate against."),
    scope: Optional[str] = typer.Option(None, "--scope", help="Optional OAuth scope override."),
    client_id: Optional[str] = typer.Option(None, "--client-id", help="Optional pre-registered OAuth client_id."),
    client_secret_env: Optional[str] = typer.Option(
        None,
        "--client-secret-env",
        help="Environment variable holding client_secret (requires --client-id).",
    ),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not open a browser automatically."),
    timeout: float = typer.Option(180.0, "--timeout", help="Browser callback timeout in seconds."),
    http_timeout: float = typer.Option(30.0, "--http-timeout", help="OAuth HTTP request timeout in seconds."),
    token_store: Optional[Path] = typer.Option(None, "--token-store", help="Custom OAuth token store path."),
    log: Optional[Path] = typer.Option(None, "--log", help="Custom audit.jsonl path."),
) -> None:
    """Run interactive OAuth 2.1 Authorization Code + PKCE (S256) login."""
    if not math.isfinite(timeout) or timeout <= 0:
        typer.echo("Error: --timeout must be a finite positive number.", err=True)
        raise typer.Exit(code=1)
    if not math.isfinite(http_timeout) or http_timeout <= 0:
        typer.echo("Error: --http-timeout must be a finite positive number.", err=True)
        raise typer.Exit(code=1)
    try:
        canonical = canonicalize_resource_url(url)
    except OAuthError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)

    if client_id is not None and not client_id.strip():
        typer.echo("Error: --client-id must be non-empty.", err=True)
        raise typer.Exit(code=1)
    client_secret: str | None = None
    if client_secret_env is not None:
        if not client_id:
            typer.echo("Error: --client-secret-env requires --client-id.", err=True)
            raise typer.Exit(code=1)
        env_name = client_secret_env.strip()
        if not _ENV_VAR_NAME_RE.match(env_name):
            typer.echo("Error: invalid environment variable name in --client-secret-env.", err=True)
            raise typer.Exit(code=1)
        raw_secret = os.environ.get(env_name, "")
        if not raw_secret or not _is_safe_header_value(raw_secret):
            typer.echo(
                f"Error: environment variable '{env_name}' for --client-secret-env is not set, empty, or unsafe.",
                err=True,
            )
            raise typer.Exit(code=1)
        client_secret = raw_secret

    _validate_token_store_option(token_store)
    log_path = log or _default_log()
    store = OAuthTokenStore(token_store)
    try:
        prev_entries = store.snapshot_entries()
        _precheck_audit_log_path(log_path)
    except (OAuthStoreError, OSError, ValueError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)

    from taintseal import oauth as oauth_mod

    try:
        rec = oauth_mod.login_oauth(
            canonical,
            store,
            scope=scope,
            client_id=client_id,
            client_secret=client_secret,
            open_browser=not no_browser,
            login_timeout=timeout,
            http_timeout=http_timeout,
            on_authorize_url=lambda auth_url: typer.echo(f"Open authorization URL:\n{auth_url}"),
        )
    except OAuthError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)

    try:
        audit = AuditLogger(log_path)
        audit.append(
            AuditEntry(
                timestamp=time.time(),
                session_key="system",
                profile="system",
                server="taintseal",
                tool="auth.login",
                args_digest=compute_args_digest({"resource": rec.resource, "issuer": rec.issuer}),
                state_before={"integrity": "TRUSTED", "confidentiality": "PUBLIC"},
                state_after={"integrity": "TRUSTED", "confidentiality": "PUBLIC"},
                decision=DecisionAction.ALLOW,
                matched_rule="oauth-login",
                reason=f"OAuth 2.1 login succeeded for {sanitize_url(rec.resource)} (client_id={rec.client_id}).",
            )
        )
    except Exception as exc:
        try:
            store.restore_entries(prev_entries)
        except Exception:
            pass
        typer.echo(f"Error: failed to write audit log (rolled back login): {exc}", err=True)
        raise typer.Exit(code=1)
    console.print(Text(f"Authenticated: {rec.resource} (stored securely with 0600 permissions).", style="green"))


@auth_app.command("status")
def cmd_auth_status(
    url: Optional[str] = typer.Option(None, "--url", help="Filter status to a single remote MCP URL."),
    as_json: bool = typer.Option(False, "--json", help="Print redacted token summaries as JSON."),
    token_store: Optional[Path] = typer.Option(None, "--token-store", help="Custom OAuth token store path."),
) -> None:
    """Display redacted OAuth 2.1 login status without exposing secrets."""
    _validate_token_store_option(token_store)
    store = OAuthTokenStore(token_store)
    try:
        if url is not None:
            rec = store.get(url)
            entries = [rec] if rec is not None else []
        else:
            entries = store.list_entries()
    except (OAuthError, OAuthStoreError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)

    summaries = [e.safe_summary() for e in entries]
    if as_json:
        typer.echo(json.dumps(summaries, indent=2))
        return
    if not summaries:
        console.print("No stored OAuth logins.")
        return
    table = Table(title="TaintSeal OAuth 2.1 Status")
    table.add_column("Resource", no_wrap=True, overflow="ignore")
    table.add_column("Issuer")
    table.add_column("Client ID")
    table.add_column("Refresh Token")
    table.add_column("Expired")
    for s in summaries:
        table.add_row(
            Text(_strip_ctl(str(s["resource"]))),
            Text(_strip_ctl(str(s["issuer"]))),
            Text(_strip_ctl(str(s["client_id"]))),
            "yes" if s["has_refresh_token"] else "no",
            "yes" if s["expired"] else "no",
        )
    console.print(table)


@auth_app.command("logout")
def cmd_auth_logout(
    url: Optional[str] = typer.Option(None, "--url", help="Remote MCP URL to remove from token store."),
    all_entries: bool = typer.Option(False, "--all", help="Remove all stored OAuth logins."),
    token_store: Optional[Path] = typer.Option(None, "--token-store", help="Custom OAuth token store path."),
    log: Optional[Path] = typer.Option(None, "--log", help="Custom audit.jsonl path."),
) -> None:
    """Remove stored OAuth 2.1 tokens and record an audit log entry."""
    if bool(url) == bool(all_entries):
        typer.echo("Error: specify exactly one of --url or --all.", err=True)
        raise typer.Exit(code=1)
    canonical: str | None = None
    if url is not None:
        try:
            canonical = canonicalize_resource_url(url)
        except OAuthError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=1)

    _validate_token_store_option(token_store)
    log_path = log or _default_log()
    store = OAuthTokenStore(token_store)
    try:
        prev_entries = store.snapshot_entries()
        _precheck_audit_log_path(log_path)
    except (OAuthStoreError, OSError, ValueError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)

    try:
        if all_entries:
            removed = store.clear()
            target_desc = "all"
        else:
            if canonical is None:
                raise RuntimeError("Missing canonical OAuth resource URL for logout.")
            removed = 1 if store.delete(canonical) else 0
            target_desc = sanitize_url(canonical)
    except OAuthStoreError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)

    try:
        audit = AuditLogger(log_path)
        audit.append(
            AuditEntry(
                timestamp=time.time(),
                session_key="system",
                profile="system",
                server="taintseal",
                tool="auth.logout",
                args_digest=compute_args_digest({"target": target_desc, "removed": removed}),
                state_before={"integrity": "TRUSTED", "confidentiality": "PUBLIC"},
                state_after={"integrity": "TRUSTED", "confidentiality": "PUBLIC"},
                decision=DecisionAction.ALLOW,
                matched_rule="oauth-logout",
                reason=f"OAuth logout target={target_desc} removed={removed}.",
            )
        )
    except Exception as exc:
        try:
            if removed > 0:
                store.restore_entries(prev_entries)
        except Exception:
            pass
        typer.echo(f"Error: failed to write audit log (rolled back logout): {exc}", err=True)
        raise typer.Exit(code=1)
    console.print(f"Removed {removed} OAuth login(s).")
