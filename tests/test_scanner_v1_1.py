"""TDD tests for TaintSeal V1.1 scanner upgrades."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from taintseal.cli import app
from taintseal.scanner import analyze_profiles, discover_host_configs, scan_python_repo
from taintseal.scanner.init_gen import generate_starter_policy_and_lock, wrap_mcp_config

runner = CliRunner()


# ---------------------------------------------------------------------------
# 1. Remote Streamable HTTP / SSE MCP servers
# ---------------------------------------------------------------------------
def test_remote_http_and_sse_mcp_servers_detected_and_not_introspected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mcp_path = tmp_path / ".mcp.json"
    orig_payload = {
        "mcpServers": {
            "mcp-docs": {"type": "http", "url": "https://modelcontextprotocol.io/mcp"},
            "events": {"url": "https://example.com/sse"},
        }
    }
    mcp_path.write_text(json.dumps(orig_payload), encoding="utf-8")

    profiles = discover_host_configs(tmp_path, include_user_configs=False)
    assert len(profiles) == 1
    by_name = {s.name: s for s in profiles[0].servers}
    assert set(by_name.keys()) == {"mcp-docs", "events"}

    assert by_name["mcp-docs"].transport == "http"
    assert by_name["mcp-docs"].url == "https://modelcontextprotocol.io/mcp"
    assert by_name["mcp-docs"].pinned is False

    assert by_name["events"].transport == "sse"
    assert by_name["events"].url == "https://example.com/sse"
    assert by_name["events"].pinned is False

    report = analyze_profiles(profiles)
    ts003 = [f for f in report.findings if f.rule_id == "TS003"]
    assert len(ts003) == 2
    assert any("https://modelcontextprotocol.io/mcp" in f.message for f in ts003)
    assert any("https://example.com/sse" in f.message for f in ts003)

    # introspect=True must NOT call introspect_mcp_server for remote HTTP/SSE servers.
    called: list[Any] = []

    def _fail_if_called(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        called.append((args, kwargs))
        raise AssertionError("introspect_mcp_server must not be called for remote servers")

    monkeypatch.setattr("taintseal.scanner.init_gen.introspect_mcp_server", _fail_if_called)
    generate_starter_policy_and_lock(report, root=tmp_path, introspect=True, mode="audit_only")
    assert called == []

    # wrap_mcp_config must leave remote HTTP/SSE entries untouched.
    policy_path = tmp_path / "agent-policy.yaml"
    policy_path.write_text("version: '1'\n", encoding="utf-8")
    wrap_mcp_config(mcp_path, policy_path)
    assert json.loads(mcp_path.read_text(encoding="utf-8")) == orig_payload


# ---------------------------------------------------------------------------
# 2. .claude/settings.json permission & hook parsing
# ---------------------------------------------------------------------------
def test_claude_settings_permission_parsing(tmp_path: Path) -> None:
    # (a) Hook-only settings.json -> 0 native tool findings
    hook_repo = tmp_path / "hook_only"
    (hook_repo / ".claude").mkdir(parents=True)
    (hook_repo / ".claude" / "settings.json").write_text(
        json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo hi"}]}]}}),
        encoding="utf-8",
    )
    hook_report = analyze_profiles(discover_host_configs(hook_repo))
    assert len(hook_report.findings) == 0

    # (b) Strictly read-only allowlist -> Bash downgraded to read:internal, 0 findings
    ro_repo = tmp_path / "ro_only"
    (ro_repo / ".claude").mkdir(parents=True)
    (ro_repo / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash(rg:*)", "Bash(ls:*)", "Bash(git status:*)"]}}),
        encoding="utf-8",
    )
    ro_profiles = discover_host_configs(ro_repo)
    assert len(ro_profiles) == 1
    ro_tools = {t.name: t.tags for t in ro_profiles[0].tools}
    assert ro_tools == {"Bash": ["read:internal"]}
    assert len(analyze_profiles(ro_profiles).findings) == 0

    # (c) Mixed untrusted + privileged allowlist (like pydantic-ai) -> focused TS001 on Bash, 0 TS002
    mixed_repo = tmp_path / "mixed"
    (mixed_repo / ".claude").mkdir(parents=True)
    (mixed_repo / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash(gh issue view:*)", "Bash(make:*)"]}}),
        encoding="utf-8",
    )
    mixed_profiles = discover_host_configs(mixed_repo)
    mixed_tools = {t.name: set(t.tags) for t in mixed_profiles[0].tools}
    assert set(mixed_tools.keys()) == {"Bash"}
    assert {"source:untrusted", "read:secret", "sink:privileged_write", "sink:external_egress"}.issubset(
        mixed_tools["Bash"]
    )
    mixed_report = analyze_profiles(mixed_profiles)
    assert any(f.rule_id == "TS001" for f in mixed_report.findings)
    assert not any(f.rule_id == "TS002" for f in mixed_report.findings)

    # (d) Explicit deny removes Bash even if allowed
    deny_repo = tmp_path / "denied"
    (deny_repo / ".claude").mkdir(parents=True)
    (deny_repo / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash", "Read"], "deny": ["Bash"]}}),
        encoding="utf-8",
    )
    deny_profiles = discover_host_configs(deny_repo)
    assert {t.name for t in deny_profiles[0].tools} == {"Read"}

    # (e) Malformed settings.json appends ScanWarning
    bad_repo = tmp_path / "bad_settings"
    (bad_repo / ".claude").mkdir(parents=True)
    (bad_repo / ".claude" / "settings.json").write_text("{broken json", encoding="utf-8")
    warns: list[Any] = []
    discover_host_configs(bad_repo, warnings=warns)
    assert len(warns) == 1
    assert "settings.json" in warns[0].file


# ---------------------------------------------------------------------------
# 3. Framework tool registration coverage
# ---------------------------------------------------------------------------
def test_framework_tool_registrations_and_basetool_bindings(tmp_path: Path) -> None:
    agent_py = tmp_path / "multi_fw.py"
    agent_py.write_text(
        """
import os
import subprocess
import requests

@agent.tool_plain
def fetch_plain(url):
    return requests.get(url).text

@tools.action("Run shell command")
def run_action(cmd):
    return subprocess.run(cmd)

@tools.registry.action("Run registry action")
def run_reg_action(cmd):
    return subprocess.run(cmd)

@server.call_tool()
def mcp_dispatch(name, arguments):
    return os.getenv("SECRET_TOKEN")

@widget.action
def unrelated_ui_action():
    return "ignored"

class WebFetchTool(BaseTool):
    name = "web_fetch"
    def _run(self, url):
        return requests.get(url).text

class ShellTool(BaseTool):
    def _arun(self, cmd):
        return subprocess.run(cmd)

class EnvTool(BaseTool):
    def _run(self):
        return os.getenv("API_KEY")

crew_agent = Agent(name="crew", tools=[WebFetchTool(), ShellTool(), EnvTool()])
""",
        encoding="utf-8",
    )
    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings

    by_name = {p.name: p for p in profiles}
    assert "agent:crew" in by_name
    crew_tools = {t.name for t in by_name["agent:crew"].tools}
    assert crew_tools == {"web_fetch", "ShellTool", "EnvTool"}

    crew_report = analyze_profiles([by_name["agent:crew"]])
    assert any(f.rule_id == "TS001" for f in crew_report.findings)

    # Also verify standalone decorators were discovered and unrelated @widget.action was ignored.
    all_tool_names = {t.name for p in profiles for t in p.tools}
    assert "unrelated_ui_action" not in all_tool_names

    # Scan another file without Agent(...) binding to inspect all decorator discoveries directly.
    standalone_py = tmp_path / "standalone.py"
    standalone_py.write_text(
        """
import os, subprocess, requests

@agent.tool_plain
def fetch_plain(url):
    return requests.get(url).text

@tools.action("Run shell")
def run_action(cmd):
    return subprocess.run(cmd)

@tools.registry.action("Run reg")
def run_reg_action(cmd):
    return subprocess.run(cmd)

@server.call_tool()
def mcp_dispatch(name):
    return os.getenv("SECRET")

@widget.action
def unrelated_ui_action():
    return "ignored"
""",
        encoding="utf-8",
    )
    profs2, _ = scan_python_repo(tmp_path)
    st = next(p for p in profs2 if p.name == "agent:standalone")
    st_tools = {t.name: set(t.tags) for t in st.tools}
    assert "source:untrusted" in st_tools["fetch_plain"]
    assert "sink:privileged_write" in st_tools["run_action"]
    assert "sink:privileged_write" in st_tools["run_reg_action"]
    assert "read:secret" in st_tools["mcp_dispatch"]
    assert "unrelated_ui_action" not in st_tools


# ---------------------------------------------------------------------------
# 4. Async HTTP client tracking & 1-hop same-file helper propagation
# ---------------------------------------------------------------------------
def test_async_http_client_and_same_file_helper_propagation(tmp_path: Path) -> None:
    sample = tmp_path / "http_helpers.py"
    sample.write_text(
        """
import httpx
import requests

def _post_data(url, body):
    return requests.post(url, data=body)

@tool
async def fetch_async(url):
    async with httpx.AsyncClient() as c:
        return await c.get(url)

@tool
def send_via_helper(url, body):
    return _post_data(url, body)

@tool
def lookup(mapping):
    return mapping.get("k")
""",
        encoding="utf-8",
    )
    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    tools = {t.name: set(t.tags) for t in profiles[0].tools}
    assert "source:untrusted" in tools["fetch_async"]
    assert "sink:external_egress" in tools["send_via_helper"]
    assert "source:untrusted" not in tools["lookup"]


# ---------------------------------------------------------------------------
# 5. Word-boundary identifier matching & default test/template exclusion
# ---------------------------------------------------------------------------
def test_word_boundary_secret_matching_and_test_exclusion(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        """
@tool
def get_shipping_credit_balance():
    return 10

@tool
def get_cache_key():
    return "k"

@tool
def load_api_key():
    return ""

@tool
def get_user_credentials():
    return ""
""",
        encoding="utf-8",
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_agent.py").write_text(
        "@tool\ndef test_helper_tool(): return 1\n",
        encoding="utf-8",
    )
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "crew.py").write_text(
        "class {{crew_name}}:\n    pass\n",
        encoding="utf-8",
    )
    (tmp_path / "conftest.py").write_text(
        "@tool\ndef fixture_tool(): return 1\n",
        encoding="utf-8",
    )

    default_profs, default_warns = scan_python_repo(tmp_path)
    assert [p.name for p in default_profs] == ["agent:app"]
    assert default_warns == []

    tools = {t.name: set(t.tags) for t in default_profs[0].tools}
    assert "read:secret" not in tools["get_shipping_credit_balance"]
    assert "read:secret" not in tools["get_cache_key"]
    assert "read:secret" in tools["load_api_key"]
    assert "read:secret" in tools["get_user_credentials"]

    all_profs, all_warns = scan_python_repo(tmp_path, include_tests=True)
    all_names = {p.name for p in all_profs}
    assert "agent:app" in all_names
    assert "agent:tests.test_agent" in all_names
    assert "agent:conftest" in all_names
    assert any("crew.py" in w.file for w in all_warns)

    res = runner.invoke(app, ["scan", str(tmp_path), "--include-tests", "--json"])
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert "agent:tests.test_agent" in payload["profiles"]
    assert "agent:conftest" in payload["profiles"]
