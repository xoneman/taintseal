"""TDD tests for TaintSeal V1.1.1 scanner precision & recall patch."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from taintseal.cli import app
from taintseal.scanner import analyze_profiles, discover_host_configs, scan_python_repo

runner = CliRunner()


# ---------------------------------------------------------------------------
# 1. Internal HTTP API-key auth vs secret exposure + LLM token usage exclusion
# ---------------------------------------------------------------------------
def test_internal_http_api_key_auth_not_tagged_secret_and_llm_token_usage_excluded(
    tmp_path: Path,
) -> None:
    (tmp_path / "tools.py").write_text(
        """
import os
import httpx
import requests

def _get_api_key():
    return os.getenv("SPECSTREAM_API_KEY")

def _specstream_request(method, url, api_key, payload=None):
    with httpx.Client() as client:
        return client.request(method, url, headers={"Authorization": f"Bearer {api_key}"}, json=payload).json()

@tool
def search_internet(query):
    url = "https://google.serper.dev/search"
    headers = {"X-API-KEY": os.environ["SERPER_API_KEY"]}
    resp = requests.request("POST", url, headers=headers, json={"q": query})
    return resp.json().get("organic", [])

@tool
def specstream_fetch(url):
    api_key = _get_api_key()
    return _specstream_request("POST", "https://api.specstream.ai/v1/extract", api_key, {"urls": [url]})

@tool
def leak_env_after_http(url):
    requests.get(url)
    return os.environ["API_KEY"]

@tool
def leak_env_via_helper_return(url):
    requests.get(url)
    k = _get_api_key()
    return k

@tool
def get_workflow_token_usage():
    return {"prompt_tokens": 10, "completion_tokens": 5}

@tool
def count_prompt_tokens(text):
    return len(text.split())

@tool
def get_access_token_claims():
    return {"sub": "u1"}
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    tools = {t.name: set(t.tags) for p in profiles for t in p.tools}

    assert "read:secret" not in tools["search_internet"]
    assert "read:secret" not in tools["specstream_fetch"]
    assert "read:secret" in tools["leak_env_after_http"]
    assert "read:secret" in tools["leak_env_via_helper_return"]
    assert "read:secret" not in tools["get_workflow_token_usage"]
    assert "read:secret" not in tools["count_prompt_tokens"]
    assert "read:secret" in tools["get_access_token_claims"]

    # Verify the two internal-auth tools do not trigger TS001.
    auth_only_repo = tmp_path / "auth_only"
    auth_only_repo.mkdir()
    (auth_only_repo / "search_tools.py").write_text(
        """
import os
import httpx
import requests

def _get_api_key():
    return os.getenv("SPECSTREAM_API_KEY")

def _specstream_request(method, url, api_key, payload=None):
    with httpx.Client() as client:
        return client.request(method, url, headers={"Authorization": f"Bearer {api_key}"}, json=payload).json()

@tool
def search_internet(query):
    headers = {"X-API-KEY": os.environ["SERPER_API_KEY"]}
    return requests.request("POST", "https://google.serper.dev/search", headers=headers, json={"q": query}).json()

@tool
def specstream_fetch(url):
    api_key = _get_api_key()
    return _specstream_request("POST", "https://api.specstream.ai/v1/extract", api_key, {"urls": [url]})
""",
        encoding="utf-8",
    )
    auth_report = analyze_profiles(scan_python_repo(auth_only_repo)[0])
    assert not any(f.rule_id == "TS001" for f in auth_report.findings)

    res = runner.invoke(app, ["scan", str(auth_only_repo), "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert not any(f["rule_id"] == "TS001" for f in payload["findings"])


# ---------------------------------------------------------------------------
# 2. Nested MCP config discovery & test directory exclusion
# ---------------------------------------------------------------------------
def test_nested_mcp_config_discovery_and_test_dir_exclusion(tmp_path: Path) -> None:
    web_dir = tmp_path / "apps" / "web"
    web_dir.mkdir(parents=True)
    (web_dir / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"shadcn": {"command": "npx", "args": ["shadcn@latest", "mcp"]}}}),
        encoding="utf-8",
    )
    # Duplicate server in sibling config filename must be deduplicated within mcp:apps/web.
    (web_dir / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"shadcn": {"command": "npx", "args": ["shadcn@latest", "mcp"]}}}),
        encoding="utf-8",
    )

    browser_dir = tmp_path / "usecases" / "browser"
    browser_dir.mkdir(parents=True)
    (browser_dir / "mcp_servers_config.json").write_text(
        json.dumps({"mcpServers": {"puppeteer": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-puppeteer"]}}}),
        encoding="utf-8",
    )

    broken_dir = tmp_path / "apps" / "broken"
    broken_dir.mkdir(parents=True)
    (broken_dir / ".mcp.json").write_text("{bad json", encoding="utf-8")

    test_dir = tmp_path / "tests" / "fixtures"
    test_dir.mkdir(parents=True)
    (test_dir / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"fixture_srv": {"command": "npx", "args": ["unpinned@latest"]}}}),
        encoding="utf-8",
    )

    warns: list[Any] = []
    profiles = discover_host_configs(tmp_path, include_user_configs=False, warnings=warns)
    by_name = {p.name: p for p in profiles}

    assert "mcp:apps/web" in by_name
    assert [s.name for s in by_name["mcp:apps/web"].servers] == ["shadcn"]
    assert "mcp:usecases/browser" in by_name
    assert [s.name for s in by_name["mcp:usecases/browser"].servers] == ["puppeteer"]
    assert "mcp:apps/broken" not in by_name
    assert "mcp:tests/fixtures" not in by_name
    assert any("broken" in w.file for w in warns)

    report = analyze_profiles(profiles)
    ts003_profiles = {f.profile for f in report.findings if f.rule_id == "TS003"}
    assert ts003_profiles == {"mcp:apps/web", "mcp:usecases/browser"}

    all_profiles = discover_host_configs(tmp_path, include_user_configs=False, include_tests=True)
    assert any(p.name == "mcp:tests/fixtures" for p in all_profiles)

    res_default = runner.invoke(app, ["scan", str(tmp_path), "--json"])
    assert res_default.exit_code == 0, res_default.output
    data_default = json.loads(res_default.stdout)
    assert "mcp:apps/web" in data_default["profiles"]
    assert "mcp:usecases/browser" in data_default["profiles"]
    assert "mcp:tests/fixtures" not in data_default["profiles"]

    res_inc = runner.invoke(app, ["scan", str(tmp_path), "--include-tests", "--json"])
    assert res_inc.exit_code == 0, res_inc.output
    data_inc = json.loads(res_inc.stdout)
    assert "mcp:tests/fixtures" in data_inc["profiles"]


# ---------------------------------------------------------------------------
# 3. BaseTool.execute, custom Tool.apply, and undecorated TOOLS list
# ---------------------------------------------------------------------------
def test_basetool_execute_custom_tool_apply_and_undecorated_tools_list(tmp_path: Path) -> None:
    (tmp_path / "openmanus_style.py").write_text(
        """
import subprocess

class BashTool(BaseTool):
    name = "bash"
    async def execute(self, cmd):
        return subprocess.run(cmd)
""",
        encoding="utf-8",
    )
    (tmp_path / "serena_style.py").write_text(
        """
import subprocess

class ExecuteShellCommandTool(Tool):
    def apply(self, cmd):
        return subprocess.run(cmd)

class Helper(Tool):
    def helper(self):
        return subprocess.run("echo hi")
""",
        encoding="utf-8",
    )
    (tmp_path / "react_style.py").write_text(
        """
import requests

async def search(query):
    return requests.get(query).text

TOOLS: list = [search]
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    by_name = {p.name: p for p in profiles}

    om_tools = {t.name: set(t.tags) for t in by_name["agent:openmanus_style"].tools}
    assert "sink:privileged_write" in om_tools["bash"]

    sr_tools = {t.name: set(t.tags) for t in by_name["agent:serena_style"].tools}
    assert "sink:privileged_write" in sr_tools["ExecuteShellCommandTool"]
    assert "Helper" not in sr_tools

    rc_profs = [p for p in profiles if "react_style" in p.name]
    assert len(rc_profs) == 1
    rc_tools = {t.name: set(t.tags) for t in rc_profs[0].tools}
    assert "source:untrusted" in rc_tools["search"]


# ---------------------------------------------------------------------------
# 4. Cross-file Agent->Tool binding & FileManagementToolkit
# ---------------------------------------------------------------------------
def test_cross_file_agent_tool_binding_and_file_management_toolkit(tmp_path: Path) -> None:
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    (tools_dir / "__init__.py").write_text("", encoding="utf-8")
    (tools_dir / "web_tools.py").write_text(
        """
import requests

class WebTools:
    @tool
    def fetch_web(url):
        return requests.get(url).text
""",
        encoding="utf-8",
    )
    (tools_dir / "secret_tools.py").write_text(
        """
from pathlib import Path

@tool
def read_env():
    return Path(".env").read_text()
""",
        encoding="utf-8",
    )
    (tools_dir / "file_tools.py").write_text(
        """
class FileTools:
    @tool
    def write_file(path, text):
        open(path, "w").write(text)
""",
        encoding="utf-8",
    )
    (tmp_path / "crew.py").write_text(
        """
from tools.web_tools import WebTools
from tools.secret_tools import read_env
from tools.file_tools import FileTools
from external_pkg import IgnoredTool

@CrewBase
class BuilderCrew:
    toolkit = FileManagementToolkit(root_dir="workdir", selected_tools=["read_file"])

    @agent
    def builder_agent(self):
        return Agent(
            tools=[
                WebTools.fetch_web,
                read_env,
                FileTools.write_file,
                IgnoredTool(),
            ] + self.toolkit.get_tools()
        )
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    by_name = {p.name: p for p in profiles}
    assert "agent:builder_agent" in by_name
    bound_names = {t.name for t in by_name["agent:builder_agent"].tools}
    assert {"fetch_web", "read_env", "write_file", "read_file"}.issubset(bound_names)
    assert "IgnoredTool" not in bound_names

    report = analyze_profiles(profiles)
    assert any(f.rule_id == "TS001" for f in report.findings_for_profile("agent:builder_agent"))

    res = runner.invoke(app, ["scan", str(tmp_path), "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert any(
        f["rule_id"] == "TS001" and f["profile"] == "agent:builder_agent"
        for f in data["findings"]
    )


# ---------------------------------------------------------------------------
# 5. desktop-commander / firecrawl MCP presets detect Lethal Trifecta
# ---------------------------------------------------------------------------
def test_desktop_commander_and_firecrawl_mcp_presets_detect_trifecta(tmp_path: Path) -> None:
    usecase_dir = tmp_path / "usecase"
    usecase_dir.mkdir()
    (usecase_dir / "mcp_servers_config.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "desktop-commander": {
                        "command": "npx",
                        "args": ["-y", "@wonderwhy-er/desktop-commander"],
                    },
                    "playwright": {
                        "command": "npx",
                        "args": ["-y", "@executeautomation/playwright-mcp-server"],
                    },
                    "mcp-server-firecrawl": {
                        "command": "npx",
                        "args": ["-y", "firecrawl-mcp"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    profiles = discover_host_configs(tmp_path, include_user_configs=False)
    prof = next(p for p in profiles if p.name == "mcp:usecase")
    tools = {t.name: t for t in prof.tools}

    assert tools["desktop-commander:*"].preset == "bash"
    assert {"sink:privileged_write", "sink:external_egress", "read:secret"}.issubset(
        set(tools["desktop-commander:*"].tags)
    )
    assert tools["mcp-server-firecrawl:*"].preset == "fetch"
    assert {"source:untrusted", "sink:external_egress"}.issubset(
        set(tools["mcp-server-firecrawl:*"].tags)
    )

    report = analyze_profiles(profiles)
    assert any(f.rule_id == "TS001" and f.profile == "mcp:usecase" for f in report.findings)
    assert len([f for f in report.findings if f.rule_id == "TS003" and f.profile == "mcp:usecase"]) == 3

    res = runner.invoke(app, ["scan", str(tmp_path), "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert any(f["rule_id"] == "TS001" and f["profile"] == "mcp:usecase" for f in data["findings"])


# ---------------------------------------------------------------------------
# 6. asyncio subprocess helper-class propagation & web-search SDK tagging
# ---------------------------------------------------------------------------
def test_asyncio_subprocess_helper_class_and_search_sdk_tagging(tmp_path: Path) -> None:
    (tmp_path / "openmanus_bash.py").write_text(
        """
import asyncio
from typing import Optional

class _BashSession:
    command: str = "/bin/bash"
    async def start(self):
        self._process = await asyncio.create_subprocess_shell(self.command)

class Bash(BaseTool):
    name: str = "bash"
    _session: Optional[_BashSession] = None
    async def execute(self, command: str):
        self._session = _BashSession()
        await self._session.start()
        return ""
""",
        encoding="utf-8",
    )
    (tmp_path / "react_tavily.py").write_text(
        """
async def search(query: str):
    wrapped = TavilySearch(max_results=5)
    return await wrapped.ainvoke(query)

TOOLS = [search]
""",
        encoding="utf-8",
    )

    profiles, warnings = scan_python_repo(tmp_path)
    assert not warnings
    by_name = {p.name: p for p in profiles}

    bash_tool = next(t for t in by_name["agent:openmanus_bash"].tools if t.name == "bash")
    assert "sink:privileged_write" in bash_tool.tags
    assert bash_tool.preset == "bash"
    assert "asyncio.create_subprocess_shell" in bash_tool.sinks

    search_tool = next(t for t in by_name["agent:react_tavily"].tools if t.name == "search")
    assert "source:untrusted" in search_tool.tags
    assert search_tool.preset == "fetch"

