import shutil
import sys
from pathlib import Path

from taintseal.scanner.graph import (
    analyze_profiles,
    extract_static_pins,
    render_mermaid,
    render_sarif,
)
from taintseal.scanner.mcp_config import discover_host_configs, introspect_mcp_server
from taintseal.scanner.python_ast import scan_python_repo

SAMPLE_MONO = Path(__file__).parent / "fixtures" / "sample_monorepo"
FAKE_SERVER = Path(__file__).parent / "fixtures" / "fake_mcp_server.py"


def test_scan_handles_broken_python_and_isolates_multi_agent_profiles(tmp_path: Path):
    repo = tmp_path / "mono"
    shutil.copytree(SAMPLE_MONO, repo)
    # Create an ignored .venv file that must NOT be scanned
    venv_dir = repo / ".venv" / "lib"
    venv_dir.mkdir(parents=True)
    (venv_dir / "evil.py").write_text("import subprocess\ndef tool(f): return f\n@tool\ndef boom(c): subprocess.run(c)\n", encoding="utf-8")
    # Create a non-UTF8 file to verify robustness
    (repo / "binary_junk.py").write_bytes(b"\xff\xfe\x00\x00")

    py_profiles, warnings = scan_python_repo(repo)
    host_profiles = discover_host_configs(repo, include_user_configs=False)
    all_profiles = [*host_profiles, *py_profiles]

    assert any(w.file.endswith("broken.py") for w in warnings)
    assert any(w.file.endswith("binary_junk.py") for w in warnings)
    assert not any(".venv" in p.name for p in py_profiles)

    report = analyze_profiles(all_profiles)
    assert len(report.findings_for_profile("agent:readonly_agent")) == 0
    assert any(f.rule_id == "TS001" for f in report.findings_for_profile("agent:toxic_agent"))
    assert any(f.rule_id == "TS001" for f in report.findings_for_profile("ide:claude-code"))
    assert any(f.rule_id == "TS002" for f in report.findings_for_profile("ide:claude-code"))
    assert any(f.rule_id == "TS003" for f in report.findings_for_profile("ide:claude-code"))

    pins = extract_static_pins(repo, all_profiles)
    assert "mcp:fetch" in pins
    assert pins["mcp:fetch"].pinned is False  # unversioned npx @pkg
    assert any(k.startswith("py:") for k in pins)


def test_sarif_and_mermaid_outputs_valid_structure(tmp_path: Path):
    py_profiles, _ = scan_python_repo(SAMPLE_MONO)
    host_profiles = discover_host_configs(SAMPLE_MONO, include_user_configs=False)
    report = analyze_profiles([*host_profiles, *py_profiles])

    sarif = render_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert "TS001" in rule_ids

    mermaid = render_mermaid(report)
    assert "flowchart" in mermaid


def test_local_introspect_mcp_server_extracts_schemas_without_calling_tools():
    tools = introspect_mcp_server([sys.executable, str(FAKE_SERVER), "fetch"], timeout_sec=5.0)
    assert len(tools) >= 1
    assert all("name" in t and "inputSchema" in t for t in tools)
    assert tools[0]["name"] == "fetch_url"
