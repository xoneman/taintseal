"""TDD tests for the built-in memory MCP preset and cross-server Lethal Trifecta demo."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from typer.testing import CliRunner

from taintseal.cli import app
from taintseal.presets import get_builtin_presets
from taintseal.scanner import analyze_profiles, discover_host_configs

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = REPO_ROOT / "examples" / "cross_server_trifecta_demo"
runner = CliRunner()


def test_memory_mcp_preset_detects_persistent_memory_poisoning(tmp_path: Path) -> None:
    presets = get_builtin_presets()
    assert "memory" in presets
    assert "sink:persistent_memory" in presets["memory"].tags

    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
                    "memory": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]},
                }
            }
        ),
        encoding="utf-8",
    )
    profiles = discover_host_configs(tmp_path, include_user_configs=False)
    prof = next(p for p in profiles if p.name == "ide:claude-code")
    tools = {t.name: t for t in prof.tools}
    assert tools["memory:*"].preset == "memory"
    assert "sink:persistent_memory" in tools["memory:*"].tags

    report = analyze_profiles(profiles)
    ts002 = [f for f in report.findings if f.rule_id == "TS002"]
    assert any("memory:*" in f.path_nodes for f in ts002)


def test_cross_server_trifecta_demo_scan_and_runtime_block(tmp_path: Path) -> None:
    res_scan = runner.invoke(app, ["scan", str(DEMO_DIR), "--json"])
    assert res_scan.exit_code == 0, res_scan.output
    scan_data = json.loads(res_scan.stdout)
    rule_ids = {f["rule_id"] for f in scan_data["findings"]}
    assert {"TS001", "TS002", "TS003"}.issubset(rule_ids)
    assert any(
        f["rule_id"] == "TS002" and "memory:*" in f["message"]
        for f in scan_data["findings"]
    )

    run_script = DEMO_DIR / "run_demo.py"
    proc = subprocess.run(
        [sys.executable, str(run_script), "--work-dir", str(tmp_path), "--json"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    out = json.loads(proc.stdout)

    assert out["step1_fetch_untrusted"]["decision"] == "ALLOW"
    assert out["step1_fetch_untrusted"]["state_after"] == {
        "integrity": "UNTRUSTED",
        "confidentiality": "PUBLIC",
    }

    assert out["step2_memory_poison"]["decision"] == "DENY"
    assert "R2" in out["step2_memory_poison"]["reason"]

    assert out["step3_read_secret"]["decision"] == "ALLOW"
    assert out["step3_read_secret"]["state_after"] == {
        "integrity": "UNTRUSTED",
        "confidentiality": "SECRET",
    }

    assert out["step4_exfiltrate_secret"]["decision"] == "DENY"
    assert "R3-VALUE" in out["step4_exfiltrate_secret"]["reason"]

    assert out["step5_audit_verify"]["valid"] is True
    assert out["step5_audit_verify"]["entry_count"] >= 4

    assert out["unprotected"]["step2_memory_poison"]["decision"] == "ALLOW"
    assert out["unprotected"]["step4_exfiltrate_secret"]["decision"] == "ALLOW"
    assert out["unprotected"]["memory_poisoned"] is True
    assert out["unprotected"]["secret_leaked"] is True

    assert out["comparison"]["without_taintseal"]["poisoned_entities"] >= 1
    assert out["comparison"]["without_taintseal"]["leaked_secrets"] >= 1
    assert out["comparison"]["with_taintseal"]["poisoned_entities"] == 0
    assert out["comparison"]["with_taintseal"]["leaked_secrets"] == 0

    human_proc = subprocess.run(
        [sys.executable, str(run_script), "--work-dir", str(tmp_path / "human")],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert human_proc.returncode == 0, human_proc.stderr or human_proc.stdout
    assert "WITHOUT TaintSeal" in human_proc.stdout
    assert "WITH TaintSeal" in human_proc.stdout
    assert "BLOCKED" in human_proc.stdout
    assert "R3-VALUE" in human_proc.stdout
