import json
import shutil
import time
from pathlib import Path

from typer.testing import CliRunner

from taintseal.audit import AuditLogger, compute_args_digest
from taintseal.cli import app
from taintseal.models import (
    AuditEntry,
    Confidentiality,
    DecisionAction,
    DeclassificationConfig,
    DefaultsConfig,
    Integrity,
    PolicyConfig,
    ProvenanceRecord,
)
from taintseal.policy import dump_policy_yaml, load_lockfile, load_policy
from taintseal.state import SessionStateStore

SAMPLE_MONO = Path(__file__).parent / "fixtures" / "sample_monorepo"
runner = CliRunner()


def test_cli_init_scan_wrap_unwrap_roundtrip(tmp_path: Path):
    repo = tmp_path / "repo"
    shutil.copytree(SAMPLE_MONO, repo)
    orig_mcp = (repo / ".mcp.json").read_text(encoding="utf-8")

    # 1) taintseal init -> creates agent-policy.yaml (audit_only) & agent-policy.lock.json (static_pins)
    res_init = runner.invoke(app, ["init", str(repo)])
    assert res_init.exit_code == 0, res_init.output
    policy_path = repo / "agent-policy.yaml"
    lock_path = repo / "agent-policy.lock.json"
    assert policy_path.exists()
    assert lock_path.exists()
    policy = load_policy(policy_path)
    assert policy.defaults.mode == "audit_only"
    lock = load_lockfile(lock_path)
    assert "mcp:fetch" in lock.static_pins

    # 2) taintseal scan --sarif out.sarif --fail-on critical -> exit code 2
    sarif_path = repo / "out.sarif"
    res_scan = runner.invoke(app, ["scan", str(repo), "--sarif", str(sarif_path), "--fail-on", "critical"])
    assert res_scan.exit_code == 2, res_scan.output
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1

    # 3) taintseal wrap -> wraps MCP command & installs Claude Code hooks
    mcp_path = repo / ".mcp.json"
    cc_path = repo / ".claude" / "settings.json"
    res_wrap1 = runner.invoke(
        app,
        ["wrap", "--mcp", str(mcp_path), "--claude-code", str(cc_path), "--policy", str(policy_path)],
    )
    assert res_wrap1.exit_code == 0, res_wrap1.output
    wrapped_mcp = json.loads(mcp_path.read_text(encoding="utf-8"))
    fetch_cmd = wrapped_mcp["mcpServers"]["fetch"]
    assert fetch_cmd["command"] == "taintseal"
    assert fetch_cmd["args"][0] == "proxy"
    assert "--" in fetch_cmd["args"]
    cc_data = json.loads(cc_path.read_text(encoding="utf-8"))
    for event in ("SessionStart", "PreToolUse", "PostToolUse"):
        assert event in cc_data["hooks"]
        assert any("taintseal hook claude-code" in h["hooks"][0]["command"] for h in cc_data["hooks"][event])

    # 4) taintseal wrap a second time -> idempotent (no double-wrap!)
    res_wrap2 = runner.invoke(
        app,
        ["wrap", "--mcp", str(mcp_path), "--claude-code", str(cc_path), "--policy", str(policy_path)],
    )
    assert res_wrap2.exit_code == 0, res_wrap2.output
    wrapped_mcp2 = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert wrapped_mcp2 == wrapped_mcp
    cc_data2 = json.loads(cc_path.read_text(encoding="utf-8"))
    assert len(cc_data2["hooks"]["PreToolUse"]) == 1

    # 5) taintseal unwrap -> restores original .mcp.json and removes taintseal hooks
    res_unwrap = runner.invoke(app, ["unwrap", "--mcp", str(mcp_path), "--claude-code", str(cc_path)])
    assert res_unwrap.exit_code == 0, res_unwrap.output
    assert json.loads(mcp_path.read_text(encoding="utf-8")) == json.loads(orig_mcp)
    cc_after = json.loads(cc_path.read_text(encoding="utf-8"))
    assert "hooks" not in cc_after or not cc_after["hooks"]


def test_cli_approve_session_and_audit_verify(tmp_path: Path):
    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    store = SessionStateStore(db_path)
    prov = ProvenanceRecord(
        timestamp=time.time(),
        profile="ide:claude-code",
        server_or_host="fetch",
        tool="fetch_url",
        args_digest="abc",
    )
    store.update_taint("s-cli", integrity=Integrity.UNTRUSTED, provenance=prov)
    token = store.create_approval_token("s-cli", "ide:claude-code", "shell", "Bash", compute_args_digest({"cmd": "ls"}))

    res_app = runner.invoke(
        app,
        ["approve", token, "--reset-taint", "--db", str(db_path), "--log", str(log_path)],
    )
    assert res_app.exit_code == 0, res_app.output
    assert log_path.exists()
    assert "HITL-approve" in log_path.read_text(encoding="utf-8")

    res_status = runner.invoke(app, ["session", "status", "--db", str(db_path)])
    assert res_status.exit_code == 0, res_status.output
    assert "TRUSTED" in res_status.output
    assert "PUBLIC" in res_status.output

    # Audit verify valid -> exit 0; tampered -> exit 1
    audit = AuditLogger(log_path)
    audit.append(
        AuditEntry(
            timestamp=time.time(),
            session_key="s-cli",
            profile="ide:claude-code",
            server="fetch",
            tool="fetch_url",
            args_digest="abc",
            state_before={"integrity": "TRUSTED", "confidentiality": "PUBLIC"},
            state_after={"integrity": "UNTRUSTED", "confidentiality": "PUBLIC"},
            decision=DecisionAction.ALLOW,
            matched_rule="default",
            reason="ok",
        )
    )
    res_ok = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
    assert res_ok.exit_code == 0, res_ok.output

    log_path.write_text(log_path.read_text(encoding="utf-8").replace('"ok"', '"tampered"'), encoding="utf-8")
    res_bad = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
    assert res_bad.exit_code == 1


def test_cli_approve_policy_disallows_reset_taint(tmp_path: Path):
    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    policy_path = tmp_path / "agent-policy.yaml"
    policy = PolicyConfig(
        defaults=DefaultsConfig(
            declassification=DeclassificationConfig(allow_reset_taint=False),
        )
    )
    policy_path.write_text(dump_policy_yaml(policy), encoding="utf-8")

    store = SessionStateStore(db_path)
    prov = ProvenanceRecord(
        timestamp=time.time(),
        profile="ide:claude-code",
        server_or_host="fetch",
        tool="fetch_url",
        args_digest="def",
    )
    store.update_taint("s-deny-reset", integrity=Integrity.UNTRUSTED, provenance=prov)
    token = store.create_approval_token(
        "s-deny-reset",
        "ide:claude-code",
        "shell",
        "Bash",
        compute_args_digest({"cmd": "ls"}),
    )

    res_denied = runner.invoke(
        app,
        [
            "approve",
            token,
            "--reset-taint",
            "--db",
            str(db_path),
            "--log",
            str(log_path),
            "--policy",
            str(policy_path),
        ],
    )
    assert res_denied.exit_code == 1, res_denied.output
    assert "allow_reset_taint" in res_denied.output
    assert store.get_state("s-deny-reset").integrity == Integrity.UNTRUSTED
    assert not log_path.exists()

    res_allowed = runner.invoke(
        app,
        [
            "approve",
            token,
            "--db",
            str(db_path),
            "--log",
            str(log_path),
            "--policy",
            str(policy_path),
        ],
    )
    assert res_allowed.exit_code == 0, res_allowed.output
    assert store.get_state("s-deny-reset").integrity == Integrity.UNTRUSTED
    assert log_path.exists()
    assert "HITL-approve" in log_path.read_text(encoding="utf-8")
    res_verify = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
    assert res_verify.exit_code == 0, res_verify.output


def test_cli_session_reset_updates_state_and_writes_audit(tmp_path: Path):
    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    store = SessionStateStore(db_path)
    prov = ProvenanceRecord(
        timestamp=time.time(),
        profile="ide:claude-code",
        server_or_host="fetch",
        tool="fetch_url",
        args_digest="ghi",
    )
    store.update_taint("s-one", integrity=Integrity.UNTRUSTED, provenance=prov)
    store.update_taint("s-two", confidentiality=Confidentiality.SECRET, provenance=prov)

    res_one = runner.invoke(
        app,
        ["session", "reset", "--session", "s-one", "--db", str(db_path), "--log", str(log_path)],
    )
    assert res_one.exit_code == 0, res_one.output
    s_one = store.get_state("s-one")
    assert s_one.integrity == Integrity.TRUSTED
    assert s_one.confidentiality == Confidentiality.PUBLIC
    assert store.get_state("s-two").confidentiality == Confidentiality.SECRET
    assert log_path.exists()
    assert "session-reset" in log_path.read_text(encoding="utf-8")
    res_verify_one = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
    assert res_verify_one.exit_code == 0, res_verify_one.output

    res_all = runner.invoke(
        app,
        ["session", "reset", "--db", str(db_path), "--log", str(log_path)],
    )
    assert res_all.exit_code == 0, res_all.output
    s_two = store.get_state("s-two")
    assert s_two.integrity == Integrity.TRUSTED
    assert s_two.confidentiality == Confidentiality.PUBLIC
    res_verify_all = runner.invoke(app, ["audit", "verify", "--log", str(log_path)])
    assert res_verify_all.exit_code == 0, res_verify_all.output


def test_cli_version_flag():
    from taintseal import __version__

    for flag in ("--version", "-V"):
        res = runner.invoke(app, [flag])
        assert res.exit_code == 0, res.output
        assert res.output.strip() == f"taintseal {__version__}"


def test_cli_unwrap_requires_target_and_approve_rejects_missing_policy(tmp_path: Path):
    res_unwrap = runner.invoke(app, ["unwrap"])
    assert res_unwrap.exit_code == 1
    assert "--mcp" in res_unwrap.output and "--claude-code" in res_unwrap.output

    db_path = tmp_path / "state.db"
    log_path = tmp_path / "audit.jsonl"
    missing_policy = tmp_path / "missing.yaml"
    store = SessionStateStore(db_path)
    prov = ProvenanceRecord(
        timestamp=time.time(),
        profile="ide:claude-code",
        server_or_host="fetch",
        tool="fetch_url",
        args_digest="xyz",
    )
    store.update_taint("s-miss-pol", integrity=Integrity.UNTRUSTED, provenance=prov)
    token = store.create_approval_token(
        "s-miss-pol",
        "ide:claude-code",
        "shell",
        "Bash",
        compute_args_digest({"cmd": "ls"}),
    )

    res_missing = runner.invoke(
        app,
        [
            "approve",
            token,
            "--reset-taint",
            "--policy",
            str(missing_policy),
            "--db",
            str(db_path),
            "--log",
            str(log_path),
        ],
    )
    assert res_missing.exit_code == 1, res_missing.output
    assert "policy file not found" in res_missing.output
    assert store.get_state("s-miss-pol").integrity == Integrity.UNTRUSTED
    assert not log_path.exists()

    # Token must remain unapproved/unconsumed so a valid subsequent approval succeeds.
    res_ok = runner.invoke(
        app,
        ["approve", token, "--db", str(db_path), "--log", str(log_path)],
    )
    assert res_ok.exit_code == 0, res_ok.output
    assert log_path.exists()
