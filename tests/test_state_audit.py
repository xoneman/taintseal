import os
import subprocess
import sys
import time
from pathlib import Path

from taintseal.audit import AuditLogger, compute_args_digest, verify_audit_log
from taintseal.models import (
    AuditEntry,
    Confidentiality,
    DecisionAction,
    Integrity,
    ProvenanceRecord,
)
from taintseal.state import SessionStateStore


def _make_prov(tool: str, args_digest: str = "abc") -> ProvenanceRecord:
    return ProvenanceRecord(
        timestamp=time.time(),
        profile="ide:claude-code",
        server_or_host="fetch",
        tool=tool,
        matched_condition="static",
        args_digest=args_digest,
    )


def test_db_permissions_and_monotonic_taint_updates(tmp_path: Path):
    db_path = tmp_path / "state.db"
    store = SessionStateStore(db_path)
    assert db_path.stat().st_mode & 0o777 == 0o600
    s1 = store.update_taint(
        "sess1",
        integrity=Integrity.UNTRUSTED,
        provenance=_make_prov("fetch_url"),
        active_pid=os.getpid(),
    )
    assert s1.integrity == Integrity.UNTRUSTED
    assert s1.confidentiality == Confidentiality.PUBLIC
    s2 = store.update_taint(
        "sess1",
        integrity=Integrity.TRUSTED,
        confidentiality=Confidentiality.SECRET,
        provenance=_make_prov("read_file"),
        active_pid=os.getpid(),
    )
    assert s2.integrity == Integrity.UNTRUSTED  # monotonic; cannot silently upgrade
    assert s2.confidentiality == Confidentiality.SECRET
    assert len(s2.provenance) == 2

    s3 = store.reset_integrity("sess1", reason="new trusted human turn")
    assert s3.integrity == Integrity.TRUSTED
    assert s3.confidentiality == Confidentiality.SECRET  # preserved across turn reset

    s4 = store.reset_session("sess1", reason="manual reset")
    assert s4.integrity == Integrity.TRUSTED
    assert s4.confidentiality == Confidentiality.PUBLIC


def test_gc_never_expires_taint_on_active_session(tmp_path: Path):
    store = SessionStateStore(tmp_path / "state.db")
    store.update_taint("alive", integrity=Integrity.UNTRUSTED, provenance=_make_prov("a"), active_pid=os.getpid())
    store.update_taint("dead", integrity=Integrity.UNTRUSTED, provenance=_make_prov("b"), active_pid=999999)
    store.update_taint("zero_pid", integrity=Integrity.UNTRUSTED, provenance=_make_prov("c"), active_pid=0)
    removed = store.gc_dead_sessions(ttl_minutes=0, now_ts=time.time() + 3600)
    assert removed == 2
    assert store.get_state("alive").integrity == Integrity.UNTRUSTED


def test_concurrent_multiprocess_taint_updates_no_lock_errors_or_lost_taint(tmp_path: Path):
    db_path = tmp_path / "state.db"
    SessionStateStore(db_path)  # initialize schema once
    worker_code = """
import os, sys, time
from pathlib import Path
from taintseal.models import Confidentiality, Integrity, ProvenanceRecord
from taintseal.state import SessionStateStore

db = Path(sys.argv[1])
wid = sys.argv[2]
store = SessionStateStore(db)
for i in range(20):
    prov = ProvenanceRecord(
        timestamp=time.time(),
        profile="ide:claude-code",
        server_or_host=f"w{wid}",
        tool=f"t{i}",
        args_digest=f"{wid}-{i}",
    )
    store.update_taint(
        "shared-sess",
        integrity=Integrity.UNTRUSTED if i == 0 else None,
        confidentiality=Confidentiality.SECRET if (wid == "0" and i == 19) else None,
        provenance=prov,
        active_pid=os.getpid(),
    )
"""
    procs = [
        subprocess.Popen([sys.executable, "-c", worker_code, str(db_path), str(w)], stderr=subprocess.PIPE)
        for w in range(4)
    ]
    for p in procs:
        _, err = p.communicate(timeout=30)
        assert p.returncode == 0, err.decode("utf-8", errors="replace")

    final_state = SessionStateStore(db_path).get_state("shared-sess")
    assert len(final_state.provenance) == 80
    assert final_state.integrity == Integrity.UNTRUSTED
    assert final_state.confidentiality == Confidentiality.SECRET


def test_approval_token_rejects_arg_swap_replay_and_expiry(tmp_path: Path):
    store = SessionStateStore(tmp_path / "state.db")
    d_ok = compute_args_digest({"cmd": "pytest"})
    d_evil = compute_args_digest({"cmd": "rm -rf /"})
    tok = store.create_approval_token("s1", "ide:claude-code", "native", "Bash", d_ok, ttl_seconds=60)
    assert tok.startswith("ts_")
    assert store.consume_approval_if_valid("s1", "ide:claude-code", "native", "Bash", d_ok) is None
    approved = store.approve_token(tok)
    assert approved.status == "APPROVED_ONCE"
    # Argument swap blocked
    assert store.consume_approval_if_valid("s1", "ide:claude-code", "native", "Bash", d_evil) is None
    # Exact match allowed once
    consumed = store.consume_approval_if_valid("s1", "ide:claude-code", "native", "Bash", d_ok)
    assert consumed is not None
    assert consumed.status == "CONSUMED"
    # Replay blocked
    assert store.consume_approval_if_valid("s1", "ide:claude-code", "native", "Bash", d_ok) is None
    # Expiry blocked
    tok_exp = store.create_approval_token("s1", "ide:claude-code", "native", "Bash", d_ok, ttl_seconds=1)
    store.approve_token(tok_exp)
    assert (
        store.consume_approval_if_valid(
            "s1",
            "ide:claude-code",
            "native",
            "Bash",
            d_ok,
            now_ts=time.time() + 10,
        )
        is None
    )


def test_audit_log_hash_chain_detects_tampering(tmp_path: Path):
    log_path = tmp_path / "audit.jsonl"
    log = AuditLogger(log_path)
    e1 = AuditEntry(
        timestamp=1000.0,
        session_key="s1",
        profile="ide:claude-code",
        server="fetch",
        tool="fetch_url",
        args_digest=compute_args_digest({"url": "https://example.com", "secret_token": "shhh"}),
        state_before={"integrity": "TRUSTED", "confidentiality": "PUBLIC"},
        state_after={"integrity": "UNTRUSTED", "confidentiality": "PUBLIC"},
        decision=DecisionAction.ALLOW,
        matched_rule="default",
        reason="ok",
    )
    e2 = e1.model_copy(update={"timestamp": 1001.0, "tool": "run_shell", "decision": DecisionAction.DENY})
    r1 = log.append(e1)
    r2 = log.append(e2)
    assert r2.prev_hash == r1.entry_hash
    assert "shhh" not in log_path.read_text(encoding="utf-8")
    assert verify_audit_log(log_path) == (True, None)

    lines = log_path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace('"ok"', '"no"')
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, err = verify_audit_log(log_path)
    assert ok is False
    assert err is not None
