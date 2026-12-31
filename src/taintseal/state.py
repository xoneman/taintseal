"""Cross-process SQLite WAL session taint store and one-time HITL approval tokens."""

from __future__ import annotations

import hashlib
import json
import os
import random
import secrets
import sqlite3
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from taintseal.models import (
    ApprovalRecord,
    Confidentiality,
    FingerprintMeta,
    FingerprintRecord,
    Integrity,
    ProvenanceRecord,
    SessionState,
    ValueFingerprintSet,
)

T = TypeVar("T")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sessions (
    session_key TEXT PRIMARY KEY,
    integrity INTEGER NOT NULL,
    confidentiality INTEGER NOT NULL,
    provenance_json TEXT NOT NULL,
    active_pid INTEGER,
    updated_at REAL NOT NULL,
    salt TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS session_value_fingerprints (
    session_key TEXT NOT NULL,
    digest TEXT NOT NULL,
    kind TEXT NOT NULL,
    source_server TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    field_hint TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (session_key, digest)
);

CREATE INDEX IF NOT EXISTS idx_fp_session_kind
    ON session_value_fingerprints (session_key, kind);

CREATE TABLE IF NOT EXISTS approval_tokens (
    token_id TEXT PRIMARY KEY,
    session_key TEXT NOT NULL,
    profile TEXT NOT NULL,
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    reset_taint INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tokens_lookup
    ON approval_tokens (session_key, profile, server, tool, args_digest, status);
"""


def _is_pid_alive(pid: int | None) -> bool:
    """Return True if a positive PID currently exists."""
    if pid is None or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _ensure_private_permissions(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


class SessionStateStore:
    """Daemonless SQLite WAL store shared by MCP proxies, hooks, and SDK."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path if db_path is not None else Path.home() / ".taintseal" / "state.db"
        parent = self.db_path.parent
        created_parent = not parent.exists()
        parent.mkdir(parents=True, exist_ok=True)
        default_dir = (Path.home() / ".taintseal").resolve(strict=False)
        if created_parent or parent.resolve(strict=False) == default_dir:
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            if p.is_symlink():
                raise ValueError(f"Refusing to open symlinked state DB file: {p.name}")
            if p.exists():
                try:
                    st = os.lstat(p)
                except OSError as exc:
                    raise ValueError(f"Cannot inspect state DB file: {p.name}") from exc
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"State DB path is not a regular file: {p.name}")
        if not os.path.lexists(self.db_path):
            oflags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.db_path), oflags, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        self._lock = threading.Lock()
        self._conn = self._connect()
        self._run_tx(self._init_schema)
        self._chmod_db_files()

    def _chmod_db_files(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            if p.exists():
                _ensure_private_permissions(p)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        for attempt in range(12):
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                break
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < 11:
                    time.sleep(0.005 * (attempt + 1) + random.uniform(0.0, 0.01))  # noqa: S311  # non-cryptographic SQLite busy retry jitter
                    continue
                raise
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self, conn: sqlite3.Connection) -> None:
        for stmt in _SCHEMA_SQL.strip().split(";"):
            cleaned = stmt.strip()
            if cleaned:
                conn.execute(cleaned)
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(sessions)").fetchall()}
        if "salt" not in cols:
            conn.execute("ALTER TABLE sessions ADD COLUMN salt TEXT NOT NULL DEFAULT ''")

    def _run_tx(self, fn: Callable[[sqlite3.Connection], T], max_retries: int = 12) -> T:
        last_err: Exception | None = None
        with self._lock:
            for attempt in range(max_retries):
                try:
                    self._conn.execute("BEGIN IMMEDIATE")
                    result = fn(self._conn)
                    self._conn.execute("COMMIT")
                    return result
                except sqlite3.OperationalError as exc:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    msg = str(exc).lower()
                    if ("locked" in msg or "busy" in msg) and attempt < max_retries - 1:
                        last_err = exc
                        time.sleep(0.005 * (attempt + 1) + random.uniform(0.0, 0.01))  # noqa: S311  # non-cryptographic SQLite busy retry jitter
                        continue
                    raise
                except Exception:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
        if last_err is None:
            raise RuntimeError("SQLite transaction retry loop exited without an error.")
        raise last_err

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def derive_session_key(
        workspace_root: Path,
        explicit_id: str | None = None,
        ppid: int | None = None,
        init_seq: int = 0,
    ) -> str:
        if explicit_id:
            return explicit_id
        ws_hash = hashlib.sha256(str(workspace_root.resolve(strict=False)).encode("utf-8")).hexdigest()[:12]
        parent = ppid if ppid is not None else os.getppid()
        return f"ws-{ws_hash}-ppid-{parent}-seq-{init_seq}"

    @staticmethod
    def _row_to_state(row: sqlite3.Row) -> SessionState:
        prov_raw = json.loads(row["provenance_json"])
        return SessionState(
            session_key=row["session_key"],
            integrity=Integrity(row["integrity"]),
            confidentiality=Confidentiality(row["confidentiality"]),
            provenance=[ProvenanceRecord.model_validate(item) for item in prov_raw],
            active_pid=row["active_pid"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _row_to_approval(row: sqlite3.Row) -> ApprovalRecord:
        return ApprovalRecord(
            token_id=row["token_id"],
            session_key=row["session_key"],
            profile=row["profile"],
            server=row["server"],
            tool=row["tool"],
            args_digest=row["args_digest"],
            status=row["status"],
            reset_taint=bool(row["reset_taint"]),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
        )

    def get_state(self, session_key: str) -> SessionState:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sessions WHERE session_key = ?",
                (session_key,),
            ).fetchone()
        if row is None:
            return SessionState(session_key=session_key)
        return self._row_to_state(row)

    def list_sessions(self) -> list[SessionState]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM sessions ORDER BY updated_at DESC").fetchall()
        return [self._row_to_state(row) for row in rows]

    def update_taint(
        self,
        session_key: str,
        *,
        integrity: Integrity | None = None,
        confidentiality: Confidentiality | None = None,
        provenance: ProvenanceRecord,
        active_pid: int | None = None,
    ) -> SessionState:
        now = time.time()

        def _op(conn: sqlite3.Connection) -> SessionState:
            row = conn.execute(
                "SELECT * FROM sessions WHERE session_key = ?",
                (session_key,),
            ).fetchone()
            if row is None:
                cur_int = Integrity.TRUSTED
                cur_conf = Confidentiality.PUBLIC
                prov_list: list[dict] = []
                cur_pid = active_pid
            else:
                cur_int = Integrity(row["integrity"])
                cur_conf = Confidentiality(row["confidentiality"])
                prov_list = json.loads(row["provenance_json"])
                cur_pid = active_pid if active_pid is not None else row["active_pid"]

            new_int = Integrity.lower(cur_int, integrity) if integrity is not None else cur_int
            new_conf = (
                Confidentiality.raise_level(cur_conf, confidentiality)
                if confidentiality is not None
                else cur_conf
            )
            record = provenance.model_copy(
                update={
                    "integrity_after": new_int,
                    "confidentiality_after": new_conf,
                }
            )
            prov_list.append(record.model_dump(mode="json"))

            conn.execute(
                """
                INSERT INTO sessions (session_key, integrity, confidentiality, provenance_json, active_pid, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_key) DO UPDATE SET
                    integrity = excluded.integrity,
                    confidentiality = excluded.confidentiality,
                    provenance_json = excluded.provenance_json,
                    active_pid = excluded.active_pid,
                    updated_at = excluded.updated_at
                """,
                (session_key, int(new_int), int(new_conf), json.dumps(prov_list), cur_pid, now),
            )
            return SessionState(
                session_key=session_key,
                integrity=new_int,
                confidentiality=new_conf,
                provenance=[ProvenanceRecord.model_validate(item) for item in prov_list],
                active_pid=cur_pid,
                updated_at=now,
            )

        return self._run_tx(_op)

    def _ensure_session_salt_in_tx(self, conn: sqlite3.Connection, session_key: str) -> bytes:
        row = conn.execute(
            "SELECT salt FROM sessions WHERE session_key = ?",
            (session_key,),
        ).fetchone()
        if row is not None and row["salt"]:
            return bytes.fromhex(row["salt"])
        salt_hex = secrets.token_hex(16)
        if row is None:
            conn.execute(
                """
                INSERT INTO sessions (
                    session_key, integrity, confidentiality, provenance_json, active_pid, updated_at, salt
                ) VALUES (?, ?, ?, '[]', ?, ?, ?)
                """,
                (
                    session_key,
                    int(Integrity.TRUSTED),
                    int(Confidentiality.PUBLIC),
                    os.getpid(),
                    time.time(),
                    salt_hex,
                ),
            )
        else:
            conn.execute(
                "UPDATE sessions SET salt = ? WHERE session_key = ?",
                (salt_hex, session_key),
            )
        return bytes.fromhex(salt_hex)

    def get_or_create_session_salt(self, session_key: str) -> bytes:
        """Return the 16-byte per-session salt, lazily generating and persisting one if missing."""
        return self._run_tx(lambda conn: self._ensure_session_salt_in_tx(conn, session_key))

    def add_value_fingerprints(
        self,
        session_key: str,
        records: list[FingerprintRecord],
        *,
        max_per_session: int = 512,
    ) -> int:
        """Insert salted value fingerprints atomically and prune oldest rows past max_per_session."""
        if not records or max_per_session <= 0:
            return 0

        def _op(conn: sqlite3.Connection) -> int:
            self._ensure_session_salt_in_tx(conn, session_key)
            inserted = 0
            for rec in records:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO session_value_fingerprints (
                        session_key, digest, kind, source_server, source_tool, field_hint, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_key,
                        rec.digest,
                        rec.kind,
                        rec.source_server,
                        rec.source_tool,
                        rec.field_hint,
                        rec.created_at,
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
            conn.execute(
                """
                DELETE FROM session_value_fingerprints
                WHERE session_key = ? AND digest NOT IN (
                    SELECT digest FROM session_value_fingerprints
                    WHERE session_key = ?
                    ORDER BY created_at DESC, rowid DESC
                    LIMIT ?
                )
                """,
                (session_key, session_key, max_per_session),
            )
            return inserted

        return self._run_tx(_op)

    def get_value_fingerprints(self, session_key: str) -> ValueFingerprintSet:
        """Fetch session salt and all stored value fingerprints in a single indexed query."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT s.salt, f.digest, f.kind, f.source_server, f.source_tool, f.field_hint, f.created_at
                FROM sessions s
                LEFT JOIN session_value_fingerprints f ON f.session_key = s.session_key
                WHERE s.session_key = ?
                """,
                (session_key,),
            ).fetchall()
        if not rows:
            return ValueFingerprintSet(salt=b"", by_digest={}, has_chunks=False)
        salt = bytes.fromhex(rows[0]["salt"] or "")
        by_digest: dict[str, FingerprintMeta] = {}
        has_chunks = False
        for row in rows:
            digest = row["digest"]
            if digest is None:
                continue
            kind = row["kind"]
            if kind == "chunk":
                has_chunks = True
            by_digest[digest] = FingerprintMeta(
                kind=kind,
                source_server=row["source_server"],
                source_tool=row["source_tool"],
                field_hint=row["field_hint"],
                created_at=row["created_at"],
            )
        return ValueFingerprintSet(salt=salt, by_digest=by_digest, has_chunks=has_chunks)

    def reset_session(self, session_key: str, reason: str) -> SessionState:
        now = time.time()
        new_salt = secrets.token_hex(16)

        def _op(conn: sqlite3.Connection) -> SessionState:
            prov = ProvenanceRecord(
                timestamp=now,
                profile="system",
                server_or_host="taintseal",
                tool="reset_session",
                matched_condition=reason,
                args_digest="",
                integrity_after=Integrity.TRUSTED,
                confidentiality_after=Confidentiality.PUBLIC,
            )
            prov_json = json.dumps([prov.model_dump(mode="json")])
            conn.execute(
                "DELETE FROM session_value_fingerprints WHERE session_key = ?",
                (session_key,),
            )
            conn.execute(
                """
                INSERT INTO sessions (session_key, integrity, confidentiality, provenance_json, active_pid, updated_at, salt)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_key) DO UPDATE SET
                    integrity = excluded.integrity,
                    confidentiality = excluded.confidentiality,
                    provenance_json = excluded.provenance_json,
                    updated_at = excluded.updated_at,
                    salt = excluded.salt
                """,
                (
                    session_key,
                    int(Integrity.TRUSTED),
                    int(Confidentiality.PUBLIC),
                    prov_json,
                    os.getpid(),
                    now,
                    new_salt,
                ),
            )
            return SessionState(
                session_key=session_key,
                integrity=Integrity.TRUSTED,
                confidentiality=Confidentiality.PUBLIC,
                provenance=[prov],
                active_pid=os.getpid(),
                updated_at=now,
            )

        return self._run_tx(_op)

    def reset_integrity(self, session_key: str, reason: str) -> SessionState:
        """Reset Integrity to TRUSTED for an explicit new trusted human turn while preserving Confidentiality."""
        now = time.time()

        def _op(conn: sqlite3.Connection) -> SessionState:
            row = conn.execute(
                "SELECT * FROM sessions WHERE session_key = ?",
                (session_key,),
            ).fetchone()
            if row is None:
                cur_conf = Confidentiality.PUBLIC
                prov_list: list[dict] = []
                cur_pid = os.getpid()
            else:
                cur_conf = Confidentiality(row["confidentiality"])
                prov_list = json.loads(row["provenance_json"])
                cur_pid = row["active_pid"]

            prov = ProvenanceRecord(
                timestamp=now,
                profile="system",
                server_or_host="taintseal",
                tool="reset_integrity",
                matched_condition=reason,
                args_digest="",
                integrity_after=Integrity.TRUSTED,
                confidentiality_after=cur_conf,
            )
            prov_list.append(prov.model_dump(mode="json"))
            conn.execute(
                """
                INSERT INTO sessions (session_key, integrity, confidentiality, provenance_json, active_pid, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_key) DO UPDATE SET
                    integrity = excluded.integrity,
                    provenance_json = excluded.provenance_json,
                    updated_at = excluded.updated_at
                """,
                (session_key, int(Integrity.TRUSTED), int(cur_conf), json.dumps(prov_list), cur_pid, now),
            )
            return SessionState(
                session_key=session_key,
                integrity=Integrity.TRUSTED,
                confidentiality=cur_conf,
                provenance=[ProvenanceRecord.model_validate(item) for item in prov_list],
                active_pid=cur_pid,
                updated_at=now,
            )

        return self._run_tx(_op)

    def gc_dead_sessions(self, ttl_minutes: int, now_ts: float | None = None) -> int:
        """Delete only expired sessions whose active_pid is no longer alive (fail-closed)."""
        cutoff = (now_ts if now_ts is not None else time.time()) - (ttl_minutes * 60.0)

        def _op(conn: sqlite3.Connection) -> int:
            rows = conn.execute(
                "SELECT session_key, active_pid FROM sessions WHERE updated_at <= ?",
                (cutoff,),
            ).fetchall()
            to_delete = [r["session_key"] for r in rows if not _is_pid_alive(r["active_pid"])]
            for key in to_delete:
                conn.execute("DELETE FROM session_value_fingerprints WHERE session_key = ?", (key,))
                conn.execute("DELETE FROM sessions WHERE session_key = ?", (key,))
            return len(to_delete)

        return self._run_tx(_op)

    def create_approval_token(
        self,
        session_key: str,
        profile: str,
        server: str,
        tool: str,
        args_digest: str,
        ttl_seconds: int = 300,
    ) -> str:
        now = time.time()
        token_id = f"ts_{secrets.token_hex(4)}"

        def _op(conn: sqlite3.Connection) -> str:
            conn.execute(
                """
                INSERT INTO approval_tokens (
                    token_id, session_key, profile, server, tool, args_digest,
                    status, reset_taint, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?)
                """,
                (token_id, session_key, profile, server, tool, args_digest, now, now + ttl_seconds),
            )
            return token_id

        return self._run_tx(_op)

    def approve_token(self, token_id: str, reset_taint: bool = False) -> ApprovalRecord:
        now = time.time()

        def _op(conn: sqlite3.Connection) -> ApprovalRecord:
            row = conn.execute(
                "SELECT * FROM approval_tokens WHERE token_id = ?",
                (token_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Approval token not found: {token_id}")
            if row["status"] == "CONSUMED":
                raise ValueError(f"Approval token already consumed: {token_id}")
            if row["expires_at"] <= now:
                conn.execute("UPDATE approval_tokens SET status = 'EXPIRED' WHERE token_id = ?", (token_id,))
                raise ValueError(f"Approval token expired: {token_id}")
            conn.execute(
                "UPDATE approval_tokens SET status = 'APPROVED_ONCE', reset_taint = ? WHERE token_id = ?",
                (1 if reset_taint else 0, token_id),
            )
            updated = conn.execute(
                "SELECT * FROM approval_tokens WHERE token_id = ?",
                (token_id,),
            ).fetchone()
            return self._row_to_approval(updated)

        return self._run_tx(_op)

    def consume_approval_if_valid(
        self,
        session_key: str,
        profile: str,
        server: str,
        tool: str,
        args_digest: str,
        now_ts: float | None = None,
    ) -> ApprovalRecord | None:
        now = now_ts if now_ts is not None else time.time()

        def _op(conn: sqlite3.Connection) -> ApprovalRecord | None:
            row = conn.execute(
                """
                SELECT * FROM approval_tokens
                WHERE session_key = ? AND profile = ? AND server = ? AND tool = ? AND args_digest = ?
                  AND status = 'APPROVED_ONCE' AND expires_at > ?
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (session_key, profile, server, tool, args_digest, now),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE approval_tokens SET status = 'CONSUMED' WHERE token_id = ?",
                (row["token_id"],),
            )
            updated = conn.execute(
                "SELECT * FROM approval_tokens WHERE token_id = ?",
                (row["token_id"],),
            ).fetchone()
            return self._row_to_approval(updated)

        return self._run_tx(_op)
