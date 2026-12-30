"""SHA-256 hash-chained audit.jsonl logger and tamper verifier."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from taintseal.models import AuditEntry
from taintseal.policy import canonical_json_bytes

GENESIS_HASH = "0" * 64


def compute_args_digest(arguments: dict[str, Any] | None) -> str:
    """Return canonical SHA-256 digest of tool arguments without persisting raw values."""
    payload = arguments if arguments is not None else {}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _compute_entry_hash(entry_dict: dict[str, Any]) -> str:
    unsigned = {k: v for k, v in entry_dict.items() if k != "entry_hash"}
    return hashlib.sha256(canonical_json_bytes(unsigned)).hexdigest()


class AuditLogger:
    """Append-only, file-locked, SHA-256 hash-chained JSONL audit logger."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path if log_path is not None else Path.home() / ".taintseal" / "audit.jsonl"
        parent = self.log_path.parent
        created_parent = not parent.exists()
        parent.mkdir(parents=True, exist_ok=True)
        default_dir = (Path.home() / ".taintseal").resolve(strict=False)
        if created_parent or parent.resolve(strict=False) == default_dir:
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass

    @staticmethod
    def _read_last_hash(fh: Any) -> str:
        """Read only the tail of audit.jsonl for O(1) hash chaining."""
        fh.seek(0, os.SEEK_END)
        file_size = fh.tell()
        if file_size == 0:
            return GENESIS_HASH
        chunk_size = 4096
        pos = file_size
        buf = b""
        while pos > 0:
            read_len = min(chunk_size, pos)
            pos -= read_len
            fh.seek(pos)
            buf = fh.read(read_len) + buf
            lines = [ln for ln in buf.splitlines() if ln.strip()]
            if len(lines) >= 2 or (pos == 0 and lines):
                last_line = lines[-1].decode("utf-8", errors="replace").strip()
                try:
                    parsed = json.loads(last_line)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        "Corrupt JSON line in audit log; refusing to reset hash chain."
                    ) from exc
                if not isinstance(parsed, dict) or not isinstance(parsed.get("entry_hash"), str) or not parsed["entry_hash"]:
                    raise ValueError(
                        "Corrupt JSON line in audit log; missing valid entry_hash."
                    )
                return parsed["entry_hash"]
        return GENESIS_HASH

    def append(self, entry: AuditEntry) -> AuditEntry:
        oflags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(self.log_path), oflags, 0o600)
        except OSError as exc:
            raise ValueError(f"Refusing to open audit log '{self.log_path.name}' (symlink or unwritable).") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Audit log path '{self.log_path.name}' must be a regular file.")
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        except Exception:
            os.close(fd)
            raise
        with os.fdopen(fd, "a+b") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                prev_hash = self._read_last_hash(fh)
                data = entry.model_dump(mode="json")
                data["prev_hash"] = prev_hash
                data["entry_hash"] = _compute_entry_hash(data)
                fh.seek(0, os.SEEK_END)
                line = (json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
                fh.write(line)
                fh.flush()
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        return AuditEntry.model_validate(data)


def verify_audit_log(log_path: Path) -> tuple[bool, str | None]:
    """Verify hash-chain integrity of an audit.jsonl file."""
    if not log_path.exists():
        return True, None
    expected_prev = GENESIS_HASH
    with open(log_path, "r", encoding="utf-8") as fh:
        for idx, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                data = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return False, f"Line {idx}: invalid JSON ({exc})"
            if not isinstance(data, dict):
                return False, f"Line {idx}: expected JSON object"
            if data.get("prev_hash") != expected_prev:
                return False, f"Line {idx}: prev_hash mismatch"
            actual_hash = data.get("entry_hash")
            computed = _compute_entry_hash(data)
            if actual_hash != computed:
                return False, f"Line {idx}: entry_hash mismatch"
            expected_prev = computed
    return True, None
