"""YAML policy loader/serializer, dual-layer lockfile I/O, and canonical schema hashing."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml

from taintseal.models import Lockfile, PolicyConfig


def load_policy(path: Path) -> PolicyConfig:
    """Load and strictly validate an agent-policy.yaml file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        raw = {}
    return PolicyConfig.model_validate(raw)


def dump_policy_yaml(policy: PolicyConfig) -> str:
    """Serialize a PolicyConfig to stable, human-readable YAML."""
    data = policy.model_dump(mode="json", exclude_none=True, exclude_defaults=False)
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


def load_lockfile(path: Path) -> Lockfile:
    """Load and validate an agent-policy.lock.json file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return Lockfile.model_validate(data)


def save_lockfile(lock: Lockfile, path: Path) -> None:
    """Write a Lockfile deterministically as formatted JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = lock.model_dump(mode="json", exclude_none=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize any JSON-compatible value into canonical sorted bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_tool_schema_hash(tool_def: dict[str, Any]) -> str:
    """Compute SHA-256 hash of a tool's canonical name, description, and inputSchema."""
    pinned_view = {
        "name": tool_def.get("name", ""),
        "description": tool_def.get("description", ""),
        "inputSchema": tool_def.get("inputSchema", {}),
    }
    return hashlib.sha256(canonical_json_bytes(pinned_view)).hexdigest()
