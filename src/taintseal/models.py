"""Domain models for TaintSeal IFC lattice, policies, lockfiles, and runtime audit."""

from __future__ import annotations

from enum import IntEnum, StrEnum
from typing import Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator
from typing_extensions import Annotated

CapabilityTag = Literal[
    "source:untrusted",
    "source:semi_trusted",
    "read:internal",
    "read:confidential",
    "read:secret",
    "sink:privileged_write",
    "sink:external_egress",
    "sink:persistent_memory",
    "taint_neutral",
]

PolicyMode = Literal["audit_only", "enforce"]
HeadlessEscalation = Literal["deny", "allow"]
RuleAction = Literal["allow", "deny", "require_approval"]
FingerprintKind = Literal["raw", "chunk", "b64", "hex", "url", "rev"]


class Integrity(IntEnum):
    """Monotonically decreasing trust level of data inside a session."""

    UNTRUSTED = 0
    SEMI_TRUSTED = 1
    TRUSTED = 2

    @classmethod
    def lower(cls, a: "Integrity", b: "Integrity") -> "Integrity":
        return cls(min(int(a), int(b)))


class Confidentiality(IntEnum):
    """Monotonically increasing sensitivity level of data inside a session."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3

    @classmethod
    def raise_level(cls, a: "Confidentiality", b: "Confidentiality") -> "Confidentiality":
        return cls(max(int(a), int(b)))


class DecisionAction(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    WOULD_DENY = "WOULD_DENY"


class ArgConditionRule(BaseModel):
    """Argument-conditional capability rule for polymorphic tools."""

    model_config = ConfigDict(extra="forbid")

    arg: str | None = None
    path_globs: list[str] = Field(default_factory=list)
    url_host_globs: list[str] = Field(default_factory=list)
    not_internal_domains: bool = False
    sql_verbs: list[str] = Field(default_factory=list)
    shell_prefixes: list[str] = Field(default_factory=list)
    shell_patterns: list[str] = Field(default_factory=list)
    regex: str | None = None
    add_tags: list[CapabilityTag] = Field(default_factory=list)
    remove_tags: list[CapabilityTag] = Field(default_factory=list)
    allow_if_only_match: bool = False
    description: str = ""


def _coerce_integrity(val: Any) -> Any:
    if isinstance(val, str):
        upper = val.strip().upper()
        if upper in Integrity.__members__:
            return Integrity[upper]
    return val


def _coerce_confidentiality(val: Any) -> Any:
    if isinstance(val, str):
        upper = val.strip().upper()
        if upper in Confidentiality.__members__:
            return Confidentiality[upper]
    return val


IntegrityInput = Annotated[Integrity, BeforeValidator(_coerce_integrity)]
ConfidentialityInput = Annotated[Confidentiality, BeforeValidator(_coerce_confidentiality)]


class ToolPolicy(BaseModel):
    """Static and argument-conditional capabilities for a single tool."""

    model_config = ConfigDict(extra="forbid")

    tags: list[CapabilityTag] = Field(default_factory=list)
    when_args: list[ArgConditionRule] = Field(default_factory=list)
    allowed_destinations: list[str] = Field(default_factory=list)
    scoped_allowlist: list[ArgConditionRule] = Field(default_factory=list)
    taint_neutral: bool = False
    preset: str | None = None
    description: str = ""

    @field_validator("preset")
    @classmethod
    def _validate_preset(cls, v: str | None) -> str | None:
        if v is None:
            return None
        from taintseal.presets import get_builtin_presets

        if v not in get_builtin_presets():
            raise ValueError(f"Unknown preset '{v}'. Valid presets: {sorted(get_builtin_presets())}")
        return v


class ResourceRule(BaseModel):
    """Capability rule for MCP resources/read URIs."""

    model_config = ConfigDict(extra="forbid")

    uri_prefix: str
    tags: list[CapabilityTag] = Field(default_factory=list)


class PolicyRuleOverride(BaseModel):
    """Explicit policy rule override evaluated against session taint and tags."""

    model_config = ConfigDict(extra="forbid")

    id: str
    when_integrity_at_most: IntegrityInput | None = None
    when_confidentiality_at_least: ConfidentialityInput | None = None
    when_tool_tag: CapabilityTag | None = None
    tool_name: str | None = None
    action: RuleAction
    reason: str = ""


class DeclassificationConfig(BaseModel):
    """Explicit declassification / approval settings."""

    model_config = ConfigDict(extra="forbid")

    allow_approval_tokens: bool = True
    approval_ttl_seconds: int = 300
    allow_reset_taint: bool = True


class ValueTaintConfig(BaseModel):
    """Configuration for dynamic per-session salted value-level taint tracking."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    track_confidential: bool = True
    min_secret_len: int = 10
    min_confidential_len: int = 12
    max_result_bytes: int = 262144
    max_fingerprints_per_session: int = 512
    max_arg_scan_bytes: int = 65536
    max_window_probes: int = 1000


class DefaultsConfig(BaseModel):
    """Global policy defaults across all profiles."""

    model_config = ConfigDict(extra="forbid")

    mode: PolicyMode = "audit_only"
    headless_escalation: HeadlessEscalation = "deny"
    session_ttl_minutes: int = 120
    allow_unpinned: bool = False
    allow_sampling: bool = False
    internal_domains: list[str] = Field(default_factory=list)
    allowed_destinations: list[str] = Field(default_factory=list)
    unmapped_tool_action: RuleAction = "deny"
    declassification: DeclassificationConfig = Field(default_factory=DeclassificationConfig)
    value_taint: ValueTaintConfig = Field(default_factory=ValueTaintConfig)


class ProfilePolicy(BaseModel):
    """Isolated trust-domain policy profile (e.g., ide:claude-code, agent:support)."""

    model_config = ConfigDict(extra="forbid")

    description: str = ""
    servers: list[str] = Field(default_factory=list)
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)
    resources: list[ResourceRule] = Field(default_factory=list)
    prompts: dict[str, str] = Field(default_factory=dict)
    rules: list[PolicyRuleOverride] = Field(default_factory=list)
    allow_sampling: bool | None = None
    internal_domains: list[str] = Field(default_factory=list)
    allowed_destinations: list[str] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    """Top-level agent-policy.yaml schema."""

    model_config = ConfigDict(extra="forbid")

    version: str = "1"
    defaults: DefaultsConfig = Field(default_factory=DefaultsConfig)
    profiles: dict[str, ProfilePolicy] = Field(default_factory=dict)


class StaticPin(BaseModel):
    """Statically verifiable pin for CI (never launches untrusted MCP servers)."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["mcp_server", "python_tool", "ts_tool", "host_config"]
    ref: str
    pinned: bool = False
    sha256: str
    version: str | None = None
    sinks: list[str] = Field(default_factory=list)


class Lockfile(BaseModel):
    """Dual-layer agent-policy.lock.json separating static CI pins and live schema pins."""

    model_config = ConfigDict(extra="forbid")

    version: str = "1"
    static_pins: dict[str, StaticPin] = Field(default_factory=dict)
    runtime_schema_pins: dict[str, dict[str, str]] = Field(default_factory=dict)


class ProvenanceRecord(BaseModel):
    """Audit provenance record describing why session taint changed."""

    timestamp: float
    profile: str
    server_or_host: str
    tool: str
    matched_condition: str = "static"
    args_digest: str
    integrity_after: Integrity | None = None
    confidentiality_after: Confidentiality | None = None


class SessionState(BaseModel):
    """Current monotonic taint lattice state for a logical session."""

    session_key: str
    integrity: Integrity = Integrity.TRUSTED
    confidentiality: Confidentiality = Confidentiality.PUBLIC
    provenance: list[ProvenanceRecord] = Field(default_factory=list)
    active_pid: int | None = None
    updated_at: float = 0.0


class ApprovalRecord(BaseModel):
    """One-time, argument-bound HITL approval token stored in SQLite."""

    token_id: str
    session_key: str
    profile: str
    server: str
    tool: str
    args_digest: str
    status: Literal["PENDING", "APPROVED_ONCE", "CONSUMED", "EXPIRED"]
    reset_taint: bool = False
    created_at: float
    expires_at: float


class Decision(BaseModel):
    """Result of PolicyEngine evaluation for a tool/resource/prompt/sampling request."""

    action: DecisionAction
    reason: str
    matched_rule: str
    effective_tags: list[CapabilityTag] = Field(default_factory=list)
    approval_token: str | None = None
    provenance: list[ProvenanceRecord] = Field(default_factory=list)
    args_digest: str = ""


class FingerprintMeta(BaseModel):
    """Metadata attached to a salted value-taint digest (never stores plaintext secrets)."""

    kind: FingerprintKind
    source_server: str
    source_tool: str
    field_hint: str
    created_at: float


class FingerprintRecord(BaseModel):
    """Salted BLAKE2s value-taint fingerprint persisted in SQLite."""

    digest: str
    kind: FingerprintKind
    source_server: str
    source_tool: str
    field_hint: str
    created_at: float


class ValueFingerprintSet(BaseModel):
    """Loaded session salt and indexed value-taint fingerprints for hot-path matching."""

    salt: bytes
    by_digest: dict[str, FingerprintMeta]
    has_chunks: bool


class AuditEntry(BaseModel):
    """Single SHA-256 hash-chained record in audit.jsonl (never stores raw secret args)."""

    timestamp: float
    session_key: str
    profile: str
    server: str
    tool: str
    args_digest: str
    state_before: dict[str, str]
    state_after: dict[str, str]
    decision: DecisionAction
    matched_rule: str
    reason: str
    provenance: list[dict] = Field(default_factory=list)
    prev_hash: str = ""
    entry_hash: str = ""
