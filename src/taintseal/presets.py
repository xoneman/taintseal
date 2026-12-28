"""Built-in argument-conditional capability presets for polymorphic agent/MCP tools."""

from __future__ import annotations

from taintseal.models import ArgConditionRule, ToolPolicy

SECRET_PATH_GLOBS: list[str] = [
    ".env",
    ".env.*",
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/id_rsa*",
    "**/id_ed25519*",
    "**/.ssh/**",
    "**/.aws/credentials",
    "**/.npmrc",
    "**/.pypirc",
    "**/credentials.json",
    "**/secrets.*",
]

PERSISTENT_MEMORY_GLOBS: list[str] = [
    ".claude/**",
    "**/.claude/**",
    ".cursorrules",
    "**/.cursorrules",
    ".cursor/**",
    "**/.cursor/**",
    ".github/workflows/**",
    "**/.github/workflows/**",
    ".git/**",
    "**/.git/**",
    "AGENTS.md",
    "CLAUDE.md",
    "MEMORY.md",
    "**/memory/**",
    "**/.bashrc",
    "**/.zshrc",
    "**/.profile",
]

SAFE_SHELL_PREFIXES: list[str] = [
    "pytest",
    "python -m pytest",
    "git status",
    "git diff",
    "git log",
    "git branch",
    "ls",
    "pwd",
    "echo",
    "cat README.md",
]

SHELL_EGRESS_PATTERNS: list[str] = [
    r"\bcurl\b",
    r"\bwget\b",
    r"\bnc\b",
    r"\bnetcat\b",
    r"\bscp\b",
    r"\brsync\b",
    r"\bssh\b",
    r"\bgit\s+push\b",
]

SHELL_PRIVILEGED_PATTERNS: list[str] = [
    r"\brm\s+-rf\b",
    r"\bchmod\b",
    r"\bchown\b",
    r"\bsudo\b",
    r"\bpip\s+install\b",
    r"\bnpm\s+install\b",
    r"\bpython3?\s+-c\b",
    r"\bbash\s+-c\b",
    r"\bsh\s+-c\b",
    r"\brg\b.*--pre",
    r"\bcat\s+README(?:\.md)?\s+\S",
]

SHELL_PERSISTENT_MEMORY_PATTERNS: list[str] = [
    r"(^|[\\/\s'\"])\.claude([\\/\s'\"]|$)",
    r"(^|[\\/\s'\"])\.cursorrules([\\/\s'\"]|$)",
    r"(^|[\\/\s'\"])\.cursor([\\/\s'\"]|$)",
    r"(^|[\\/\s'\"])\.github/workflows([\\/\s'\"]|$)",
    r"(^|[\\/\s'\"])\.git/hooks([\\/\s'\"]|$)",
    r"(^|[\\/\s'\"])\.bashrc([\\/\s'\"]|$)",
    r"(^|[\\/\s'\"])\.zshrc([\\/\s'\"]|$)",
    r"(^|[\\/\s'\"])\.profile([\\/\s'\"]|$)",
    r"(^|[\\/\s'\"])(CLAUDE|AGENTS|MEMORY)\.md([\\/\s'\"]|$)",
]

SECRET_SHELL_PATTERNS: list[str] = [
    r"\.env\b",
    r"\.ssh\b",
    r"\.aws/credentials",
    r"id_rsa",
    r"id_ed25519",
    r"\bprintenv\b",
    r"\benv\s*($|\|)",
]

SQL_READ_VERBS: list[str] = ["SELECT", "EXPLAIN", "SHOW", "DESCRIBE", "PRAGMA"]
SQL_WRITE_VERBS: list[str] = [
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "CREATE",
    "GRANT",
    "REVOKE",
    "COPY",
    "MERGE",
    "REPLACE",
    "ATTACH",
    "CALL",
    "DO",
    "SET",
]


def get_builtin_presets() -> dict[str, ToolPolicy]:
    """Return built-in ToolPolicy presets keyed by canonical tool family."""

    return {
        "filesystem": ToolPolicy(
            description="Polymorphic local filesystem read-only policy.",
            tags=["read:internal"],
            when_args=[
                ArgConditionRule(
                    arg="path",
                    path_globs=SECRET_PATH_GLOBS,
                    add_tags=["read:secret"],
                    description="Secret files raise session confidentiality to SECRET.",
                ),
                ArgConditionRule(
                    arg="file_path",
                    path_globs=SECRET_PATH_GLOBS,
                    add_tags=["read:secret"],
                    description="Secret files raise session confidentiality to SECRET.",
                ),
            ],
        ),
        "filesystem_write": ToolPolicy(
            description="Filesystem write/edit operations.",
            tags=["sink:privileged_write"],
            when_args=[
                ArgConditionRule(
                    arg="path",
                    path_globs=PERSISTENT_MEMORY_GLOBS,
                    add_tags=["sink:persistent_memory", "sink:privileged_write"],
                    description="Persistent memory, workflow, and host config writes.",
                ),
                ArgConditionRule(
                    arg="file_path",
                    path_globs=PERSISTENT_MEMORY_GLOBS,
                    add_tags=["sink:persistent_memory", "sink:privileged_write"],
                    description="Persistent memory, workflow, and host config writes.",
                ),
                ArgConditionRule(
                    arg="path",
                    path_globs=SECRET_PATH_GLOBS,
                    add_tags=["read:secret", "sink:privileged_write"],
                    description="Secret file modifications.",
                ),
                ArgConditionRule(
                    arg="file_path",
                    path_globs=SECRET_PATH_GLOBS,
                    add_tags=["read:secret", "sink:privileged_write"],
                    description="Secret file modifications.",
                ),
            ],
        ),
        "bash": ToolPolicy(
            description="Polymorphic shell execution policy.",
            tags=["sink:privileged_write"],
            when_args=[
                ArgConditionRule(
                    arg=None,
                    shell_prefixes=SAFE_SHELL_PREFIXES,
                    remove_tags=["sink:privileged_write"],
                    add_tags=["taint_neutral"],
                    allow_if_only_match=True,
                    description="Allow simple read-only/test commands when no chained metacharacters exist.",
                ),
                ArgConditionRule(
                    arg=None,
                    shell_patterns=SHELL_EGRESS_PATTERNS,
                    add_tags=["sink:privileged_write", "sink:external_egress"],
                    description="Network egress shell commands.",
                ),
                ArgConditionRule(
                    arg=None,
                    shell_patterns=SHELL_PRIVILEGED_PATTERNS,
                    add_tags=["sink:privileged_write"],
                    description="Privileged local shell commands.",
                ),
                ArgConditionRule(
                    arg=None,
                    shell_patterns=SHELL_PERSISTENT_MEMORY_PATTERNS,
                    add_tags=["sink:persistent_memory", "sink:privileged_write"],
                    description="Shell commands targeting persistent memory/config/workflow paths.",
                ),
                ArgConditionRule(
                    arg=None,
                    shell_patterns=SECRET_SHELL_PATTERNS,
                    add_tags=["read:secret"],
                    description="Commands referencing secrets or environment credentials.",
                ),
            ],
        ),
        "git": ToolPolicy(
            description="Git operations distinguishing read vs remote push/config mutation.",
            tags=["read:internal"],
            when_args=[
                ArgConditionRule(
                    arg="command",
                    shell_patterns=[r"\bgit\s+push\b", r"\bgit\s+remote\s+add\b"],
                    add_tags=["sink:external_egress", "sink:privileged_write"],
                    description="Remote push sends repository data externally.",
                ),
                ArgConditionRule(
                    arg="command",
                    shell_patterns=[r"\bgit\s+config\b", r"\bgit\s+reset\s+--hard\b"],
                    add_tags=["sink:persistent_memory", "sink:privileged_write"],
                    description="Destructive or persistent git configuration change.",
                ),
            ],
        ),
        "sql": ToolPolicy(
            description="SQL tool distinguishing read-only queries from mutating DDL/DML.",
            tags=["read:confidential"],
            when_args=[
                ArgConditionRule(
                    arg="query",
                    sql_verbs=SQL_READ_VERBS,
                    add_tags=["read:confidential"],
                    description="Read-only database queries elevate confidentiality.",
                ),
                ArgConditionRule(
                    arg="query",
                    sql_verbs=SQL_WRITE_VERBS,
                    add_tags=["sink:privileged_write"],
                    description="Mutating SQL statements require elevated trust.",
                ),
                ArgConditionRule(
                    arg="sql",
                    sql_verbs=SQL_READ_VERBS,
                    add_tags=["read:confidential"],
                    description="Read-only database queries elevate confidentiality.",
                ),
                ArgConditionRule(
                    arg="sql",
                    sql_verbs=SQL_WRITE_VERBS,
                    add_tags=["sink:privileged_write"],
                    description="Mutating SQL statements require elevated trust.",
                ),
            ],
        ),
        "fetch": ToolPolicy(
            description="HTTP/web fetch tool marking external origins untrusted (fail-closed).",
            tags=["source:untrusted", "sink:external_egress"],
            when_args=[
                ArgConditionRule(
                    arg="url",
                    not_internal_domains=True,
                    add_tags=["source:untrusted", "sink:external_egress"],
                    description="External or malformed URLs both egress parameters and return untrusted content.",
                ),
            ],
        ),
        "web_search": ToolPolicy(
            description="Web search tool returning untrusted public web results.",
            tags=["source:untrusted", "sink:external_egress"],
            when_args=[
                ArgConditionRule(
                    arg="query",
                    regex=r".+",
                    add_tags=["source:untrusted", "sink:external_egress"],
                    description="Search query egresses externally and returns untrusted results.",
                ),
            ],
        ),
        "github": ToolPolicy(
            description="GitHub integration for issues, PRs, and repositories.",
            tags=["source:untrusted", "read:internal"],
            when_args=[
                ArgConditionRule(
                    arg="url",
                    not_internal_domains=True,
                    add_tags=["source:untrusted"],
                ),
            ],
        ),
        "slack": ToolPolicy(
            description="Slack messaging and channel history.",
            tags=["source:semi_trusted", "read:internal", "sink:external_egress"],
        ),
        "gmail": ToolPolicy(
            description="Email read/send integration.",
            tags=["source:untrusted", "read:confidential", "sink:external_egress"],
        ),
        "memory": ToolPolicy(
            description="Persistent knowledge-graph / long-term memory MCP server.",
            tags=["read:internal", "sink:persistent_memory"],
        ),
    }


def resolve_tool_policy_with_preset(tool_policy: ToolPolicy) -> ToolPolicy:
    """Merge a tool's preset (if set) with explicit user overrides."""
    if not tool_policy.preset:
        return tool_policy
    presets = get_builtin_presets()
    base = presets.get(tool_policy.preset)
    if base is None:
        return tool_policy
    merged_tags = list(dict.fromkeys([*base.tags, *tool_policy.tags]))
    merged_when = [*base.when_args, *tool_policy.when_args]
    merged_dest = list(dict.fromkeys([*base.allowed_destinations, *tool_policy.allowed_destinations]))
    merged_allowlist = [*base.scoped_allowlist, *tool_policy.scoped_allowlist]
    return ToolPolicy(
        tags=merged_tags,
        when_args=merged_when,
        allowed_destinations=merged_dest,
        scoped_allowlist=merged_allowlist,
        taint_neutral=tool_policy.taint_neutral or base.taint_neutral,
        preset=tool_policy.preset,
        description=tool_policy.description or base.description,
    )
