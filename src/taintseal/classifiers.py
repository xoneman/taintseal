"""Deterministic argument-conditional classifiers for polymorphic AI agent/MCP tools."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from taintseal.models import ArgConditionRule, CapabilityTag, ToolPolicy
from taintseal.parsers import (
    ShellAnalysis,
    SqlAnalysis,
    analyze_shell_command,
    analyze_sql,
)
from taintseal.presets import (
    PERSISTENT_MEMORY_GLOBS,
    SECRET_PATH_GLOBS,
    get_builtin_presets,
    resolve_tool_policy_with_preset,
)

_MAX_ARG_DEPTH = 16
_MAX_ARG_LEAVES = 1000
_URL_SCHEME_START_RE = re.compile(r"(?i)(?:https?|wss?|ftp)://")
_URL_END_RE = re.compile(r"[\s'\"<>()\[\]`]")
_LEXICAL_PRESET_NAMES = ("bash", "git", "sql")
_BUILTIN_LEXICAL_SIGNATURES: dict[str, tuple[list[CapabilityTag], list[ArgConditionRule]]] | None = None

_SECRET_VALUE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("openai_or_api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")),
]


@dataclass
class EffectiveToolCall:
    """Resolved capabilities and diagnostic metadata for a concrete tool invocation."""

    tags: set[CapabilityTag] = field(default_factory=set)
    matched_conditions: list[str] = field(default_factory=list)
    secret_hits: list[str] = field(default_factory=list)
    extracted_hosts: list[str] = field(default_factory=list)
    destination_allowed: bool = False
    allowlisted: bool = False


def canonicalize_path(raw_path: str, workspace_root: Path) -> Path:
    """Resolve traversal segments and symlinks safely without requiring file existence."""
    expanded = Path(raw_path).expanduser()
    if not expanded.is_absolute():
        expanded = workspace_root / expanded
    return expanded.resolve(strict=False)


def match_path_globs(raw_path: str, globs: list[str], workspace_root: Path) -> bool:
    if not globs:
        return False
    resolved = canonicalize_path(raw_path, workspace_root)
    ws_resolved = workspace_root.resolve(strict=False)
    candidates = {resolved.as_posix(), resolved.name}
    try:
        candidates.add(resolved.relative_to(ws_resolved).as_posix())
    except ValueError:
        pass

    for pattern in globs:
        pat = pattern.replace("\\", "/").lower()
        for cand in candidates:
            clow = cand.lower()
            if fnmatch.fnmatch(clow, pat):
                return True
            if pat.startswith("**/") and fnmatch.fnmatch(clow, pat[3:]):
                return True
            if pat.endswith("/**") and (clow == pat[:-3] or clow.startswith(pat[:-2])):
                return True
    return False


def extract_url_host(raw_url: str) -> str | None:
    """Extract normalized lowercase hostname from a URL, resisting userinfo/backslash/case tricks."""
    stripped = raw_url.strip()
    if any(ord(ch) < 0x20 for ch in stripped):
        return None
    # Reject backslash confusion (e.g. https://evil.com\@trusted.corp/) where RFC3986 and WHATWG diverge.
    if "\\" in stripped.split("?", 1)[0].split("#", 1)[0]:
        return None
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        return None
    if parsed.scheme.lower() not in {"http", "https", "ws", "wss", "ftp"}:
        return None
    host = parsed.hostname
    return host.lower().rstrip(".") if host else None


def host_matches_patterns(host: str, patterns: list[str]) -> bool:
    norm_host = host.lower().rstrip(".")
    for pat in patterns:
        norm_pat = pat.lower().rstrip(".")
        if norm_pat.startswith("*."):
            suffix = norm_pat[1:]  # ".example.com"
            if norm_host.endswith(suffix) or norm_host == norm_pat[2:]:
                return True
        elif fnmatch.fnmatch(norm_host, norm_pat):
            return True
    return False


def extract_sql_verbs(sql_text: str) -> list[str]:
    """Return SQL keyword tokens extracted by the single-pass lexical state machine."""
    return analyze_sql(sql_text).verbs


def detect_secret_patterns(arguments: dict[str, Any]) -> list[str]:
    """Scan bounded recursive string argument values for high-confidence secret patterns."""
    hits: set[str] = set()
    for val in _iter_arg_strings(arguments, None):
        for label, regex in _SECRET_VALUE_PATTERNS:
            if regex.search(val):
                hits.add(label)
    return sorted(hits)


def _iter_arg_strings(
    arguments: dict[str, Any],
    arg_name: str | None,
    *,
    max_depth: int = _MAX_ARG_DEPTH,
    max_leaves: int = _MAX_ARG_LEAVES,
) -> list[str]:
    """Collect string leaves with bounded depth and leaf budget.

    When arg_name is None, traverse the entire argument tree.
    When arg_name is provided, match dict keys equal to arg_name at any depth
    and collect all string leaves only beneath those matched values.
    """
    out: list[str] = []

    def _collect_all(val: Any, depth: int) -> None:
        if len(out) >= max_leaves or depth > max_depth:
            return
        if isinstance(val, str):
            out.append(val)
        elif isinstance(val, dict):
            if depth == max_depth:
                return
            # Visit direct string values first so a huge sibling padding list cannot starve keys like 'command'/'url'.
            nested: list[Any] = []
            for inner in val.values():
                if isinstance(inner, str):
                    out.append(inner)
                    if len(out) >= max_leaves:
                        return
                elif isinstance(inner, (dict, list, tuple)):
                    nested.append(inner)
            for inner in nested:
                _collect_all(inner, depth + 1)
                if len(out) >= max_leaves:
                    return
        elif isinstance(val, (list, tuple)):
            if depth == max_depth:
                return
            for inner in val:
                _collect_all(inner, depth + 1)
                if len(out) >= max_leaves:
                    return

    def _find_key(val: Any, depth: int) -> None:
        if len(out) >= max_leaves or depth > max_depth:
            return
        if isinstance(val, dict):
            if depth == max_depth:
                return
            for k, inner in val.items():
                if k == arg_name:
                    _collect_all(inner, depth + 1)
                else:
                    _find_key(inner, depth + 1)
                if len(out) >= max_leaves:
                    return
        elif isinstance(val, (list, tuple)):
            if depth == max_depth:
                return
            for inner in val:
                _find_key(inner, depth + 1)
                if len(out) >= max_leaves:
                    return

    if arg_name is None:
        _collect_all(arguments, 0)
    else:
        _find_key(arguments, 0)
    return out


def _collect_url_hosts_recursive(arguments: dict[str, Any]) -> tuple[list[str], bool]:
    """Extract URL hosts across nested string leaves, including embedded markdown/text links."""
    hosts: list[str] = []
    strings = _iter_arg_strings(arguments, None)
    saw_malformed = len(strings) >= _MAX_ARG_LEAVES
    for text in strings:
        whole_host = extract_url_host(text)
        if whole_host and whole_host not in hosts:
            hosts.append(whole_host)
        starts = [m.start() for m in _URL_SCHEME_START_RE.finditer(text)]
        for idx, start in enumerate(starts):
            end = starts[idx + 1] if idx + 1 < len(starts) else len(text)
            raw_cand = text[start:end]
            stop = _URL_END_RE.search(raw_cand)
            if stop is not None:
                raw_cand = raw_cand[: stop.start()]
            cleaned = raw_cand.rstrip("`.,;:!)]")
            host = extract_url_host(cleaned)
            if host:
                if host not in hosts:
                    hosts.append(host)
            else:
                saw_malformed = True
    return hosts, saw_malformed


def _resolve_lexical_preset(resolved: ToolPolicy) -> str | None:
    """Identify built-in lexical presets (bash/git/sql) without matching custom YAML rules."""
    if resolved.preset in _LEXICAL_PRESET_NAMES:
        return resolved.preset
    if resolved.preset is not None or not resolved.when_args:
        return None
    global _BUILTIN_LEXICAL_SIGNATURES
    if _BUILTIN_LEXICAL_SIGNATURES is None:
        presets = get_builtin_presets()
        _BUILTIN_LEXICAL_SIGNATURES = {
            name: (presets[name].tags, presets[name].when_args)
            for name in _LEXICAL_PRESET_NAMES
        }
    for name, (base_tags, base_when) in _BUILTIN_LEXICAL_SIGNATURES.items():
        if resolved.tags == base_tags and resolved.when_args == base_when:
            return name
    return None


def _cached_shell(
    text: str,
    workspace_root: Path,
    cache: dict[str, ShellAnalysis],
) -> ShellAnalysis:
    cached = cache.get(text)
    if cached is None:
        cached = analyze_shell_command(
            text,
            secret_globs=SECRET_PATH_GLOBS,
            persistent_globs=PERSISTENT_MEMORY_GLOBS,
            workspace_root=workspace_root,
        )
        cache[text] = cached
    return cached


def _cached_sql(text: str, cache: dict[str, SqlAnalysis]) -> SqlAnalysis:
    cached = cache.get(text)
    if cached is None:
        cached = analyze_sql(text)
        cache[text] = cached
    return cached


def _rule_matches(
    rule: ArgConditionRule,
    arguments: dict[str, Any],
    workspace_root: Path,
    internal_domains: list[str],
    *,
    shell_cache: dict[str, ShellAnalysis] | None = None,
    sql_cache: dict[str, SqlAnalysis] | None = None,
) -> tuple[bool, list[str]]:
    values = _iter_arg_strings(arguments, rule.arg)
    if not values:
        return False, []
    s_cache = shell_cache if shell_cache is not None else {}
    q_cache = sql_cache if sql_cache is not None else {}

    found_hosts: list[str] = []
    matched = False

    for text in values:
        if rule.path_globs and match_path_globs(text, rule.path_globs, workspace_root):
            matched = True
        if rule.url_host_globs:
            host = extract_url_host(text)
            if host and host_matches_patterns(host, rule.url_host_globs):
                found_hosts.append(host)
                matched = True
        if rule.not_internal_domains:
            host = extract_url_host(text)
            if host:
                found_hosts.append(host)
                if not host_matches_patterns(host, internal_domains):
                    matched = True
            elif text.strip():
                # Fail closed on malformed/non-http/backslash-confused URLs.
                matched = True
        if rule.sql_verbs:
            sql_info = _cached_sql(text, q_cache)
            wanted = {v.upper() for v in rule.sql_verbs}
            if any(v in wanted for v in sql_info.verbs):
                matched = True
        if rule.shell_prefixes:
            analysis = _cached_shell(text, workspace_root, s_cache)
            stripped = text.strip()
            prefix_hit = any(
                stripped == p.strip() or stripped.startswith(p.strip() + " ")
                for p in rule.shell_prefixes
            )
            if rule.allow_if_only_match:
                safe_ok = (
                    len(analysis.segments) == 1
                    and not analysis.has_chaining
                    and not analysis.has_redirection
                    and not analysis.has_substitution
                    and not analysis.has_expansion
                    and not analysis.opaque_dynamic
                    and not analysis.inferred_tags
                )
                if prefix_hit and safe_ok:
                    matched = True
            elif prefix_hit:
                matched = True
        if rule.shell_patterns:
            analysis = _cached_shell(text, workspace_root, s_cache)
            candidates = [text, *analysis.normalized_segments]
            if any(
                re.search(pat, cand, flags=re.IGNORECASE)
                for pat in rule.shell_patterns
                for cand in candidates
            ):
                matched = True
        if rule.regex and re.search(rule.regex, text):
            matched = True

    return matched, found_hosts


def classify_tool_call(
    tool_policy: ToolPolicy,
    arguments: dict[str, Any],
    workspace_root: Path,
    *,
    internal_domains: list[str] | None = None,
    allowed_destinations: list[str] | None = None,
) -> EffectiveToolCall:
    """Evaluate static tags plus argument-conditional when_args rules for one tool call."""
    resolved = resolve_tool_policy_with_preset(tool_policy)
    int_domains = internal_domains or []
    allow_dests = list(dict.fromkeys([*(allowed_destinations or []), *resolved.allowed_destinations]))

    tags: set[CapabilityTag] = set(resolved.tags)
    matched_conditions: list[str] = []
    hosts: list[str] = []

    shell_cache: dict[str, ShellAnalysis] = {}
    sql_cache: dict[str, SqlAnalysis] = {}

    # First pass: determine whether any add/remove rules fire.
    removals: set[CapabilityTag] = set()
    additions: set[CapabilityTag] = set()
    only_match_removals: list[tuple[ArgConditionRule, set[CapabilityTag], set[CapabilityTag]]] = []

    non_allow_match_fired = False
    for idx, rule in enumerate(resolved.when_args):
        is_match, found_hosts = _rule_matches(
            rule,
            arguments,
            workspace_root,
            int_domains,
            shell_cache=shell_cache,
            sql_cache=sql_cache,
        )
        hosts.extend(found_hosts)
        if not is_match:
            continue
        label = rule.description or f"when_args[{idx}]"
        matched_conditions.append(label)
        if rule.allow_if_only_match:
            only_match_removals.append((rule, set(rule.add_tags), set(rule.remove_tags)))
        else:
            non_allow_match_fired = True
            additions.update(rule.add_tags)
            removals.update(rule.remove_tags)

    # Preset-scoped lexical semantic tag injection (never clears via allow_if_only_match or taint_neutral).
    lexical_preset = _resolve_lexical_preset(resolved)
    if lexical_preset is not None:
        lexical_tags: set[CapabilityTag] = set()
        if lexical_preset == "bash":
            for text in _iter_arg_strings(arguments, None):
                lexical_tags.update(_cached_shell(text, workspace_root, shell_cache).inferred_tags)
        elif lexical_preset == "git":
            for text in _iter_arg_strings(arguments, "command"):
                lexical_tags.update(_cached_shell(text, workspace_root, shell_cache).inferred_tags)
        elif lexical_preset == "sql":
            for key in ("query", "sql"):
                for text in _iter_arg_strings(arguments, key):
                    lexical_tags.update(_cached_sql(text, sql_cache).inferred_tags)
        if lexical_tags:
            non_allow_match_fired = True
            additions.update(lexical_tags)
            matched_conditions.append(f"lexical:{lexical_preset}")

    if only_match_removals and not non_allow_match_fired:
        for _, add_set, rem_set in only_match_removals:
            additions.update(add_set)
            removals.update(rem_set)

    if resolved.taint_neutral and not non_allow_match_fired:
        tags = {"taint_neutral"}
    else:
        tags = (tags - removals) | additions

    # Extract any URL hosts recursively (including embedded markdown/text links).
    nested_hosts, saw_malformed_url = _collect_url_hosts_recursive(arguments)
    for host in nested_hosts:
        if host not in hosts:
            hosts.append(host)

    dest_allowed = (
        not saw_malformed_url
        and bool(hosts)
        and bool(allow_dests)
        and all(host_matches_patterns(h, allow_dests) for h in hosts)
    )

    allowlisted = False
    if resolved.scoped_allowlist:
        allowlisted = any(
            _rule_matches(
                rule,
                arguments,
                workspace_root,
                int_domains,
                shell_cache=shell_cache,
                sql_cache=sql_cache,
            )[0]
            for rule in resolved.scoped_allowlist
        )

    secret_hits = detect_secret_patterns(arguments)

    return EffectiveToolCall(
        tags=tags,
        matched_conditions=matched_conditions,
        secret_hits=secret_hits,
        extracted_hosts=hosts,
        destination_allowed=dest_allowed,
        allowlisted=allowlisted,
    )
