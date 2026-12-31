"""Dynamic value extraction, per-session salted fingerprinting, and bounded outbound matching."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import time
from collections import Counter
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qsl, quote, unquote, unquote_plus, urlsplit

from taintseal.classifiers import _SECRET_VALUE_PATTERNS
from taintseal.models import (
    FingerprintKind,
    FingerprintRecord,
    ValueFingerprintSet,
    ValueTaintConfig,
)

ValueLevel = Literal["secret", "confidential"]

_MAX_DEPTH = 16
_MAX_LEAVES = 1000
_MAX_VALUE_CHARS = 512
_MAX_CHUNKS_PER_VALUE = 8
_CHUNK_LEN = 12
_MIN_SECRET_ENTROPY = 2.6
_MIN_CONFIDENTIAL_ENTROPY = 3.3
_MIN_CHUNK_ENTROPY = 2.6
_CHUNK_EXCLUDED_PREFIXES = ("-----BEGIN", "http://", "https://")
_MCP_TOOLS_RESULT_KEYS = frozenset({"content", "structuredContent", "isError", "_meta"})
_MCP_RESOURCES_RESULT_KEYS = frozenset({"contents", "_meta"})

_BOILERPLATE_VALUES = frozenset(
    {
        "true",
        "false",
        "none",
        "null",
        "localhost",
        "127.0.0.1",
        "0.0.0.0",  # noqa: S104  # boilerplate filter literal, not a socket bind
        "undefined",
        "nan",
        "yes",
        "no",
        "on",
        "off",
        "default",
        "example",
        "changeme",
        "placeholder",
        "production",
        "development",
        "staging",
        "test",
        "debug",
        "info",
        "warn",
        "warning",
        "error",
        "utf-8",
        "utf8",
        "enabled",
        "disabled",
    }
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?:email|phone|ssn|token|key|secret|pass|auth|account|iban|card|salary|cookie|session|private|address|customer_id)",
    re.IGNORECASE,
)
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.+?)\s*$")
_INLINE_ENV_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]*)\s*(?<![=!<>])=(?!=)\s*"
    r"(\"[^\"\r\n]+\"|'[^'\r\n]+'|[^\s'\"&=,;)}\]][^\s'\"&,;)}\]]*)"
)
_LOWER_IDENT_OR_MIME_RE = re.compile(r"^[a-z]+(?:[/_.-][a-z]+)*$")
_KV_TEXT_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*(?:=|:\s+)\s*(.+?)\s*$")
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\s*(.*?)\s*-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_PEM_BOUNDARY_RE = re.compile(r"^-----(?:BEGIN|END) [A-Z0-9 ]*PRIVATE KEY-----$")
_ISO_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"
)
_NIL_UUID_RE = re.compile(r"^0{8}-0{4}-0{4}-0{4}-0{12}$")
_PLAIN_ALPHA_WORD_RE = re.compile(r"^[A-Z]?[a-z]+$")
_ESCAPE_SEQ_RE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))")
_B64_SPAN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_SPAN_RE = re.compile(r"[0-9a-fA-F]{20,}")
_TOKEN_PUNCT_RE = re.compile(r"[^\s'\"&=?/:;,{}[\]()<>]{10,}")
_TOKEN_ALNUM_RE = re.compile(r"[A-Za-z0-9+/=_-]{10,}")
_NON_WS_SPAN_RE = re.compile(r"\S{12,}")
_EDGE_PUNCT = ".,;:!?()[]{}<>\"'"
_TOKEN_WRAP_PUNCT = "\"'()[]{}<>,;"  # noqa: S105  # punctuation delimiter constant, not a secret


@dataclass(frozen=True)
class ExtractedValue:
    """Sensitive value extracted from an inbound tool or resource result (in-memory only)."""

    value: str
    field_hint: str
    level: ValueLevel


@dataclass(frozen=True)
class ValueTaintMatch:
    """Non-secret provenance describing an outbound match against a session fingerprint."""

    source_server: str
    source_tool: str
    field_hint: str
    match_kind: FingerprintKind
    transform: str
    arg_path: str


def compute_value_digest(data: str | bytes, salt: bytes) -> str:
    """Return a 16-character lowercase hex keyed BLAKE2s digest (64-bit) using salt."""
    raw = data.encode("utf-8", errors="ignore") if isinstance(data, str) else data
    return hashlib.blake2s(raw, key=salt, digest_size=8).hexdigest()


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _char_class_count(text: str) -> int:
    has_lower = any("a" <= ch <= "z" for ch in text)
    has_upper = any("A" <= ch <= "Z" for ch in text)
    has_digit = any("0" <= ch <= "9" for ch in text)
    has_other = any(not (("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9")) for ch in text)
    return int(has_lower) + int(has_upper) + int(has_digit) + int(has_other)


def _strip_matching_quotes(value: str) -> str:
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {"'", '"'}:
        return stripped[1:-1]
    return stripped


def _is_boilerplate(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if stripped.lower() in _BOILERPLATE_VALUES:
        return True
    return len(set(stripped)) <= 1


def _is_plain_url(value: str) -> bool:
    if not value or any(ch.isspace() for ch in value):
        return False
    low = value.lower()
    if not (low.startswith("http://") or low.startswith("https://")):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    if parsed.username or parsed.password:
        return False
    if not parsed.query:
        return True
    for qk, qv in parse_qsl(parsed.query, keep_blank_values=False):
        if _SENSITIVE_KEY_RE.search(qk):
            return False
        if (
            len(qv) >= 12
            and not any(ch.isspace() for ch in qv)
            and _shannon_entropy(qv) >= _MIN_CONFIDENTIAL_ENTROPY
            and _char_class_count(qv) >= 2
        ):
            return False
    return True


def _is_confidential_noise(value: str) -> bool:
    return (
        _is_boilerplate(value)
        or bool(_ISO_TIMESTAMP_RE.match(value))
        or bool(_NIL_UUID_RE.match(value))
        or _is_plain_url(value)
    )


def _is_high_entropy_token(value: str, min_len: int, min_entropy: float) -> bool:
    if len(value) < min_len or any(ch.isspace() for ch in value):
        return False
    if _is_confidential_noise(value):
        return False
    if _PLAIN_ALPHA_WORD_RE.match(value):
        return False
    return _shannon_entropy(value) >= min_entropy and _char_class_count(value) >= 2


def _consume_text_budget(raw: str | bytes, remaining: int) -> tuple[str, int]:
    if remaining <= 0:
        return "", 0
    if isinstance(raw, bytes):
        chunk = raw[:remaining]
        return chunk.decode("utf-8", errors="ignore"), len(chunk)
    sliced = raw[:remaining]
    encoded = sliced.encode("utf-8", errors="ignore")
    if len(encoded) > remaining:
        encoded = encoded[:remaining]
        sliced = encoded.decode("utf-8", errors="ignore")
    return sliced, len(encoded)


def _is_mcp_tools_result(payload: dict[str, Any]) -> bool:
    if not payload or not set(payload.keys()).issubset(_MCP_TOOLS_RESULT_KEYS):
        return False
    content = payload.get("content")
    return isinstance(content, list) and all(isinstance(item, dict) and "type" in item for item in content)


def _is_mcp_resources_result(payload: dict[str, Any]) -> bool:
    if not payload or not set(payload.keys()).issubset(_MCP_RESOURCES_RESULT_KEYS):
        return False
    contents = payload.get("contents")
    return (
        isinstance(contents, list)
        and bool(contents)
        and all(isinstance(item, dict) and ("text" in item or "blob" in item) for item in contents)
    )


def _is_printable_text(text: str) -> bool:
    return all(ch.isprintable() or ch in "\r\n\t" for ch in text)


def _decode_escapes(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        hex_code = match.group(1) or match.group(2) or match.group(3)
        code_point = int(hex_code, 16)
        if code_point > 0x10FFFF or 0xD800 <= code_point <= 0xDFFF:
            return match.group(0)
        return chr(code_point)

    return _ESCAPE_SEQ_RE.sub(_replace, text)


_MAX_B64_SLASH_RETRIES = 8
_MAX_B64_SUBSPAN_RETRIES = 16


def _try_decode_base64(span: str) -> tuple[bytes, str] | None:
    unpadded = span.rstrip("=")
    if len(unpadded) < 12 or len(unpadded) % 4 == 1:
        return None
    normalized = unpadded.replace("-", "+").replace("_", "/")
    padded = normalized + ("=" * ((4 - len(normalized) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except ValueError:
        return None
    if not raw:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded or not _is_printable_text(decoded):
        return None
    return raw, decoded


def _decode_base64_spans(text: str, max_bytes: int) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    used = 0
    for match in _B64_SPAN_RE.finditer(text):
        span = match.group(0)
        if span in seen:
            continue
        seen.add(span)
        result = _try_decode_base64(span)
        if result is not None:
            raw, decoded = result
            out.append(decoded)
            used += len(raw)
            if used >= max_bytes:
                break
            continue

        # Retry trailing sub-spans after path/identifier separators (bounded) so
        # URL-path or token-prefixed Base64 values (e.g. /v1/<b64>) still decode.
        # Check '/' boundaries right-to-left first so Base64URL tokens containing
        # '_' or '-' inside a URL path decode immediately.
        slash_starts: list[int] = []
        delim_starts: list[int] = []
        for idx in range(len(span) - 12, -1, -1):
            ch = span[idx]
            if ch == "/":
                if len(slash_starts) < _MAX_B64_SLASH_RETRIES:
                    slash_starts.append(idx + 1)
            elif ch in ("_", "-") and len(delim_starts) < _MAX_B64_SUBSPAN_RETRIES:
                delim_starts.append(idx + 1)
            if len(slash_starts) >= _MAX_B64_SLASH_RETRIES and len(delim_starts) >= _MAX_B64_SUBSPAN_RETRIES:
                break

        retries = 0
        for sub_start in (*slash_starts, *delim_starts):
            if retries >= _MAX_B64_SUBSPAN_RETRIES or used >= max_bytes:
                break
            sub = span[sub_start:]
            if sub in seen or len(sub.rstrip("=")) < 12:
                continue
            seen.add(sub)
            retries += 1
            sub_res = _try_decode_base64(sub)
            if sub_res is None:
                continue
            raw, decoded = sub_res
            out.append(decoded)
            used += len(raw)
        if used >= max_bytes:
            break
    return out


def _decode_hex_spans(text: str, max_bytes: int) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    used = 0
    for match in _HEX_SPAN_RE.finditer(text):
        span = match.group(0)
        if len(span) % 2 != 0 or span in seen:
            continue
        seen.add(span)
        try:
            raw = bytes.fromhex(span)
        except ValueError:
            continue
        if not raw:
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not decoded or not _is_printable_text(decoded):
            continue
        out.append(decoded)
        used += len(raw)
        if used >= max_bytes:
            break
    return out


class _ExtractorContext:
    def __init__(self, level: ValueLevel, config: ValueTaintConfig) -> None:
        self.level = level
        self.config = config
        self.remaining_bytes = max(0, config.max_result_bytes)
        self.leaves_seen = 0
        self.results: list[ExtractedValue] = []
        self._seen_values: set[str] = set()

    def add(self, value: str, field_hint: str) -> None:
        if not value or value in self._seen_values:
            return
        self._seen_values.add(value)
        self.results.append(ExtractedValue(value=value, field_hint=field_hint, level=self.level))

    def _accept_secret_leaf(self, value: str, field_hint: str) -> None:
        stripped = value.strip()
        if len(stripped) < self.config.min_secret_len or _is_boilerplate(stripped):
            return
        if _PEM_BOUNDARY_RE.match(stripped):
            return
        self.add(stripped, field_hint)

    def _accept_inline_secret_kv(self, key: str, value: str, field_hint: str) -> bool:
        stripped = value.strip()
        if len(stripped) < self.config.min_secret_len or _is_confidential_noise(stripped):
            return False
        if _PEM_BOUNDARY_RE.match(stripped):
            return False
        if _SENSITIVE_KEY_RE.search(key) or (
            not _LOWER_IDENT_OR_MIME_RE.match(stripped)
            and _is_high_entropy_token(stripped, self.config.min_secret_len, _MIN_SECRET_ENTROPY)
        ):
            self.add(stripped, field_hint)
            return True
        return False

    def _accept_confidential_kv(self, key: str, value: str, field_hint: str) -> None:
        stripped = value.strip()
        if len(stripped) < self.config.min_confidential_len or _is_confidential_noise(stripped):
            return
        if _PEM_BOUNDARY_RE.match(stripped):
            return
        if _SENSITIVE_KEY_RE.search(key) or _is_high_entropy_token(
            stripped, self.config.min_confidential_len, _MIN_CONFIDENTIAL_ENTROPY
        ):
            self.add(stripped, field_hint)

    def scan_text(self, text: str, depth: int) -> None:
        if not text:
            return
        stripped = text.strip()
        if depth < _MAX_DEPTH and len(stripped) >= 2 and stripped[0] in "{[" and stripped[-1] in "}]":
            try:
                parsed = json.loads(stripped)
            except (ValueError, RecursionError):
                parsed = None
            if isinstance(parsed, (dict, list)):
                self.walk_value(parsed, depth + 1, key_hint=None, count_budget=False)
                return

        if self.level == "secret":
            self._scan_secret_text(text)
        else:
            self._scan_confidential_text(text)

    def _scan_secret_patterns(self, text: str, min_len: int) -> None:
        for label, regex in _SECRET_VALUE_PATTERNS:
            for match in regex.finditer(text):
                token = match.group(0)
                if _PEM_BOUNDARY_RE.match(token):
                    continue
                if len(token) >= min_len:
                    self.add(token, f"pattern:{label}")

    def _scan_secret_text(self, text: str) -> None:
        # 1. PEM private key body lines and contiguous body.
        consumed_lines: set[int] = set()
        if "-----END " in text:
            for match in _PEM_BLOCK_RE.finditer(text):
                body_lines = [ln.strip() for ln in match.group(1).splitlines() if ln.strip()]
                for ln in body_lines:
                    if len(ln) >= self.config.min_secret_len and not _is_boilerplate(ln):
                        self.add(ln, "pem_block")
                if body_lines:
                    contiguous = "".join(body_lines)
                    if len(contiguous) >= self.config.min_secret_len:
                        self.add(contiguous, "pem_block")

        # 2. High-confidence known secret prefixes/patterns.
        self._scan_secret_patterns(text, self.config.min_secret_len)

        # 3. .env / INI KEY=VALUE lines.
        lines = text.splitlines()
        for idx, line in enumerate(lines):
            if _PEM_BOUNDARY_RE.match(line.strip()):
                consumed_lines.add(idx)
                continue
            env_match = _ENV_LINE_RE.match(line)
            if env_match:
                consumed_lines.add(idx)
                key = env_match.group(1)
                val = _strip_matching_quotes(env_match.group(2))
                self._accept_secret_leaf(val, f"env:{key}")

        # 4. Inline KEY=VALUE pairs (e.g., error messages like "Parse failed near API_TOKEN=...")
        #    and raw single-token credential lines not already parsed as .env or PEM boundaries.
        in_pem = False
        for idx, line in enumerate(lines):
            tok = line.strip()
            if _PEM_BOUNDARY_RE.match(tok):
                in_pem = tok.startswith("-----BEGIN")
                continue
            if in_pem or idx in consumed_lines or not tok:
                continue
            accepted_inline = False
            for inline_match in _INLINE_ENV_RE.finditer(line):
                key = inline_match.group(1)
                matched_val = inline_match.group(2)
                raw_val = _strip_matching_quotes(matched_val)
                if not (matched_val.startswith(("'", '"')) and matched_val.endswith(("'", '"'))):
                    raw_val = raw_val.rstrip(_EDGE_PUNCT)
                if self._accept_inline_secret_kv(key, raw_val, f"env:{key}"):
                    accepted_inline = True
            if accepted_inline:
                continue
            if len(tok) < self.config.min_secret_len or any(ch.isspace() for ch in tok):
                continue
            if _is_confidential_noise(tok):
                continue
            if _shannon_entropy(tok) >= _MIN_SECRET_ENTROPY or _char_class_count(tok) >= 2:
                self.add(tok, "secret_token")

    def _scan_confidential_text(self, text: str) -> None:
        # 1. High-confidence known secret patterns.
        self._scan_secret_patterns(text, self.config.min_confidential_len)

        # 2. Structured KEY=VALUE / KEY: VALUE lines.
        for line in text.splitlines():
            kv_match = _KV_TEXT_LINE_RE.match(line)
            if kv_match:
                key = kv_match.group(1)
                val = _strip_matching_quotes(kv_match.group(2))
                self._accept_confidential_kv(key, val, f"env:{key}")
                continue
            for raw_tok in line.split():
                tok = raw_tok.strip(_EDGE_PUNCT)
                if _is_high_entropy_token(tok, self.config.min_confidential_len, _MIN_CONFIDENTIAL_ENTROPY):
                    self.add(tok, "confidential_token")

    def walk_value(
        self,
        obj: Any,
        depth: int,
        key_hint: str | None,
        *,
        count_budget: bool = True,
    ) -> None:
        if depth > _MAX_DEPTH or self.leaves_seen >= _MAX_LEAVES or self.remaining_bytes <= 0:
            return
        if isinstance(obj, (str, bytes)):
            self.leaves_seen += 1
            if count_budget:
                text, consumed = _consume_text_budget(obj, self.remaining_bytes)
                self.remaining_bytes -= consumed
            else:
                text = obj if isinstance(obj, str) else obj.decode("utf-8", errors="ignore")
            if not text:
                return
            if key_hint is not None:
                if self.level == "secret":
                    if "\n" in text or "\r" in text or ("-----END " in text and _PEM_BLOCK_RE.search(text)):
                        self.scan_text(text, depth)
                    else:
                        self._scan_secret_patterns(text, self.config.min_secret_len)
                        self._accept_secret_leaf(text, f"json:{key_hint}")
                else:
                    self._accept_confidential_kv(key_hint, text, f"json:{key_hint}")
            else:
                self.scan_text(text, depth)
            return

        if isinstance(obj, dict):
            if depth == _MAX_DEPTH:
                return
            for key, val in obj.items():
                if self.leaves_seen >= _MAX_LEAVES or self.remaining_bytes <= 0:
                    return
                next_key = str(key)
                self.walk_value(val, depth + 1, key_hint=next_key, count_budget=count_budget)
            return

        if isinstance(obj, (list, tuple)):
            if depth == _MAX_DEPTH:
                return
            for item in obj:
                if self.leaves_seen >= _MAX_LEAVES or self.remaining_bytes <= 0:
                    return
                self.walk_value(item, depth + 1, key_hint=None, count_budget=count_budget)


def extract_sensitive_values(
    payload: Any,
    *,
    level: ValueLevel,
    config: ValueTaintConfig,
) -> list[ExtractedValue]:
    """Extract sensitive values from MCP tool/resource results or Python SDK return objects."""
    if level == "confidential" and not config.track_confidential:
        return []
    if config.max_result_bytes <= 0:
        return []

    ctx = _ExtractorContext(level=level, config=config)
    def _walk_b64_blob(raw_blob: str) -> None:
        if ctx.remaining_bytes <= 0 or len(raw_blob) > max(config.max_result_bytes * 2, 16384):
            return
        try:
            decoded = base64.b64decode(raw_blob, validate=False).decode("utf-8", errors="ignore")
        except Exception:
            return
        if decoded:
            ctx.walk_value(decoded, depth=1, key_hint=None)

    if isinstance(payload, dict) and _is_mcp_tools_result(payload):
        for item in payload["content"]:
            if ctx.leaves_seen >= _MAX_LEAVES or ctx.remaining_bytes <= 0:
                break
            itype = item.get("type")
            if itype == "text" and isinstance(item.get("text"), str):
                ctx.walk_value(item["text"], depth=0, key_hint=None)
            elif itype == "resource" and isinstance(item.get("resource"), dict):
                res_obj = item["resource"]
                if isinstance(res_obj.get("text"), str):
                    ctx.walk_value(res_obj["text"], depth=1, key_hint=None)
                if isinstance(res_obj.get("blob"), str):
                    _walk_b64_blob(res_obj["blob"])
        if "structuredContent" in payload and payload["structuredContent"] is not None:
            ctx.walk_value(payload["structuredContent"], depth=1, key_hint=None)
        return ctx.results

    if isinstance(payload, dict) and _is_mcp_resources_result(payload):
        for item in payload["contents"]:
            if ctx.leaves_seen >= _MAX_LEAVES or ctx.remaining_bytes <= 0:
                break
            if isinstance(item.get("text"), str):
                ctx.walk_value(item["text"], depth=0, key_hint=None)
            if isinstance(item.get("blob"), str):
                _walk_b64_blob(item["blob"])
        return ctx.results

    ctx.walk_value(payload, depth=0, key_hint=None)
    return ctx.results


def derive_fingerprints(
    values: list[ExtractedValue],
    salt: bytes,
    *,
    source_server: str,
    source_tool: str,
    now_ts: float | None = None,
) -> list[FingerprintRecord]:
    """Derive deduplicated multi-form salted BLAKE2s fingerprints without retaining plaintext."""
    ts = now_ts if now_ts is not None else time.time()
    records: list[FingerprintRecord] = []
    seen_digests: set[str] = set()

    def _emit(data: str | bytes, kind: FingerprintKind, field_hint: str) -> None:
        digest = compute_value_digest(data, salt)
        if digest in seen_digests:
            return
        seen_digests.add(digest)
        records.append(
            FingerprintRecord(
                digest=digest,
                kind=kind,
                source_server=source_server,
                source_tool=source_tool,
                field_hint=field_hint,
                created_at=ts,
            )
        )

    for ev in values:
        val = ev.value[:_MAX_VALUE_CHARS]
        if not val:
            continue
        val_bytes = val.encode("utf-8", errors="ignore")
        if not val_bytes:
            continue
        _emit(val_bytes, "raw", ev.field_hint)
        _emit(base64.b64encode(val_bytes).rstrip(b"="), "b64", ev.field_hint)
        _emit(base64.urlsafe_b64encode(val_bytes).rstrip(b"="), "b64", ev.field_hint)
        _emit(val_bytes.hex(), "hex", ev.field_hint)
        quoted = quote(val, safe="")
        if quoted != val:
            _emit(quoted, "url", ev.field_hint)
        if len(val) >= 12:
            _emit(val[::-1], "rev", ev.field_hint)
        if len(val) >= 16 and not any(ch.isspace() for ch in val):
            raw_chunks = [val[i : i + _CHUNK_LEN] for i in range(0, len(val) - (_CHUNK_LEN - 1), _CHUNK_LEN)]
            tail = val[-_CHUNK_LEN:]
            if tail not in raw_chunks:
                raw_chunks.append(tail)
            emitted_chunks = 0
            for chunk in raw_chunks:
                if emitted_chunks >= _MAX_CHUNKS_PER_VALUE:
                    break
                if chunk.startswith(_CHUNK_EXCLUDED_PREFIXES):
                    continue
                if _shannon_entropy(chunk) < _MIN_CHUNK_ENTROPY:
                    continue
                _emit(chunk, "chunk", ev.field_hint)
                emitted_chunks += 1

    return records


def _collect_arg_leaves(arguments: dict[str, Any], max_bytes: int) -> list[tuple[str, str]]:
    leaves: list[tuple[str, str]] = []
    remaining = max(0, max_bytes)
    seen_leaves = 0

    def _walk(obj: Any, path: str, depth: int) -> None:
        nonlocal remaining, seen_leaves
        if depth > _MAX_DEPTH or seen_leaves >= _MAX_LEAVES or remaining <= 0:
            return
        if isinstance(obj, (str, bytes)):
            seen_leaves += 1
            text, consumed = _consume_text_budget(obj, remaining)
            remaining -= consumed
            if text:
                leaves.append((path, text))
            return
        if isinstance(obj, dict):
            if depth == _MAX_DEPTH:
                return
            for key, val in obj.items():
                if seen_leaves >= _MAX_LEAVES or remaining <= 0:
                    return
                child_path = f"{path}.{key}" if path else str(key)
                _walk(val, child_path, depth + 1)
            return
        if isinstance(obj, (list, tuple)):
            if depth == _MAX_DEPTH:
                return
            for idx, item in enumerate(obj):
                if seen_leaves >= _MAX_LEAVES or remaining <= 0:
                    return
                child_path = f"{path}.{idx}" if path else str(idx)
                _walk(item, child_path, depth + 1)

    _walk(arguments, "", 0)
    return leaves


def _build_views(text: str, max_bytes: int) -> list[tuple[str, str]]:
    views: list[tuple[str, str]] = [("raw", text)]
    seen: set[str] = {text}

    def _add_view(label: str, view_text: str) -> None:
        if view_text and view_text not in seen:
            seen.add(view_text)
            views.append((label, view_text))

    url_views: list[str] = []
    if "%" in text or "+" in text:
        for decoded_url in (unquote(text), unquote_plus(text)):
            if decoded_url and decoded_url not in seen:
                _add_view("url_decoded", decoded_url)
                url_views.append(decoded_url)

    escape_views: list[str] = []
    if "\\u" in text or "\\x" in text or "\\U" in text:
        decoded_esc = _decode_escapes(text)
        if decoded_esc and decoded_esc not in seen:
            _add_view("escape_decoded", decoded_esc)
            escape_views.append(decoded_esc)

    # Extract Base64 and Hex spans from raw, url_decoded, and escape_decoded views
    # so chained encodings (e.g., URL-encoded Base64 containing %2B/%2F/%3D) match.
    scan_sources: list[tuple[str, str]] = [("raw", text)]
    scan_sources.extend(("url_decoded", uv) for uv in url_views)
    scan_sources.extend(("escape_decoded", ev) for ev in escape_views)
    for src_label, src_text in scan_sources:
        b64_label = "base64_decoded" if src_label == "raw" else f"{src_label}+base64_decoded"
        hex_label = "hex_decoded" if src_label == "raw" else f"{src_label}+hex_decoded"
        for decoded in _decode_base64_spans(src_text, max_bytes):
            _add_view(b64_label, decoded)
        for decoded in _decode_hex_spans(src_text, max_bytes):
            _add_view(hex_label, decoded)

    return views


def _lookup_match(
    candidate: str,
    fp_set: ValueFingerprintSet,
    arg_path: str,
    transform: str,
) -> ValueTaintMatch | None:
    digest = compute_value_digest(candidate, fp_set.salt)
    meta = fp_set.by_digest.get(digest)
    if meta is None:
        return None
    return ValueTaintMatch(
        source_server=meta.source_server,
        source_tool=meta.source_tool,
        field_hint=meta.field_hint,
        match_kind=meta.kind,
        transform=transform,
        arg_path=arg_path,
    )


def match_value_fingerprints(
    arguments: dict[str, Any],
    fp_set: ValueFingerprintSet,
    config: ValueTaintConfig,
) -> ValueTaintMatch | None:
    """Match outbound tool arguments against session value fingerprints under strict CPU/byte caps."""
    if not fp_set.by_digest or not fp_set.salt or config.max_arg_scan_bytes <= 0:
        return None

    leaves = _collect_arg_leaves(arguments, config.max_arg_scan_bytes)
    if not leaves:
        return None

    all_views: list[tuple[str, str, str]] = []
    for arg_path, text in leaves:
        for transform, view_text in _build_views(text, config.max_arg_scan_bytes):
            all_views.append((arg_path, transform, view_text))

    def _probe_token(
        token: str,
        t_label: str,
        probed: set[str],
        arg_path: str,
    ) -> ValueTaintMatch | None:
        if not token or token in probed:
            return None
        probed.add(token)
        hit = _lookup_match(token, fp_set, arg_path, t_label)
        if hit is not None:
            return hit
        if token.endswith("="):
            unpadded = token.rstrip("=")
            if unpadded and unpadded not in probed:
                probed.add(unpadded)
                hit = _lookup_match(unpadded, fp_set, arg_path, t_label)
                if hit is not None:
                    return hit
        return None

    # Phase 1: Exact stripped-string and token probes (including reversed tokens >= 12 chars).
    for arg_path, transform, view_text in all_views:
        probed: set[str] = set()

        stripped = view_text.strip()
        if stripped:
            hit = _probe_token(stripped, transform, probed, arg_path)
            if hit is not None:
                return hit

        for raw_ws in view_text.split():
            for tok in (raw_ws, raw_ws.strip(_TOKEN_WRAP_PUNCT)):
                if len(tok) < 10:
                    continue
                hit = _probe_token(tok, transform, probed, arg_path)
                if hit is not None:
                    return hit
                if len(tok) >= 12:
                    rev_label = "reversed" if transform == "raw" else f"{transform}+reversed"
                    hit = _probe_token(tok[::-1], rev_label, probed, arg_path)
                    if hit is not None:
                        return hit

        for regex in (_TOKEN_PUNCT_RE, _TOKEN_ALNUM_RE):
            for match in regex.finditer(view_text):
                tok = match.group(0)
                hit = _probe_token(tok, transform, probed, arg_path)
                if hit is not None:
                    return hit
                if len(tok) >= 12:
                    rev_label = "reversed" if transform == "raw" else f"{transform}+reversed"
                    hit = _probe_token(tok[::-1], rev_label, probed, arg_path)
                    if hit is not None:
                        return hit

    # Phase 2: Bounded 12-char sliding-window probes (only when chunk fingerprints exist).
    if not fp_set.has_chunks or config.max_window_probes <= 0:
        return None

    remaining_probes = config.max_window_probes
    for arg_path, transform, view_text in all_views:
        for span_match in _NON_WS_SPAN_RE.finditer(view_text):
            span = span_match.group(0)
            limit = len(span) - (_CHUNK_LEN - 1)
            for idx in range(limit):
                if remaining_probes <= 0:
                    return None
                remaining_probes -= 1
                hit = _lookup_match(span[idx : idx + _CHUNK_LEN], fp_set, arg_path, transform)
                if hit is not None:
                    return hit

    return None
