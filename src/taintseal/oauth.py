"""Pure-stdlib MCP OAuth 2.1 (PKCE S256, RFC 9728/8414/8707/7591) core and 0600 atomic token store."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import stat
import tempfile
import threading
import time
import webbrowser
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from taintseal.remote_proxy import (
    _WWW_AUTH_PARAM_RE,
    FrameTooLargeError,
    RemoteTransportError,
    _is_safe_header_value,
    _make_connection,
    _origin_tuple,
    _read_bounded,
    assert_same_origin,
    parse_www_authenticate,
    sanitize_url,
    validate_remote_url,
)

_MAX_OAUTH_RESPONSE_BYTES = 1_048_576  # 1 MiB cap for metadata/DCR/token responses
_STORE_SCHEMA_VERSION = 1
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_SAFE_ERROR_CODE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _sanitize_error_code(raw: Any) -> str:
    if isinstance(raw, str) and _SAFE_ERROR_CODE_RE.fullmatch(raw):
        return raw
    return "invalid_error_code"


def _extract_raw_www_auth_param(header_val: str, target_key: str) -> str | None:
    """Extract raw (unsanitized) WWW-Authenticate parameter, rejecting duplicate keys fail-closed."""
    parts = header_val.strip().split(None, 1)
    if len(parts) < 2:
        return None
    want = target_key.lower()
    found: str | None = None
    for match in _WWW_AUTH_PARAM_RE.finditer(parts[1]):
        if match.group(1).lower() == want:
            if found is not None:
                raise OAuthError(f"Duplicate '{target_key}' parameter in WWW-Authenticate header.")
            if match.group(2) is not None:
                found = re.sub(r"\\(.)", r"\1", match.group(2))
            elif match.group(3) is not None:
                found = match.group(3)
    return found


class OAuthError(RuntimeError):
    """Sanitized OAuth 2.1 protocol or configuration error (never contains secrets)."""


class OAuthStoreError(OAuthError):
    """Raised when the local OAuth token store is corrupt, tampered, or invalid."""


class OAuthRequiredError(OAuthError):
    """Raised when OAuth authentication or re-login is required."""


def default_token_store_path() -> Path:
    """Return the default OAuth token store path (~/.taintseal/oauth_tokens.json)."""
    return Path(os.environ.get("TAINTSEAL_OAUTH_TOKENS", str(Path.home() / ".taintseal" / "oauth_tokens.json")))


def is_loopback_host(host: str) -> bool:
    """Return True if host is a loopback or unspecified hostname/IP literal (incl. mapped IPv6/subdomains)."""
    norm = host.strip().lower().rstrip(".")
    if not norm:
        return False
    if norm == "localhost" or norm.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(norm)
    except ValueError:
        # Catch non-canonical numeric IPv4 forms (e.g. 2130706433, 0x7f000001, 0177.0.0.1, 127.1).
        try:
            packed = socket.inet_aton(norm)
            ip = ipaddress.IPv4Address(packed)
        except OSError:
            return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback or ip.is_unspecified


def _is_non_canonical_numeric_ipv4(host: str) -> bool:
    norm = host.strip().lower().rstrip(".")
    if not norm:
        return False
    try:
        ipaddress.ip_address(norm)
        return False
    except ValueError:
        try:
            socket.inet_aton(norm)
            return True
        except OSError:
            return False


def canonicalize_resource_url(url: str) -> str:
    """Canonicalize an MCP server URL for RFC 8707 resource binding and token store keying."""
    try:
        validate_remote_url(url)
    except RemoteTransportError as exc:
        raise OAuthError(str(exc)) from exc
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    formatted_host = f"[{host}]" if ":" in host else host
    netloc = formatted_host if (port is None or port == default_port) else f"{formatted_host}:{port}"
    path = "" if parsed.path in ("", "/") else parsed.path
    return urlunsplit((scheme, netloc, path, "", ""))


def validate_oauth_endpoint_url(
    url: str,
    *,
    allow_http_loopback: bool = False,
    allow_loopback_host: bool = False,
    allow_query: bool = True,
) -> str:
    """Validate an OAuth endpoint URL, enforcing HTTPS and blocking loopback/unspecified/numeric SSRF."""
    try:
        validate_remote_url(url)
    except RemoteTransportError as exc:
        raise OAuthError(str(exc)) from exc
    parsed = urlsplit(url)
    if parsed.fragment:
        raise OAuthError(f"OAuth endpoint URL must not contain a fragment: {sanitize_url(url)}")
    if not allow_query and parsed.query:
        raise OAuthError(f"OAuth issuer URL must not contain a query string: {sanitize_url(url)}")
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if _is_non_canonical_numeric_ipv4(host):
        raise OAuthError(f"Rejected non-canonical numeric IPv4 host in OAuth URL: {sanitize_url(url)}")
    try:
        ip_lit = ipaddress.ip_address(host.strip().rstrip("."))
        if isinstance(ip_lit, ipaddress.IPv6Address) and ip_lit.ipv4_mapped is not None:
            ip_lit = ip_lit.ipv4_mapped
        if ip_lit.is_link_local or str(ip_lit) == "fd00:ec2::254":
            raise OAuthError(f"Rejected link-local/metadata IP literal in OAuth URL: {sanitize_url(url)}")
    except ValueError:
        pass
    loopback = is_loopback_host(host)
    if loopback and not allow_loopback_host:
        raise OAuthError(f"Rejected loopback OAuth endpoint for non-loopback target: {sanitize_url(url)}")
    if scheme != "https":
        if not (scheme == "http" and allow_http_loopback and loopback):
            raise OAuthError(f"OAuth endpoint must use HTTPS: {sanitize_url(url)}")
    return url


def _normalize_issuer(url: str) -> str:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    formatted_host = f"[{host}]" if ":" in host else host
    netloc = formatted_host if (port is None or port == default_port) else f"{formatted_host}:{port}"
    path = parsed.path.rstrip("/")
    return urlunsplit((scheme, netloc, path, "", ""))


def _origin_string(url: str) -> str:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    formatted_host = f"[{host}]" if ":" in host else host
    netloc = formatted_host if (port is None or port == default_port) else f"{formatted_host}:{port}"
    return urlunsplit((scheme, netloc, "", "", ""))


def generate_pkce_pair() -> tuple[str, str]:
    """Generate RFC 7636 PKCE (verifier, S256 challenge) pair."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


@dataclass(frozen=True)
class ProtectedResourceMetadata:
    """Subset of RFC 9728 OAuth 2.0 Protected Resource Metadata."""

    resource: str
    authorization_servers: list[str]
    scopes_supported: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class AuthorizationServerMetadata:
    """Subset of RFC 8414 / OIDC Authorization Server Metadata."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    registration_endpoint: str | None = None
    code_challenge_methods_supported: list[str] = field(default_factory=list)
    scopes_supported: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class OAuthTokenRecord:
    """Stored OAuth 2.1 token record with secret-redacting __repr__ and safe_summary()."""

    resource: str
    issuer: str
    token_endpoint: str
    client_id: str
    access_token: str
    token_type: str = "Bearer"  # noqa: S105  # OAuth 2.1 Bearer scheme identifier
    refresh_token: str | None = None
    client_secret: str | None = None
    scope: str | None = None
    expires_at: float | None = None
    updated_at: float = 0.0

    def __repr__(self) -> str:
        return (
            f"OAuthTokenRecord(resource={self.resource!r}, issuer={self.issuer!r}, "
            f"token_endpoint={self.token_endpoint!r}, client_id={self.client_id!r}, "
            f"access_token='<redacted>', token_type={self.token_type!r}, "
            f"refresh_token={'<redacted>' if self.refresh_token else None!r}, "
            f"client_secret={'<redacted>' if self.client_secret else None!r}, "
            f"scope={self.scope!r}, expires_at={self.expires_at!r}, updated_at={self.updated_at!r})"
        )

    def is_expired(self, now: float | None = None, skew_seconds: float = 60.0) -> bool:
        if self.expires_at is None:
            return False
        cur = time.time() if now is None else now
        return cur + skew_seconds >= self.expires_at

    def safe_summary(self, now: float | None = None) -> dict[str, Any]:
        return {
            "resource": self.resource,
            "issuer": self.issuer,
            "client_id": self.client_id,
            "token_type": self.token_type,
            "scope": self.scope,
            "has_refresh_token": bool(self.refresh_token),
            "expires_at": self.expires_at,
            "expired": self.is_expired(now=now),
            "updated_at": self.updated_at,
        }


def _validate_record_fields(rec: OAuthTokenRecord) -> OAuthTokenRecord:
    canonical = canonicalize_resource_url(rec.resource)
    if not isinstance(rec.access_token, str) or not rec.access_token.strip() or not _is_safe_header_value(rec.access_token):
        raise OAuthStoreError("OAuth access_token is empty or contains forbidden control/non-latin-1 characters.")
    if not isinstance(rec.token_type, str) or rec.token_type.lower() != "bearer":
        raise OAuthStoreError("Only Bearer OAuth token_type is supported.")
    if not isinstance(rec.client_id, str) or not rec.client_id.strip() or not _is_safe_header_value(rec.client_id):
        raise OAuthStoreError("OAuth client_id must be a non-empty safe string.")
    if not isinstance(rec.issuer, str) or not rec.issuer.strip():
        raise OAuthStoreError("OAuth issuer must be a non-empty string.")
    try:
        validate_remote_url(rec.issuer)
    except RemoteTransportError as exc:
        raise OAuthStoreError("OAuth issuer must be a valid safe URL.") from exc
    if not isinstance(rec.token_endpoint, str) or not rec.token_endpoint.strip():
        raise OAuthStoreError("OAuth token_endpoint must be a non-empty string.")
    try:
        validate_remote_url(rec.token_endpoint)
    except RemoteTransportError as exc:
        raise OAuthStoreError("OAuth token_endpoint must be a valid safe URL.") from exc
    if rec.refresh_token is not None and (
        not isinstance(rec.refresh_token, str)
        or not rec.refresh_token.strip()
        or not _is_safe_header_value(rec.refresh_token)
    ):
        raise OAuthStoreError("OAuth refresh_token must be a non-empty safe string or None.")
    if rec.client_secret is not None and (
        not isinstance(rec.client_secret, str)
        or not rec.client_secret.strip()
        or not _is_safe_header_value(rec.client_secret)
    ):
        raise OAuthStoreError("OAuth client_secret must be a non-empty safe string or None.")
    if rec.scope is not None and (
        not isinstance(rec.scope, str) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rec.scope)
    ):
        raise OAuthStoreError("OAuth scope must be a safe string without control characters or None.")
    if rec.expires_at is not None and (
        isinstance(rec.expires_at, bool)
        or not isinstance(rec.expires_at, (int, float))
        or not math.isfinite(rec.expires_at)
    ):
        raise OAuthStoreError("OAuth expires_at must be a finite number or None.")
    if (
        isinstance(rec.updated_at, bool)
        or not isinstance(rec.updated_at, (int, float))
        or not math.isfinite(rec.updated_at)
    ):
        raise OAuthStoreError("OAuth updated_at must be a finite number.")
    return OAuthTokenRecord(
        resource=canonical,
        issuer=rec.issuer,
        token_endpoint=rec.token_endpoint,
        client_id=rec.client_id,
        access_token=rec.access_token,
        token_type="Bearer",  # noqa: S106  # OAuth 2.1 Bearer scheme identifier
        refresh_token=rec.refresh_token,
        client_secret=rec.client_secret,
        scope=rec.scope,
        expires_at=float(rec.expires_at) if rec.expires_at is not None else None,
        updated_at=float(rec.updated_at) if rec.updated_at else time.time(),
    )


def _record_from_dict(key: str, raw: Any) -> OAuthTokenRecord:
    if not isinstance(raw, dict):
        raise OAuthStoreError("Corrupt OAuth token store entry (expected object).")
    try:
        rec = OAuthTokenRecord(
            resource=str(raw.get("resource") or key),
            issuer=raw["issuer"],
            token_endpoint=raw["token_endpoint"],
            client_id=raw["client_id"],
            access_token=raw["access_token"],
            token_type=raw.get("token_type", "Bearer"),
            refresh_token=raw.get("refresh_token"),
            client_secret=raw.get("client_secret"),
            scope=raw.get("scope"),
            expires_at=raw.get("expires_at"),
            updated_at=raw.get("updated_at", 0.0),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise OAuthStoreError("Corrupt OAuth token store entry (missing or invalid field).") from exc
    return _validate_record_fields(rec)


def _record_to_dict(rec: OAuthTokenRecord) -> dict[str, Any]:
    return {
        "resource": rec.resource,
        "issuer": rec.issuer,
        "token_endpoint": rec.token_endpoint,
        "client_id": rec.client_id,
        "access_token": rec.access_token,
        "token_type": rec.token_type,
        "refresh_token": rec.refresh_token,
        "client_secret": rec.client_secret,
        "scope": rec.scope,
        "expires_at": rec.expires_at,
        "updated_at": rec.updated_at,
    }


class OAuthTokenStore:
    """Lazy, thread-safe, atomic 0600 JSON store for OAuth 2.1 tokens."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path if path is not None else default_token_store_path()
        self._lock = threading.Lock()

    def _lock_path(self) -> Path:
        return self.path.with_name(f".{self.path.name}.lock")

    @contextmanager
    def _file_lock_unlocked(self) -> Iterator[None]:
        parent = self.path.parent
        created_parent = not parent.exists()
        parent.mkdir(parents=True, exist_ok=True)
        is_default_dir = parent.resolve(strict=False) == (Path.home() / ".taintseal").resolve(strict=False)
        if created_parent or is_default_dir:
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
        oflags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            lock_fd = os.open(str(self._lock_path()), oflags, 0o600)
        except OSError as exc:
            raise OAuthStoreError(f"Failed to open OAuth lockfile '{self._lock_path().name}' (symlink or unreadable).") from exc
        try:
            if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
                raise OAuthStoreError(f"OAuth lockfile '{self._lock_path().name}' must be a regular file.")
            try:
                os.fchmod(lock_fd, 0o600)
            except OSError:
                pass
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)

    def _read_entries_unlocked(self) -> dict[str, OAuthTokenRecord]:
        if not os.path.lexists(self.path):
            return {}
        oflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(self.path), oflags)
        except OSError as exc:
            raise OAuthStoreError(
                f"Failed to open OAuth token store '{self.path.name}' (symlink or unreadable)."
            ) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OAuthStoreError(f"OAuth token store '{self.path.name}' must be a regular file.")
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                fd = -1
                raw_text = fh.read()
        except OAuthStoreError:
            raise
        except (OSError, UnicodeDecodeError) as exc:
            raise OAuthStoreError(
                f"Failed to read OAuth token store '{self.path.name}' (corrupt or unreadable)."
            ) from exc
        finally:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise OAuthStoreError(f"Failed to read OAuth token store '{self.path.name}' (corrupt or unreadable).") from exc
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            raise OAuthStoreError(f"Invalid schema in OAuth token store '{self.path.name}'.")
        entries: dict[str, OAuthTokenRecord] = {}
        for k, v in data["entries"].items():
            rec = _record_from_dict(str(k), v)
            entries[rec.resource] = rec
        return entries

    def _write_entries_unlocked(self, entries: dict[str, OAuthTokenRecord]) -> None:
        parent = self.path.parent
        created_parent = not parent.exists()
        parent.mkdir(parents=True, exist_ok=True)
        is_default_dir = parent.resolve(strict=False) == (Path.home() / ".taintseal").resolve(strict=False)
        if created_parent or is_default_dir:
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
        payload = {
            "version": _STORE_SCHEMA_VERSION,
            "entries": {k: _record_to_dict(v) for k, v in sorted(entries.items())},
        }
        raw_bytes = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".oauth_tokens.", suffix=".tmp", dir=str(parent))
        tmp_path = Path(tmp_name)
        try:
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        except Exception:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            raise

    def get(self, resource_url: str) -> OAuthTokenRecord | None:
        key = canonicalize_resource_url(resource_url)
        with self._lock:
            entries = self._read_entries_unlocked()
            return entries.get(key)

    def has_token(self, resource_url: str) -> bool:
        return self.get(resource_url) is not None

    def list_entries(self) -> list[OAuthTokenRecord]:
        with self._lock:
            entries = self._read_entries_unlocked()
            return list(entries.values())

    def snapshot_entries(self) -> dict[str, OAuthTokenRecord]:
        """Read-only snapshot of existing entries for rollback (creates zero files)."""
        with self._lock:
            return dict(self._read_entries_unlocked())

    def save(self, record: OAuthTokenRecord) -> OAuthTokenRecord:
        validated = _validate_record_fields(record)
        with self._lock, self._file_lock_unlocked():
            entries = self._read_entries_unlocked()
            entries[validated.resource] = validated
            self._write_entries_unlocked(entries)
            return validated

    def delete(self, resource_url: str) -> bool:
        key = canonicalize_resource_url(resource_url)
        with self._lock:
            if not os.path.lexists(self.path):
                return False
            with self._file_lock_unlocked():
                entries = self._read_entries_unlocked()
                if key not in entries:
                    return False
                del entries[key]
                self._write_entries_unlocked(entries)
                return True

    def clear(self) -> int:
        with self._lock:
            if not os.path.lexists(self.path):
                return 0
            with self._file_lock_unlocked():
                entries = self._read_entries_unlocked()
                count = len(entries)
                if count > 0:
                    self._write_entries_unlocked({})
                return count

    def restore_entries(self, entries: dict[str, OAuthTokenRecord]) -> None:
        """Atomically restore a previously snapshotted entry map (used on audit failure rollback)."""
        with self._lock, self._file_lock_unlocked():
            self._write_entries_unlocked(entries)


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 30.0,
    ssl_context: ssl.SSLContext | None = None,
    max_bytes: int = _MAX_OAUTH_RESPONSE_BYTES,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a single bounded HTTP/HTTPS request with strict TLS and zero redirect following."""
    ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
    conn: http.client.HTTPConnection | None = None
    resp: http.client.HTTPResponse | None = None
    try:
        conn, target = _make_connection(url, timeout, ctx)
        req_hdrs = {"Accept": "application/json"}
        if headers:
            req_hdrs.update(headers)
        conn.request(method, target, body=body, headers=req_hdrs)
        resp = conn.getresponse()
        status = resp.status
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        if 300 <= status < 400:
            raise OAuthError(f"Refused HTTP redirect ({status}) from '{sanitize_url(url)}'; redirects are disabled.")
        raw = _read_bounded(resp, max_bytes=max_bytes)
        return status, resp_hdrs, raw
    except OAuthError:
        raise
    except FrameTooLargeError as exc:
        raise OAuthError(f"OAuth response from '{sanitize_url(url)}' exceeded maximum allowed size.") from exc
    except ssl.SSLCertVerificationError as exc:
        raise OAuthError(f"TLS certificate verification failed for '{sanitize_url(url)}'.") from exc
    except RemoteTransportError as exc:
        raise OAuthError(str(exc)) from exc
    except Exception as exc:
        raise OAuthError(f"OAuth HTTP request failed for '{sanitize_url(url)}': {type(exc).__name__}.") from exc
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _parse_json_body(raw: bytes, url: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OAuthError(f"Malformed JSON response from '{sanitize_url(url)}'.") from exc
    if not isinstance(parsed, dict):
        raise OAuthError(f"Expected JSON object from '{sanitize_url(url)}'.")
    return parsed


def discover_protected_resource_metadata(
    resource_url: str,
    *,
    www_authenticate: str | None = None,
    timeout: float = 30.0,
    ssl_context: ssl.SSLContext | None = None,
) -> ProtectedResourceMetadata:
    """Discover RFC 9728 Protected Resource Metadata with strict same-origin and SSRF checks."""
    canonical = canonicalize_resource_url(resource_url)
    parsed = urlsplit(canonical)
    target_is_loopback = is_loopback_host(parsed.hostname or "")
    validate_oauth_endpoint_url(
        canonical,
        allow_http_loopback=target_is_loopback,
        allow_loopback_host=target_is_loopback,
    )
    origin = _origin_string(canonical)
    target_path = parsed.path

    explicit_prm: str | None = None
    if www_authenticate:
        raw_prm = _extract_raw_www_auth_param(www_authenticate, "resource_metadata")
        if raw_prm:
            try:
                validate_remote_url(raw_prm)
                checked = assert_same_origin(canonical, raw_prm)
            except RemoteTransportError as exc:
                raise OAuthError(f"Rejected invalid or cross-origin resource_metadata URL: {sanitize_url(raw_prm)}") from exc
            explicit_prm = validate_oauth_endpoint_url(
                checked,
                allow_http_loopback=target_is_loopback,
                allow_loopback_host=target_is_loopback,
            )

    candidates: list[str] = []
    if explicit_prm is not None:
        candidates.append(explicit_prm)
    if target_path:
        candidates.append(f"{origin}/.well-known/oauth-protected-resource{target_path}")
    candidates.append(f"{origin}/.well-known/oauth-protected-resource")

    for idx, prm_url in enumerate(candidates):
        status, _, raw = _http_request("GET", prm_url, timeout=timeout, ssl_context=ssl_context)
        if status == 404:
            if explicit_prm is not None and idx == 0:
                raise OAuthError(f"Explicit resource_metadata URL returned HTTP 404: {sanitize_url(prm_url)}")
            continue
        if status != 200:
            raise OAuthError(f"Protected Resource Metadata returned HTTP {status}: {sanitize_url(prm_url)}")
        data = _parse_json_body(raw, prm_url)

        meta_resource = data.get("resource")
        if not isinstance(meta_resource, str) or not meta_resource.strip():
            raise OAuthError(
                f"Protected Resource Metadata missing required 'resource' field: {sanitize_url(prm_url)}"
            )
        canon_meta = canonicalize_resource_url(meta_resource)
        try:
            if _origin_tuple(canon_meta) != _origin_tuple(canonical):
                raise OAuthError(
                    f"Protected Resource Metadata origin mismatch for '{sanitize_url(prm_url)}'."
                )
        except RemoteTransportError as exc:
            raise OAuthError(str(exc)) from exc
        meta_path = urlsplit(canon_meta).path
        if meta_path and target_path != meta_path and not target_path.startswith(meta_path.rstrip("/") + "/"):
            raise OAuthError(
                f"Protected Resource Metadata resource path mismatch for '{sanitize_url(prm_url)}'."
            )

        raw_servers = data.get("authorization_servers")
        if not isinstance(raw_servers, list) or not raw_servers:
            raise OAuthError(
                f"Protected Resource Metadata missing authorization_servers: {sanitize_url(prm_url)}"
            )
        auth_servers: list[str] = []
        for s in raw_servers:
            if not isinstance(s, str) or not s.strip():
                raise OAuthError("Invalid authorization_servers entry in Protected Resource Metadata.")
            auth_servers.append(
                validate_oauth_endpoint_url(
                    s,
                    allow_http_loopback=target_is_loopback,
                    allow_loopback_host=target_is_loopback,
                )
            )
        scopes = (
            [str(sc) for sc in data["scopes_supported"] if isinstance(sc, str)]
            if isinstance(data.get("scopes_supported"), list)
            else []
        )
        return ProtectedResourceMetadata(
            resource=canonical,
            authorization_servers=auth_servers,
            scopes_supported=scopes,
        )

    return ProtectedResourceMetadata(resource=canonical, authorization_servers=[origin])


def discover_authorization_server_metadata(
    issuer_url: str,
    *,
    allow_http_loopback: bool = False,
    allow_loopback_host: bool = False,
    timeout: float = 30.0,
    ssl_context: ssl.SSLContext | None = None,
) -> AuthorizationServerMetadata:
    """Discover RFC 8414 / OIDC AS Metadata and enforce issuer match + mandatory PKCE S256."""
    validate_oauth_endpoint_url(
        issuer_url,
        allow_http_loopback=allow_http_loopback,
        allow_loopback_host=allow_loopback_host,
        allow_query=False,
    )
    origin = _origin_string(issuer_url)
    path = urlsplit(issuer_url).path.rstrip("/")
    if path:
        candidates = [
            f"{origin}/.well-known/oauth-authorization-server{path}",
            f"{origin}/.well-known/openid-configuration{path}",
            f"{origin}{path}/.well-known/openid-configuration",
        ]
    else:
        candidates = [
            f"{origin}/.well-known/oauth-authorization-server",
            f"{origin}/.well-known/openid-configuration",
        ]

    expected_issuer = _normalize_issuer(issuer_url)
    for meta_url in candidates:
        status, _, raw = _http_request("GET", meta_url, timeout=timeout, ssl_context=ssl_context)
        if status == 404:
            continue
        if status != 200:
            raise OAuthError(f"Authorization Server Metadata returned HTTP {status}: {sanitize_url(meta_url)}")
        data = _parse_json_body(raw, meta_url)
        raw_issuer = data.get("issuer")
        if not isinstance(raw_issuer, str) or not raw_issuer.strip():
            raise OAuthError(
                f"Authorization server metadata missing required 'issuer' field at '{sanitize_url(meta_url)}'."
            )
        validate_oauth_endpoint_url(
            raw_issuer,
            allow_http_loopback=allow_http_loopback,
            allow_loopback_host=allow_loopback_host,
            allow_query=False,
        )
        if _normalize_issuer(raw_issuer) != expected_issuer:
            raise OAuthError(
                f"Authorization server issuer mismatch at '{sanitize_url(meta_url)}'."
            )
        auth_ep = data.get("authorization_endpoint")
        token_ep = data.get("token_endpoint")
        if not isinstance(auth_ep, str) or not isinstance(token_ep, str):
            raise OAuthError("Authorization server metadata missing required endpoints.")
        auth_ep = validate_oauth_endpoint_url(
            auth_ep,
            allow_http_loopback=allow_http_loopback,
            allow_loopback_host=allow_loopback_host,
        )
        token_ep = validate_oauth_endpoint_url(
            token_ep,
            allow_http_loopback=allow_http_loopback,
            allow_loopback_host=allow_loopback_host,
        )
        reg_ep_raw = data.get("registration_endpoint")
        reg_ep: str | None = None
        if reg_ep_raw is not None:
            if not isinstance(reg_ep_raw, str):
                raise OAuthError("Invalid registration_endpoint in authorization server metadata.")
            reg_ep = validate_oauth_endpoint_url(
                reg_ep_raw,
                allow_http_loopback=allow_http_loopback,
                allow_loopback_host=allow_loopback_host,
            )
        methods = data.get("code_challenge_methods_supported")
        if not isinstance(methods, list) or "S256" not in methods:
            raise OAuthError("Authorization server does not advertise mandatory PKCE S256 support.")
        scopes = (
            [str(sc) for sc in data["scopes_supported"] if isinstance(sc, str)]
            if isinstance(data.get("scopes_supported"), list)
            else []
        )
        return AuthorizationServerMetadata(
            issuer=expected_issuer,
            authorization_endpoint=auth_ep,
            token_endpoint=token_ep,
            registration_endpoint=reg_ep,
            code_challenge_methods_supported=[str(m) for m in methods if isinstance(m, str)],
            scopes_supported=scopes,
        )

    raise OAuthError(f"Could not discover OAuth Authorization Server Metadata for '{sanitize_url(issuer_url)}'.")


def register_dynamic_client(
    registration_endpoint: str,
    redirect_uri: str,
    *,
    client_name: str = "TaintSeal MCP Proxy",
    allow_http_loopback: bool = False,
    allow_loopback_host: bool = False,
    timeout: float = 30.0,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[str, str | None]:
    """Perform RFC 7591 Dynamic Client Registration for a public PKCE client."""
    validate_oauth_endpoint_url(
        registration_endpoint,
        allow_http_loopback=allow_http_loopback,
        allow_loopback_host=allow_loopback_host,
    )
    payload = {
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
    body = json.dumps(payload).encode("utf-8")
    status, _, raw = _http_request(
        "POST",
        registration_endpoint,
        headers={"Content-Type": "application/json"},
        body=body,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    if status not in (200, 201):
        raise OAuthError(f"Dynamic client registration failed with HTTP {status}.")
    data = _parse_json_body(raw, registration_endpoint)
    client_id = data.get("client_id")
    if not isinstance(client_id, str) or not client_id.strip():
        raise OAuthError("Dynamic client registration response missing client_id.")
    secret = data.get("client_secret")
    if secret is not None and (not isinstance(secret, str) or not secret):
        secret = None
    return client_id.strip(), secret


def _probe_www_authenticate(
    canonical_url: str,
    *,
    timeout: float,
    ssl_context: ssl.SSLContext | None,
) -> str | None:
    try:
        init_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode("utf-8")
        status, hdrs, _ = _http_request(
            "POST",
            canonical_url,
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            body=init_body,
            timeout=min(timeout, 10.0),
            ssl_context=ssl_context,
        )
        if status == 401:
            return hdrs.get("www-authenticate")
    except OAuthError:
        pass
    return None


def _parse_token_response(
    raw: bytes,
    url: str,
    *,
    fallback_refresh_token: str | None = None,
    fallback_scope: str | None = None,
) -> tuple[str, str | None, str | None, float | None]:
    data = _parse_json_body(raw, url)
    access_token = data.get("access_token")
    if not isinstance(access_token, str) or not _is_safe_header_value(access_token):
        raise OAuthError("OAuth token endpoint returned missing or unsafe access_token.")
    token_type = data.get("token_type", "Bearer")
    if not isinstance(token_type, str) or token_type.lower() != "bearer":
        raise OAuthError("OAuth token endpoint returned unsupported token_type (expected Bearer).")
    refresh_raw = data.get("refresh_token")
    if refresh_raw is None:
        refresh_token = fallback_refresh_token
    elif isinstance(refresh_raw, str) and refresh_raw:
        refresh_token = refresh_raw
    else:
        raise OAuthError("OAuth token endpoint returned invalid refresh_token.")
    scope_raw = data.get("scope")
    scope = scope_raw if isinstance(scope_raw, str) and scope_raw else fallback_scope
    expires_raw = data.get("expires_in")
    expires_at: float | None = None
    if expires_raw is not None:
        if isinstance(expires_raw, bool) or not isinstance(expires_raw, (int, float)):
            raise OAuthError("OAuth token endpoint returned invalid expires_in.")
        if math.isfinite(expires_raw) and expires_raw > 0:
            expires_at = time.time() + float(expires_raw)
    return access_token, refresh_token, scope, expires_at


def _post_token_form(
    token_endpoint: str,
    form: dict[str, str],
    *,
    timeout: float,
    ssl_context: ssl.SSLContext | None,
) -> bytes:
    body = urlencode(form).encode("ascii")
    status, _, raw = _http_request(
        "POST",
        token_endpoint,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=body,
        timeout=timeout,
        ssl_context=ssl_context,
    )
    if status != 200:
        err_code = ""
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(parsed, dict) and parsed.get("error") is not None:
                err_code = f" ({_sanitize_error_code(parsed['error'])})"
        except json.JSONDecodeError:
            pass
        raise OAuthError(f"OAuth token endpoint returned HTTP {status}{err_code}.")
    return raw


def login_oauth(
    url: str,
    store: OAuthTokenStore,
    *,
    scope: str | None = None,
    client_id: str | None = None,
    client_secret: str | None = None,
    open_browser: bool = True,
    login_timeout: float = 180.0,
    http_timeout: float = 30.0,
    ssl_context: ssl.SSLContext | None = None,
    on_authorize_url: Callable[[str], None] | None = None,
) -> OAuthTokenRecord:
    """Run interactive OAuth 2.1 Authorization Code + PKCE S256 login via ephemeral 127.0.0.1:0 callback."""
    canonical = canonicalize_resource_url(url)
    if client_id is not None and not client_id.strip():
        raise OAuthError("OAuth client_id must be a non-empty string.")
    target_is_loopback = is_loopback_host(urlsplit(canonical).hostname or "")
    validate_oauth_endpoint_url(
        canonical,
        allow_http_loopback=target_is_loopback,
        allow_loopback_host=target_is_loopback,
    )

    www_auth = _probe_www_authenticate(canonical, timeout=http_timeout, ssl_context=ssl_context)
    effective_scope = scope
    if effective_scope is None and www_auth:
        wa = parse_www_authenticate(www_auth)
        if wa.get("scope"):
            effective_scope = wa["scope"]

    prm = discover_protected_resource_metadata(
        canonical,
        www_authenticate=www_auth,
        timeout=http_timeout,
        ssl_context=ssl_context,
    )
    issuer_url = prm.authorization_servers[0]
    as_meta = discover_authorization_server_metadata(
        issuer_url,
        allow_http_loopback=target_is_loopback,
        allow_loopback_host=target_is_loopback,
        timeout=http_timeout,
        ssl_context=ssl_context,
    )

    state = secrets.token_urlsafe(32)
    verifier, challenge = generate_pkce_pair()
    done_event = threading.Event()
    result: dict[str, str | None] = {"code": None, "error": None}

    class _CallbackHandler(http.server.BaseHTTPRequestHandler):
        timeout = 5.0

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            if parsed.path != "/callback":
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if done_event.is_set():
                self.send_response(409)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            params = parse_qs(parsed.query, keep_blank_values=True)
            for dup_key in ("state", "code", "error"):
                if len(params.get(dup_key, [])) > 1:
                    result["error"] = f"OAuth callback contains duplicate '{dup_key}' parameter."
                    body = b"<html><body><h1>Authentication failed</h1><p>Duplicate OAuth callback parameter.</p></body></html>"
                    self.send_response(400)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    done_event.set()
                    return
            recv_state = (params.get("state") or [""])[0]
            if not hmac.compare_digest(recv_state.encode("utf-8"), state.encode("utf-8")):
                result["error"] = "OAuth callback state mismatch (possible CSRF)."
                body = b"<html><body><h1>Authentication failed</h1><p>Invalid OAuth state parameter.</p></body></html>"
                self.send_response(400)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                done_event.set()
                return
            oauth_err = (params.get("error") or [""])[0]
            if oauth_err:
                result["error"] = f"OAuth authorization rejected by server: {_sanitize_error_code(oauth_err)}"
                body = b"<html><body><h1>Authentication failed</h1><p>Authorization was denied.</p></body></html>"
                self.send_response(400)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                done_event.set()
                return
            code = (params.get("code") or [""])[0]
            if not code:
                result["error"] = "OAuth callback missing authorization code."
                body = b"<html><body><h1>Authentication failed</h1><p>Missing authorization code.</p></body></html>"
                self.send_response(400)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                done_event.set()
                return
            result["code"] = code
            body = b"<html><body><h1>Authentication complete</h1><p>You may close this window and return to TaintSeal.</p></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            done_event.set()

    class _CallbackServer(http.server.ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    cb_srv = _CallbackServer(("127.0.0.1", 0), _CallbackHandler)
    cb_port = cb_srv.server_address[1]
    redirect_uri = f"http://127.0.0.1:{cb_port}/callback"
    cb_thread: threading.Thread | None = None
    try:
        resolved_client_id = client_id
        resolved_client_secret = client_secret
        if resolved_client_id is None:
            if not as_meta.registration_endpoint:
                raise OAuthError(
                    "Authorization server does not support RFC 7591 dynamic client registration; pass --client-id."
                )
            resolved_client_id, resolved_client_secret = register_dynamic_client(
                as_meta.registration_endpoint,
                redirect_uri,
                allow_http_loopback=target_is_loopback,
                allow_loopback_host=target_is_loopback,
                timeout=http_timeout,
                ssl_context=ssl_context,
            )

        auth_params: dict[str, str] = {
            "response_type": "code",
            "client_id": resolved_client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "resource": canonical,
        }
        if effective_scope:
            auth_params["scope"] = effective_scope
        sep = "&" if "?" in as_meta.authorization_endpoint else "?"
        auth_url = f"{as_meta.authorization_endpoint}{sep}{urlencode(auth_params)}"

        cb_thread = threading.Thread(target=cb_srv.serve_forever, daemon=True)
        cb_thread.start()

        if on_authorize_url is not None:
            on_authorize_url(auth_url)
        if open_browser:
            try:
                webbrowser.open(auth_url)
            except Exception:
                pass

        if not done_event.wait(timeout=login_timeout):
            raise OAuthError("Timed out waiting for OAuth browser callback.")
        if result["error"] is not None:
            raise OAuthError(result["error"])
        code = result["code"]
        if code is None:
            raise OAuthError("OAuth callback completed without an authorization code.")
    finally:
        if cb_thread is not None and cb_thread.is_alive():
            cb_srv.shutdown()
            cb_thread.join(timeout=2.0)
        cb_srv.server_close()

    token_form: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": resolved_client_id,
        "code_verifier": verifier,
        "resource": canonical,
    }
    if resolved_client_secret:
        token_form["client_secret"] = resolved_client_secret

    raw_token = _post_token_form(
        as_meta.token_endpoint,
        token_form,
        timeout=http_timeout,
        ssl_context=ssl_context,
    )
    access_token, refresh_token, final_scope, expires_at = _parse_token_response(
        raw_token,
        as_meta.token_endpoint,
        fallback_scope=effective_scope,
    )
    record = OAuthTokenRecord(
        resource=canonical,
        issuer=as_meta.issuer,
        token_endpoint=as_meta.token_endpoint,
        client_id=resolved_client_id,
        access_token=access_token,
        token_type="Bearer",  # noqa: S106  # OAuth 2.1 Bearer scheme identifier
        refresh_token=refresh_token,
        client_secret=resolved_client_secret,
        scope=final_scope,
        expires_at=expires_at,
        updated_at=time.time(),
    )
    return store.save(record)


def refresh_oauth_token(
    record: OAuthTokenRecord,
    store: OAuthTokenStore,
    *,
    timeout: float = 30.0,
    ssl_context: ssl.SSLContext | None = None,
) -> OAuthTokenRecord:
    """Silently refresh an OAuth 2.1 access token with RFC 8707 resource binding."""
    if not record.refresh_token:
        raise OAuthError("No refresh_token available for silent OAuth refresh.")
    canonical = canonicalize_resource_url(record.resource)
    target_is_loopback = is_loopback_host(urlsplit(canonical).hostname or "")
    validate_oauth_endpoint_url(
        canonical,
        allow_http_loopback=target_is_loopback,
        allow_loopback_host=target_is_loopback,
    )
    token_ep = validate_oauth_endpoint_url(
        record.token_endpoint,
        allow_http_loopback=target_is_loopback,
        allow_loopback_host=target_is_loopback,
    )
    form: dict[str, str] = {
        "grant_type": "refresh_token",
        "refresh_token": record.refresh_token,
        "client_id": record.client_id,
        "resource": canonical,
    }
    if record.client_secret:
        form["client_secret"] = record.client_secret
    raw_token = _post_token_form(token_ep, form, timeout=timeout, ssl_context=ssl_context)
    access_token, refresh_token, scope, expires_at = _parse_token_response(
        raw_token,
        token_ep,
        fallback_refresh_token=record.refresh_token,
        fallback_scope=record.scope,
    )
    updated = OAuthTokenRecord(
        resource=canonical,
        issuer=record.issuer,
        token_endpoint=token_ep,
        client_id=record.client_id,
        access_token=access_token,
        token_type="Bearer",  # noqa: S106  # OAuth 2.1 Bearer scheme identifier
        refresh_token=refresh_token,
        client_secret=record.client_secret,
        scope=scope,
        expires_at=expires_at,
        updated_at=time.time(),
    )
    return store.save(updated)
