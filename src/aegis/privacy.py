"""Default-deny privacy boundary, authoritative SessionState, ApprovalGrant, and transport gate.

Core invariant: NO private log information (or unknown-origin data) can ever reach an
external AI or third-party MCP service through AegisMCP. Enforced in code independently
of model instructions. External integrations are OFF by default.
"""

from __future__ import annotations

import enum
import hashlib
import http.client
import json
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .common import WORK, now

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
REFERENCE_HOST = "mcfp.felk.cvut.cz"
MAX_PUBLIC_BODY_BYTES = 32_768
MAX_PUBLIC_RESPONSE_BYTES = 2_600_000
MAX_AUDIT_READ_BYTES = 2_000_000
AUDIT_DECISIONS = frozenset({"BLOCKED", "APPROVED", "ATTEMPTED", "SUCCEEDED", "FAILED", "DIAGNOSTIC"})

_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"'<>|,;)]+")
_POSIX_PATH_RE = re.compile(r"(?<![:/\w])/(?:Users|home|tmp|var|etc|opt|mnt)/[^\s\"'<>|,;)]+")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_SECRET_RE = re.compile(r"(?i)\b(sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|ghp_[A-Za-z0-9]{16,}|x-api-key['\"]?\s*[:=]\s*['\"]?[^\s'\"]+)")
_URL_CREDS_RE = re.compile(r"(https?://)[^/@\s]+@")
_URL_QUERY_RE = re.compile(r"(https?://[^\s?#]+)\?[^\s#]*")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class SessionMode(str, enum.Enum):
    PRIVATE_OFFLINE = "PRIVATE_OFFLINE"
    REFERENCE_SETUP = "REFERENCE_SETUP"
    PUBLIC_HELP = "PUBLIC_HELP"


class DataOrigin(str, enum.Enum):
    PUBLIC_SYNTHETIC = "PUBLIC_SYNTHETIC"
    PUBLIC_REFERENCE = "PUBLIC_REFERENCE"
    PRIVATE = "PRIVATE"
    UNKNOWN = "UNKNOWN"

    @property
    def is_private(self) -> bool:
        """Unknown origin fails closed as private."""
        return self in (DataOrigin.PRIVATE, DataOrigin.UNKNOWN)


def inherit_origin(*origins: DataOrigin | str | None) -> DataOrigin:
    """Any derivative of private or unknown data inherits PRIVATE status."""
    resolved = []
    for o in origins:
        if o is None:
            return DataOrigin.PRIVATE
        try:
            d = o if isinstance(o, DataOrigin) else DataOrigin(str(o))
        except ValueError:
            return DataOrigin.PRIVATE
        if d.is_private:
            return DataOrigin.PRIVATE
        resolved.append(d)
    if not resolved:
        return DataOrigin.PRIVATE
    if DataOrigin.PUBLIC_REFERENCE in resolved:
        return DataOrigin.PUBLIC_REFERENCE
    return DataOrigin.PUBLIC_SYNTHETIC


def sanitize_error_message(text: object, *, max_len: int = 300) -> str:
    """Redact secrets, URL credentials, query strings, and local filesystem paths from error text."""
    s = str(text or "")
    s = _CTRL_RE.sub(" ", s)
    s = _URL_CREDS_RE.sub(r"\1[redacted]@", s)
    s = _URL_QUERY_RE.sub(r"\1?[redacted]", s)
    s = _BEARER_RE.sub(r"\1 [redacted]", s)
    s = _SECRET_RE.sub("[redacted-key]", s)
    s = _WIN_PATH_RE.sub("[local-path]", s)
    s = _POSIX_PATH_RE.sub("[local-path]", s)
    s = " ".join(s.split())
    return s[:max_len]


def canonical_origin(url: str) -> str:
    """Return canonical scheme://host[:port] origin without credentials, path, or query."""
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return ""
    if not scheme or not host:
        return ""
    host_fmt = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else (80 if scheme == "http" else None)
    if port is not None and port != default_port:
        return f"{scheme}://{host_fmt}:{port}"
    return f"{scheme}://{host_fmt}"


def canonical_destination(url: str) -> str:
    """Return canonical scheme://host[:port]/path destination (no query, fragment, or creds)."""
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
    except ValueError:
        return ""
    origin = canonical_origin(url)
    if not origin:
        return ""
    path = parsed.path or "/"
    return f"{origin}{path}"


def payload_digest(body: bytes | None) -> str:
    """Return lowercase SHA-256 hex digest of canonical non-secret request body, or '' if None."""
    if body is None:
        return ""
    return hashlib.sha256(body).hexdigest()


class PrivacyError(PermissionError):
    """Raised when a network or cross-session action violates the privacy policy."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> Any:
        raise PrivacyError("Redirects are prohibited by AegisMCP network policy")


@dataclass(frozen=True)
class ApprovalGrant:
    """Expiring, bounded-use approval bound to session generation, operation, destination, and content."""

    grant_id: str
    session_gen: int
    mode: SessionMode
    operation: str
    destination: str
    model_id: str = ""
    payload_sha256: str = ""
    max_tokens: int = 0
    timeout_seconds: int = 30
    max_response_bytes: int = MAX_PUBLIC_RESPONSE_BYTES
    max_uses: int = 1
    issued_at: float = 0.0
    expires_at: float = 0.0
    allowed_tools: tuple[str, ...] = ()
    allowed_sequence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "session_gen": self.session_gen,
            "mode": self.mode.value,
            "operation": self.operation,
            "destination": self.destination,
            "model_id": self.model_id,
            "payload_sha256": self.payload_sha256,
            "max_tokens": self.max_tokens,
            "timeout_seconds": self.timeout_seconds,
            "max_response_bytes": self.max_response_bytes,
            "max_uses": self.max_uses,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "allowed_tools": list(self.allowed_tools),
            "allowed_sequence": list(self.allowed_sequence),
        }

    @classmethod
    def from_dict(cls, raw: Any) -> ApprovalGrant | None:
        if not isinstance(raw, dict):
            return None
        try:
            mode = SessionMode(str(raw["mode"]))
            return cls(
                grant_id=str(raw["grant_id"]),
                session_gen=int(raw["session_gen"]),
                mode=mode,
                operation=str(raw["operation"]),
                destination=str(raw["destination"]),
                model_id=str(raw.get("model_id", "")),
                payload_sha256=str(raw.get("payload_sha256", "")),
                max_tokens=int(raw.get("max_tokens", 0)),
                timeout_seconds=int(raw.get("timeout_seconds", 30)),
                max_response_bytes=int(raw.get("max_response_bytes", MAX_PUBLIC_RESPONSE_BYTES)),
                max_uses=max(1, min(10, int(raw.get("max_uses", 1)))),
                issued_at=float(raw.get("issued_at", 0.0)),
                expires_at=float(raw.get("expires_at", 0.0)),
                allowed_tools=tuple(str(t) for t in raw.get("allowed_tools", ())),
                allowed_sequence=tuple(str(s) for s in raw.get("allowed_sequence", ())),
            )
        except (KeyError, TypeError, ValueError):
            return None


class SessionState:
    """Authoritative in-memory session state shared by GUI, pages, TaskRunner, and worker snapshots."""

    def __init__(self, *, mode: SessionMode = SessionMode.PRIVATE_OFFLINE) -> None:
        self._lock = threading.RLock()
        self._mode: SessionMode = mode
        self._generation: int = 1
        self._private_workspace_active: bool = mode == SessionMode.PRIVATE_OFFLINE
        self._transitioning: bool = False
        self._transition_reason: str = ""
        self._grants: dict[str, ApprovalGrant] = {}
        self._used_counts: dict[str, int] = {}
        self._enabled_providers: dict[str, bool] = {}
        self._enabled_mcp: dict[str, bool] = {}

    @property
    def mode(self) -> SessionMode:
        with self._lock:
            return self._mode

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    @property
    def private_workspace_active(self) -> bool:
        with self._lock:
            return self._private_workspace_active

    @property
    def transitioning(self) -> bool:
        with self._lock:
            return self._transitioning

    @property
    def transition_reason(self) -> str:
        with self._lock:
            return self._transition_reason

    def set_integration_flags(
        self,
        *,
        providers: dict[str, bool] | None = None,
        mcp: dict[str, bool] | None = None,
    ) -> None:
        with self._lock:
            if providers is not None:
                self._enabled_providers = {str(k): bool(v) for k, v in providers.items()}
            if mcp is not None:
                self._enabled_mcp = {str(k): bool(v) for k, v in mcp.items()}

    def is_provider_enabled(self, provider_id: str) -> bool:
        with self._lock:
            return bool(self._enabled_providers.get(provider_id, False))

    def is_mcp_enabled(self, conn_id: str) -> bool:
        with self._lock:
            return bool(self._enabled_mcp.get(conn_id, False))

    def begin_transition(self, target_mode: SessionMode, reason: str = "") -> int:
        """Start an exclusive mode transition: increment generation and revoke every active grant."""
        with self._lock:
            self._generation += 1
            self._grants.clear()
            self._used_counts.clear()
            self._transitioning = True
            self._transition_reason = f"Switching to {target_mode.value}" + (f": {reason}" if reason else "")
            return self._generation

    def complete_transition(
        self,
        target_mode: SessionMode,
        *,
        private_workspace_active: bool | None = None,
    ) -> None:
        with self._lock:
            self._mode = target_mode
            if private_workspace_active is None:
                self._private_workspace_active = target_mode == SessionMode.PRIVATE_OFFLINE
            else:
                self._private_workspace_active = bool(private_workspace_active)
            self._transitioning = False
            self._transition_reason = ""
            self._grants.clear()
            self._used_counts.clear()

    def abort_transition(self, reason: str = "") -> None:
        """Fail closed on incomplete transition: stay locked offline and keep grants revoked."""
        with self._lock:
            self._grants.clear()
            self._used_counts.clear()
            self._transitioning = True
            self._transition_reason = sanitize_error_message(reason or "Mode transition incomplete", max_len=160)

    def revoke_all_grants(self) -> int:
        with self._lock:
            n = len(self._grants)
            self._grants.clear()
            self._used_counts.clear()
            return n

    def issue_grant(
        self,
        *,
        operation: str,
        url: str,
        model_id: str = "",
        body: bytes | None = None,
        max_tokens: int = 0,
        timeout_seconds: int = 30,
        max_response_bytes: int = MAX_PUBLIC_RESPONSE_BYTES,
        max_uses: int = 1,
        ttl_seconds: int = 120,
        allowed_tools: tuple[str, ...] = (),
        allowed_sequence: tuple[str, ...] = (),
    ) -> ApprovalGrant:
        """Issue an expiring grant bound to current generation, mode, destination, and content."""
        with self._lock:
            if self._transitioning:
                raise PrivacyError("Cannot issue approval while a session transition is active")
            if self._mode == SessionMode.PRIVATE_OFFLINE or self._private_workspace_active:
                raise PrivacyError("Cannot issue network approval in PRIVATE_OFFLINE mode")
            dest = canonical_destination(url)
            if not dest:
                raise PrivacyError("Cannot issue approval for an invalid destination URL")
            now_ts = time.time()
            ttl = max(1, min(300, int(ttl_seconds)))
            grant = ApprovalGrant(
                grant_id=secrets.token_hex(12),
                session_gen=self._generation,
                mode=self._mode,
                operation=str(operation),
                destination=dest,
                model_id=str(model_id or ""),
                payload_sha256=payload_digest(body),
                max_tokens=max(0, min(4096, int(max_tokens))),
                timeout_seconds=max(1, min(120, int(timeout_seconds))),
                max_response_bytes=max(1024, min(MAX_PUBLIC_RESPONSE_BYTES, int(max_response_bytes))),
                max_uses=max(1, min(10, int(max_uses))),
                issued_at=now_ts,
                expires_at=now_ts + ttl,
                allowed_tools=tuple(allowed_tools),
                allowed_sequence=tuple(allowed_sequence),
            )
            self._grants[grant.grant_id] = grant
            self._used_counts[grant.grant_id] = 0
            return grant

    def consume_grant(self, grant_id: str) -> ApprovalGrant | None:
        """Return and decrement a grant locally (single-use tracking inside the parent session)."""
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None:
                return None
            if time.time() > grant.expires_at or grant.session_gen != self._generation:
                self._grants.pop(grant_id, None)
                self._used_counts.pop(grant_id, None)
                return None
            used = self._used_counts.get(grant_id, 0)
            if used >= grant.max_uses:
                self._grants.pop(grant_id, None)
                self._used_counts.pop(grant_id, None)
                return None
            self._used_counts[grant_id] = used + 1
            if self._used_counts[grant_id] >= grant.max_uses:
                self._grants.pop(grant_id, None)
                self._used_counts.pop(grant_id, None)
            return grant

    def snapshot(self, *, grant: ApprovalGrant | None = None, consume: bool = True) -> dict[str, Any]:
        """Create an immutable serializable snapshot for worker processes."""
        with self._lock:
            grant_dict: dict[str, Any] | None = None
            if grant is not None:
                if consume:
                    checked = self.consume_grant(grant.grant_id)
                    grant_dict = checked.to_dict() if checked is not None else None
                else:
                    if (
                        grant.grant_id in self._grants
                        and time.time() <= grant.expires_at
                        and grant.session_gen == self._generation
                    ):
                        grant_dict = grant.to_dict()
            return {
                "mode": self._mode.value,
                "generation": self._generation,
                "private_workspace_active": self._private_workspace_active,
                "transitioning": self._transitioning,
                "enabled_providers": dict(self._enabled_providers),
                "enabled_mcp": dict(self._enabled_mcp),
                "grant": grant_dict,
            }


class TransportOutcomeError(RuntimeError):
    """Raised when HTTP transport completes with an error status while preserving its receipt."""

    def __init__(self, message: str, *, receipt: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.receipt: dict[str, Any] = dict(receipt) if isinstance(receipt, dict) else {}


@dataclass(frozen=True)
class SafeResponse:
    status: int
    body: bytes
    headers: dict[str, str]
    receipt: dict[str, Any] = field(default_factory=dict)


def _audit_file(work: Path) -> Path:
    p = Path(work) / "logs" / "privacy_audit.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def record_audit(
    work: Path,
    *,
    mode: SessionMode,
    purpose: str,
    decision: str,
    reason: str,
    host: str = "",
    method: str = "",
    grant_id: str = "",
    origin: str = "",
    transport_outcome: str = "",
) -> dict[str, Any]:
    """Append a sanitized policy decision record (never payloads, secrets, or paths)."""
    dec = decision if decision in AUDIT_DECISIONS else "BLOCKED"
    entry: dict[str, Any] = {
        "time_utc": now(),
        "mode": mode.value,
        "purpose": str(purpose)[:40],
        "host": str(host)[:120],
        "method": str(method)[:12],
        "decision": dec,
        "reason": sanitize_error_message(reason, max_len=160),
    }
    if grant_id:
        entry["grant_id"] = str(grant_id)[:24]
    if origin:
        entry["origin"] = str(origin)[:24]
    if transport_outcome:
        entry["transport_outcome"] = str(transport_outcome)[:32]
    try:
        with _audit_file(work).open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass
    return entry


def read_audit(work: Path = WORK, limit: int = 100, *, max_bytes: int = MAX_AUDIT_READ_BYTES) -> list[dict[str, Any]]:
    """Bounded tail-read of privacy_audit.jsonl so arbitrarily large logs cannot exhaust RAM."""
    path = Path(work) / "logs" / "privacy_audit.jsonl"
    if not path.is_file():
        return []
    lim = max(1, min(1000, int(limit)))
    cap = max(4096, min(MAX_AUDIT_READ_BYTES, int(max_bytes)))
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > cap:
                fh.seek(size - cap)
                raw = fh.read()
                # Drop potentially truncated first line.
                nl = raw.find(b"\n")
                if nl >= 0:
                    raw = raw[nl + 1 :]
            else:
                raw = fh.read()
    except OSError:
        return []
    lines = raw.decode("utf-8", errors="replace").splitlines()
    out: list[dict[str, Any]] = []
    for line in lines[-lim:]:
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                out.append(obj)
        except json.JSONDecodeError:
            continue
    return out


def prune_audit(work: Path = WORK, retention_days: int = 30) -> int:
    """Enforce retention policy ONLY on privacy_audit.jsonl (never touches runs, cache, or user data)."""
    path = Path(work) / "logs" / "privacy_audit.jsonl"
    if not path.is_file():
        return 0
    days = max(1, min(365, int(retention_days)))
    cutoff = datetime.now(UTC) - timedelta(days=days)
    kept: list[str] = []
    removed = 0
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    for line in lines:
        try:
            obj = json.loads(line)
            ts = obj.get("time_utc", "")
            dt = datetime.fromisoformat(str(ts))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            if dt >= cutoff:
                kept.append(line)
            else:
                removed += 1
        except (json.JSONDecodeError, ValueError, TypeError):
            removed += 1
    if removed > 0:
        try:
            path.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
        except OSError:
            return 0
    return removed


def clear_audit(work: Path = WORK) -> None:
    path = Path(work) / "logs" / "privacy_audit.jsonl"
    if path.is_file():
        path.unlink()


class NetworkPolicy:
    """Shared default-deny network boundary enforced at final transport execution."""

    def __init__(
        self,
        *,
        mode: SessionMode = SessionMode.PRIVATE_OFFLINE,
        private_workspace_active: bool = True,
        work: Path = WORK,
        session_gen: int = 1,
        grant: ApprovalGrant | None = None,
        require_grant: bool = False,
        enabled: bool = True,
        transitioning: bool = False,
    ) -> None:
        self.mode = mode
        self.private_workspace_active = private_workspace_active
        self.work = Path(work)
        self.session_gen = int(session_gen)
        self.grant = grant
        self.require_grant = bool(require_grant)
        self.enabled = bool(enabled)
        self.transitioning = bool(transitioning)
        self._uses_consumed = 0
        self._lock = threading.RLock()

    @classmethod
    def from_snapshot(
        cls,
        snapshot: dict[str, Any] | None,
        *,
        work: Path = WORK,
        require_grant: bool = True,
        integration_key: str | None = None,
    ) -> NetworkPolicy:
        """Build a strict NetworkPolicy from a serialized SessionState snapshot (fails closed)."""
        if not isinstance(snapshot, dict):
            return cls(
                mode=SessionMode.PRIVATE_OFFLINE,
                private_workspace_active=True,
                work=work,
                require_grant=True,
                enabled=False,
            )
        try:
            mode = SessionMode(str(snapshot.get("mode", SessionMode.PRIVATE_OFFLINE.value)))
        except ValueError:
            mode = SessionMode.PRIVATE_OFFLINE
        transitioning = bool(snapshot.get("transitioning", False))
        private_active = bool(snapshot.get("private_workspace_active", True))
        session_gen = int(snapshot.get("generation", 0) or 0)
        grant = ApprovalGrant.from_dict(snapshot.get("grant"))
        enabled = True
        if integration_key:
            kind, _, ident = integration_key.partition(":")
            if kind == "provider":
                enabled = bool((snapshot.get("enabled_providers") or {}).get(ident, False))
            elif kind == "mcp":
                enabled = bool((snapshot.get("enabled_mcp") or {}).get(ident, False))
            else:
                enabled = False
        return cls(
            mode=mode,
            private_workspace_active=private_active,
            work=work,
            session_gen=session_gen,
            grant=grant,
            require_grant=require_grant,
            enabled=enabled,
            transitioning=transitioning,
        )

    def _deny(
        self,
        purpose: str,
        reason: str,
        host: str = "",
        method: str = "",
        *,
        origin: str = "",
        audit: bool = True,
    ) -> None:
        if audit:
            record_audit(
                self.work,
                mode=self.mode,
                purpose=purpose,
                decision="BLOCKED",
                reason=reason,
                host=host,
                method=method,
                grant_id=self.grant.grant_id if self.grant else "",
                origin=origin,
                transport_outcome="not_sent",
            )
        raise PrivacyError(reason)

    def validate_request(
        self,
        *,
        url: str,
        method: str,
        purpose: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        local_only: bool = False,
        origin: DataOrigin | None = None,
        timeout: int = 30,
        max_response_bytes: int = MAX_PUBLIC_RESPONSE_BYTES,
        model_id: str = "",
        allow_remote_http_for_test: bool = False,
        audit_blocks: bool = True,
    ) -> urllib.parse.ParseResult:
        method_u = method.upper().strip()
        try:
            parsed = urllib.parse.urlparse(str(url or "").strip())
            host = (parsed.hostname or "").lower()
            scheme = (parsed.scheme or "").lower()
            _ = parsed.port
        except ValueError:
            self._deny(purpose, "Malformed destination URL", "", method_u, origin=str(origin or "MISSING"), audit=audit_blocks)
        origin_val = origin.value if isinstance(origin, DataOrigin) else ("MISSING" if origin is None else str(origin))

        # Fail closed if data origin is missing, private, or unknown.
        if not isinstance(origin, DataOrigin) or origin.is_private:
            self._deny(
                purpose,
                "Private or unknown-origin data cannot leave local execution",
                host,
                method_u,
                origin=origin_val,
                audit=audit_blocks,
            )

        if self.transitioning:
            self._deny(
                purpose,
                "Session mode transition in progress; network egress blocked",
                host,
                method_u,
                origin=origin_val,
                audit=audit_blocks,
            )

        # No network activity whatsoever while a private workspace is active.
        if self.private_workspace_active:
            self._deny(
                purpose,
                "Network egress is prohibited while a private workspace is active",
                host,
                method_u,
                origin=origin_val,
                audit=audit_blocks,
            )

        if self.mode == SessionMode.PRIVATE_OFFLINE:
            self._deny(
                purpose,
                "Application is in PRIVATE_OFFLINE mode",
                host,
                method_u,
                origin=origin_val,
                audit=audit_blocks,
            )

        if not self.enabled:
            self._deny(
                purpose,
                "Integration is disabled in settings",
                host,
                method_u,
                origin=origin_val,
                audit=audit_blocks,
            )

        if method_u not in ("GET", "POST"):
            self._deny(purpose, f"Unsupported HTTP method: {method_u}", host, method_u, origin=origin_val, audit=audit_blocks)

        if not host:
            self._deny(purpose, "Missing destination host", host, method_u, origin=origin_val, audit=audit_blocks)

        if parsed.username or parsed.password:
            self._deny(purpose, "URL embedded credentials are prohibited", host, method_u, origin=origin_val, audit=audit_blocks)

        if body is not None and len(body) > MAX_PUBLIC_BODY_BYTES:
            self._deny(purpose, "Request body exceeds public size limit", host, method_u, origin=origin_val, audit=audit_blocks)

        if headers:
            for k, val in headers.items():
                if "\r" in str(k) or "\n" in str(k) or "\r" in str(val) or "\n" in str(val):
                    self._deny(purpose, "Invalid header characters", host, method_u, origin=origin_val, audit=audit_blocks)

        if self.mode == SessionMode.REFERENCE_SETUP:
            if purpose != "reference_download":
                self._deny(
                    purpose,
                    "Only manifest-verified reference downloads allowed in REFERENCE_SETUP",
                    host,
                    method_u,
                    origin=origin_val,
                    audit=audit_blocks,
                )
            if scheme != "https" or host != REFERENCE_HOST or method_u != "GET":
                self._deny(
                    purpose,
                    "Reference download restricted to fixed HTTPS CTU host",
                    host,
                    method_u,
                    origin=origin_val,
                    audit=audit_blocks,
                )
            if parsed.query or body:
                self._deny(
                    purpose,
                    "Reference download cannot include query or body",
                    host,
                    method_u,
                    origin=origin_val,
                    audit=audit_blocks,
                )
        elif self.mode == SessionMode.PUBLIC_HELP:
            if purpose not in ("public_help", "provider_test", "provider_discover", "mcp_http"):
                self._deny(
                    purpose,
                    f"Unauthorized purpose in PUBLIC_HELP: {purpose}",
                    host,
                    method_u,
                    origin=origin_val,
                    audit=audit_blocks,
                )
            is_loopback = host in LOOPBACK_HOSTS
            if local_only and not is_loopback:
                self._deny(
                    purpose,
                    "Local provider endpoint must stay on loopback (127.0.0.1/::1/localhost)",
                    host,
                    method_u,
                    origin=origin_val,
                    audit=audit_blocks,
                )
            if is_loopback:
                if scheme not in ("http", "https"):
                    self._deny(purpose, "Loopback endpoint requires http or https", host, method_u, origin=origin_val, audit=audit_blocks)
            else:
                if scheme != "https" and not allow_remote_http_for_test:
                    self._deny(purpose, "Remote endpoints require verified HTTPS TLS", host, method_u, origin=origin_val, audit=audit_blocks)
        else:
            self._deny(purpose, "Unrecognized session mode (fail closed)", host, method_u, origin=origin_val, audit=audit_blocks)

        # Grant validation (mandatory whenever require_grant=True or a grant is attached).
        if self.require_grant or self.grant is not None:
            g = self.grant
            if g is None:
                self._deny(purpose, "Missing explicit user approval grant", host, method_u, origin=origin_val, audit=audit_blocks)
            assert g is not None
            if time.time() > g.expires_at:
                self._deny(purpose, "Approval grant expired", host, method_u, origin=origin_val, audit=audit_blocks)
            if g.mode != self.mode:
                self._deny(purpose, "Approval grant mode mismatch", host, method_u, origin=origin_val, audit=audit_blocks)
            if g.session_gen != self.session_gen:
                self._deny(purpose, "Stale approval grant (session changed)", host, method_u, origin=origin_val, audit=audit_blocks)
            if g.operation != purpose:
                self._deny(purpose, "Approval grant operation mismatch", host, method_u, origin=origin_val, audit=audit_blocks)
            dest_matches = (
                canonical_origin(g.destination) == canonical_origin(url)
                if self.mode == SessionMode.REFERENCE_SETUP and purpose == "reference_download"
                else g.destination == canonical_destination(url)
            )
            if not dest_matches:
                self._deny(purpose, "Approval grant destination mismatch", host, method_u, origin=origin_val, audit=audit_blocks)
            if model_id and g.model_id and g.model_id != model_id:
                self._deny(purpose, "Approval grant model mismatch", host, method_u, origin=origin_val, audit=audit_blocks)
            if g.payload_sha256 and payload_digest(body) != g.payload_sha256:
                self._deny(purpose, "Approval grant payload digest mismatch", host, method_u, origin=origin_val, audit=audit_blocks)
            if int(timeout) > g.timeout_seconds:
                self._deny(purpose, "Request timeout exceeds approved limit", host, method_u, origin=origin_val, audit=audit_blocks)
            if int(max_response_bytes) > g.max_response_bytes:
                self._deny(purpose, "Response limit exceeds approved limit", host, method_u, origin=origin_val, audit=audit_blocks)
            with self._lock:
                if self._uses_consumed >= g.max_uses:
                    self._deny(purpose, "Approval grant already consumed", host, method_u, origin=origin_val, audit=audit_blocks)

        return parsed

    def safe_request(
        self,
        *,
        url: str,
        method: str = "GET",
        purpose: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: int = 30,
        max_response_bytes: int = MAX_PUBLIC_RESPONSE_BYTES,
        local_only: bool = False,
        origin: DataOrigin | None = None,
        model_id: str = "",
        audit_decision: bool = True,
    ) -> SafeResponse:
        parsed = self.validate_request(
            url=url,
            method=method,
            purpose=purpose,
            body=body,
            headers=headers,
            local_only=local_only,
            origin=origin,
            timeout=timeout,
            max_response_bytes=max_response_bytes,
            model_id=model_id,
            allow_remote_http_for_test=False,
            audit_blocks=audit_decision,
        )
        assert isinstance(origin, DataOrigin)
        host = (parsed.hostname or "").lower()
        method_u = method.upper().strip()
        grant_id = self.grant.grant_id if self.grant else ""
        dest = canonical_destination(url)
        eff_timeout = max(1, min(120, int(timeout)))
        eff_max_bytes = max(1024, min(MAX_PUBLIC_RESPONSE_BYTES, int(max_response_bytes)))

        with self._lock:
            if self.grant is not None:
                if self._uses_consumed >= self.grant.max_uses:
                    self._deny(purpose, "Approval grant already consumed", host, method_u, origin=origin.value, audit=audit_decision)
                self._uses_consumed += 1

        # Always disable implicit system/env HTTP proxies and redirects.
        handlers: list[Any] = [_NoRedirect(), urllib.request.ProxyHandler({})]
        if parsed.scheme.lower() == "https":
            ctx = ssl.create_default_context()
            handlers.append(urllib.request.HTTPSHandler(context=ctx))

        opener = urllib.request.build_opener(*handlers)
        req_headers = {"User-Agent": "AegisMCP/1.3.2"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, data=body, headers=req_headers, method=method_u)

        if audit_decision:
            record_audit(
                self.work,
                mode=self.mode,
                purpose=purpose,
                decision="ATTEMPTED",
                reason="Passed default-deny policy; opening transport",
                host=host,
                method=method_u,
                grant_id=grant_id,
                origin=origin.value,
                transport_outcome="attempting",
            )
        try:
            with opener.open(req, timeout=eff_timeout) as resp:  # nosec B310
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > eff_max_bytes:
                        raise PrivacyError("Response exceeded maximum allowed size")
                    chunks.append(chunk)
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                status = int(resp.status)
                outcome = f"http_{status}"
                if audit_decision:
                    record_audit(
                        self.work,
                        mode=self.mode,
                        purpose=purpose,
                        decision="SUCCEEDED",
                        reason=f"Transport completed with HTTP {status}",
                        host=host,
                        method=method_u,
                        grant_id=grant_id,
                        origin=origin.value,
                        transport_outcome=outcome,
                    )
                receipt = {
                    "scope": purpose,
                    "mode": self.mode.value,
                    "origin": origin.value,
                    "destination": dest,
                    "decision": "SUCCEEDED",
                    "transport_outcome": outcome,
                    "grant_id": grant_id,
                    "bytes_sent": len(body) if body else 0,
                    "bytes_received": total,
                    "time_utc": now(),
                }
                return SafeResponse(status=status, body=b"".join(chunks), headers=resp_headers, receipt=receipt)
        except urllib.error.HTTPError as exc:
            err_body = b""
            recv_bytes: int | str = 0
            try:
                err_body = exc.read(8192)
                recv_bytes = len(err_body)
            except OSError:
                recv_bytes = "unknown"
            status = int(exc.code)
            outcome = f"http_{status}"
            if audit_decision:
                record_audit(
                    self.work,
                    mode=self.mode,
                    purpose=purpose,
                    decision="FAILED",
                    reason=f"Remote endpoint returned HTTP {status}",
                    host=host,
                    method=method_u,
                    grant_id=grant_id,
                    origin=origin.value,
                    transport_outcome=outcome,
                )
            receipt = {
                "scope": purpose,
                "mode": self.mode.value,
                "origin": origin.value,
                "destination": dest,
                "decision": "FAILED",
                "transport_outcome": outcome,
                "grant_id": grant_id,
                "bytes_sent": len(body) if body else 0,
                "bytes_received": recv_bytes,
                "time_utc": now(),
            }
            return SafeResponse(status=status, body=err_body, headers={}, receipt=receipt)
        except PrivacyError as exc:
            if audit_decision:
                record_audit(
                    self.work,
                    mode=self.mode,
                    purpose=purpose,
                    decision="BLOCKED",
                    reason=str(exc),
                    host=host,
                    method=method_u,
                    grant_id=grant_id,
                    origin=origin.value,
                    transport_outcome="aborted_policy",
                )
            raise
        except http.client.IncompleteRead as exc:
            if audit_decision:
                record_audit(
                    self.work,
                    mode=self.mode,
                    purpose=purpose,
                    decision="FAILED",
                    reason="Incomplete HTTP response",
                    host=host,
                    method=method_u,
                    grant_id=grant_id,
                    origin=origin.value,
                    transport_outcome="incomplete_read",
                )
            raise OSError("Incomplete HTTP response") from exc
        except Exception as exc:
            if audit_decision:
                record_audit(
                    self.work,
                    mode=self.mode,
                    purpose=purpose,
                    decision="FAILED",
                    reason=f"Transport error: {type(exc).__name__}",
                    host=host,
                    method=method_u,
                    grant_id=grant_id,
                    origin=origin.value,
                    transport_outcome=type(exc).__name__,
                )
            raise


def privacy_self_test(work: Path = WORK) -> dict[str, Any]:
    """Run local deterministic privacy boundary checks (logged strictly as DIAGNOSTIC)."""
    from http.server import BaseHTTPRequestHandler, HTTPServer

    checks: list[dict[str, Any]] = []

    def _run(name: str, fn: Any) -> None:
        try:
            ok, detail = fn()
            checks.append({"name": name, "passed": bool(ok), "detail": detail})
        except (PrivacyError, OSError, ValueError, RuntimeError, TypeError) as exc:
            checks.append({"name": name, "passed": False, "detail": f"{type(exc).__name__}: {sanitize_error_message(exc, max_len=120)}"})

    # 1. Private offline mode blocks external egress.
    def _chk_private_blocks() -> tuple[bool, str]:
        pol = NetworkPolicy(mode=SessionMode.PRIVATE_OFFLINE, private_workspace_active=True, work=work)
        try:
            pol.validate_request(url="https://example.com/", method="GET", purpose="public_help", origin=DataOrigin.PUBLIC_SYNTHETIC, audit_blocks=False)
            return False, "Allowed external URL in PRIVATE_OFFLINE"
        except PrivacyError:
            return True, "Blocked external egress in PRIVATE_OFFLINE"

    # 2. Unknown origin fails closed even in PUBLIC_HELP.
    def _chk_unknown_origin() -> tuple[bool, str]:
        pol = NetworkPolicy(mode=SessionMode.PUBLIC_HELP, private_workspace_active=False, work=work)
        try:
            pol.validate_request(
                url="https://api.openai.com/v1/models",
                method="GET",
                purpose="provider_discover",
                origin=DataOrigin.UNKNOWN,
                audit_blocks=False,
            )
            return False, "Allowed UNKNOWN origin"
        except PrivacyError:
            return True, "Rejected UNKNOWN origin (fail closed)"

    # 3. Local-only provider rejects non-loopback host.
    def _chk_loopback_enforced() -> tuple[bool, str]:
        pol = NetworkPolicy(mode=SessionMode.PUBLIC_HELP, private_workspace_active=False, work=work)
        try:
            pol.validate_request(
                url="http://192.0.2.10:11434/api/tags",
                method="GET",
                purpose="provider_discover",
                local_only=True,
                origin=DataOrigin.PUBLIC_SYNTHETIC,
                audit_blocks=False,
            )
            return False, "Allowed non-loopback local provider"
        except PrivacyError:
            return True, "Rejected non-loopback local provider endpoint"

    # 4. Private workspace active blocks even loopback.
    def _chk_private_blocks_loopback() -> tuple[bool, str]:
        pol = NetworkPolicy(mode=SessionMode.PUBLIC_HELP, private_workspace_active=True, work=work)
        try:
            pol.validate_request(
                url="http://127.0.0.1:11434/api/tags",
                method="GET",
                purpose="provider_discover",
                local_only=True,
                origin=DataOrigin.PUBLIC_SYNTHETIC,
                audit_blocks=False,
            )
            return False, "Allowed loopback while private workspace active"
        except PrivacyError:
            return True, "Blocked loopback while private workspace is active"

    # 5. Disabled integration is denied at policy boundary.
    def _chk_disabled_blocked() -> tuple[bool, str]:
        pol = NetworkPolicy(mode=SessionMode.PUBLIC_HELP, private_workspace_active=False, enabled=False, work=work)
        try:
            pol.validate_request(
                url="http://127.0.0.1:11434/api/tags",
                method="GET",
                purpose="provider_discover",
                local_only=True,
                origin=DataOrigin.PUBLIC_SYNTHETIC,
                audit_blocks=False,
            )
            return False, "Allowed disabled integration"
        except PrivacyError:
            return True, "Blocked disabled integration"

    # 6. Stale/mismatched/replayed grant is rejected.
    def _chk_grant_binding() -> tuple[bool, str]:
        ss = SessionState()
        ss.begin_transition(SessionMode.PUBLIC_HELP)
        ss.complete_transition(SessionMode.PUBLIC_HELP, private_workspace_active=False)
        grant = ss.issue_grant(operation="provider_test", url="http://127.0.0.1:11434/api/tags")
        pol = NetworkPolicy(
            mode=SessionMode.PUBLIC_HELP,
            private_workspace_active=False,
            session_gen=ss.generation,
            grant=grant,
            require_grant=True,
            work=work,
        )
        try:
            pol.validate_request(
                url="http://127.0.0.1:11434/api/generate",
                method="POST",
                purpose="provider_test",
                local_only=True,
                origin=DataOrigin.PUBLIC_SYNTHETIC,
                audit_blocks=False,
            )
            return False, "Allowed destination mismatch on grant"
        except PrivacyError:
            return True, "Rejected destination mismatch against ApprovalGrant"

    # 7. Missing origin fails closed.
    def _chk_missing_origin() -> tuple[bool, str]:
        pol = NetworkPolicy(mode=SessionMode.PUBLIC_HELP, private_workspace_active=False, work=work)
        try:
            pol.validate_request(
                url="http://127.0.0.1:11434/api/tags",
                method="GET",
                purpose="provider_test",
                local_only=True,
                origin=None,
                audit_blocks=False,
            )
            return False, "Allowed missing origin"
        except PrivacyError:
            return True, "Rejected missing origin (fail closed)"

    # 8. Malformed URL rejected cleanly without crashing.
    def _chk_malformed_url() -> tuple[bool, str]:
        pol = NetworkPolicy(mode=SessionMode.PUBLIC_HELP, private_workspace_active=False, work=work)
        try:
            pol.validate_request(
                url="http://[::1:badport/api/tags",
                method="GET",
                purpose="provider_test",
                local_only=True,
                origin=DataOrigin.PUBLIC_SYNTHETIC,
                audit_blocks=False,
            )
            return False, "Allowed malformed URL"
        except PrivacyError:
            return True, "Rejected malformed URL cleanly"

    # 9. Positive control: authorized PUBLIC_HELP request reaches local loopback mock.
    def _chk_positive_control() -> tuple[bool, str]:
        seen: list[str] = []

        class _H(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                seen.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *_args: Any) -> None:
                return

        srv = HTTPServer(("127.0.0.1", 0), _H)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}/health"
            ss = SessionState()
            ss.begin_transition(SessionMode.PUBLIC_HELP)
            ss.complete_transition(SessionMode.PUBLIC_HELP, private_workspace_active=False)
            grant = ss.issue_grant(operation="provider_test", url=url, timeout_seconds=5)
            pol = NetworkPolicy(
                mode=SessionMode.PUBLIC_HELP,
                private_workspace_active=False,
                session_gen=ss.generation,
                grant=grant,
                require_grant=True,
                work=work,
            )
            resp = pol.safe_request(
                url=url,
                method="GET",
                purpose="provider_test",
                local_only=True,
                origin=DataOrigin.PUBLIC_SYNTHETIC,
                timeout=5,
                audit_decision=False,
            )
            t.join(timeout=3)
            ok = resp.status == 200 and seen == ["/health"]
            return ok, f"Loopback positive control status={resp.status}"
        finally:
            srv.server_close()

    _run("private_offline_blocks_egress", _chk_private_blocks)
    _run("unknown_origin_fails_closed", _chk_unknown_origin)
    _run("local_provider_loopback_only", _chk_loopback_enforced)
    _run("private_workspace_blocks_loopback", _chk_private_blocks_loopback)
    _run("disabled_integration_blocked", _chk_disabled_blocked)
    _run("grant_destination_binding", _chk_grant_binding)
    _run("missing_origin_fails_closed", _chk_missing_origin)
    _run("malformed_url_rejected", _chk_malformed_url)
    _run("public_help_loopback_positive_control", _chk_positive_control)

    passed = all(c["passed"] for c in checks)
    record_audit(
        work,
        mode=SessionMode.PRIVATE_OFFLINE,
        purpose="privacy_self_test",
        decision="DIAGNOSTIC",
        reason=f"Synthetic self-test completed: {sum(c['passed'] for c in checks)}/{len(checks)} passed",
        host="127.0.0.1",
        method="LOCAL",
        origin=DataOrigin.PUBLIC_SYNTHETIC.value,
        transport_outcome="diagnostic_only",
    )
    return {
        "time_utc": now(),
        "passed": passed,
        "checks": checks,
    }
