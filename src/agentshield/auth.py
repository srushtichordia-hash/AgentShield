"""Server-side session authentication, CSRF protection, and ownership isolation (Issue #14)."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
import threading
import time
from typing import Deque, Dict, Optional, Tuple
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request, Response

from . import config as config_module
from .audit import audit_logger
from .authorization import authorization_layer
from .models import (
    AuthContext,
    DecisionType,
    RiskLevel,
    SessionRecord,
    TrustLevel,
    UserRecord,
)
from .storage import StateStore, default_state_store

logger = logging.getLogger(__name__)

# scrypt parameters (stdlib hashlib.scrypt, memory-hard)
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_SALT_BYTES = 16
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_SCRYPT_SEMAPHORE = threading.Semaphore(4)

_LOGIN_FAILURE_MAX = 10
_LOGIN_FAILURE_WINDOW_SECONDS = 60.0
_LOGIN_MAX_TRACKED_KEYS = 4096

_DEMO_USERNAME = "demo-user"
_DEMO_AGENT_ID = "assistant-001"
_DEMO_AGENT_ROLE = "assistant"


class RateLimitError(PermissionError):
    """Raised when a security rate limit is exceeded (maps to HTTP 429)."""


class _LoginFailureLimiter:
    """Thread-safe per-username sliding-window failed-login rate limiter."""

    def __init__(
        self,
        max_failures: int = _LOGIN_FAILURE_MAX,
        window_seconds: float = _LOGIN_FAILURE_WINDOW_SECONDS,
        max_keys: int = _LOGIN_MAX_TRACKED_KEYS,
    ) -> None:
        self._max_failures = max_failures
        self._window_seconds = window_seconds
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = {}

    def _prune_bucket_unlocked(self, key: str, cutoff: float) -> Deque[float]:
        bucket = self._buckets.get(key)
        if bucket is None:
            return deque()
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if not bucket:
            del self._buckets[key]
        return bucket

    def check(self, username: str) -> None:
        if not username:
            return
        cutoff = time.monotonic() - self._window_seconds
        with self._lock:
            bucket = self._prune_bucket_unlocked(username, cutoff)
            if len(bucket) >= self._max_failures:
                raise RateLimitError("Too many failed login attempts")

    def record_failure(self, username: str) -> None:
        if not username:
            return
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            if username not in self._buckets and len(self._buckets) >= self._max_keys:
                stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]
                if len(self._buckets) >= self._max_keys:
                    oldest_key = min(self._buckets, key=lambda k: self._buckets[k][-1])
                    del self._buckets[oldest_key]
            bucket = self._prune_bucket_unlocked(username, cutoff)
            bucket.append(now)
            self._buckets[username] = bucket

    def clear(self, username: str) -> None:
        if not username:
            return
        with self._lock:
            self._buckets.pop(username, None)


_login_failure_limiter = _LoginFailureLimiter()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def hash_password(password: str) -> str:
    """Hash a password with stdlib scrypt and a 16-byte random salt."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string.")
    salt = os.urandom(_SCRYPT_SALT_BYTES)
    with _SCRYPT_SEMAPHORE:
        digest = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=_SCRYPT_DKLEN,
            maxmem=_SCRYPT_MAXMEM,
        )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        if n <= 1 or r <= 0 or p <= 0 or (n & (n - 1)) != 0:
            return False
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
        if not salt or not expected:
            return False
        with _SCRYPT_SEMAPHORE:
            derived = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=n,
                r=r,
                p=p,
                dklen=len(expected),
                maxmem=_SCRYPT_MAXMEM,
            )
    except (ValueError, TypeError, OverflowError):
        return False
    return hmac.compare_digest(derived, expected)


# Precomputed dummy hash so unknown-username logins still execute scrypt.
_DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))


def hash_session_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of an opaque session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _generate_opaque_token() -> str:
    return secrets.token_urlsafe(32)


def _normalize_origin_header(raw: str, *, allow_path: bool = False) -> Optional[str]:
    if not raw:
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if scheme not in ("http", "https") or not netloc:
        return None
    if parsed.username or parsed.password:
        return None
    if not allow_path:
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            return None
    return f"{scheme}://{netloc}"


def _log_security_event(
    *,
    policy_rule: str,
    explanation: str,
    agent_id: str = "anonymous",
    tool_name: str = "auth_guard",
    target_resource: str = "session",
    risk_level: RiskLevel = RiskLevel.HIGH,
    risk_factors: Optional[list[str]] = None,
    owner_user_id: Optional[str] = None,
    owner_session_id: Optional[str] = None,
) -> None:
    """Write a strictly redacted security audit record (zero secrets/tokens/cookies)."""
    try:
        event_id = str(uuid.uuid4())
        digest = hashlib.sha256(
            f"{policy_rule}:{target_resource}:{event_id}".encode("utf-8")
        ).hexdigest()
        audit_logger.log_decision(
            decision_id=event_id,
            proposal_digest=digest,
            agent_id=agent_id,
            tool_name=tool_name,
            target_resource=target_resource,
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
            provenance_ids=[],
            policy_rule=policy_rule,
            risk_level=risk_level,
            risk_factors=risk_factors or [policy_rule],
            decision=DecisionType.BLOCK,
            executed=False,
            arguments={},
            explanation=explanation,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
        )
    except Exception as exc:
        logger.error("Failed to write redacted auth audit event (%s)", type(exc).__name__)


class AuthService:
    """Server-side authentication, session lifecycle, CSRF, and ownership guard."""

    def __init__(self, state_store: StateStore = default_state_store) -> None:
        self._store: StateStore = state_store

    def create_user(
        self,
        username: str,
        password: str,
        agent_id: Optional[str] = None,
        agent_role: str = "assistant",
        is_active: bool = True,
    ) -> UserRecord:
        """Create a new user with a scrypt password hash and bound agent identity."""
        if not isinstance(username, str) or not username.strip():
            raise ValueError("Username must be non-empty.")
        if not isinstance(password, str) or len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")
        if not isinstance(agent_role, str) or not agent_role.strip():
            raise ValueError("agent_role must be non-empty.")

        norm_username = username.strip().lower()
        user_id = str(uuid.uuid4())
        resolved_agent_id = agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else f"agent-{user_id[:8]}"
        resolved_role = agent_role.strip()

        existing_role = authorization_layer.get_agent_role(resolved_agent_id)
        if existing_role is not None and existing_role != resolved_role:
            raise ValueError(
                f"Agent '{resolved_agent_id}' is already registered with a different role."
            )

        user = UserRecord(
            user_id=user_id,
            username=norm_username,
            password_hash=hash_password(password),
            agent_id=resolved_agent_id,
            agent_role=resolved_role,
            is_active=is_active,
            session_version=0,
            created_at=_utc_now(),
        )
        self._store.create_user(user)
        if existing_role is None:
            authorization_layer.register_agent(resolved_agent_id, resolved_role)
        return user

    def _build_session(
        self,
        user: UserRecord,
        now: datetime,
        expires_at: Optional[datetime] = None,
    ) -> Tuple[SessionRecord, str]:
        cfg = config_module.config
        raw_token = _generate_opaque_token()
        csrf_token = _generate_opaque_token()
        now_utc = _to_utc(now)
        resolved_expires_at = (
            _to_utc(expires_at)
            if expires_at is not None
            else now_utc + timedelta(seconds=cfg.session_absolute_ttl_seconds)
        )
        session = SessionRecord(
            session_id=str(uuid.uuid4()),
            token_hash=hash_session_token(raw_token),
            user_id=user.user_id,
            username=user.username,
            agent_id=user.agent_id,
            agent_role=user.agent_role,
            csrf_token=csrf_token,
            created_at=now_utc,
            last_seen_at=now_utc,
            expires_at=resolved_expires_at,
            revoked=False,
            revoked_at=None,
            session_version=user.session_version,
        )
        return session, raw_token

    def _issue_session_with_rotation(
        self,
        user: UserRecord,
        existing_raw_token: Optional[str],
        now: datetime,
    ) -> Tuple[SessionRecord, str]:
        now_utc = _to_utc(now)
        new_session, raw_token = self._build_session(user, now_utc)
        if existing_raw_token:
            old = self._store.get_session_by_token_hash(hash_session_token(existing_raw_token))
            if (
                old is not None
                and not old.revoked
                and old.user_id == user.user_id
                and old.session_version == user.session_version
            ):
                try:
                    rotated = self._store.rotate_session(old.session_id, new_session, now_utc)
                    return rotated, raw_token
                except ValueError as exc:
                    msg = str(exc).lower()
                    if "already revoked" not in msg and "not found" not in msg:
                        raise
            elif old is not None and not old.revoked:
                # Different user or stale session_version: revoke old cookie without chaining.
                self._store.revoke_session(old.session_id, now_utc)
        self._store.create_session(new_session)
        return new_session, raw_token

    def login_with_password(
        self,
        username: str,
        password: str,
        existing_raw_token: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Tuple[SessionRecord, str]:
        """Authenticate a user by username/password and issue a fresh session.

        Always executes scrypt even when username is unknown. Rotates/revokes
        any active existing session cookie to prevent session fixation.
        """
        current_time = _to_utc(now) if now is not None else _utc_now()
        norm_username = username.strip().lower() if isinstance(username, str) else ""
        pw = password if isinstance(password, str) else ""
        _login_failure_limiter.check(norm_username)
        user = self._store.get_user_by_username(norm_username) if norm_username else None

        if user is None:
            verify_password(pw, _DUMMY_PASSWORD_HASH)
            _login_failure_limiter.record_failure(norm_username)
            raise ValueError("Invalid credentials")

        if not verify_password(pw, user.password_hash) or not user.is_active:
            _login_failure_limiter.record_failure(norm_username)
            raise ValueError("Invalid credentials")

        _login_failure_limiter.clear(norm_username)
        return self._issue_session_with_rotation(user, existing_raw_token, current_time)

    def login_dev_demo(
        self,
        existing_raw_token: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Tuple[SessionRecord, str]:
        """Opt-in non-admin demo login (disabled unless AGENTSHIELD_DEV_DEMO_LOGIN=true)."""
        if not config_module.config.auth_dev_demo_login:
            raise PermissionError("Dev demo login is disabled")

        current_time = _to_utc(now) if now is not None else _utc_now()
        existing_demo_role = authorization_layer.get_agent_role(_DEMO_AGENT_ID)
        if existing_demo_role not in (None, _DEMO_AGENT_ROLE):
            raise PermissionError("Demo user configuration mismatch")

        user = self._store.get_user_by_username(_DEMO_USERNAME)
        if user is None:
            candidate = UserRecord(
                user_id=str(uuid.uuid4()),
                username=_DEMO_USERNAME,
                password_hash=hash_password(secrets.token_urlsafe(48)),
                agent_id=_DEMO_AGENT_ID,
                agent_role=_DEMO_AGENT_ROLE,
                is_active=True,
                session_version=0,
                created_at=current_time,
            )
            try:
                self._store.create_user(candidate)
                user = candidate
            except ValueError:
                user = self._store.get_user_by_username(_DEMO_USERNAME)
                if user is None:
                    raise
        if (
            not user.is_active
            or user.agent_id != _DEMO_AGENT_ID
            or user.agent_role != _DEMO_AGENT_ROLE
        ):
            raise PermissionError("Demo user configuration mismatch")
        if existing_demo_role is None:
            authorization_layer.register_agent(_DEMO_AGENT_ID, _DEMO_AGENT_ROLE)

        return self._issue_session_with_rotation(user, existing_raw_token, current_time)

    def authenticate_token(
        self,
        raw_token: Optional[str],
        now: Optional[datetime] = None,
    ) -> AuthContext:
        """Verify an opaque session token against server-side state and timeouts."""
        if not raw_token or not isinstance(raw_token, str):
            raise ValueError("Authentication required")

        current_time = _to_utc(now) if now is not None else _utc_now()
        cfg = config_module.config
        idle_delta = timedelta(seconds=cfg.session_idle_timeout_seconds)

        token_hash = hash_session_token(raw_token)
        session = self._store.get_session_by_token_hash(token_hash)
        if session is None or session.revoked:
            raise ValueError("Invalid session")

        expires_at = _to_utc(session.expires_at)
        last_seen_at = _to_utc(session.last_seen_at)

        if current_time >= expires_at:
            self._store.revoke_session(session.session_id, current_time)
            raise ValueError("Session expired")

        if (current_time - last_seen_at) >= idle_delta:
            self._store.revoke_session(session.session_id, current_time)
            raise ValueError("Session idle timeout exceeded")

        user = self._store.get_user_by_id(session.user_id)
        if user is None or not user.is_active:
            self._store.revoke_session(session.session_id, current_time)
            raise ValueError("User account inactive")

        if session.session_version != user.session_version:
            self._store.revoke_session(session.session_id, current_time)
            raise ValueError("Session revoked")

        if not self._store.touch_session(session.session_id, current_time):
            raise ValueError("Session revoked")

        idle_expires_at = min(expires_at, current_time + idle_delta)
        return AuthContext(
            user_id=user.user_id,
            username=user.username,
            session_id=session.session_id,
            agent_id=session.agent_id,
            agent_role=session.agent_role,
            csrf_token=session.csrf_token,
            expires_at=expires_at,
            idle_expires_at=idle_expires_at,
        )

    def rotate_current_session(
        self,
        auth: AuthContext,
        now: Optional[datetime] = None,
    ) -> Tuple[SessionRecord, str]:
        """Atomically rotate the caller's active session to fresh ID/token/CSRF.

        Preserves the session's original absolute expiry ceiling (min of old
        expires_at and now + absolute_ttl) so rotation cannot defeat absolute TTL.
        """
        current_time = _to_utc(now) if now is not None else _utc_now()
        user = self._store.get_user_by_id(auth.user_id)
        if user is None or not user.is_active:
            raise ValueError("User account inactive")
        old_session = self._store.get_session_by_id(auth.session_id)
        if old_session is None or old_session.revoked:
            raise ValueError("Session revoked")
        if old_session.session_version != user.session_version:
            self._store.revoke_session(old_session.session_id, current_time)
            raise ValueError("Session revoked")
        max_expires_at = current_time + timedelta(
            seconds=config_module.config.session_absolute_ttl_seconds
        )
        preserved_expires_at = min(_to_utc(old_session.expires_at), max_expires_at)
        if current_time >= preserved_expires_at:
            self._store.revoke_session(old_session.session_id, current_time)
            raise ValueError("Session expired")
        new_session, raw_token = self._build_session(
            user,
            current_time,
            expires_at=preserved_expires_at,
        )
        rotated = self._store.rotate_session(auth.session_id, new_session, current_time)
        return rotated, raw_token

    def logout_session(
        self,
        auth: AuthContext,
        now: Optional[datetime] = None,
    ) -> None:
        """Revoke the caller's current session."""
        current_time = _to_utc(now) if now is not None else _utc_now()
        self._store.revoke_session(auth.session_id, current_time)

    def logout_all_sessions(
        self,
        auth: AuthContext,
        now: Optional[datetime] = None,
    ) -> int:
        """Revoke all active sessions belonging to the caller's user."""
        current_time = _to_utc(now) if now is not None else _utc_now()
        return self._store.revoke_all_user_sessions(auth.user_id, current_time)

    def validate_origin_header(
        self,
        request: Request,
        auth: Optional[AuthContext] = None,
        *,
        require_origin: bool = False,
    ) -> None:
        """Validate Origin (preferred) or Referer against same-origin + explicit allowlist.

        Behind Cloud Run or TLS-terminating reverse proxies, set
        ``AGENTSHIELD_ALLOWED_ORIGINS`` to the external ``https://`` origin so
        comparison succeeds without blindly trusting ``X-Forwarded-*`` headers.
        """
        req_origin = f"{request.url.scheme.lower()}://{request.url.netloc.lower()}"
        allowed = {req_origin, *config_module.config.auth_allowed_origins}
        agent_id = auth.agent_id if auth is not None else "anonymous"
        owner_user_id = auth.user_id if auth is not None else None
        owner_session_id = auth.session_id if auth is not None else None

        origins = request.headers.getlist("origin")
        if len(origins) > 1:
            _log_security_event(
                policy_rule="csrf_origin_rejected",
                explanation="BLOCKED: Multiple Origin headers rejected",
                agent_id=agent_id,
                tool_name="csrf_origin_check",
                target_resource=request.url.path,
                risk_level=RiskLevel.HIGH,
                risk_factors=["csrf_origin_duplicate"],
                owner_user_id=owner_user_id,
                owner_session_id=owner_session_id,
            )
            raise HTTPException(status_code=403, detail="Cross-origin request rejected")

        if origins:
            normalized = _normalize_origin_header(origins[0], allow_path=False)
            if normalized is None or normalized not in allowed:
                _log_security_event(
                    policy_rule="csrf_origin_rejected",
                    explanation="BLOCKED: Cross-origin or invalid Origin header rejected",
                    agent_id=agent_id,
                    tool_name="csrf_origin_check",
                    target_resource=request.url.path,
                    risk_level=RiskLevel.HIGH,
                    risk_factors=["csrf_origin_mismatch"],
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                )
                raise HTTPException(status_code=403, detail="Cross-origin request rejected")
            return

        referers = request.headers.getlist("referer")
        if len(referers) > 1:
            _log_security_event(
                policy_rule="csrf_origin_rejected",
                explanation="BLOCKED: Multiple Referer headers rejected",
                agent_id=agent_id,
                tool_name="csrf_origin_check",
                target_resource=request.url.path,
                risk_level=RiskLevel.HIGH,
                risk_factors=["csrf_referer_duplicate"],
                owner_user_id=owner_user_id,
                owner_session_id=owner_session_id,
            )
            raise HTTPException(status_code=403, detail="Cross-origin request rejected")

        if referers:
            normalized = _normalize_origin_header(referers[0], allow_path=True)
            if normalized is None or normalized not in allowed:
                _log_security_event(
                    policy_rule="csrf_origin_rejected",
                    explanation="BLOCKED: Cross-origin or invalid Referer header rejected",
                    agent_id=agent_id,
                    tool_name="csrf_origin_check",
                    target_resource=request.url.path,
                    risk_level=RiskLevel.HIGH,
                    risk_factors=["csrf_referer_mismatch"],
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                )
                raise HTTPException(status_code=403, detail="Cross-origin request rejected")
            return

        if require_origin:
            _log_security_event(
                policy_rule="csrf_origin_missing",
                explanation="BLOCKED: Missing Origin and Referer headers",
                agent_id=agent_id,
                tool_name="csrf_origin_check",
                target_resource=request.url.path,
                risk_level=RiskLevel.HIGH,
                risk_factors=["csrf_origin_missing"],
                owner_user_id=owner_user_id,
                owner_session_id=owner_session_id,
            )
            raise HTTPException(status_code=403, detail="Origin header required")

    def validate_csrf(self, request: Request, auth: AuthContext) -> None:
        """Enforce Origin/Referer validation plus constant-time X-CSRF-Token check."""
        self.validate_origin_header(request, auth=auth)
        tokens = request.headers.getlist("x-csrf-token")
        if len(tokens) > 1:
            _log_security_event(
                policy_rule="csrf_token_invalid",
                explanation="BLOCKED: Duplicate X-CSRF-Token headers rejected",
                agent_id=auth.agent_id,
                tool_name="csrf_token_check",
                target_resource=request.url.path,
                risk_level=RiskLevel.HIGH,
                risk_factors=["csrf_token_duplicate"],
                owner_user_id=auth.user_id,
                owner_session_id=auth.session_id,
            )
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")

        header_token = tokens[0] if tokens else None
        token_ok = False
        if header_token:
            try:
                token_ok = hmac.compare_digest(
                    header_token.encode("utf-8"),
                    auth.csrf_token.encode("utf-8"),
                )
            except (TypeError, UnicodeEncodeError):
                token_ok = False
        if not token_ok:
            _log_security_event(
                policy_rule="csrf_token_invalid",
                explanation="BLOCKED: Invalid or missing X-CSRF-Token header",
                agent_id=auth.agent_id,
                tool_name="csrf_token_check",
                target_resource=request.url.path,
                risk_level=RiskLevel.HIGH,
                risk_factors=["csrf_token_invalid"],
                owner_user_id=auth.user_id,
                owner_session_id=auth.session_id,
            )
            raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")

    def enforce_ownership(
        self,
        auth: AuthContext,
        owner_user_id: Optional[str],
        resource_type: str,
        resource_id: str,
    ) -> None:
        """Fail closed unless resource is explicitly owned by auth.user_id."""
        if not owner_user_id or not hmac.compare_digest(owner_user_id, auth.user_id):
            _log_security_event(
                policy_rule="ownership_violation_idor",
                explanation=f"BLOCKED: Forbidden access attempt to {resource_type}",
                agent_id=auth.agent_id,
                tool_name="ownership_check",
                target_resource=f"{resource_type}:{resource_id}",
                risk_level=RiskLevel.CRITICAL,
                risk_factors=["ownership_mismatch"],
                owner_user_id=auth.user_id,
                owner_session_id=auth.session_id,
            )
            raise HTTPException(
                status_code=403,
                detail="Forbidden: resource ownership mismatch",
            )

    def verify_resource_access(
        self,
        auth: AuthContext,
        resource_type: str,
        resource_id: str,
    ) -> None:
        """Look up stored resource owner and enforce ownership isolation."""
        owner = self._store.get_resource_owner(resource_type, resource_id)
        self.enforce_ownership(auth, owner, resource_type, resource_id)

    def set_session_cookie(self, response: Response, raw_token: str) -> None:
        """Attach hardened HttpOnly session cookie to response."""
        cfg = config_module.config
        response.set_cookie(
            key=cfg.session_cookie_name,
            value=raw_token,
            httponly=True,
            samesite="lax",
            path="/",
            secure=cfg.cookie_secure,
            max_age=cfg.session_absolute_ttl_seconds,
        )

    def clear_session_cookie(self, response: Response) -> None:
        """Expire session cookie using matching security attributes."""
        cfg = config_module.config
        response.delete_cookie(
            key=cfg.session_cookie_name,
            path="/",
            httponly=True,
            samesite="lax",
            secure=cfg.cookie_secure,
        )


# Global auth service instance
auth_service = AuthService(state_store=default_state_store)


def require_auth(request: Request) -> AuthContext:
    """FastAPI dependency requiring a valid server-side session cookie."""
    cookie_name = config_module.config.session_cookie_name
    raw_token = request.cookies.get(cookie_name)
    try:
        return auth_service.authenticate_token(raw_token)
    except ValueError:
        raise HTTPException(status_code=401, detail="Authentication required")


def require_auth_and_csrf(
    request: Request,
    auth: AuthContext = Depends(require_auth),
) -> AuthContext:
    """FastAPI dependency requiring both a valid session and valid CSRF protection."""
    auth_service.validate_csrf(request, auth)
    return auth
