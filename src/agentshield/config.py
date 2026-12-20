"""Configuration management for AgentShield."""

import math
import os
from dataclasses import dataclass
from typing import Optional, Tuple
from urllib.parse import urlparse


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    raise ValueError(f"Invalid boolean for {name}={raw!r}; expected 'true' or 'false'.")


def _validate_cookie_name(name: str) -> str:
    if not name:
        raise ValueError("AGENTSHIELD_SESSION_COOKIE_NAME must be non-empty.")
    for ch in name:
        code = ord(ch)
        if code <= 0x20 or code >= 0x7F or ch in ';,="\\':
            raise ValueError(
                f"Invalid AGENTSHIELD_SESSION_COOKIE_NAME={name!r}; "
                "must not contain whitespace, semicolons, quotes, or control characters."
            )
    return name


def _normalize_origin(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() == "null":
        raise ValueError(f"Invalid origin in AGENTSHIELD_ALLOWED_ORIGINS: {raw!r}")
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if scheme not in ("http", "https") or not netloc:
        raise ValueError(
            f"Invalid origin in AGENTSHIELD_ALLOWED_ORIGINS: {raw!r}; "
            "expected http(s)://host[:port]."
        )
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ValueError(
            f"Invalid origin in AGENTSHIELD_ALLOWED_ORIGINS: {raw!r}; "
            "must contain only scheme and host[:port]."
        )
    return f"{scheme}://{netloc}"


def _parse_allowed_origins(raw: Optional[str]) -> Tuple[str, ...]:
    if not raw or not raw.strip():
        return ()
    origins = []
    seen = set()
    for part in raw.split(","):
        if not part.strip():
            continue
        normalized = _normalize_origin(part)
        if normalized not in seen:
            seen.add(normalized)
            origins.append(normalized)
    return tuple(origins)


@dataclass(frozen=True)
class Config:
    """AgentShield configuration from environment variables."""

    # Gemini API
    gemini_api_key: Optional[str] = None
    gemini_model: str = "gemini-4-hydrogen"
    gemini_store_interactions: bool = False

    # Audit logging
    audit_log_path: str = "audit_logs/audit.jsonl"

    # Persistent state storage
    state_store_backend: str = "sqlite"
    sqlite_path: str = "audit_logs/agentshield.db"
    firestore_collection_prefix: str = "agentshield_"

    # Application
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False

    # Security
    require_approval_for_sensitive: bool = True

    # Authentication & session hardening (Issue #14)
    session_cookie_name: str = "agentshield_session"
    cookie_secure: bool = True
    session_absolute_ttl_seconds: int = 86400
    session_idle_timeout_seconds: int = 1800
    auth_dev_demo_login: bool = False
    auth_allowed_origins: Tuple[str, ...] = ()

    # Conversational agent orchestrator (Issue #15)
    orchestrator_max_steps: int = 5
    gemini_timeout_seconds: float = 25.0
    gemini_max_retries: int = 2

    def __post_init__(self) -> None:
        _validate_cookie_name(self.session_cookie_name)
        if self.session_absolute_ttl_seconds <= 0:
            raise ValueError(
                "AGENTSHIELD_SESSION_ABSOLUTE_TTL_SECONDS must be > 0."
            )
        if self.session_idle_timeout_seconds <= 0:
            raise ValueError(
                "AGENTSHIELD_SESSION_IDLE_TIMEOUT_SECONDS must be > 0."
            )
        if self.session_idle_timeout_seconds > self.session_absolute_ttl_seconds:
            raise ValueError(
                "AGENTSHIELD_SESSION_IDLE_TIMEOUT_SECONDS must be <= "
                "AGENTSHIELD_SESSION_ABSOLUTE_TTL_SECONDS."
            )
        normalized = tuple(_normalize_origin(o) for o in self.auth_allowed_origins)
        object.__setattr__(self, "auth_allowed_origins", normalized)

        if (
            isinstance(self.orchestrator_max_steps, bool)
            or not isinstance(self.orchestrator_max_steps, int)
            or not (1 <= self.orchestrator_max_steps <= 20)
        ):
            raise ValueError(
                "AGENTSHIELD_ORCHESTRATOR_MAX_STEPS must be an integer between 1 and 20."
            )
        if (
            isinstance(self.gemini_timeout_seconds, bool)
            or not isinstance(self.gemini_timeout_seconds, (int, float))
            or not math.isfinite(self.gemini_timeout_seconds)
            or self.gemini_timeout_seconds <= 0
        ):
            raise ValueError(
                "AGENTSHIELD_GEMINI_TIMEOUT_SECONDS must be a finite number > 0."
            )
        if (
            isinstance(self.gemini_max_retries, bool)
            or not isinstance(self.gemini_max_retries, int)
            or not (0 <= self.gemini_max_retries <= 5)
        ):
            raise ValueError(
                "AGENTSHIELD_GEMINI_MAX_RETRIES must be an integer between 0 and 5."
            )


def load_config() -> Config:
    """Load configuration from environment variables."""
    state_store_backend = os.environ.get("AGENTSHIELD_STORE_BACKEND", "sqlite").strip().lower()
    if state_store_backend not in ("sqlite", "firestore"):
        raise ValueError(
            f"Invalid AGENTSHIELD_STORE_BACKEND={state_store_backend!r}; expected 'sqlite' or 'firestore'."
        )

    session_cookie_name = _validate_cookie_name(
        os.environ.get("AGENTSHIELD_SESSION_COOKIE_NAME", "agentshield_session")
    )
    cookie_secure = _parse_bool_env("AGENTSHIELD_COOKIE_SECURE", True)
    auth_dev_demo_login = _parse_bool_env("AGENTSHIELD_DEV_DEMO_LOGIN", False)

    try:
        session_absolute_ttl_seconds = int(
            os.environ.get("AGENTSHIELD_SESSION_ABSOLUTE_TTL_SECONDS", "86400")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_SESSION_ABSOLUTE_TTL_SECONDS must be a positive integer."
        ) from exc

    try:
        session_idle_timeout_seconds = int(
            os.environ.get("AGENTSHIELD_SESSION_IDLE_TIMEOUT_SECONDS", "1800")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_SESSION_IDLE_TIMEOUT_SECONDS must be a positive integer."
        ) from exc

    auth_allowed_origins = _parse_allowed_origins(
        os.environ.get("AGENTSHIELD_ALLOWED_ORIGINS")
    )

    try:
        orchestrator_max_steps = int(
            os.environ.get("AGENTSHIELD_ORCHESTRATOR_MAX_STEPS", "5")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_ORCHESTRATOR_MAX_STEPS must be an integer between 1 and 20."
        ) from exc

    try:
        gemini_timeout_seconds = float(
            os.environ.get("AGENTSHIELD_GEMINI_TIMEOUT_SECONDS", "25.0")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_GEMINI_TIMEOUT_SECONDS must be a finite number > 0."
        ) from exc

    try:
        gemini_max_retries = int(
            os.environ.get("AGENTSHIELD_GEMINI_MAX_RETRIES", "2")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_GEMINI_MAX_RETRIES must be an integer between 0 and 5."
        ) from exc

    return Config(
        gemini_api_key=os.environ.get("GEMINI_API_KEY"),
        gemini_model=os.environ.get("GEMINI_MODEL", "gemini-4-hydrogen"),
        gemini_store_interactions=_parse_bool_env("GEMINI_STORE_INTERACTIONS", False),
        audit_log_path=os.environ.get("AGENTSHIELD_AUDIT_LOG", "audit_logs/audit.jsonl"),
        state_store_backend=state_store_backend,
        sqlite_path=os.environ.get("AGENTSHIELD_SQLITE_PATH", "audit_logs/agentshield.db"),
        firestore_collection_prefix=os.environ.get("AGENTSHIELD_FIRESTORE_PREFIX", "agentshield_"),
        host=os.environ.get("AGENTSHIELD_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENTSHIELD_PORT", "8000")),
        debug=os.environ.get("AGENTSHIELD_DEBUG", "false").lower() == "true",
        require_approval_for_sensitive=os.environ.get("AGENTSHIELD_REQUIRE_APPROVAL", "true").lower() == "true",
        session_cookie_name=session_cookie_name,
        cookie_secure=cookie_secure,
        session_absolute_ttl_seconds=session_absolute_ttl_seconds,
        session_idle_timeout_seconds=session_idle_timeout_seconds,
        auth_dev_demo_login=auth_dev_demo_login,
        auth_allowed_origins=auth_allowed_origins,
        orchestrator_max_steps=orchestrator_max_steps,
        gemini_timeout_seconds=gemini_timeout_seconds,
        gemini_max_retries=gemini_max_retries,
    )


# Global config instance
config = load_config()