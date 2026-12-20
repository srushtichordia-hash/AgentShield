"""Configuration management for AgentShield."""

import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Tuple
from urllib.parse import urlparse

from .email_tool import (
    EmailValidationError,
    normalize_allowlist_entries,
    validate_email_address,
)

_STATIC_DIR = (Path(__file__).parent / "static").resolve()
_VALID_BOOTSTRAP_AGENT_ROLES = ("assistant", "analyst", "researcher", "system", "admin")


def _has_control_or_whitespace(value: str) -> bool:
    """Return True if value contains ASCII/C1 control chars, Unicode line separators, or whitespace."""
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or (0x80 <= ord(ch) <= 0x9F)
        or ch.isspace()
        or ch in "\u2028\u2029\u0085"
        for ch in value
    )


def _validate_int_range(name: str, value: object, min_val: int, max_val: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (min_val <= value <= max_val):
        raise ValueError(f"{name} must be an integer between {min_val} and {max_val}.")
    return value


def _validate_uploads_dir(raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("AGENTSHIELD_UPLOADS_DIR must be non-empty.")
    cleaned = raw.strip()
    if "\x00" in cleaned:
        raise ValueError("AGENTSHIELD_UPLOADS_DIR must not contain NUL bytes.")
    resolved = Path(cleaned).expanduser().resolve()
    if resolved == _STATIC_DIR or resolved.is_relative_to(_STATIC_DIR):
        raise ValueError(
            "AGENTSHIELD_UPLOADS_DIR must not resolve inside src/agentshield/static."
        )
    return cleaned


def _validate_gcs_prefix(raw: str) -> str:
    if not isinstance(raw, str):
        raise ValueError("AGENTSHIELD_GCS_PREFIX must be a string.")
    cleaned = raw.strip()
    if "\x00" in cleaned or "\\" in cleaned:
        raise ValueError("AGENTSHIELD_GCS_PREFIX contains invalid characters.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("AGENTSHIELD_GCS_PREFIX must not contain control characters.")
    if cleaned.startswith("/"):
        raise ValueError("AGENTSHIELD_GCS_PREFIX must not start with '/'.")
    parts = [p for p in cleaned.split("/") if p]
    if ".." in parts or "." in parts:
        raise ValueError("AGENTSHIELD_GCS_PREFIX must not contain path traversal segments.")
    if not cleaned:
        return "uploads/"
    return cleaned if cleaned.endswith("/") else f"{cleaned}/"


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


def _validate_positive_float(name: str, value: object) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a finite number > 0.")
    return float(value)


def _validate_allowed_ports(ports: object) -> Tuple[int, ...]:
    if not isinstance(ports, (tuple, list)) or not ports:
        raise ValueError(
            "AGENTSHIELD_WEB_ALLOWED_PORTS must be a non-empty list of integers between 1 and 65535."
        )
    validated = []
    seen = set()
    for port in ports:
        _validate_int_range("AGENTSHIELD_WEB_ALLOWED_PORTS", port, 1, 65535)
        if port not in seen:
            seen.add(port)
            validated.append(port)
    return tuple(validated)


def _parse_allowed_ports(raw: Optional[str]) -> Tuple[int, ...]:
    if raw is None:
        return (443,)
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(
            "AGENTSHIELD_WEB_ALLOWED_PORTS must be a non-empty comma-separated list of ports (1..65535)."
        )
    ports = []
    for part in cleaned.split(","):
        item = part.strip()
        if not item:
            raise ValueError(
                f"Invalid port entry in AGENTSHIELD_WEB_ALLOWED_PORTS={raw!r}."
            )
        try:
            port = int(item)
        except ValueError as exc:
            raise ValueError(
                f"Invalid port {item!r} in AGENTSHIELD_WEB_ALLOWED_PORTS; expected integer 1..65535."
            ) from exc
        ports.append(port)
    return _validate_allowed_ports(tuple(ports))


@dataclass(frozen=True)
class Config:
    """AgentShield configuration from environment variables."""

    # Gemini API
    gemini_api_key: Optional[str] = field(default=None, repr=False)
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
    auth_require_origin_on_login: bool = False
    bootstrap_username: Optional[str] = None
    bootstrap_password: Optional[str] = field(default=None, repr=False)
    bootstrap_agent_id: str = "assistant-001"
    bootstrap_agent_role: str = "assistant"

    # Conversational agent orchestrator (Issue #15)
    orchestrator_max_steps: int = 5
    gemini_timeout_seconds: float = 25.0
    gemini_max_retries: int = 2

    # Secure file upload & private storage (Issue #16)
    file_store_backend: str = "local"
    local_uploads_dir: str = "uploads_storage"
    gcs_uploads_bucket: Optional[str] = None
    gcs_uploads_prefix: str = "uploads/"
    max_upload_bytes: int = 5 * 1024 * 1024
    pdf_max_pages: int = 50
    pdf_max_chars: int = 100_000

    # SSRF-hardened website retrieval tool (Issue #17)
    web_fetch_connect_timeout_seconds: float = 5.0
    web_fetch_read_timeout_seconds: float = 10.0
    web_fetch_max_bytes: int = 512 * 1024
    web_fetch_max_redirects: int = 3
    web_fetch_allowed_ports: Tuple[int, ...] = (443,)

    # Safe email drafting & approval-gated sending (Issue #18)
    email_backend: str = "sandbox"
    email_recipient_allowlist: Tuple[str, ...] = ()
    email_from: Optional[str] = None
    smtp_host: Optional[str] = None
    smtp_port: int = 587
    smtp_username: Optional[str] = None
    smtp_password: Optional[str] = field(default=None, repr=False)
    smtp_use_tls: bool = True
    smtp_timeout_seconds: float = 10.0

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

        if not isinstance(self.file_store_backend, str):
            raise ValueError(
                "Invalid AGENTSHIELD_FILE_STORE_BACKEND; expected 'local' or 'gcs'."
            )
        file_store_backend = self.file_store_backend.strip().lower()
        if file_store_backend not in ("local", "gcs"):
            raise ValueError(
                f"Invalid AGENTSHIELD_FILE_STORE_BACKEND={self.file_store_backend!r}; "
                "expected 'local' or 'gcs'."
            )
        object.__setattr__(self, "file_store_backend", file_store_backend)

        validated_uploads_dir = _validate_uploads_dir(self.local_uploads_dir)
        object.__setattr__(self, "local_uploads_dir", validated_uploads_dir)

        bucket = self.gcs_uploads_bucket
        if bucket is not None:
            if not isinstance(bucket, str):
                raise ValueError("AGENTSHIELD_GCS_BUCKET must be a string.")
            bucket = bucket.strip() or None
        if file_store_backend == "gcs" and not bucket:
            raise ValueError(
                "AGENTSHIELD_GCS_BUCKET must be non-empty when AGENTSHIELD_FILE_STORE_BACKEND='gcs'."
            )
        object.__setattr__(self, "gcs_uploads_bucket", bucket)

        validated_prefix = _validate_gcs_prefix(self.gcs_uploads_prefix)
        object.__setattr__(self, "gcs_uploads_prefix", validated_prefix)

        _validate_int_range(
            "AGENTSHIELD_MAX_UPLOAD_BYTES", self.max_upload_bytes, 1, 50 * 1024 * 1024
        )
        _validate_int_range("AGENTSHIELD_PDF_MAX_PAGES", self.pdf_max_pages, 1, 500)
        _validate_int_range(
            "AGENTSHIELD_PDF_MAX_CHARS", self.pdf_max_chars, 100, 2_000_000
        )

        _validate_positive_float(
            "AGENTSHIELD_WEB_CONNECT_TIMEOUT", self.web_fetch_connect_timeout_seconds
        )
        _validate_positive_float(
            "AGENTSHIELD_WEB_READ_TIMEOUT", self.web_fetch_read_timeout_seconds
        )
        _validate_int_range(
            "AGENTSHIELD_WEB_MAX_BYTES",
            self.web_fetch_max_bytes,
            1024,
            5 * 1024 * 1024,
        )
        _validate_int_range(
            "AGENTSHIELD_WEB_MAX_REDIRECTS", self.web_fetch_max_redirects, 0, 10
        )
        validated_ports = _validate_allowed_ports(self.web_fetch_allowed_ports)
        object.__setattr__(self, "web_fetch_allowed_ports", validated_ports)

        if not isinstance(self.email_backend, str):
            raise ValueError(
                "Invalid AGENTSHIELD_EMAIL_BACKEND; expected 'sandbox' or 'smtp'."
            )
        email_backend = self.email_backend.strip().lower()
        if email_backend not in ("sandbox", "smtp"):
            raise ValueError(
                f"Invalid AGENTSHIELD_EMAIL_BACKEND={self.email_backend!r}; expected 'sandbox' or 'smtp'."
            )
        object.__setattr__(self, "email_backend", email_backend)

        try:
            normalized_allowlist = normalize_allowlist_entries(self.email_recipient_allowlist)
        except EmailValidationError as exc:
            raise ValueError(f"Invalid AGENTSHIELD_EMAIL_ALLOWLIST: {exc}") from exc
        object.__setattr__(self, "email_recipient_allowlist", normalized_allowlist)

        email_from = self.email_from
        if email_from is not None:
            if not isinstance(email_from, str):
                raise ValueError("AGENTSHIELD_EMAIL_FROM must be a string.")
            if email_from == "":
                email_from = None
            else:
                try:
                    email_from = validate_email_address(email_from)
                except EmailValidationError as exc:
                    raise ValueError(f"Invalid AGENTSHIELD_EMAIL_FROM: {exc}") from exc
        object.__setattr__(self, "email_from", email_from)

        smtp_host = self.smtp_host
        if smtp_host is not None:
            if not isinstance(smtp_host, str):
                raise ValueError("AGENTSHIELD_SMTP_HOST must be a string.")
            if smtp_host == "":
                smtp_host = None
            elif any(
                ord(ch) < 0x20
                or ord(ch) == 0x7F
                or (0x80 <= ord(ch) <= 0x9F)
                or ch.isspace()
                or ch in "\u2028\u2029\u0085"
                for ch in smtp_host
            ):
                raise ValueError(
                    "Invalid AGENTSHIELD_SMTP_HOST; must not contain control or whitespace characters."
                )
        object.__setattr__(self, "smtp_host", smtp_host)

        _validate_int_range("AGENTSHIELD_SMTP_PORT", self.smtp_port, 1, 65535)
        if not isinstance(self.smtp_use_tls, bool):
            raise ValueError("AGENTSHIELD_SMTP_USE_TLS must be a boolean.")
        _validate_positive_float(
            "AGENTSHIELD_SMTP_TIMEOUT_SECONDS", self.smtp_timeout_seconds
        )

        if email_backend == "smtp":
            if not email_from:
                raise ValueError(
                    "AGENTSHIELD_EMAIL_FROM must be set when AGENTSHIELD_EMAIL_BACKEND='smtp'."
                )
            if not smtp_host:
                raise ValueError(
                    "AGENTSHIELD_SMTP_HOST must be set when AGENTSHIELD_EMAIL_BACKEND='smtp'."
                )

        # Optional startup bootstrap user (fail closed; never strip before checking)
        bootstrap_username = self.bootstrap_username
        if bootstrap_username is not None:
            if not isinstance(bootstrap_username, str):
                raise ValueError("AGENTSHIELD_BOOTSTRAP_USERNAME must be a string.")
            if bootstrap_username == "":
                bootstrap_username = None
        object.__setattr__(self, "bootstrap_username", bootstrap_username)

        bootstrap_password = self.bootstrap_password
        if bootstrap_password is not None:
            if not isinstance(bootstrap_password, str):
                raise ValueError("AGENTSHIELD_BOOTSTRAP_PASSWORD must be a string.")
            if bootstrap_password == "":
                bootstrap_password = None
        object.__setattr__(self, "bootstrap_password", bootstrap_password)

        if (bootstrap_username is None) != (bootstrap_password is None):
            raise ValueError(
                "AGENTSHIELD_BOOTSTRAP_USERNAME and AGENTSHIELD_BOOTSTRAP_PASSWORD "
                "must both be set or both be unset."
            )

        if bootstrap_username is not None:
            if not (1 <= len(bootstrap_username) <= 128) or _has_control_or_whitespace(
                bootstrap_username
            ):
                raise ValueError(
                    "AGENTSHIELD_BOOTSTRAP_USERNAME must be 1..128 characters with no "
                    "control characters or whitespace."
                )

        if bootstrap_password is not None:
            if (
                not (12 <= len(bootstrap_password) <= 512)
                or "\x00" in bootstrap_password
                or not bootstrap_password.strip()
            ):
                raise ValueError(
                    "AGENTSHIELD_BOOTSTRAP_PASSWORD must be 12..512 characters, "
                    "not whitespace-only, with no NUL bytes."
                )

        if (
            not isinstance(self.bootstrap_agent_id, str)
            or not (1 <= len(self.bootstrap_agent_id) <= 128)
            or _has_control_or_whitespace(self.bootstrap_agent_id)
        ):
            raise ValueError(
                "AGENTSHIELD_BOOTSTRAP_AGENT_ID must be 1..128 characters with no "
                "control characters or whitespace."
            )

        if (
            not isinstance(self.bootstrap_agent_role, str)
            or self.bootstrap_agent_role not in _VALID_BOOTSTRAP_AGENT_ROLES
        ):
            raise ValueError(
                "AGENTSHIELD_BOOTSTRAP_AGENT_ROLE must be one of "
                f"{', '.join(_VALID_BOOTSTRAP_AGENT_ROLES)}."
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
    auth_require_origin_on_login = _parse_bool_env(
        "AGENTSHIELD_REQUIRE_ORIGIN_ON_LOGIN", False
    )

    raw_bootstrap_username = os.environ.get("AGENTSHIELD_BOOTSTRAP_USERNAME")
    bootstrap_username = None if not raw_bootstrap_username else raw_bootstrap_username
    raw_bootstrap_password = os.environ.get("AGENTSHIELD_BOOTSTRAP_PASSWORD")
    bootstrap_password = None if not raw_bootstrap_password else raw_bootstrap_password
    bootstrap_agent_id = os.environ.get("AGENTSHIELD_BOOTSTRAP_AGENT_ID", "assistant-001")
    bootstrap_agent_role = os.environ.get("AGENTSHIELD_BOOTSTRAP_AGENT_ROLE", "assistant")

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

    file_store_backend = os.environ.get("AGENTSHIELD_FILE_STORE_BACKEND", "local").strip().lower()
    if file_store_backend not in ("local", "gcs"):
        raise ValueError(
            f"Invalid AGENTSHIELD_FILE_STORE_BACKEND={file_store_backend!r}; expected 'local' or 'gcs'."
        )

    local_uploads_dir = _validate_uploads_dir(
        os.environ.get("AGENTSHIELD_UPLOADS_DIR", "uploads_storage")
    )
    raw_gcs_bucket = os.environ.get("AGENTSHIELD_GCS_BUCKET")
    gcs_uploads_bucket = raw_gcs_bucket.strip() or None if raw_gcs_bucket is not None else None
    if file_store_backend == "gcs" and not gcs_uploads_bucket:
        raise ValueError(
            "AGENTSHIELD_GCS_BUCKET must be non-empty when AGENTSHIELD_FILE_STORE_BACKEND='gcs'."
        )
    gcs_uploads_prefix = _validate_gcs_prefix(
        os.environ.get("AGENTSHIELD_GCS_PREFIX", "uploads/")
    )

    try:
        max_upload_bytes = int(
            os.environ.get("AGENTSHIELD_MAX_UPLOAD_BYTES", str(5 * 1024 * 1024))
        )
    except ValueError as exc:
        raise ValueError(
            f"AGENTSHIELD_MAX_UPLOAD_BYTES must be an integer between 1 and {50 * 1024 * 1024}."
        ) from exc

    try:
        pdf_max_pages = int(
            os.environ.get("AGENTSHIELD_PDF_MAX_PAGES", "50")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_PDF_MAX_PAGES must be an integer between 1 and 500."
        ) from exc

    try:
        pdf_max_chars = int(
            os.environ.get("AGENTSHIELD_PDF_MAX_CHARS", "100000")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_PDF_MAX_CHARS must be an integer between 100 and 2000000."
        ) from exc

    try:
        web_fetch_connect_timeout_seconds = float(
            os.environ.get("AGENTSHIELD_WEB_CONNECT_TIMEOUT", "5.0")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_WEB_CONNECT_TIMEOUT must be a finite number > 0."
        ) from exc

    try:
        web_fetch_read_timeout_seconds = float(
            os.environ.get("AGENTSHIELD_WEB_READ_TIMEOUT", "10.0")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_WEB_READ_TIMEOUT must be a finite number > 0."
        ) from exc

    try:
        web_fetch_max_bytes = int(
            os.environ.get("AGENTSHIELD_WEB_MAX_BYTES", str(512 * 1024))
        )
    except ValueError as exc:
        raise ValueError(
            f"AGENTSHIELD_WEB_MAX_BYTES must be an integer between 1024 and {5 * 1024 * 1024}."
        ) from exc

    try:
        web_fetch_max_redirects = int(
            os.environ.get("AGENTSHIELD_WEB_MAX_REDIRECTS", "3")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_WEB_MAX_REDIRECTS must be an integer between 0 and 10."
        ) from exc

    web_fetch_allowed_ports = _parse_allowed_ports(
        os.environ.get("AGENTSHIELD_WEB_ALLOWED_PORTS")
    )

    email_backend = os.environ.get("AGENTSHIELD_EMAIL_BACKEND", "sandbox").strip().lower()
    if email_backend not in ("sandbox", "smtp"):
        raise ValueError(
            f"Invalid AGENTSHIELD_EMAIL_BACKEND={email_backend!r}; expected 'sandbox' or 'smtp'."
        )
    try:
        email_recipient_allowlist = normalize_allowlist_entries(
            os.environ.get("AGENTSHIELD_EMAIL_ALLOWLIST")
        )
    except EmailValidationError as exc:
        raise ValueError(f"Invalid AGENTSHIELD_EMAIL_ALLOWLIST: {exc}") from exc

    raw_email_from = os.environ.get("AGENTSHIELD_EMAIL_FROM")
    email_from = raw_email_from if raw_email_from else None

    raw_smtp_host = os.environ.get("AGENTSHIELD_SMTP_HOST")
    smtp_host = raw_smtp_host if raw_smtp_host else None

    try:
        smtp_port = int(os.environ.get("AGENTSHIELD_SMTP_PORT", "587"))
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_SMTP_PORT must be an integer between 1 and 65535."
        ) from exc

    raw_smtp_username = os.environ.get("AGENTSHIELD_SMTP_USERNAME")
    smtp_username = raw_smtp_username if raw_smtp_username else None
    raw_smtp_password = os.environ.get("AGENTSHIELD_SMTP_PASSWORD")
    smtp_password = raw_smtp_password if raw_smtp_password else None
    smtp_use_tls = _parse_bool_env("AGENTSHIELD_SMTP_USE_TLS", True)

    try:
        smtp_timeout_seconds = float(
            os.environ.get("AGENTSHIELD_SMTP_TIMEOUT_SECONDS", "10.0")
        )
    except ValueError as exc:
        raise ValueError(
            "AGENTSHIELD_SMTP_TIMEOUT_SECONDS must be a finite number > 0."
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
        require_approval_for_sensitive=_parse_bool_env("AGENTSHIELD_REQUIRE_APPROVAL", True),
        session_cookie_name=session_cookie_name,
        cookie_secure=cookie_secure,
        session_absolute_ttl_seconds=session_absolute_ttl_seconds,
        session_idle_timeout_seconds=session_idle_timeout_seconds,
        auth_dev_demo_login=auth_dev_demo_login,
        auth_allowed_origins=auth_allowed_origins,
        auth_require_origin_on_login=auth_require_origin_on_login,
        bootstrap_username=bootstrap_username,
        bootstrap_password=bootstrap_password,
        bootstrap_agent_id=bootstrap_agent_id,
        bootstrap_agent_role=bootstrap_agent_role,
        orchestrator_max_steps=orchestrator_max_steps,
        gemini_timeout_seconds=gemini_timeout_seconds,
        gemini_max_retries=gemini_max_retries,
        file_store_backend=file_store_backend,
        local_uploads_dir=local_uploads_dir,
        gcs_uploads_bucket=gcs_uploads_bucket,
        gcs_uploads_prefix=gcs_uploads_prefix,
        max_upload_bytes=max_upload_bytes,
        pdf_max_pages=pdf_max_pages,
        pdf_max_chars=pdf_max_chars,
        web_fetch_connect_timeout_seconds=web_fetch_connect_timeout_seconds,
        web_fetch_read_timeout_seconds=web_fetch_read_timeout_seconds,
        web_fetch_max_bytes=web_fetch_max_bytes,
        web_fetch_max_redirects=web_fetch_max_redirects,
        web_fetch_allowed_ports=web_fetch_allowed_ports,
        email_backend=email_backend,
        email_recipient_allowlist=email_recipient_allowlist,
        email_from=email_from,
        smtp_host=smtp_host,
        smtp_port=smtp_port,
        smtp_username=smtp_username,
        smtp_password=smtp_password,
        smtp_use_tls=smtp_use_tls,
        smtp_timeout_seconds=smtp_timeout_seconds,
    )


# Global config instance
config = load_config()