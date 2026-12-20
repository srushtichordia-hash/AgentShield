"""Safe email validation, allowlist enforcement, and delivery adapters (Issue #18).

Pure Python standard library implementation:
- Zero new PyPI dependencies.
- Strict CRLF / header-control / multi-recipient injection rejection.
- Exact email and exact domain (IDNA-normalized) allowlist matching.
- Default offline SandboxEmailAdapter storing only redacted metadata.
- Optional SMTPEmailAdapter using STARTTLS/SSL with bounded timeout and
  credential-safe error reporting.
"""

from __future__ import annotations

import copy
import math
import re
import smtplib
import ssl
import threading
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

_MAX_EMAIL_LEN = 254
_MAX_LOCAL_LEN = 64
_MAX_LABEL_LEN = 63
_MAX_SUBJECT_LEN = 200
_MAX_BODY_LEN = 50_000

# Exclude quotes, backslashes, whitespace, commas, semicolons, angle brackets.
_LOCAL_PART_RE = re.compile(r"^[A-Za-z0-9.!#$%&*+/=?^_`{|}~-]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_TO_CHARS = frozenset({",", ";", "<", ">", '"', "'", "\\"})
_EXTRA_CONTROL_CHARS = frozenset({"\u2028", "\u2029", "\u0085"})


class EmailValidationError(ValueError):
    """Deterministic pre-dispatch validation, header-injection, or allowlist failure."""


class EmailDeliveryError(RuntimeError):
    """Transport or provider failure (never contains credentials, host secrets, or PII)."""


def _has_disallowed_control_chars(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F) or ch in _EXTRA_CONTROL_CHARS:
            return True
    return False


def _normalize_domain(raw_domain: str) -> str:
    if not raw_domain or not isinstance(raw_domain, str):
        raise EmailValidationError("Email domain must be non-empty")
    if _has_disallowed_control_chars(raw_domain) or any(ch.isspace() for ch in raw_domain):
        raise EmailValidationError("Email domain contains invalid characters")
    if raw_domain.startswith(".") or raw_domain.endswith(".") or ".." in raw_domain:
        raise EmailValidationError("Email domain has invalid dot placement")
    try:
        ascii_domain = raw_domain.encode("idna").decode("ascii").lower()
    except (UnicodeError, UnicodeEncodeError, UnicodeDecodeError):
        raise EmailValidationError("Email domain is not valid ASCII/IDNA") from None
    if "." not in ascii_domain:
        raise EmailValidationError("Email domain must contain at least one dot")
    if ascii_domain.startswith(".") or ascii_domain.endswith(".") or ".." in ascii_domain:
        raise EmailValidationError("Email domain has invalid dot placement")
    labels = ascii_domain.split(".")
    for label in labels:
        if not (1 <= len(label) <= _MAX_LABEL_LEN):
            raise EmailValidationError("Email domain label length is invalid")
        if not _DOMAIN_LABEL_RE.match(label):
            raise EmailValidationError("Email domain label contains invalid characters")
    return ascii_domain


def validate_email_address(address: str) -> str:
    """Validate a single email address and return canonical form with lowercased IDNA domain."""
    if not isinstance(address, str):
        raise EmailValidationError("Email address must be a string")
    if not address or not address.strip():
        raise EmailValidationError("Email address must be non-empty")
    if _has_disallowed_control_chars(address):
        raise EmailValidationError("Email address contains control or line-break characters")
    for ch in address:
        if ch.isspace() or ch in _FORBIDDEN_TO_CHARS:
            raise EmailValidationError("Email address must be a single address with safe characters")
    if len(address) > _MAX_EMAIL_LEN:
        raise EmailValidationError("Email address exceeds maximum length")
    if address.count("@") != 1:
        raise EmailValidationError("Email address must contain exactly one '@'")

    local, raw_domain = address.split("@", 1)
    if not (1 <= len(local) <= _MAX_LOCAL_LEN):
        raise EmailValidationError("Email local part length is invalid")
    if local.startswith(".") or local.endswith(".") or ".." in local:
        raise EmailValidationError("Email local part has invalid dot placement")
    if not _LOCAL_PART_RE.match(local):
        raise EmailValidationError("Email local part contains invalid characters")

    domain = _normalize_domain(raw_domain)
    normalized = f"{local}@{domain}"
    if len(normalized) > _MAX_EMAIL_LEN:
        raise EmailValidationError("Normalized email address exceeds maximum length")
    return normalized


def validate_email_fields(to: str, subject: str, body: str) -> Tuple[str, str, str]:
    """Validate email fields deterministically with zero network I/O.

    Returns canonical ``(normalized_to, subject, body)``.
    """
    normalized_to = validate_email_address(to)

    if not isinstance(subject, str):
        raise EmailValidationError("Email subject must be a string")
    if not subject or not subject.strip():
        raise EmailValidationError("Email subject must be non-empty")
    if len(subject) > _MAX_SUBJECT_LEN:
        raise EmailValidationError("Email subject exceeds maximum length")
    if _has_disallowed_control_chars(subject):
        raise EmailValidationError("Email subject contains control or line-break characters")
    try:
        subject.encode("utf-8")
    except UnicodeEncodeError:
        raise EmailValidationError("Email subject must be valid UTF-8") from None

    if not isinstance(body, str):
        raise EmailValidationError("Email body must be a string")
    if not body or not body.strip():
        raise EmailValidationError("Email body must be non-empty")
    if len(body) > _MAX_BODY_LEN:
        raise EmailValidationError("Email body exceeds maximum length")
    if "\x00" in body:
        raise EmailValidationError("Email body must not contain NUL bytes")
    try:
        body.encode("utf-8")
    except UnicodeEncodeError:
        raise EmailValidationError("Email body must be valid UTF-8") from None

    return normalized_to, subject, body


def normalize_allowlist_entries(raw_entries: Union[str, Iterable[str], None]) -> Tuple[str, ...]:
    """Normalize allowlist entries to exact lowercase email addresses or IDNA domains."""
    if raw_entries is None:
        return ()
    if isinstance(raw_entries, str):
        candidates: Iterable[str] = raw_entries.split(",")
    else:
        candidates = raw_entries

    normalized: List[str] = []
    seen = set()
    for raw in candidates:
        if not isinstance(raw, str):
            raise EmailValidationError("Email allowlist entry must be a string")
        entry = raw.strip()
        if not entry:
            continue
        if _has_disallowed_control_chars(entry) or any(ch.isspace() for ch in entry):
            raise EmailValidationError("Email allowlist entry contains invalid characters")
        if entry.startswith("@"):
            canonical = _normalize_domain(entry[1:])
        elif "@" in entry:
            validated_addr = validate_email_address(entry)
            local, domain = validated_addr.split("@", 1)
            canonical = f"{local.lower()}@{domain}"
        else:
            canonical = _normalize_domain(entry)
        if canonical not in seen:
            seen.add(canonical)
            normalized.append(canonical)
    return tuple(normalized)


def _matches_allowlist(normalized_to: str, allowlist: Tuple[str, ...]) -> bool:
    canonical_to = validate_email_address(normalized_to)
    local, domain = canonical_to.split("@", 1)
    lowered_email = f"{local.lower()}@{domain}"
    for raw_entry in allowlist:
        entry = raw_entry.strip().lower()
        if entry.startswith("@"):
            entry = entry[1:]
        if not entry:
            continue
        if "@" in entry:
            if lowered_email == entry:
                return True
        else:
            # Exact domain match ONLY — never substring/suffix match.
            if domain == entry:
                return True
    return False


def check_recipient_allowlist(normalized_to: str, allowlist: Tuple[str, ...]) -> None:
    """Enforce configured recipient allowlist (empty allowlist imposes no extra restriction)."""
    canonical_to = validate_email_address(normalized_to)
    if not allowlist:
        return
    if not _matches_allowlist(canonical_to, allowlist):
        raise EmailValidationError("Recipient is not in configured allowlist")


def is_allowlisted_recipient(normalized_to: str, allowlist: Tuple[str, ...]) -> bool:
    """Return True iff allowlist is non-empty and recipient matches an exact email or domain."""
    if not allowlist:
        return False
    try:
        return _matches_allowlist(normalized_to, allowlist)
    except EmailValidationError:
        return False


def _validate_idempotency_key(idempotency_key: str) -> str:
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise EmailValidationError("idempotency_key must be a non-empty string")
    if _has_disallowed_control_chars(idempotency_key):
        raise EmailValidationError("idempotency_key contains invalid control characters")
    return idempotency_key


@dataclass(frozen=True)
class EmailDispatchResult:
    """Immutable metadata returned by an email delivery adapter."""

    provider: str
    simulated: bool
    message_id: str
    idempotency_key: str
    recipient_domain: str
    dispatched_at: datetime


class EmailDeliveryAdapter(ABC):
    """Abstract email delivery provider."""

    @property
    @abstractmethod
    def provider_name(self) -> str: ...

    @property
    @abstractmethod
    def is_simulated(self) -> bool: ...

    @abstractmethod
    def send(
        self,
        *,
        to: str,
        subject: str,
        body: str,
        idempotency_key: str,
    ) -> EmailDispatchResult: ...


class SandboxEmailAdapter(EmailDeliveryAdapter):
    """Thread-safe offline email adapter storing ONLY redacted dispatch metadata."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ledger: Dict[str, Dict[str, Any]] = {}

    @property
    def provider_name(self) -> str:
        return "sandbox"

    @property
    def is_simulated(self) -> bool:
        return True

    def send(
        self,
        *,
        to: str,
        subject: str,
        body: str,
        idempotency_key: str,
    ) -> EmailDispatchResult:
        normalized_to, valid_subject, valid_body = validate_email_fields(to, subject, body)
        key = _validate_idempotency_key(idempotency_key)
        recipient_domain = normalized_to.rsplit("@", 1)[1]
        dispatched_at = datetime.now(timezone.utc)
        message_id = f"sandbox-{uuid.uuid4()}"

        with self._lock:
            if key in self._ledger:
                raise PermissionError(
                    "Duplicate idempotency_key rejected by sandbox email adapter"
                )
            self._ledger[key] = {
                "message_id": message_id,
                "idempotency_key": key,
                "recipient_domain": recipient_domain,
                "subject_len": len(valid_subject),
                "body_len": len(valid_body),
                "dispatched_at": dispatched_at,
            }

        return EmailDispatchResult(
            provider=self.provider_name,
            simulated=self.is_simulated,
            message_id=message_id,
            idempotency_key=key,
            recipient_domain=recipient_domain,
            dispatched_at=dispatched_at,
        )

    def get_dispatches(self) -> List[Dict[str, Any]]:
        """Return deep copies of redacted dispatch records."""
        with self._lock:
            return [copy.deepcopy(entry) for entry in self._ledger.values()]

    def clear(self) -> None:
        """Clear in-memory sandbox ledger (for testing)."""
        with self._lock:
            self._ledger.clear()


class SMTPEmailAdapter(EmailDeliveryAdapter):
    """Stdlib SMTP delivery adapter with TLS verification and credential-safe errors."""

    def __init__(
        self,
        *,
        host: str,
        port: int = 587,
        email_from: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        use_tls: bool = True,
        timeout_seconds: float = 10.0,
    ) -> None:
        if not isinstance(host, str) or not host.strip():
            raise EmailValidationError("SMTP host must be non-empty")
        if _has_disallowed_control_chars(host) or any(ch.isspace() for ch in host):
            raise EmailValidationError("SMTP host contains invalid characters")
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise EmailValidationError("SMTP port must be an integer between 1 and 65535")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise EmailValidationError("SMTP timeout_seconds must be a finite number > 0")
        if (username is None) != (password is None):
            raise EmailValidationError(
                "SMTP username and password must both be set or both omitted"
            )
        if username is not None and not use_tls and port != 465:
            raise EmailValidationError(
                "SMTP credentials require TLS (use_tls=True or port=465)"
            )

        self._host = host.strip()
        self._port = port
        self._email_from = validate_email_address(email_from)
        self._username = username
        self._password = password
        self._use_tls = bool(use_tls)
        self._timeout_seconds = float(timeout_seconds)

    @property
    def provider_name(self) -> str:
        return "smtp"

    @property
    def is_simulated(self) -> bool:
        return False

    def send(
        self,
        *,
        to: str,
        subject: str,
        body: str,
        idempotency_key: str,
    ) -> EmailDispatchResult:
        normalized_to, valid_subject, valid_body = validate_email_fields(to, subject, body)
        key = _validate_idempotency_key(idempotency_key)
        recipient_domain = normalized_to.rsplit("@", 1)[1]
        dispatched_at = datetime.now(timezone.utc)
        message_id = f"smtp-{uuid.uuid4()}"

        msg = EmailMessage()
        msg["From"] = self._email_from
        msg["To"] = normalized_to
        msg["Subject"] = valid_subject
        msg["X-AgentShield-Idempotency-Key"] = key
        msg.set_content(valid_body, subtype="plain", charset="utf-8")

        try:
            ssl_ctx = ssl.create_default_context()
            if self._port == 465:
                with smtplib.SMTP_SSL(
                    self._host,
                    self._port,
                    timeout=self._timeout_seconds,
                    context=ssl_ctx,
                ) as smtp:
                    smtp.ehlo()
                    if self._username is not None and self._password is not None:
                        smtp.login(self._username, self._password)
                    smtp.send_message(msg)
            else:
                with smtplib.SMTP(
                    self._host,
                    self._port,
                    timeout=self._timeout_seconds,
                ) as smtp:
                    smtp.ehlo()
                    if self._use_tls:
                        smtp.starttls(context=ssl_ctx)
                        smtp.ehlo()
                    if self._username is not None and self._password is not None:
                        smtp.login(self._username, self._password)
                    smtp.send_message(msg)
        except (smtplib.SMTPException, OSError, TimeoutError):
            raise EmailDeliveryError("SMTP delivery failed or timed out") from None

        return EmailDispatchResult(
            provider=self.provider_name,
            simulated=self.is_simulated,
            message_id=message_id,
            idempotency_key=key,
            recipient_domain=recipient_domain,
            dispatched_at=dispatched_at,
        )


_adapter_lock = threading.Lock()
_override_adapter: Optional[EmailDeliveryAdapter] = None
_default_adapter: Optional[EmailDeliveryAdapter] = None
_default_adapter_key: Optional[Tuple[Any, ...]] = None


def get_email_adapter() -> EmailDeliveryAdapter:
    """Return the configured EmailDeliveryAdapter singleton."""
    global _default_adapter, _default_adapter_key
    from . import config as config_module

    with _adapter_lock:
        if _override_adapter is not None:
            return _override_adapter
        cfg = config_module.config
        backend = cfg.email_backend
        cache_key: Tuple[Any, ...] = (
            backend,
            cfg.email_from,
            cfg.smtp_host,
            cfg.smtp_port,
            cfg.smtp_username,
            cfg.smtp_password,
            cfg.smtp_use_tls,
            cfg.smtp_timeout_seconds,
        )
        if _default_adapter is not None and _default_adapter_key == cache_key:
            return _default_adapter
        if backend == "sandbox":
            _default_adapter = SandboxEmailAdapter()
        elif backend == "smtp":
            if not cfg.email_from or not cfg.smtp_host:
                raise EmailValidationError(
                    "SMTP backend requires AGENTSHIELD_EMAIL_FROM and AGENTSHIELD_SMTP_HOST"
                )
            _default_adapter = SMTPEmailAdapter(
                host=cfg.smtp_host,
                port=cfg.smtp_port,
                email_from=cfg.email_from,
                username=cfg.smtp_username,
                password=cfg.smtp_password,
                use_tls=cfg.smtp_use_tls,
                timeout_seconds=cfg.smtp_timeout_seconds,
            )
        else:
            raise EmailValidationError(f"Unsupported email backend: {backend!r}")
        _default_adapter_key = cache_key
        return _default_adapter


def set_email_adapter(adapter: EmailDeliveryAdapter) -> None:
    """Override the active email delivery adapter (primarily for tests)."""
    global _override_adapter
    with _adapter_lock:
        _override_adapter = adapter


def reset_email_adapter() -> None:
    """Clear any adapter override and default cached instance."""
    global _override_adapter, _default_adapter, _default_adapter_key
    with _adapter_lock:
        _override_adapter = None
        _default_adapter = None
        _default_adapter_key = None
