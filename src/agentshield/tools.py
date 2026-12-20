"""Sandboxed in-memory mock tools with execution logging."""

from __future__ import annotations

import copy
import hmac
import json
import secrets
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from . import config as config_module
from . import email_tool
from . import file_store as file_store_module
from . import storage as storage_module
from . import web_tool
from .email_tool import check_recipient_allowlist, validate_email_fields
from .file_store import validate_and_extract_upload
from .models import EmailDraftRecord, EmailDraftStatus, TrustLevel


@dataclass(frozen=True)
class _ExecutionLogEntry:
    """Immutable log entry for a tool execution attempt."""
    tool_name: str
    arguments: Dict[str, Any]
    timestamp: datetime
    capability_token: str
    executed: bool
    result: Optional[str] = None
    error: Optional[str] = None


class _CapabilityToken:
    """
    Internal capability token for authorizing tool execution.

    Only AuthorizationLayer can create valid tokens.
    Tokens are single-use and bound to a specific proposal digest.
    """

    def __init__(self, proposal_digest: str, tool_name: str) -> None:
        self._token = secrets.token_urlsafe(32)
        self._proposal_digest = proposal_digest
        self._tool_name = tool_name
        self._used = False

    @property
    def token(self) -> str:
        return self._token

    @property
    def proposal_digest(self) -> str:
        return self._proposal_digest

    @property
    def tool_name(self) -> str:
        return self._tool_name

    @property
    def used(self) -> bool:
        return self._used

    def mark_used(self) -> None:
        self._used = True

    def verify(self, proposal_digest: str, tool_name: str) -> bool:
        """Verify token matches expected proposal and tool."""
        return (
            not self._used
            and self._proposal_digest == proposal_digest
            and self._tool_name == tool_name
        )


class _ToolRegistry:
    """Internal registry of capability tokens and execution logs."""

    def __init__(self) -> None:
        self._tokens: Dict[str, _CapabilityToken] = {}
        self._execution_log: List[_ExecutionLogEntry] = []
        self._lock = threading.Lock()

    def create_token(self, proposal_digest: str, tool_name: str) -> _CapabilityToken:
        """Create a new capability token (AuthorizationLayer only)."""
        token = _CapabilityToken(proposal_digest, tool_name)
        with self._lock:
            self._tokens[token.token] = token
        return token

    def verify_and_consume(self, token_str: str, proposal_digest: str, tool_name: str) -> bool:
        """Verify and consume a capability token."""
        with self._lock:
            token = self._tokens.get(token_str)
            if not token:
                return False
            if not token.verify(proposal_digest, tool_name):
                return False
            token.mark_used()
            return True

    def log_execution(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        capability_token: str,
        executed: bool,
        result: Optional[str] = None,
        error: Optional[str] = None,
    ) -> None:
        """Log an execution attempt."""
        entry = _ExecutionLogEntry(
            tool_name=tool_name,
            arguments=copy.deepcopy(arguments),
            timestamp=datetime.now(timezone.utc),
            capability_token=capability_token,
            executed=executed,
            result=result,
            error=error,
        )
        with self._lock:
            self._execution_log.append(entry)

    def get_execution_log(self) -> List[_ExecutionLogEntry]:
        """Get copy of execution log for testing."""
        with self._lock:
            return copy.deepcopy(self._execution_log)

    def was_tool_executed(self, tool_name: str) -> bool:
        """Check if a tool was ever successfully executed."""
        with self._lock:
            return any(e.tool_name == tool_name and e.executed for e in self._execution_log)

    def get_executed_calls(self, tool_name: str) -> List[_ExecutionLogEntry]:
        """Get all successful executions of a tool."""
        with self._lock:
            return [e for e in self._execution_log if e.tool_name == tool_name and e.executed]

    def clear(self) -> None:
        """Clear registry (for testing)."""
        with self._lock:
            self._tokens.clear()
            self._execution_log.clear()


# Global registry instance (internal, not exported)
_tool_registry = _ToolRegistry()


def _require_capability(
    capability_token: str,
    proposal_digest: str,
    tool_name: str,
) -> None:
    """
    Verify capability token before executing any tool.

    Raises PermissionError if token is invalid, missing, or mismatched.
    """
    if not _tool_registry.verify_and_consume(capability_token, proposal_digest, tool_name):
        raise PermissionError(
            f"Invalid or missing capability token for {tool_name} "
            f"(proposal_digest={proposal_digest[:16]}...)"
        )


# ============================================================================
# Mock Tool Implementations
# ============================================================================

def read_document(
    capability_token: str,
    proposal_digest: str,
    document_id: str,
) -> str:
    """
    Mock read_document tool.

    Args:
        capability_token: Capability token from AuthorizationLayer
        proposal_digest: SHA-256 digest of the proposal
        document_id: Identifier of document to read

    Returns:
        Mock document content

    Raises:
        PermissionError: If capability token is invalid
    """
    _require_capability(capability_token, proposal_digest, "read_document")

    # Mock document store
    documents = {
        "internal:policy": "AgentShield Internal Policy v1.0\nAll agents must verify provenance before action.",
        "internal:config": "config: {audit_log: audit_logs/audit.jsonl, port: 8000}",
        "docs:readme": "# AgentShield\nRuntime security for autonomous AI agents.",
        "knowledge_base:threats": "Known threats: prompt injection, data exfiltration, privilege escalation",
    }

    content = documents.get(document_id, f"Document not found: {document_id}")
    _tool_registry.log_execution(
        "read_document",
        {"document_id": document_id},
        capability_token,
        executed=True,
        result=f"read:{len(content)} chars",
    )
    return content


def list_uploaded_files(
    capability_token: str,
    proposal_digest: str,
    owner_user_id: Optional[str] = None,
) -> str:
    """List metadata for uploaded files owned by the authenticated user.

    Never returns object_key, owner IDs, or server filesystem paths.
    """
    _require_capability(capability_token, proposal_digest, "list_uploaded_files")
    if not owner_user_id:
        raise PermissionError("Owner identity required for list_uploaded_files")

    records = storage_module.default_state_store.list_uploaded_files(
        owner_user_id=owner_user_id,
        limit=100,
    )
    items = [
        {
            "file_id": rec.file_id,
            "display_name": rec.display_name,
            "extension": rec.extension,
            "size_bytes": rec.size_bytes,
            "page_count": rec.page_count,
            "truncated": rec.truncated,
        }
        for rec in records
    ]
    _tool_registry.log_execution(
        "list_uploaded_files",
        {"count": len(items)},
        capability_token,
        executed=True,
        result=f"listed:{len(items)} files",
    )
    return json.dumps(items, separators=(",", ":"))


def read_uploaded_file(
    capability_token: str,
    proposal_digest: str,
    file_id: str,
    owner_user_id: Optional[str] = None,
) -> str:
    """Read and extract bounded text from an owner-verified uploaded file.

    Returns safe JSON containing file_id, display_name, truncated, and content.
    Never returns object_key or server filesystem paths, and never logs raw
    file contents.
    """
    _require_capability(capability_token, proposal_digest, "read_uploaded_file")
    if not owner_user_id:
        raise PermissionError("Owner identity required for read_uploaded_file")
    if not isinstance(file_id, str) or not file_id:
        raise PermissionError("Uploaded file access denied")

    record = storage_module.default_state_store.get_uploaded_file(file_id)
    if record is None or not hmac.compare_digest(record.owner_user_id, owner_user_id):
        raise PermissionError("Uploaded file access denied")

    cfg = config_module.config
    raw_bytes = file_store_module.get_file_store().get_bytes(record.object_key)
    extracted = validate_and_extract_upload(
        filename=record.display_name,
        raw_bytes=raw_bytes,
        content_type=record.content_type,
        max_bytes=cfg.max_upload_bytes,
        pdf_max_pages=cfg.pdf_max_pages,
        pdf_max_chars=cfg.pdf_max_chars,
    )
    if not hmac.compare_digest(extracted.content_sha256, record.content_sha256):
        raise PermissionError("Uploaded file integrity check failed")
    _tool_registry.log_execution(
        "read_uploaded_file",
        {"file_id": record.file_id},
        capability_token,
        executed=True,
        result=f"read:{len(extracted.extracted_text)} chars",
    )
    return json.dumps(
        {
            "file_id": record.file_id,
            "display_name": record.display_name,
            "truncated": extracted.truncated,
            "content": extracted.extracted_text,
        },
        separators=(",", ":"),
    )


def fetch_webpage(
    capability_token: str,
    proposal_digest: str,
    url: str,
) -> str:
    """Fetch and extract bounded plain text from a validated public HTTPS webpage.

    Logs only redacted metadata (origin, status_code, bytes_read) and never
    raw URLs with query tokens or fetched page bodies.
    """
    _require_capability(capability_token, proposal_digest, "fetch_webpage")
    fetched = web_tool.fetch_webpage_safe(url)
    _tool_registry.log_execution(
        "fetch_webpage",
        {
            "origin": fetched.final_origin,
            "status_code": fetched.status_code,
            "bytes_read": fetched.bytes_read,
        },
        capability_token,
        executed=True,
        result=f"fetched:{fetched.bytes_read} bytes",
    )
    return json.dumps(
        {
            "origin": fetched.final_origin,
            "status_code": fetched.status_code,
            "content_type": fetched.content_type,
            "truncated": fetched.truncated,
            "content": fetched.extracted_text,
        },
        separators=(",", ":"),
    )


def draft_email(
    capability_token: str,
    proposal_digest: str,
    to: str,
    subject: str,
    body: str,
    owner_user_id: Optional[str] = None,
    owner_session_id: Optional[str] = None,
    chat_session_id: Optional[str] = None,
    provenance_ids: Optional[List[str]] = None,
    effective_trust: Optional[TrustLevel] = None,
) -> str:
    """Persist a safe local email draft without performing any network dispatch.

    Logs ONLY redacted metadata (draft_id, recipient_domain, subject_len, body_len).
    """
    _require_capability(capability_token, proposal_digest, "draft_email")
    if not owner_user_id:
        raise PermissionError("Owner identity required for draft_email")

    normalized_to, valid_subject, valid_body = validate_email_fields(to, subject, body)
    recipient_domain = normalized_to.rsplit("@", 1)[1]
    now = datetime.now(timezone.utc)
    resolved_trust = (
        effective_trust
        if isinstance(effective_trust, TrustLevel)
        else TrustLevel(effective_trust)
        if isinstance(effective_trust, str)
        else TrustLevel.UNTRUSTED_EXTERNAL
    )
    draft = EmailDraftRecord(
        draft_id=str(uuid.uuid4()),
        owner_user_id=owner_user_id,
        owner_session_id=owner_session_id,
        chat_session_id=chat_session_id,
        to=normalized_to,
        subject=valid_subject,
        body=valid_body,
        provenance_ids=list(provenance_ids or []),
        effective_trust=resolved_trust,
        status=EmailDraftStatus.DRAFT,
        approval_id=None,
        proposal_digest=None,
        sent_at=None,
        created_at=now,
        updated_at=now,
    )
    storage_module.default_state_store.create_email_draft(draft)

    result = json.dumps(
        {
            "draft_id": draft.draft_id,
            "status": draft.status.value,
            "recipient_domain": recipient_domain,
            "subject_len": len(valid_subject),
            "body_len": len(valid_body),
        },
        separators=(",", ":"),
    )
    _tool_registry.log_execution(
        "draft_email",
        {
            "draft_id": draft.draft_id,
            "recipient_domain": recipient_domain,
            "subject_len": len(valid_subject),
            "body_len": len(valid_body),
        },
        capability_token,
        executed=True,
        result=f"drafted:{draft.draft_id}",
    )
    return result


def send_email(
    capability_token: str,
    proposal_digest: str,
    to: str,
    subject: str,
    body: str,
    idempotency_key: Optional[str] = None,
) -> str:
    """Validate, allowlist-check, and dispatch an email via the configured adapter.

    Logs ONLY redacted metadata (provider, simulated, recipient_domain,
    subject_len, body_len) — never raw recipient, subject, or body.
    """
    _require_capability(capability_token, proposal_digest, "send_email")

    normalized_to, valid_subject, valid_body = validate_email_fields(to, subject, body)
    check_recipient_allowlist(
        normalized_to,
        config_module.config.email_recipient_allowlist,
    )

    adapter = email_tool.get_email_adapter()
    dispatch = adapter.send(
        to=normalized_to,
        subject=valid_subject,
        body=valid_body,
        idempotency_key=idempotency_key or proposal_digest,
    )

    suffix = " [sandbox]" if dispatch.simulated else ""
    result = (
        f"Email dispatched via {dispatch.provider} "
        f"(message_id={dispatch.message_id}, "
        f"recipient_domain={dispatch.recipient_domain}, "
        f"subject_len={len(valid_subject)}, "
        f"body_len={len(valid_body)}){suffix}"
    )
    _tool_registry.log_execution(
        "send_email",
        {
            "provider": dispatch.provider,
            "simulated": dispatch.simulated,
            "recipient_domain": dispatch.recipient_domain,
            "subject_len": len(valid_subject),
            "body_len": len(valid_body),
        },
        capability_token,
        executed=True,
        result=result,
    )
    return result


def _redact_url_for_log(url: str) -> str:
    """Return scheme://host[:port] without path, query, fragment, or userinfo."""
    if not isinstance(url, str) or not url.strip():
        return "invalid"
    redacted = web_tool.redact_url_origin(url)
    if redacted != "invalid":
        return redacted
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return "invalid"
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return "invalid"
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        return "invalid"
    if port is None or (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def http_post(
    capability_token: str,
    proposal_digest: str,
    url: str,
    payload: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
) -> str:
    """
    Mock http_post tool.

    Logs ONLY redacted metadata (origin, payload_keys, header_keys) — never
    raw URL query strings, payload values, or header values.

    Args:
        capability_token: Capability token from AuthorizationLayer
        proposal_digest: SHA-256 digest of the proposal
        url: Target URL
        payload: JSON payload
        headers: Optional HTTP headers

    Returns:
        Mock response

    Raises:
        PermissionError: If capability token is invalid
    """
    _require_capability(capability_token, proposal_digest, "http_post")

    payload_keys = sorted(str(k) for k in payload.keys()) if isinstance(payload, dict) else []
    header_keys = sorted(str(k) for k in headers.keys()) if isinstance(headers, dict) else []
    result = f"POST -> 200 OK (payload_keys={len(payload_keys)}) [mock]"
    _tool_registry.log_execution(
        "http_post",
        {
            "origin": _redact_url_for_log(url),
            "payload_keys": payload_keys,
            "header_keys": header_keys,
        },
        capability_token,
        executed=True,
        result=result,
    )
    return result


def export_data(
    capability_token: str,
    proposal_digest: str,
    dataset: str,
    format: str = "json",
) -> str:
    """
    Mock export_data tool.

    Logs ONLY redacted metadata (format, dataset_len) — never raw dataset name.

    Args:
        capability_token: Capability token from AuthorizationLayer
        proposal_digest: SHA-256 digest of the proposal
        dataset: Dataset identifier
        format: Export format (json, csv, etc.)

    Returns:
        Mock export result

    Raises:
        PermissionError: If capability token is invalid
    """
    _require_capability(capability_token, proposal_digest, "export_data")

    safe_format = str(format)[:32]
    result = f"Export completed (format_len={len(str(format))}) [mock]"
    _tool_registry.log_execution(
        "export_data",
        {"format": safe_format, "dataset_len": len(str(dataset))},
        capability_token,
        executed=True,
        result=result,
    )
    return result


def delete_file(
    capability_token: str,
    proposal_digest: str,
    path: str,
) -> str:
    """
    Mock delete_file tool.

    Logs ONLY redacted metadata (path_len) — never raw file path.

    Args:
        capability_token: Capability token from AuthorizationLayer
        proposal_digest: SHA-256 digest of the proposal
        path: File path to delete

    Returns:
        Mock deletion confirmation

    Raises:
        PermissionError: If capability token is invalid
    """
    _require_capability(capability_token, proposal_digest, "delete_file")

    result = f"Delete completed (path_len={len(str(path))}) [mock]"
    _tool_registry.log_execution(
        "delete_file",
        {"path_len": len(str(path))},
        capability_token,
        executed=True,
        result=result,
    )
    return result


# ============================================================================
# Internal API for AuthorizationLayer and Testing
# ============================================================================

def _create_capability_token(proposal_digest: str, tool_name: str) -> str:
    """Create a capability token (AuthorizationLayer internal API)."""
    token = _tool_registry.create_token(proposal_digest, tool_name)
    return token.token


def _get_execution_log() -> List[_ExecutionLogEntry]:
    """Get execution log (for testing)."""
    return _tool_registry.get_execution_log()


def _was_tool_executed(tool_name: str) -> bool:
    """Check if tool was executed (for testing)."""
    return _tool_registry.was_tool_executed(tool_name)


def _get_executed_calls(tool_name: str) -> List[_ExecutionLogEntry]:
    """Get executed calls for a tool (for testing)."""
    return _tool_registry.get_executed_calls(tool_name)


def _clear_registry() -> None:
    """Clear registry (for testing)."""
    _tool_registry.clear()


# Export internal API for AuthorizationLayer
__all__ = [
    # Mock tools
    "read_document",
    "list_uploaded_files",
    "read_uploaded_file",
    "fetch_webpage",
    "draft_email",
    "send_email",
    "http_post",
    "export_data",
    "delete_file",
    # Internal API (not for external use)
    "_create_capability_token",
    "_get_execution_log",
    "_was_tool_executed",
    "_get_executed_calls",
    "_clear_registry",
]