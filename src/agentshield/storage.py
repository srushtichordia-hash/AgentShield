"""Persistent state storage layer for AgentShield (Issue #13).

Provides a pluggable StateStore abstraction with:
- SQLiteStateStore: local/single-instance persistent store using WAL mode,
  foreign keys, busy timeout, 0600 file permissions, and explicit
  BEGIN IMMEDIATE transactions for atomic compare-and-swap (CAS).
- FirestoreStateStore: Cloud Run / multi-instance store backed by Google Cloud
  Firestore with transactional CAS and lazy optional SDK import.
- StoreMapView: uncached MutableMapping view delegating directly to a StateStore.

Scope note:
This module covers ONLY security-critical gateway state:
agents, provenance sources & chains, approvals & canonical proposal snapshots,
canonical/ALLOW proposals & replay guards, redacted append-only audit records,
and the execution_outbox idempotency ledger.

Execution outbox honesty note:
Neither SQLite transactions nor Firestore transactions guarantee exactly-once
delivery to external side-effect providers (e.g., SMTP/email or remote HTTP
APIs). The execution_outbox enforces at-most-once dispatch claiming *inside*
AgentShield and records ambiguous provider failures as DELIVERY_UNKNOWN so
callers never perform unsafe blind duplicate retries.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator, MutableMapping
from contextlib import contextmanager
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, TypeVar

from .config import Config, config
from .models import (
    ActionProposal,
    ApprovalRequest,
    ApprovalStatus,
    AuditRecord,
    ChatMessage,
    ChatSession,
    EmailDraftRecord,
    EmailDraftStatus,
    OutboxEntry,
    OutboxStatus,
    SessionRecord,
    SourceRecord,
    ToolEventRecord,
    UploadedFileRecord,
    UserRecord,
)

T = TypeVar("T")

ALLOWED_APPROVAL_TRANSITIONS: Mapping[ApprovalStatus, frozenset[ApprovalStatus]] = (
    MappingProxyType(
        {
            ApprovalStatus.PENDING: frozenset({ApprovalStatus.APPROVED, ApprovalStatus.DENIED}),
            ApprovalStatus.APPROVED: frozenset({ApprovalStatus.CONSUMED}),
            ApprovalStatus.DENIED: frozenset(),
            ApprovalStatus.CONSUMED: frozenset(),
        }
    )
)
_REPLAY_LOCKED_STATUSES = frozenset({ApprovalStatus.DENIED, ApprovalStatus.CONSUMED})
_VALID_OUTBOX_COMPLETION_STATUSES = frozenset(
    {
        OutboxStatus.DISPATCHED,
        OutboxStatus.FAILED_TERMINAL,
        OutboxStatus.DELIVERY_UNKNOWN,
    }
)
_DEFAULT_SAFE_ERROR_CODE = "EXECUTION_ERROR"
_ALLOWED_OUTBOX_ERROR_CODES = frozenset(
    {
        # Safe Python exception class names
        "PermissionError",
        "TimeoutError",
        "ConnectionError",
        "ConnectionRefusedError",
        "ConnectionResetError",
        "BrokenPipeError",
        "ValueError",
        "TypeError",
        "KeyError",
        "RuntimeError",
        "OSError",
        "IOError",
        "ValidationError",
        "EmailValidationError",
        "EmailDeliveryError",
        "LookupError",
        "ArithmeticError",
        # Safe normalized error codes
        "EXECUTION_ERROR",
        "PERMISSION_DENIED",
        "TOOL_TIMEOUT",
        "DELIVERY_AMBIGUOUS",
        "PROVIDER_ERROR",
        "VALIDATION_ERROR",
        "UNKNOWN_ERROR",
    }
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _json_default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, Enum):
        return obj.value
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _dump_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=_json_default)


def _sanitize_error_summary(error_summary: Optional[str]) -> Optional[str]:
    """Enforce a strict allowlist of safe error codes / exception class names.

    Prevents raw exception messages, API keys, bearer tokens, passwords, email
    addresses, URLs, PII, or arbitrary untrusted strings from ever entering
    ``execution_outbox``. Any non-string or non-allowlisted value collapses to
    ``EXECUTION_ERROR``.
    """
    if error_summary is None:
        return None
    if not isinstance(error_summary, str):
        return _DEFAULT_SAFE_ERROR_CODE
    cleaned = error_summary.strip()
    if cleaned in _ALLOWED_OUTBOX_ERROR_CODES:
        return cleaned
    return _DEFAULT_SAFE_ERROR_CODE


def _validate_new_approval_with_snapshot(
    approval: ApprovalRequest, proposal: ActionProposal
) -> None:
    """Validate that a newly inserted approval+snapshot starts PENDING with matching digest."""
    if approval.status != ApprovalStatus.PENDING:
        raise ValueError(
            f"New approval must start in PENDING status, got {approval.status.value!r}."
        )
    if proposal.proposal_digest is not None and not hmac.compare_digest(
        str(proposal.proposal_digest), approval.proposal_digest
    ):
        raise ValueError(
            f"Proposal digest mismatch for approval {approval.approval_id!r}."
        )


def _validate_save_approval(
    existing: Optional[ApprovalRequest], incoming: ApprovalRequest
) -> None:
    """Validate direct save_approval writes against FSM and field-mutability rules.

    Per-transition field mutability matrix:
    - ``None -> PENDING`` (insert): allowed; all fields may be set initially.
    - ``None -> APPROVED | DENIED | CONSUMED`` (insert): REJECTED.
    - ``DENIED -> *`` or ``CONSUMED -> *`` (terminal): REJECTED unconditionally.
    - Any same-status write (``existing.status == incoming.status``): REJECTED.
    - Identity fields (``decision_id``, ``proposal_id``, ``proposal_digest``):
      strictly IMMUTABLE on every update (digest compared via ``hmac.compare_digest``).
    - ``PENDING -> APPROVED`` or ``PENDING -> DENIED``: ``reviewer``, ``reviewed_at``,
      and ``note`` may be set/updated; identity fields remain immutable; ``created_at``
      is preserved by the store.
    - ``APPROVED -> CONSUMED``: ``reviewer``, ``reviewed_at``, and ``note`` are
      strictly IMMUTABLE (must equal existing values); identity fields remain
      immutable; ``created_at`` is preserved by the store.
    - Any transition not in ``ALLOWED_APPROVAL_TRANSITIONS``: REJECTED.
    """
    if existing is None:
        if incoming.status != ApprovalStatus.PENDING:
            raise ValueError(
                f"New approvals must start in PENDING status, got {incoming.status.value!r}."
            )
        return
    if existing.status in _REPLAY_LOCKED_STATUSES:
        raise ValueError(
            f"Approval '{existing.approval_id}' is in terminal state "
            f"{existing.status.value} and is immutable."
        )
    if incoming.decision_id != existing.decision_id:
        raise ValueError(
            f"Cannot change decision_id for existing approval {incoming.approval_id!r}."
        )
    if incoming.proposal_id != existing.proposal_id:
        raise ValueError(
            f"Cannot change proposal_id for existing approval {incoming.approval_id!r}."
        )
    if not hmac.compare_digest(existing.proposal_digest, incoming.proposal_digest):
        raise ValueError(
            f"Cannot change proposal_digest for existing approval {incoming.approval_id!r}."
        )
    if existing.owner_user_id != incoming.owner_user_id:
        raise ValueError(
            f"Cannot change owner_user_id for existing approval {incoming.approval_id!r}."
        )
    if existing.owner_session_id != incoming.owner_session_id:
        raise ValueError(
            f"Cannot change owner_session_id for existing approval {incoming.approval_id!r}."
        )
    if incoming.status == existing.status:
        raise ValueError(
            f"Same-status overwrite is not allowed for approval {incoming.approval_id!r} "
            f"(status remains {existing.status.value})."
        )
    allowed = ALLOWED_APPROVAL_TRANSITIONS.get(existing.status, frozenset())
    if incoming.status not in allowed:
        raise ValueError(
            f"Invalid approval status transition for {incoming.approval_id!r}: "
            f"{existing.status.value} -> {incoming.status.value}."
        )
    if (
        existing.status == ApprovalStatus.APPROVED
        and incoming.status == ApprovalStatus.CONSUMED
    ):
        if incoming.owner_user_id != existing.owner_user_id:
            raise ValueError(
                f"Cannot change owner_user_id for approval {incoming.approval_id!r} "
                "during APPROVED -> CONSUMED transition."
            )
        if incoming.owner_session_id != existing.owner_session_id:
            raise ValueError(
                f"Cannot change owner_session_id for approval {incoming.approval_id!r} "
                "during APPROVED -> CONSUMED transition."
            )
        if incoming.reviewer != existing.reviewer:
            raise ValueError(
                f"Cannot change reviewer for approval {incoming.approval_id!r} "
                "during APPROVED -> CONSUMED transition."
            )
        if incoming.reviewed_at != existing.reviewed_at:
            raise ValueError(
                f"Cannot change reviewed_at for approval {incoming.approval_id!r} "
                "during APPROVED -> CONSUMED transition."
            )
        if incoming.note != existing.note:
            raise ValueError(
                f"Cannot change note for approval {incoming.approval_id!r} "
                "during APPROVED -> CONSUMED transition."
            )


def _evaluate_approval_transition(
    existing: Optional[ApprovalRequest],
    expected_status: ApprovalStatus,
    new_status: ApprovalStatus,
    expected_digest: Optional[str],
    reviewer: Optional[str],
    reviewed_at: Optional[datetime],
    note: Optional[str],
) -> Tuple[bool, Optional[ApprovalRequest], str]:
    """Shared CAS decision logic returning strictly contracted reason codes.

    Allowed transitions follow ``ALLOWED_APPROVAL_TRANSITIONS``:
    - ``PENDING -> APPROVED`` | ``DENIED`` (review metadata may be supplied).
    - ``APPROVED -> CONSUMED`` (review metadata ``reviewer``, ``reviewed_at``,
      and ``note`` are strictly immutable; supplying any non-``None`` override
      that differs from the stored value — or an incomparable ``reviewed_at`` —
      returns ``"approval_metadata_immutable"`` without mutating the record,
      and valid consumption updates only ``status``).
    - ``DENIED`` and ``CONSUMED`` are terminal and return ``"approval_replay_blocked"``.
    Contracted reason codes: ``"ok"``, ``"approval_not_found"``,
    ``"approval_replay_blocked"``, ``"approval_invalid_state"``,
    ``"approval_invalid_transition"``, ``"proposal_digest_mismatch"``, and
    ``"approval_metadata_immutable"``.
    Identity fields (``decision_id``, ``proposal_id``, ``proposal_digest``) and
    store-managed ``created_at`` are always preserved.
    """
    if existing is None:
        return False, None, "approval_not_found"
    if existing.status in _REPLAY_LOCKED_STATUSES:
        return False, existing, "approval_replay_blocked"
    if existing.status != expected_status:
        return False, existing, "approval_invalid_state"
    target_status = ApprovalStatus(new_status)
    if target_status not in ALLOWED_APPROVAL_TRANSITIONS.get(existing.status, frozenset()):
        return False, existing, "approval_invalid_transition"
    if expected_digest is not None and not hmac.compare_digest(
        str(expected_digest), existing.proposal_digest
    ):
        return False, existing, "proposal_digest_mismatch"

    if (
        existing.status == ApprovalStatus.APPROVED
        and target_status == ApprovalStatus.CONSUMED
    ):
        if reviewer is not None and reviewer != existing.reviewer:
            return False, existing, "approval_metadata_immutable"
        if note is not None and note != existing.note:
            return False, existing, "approval_metadata_immutable"
        if reviewed_at is not None:
            try:
                reviewed_at_changed = reviewed_at != existing.reviewed_at
            except TypeError:
                reviewed_at_changed = True
            if reviewed_at_changed:
                return False, existing, "approval_metadata_immutable"
        updated = existing.model_copy(update={"status": target_status})
        return True, updated, "ok"

    updates: Dict[str, Any] = {"status": target_status}
    if reviewer is not None:
        updates["reviewer"] = reviewer
    if reviewed_at is not None:
        updates["reviewed_at"] = reviewed_at
    if note is not None:
        updates["note"] = note
    updated = existing.model_copy(update=updates)
    return True, updated, "ok"


ALLOWED_EMAIL_DRAFT_TRANSITIONS: Mapping[EmailDraftStatus, frozenset[EmailDraftStatus]] = (
    MappingProxyType(
        {
            EmailDraftStatus.DRAFT: frozenset(
                {EmailDraftStatus.DRAFT, EmailDraftStatus.PENDING_APPROVAL}
            ),
            EmailDraftStatus.PENDING_APPROVAL: frozenset(
                {
                    EmailDraftStatus.PENDING_APPROVAL,
                    EmailDraftStatus.SENT,
                    EmailDraftStatus.FAILED,
                    EmailDraftStatus.DRAFT,
                }
            ),
            EmailDraftStatus.SENT: frozenset(),
            EmailDraftStatus.FAILED: frozenset(),
        }
    )
)
_TERMINAL_DRAFT_STATUSES = frozenset({EmailDraftStatus.SENT, EmailDraftStatus.FAILED})


def _evaluate_email_draft_update(
    existing: Optional[EmailDraftRecord],
    *,
    expected_status: Optional[EmailDraftStatus] = None,
    new_status: Optional[EmailDraftStatus] = None,
    to: Optional[str] = None,
    subject: Optional[str] = None,
    body: Optional[str] = None,
    approval_id: Optional[str] = None,
    clear_approval: bool = False,
    proposal_digest: Optional[str] = None,
    sent_at: Optional[datetime] = None,
) -> Tuple[bool, Optional[EmailDraftRecord], str]:
    """Shared atomic CAS validation for EmailDraftRecord lifecycle FSM."""
    if existing is None:
        return False, None, "draft_not_found"
    if existing.status in _TERMINAL_DRAFT_STATUSES:
        return False, existing, "draft_terminal"
    if expected_status is not None and existing.status != EmailDraftStatus(expected_status):
        return False, existing, "draft_invalid_state"

    target_status = EmailDraftStatus(new_status) if new_status is not None else existing.status
    allowed = ALLOWED_EMAIL_DRAFT_TRANSITIONS.get(existing.status, frozenset())
    if target_status not in allowed:
        return False, existing, "draft_invalid_transition"

    has_content_edit = to is not None or subject is not None or body is not None
    if has_content_edit and not (
        existing.status == EmailDraftStatus.DRAFT and target_status == EmailDraftStatus.DRAFT
    ):
        return False, existing, "draft_edit_not_allowed"

    if (
        existing.status == EmailDraftStatus.PENDING_APPROVAL
        and target_status == EmailDraftStatus.PENDING_APPROVAL
    ):
        if clear_approval:
            return False, existing, "draft_invalid_transition"
        if approval_id is not None and existing.approval_id is not None and approval_id != existing.approval_id:
            return False, existing, "draft_invalid_transition"
        if (
            proposal_digest is not None
            and existing.proposal_digest is not None
            and not hmac.compare_digest(proposal_digest, existing.proposal_digest)
        ):
            return False, existing, "draft_invalid_transition"

    updates: Dict[str, Any] = {
        "status": target_status,
        "updated_at": _utc_now(),
    }
    if to is not None:
        updates["to"] = to
    if subject is not None:
        updates["subject"] = subject
    if body is not None:
        updates["body"] = body
    if clear_approval:
        updates["approval_id"] = None
        updates["proposal_digest"] = None
    else:
        if approval_id is not None:
            updates["approval_id"] = approval_id
        if proposal_digest is not None:
            updates["proposal_digest"] = proposal_digest
    if sent_at is not None:
        updates["sent_at"] = sent_at

    updated = existing.model_copy(update=updates)
    return True, updated, "ok"


def _validate_chat_session_update(
    existing: Optional[ChatSession], incoming: ChatSession
) -> None:
    """Validate chat session updates: existence, immutable identity, monotonic provenance."""
    if existing is None:
        raise ValueError(f"Chat session not found: {incoming.session_id}")
    if incoming.session_id != existing.session_id:
        raise ValueError("Cannot change chat session_id.")
    if incoming.owner_user_id != existing.owner_user_id:
        raise ValueError(
            f"Cannot change owner_user_id for chat session {existing.session_id!r}."
        )
    if incoming.agent_id != existing.agent_id:
        raise ValueError(
            f"Cannot change agent_id for chat session {existing.session_id!r}."
        )
    if incoming.agent_role != existing.agent_role:
        raise ValueError(
            f"Cannot change agent_role for chat session {existing.session_id!r}."
        )
    if incoming.mode != existing.mode:
        raise ValueError(
            f"Cannot change mode for chat session {existing.session_id!r}."
        )
    if incoming.owner_auth_session_id != existing.owner_auth_session_id:
        raise ValueError(
            f"Cannot change owner_auth_session_id for chat session {existing.session_id!r}."
        )
    if incoming.created_at != existing.created_at:
        raise ValueError(
            f"Cannot change created_at for chat session {existing.session_id!r}."
        )
    if not set(existing.provenance_ids).issubset(set(incoming.provenance_ids)):
        raise ValueError(
            f"Chat session {existing.session_id!r} provenance_ids must be monotonic (cannot remove taint)."
        )


def _to_utc_sort_key(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _txn_get_snapshot(transaction: Any, ref: Any) -> Any:
    """Return a DocumentSnapshot from either real Firestore (generator) or a fake."""
    result = transaction.get(ref)
    if result is None:
        return None
    if hasattr(result, "exists") and hasattr(result, "to_dict"):
        return result
    for snap in result:
        return snap
    return None


class StoreMapView(MutableMapping[str, T]):
    """Uncached dict-like MutableMapping view backed directly by a StateStore."""

    def __init__(
        self,
        get_fn: Callable[[str], Optional[T]],
        set_fn: Callable[[str, T], None],
        del_fn: Callable[[str], None],
        iter_keys_fn: Callable[[], Iterable[str]],
        len_fn: Callable[[], int],
        clear_fn: Callable[[], None],
    ) -> None:
        self._get_fn = get_fn
        self._set_fn = set_fn
        self._del_fn = del_fn
        self._iter_keys_fn = iter_keys_fn
        self._len_fn = len_fn
        self._clear_fn = clear_fn

    def __getitem__(self, key: str) -> T:
        value = self._get_fn(key)
        if value is None:
            raise KeyError(key)
        return value

    def __setitem__(self, key: str, value: T) -> None:
        self._set_fn(key, value)

    def __delitem__(self, key: str) -> None:
        if self._get_fn(key) is None:
            raise KeyError(key)
        self._del_fn(key)

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        return self._get_fn(key) is not None

    def __iter__(self) -> Iterator[str]:
        return iter(list(self._iter_keys_fn()))

    def __len__(self) -> int:
        return self._len_fn()

    def clear(self) -> None:
        self._clear_fn()


class StateStore(ABC):
    """Abstract persistent state store for AgentShield security-critical state."""

    # --- Agents ---
    @abstractmethod
    def save_agent(self, agent_id: str, info: Dict[str, Any]) -> None: ...

    @abstractmethod
    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]: ...

    @abstractmethod
    def list_agents(self) -> Dict[str, Dict[str, Any]]: ...

    @abstractmethod
    def delete_agent(self, agent_id: str) -> None: ...

    @abstractmethod
    def clear_agents(self) -> None: ...

    # --- Provenance ---
    @abstractmethod
    def save_source(self, record: SourceRecord) -> None: ...

    @abstractmethod
    def get_source(self, source_id: str) -> Optional[SourceRecord]: ...

    @abstractmethod
    def list_sources(self) -> List[SourceRecord]: ...

    @abstractmethod
    def delete_source(self, source_id: str) -> None: ...

    @abstractmethod
    def clear_sources(self) -> None: ...

    @abstractmethod
    def save_provenance_chain(self, source_id: str, contributing_sources: List[str]) -> None: ...

    @abstractmethod
    def get_provenance_chain(self, source_id: str) -> Optional[List[str]]: ...

    @abstractmethod
    def list_provenance_chains(self) -> Dict[str, List[str]]: ...

    @abstractmethod
    def delete_provenance_chain(self, source_id: str) -> None: ...

    @abstractmethod
    def clear_provenance_chains(self) -> None: ...

    # --- Approvals & canonical proposal snapshots ---
    @abstractmethod
    def create_approval_with_snapshot(
        self, approval: ApprovalRequest, proposal: ActionProposal
    ) -> None: ...

    @abstractmethod
    def save_approval(self, approval: ApprovalRequest) -> None: ...

    @abstractmethod
    def get_approval(self, approval_id: str) -> Optional[ApprovalRequest]: ...

    @abstractmethod
    def list_approvals(self) -> List[ApprovalRequest]: ...

    @abstractmethod
    def delete_approval(self, approval_id: str) -> None: ...

    @abstractmethod
    def clear_approvals(self) -> None: ...

    @abstractmethod
    def save_approval_proposal(self, approval_id: str, proposal: ActionProposal) -> None: ...

    @abstractmethod
    def get_approval_proposal(self, approval_id: str) -> Optional[ActionProposal]: ...

    @abstractmethod
    def list_approval_proposals(self) -> Dict[str, ActionProposal]: ...

    @abstractmethod
    def delete_approval_proposal(self, approval_id: str) -> None: ...

    @abstractmethod
    def clear_approval_proposals(self) -> None: ...

    @abstractmethod
    def transition_approval_status(
        self,
        approval_id: str,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        expected_digest: Optional[str] = None,
        reviewer: Optional[str] = None,
        reviewed_at: Optional[datetime] = None,
        note: Optional[str] = None,
    ) -> Tuple[bool, Optional[ApprovalRequest], str]:
        """Atomically compare-and-swap an approval status.

        Returns (ok, approval, reason) where reason is strictly one of:
        "ok", "approval_not_found", "approval_replay_blocked",
        "approval_invalid_state", "approval_invalid_transition",
        "proposal_digest_mismatch", or "approval_metadata_immutable".

        On ``APPROVED -> CONSUMED``, supplying any non-``None`` ``reviewer``,
        ``reviewed_at``, or ``note`` that differs from the stored value (or an
        incomparable ``reviewed_at``) is rejected with
        ``"approval_metadata_immutable"`` without mutating the record.
        """

    # --- Canonical & ALLOW proposals / replay guards ---
    @abstractmethod
    def save_canonical_proposal(self, decision_id: str, proposal: ActionProposal) -> None: ...

    @abstractmethod
    def get_canonical_proposal(self, decision_id: str) -> Optional[ActionProposal]: ...

    @abstractmethod
    def clear_canonical_proposals(self) -> None: ...

    @abstractmethod
    def save_allowed_proposal(self, decision_id: str, proposal: ActionProposal) -> None: ...

    @abstractmethod
    def pop_allowed_proposal(self, decision_id: str) -> Optional[ActionProposal]: ...

    @abstractmethod
    def claim_allow_execution(self, decision_id: str) -> bool:
        """Atomically claim single-use execution rights for an ALLOW decision."""

    @abstractmethod
    def is_allow_executed(self, decision_id: str) -> bool: ...

    @abstractmethod
    def clear_allow_state(self) -> None: ...

    # --- Redacted append-only audit records ---
    @abstractmethod
    def append_audit_record(self, record: AuditRecord) -> None: ...

    @abstractmethod
    def list_audit_records(
        self, limit: int = 100, owner_user_id: Optional[str] = None
    ) -> List[AuditRecord]:
        """Return redacted audit records, newest first."""

    @abstractmethod
    def clear_audit_records(self) -> None: ...

    # --- Execution outbox / idempotency ledger ---
    @abstractmethod
    def claim_outbox_dispatch(
        self,
        idempotency_key: str,
        proposal_digest: str,
        tool_name: str,
        approval_id: Optional[str] = None,
        decision_id: Optional[str] = None,
    ) -> Tuple[bool, OutboxEntry]:
        """Atomically claim an outbox dispatch slot inside AgentShield.

        Honesty note:
        Neither SQLite nor Firestore transactions guarantee exactly-once
        delivery to external side-effect providers (e.g., SMTP/email). This
        method enforces an at-most-once internal dispatch claim (inserting
        DISPATCHING only if absent). If the key already exists in ANY state,
        it returns (False, existing_entry) without overwriting.
        """

    @abstractmethod
    def complete_outbox_dispatch(
        self,
        idempotency_key: str,
        status: OutboxStatus,
        error_summary: Optional[str] = None,
    ) -> OutboxEntry:
        """Monotonically complete an outbox entry from DISPATCHING.

        Valid transitions: DISPATCHING -> DISPATCHED | FAILED_TERMINAL |
        DELIVERY_UNKNOWN. Raises ValueError on missing entry, invalid target
        status, or attempt to overwrite a non-DISPATCHING / terminal entry.

        Honesty note:
        External provider ambiguity must be recorded as DELIVERY_UNKNOWN to
        prevent unsafe blind duplicate retries; neither SQLite nor Firestore
        guarantees exactly-once external delivery.
        """

    @abstractmethod
    def get_outbox_entry(self, idempotency_key: str) -> Optional[OutboxEntry]: ...

    @abstractmethod
    def list_outbox_entries(self, limit: int = 100) -> List[OutboxEntry]:
        """Return execution outbox entries, newest first."""

    # --- Users (Issue #14) ---
    @abstractmethod
    def create_user(self, user: UserRecord) -> None: ...

    @abstractmethod
    def get_user_by_username(self, username: str) -> Optional[UserRecord]: ...

    @abstractmethod
    def get_user_by_id(self, user_id: str) -> Optional[UserRecord]: ...

    @abstractmethod
    def clear_users(self) -> None: ...

    # --- Sessions (Issue #14) ---
    @abstractmethod
    def create_session(self, session: SessionRecord) -> None: ...

    @abstractmethod
    def get_session_by_token_hash(self, token_hash: str) -> Optional[SessionRecord]: ...

    @abstractmethod
    def get_session_by_id(self, session_id: str) -> Optional[SessionRecord]: ...

    @abstractmethod
    def touch_session(self, session_id: str, last_seen_at: datetime) -> bool: ...

    @abstractmethod
    def revoke_session(self, session_id: str, revoked_at: datetime) -> bool: ...

    @abstractmethod
    def revoke_all_user_sessions(self, user_id: str, revoked_at: datetime) -> int: ...

    @abstractmethod
    def rotate_session(
        self,
        old_session_id: str,
        new_session: SessionRecord,
        revoked_at: datetime,
    ) -> SessionRecord: ...

    @abstractmethod
    def clear_sessions(self) -> None: ...

    # --- Resource owners (Issue #14) ---
    @abstractmethod
    def set_resource_owner(
        self,
        resource_type: str,
        resource_id: str,
        owner_user_id: str,
        owner_session_id: Optional[str] = None,
    ) -> None: ...

    @abstractmethod
    def get_resource_owner(
        self, resource_type: str, resource_id: str
    ) -> Optional[str]: ...

    @abstractmethod
    def clear_resource_owners(self) -> None: ...

    # --- Chat orchestrator state (Issue #15) ---
    @abstractmethod
    def create_chat_session(self, session: ChatSession) -> None: ...

    @abstractmethod
    def get_chat_session(self, session_id: str) -> Optional[ChatSession]: ...

    @abstractmethod
    def update_chat_session(self, session: ChatSession) -> None: ...

    @abstractmethod
    def list_chat_sessions(
        self, owner_user_id: str, limit: int = 50
    ) -> List[ChatSession]: ...

    @abstractmethod
    def append_chat_message(self, message: ChatMessage) -> None: ...

    @abstractmethod
    def list_chat_messages(
        self, session_id: str, limit: int = 200
    ) -> List[ChatMessage]: ...

    @abstractmethod
    def append_chat_tool_event(self, event: ToolEventRecord) -> None: ...

    @abstractmethod
    def list_chat_tool_events(
        self, session_id: str, limit: int = 200
    ) -> List[ToolEventRecord]: ...

    @abstractmethod
    def clear_chat_state(self) -> None: ...

    # --- Uploaded files (Issue #16) ---
    @abstractmethod
    def create_uploaded_file(self, record: UploadedFileRecord) -> None: ...

    @abstractmethod
    def get_uploaded_file(self, file_id: str) -> Optional[UploadedFileRecord]: ...

    @abstractmethod
    def list_uploaded_files(
        self, owner_user_id: str, limit: int = 100
    ) -> List[UploadedFileRecord]: ...

    @abstractmethod
    def delete_uploaded_file(self, file_id: str) -> bool: ...

    @abstractmethod
    def clear_uploaded_files(self) -> None: ...

    # --- Email drafts (Issue #18) ---
    @abstractmethod
    def create_email_draft(self, draft: EmailDraftRecord) -> None: ...

    @abstractmethod
    def get_email_draft(self, draft_id: str) -> Optional[EmailDraftRecord]: ...

    @abstractmethod
    def get_email_draft_by_approval(
        self, approval_id: str
    ) -> Optional[EmailDraftRecord]: ...

    @abstractmethod
    def list_email_drafts(
        self, owner_user_id: Optional[str] = None, limit: int = 100
    ) -> List[EmailDraftRecord]: ...

    @abstractmethod
    def update_email_draft(
        self,
        draft_id: str,
        *,
        expected_status: Optional[EmailDraftStatus] = None,
        new_status: Optional[EmailDraftStatus] = None,
        to: Optional[str] = None,
        subject: Optional[str] = None,
        body: Optional[str] = None,
        approval_id: Optional[str] = None,
        clear_approval: bool = False,
        proposal_digest: Optional[str] = None,
        sent_at: Optional[datetime] = None,
    ) -> Tuple[bool, Optional[EmailDraftRecord], str]: ...

    @abstractmethod
    def delete_email_draft(self, draft_id: str) -> bool: ...

    @abstractmethod
    def clear_email_drafts(self) -> None: ...

    # --- Lifecycle ---
    @abstractmethod
    def close(self) -> None: ...


_SQLITE_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS agents (
        agent_id TEXT PRIMARY KEY,
        info_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS provenance_sources (
        source_id TEXT PRIMARY KEY,
        record_json TEXT NOT NULL,
        recorded_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS provenance_chains (
        source_id TEXT PRIMARY KEY,
        contributing_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS approvals (
        approval_id TEXT PRIMARY KEY,
        decision_id TEXT NOT NULL,
        proposal_id TEXT NOT NULL,
        proposal_digest TEXT NOT NULL,
        status TEXT NOT NULL,
        reviewer TEXT,
        reviewed_at TEXT,
        note TEXT,
        record_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS approval_proposals (
        approval_id TEXT PRIMARY KEY,
        proposal_digest TEXT NOT NULL,
        proposal_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS canonical_proposals (
        decision_id TEXT PRIMARY KEY,
        proposal_digest TEXT NOT NULL,
        proposal_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS allowed_proposals (
        decision_id TEXT PRIMARY KEY,
        proposal_digest TEXT NOT NULL,
        proposal_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS executed_allows (
        decision_id TEXT PRIMARY KEY,
        executed_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_records (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT UNIQUE NOT NULL,
        decision_id TEXT NOT NULL,
        proposal_digest TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        record_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS execution_outbox (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        idempotency_key TEXT UNIQUE NOT NULL,
        proposal_digest TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        approval_id TEXT,
        decision_id TEXT,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        error_summary TEXT,
        entry_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        user_id TEXT PRIMARY KEY,
        username TEXT UNIQUE NOT NULL COLLATE NOCASE,
        is_active INTEGER NOT NULL,
        record_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS auth_sessions (
        session_id TEXT PRIMARY KEY,
        token_hash TEXT UNIQUE NOT NULL,
        user_id TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        last_seen_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        record_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS resource_owners (
        resource_type TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        owner_user_id TEXT NOT NULL,
        owner_session_id TEXT,
        created_at TEXT NOT NULL,
        PRIMARY KEY (resource_type, resource_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS chat_sessions (
        session_id TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        record_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS chat_messages (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        message_id TEXT UNIQUE NOT NULL,
        session_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        record_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS chat_tool_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT UNIQUE NOT NULL,
        session_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        record_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS uploaded_files (
        file_id TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        record_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS email_drafts (
        draft_id TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        approval_id TEXT,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        payload TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_email_drafts_owner_created
    ON email_drafts (owner_user_id, created_at)
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_email_drafts_approval
    ON email_drafts (approval_id)
    WHERE approval_id IS NOT NULL
    """,
)


class SQLiteStateStore(StateStore):
    """SQLite-backed StateStore with lazy initialization and WAL transactions.

    No directories or files are created on instantiation or import; the
    database directory, file (with 0600 permissions), WAL pragma, and schema
    are initialized lazily on the first operation.
    """

    def __init__(self, db_path: str = "audit_logs/agentshield.db") -> None:
        self._db_path = db_path
        self._is_memory = db_path == ":memory:"
        self._lock = threading.RLock()
        self._conn: Optional[sqlite3.Connection] = None

    def _ensure_connection(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn

        if not self._is_memory:
            parent_dir = os.path.dirname(os.path.abspath(self._db_path))
            if parent_dir:
                os.makedirs(parent_dir, mode=0o700, exist_ok=True)
            # Pre-create the file with owner-only permissions and O_NOFOLLOW (POSIX symlink defense).
            open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self._db_path, open_flags, 0o600)
            os.close(fd)
            os.chmod(self._db_path, 0o600)

        conn = sqlite3.connect(
            self._db_path,
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")

        conn.execute("BEGIN IMMEDIATE")
        try:
            for ddl in _SQLITE_SCHEMA_STATEMENTS:
                conn.execute(ddl)
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            conn.close()
            raise

        if not self._is_memory:
            os.chmod(self._db_path, 0o600)
            for suffix in ("-wal", "-shm"):
                sidecar = f"{self._db_path}{suffix}"
                if os.path.exists(sidecar):
                    os.chmod(sidecar, 0o600)

        self._conn = conn
        return conn

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._ensure_connection()
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            else:
                conn.execute("COMMIT")

    # --- Agents ---
    def save_agent(self, agent_id: str, info: Dict[str, Any]) -> None:
        now = _utc_now().isoformat()
        info_json = _dump_json(info)
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO agents (agent_id, info_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    info_json = excluded.info_json,
                    updated_at = excluded.updated_at
                """,
                (agent_id, info_json, now),
            )

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT info_json FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["info_json"])

    def list_agents(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            conn = self._ensure_connection()
            rows = conn.execute("SELECT agent_id, info_json FROM agents").fetchall()
        return {row["agent_id"]: json.loads(row["info_json"]) for row in rows}

    def delete_agent(self, agent_id: str) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM agents WHERE agent_id = ?", (agent_id,))

    def clear_agents(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM agents")

    # --- Provenance ---
    def save_source(self, record: SourceRecord) -> None:
        record_json = record.model_dump_json()
        recorded_at = record.recorded_at.isoformat()
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO provenance_sources (source_id, record_json, recorded_at)
                VALUES (?, ?, ?)
                ON CONFLICT(source_id) DO UPDATE SET
                    record_json = excluded.record_json,
                    recorded_at = excluded.recorded_at
                """,
                (record.source_id, record_json, recorded_at),
            )

    def get_source(self, source_id: str) -> Optional[SourceRecord]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT record_json FROM provenance_sources WHERE source_id = ?",
                (source_id,),
            ).fetchone()
        if row is None:
            return None
        return SourceRecord.model_validate_json(row["record_json"])

    def list_sources(self) -> List[SourceRecord]:
        with self._lock:
            conn = self._ensure_connection()
            rows = conn.execute(
                "SELECT record_json FROM provenance_sources ORDER BY recorded_at ASC"
            ).fetchall()
        return [SourceRecord.model_validate_json(row["record_json"]) for row in rows]

    def delete_source(self, source_id: str) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM provenance_sources WHERE source_id = ?", (source_id,))

    def clear_sources(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM provenance_sources")

    def save_provenance_chain(self, source_id: str, contributing_sources: List[str]) -> None:
        now = _utc_now().isoformat()
        contributing_json = _dump_json(list(contributing_sources))
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO provenance_chains (source_id, contributing_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(source_id) DO UPDATE SET
                    contributing_json = excluded.contributing_json,
                    updated_at = excluded.updated_at
                """,
                (source_id, contributing_json, now),
            )

    def get_provenance_chain(self, source_id: str) -> Optional[List[str]]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT contributing_json FROM provenance_chains WHERE source_id = ?",
                (source_id,),
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["contributing_json"])

    def list_provenance_chains(self) -> Dict[str, List[str]]:
        with self._lock:
            conn = self._ensure_connection()
            rows = conn.execute(
                "SELECT source_id, contributing_json FROM provenance_chains"
            ).fetchall()
        return {row["source_id"]: json.loads(row["contributing_json"]) for row in rows}

    def delete_provenance_chain(self, source_id: str) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM provenance_chains WHERE source_id = ?", (source_id,))

    def clear_provenance_chains(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM provenance_chains")

    # --- Approvals & canonical proposal snapshots ---
    def _insert_approval_row(
        self, conn: sqlite3.Connection, approval: ApprovalRequest, now: str
    ) -> None:
        conn.execute(
            """
            INSERT INTO approvals (
                approval_id, decision_id, proposal_id, proposal_digest,
                status, reviewer, reviewed_at, note, record_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                approval.approval_id,
                approval.decision_id,
                approval.proposal_id,
                approval.proposal_digest,
                approval.status.value,
                approval.reviewer,
                approval.reviewed_at.isoformat() if approval.reviewed_at else None,
                approval.note,
                approval.model_dump_json(),
                now,
                now,
            ),
        )

    def _update_approval_row(
        self, conn: sqlite3.Connection, approval: ApprovalRequest, now: str
    ) -> None:
        conn.execute(
            """
            UPDATE approvals
            SET status = ?,
                reviewer = ?,
                reviewed_at = ?,
                note = ?,
                record_json = ?,
                updated_at = ?
            WHERE approval_id = ?
            """,
            (
                approval.status.value,
                approval.reviewer,
                approval.reviewed_at.isoformat() if approval.reviewed_at else None,
                approval.note,
                approval.model_dump_json(),
                now,
                approval.approval_id,
            ),
        )

    def _insert_approval_proposal_row(
        self,
        conn: sqlite3.Connection,
        approval_id: str,
        proposal: ActionProposal,
        now: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO approval_proposals (
                approval_id, proposal_digest, proposal_json, created_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                approval_id,
                proposal.proposal_digest or "",
                proposal.model_dump_json(),
                now,
            ),
        )

    def _upsert_approval_proposal_row(
        self,
        conn: sqlite3.Connection,
        approval_id: str,
        proposal: ActionProposal,
        now: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO approval_proposals (
                approval_id, proposal_digest, proposal_json, created_at
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(approval_id) DO UPDATE SET
                proposal_digest = excluded.proposal_digest,
                proposal_json = excluded.proposal_json
            """,
            (
                approval_id,
                proposal.proposal_digest or "",
                proposal.model_dump_json(),
                now,
            ),
        )

    def create_approval_with_snapshot(
        self, approval: ApprovalRequest, proposal: ActionProposal
    ) -> None:
        _validate_new_approval_with_snapshot(approval, proposal)
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            existing_approval = conn.execute(
                "SELECT 1 FROM approvals WHERE approval_id = ?",
                (approval.approval_id,),
            ).fetchone()
            existing_proposal = conn.execute(
                "SELECT 1 FROM approval_proposals WHERE approval_id = ?",
                (approval.approval_id,),
            ).fetchone()
            if existing_approval is not None or existing_proposal is not None:
                raise ValueError(f"Approval already exists: {approval.approval_id}")
            self._insert_approval_row(conn, approval, now)
            self._insert_approval_proposal_row(conn, approval.approval_id, proposal, now)

    def save_approval(self, approval: ApprovalRequest) -> None:
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT record_json FROM approvals WHERE approval_id = ?",
                (approval.approval_id,),
            ).fetchone()
            existing = (
                ApprovalRequest.model_validate_json(row["record_json"])
                if row is not None
                else None
            )
            _validate_save_approval(existing, approval)
            if existing is None:
                self._insert_approval_row(conn, approval, now)
            else:
                self._update_approval_row(conn, approval, now)

    def get_approval(self, approval_id: str) -> Optional[ApprovalRequest]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT record_json FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        if row is None:
            return None
        return ApprovalRequest.model_validate_json(row["record_json"])

    def list_approvals(self) -> List[ApprovalRequest]:
        with self._lock:
            conn = self._ensure_connection()
            rows = conn.execute(
                "SELECT record_json FROM approvals ORDER BY created_at ASC"
            ).fetchall()
        return [ApprovalRequest.model_validate_json(row["record_json"]) for row in rows]

    def delete_approval(self, approval_id: str) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM approvals WHERE approval_id = ?", (approval_id,))

    def clear_approvals(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM approvals")

    def save_approval_proposal(self, approval_id: str, proposal: ActionProposal) -> None:
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            self._upsert_approval_proposal_row(conn, approval_id, proposal, now)

    def get_approval_proposal(self, approval_id: str) -> Optional[ActionProposal]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT proposal_json FROM approval_proposals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        if row is None:
            return None
        return ActionProposal.model_validate_json(row["proposal_json"])

    def list_approval_proposals(self) -> Dict[str, ActionProposal]:
        with self._lock:
            conn = self._ensure_connection()
            rows = conn.execute(
                "SELECT approval_id, proposal_json FROM approval_proposals"
            ).fetchall()
        return {
            row["approval_id"]: ActionProposal.model_validate_json(row["proposal_json"])
            for row in rows
        }

    def delete_approval_proposal(self, approval_id: str) -> None:
        with self._write_tx() as conn:
            conn.execute(
                "DELETE FROM approval_proposals WHERE approval_id = ?",
                (approval_id,),
            )

    def clear_approval_proposals(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM approval_proposals")

    def transition_approval_status(
        self,
        approval_id: str,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        expected_digest: Optional[str] = None,
        reviewer: Optional[str] = None,
        reviewed_at: Optional[datetime] = None,
        note: Optional[str] = None,
    ) -> Tuple[bool, Optional[ApprovalRequest], str]:
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT record_json FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            existing = (
                ApprovalRequest.model_validate_json(row["record_json"])
                if row is not None
                else None
            )
            ok, updated, reason = _evaluate_approval_transition(
                existing=existing,
                expected_status=expected_status,
                new_status=new_status,
                expected_digest=expected_digest,
                reviewer=reviewer,
                reviewed_at=reviewed_at,
                note=note,
            )
            if not ok or updated is None:
                return False, updated, reason
            self._update_approval_row(conn, updated, now)
            return True, updated, "ok"

    # --- Canonical & ALLOW proposals / replay guards ---
    def save_canonical_proposal(self, decision_id: str, proposal: ActionProposal) -> None:
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO canonical_proposals (
                    decision_id, proposal_digest, proposal_json, created_at
                )
                VALUES (?, ?, ?, ?)
                ON CONFLICT(decision_id) DO UPDATE SET
                    proposal_digest = excluded.proposal_digest,
                    proposal_json = excluded.proposal_json
                """,
                (
                    decision_id,
                    proposal.proposal_digest or "",
                    proposal.model_dump_json(),
                    now,
                ),
            )

    def get_canonical_proposal(self, decision_id: str) -> Optional[ActionProposal]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT proposal_json FROM canonical_proposals WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
        if row is None:
            return None
        return ActionProposal.model_validate_json(row["proposal_json"])

    def clear_canonical_proposals(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM canonical_proposals")

    def save_allowed_proposal(self, decision_id: str, proposal: ActionProposal) -> None:
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO allowed_proposals (
                    decision_id, proposal_digest, proposal_json, created_at
                )
                VALUES (?, ?, ?, ?)
                ON CONFLICT(decision_id) DO UPDATE SET
                    proposal_digest = excluded.proposal_digest,
                    proposal_json = excluded.proposal_json
                """,
                (
                    decision_id,
                    proposal.proposal_digest or "",
                    proposal.model_dump_json(),
                    now,
                ),
            )

    def pop_allowed_proposal(self, decision_id: str) -> Optional[ActionProposal]:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT proposal_json FROM allowed_proposals WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "DELETE FROM allowed_proposals WHERE decision_id = ?",
                (decision_id,),
            )
            return ActionProposal.model_validate_json(row["proposal_json"])

    def claim_allow_execution(self, decision_id: str) -> bool:
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            cursor = conn.execute(
                "INSERT OR IGNORE INTO executed_allows (decision_id, executed_at) VALUES (?, ?)",
                (decision_id, now),
            )
            return cursor.rowcount == 1

    def is_allow_executed(self, decision_id: str) -> bool:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT 1 FROM executed_allows WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
        return row is not None

    def clear_allow_state(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM allowed_proposals")
            conn.execute("DELETE FROM executed_allows")

    # --- Redacted append-only audit records ---
    def append_audit_record(self, record: AuditRecord) -> None:
        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO audit_records (
                        event_id, decision_id, proposal_digest, timestamp, record_json
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        record.event_id,
                        record.decision_id,
                        record.proposal_digest,
                        record.timestamp.isoformat(),
                        record.model_dump_json(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                err_msg = str(exc).lower()
                if "unique" in err_msg and "event_id" in err_msg:
                    raise ValueError(
                        f"Audit record already exists: {record.event_id}"
                    ) from exc
                raise

    def list_audit_records(
        self, limit: int = 100, owner_user_id: Optional[str] = None
    ) -> List[AuditRecord]:
        if limit <= 0:
            return []
        with self._lock:
            conn = self._ensure_connection()
            if owner_user_id is None:
                rows = conn.execute(
                    "SELECT record_json FROM audit_records ORDER BY seq DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
                return [AuditRecord.model_validate_json(row["record_json"]) for row in rows]
            rows = conn.execute(
                "SELECT record_json FROM audit_records ORDER BY seq DESC"
            ).fetchall()
        matched: List[AuditRecord] = []
        target = int(limit)
        for row in rows:
            rec = AuditRecord.model_validate_json(row["record_json"])
            if rec.owner_user_id == owner_user_id:
                matched.append(rec)
                if len(matched) >= target:
                    break
        return matched

    def clear_audit_records(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM audit_records")

    # --- Execution outbox / idempotency ledger ---
    def claim_outbox_dispatch(
        self,
        idempotency_key: str,
        proposal_digest: str,
        tool_name: str,
        approval_id: Optional[str] = None,
        decision_id: Optional[str] = None,
    ) -> Tuple[bool, OutboxEntry]:
        """Atomically claim a dispatch slot inside SQLite.

        Neither SQLite nor Firestore transactions guarantee exactly-once
        delivery to external side-effect providers (e.g., SMTP/email). This
        outbox enforces at-most-once dispatch claiming inside AgentShield and
        records ambiguous outcomes as DELIVERY_UNKNOWN to prevent unsafe
        duplicate retries.
        """
        now = _utc_now()
        entry = OutboxEntry(
            idempotency_key=idempotency_key,
            proposal_digest=proposal_digest,
            tool_name=tool_name,
            approval_id=approval_id,
            decision_id=decision_id,
            status=OutboxStatus.DISPATCHING,
            created_at=now,
            updated_at=now,
            error_summary=None,
        )
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT entry_json FROM execution_outbox WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if row is not None:
                return False, OutboxEntry.model_validate_json(row["entry_json"])
            conn.execute(
                """
                INSERT INTO execution_outbox (
                    idempotency_key, proposal_digest, tool_name, approval_id,
                    decision_id, status, created_at, updated_at, error_summary, entry_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.idempotency_key,
                    entry.proposal_digest,
                    entry.tool_name,
                    entry.approval_id,
                    entry.decision_id,
                    entry.status.value,
                    entry.created_at.isoformat(),
                    entry.updated_at.isoformat(),
                    entry.error_summary,
                    entry.model_dump_json(),
                ),
            )
            return True, entry

    def complete_outbox_dispatch(
        self,
        idempotency_key: str,
        status: OutboxStatus,
        error_summary: Optional[str] = None,
    ) -> OutboxEntry:
        """Monotonically transition an outbox entry out of DISPATCHING.

        Neither SQLite nor Firestore transactions guarantee exactly-once
        delivery to external side-effect providers (e.g., SMTP/email).
        Ambiguous outcomes must be recorded as DELIVERY_UNKNOWN to prevent
        unsafe duplicate retries.
        """
        target_status = OutboxStatus(status)
        if target_status not in _VALID_OUTBOX_COMPLETION_STATUSES:
            raise ValueError(
                f"Invalid completion status {target_status.value!r}; "
                "expected DISPATCHED, FAILED_TERMINAL, or DELIVERY_UNKNOWN."
            )
        safe_error = _sanitize_error_summary(error_summary)
        now = _utc_now()
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT entry_json FROM execution_outbox WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if row is None:
                raise ValueError(f"Outbox entry not found: {idempotency_key}")
            existing = OutboxEntry.model_validate_json(row["entry_json"])
            if existing.status != OutboxStatus.DISPATCHING:
                raise ValueError(
                    f"Cannot transition outbox entry {idempotency_key!r} "
                    f"from {existing.status.value} to {target_status.value}."
                )
            updated = existing.model_copy(
                update={
                    "status": target_status,
                    "updated_at": now,
                    "error_summary": safe_error,
                }
            )
            conn.execute(
                """
                UPDATE execution_outbox
                SET status = ?, updated_at = ?, error_summary = ?, entry_json = ?
                WHERE idempotency_key = ?
                """,
                (
                    updated.status.value,
                    updated.updated_at.isoformat(),
                    updated.error_summary,
                    updated.model_dump_json(),
                    idempotency_key,
                ),
            )
            return updated

    def get_outbox_entry(self, idempotency_key: str) -> Optional[OutboxEntry]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT entry_json FROM execution_outbox WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
        if row is None:
            return None
        return OutboxEntry.model_validate_json(row["entry_json"])

    def list_outbox_entries(self, limit: int = 100) -> List[OutboxEntry]:
        if limit <= 0:
            return []
        with self._lock:
            conn = self._ensure_connection()
            rows = conn.execute(
                "SELECT entry_json FROM execution_outbox ORDER BY seq DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [OutboxEntry.model_validate_json(row["entry_json"]) for row in rows]

    # --- Users (Issue #14) ---
    def create_user(self, user: UserRecord) -> None:
        norm_username = user.username.strip().lower()
        if not norm_username:
            raise ValueError("Username must be non-empty.")
        normalized = user.model_copy(update={"username": norm_username})
        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO users (user_id, username, is_active, record_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        normalized.user_id,
                        normalized.username,
                        1 if normalized.is_active else 0,
                        normalized.model_dump_json(),
                        normalized.created_at.isoformat(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(
                    f"User already exists (user_id={normalized.user_id!r} or username={normalized.username!r})."
                ) from exc

    def get_user_by_username(self, username: str) -> Optional[UserRecord]:
        norm_username = username.strip().lower()
        if not norm_username:
            return None
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT record_json FROM users WHERE username = ?",
                (norm_username,),
            ).fetchone()
        if row is None:
            return None
        return UserRecord.model_validate_json(row["record_json"])

    def get_user_by_id(self, user_id: str) -> Optional[UserRecord]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT record_json FROM users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        if row is None:
            return None
        return UserRecord.model_validate_json(row["record_json"])

    def clear_users(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM users")

    # --- Sessions (Issue #14) ---
    def _insert_session_row(self, conn: sqlite3.Connection, session: SessionRecord) -> None:
        try:
            conn.execute(
                """
                INSERT INTO auth_sessions (
                    session_id, token_hash, user_id, revoked,
                    last_seen_at, expires_at, revoked_at, record_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session.session_id,
                    session.token_hash,
                    session.user_id,
                    1 if session.revoked else 0,
                    session.last_seen_at.isoformat(),
                    session.expires_at.isoformat(),
                    session.revoked_at.isoformat() if session.revoked_at else None,
                    session.model_dump_json(),
                    session.created_at.isoformat(),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError(
                f"Session already exists (session_id={session.session_id!r} or duplicate token_hash)."
            ) from exc

    def create_session(self, session: SessionRecord) -> None:
        with self._write_tx() as conn:
            self._insert_session_row(conn, session)

    def get_session_by_token_hash(self, token_hash: str) -> Optional[SessionRecord]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT record_json FROM auth_sessions WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
        if row is None:
            return None
        return SessionRecord.model_validate_json(row["record_json"])

    def get_session_by_id(self, session_id: str) -> Optional[SessionRecord]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT record_json FROM auth_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        return SessionRecord.model_validate_json(row["record_json"])

    def touch_session(self, session_id: str, last_seen_at: datetime) -> bool:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT record_json FROM auth_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                return False
            existing = SessionRecord.model_validate_json(row["record_json"])
            if existing.revoked:
                return False
            updated = existing.model_copy(update={"last_seen_at": last_seen_at})
            conn.execute(
                """
                UPDATE auth_sessions
                SET last_seen_at = ?, record_json = ?
                WHERE session_id = ? AND revoked = 0
                """,
                (
                    updated.last_seen_at.isoformat(),
                    updated.model_dump_json(),
                    session_id,
                ),
            )
            return True

    def revoke_session(self, session_id: str, revoked_at: datetime) -> bool:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT record_json FROM auth_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                return False
            existing = SessionRecord.model_validate_json(row["record_json"])
            if existing.revoked:
                return False
            updated = existing.model_copy(
                update={"revoked": True, "revoked_at": revoked_at}
            )
            conn.execute(
                """
                UPDATE auth_sessions
                SET revoked = 1, revoked_at = ?, record_json = ?
                WHERE session_id = ? AND revoked = 0
                """,
                (
                    revoked_at.isoformat(),
                    updated.model_dump_json(),
                    session_id,
                ),
            )
            return True

    def revoke_all_user_sessions(self, user_id: str, revoked_at: datetime) -> int:
        revoked_iso = revoked_at.isoformat()
        with self._write_tx() as conn:
            user_row = conn.execute(
                "SELECT record_json FROM users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if user_row is not None:
                existing_user = UserRecord.model_validate_json(user_row["record_json"])
                bumped_user = existing_user.model_copy(
                    update={"session_version": existing_user.session_version + 1}
                )
                conn.execute(
                    "UPDATE users SET record_json = ? WHERE user_id = ?",
                    (bumped_user.model_dump_json(), user_id),
                )

            rows = conn.execute(
                "SELECT session_id, record_json FROM auth_sessions WHERE user_id = ? AND revoked = 0",
                (user_id,),
            ).fetchall()
            count = 0
            for row in rows:
                existing = SessionRecord.model_validate_json(row["record_json"])
                if existing.revoked:
                    continue
                updated = existing.model_copy(
                    update={"revoked": True, "revoked_at": revoked_at}
                )
                cursor = conn.execute(
                    """
                    UPDATE auth_sessions
                    SET revoked = 1, revoked_at = ?, record_json = ?
                    WHERE session_id = ? AND revoked = 0
                    """,
                    (revoked_iso, updated.model_dump_json(), row["session_id"]),
                )
                count += cursor.rowcount
            return count

    def rotate_session(
        self,
        old_session_id: str,
        new_session: SessionRecord,
        revoked_at: datetime,
    ) -> SessionRecord:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT record_json FROM auth_sessions WHERE session_id = ?",
                (old_session_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"Old session not found: {old_session_id}")
            old = SessionRecord.model_validate_json(row["record_json"])
            if old.revoked:
                raise ValueError(f"Old session already revoked: {old_session_id}")
            user_row = conn.execute(
                "SELECT record_json FROM users WHERE user_id = ?",
                (old.user_id,),
            ).fetchone()
            if user_row is not None:
                user = UserRecord.model_validate_json(user_row["record_json"])
                if old.session_version != user.session_version:
                    raise ValueError(f"Old session already revoked: {old_session_id}")
            if new_session.session_version != old.session_version:
                raise ValueError("Rotated session must preserve session_version.")
            revoked_old = old.model_copy(
                update={"revoked": True, "revoked_at": revoked_at}
            )
            conn.execute(
                """
                UPDATE auth_sessions
                SET revoked = 1, revoked_at = ?, record_json = ?
                WHERE session_id = ? AND revoked = 0
                """,
                (
                    revoked_at.isoformat(),
                    revoked_old.model_dump_json(),
                    old_session_id,
                ),
            )
            self._insert_session_row(conn, new_session)
            return new_session

    def clear_sessions(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM auth_sessions")

    # --- Resource owners (Issue #14) ---
    def set_resource_owner(
        self,
        resource_type: str,
        resource_id: str,
        owner_user_id: str,
        owner_session_id: Optional[str] = None,
    ) -> None:
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            row = conn.execute(
                """
                SELECT owner_user_id FROM resource_owners
                WHERE resource_type = ? AND resource_id = ?
                """,
                (resource_type, resource_id),
            ).fetchone()
            if row is not None:
                if row["owner_user_id"] != owner_user_id:
                    raise ValueError(
                        f"Resource ({resource_type}, {resource_id}) is already owned by a different user."
                    )
                return
            conn.execute(
                """
                INSERT INTO resource_owners (
                    resource_type, resource_id, owner_user_id, owner_session_id, created_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (resource_type, resource_id, owner_user_id, owner_session_id, now),
            )

    def get_resource_owner(
        self, resource_type: str, resource_id: str
    ) -> Optional[str]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                """
                SELECT owner_user_id FROM resource_owners
                WHERE resource_type = ? AND resource_id = ?
                """,
                (resource_type, resource_id),
            ).fetchone()
        if row is None:
            return None
        return str(row["owner_user_id"])

    def clear_resource_owners(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM resource_owners")

    # --- Chat orchestrator state (Issue #15) ---
    def create_chat_session(self, session: ChatSession) -> None:
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO chat_sessions (
                        session_id, owner_user_id, updated_at, created_at, record_json
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        session.session_id,
                        session.owner_user_id,
                        session.updated_at.isoformat(),
                        session.created_at.isoformat(),
                        session.model_dump_json(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(
                    f"Chat session already exists: {session.session_id}"
                ) from exc

            owner_row = conn.execute(
                """
                SELECT owner_user_id FROM resource_owners
                WHERE resource_type = ? AND resource_id = ?
                """,
                ("chat_session", session.session_id),
            ).fetchone()
            if owner_row is not None:
                if owner_row["owner_user_id"] != session.owner_user_id:
                    raise ValueError(
                        f"Resource (chat_session, {session.session_id}) is already owned by a different user."
                    )
            else:
                conn.execute(
                    """
                    INSERT INTO resource_owners (
                        resource_type, resource_id, owner_user_id, owner_session_id, created_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        "chat_session",
                        session.session_id,
                        session.owner_user_id,
                        session.owner_auth_session_id,
                        now,
                    ),
                )

    def get_chat_session(self, session_id: str) -> Optional[ChatSession]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT record_json FROM chat_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        return ChatSession.model_validate_json(row["record_json"])

    def update_chat_session(self, session: ChatSession) -> None:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT record_json FROM chat_sessions WHERE session_id = ?",
                (session.session_id,),
            ).fetchone()
            existing = ChatSession.model_validate_json(row["record_json"]) if row is not None else None
            _validate_chat_session_update(existing, session)
            conn.execute(
                """
                UPDATE chat_sessions
                SET updated_at = ?, record_json = ?
                WHERE session_id = ?
                """,
                (
                    session.updated_at.isoformat(),
                    session.model_dump_json(),
                    session.session_id,
                ),
            )

    def list_chat_sessions(
        self, owner_user_id: str, limit: int = 50
    ) -> List[ChatSession]:
        if limit <= 0:
            return []
        with self._lock:
            conn = self._ensure_connection()
            rows = conn.execute(
                "SELECT record_json FROM chat_sessions WHERE owner_user_id = ?",
                (owner_user_id,),
            ).fetchall()
        sessions = [ChatSession.model_validate_json(r["record_json"]) for r in rows]
        sessions.sort(
            key=lambda s: (_to_utc_sort_key(s.updated_at), _to_utc_sort_key(s.created_at)),
            reverse=True,
        )
        return sessions[: int(limit)]

    def append_chat_message(self, message: ChatMessage) -> None:
        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO chat_messages (
                        message_id, session_id, created_at, record_json
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        message.message_id,
                        message.session_id,
                        message.created_at.isoformat(),
                        message.model_dump_json(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(
                    f"Chat message already exists: {message.message_id}"
                ) from exc

    def list_chat_messages(
        self, session_id: str, limit: int = 200
    ) -> List[ChatMessage]:
        if limit <= 0:
            return []
        with self._lock:
            conn = self._ensure_connection()
            rows = conn.execute(
                """
                SELECT record_json FROM chat_messages
                WHERE session_id = ?
                ORDER BY seq DESC
                LIMIT ?
                """,
                (session_id, int(limit)),
            ).fetchall()
        rows = list(rows)
        rows.reverse()
        return [ChatMessage.model_validate_json(r["record_json"]) for r in rows]

    def append_chat_tool_event(self, event: ToolEventRecord) -> None:
        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO chat_tool_events (
                        event_id, session_id, created_at, record_json
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        event.event_id,
                        event.session_id,
                        event.created_at.isoformat(),
                        event.model_dump_json(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(
                    f"Chat tool event already exists: {event.event_id}"
                ) from exc

    def list_chat_tool_events(
        self, session_id: str, limit: int = 200
    ) -> List[ToolEventRecord]:
        if limit <= 0:
            return []
        with self._lock:
            conn = self._ensure_connection()
            rows = conn.execute(
                """
                SELECT record_json FROM chat_tool_events
                WHERE session_id = ?
                ORDER BY seq DESC
                LIMIT ?
                """,
                (session_id, int(limit)),
            ).fetchall()
        rows = list(rows)
        rows.reverse()
        return [ToolEventRecord.model_validate_json(r["record_json"]) for r in rows]

    def clear_chat_state(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM chat_tool_events")
            conn.execute("DELETE FROM chat_messages")
            conn.execute("DELETE FROM chat_sessions")

    # --- Uploaded files (Issue #16) ---
    def create_uploaded_file(self, record: UploadedFileRecord) -> None:
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO uploaded_files (
                        file_id, owner_user_id, created_at, record_json
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        record.file_id,
                        record.owner_user_id,
                        record.created_at.isoformat(),
                        record.model_dump_json(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(
                    f"Uploaded file already exists: {record.file_id}"
                ) from exc

            owner_row = conn.execute(
                """
                SELECT owner_user_id FROM resource_owners
                WHERE resource_type = ? AND resource_id = ?
                """,
                ("uploaded_file", record.file_id),
            ).fetchone()
            if owner_row is not None:
                if owner_row["owner_user_id"] != record.owner_user_id:
                    raise ValueError(
                        f"Resource (uploaded_file, {record.file_id}) is already owned by a different user."
                    )
            else:
                conn.execute(
                    """
                    INSERT INTO resource_owners (
                        resource_type, resource_id, owner_user_id, owner_session_id, created_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        "uploaded_file",
                        record.file_id,
                        record.owner_user_id,
                        record.owner_session_id,
                        now,
                    ),
                )

    def get_uploaded_file(self, file_id: str) -> Optional[UploadedFileRecord]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT record_json FROM uploaded_files WHERE file_id = ?",
                (file_id,),
            ).fetchone()
        if row is None:
            return None
        return UploadedFileRecord.model_validate_json(row["record_json"])

    def list_uploaded_files(
        self, owner_user_id: str, limit: int = 100
    ) -> List[UploadedFileRecord]:
        if limit <= 0:
            return []
        with self._lock:
            conn = self._ensure_connection()
            rows = conn.execute(
                "SELECT record_json FROM uploaded_files WHERE owner_user_id = ?",
                (owner_user_id,),
            ).fetchall()
        records = [UploadedFileRecord.model_validate_json(r["record_json"]) for r in rows]
        records.sort(key=lambda r: _to_utc_sort_key(r.created_at), reverse=True)
        return records[: int(limit)]

    def delete_uploaded_file(self, file_id: str) -> bool:
        with self._write_tx() as conn:
            cur = conn.execute(
                "DELETE FROM uploaded_files WHERE file_id = ?",
                (file_id,),
            )
            conn.execute(
                """
                DELETE FROM resource_owners
                WHERE resource_type = ? AND resource_id = ?
                """,
                ("uploaded_file", file_id),
            )
            return cur.rowcount > 0

    def clear_uploaded_files(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM uploaded_files")
            conn.execute(
                "DELETE FROM resource_owners WHERE resource_type = ?",
                ("uploaded_file",),
            )

    # --- Email drafts (Issue #18) ---
    def create_email_draft(self, draft: EmailDraftRecord) -> None:
        if draft.status != EmailDraftStatus.DRAFT:
            raise ValueError(
                f"New email draft must start in DRAFT status, got {draft.status.value!r}."
            )
        now = _utc_now().isoformat()
        with self._write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO email_drafts (
                        draft_id, owner_user_id, approval_id, status, created_at, payload
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        draft.draft_id,
                        draft.owner_user_id,
                        draft.approval_id,
                        draft.status.value,
                        draft.created_at.isoformat(),
                        draft.model_dump_json(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(
                    f"Email draft already exists: {draft.draft_id}"
                ) from exc

            owner_row = conn.execute(
                """
                SELECT owner_user_id FROM resource_owners
                WHERE resource_type = ? AND resource_id = ?
                """,
                ("email_draft", draft.draft_id),
            ).fetchone()
            if owner_row is not None:
                if owner_row["owner_user_id"] != draft.owner_user_id:
                    raise ValueError(
                        f"Resource (email_draft, {draft.draft_id}) is already owned by a different user."
                    )
            else:
                conn.execute(
                    """
                    INSERT INTO resource_owners (
                        resource_type, resource_id, owner_user_id, owner_session_id, created_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        "email_draft",
                        draft.draft_id,
                        draft.owner_user_id,
                        draft.owner_session_id,
                        now,
                    ),
                )

    def get_email_draft(self, draft_id: str) -> Optional[EmailDraftRecord]:
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT payload FROM email_drafts WHERE draft_id = ?",
                (draft_id,),
            ).fetchone()
        if row is None:
            return None
        return EmailDraftRecord.model_validate_json(row["payload"])

    def get_email_draft_by_approval(
        self, approval_id: str
    ) -> Optional[EmailDraftRecord]:
        if not approval_id:
            return None
        with self._lock:
            conn = self._ensure_connection()
            row = conn.execute(
                "SELECT payload FROM email_drafts WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        if row is None:
            return None
        return EmailDraftRecord.model_validate_json(row["payload"])

    def list_email_drafts(
        self, owner_user_id: Optional[str] = None, limit: int = 100
    ) -> List[EmailDraftRecord]:
        if limit <= 0:
            return []
        with self._lock:
            conn = self._ensure_connection()
            if owner_user_id is None:
                rows = conn.execute("SELECT payload FROM email_drafts").fetchall()
            else:
                rows = conn.execute(
                    "SELECT payload FROM email_drafts WHERE owner_user_id = ?",
                    (owner_user_id,),
                ).fetchall()
        drafts = [EmailDraftRecord.model_validate_json(r["payload"]) for r in rows]
        if owner_user_id is not None:
            drafts = [d for d in drafts if d.owner_user_id == owner_user_id]
        drafts.sort(key=lambda d: _to_utc_sort_key(d.created_at), reverse=True)
        return drafts[: int(limit)]

    def update_email_draft(
        self,
        draft_id: str,
        *,
        expected_status: Optional[EmailDraftStatus] = None,
        new_status: Optional[EmailDraftStatus] = None,
        to: Optional[str] = None,
        subject: Optional[str] = None,
        body: Optional[str] = None,
        approval_id: Optional[str] = None,
        clear_approval: bool = False,
        proposal_digest: Optional[str] = None,
        sent_at: Optional[datetime] = None,
    ) -> Tuple[bool, Optional[EmailDraftRecord], str]:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT payload FROM email_drafts WHERE draft_id = ?",
                (draft_id,),
            ).fetchone()
            existing = (
                EmailDraftRecord.model_validate_json(row["payload"])
                if row is not None
                else None
            )
            ok, updated, reason = _evaluate_email_draft_update(
                existing,
                expected_status=expected_status,
                new_status=new_status,
                to=to,
                subject=subject,
                body=body,
                approval_id=approval_id,
                clear_approval=clear_approval,
                proposal_digest=proposal_digest,
                sent_at=sent_at,
            )
            if not ok or updated is None:
                return False, updated, reason
            try:
                conn.execute(
                    """
                    UPDATE email_drafts
                    SET approval_id = ?, status = ?, payload = ?
                    WHERE draft_id = ?
                    """,
                    (
                        updated.approval_id,
                        updated.status.value,
                        updated.model_dump_json(),
                        draft_id,
                    ),
                )
            except sqlite3.IntegrityError:
                return False, existing, "draft_invalid_transition"
            return True, updated, "ok"

    def delete_email_draft(self, draft_id: str) -> bool:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT payload FROM email_drafts WHERE draft_id = ?",
                (draft_id,),
            ).fetchone()
            if row is None:
                return False
            existing = EmailDraftRecord.model_validate_json(row["payload"])
            if existing.status != EmailDraftStatus.DRAFT:
                return False
            cur = conn.execute(
                "DELETE FROM email_drafts WHERE draft_id = ? AND status = ?",
                (draft_id, EmailDraftStatus.DRAFT.value),
            )
            if cur.rowcount > 0:
                conn.execute(
                    """
                    DELETE FROM resource_owners
                    WHERE resource_type = ? AND resource_id = ?
                    """,
                    ("email_draft", draft_id),
                )
                return True
            return False

    def clear_email_drafts(self) -> None:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM email_drafts")
            conn.execute(
                "DELETE FROM resource_owners WHERE resource_type = ?",
                ("email_draft",),
            )

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None


class FirestoreStateStore(StateStore):
    """Google Cloud Firestore-backed StateStore with transactional CAS.

    The ``google-cloud-firestore`` dependency is imported lazily only when
    ``client`` is None (or when a real Firestore client instance is supplied).
    Offline unit tests may pass a fake client exposing ``collection()`` and
    ``transaction()`` with ``get(ref)`` / ``set(ref, data)`` /
    ``update(ref, data)`` / ``delete(ref)``.
    """

    def __init__(
        self,
        client: Any = None,
        collection_prefix: str = "agentshield_",
    ) -> None:
        self._collection_prefix = collection_prefix
        self._client: Any = client
        self._firestore_mod: Any = None
        self._client_lock = threading.RLock()
        self._order_lock = threading.Lock()
        self._last_order_ns = 0

    def _ensure_client(self) -> Any:
        if self._client is not None:
            if (
                self._firestore_mod is None
                and type(self._client).__module__.startswith("google.cloud.firestore")
            ):
                with self._client_lock:
                    if self._firestore_mod is None:
                        try:
                            from google.cloud import firestore  # type: ignore[import-untyped]
                        except ImportError:
                            self._firestore_mod = None
                        else:
                            self._firestore_mod = firestore
            return self._client

        with self._client_lock:
            if self._client is not None:
                return self._client
            try:
                from google.cloud import firestore  # type: ignore[import-untyped]
            except ImportError as exc:
                raise ImportError(
                    "FirestoreStateStore requires the optional 'google-cloud-firestore' "
                    "package when no client is provided."
                ) from exc
            self._firestore_mod = firestore
            self._client = firestore.Client()
            return self._client

    def _next_order_ns(self) -> int:
        with self._order_lock:
            now_ns = time.time_ns()
            if now_ns <= self._last_order_ns:
                now_ns = self._last_order_ns + 1
            self._last_order_ns = now_ns
            return now_ns

    def _col(self, name: str) -> Any:
        return self._ensure_client().collection(f"{self._collection_prefix}{name}")

    def _doc(self, name: str, doc_id: str) -> Any:
        return self._col(name).document(doc_id)

    def _clear_collection(self, name: str) -> None:
        col = self._col(name)
        for snap in list(col.stream()):
            col.document(snap.id).delete()

    def _run_transaction(self, callback: Callable[[Any], T]) -> T:
        client = self._ensure_client()
        transaction = client.transaction()
        if self._firestore_mod is not None:
            return self._firestore_mod.transactional(callback)(transaction)
        try:
            result = callback(transaction)
        except BaseException:
            rollback = getattr(transaction, "rollback", None)
            if callable(rollback):
                rollback()
            raise
        commit = getattr(transaction, "commit", None)
        if callable(commit):
            commit()
        return result

    # --- Agents ---
    def save_agent(self, agent_id: str, info: Dict[str, Any]) -> None:
        self._doc("agents", agent_id).set(
            {
                "agent_id": agent_id,
                "info_json": _dump_json(info),
                "updated_at": _utc_now().isoformat(),
            }
        )

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        snap = self._doc("agents", agent_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return json.loads(data["info_json"])

    def list_agents(self) -> Dict[str, Dict[str, Any]]:
        result: Dict[str, Dict[str, Any]] = {}
        for snap in self._col("agents").stream():
            data = snap.to_dict() or {}
            result[data.get("agent_id", snap.id)] = json.loads(data["info_json"])
        return result

    def delete_agent(self, agent_id: str) -> None:
        self._doc("agents", agent_id).delete()

    def clear_agents(self) -> None:
        self._clear_collection("agents")

    # --- Provenance ---
    def save_source(self, record: SourceRecord) -> None:
        self._doc("provenance_sources", record.source_id).set(
            {
                "source_id": record.source_id,
                "record_json": record.model_dump_json(),
                "recorded_at": record.recorded_at.isoformat(),
            }
        )

    def get_source(self, source_id: str) -> Optional[SourceRecord]:
        snap = self._doc("provenance_sources", source_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return SourceRecord.model_validate_json(data["record_json"])

    def list_sources(self) -> List[SourceRecord]:
        items: List[Tuple[str, SourceRecord]] = []
        for snap in self._col("provenance_sources").stream():
            data = snap.to_dict() or {}
            items.append(
                (
                    data.get("recorded_at", ""),
                    SourceRecord.model_validate_json(data["record_json"]),
                )
            )
        items.sort(key=lambda pair: pair[0])
        return [record for _, record in items]

    def delete_source(self, source_id: str) -> None:
        self._doc("provenance_sources", source_id).delete()

    def clear_sources(self) -> None:
        self._clear_collection("provenance_sources")

    def save_provenance_chain(self, source_id: str, contributing_sources: List[str]) -> None:
        self._doc("provenance_chains", source_id).set(
            {
                "source_id": source_id,
                "contributing_json": _dump_json(list(contributing_sources)),
                "updated_at": _utc_now().isoformat(),
            }
        )

    def get_provenance_chain(self, source_id: str) -> Optional[List[str]]:
        snap = self._doc("provenance_chains", source_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return json.loads(data["contributing_json"])

    def list_provenance_chains(self) -> Dict[str, List[str]]:
        result: Dict[str, List[str]] = {}
        for snap in self._col("provenance_chains").stream():
            data = snap.to_dict() or {}
            result[data.get("source_id", snap.id)] = json.loads(data["contributing_json"])
        return result

    def delete_provenance_chain(self, source_id: str) -> None:
        self._doc("provenance_chains", source_id).delete()

    def clear_provenance_chains(self) -> None:
        self._clear_collection("provenance_chains")

    # --- Approvals & canonical proposal snapshots ---
    @staticmethod
    def _approval_doc_payload(approval: ApprovalRequest, now_iso: str) -> Dict[str, Any]:
        return {
            "approval_id": approval.approval_id,
            "decision_id": approval.decision_id,
            "proposal_id": approval.proposal_id,
            "proposal_digest": approval.proposal_digest,
            "status": approval.status.value,
            "reviewer": approval.reviewer,
            "reviewed_at": approval.reviewed_at.isoformat() if approval.reviewed_at else None,
            "note": approval.note,
            "record_json": approval.model_dump_json(),
            "updated_at": now_iso,
        }

    def create_approval_with_snapshot(
        self, approval: ApprovalRequest, proposal: ActionProposal
    ) -> None:
        _validate_new_approval_with_snapshot(approval, proposal)
        now_iso = _utc_now().isoformat()
        approval_ref = self._doc("approvals", approval.approval_id)
        proposal_ref = self._doc("approval_proposals", approval.approval_id)
        approval_payload = self._approval_doc_payload(approval, now_iso)
        approval_payload["created_at"] = now_iso
        proposal_payload = {
            "approval_id": approval.approval_id,
            "proposal_digest": proposal.proposal_digest or "",
            "proposal_json": proposal.model_dump_json(),
            "created_at": now_iso,
        }

        def _create(transaction: Any) -> None:
            existing_approval = _txn_get_snapshot(transaction, approval_ref)
            existing_proposal = _txn_get_snapshot(transaction, proposal_ref)
            if (existing_approval is not None and existing_approval.exists) or (
                existing_proposal is not None and existing_proposal.exists
            ):
                raise ValueError(f"Approval already exists: {approval.approval_id}")
            transaction.set(approval_ref, approval_payload)
            transaction.set(proposal_ref, proposal_payload)

        self._run_transaction(_create)

    def save_approval(self, approval: ApprovalRequest) -> None:
        now_iso = _utc_now().isoformat()
        ref = self._doc("approvals", approval.approval_id)

        def _save(transaction: Any) -> None:
            snap = _txn_get_snapshot(transaction, ref)
            existing: Optional[ApprovalRequest] = None
            created_at = now_iso
            if snap is not None and snap.exists:
                data = snap.to_dict() or {}
                existing = ApprovalRequest.model_validate_json(data["record_json"])
                created_at = data.get("created_at", now_iso)
            _validate_save_approval(existing, approval)
            payload = self._approval_doc_payload(approval, now_iso)
            payload["created_at"] = created_at
            if existing is None:
                transaction.set(ref, payload)
            else:
                transaction.update(ref, payload)

        self._run_transaction(_save)

    def get_approval(self, approval_id: str) -> Optional[ApprovalRequest]:
        snap = self._doc("approvals", approval_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return ApprovalRequest.model_validate_json(data["record_json"])

    def list_approvals(self) -> List[ApprovalRequest]:
        items: List[Tuple[str, ApprovalRequest]] = []
        for snap in self._col("approvals").stream():
            data = snap.to_dict() or {}
            items.append(
                (
                    data.get("created_at", ""),
                    ApprovalRequest.model_validate_json(data["record_json"]),
                )
            )
        items.sort(key=lambda pair: pair[0])
        return [approval for _, approval in items]

    def delete_approval(self, approval_id: str) -> None:
        self._doc("approvals", approval_id).delete()

    def clear_approvals(self) -> None:
        self._clear_collection("approvals")

    def save_approval_proposal(self, approval_id: str, proposal: ActionProposal) -> None:
        self._doc("approval_proposals", approval_id).set(
            {
                "approval_id": approval_id,
                "proposal_digest": proposal.proposal_digest or "",
                "proposal_json": proposal.model_dump_json(),
                "created_at": _utc_now().isoformat(),
            }
        )

    def get_approval_proposal(self, approval_id: str) -> Optional[ActionProposal]:
        snap = self._doc("approval_proposals", approval_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return ActionProposal.model_validate_json(data["proposal_json"])

    def list_approval_proposals(self) -> Dict[str, ActionProposal]:
        result: Dict[str, ActionProposal] = {}
        for snap in self._col("approval_proposals").stream():
            data = snap.to_dict() or {}
            result[data.get("approval_id", snap.id)] = ActionProposal.model_validate_json(
                data["proposal_json"]
            )
        return result

    def delete_approval_proposal(self, approval_id: str) -> None:
        self._doc("approval_proposals", approval_id).delete()

    def clear_approval_proposals(self) -> None:
        self._clear_collection("approval_proposals")

    def transition_approval_status(
        self,
        approval_id: str,
        expected_status: ApprovalStatus,
        new_status: ApprovalStatus,
        expected_digest: Optional[str] = None,
        reviewer: Optional[str] = None,
        reviewed_at: Optional[datetime] = None,
        note: Optional[str] = None,
    ) -> Tuple[bool, Optional[ApprovalRequest], str]:
        ref = self._doc("approvals", approval_id)
        now_iso = _utc_now().isoformat()

        def _cas(transaction: Any) -> Tuple[bool, Optional[ApprovalRequest], str]:
            snap = _txn_get_snapshot(transaction, ref)
            existing: Optional[ApprovalRequest] = None
            created_at = now_iso
            if snap is not None and snap.exists:
                data = snap.to_dict() or {}
                existing = ApprovalRequest.model_validate_json(data["record_json"])
                created_at = data.get("created_at", now_iso)
            ok, updated, reason = _evaluate_approval_transition(
                existing=existing,
                expected_status=expected_status,
                new_status=new_status,
                expected_digest=expected_digest,
                reviewer=reviewer,
                reviewed_at=reviewed_at,
                note=note,
            )
            if not ok or updated is None:
                return False, updated, reason
            payload = self._approval_doc_payload(updated, now_iso)
            payload["created_at"] = created_at
            transaction.update(ref, payload)
            return True, updated, "ok"

        return self._run_transaction(_cas)

    # --- Canonical & ALLOW proposals / replay guards ---
    def save_canonical_proposal(self, decision_id: str, proposal: ActionProposal) -> None:
        self._doc("canonical_proposals", decision_id).set(
            {
                "decision_id": decision_id,
                "proposal_digest": proposal.proposal_digest or "",
                "proposal_json": proposal.model_dump_json(),
                "created_at": _utc_now().isoformat(),
            }
        )

    def get_canonical_proposal(self, decision_id: str) -> Optional[ActionProposal]:
        snap = self._doc("canonical_proposals", decision_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return ActionProposal.model_validate_json(data["proposal_json"])

    def clear_canonical_proposals(self) -> None:
        self._clear_collection("canonical_proposals")

    def save_allowed_proposal(self, decision_id: str, proposal: ActionProposal) -> None:
        self._doc("allowed_proposals", decision_id).set(
            {
                "decision_id": decision_id,
                "proposal_digest": proposal.proposal_digest or "",
                "proposal_json": proposal.model_dump_json(),
                "created_at": _utc_now().isoformat(),
            }
        )

    def pop_allowed_proposal(self, decision_id: str) -> Optional[ActionProposal]:
        ref = self._doc("allowed_proposals", decision_id)

        def _pop(transaction: Any) -> Optional[ActionProposal]:
            snap = _txn_get_snapshot(transaction, ref)
            if snap is None or not snap.exists:
                return None
            data = snap.to_dict() or {}
            transaction.delete(ref)
            return ActionProposal.model_validate_json(data["proposal_json"])

        return self._run_transaction(_pop)

    def claim_allow_execution(self, decision_id: str) -> bool:
        ref = self._doc("executed_allows", decision_id)
        now_iso = _utc_now().isoformat()

        def _claim(transaction: Any) -> bool:
            snap = _txn_get_snapshot(transaction, ref)
            if snap is not None and snap.exists:
                return False
            transaction.set(ref, {"decision_id": decision_id, "executed_at": now_iso})
            return True

        return self._run_transaction(_claim)

    def is_allow_executed(self, decision_id: str) -> bool:
        snap = self._doc("executed_allows", decision_id).get()
        return bool(snap.exists)

    def clear_allow_state(self) -> None:
        self._clear_collection("allowed_proposals")
        self._clear_collection("executed_allows")

    # --- Redacted append-only audit records ---
    def append_audit_record(self, record: AuditRecord) -> None:
        ref = self._doc("audit_records", record.event_id)
        payload = {
            "event_id": record.event_id,
            "decision_id": record.decision_id,
            "proposal_digest": record.proposal_digest,
            "timestamp": record.timestamp.isoformat(),
            "order_ns": self._next_order_ns(),
            "record_json": record.model_dump_json(),
        }

        def _append(transaction: Any) -> None:
            snap = _txn_get_snapshot(transaction, ref)
            if snap is not None and snap.exists:
                raise ValueError(f"Audit record already exists: {record.event_id}")
            transaction.set(ref, payload)

        self._run_transaction(_append)

    def list_audit_records(
        self, limit: int = 100, owner_user_id: Optional[str] = None
    ) -> List[AuditRecord]:
        if limit <= 0:
            return []
        items: List[Tuple[int, str, AuditRecord]] = []
        for snap in self._col("audit_records").stream():
            data = snap.to_dict() or {}
            rec = AuditRecord.model_validate_json(data["record_json"])
            if owner_user_id is not None and rec.owner_user_id != owner_user_id:
                continue
            items.append(
                (
                    int(data.get("order_ns", 0)),
                    data.get("timestamp", ""),
                    rec,
                )
            )
        items.sort(key=lambda triple: (triple[0], triple[1]), reverse=True)
        return [record for _, _, record in items[: int(limit)]]

    def clear_audit_records(self) -> None:
        self._clear_collection("audit_records")

    # --- Execution outbox / idempotency ledger ---
    def claim_outbox_dispatch(
        self,
        idempotency_key: str,
        proposal_digest: str,
        tool_name: str,
        approval_id: Optional[str] = None,
        decision_id: Optional[str] = None,
    ) -> Tuple[bool, OutboxEntry]:
        """Atomically claim a dispatch slot inside Firestore.

        Neither SQLite nor Firestore transactions guarantee exactly-once
        delivery to external side-effect providers (e.g., SMTP/email). This
        outbox enforces at-most-once dispatch claiming inside AgentShield and
        records ambiguous outcomes as DELIVERY_UNKNOWN to prevent unsafe
        duplicate retries.
        """
        ref = self._doc("execution_outbox", idempotency_key)
        now = _utc_now()
        order_ns = self._next_order_ns()
        entry = OutboxEntry(
            idempotency_key=idempotency_key,
            proposal_digest=proposal_digest,
            tool_name=tool_name,
            approval_id=approval_id,
            decision_id=decision_id,
            status=OutboxStatus.DISPATCHING,
            created_at=now,
            updated_at=now,
            error_summary=None,
        )
        payload = {
            "idempotency_key": entry.idempotency_key,
            "proposal_digest": entry.proposal_digest,
            "tool_name": entry.tool_name,
            "approval_id": entry.approval_id,
            "decision_id": entry.decision_id,
            "status": entry.status.value,
            "created_at": entry.created_at.isoformat(),
            "updated_at": entry.updated_at.isoformat(),
            "error_summary": entry.error_summary,
            "order_ns": order_ns,
            "entry_json": entry.model_dump_json(),
        }

        def _claim(transaction: Any) -> Tuple[bool, OutboxEntry]:
            snap = _txn_get_snapshot(transaction, ref)
            if snap is not None and snap.exists:
                data = snap.to_dict() or {}
                return False, OutboxEntry.model_validate_json(data["entry_json"])
            transaction.set(ref, payload)
            return True, entry

        return self._run_transaction(_claim)

    def complete_outbox_dispatch(
        self,
        idempotency_key: str,
        status: OutboxStatus,
        error_summary: Optional[str] = None,
    ) -> OutboxEntry:
        """Monotonically transition an outbox entry out of DISPATCHING.

        Neither SQLite nor Firestore transactions guarantee exactly-once
        delivery to external side-effect providers (e.g., SMTP/email).
        Ambiguous outcomes must be recorded as DELIVERY_UNKNOWN to prevent
        unsafe duplicate retries.
        """
        target_status = OutboxStatus(status)
        if target_status not in _VALID_OUTBOX_COMPLETION_STATUSES:
            raise ValueError(
                f"Invalid completion status {target_status.value!r}; "
                "expected DISPATCHED, FAILED_TERMINAL, or DELIVERY_UNKNOWN."
            )
        safe_error = _sanitize_error_summary(error_summary)
        ref = self._doc("execution_outbox", idempotency_key)
        now = _utc_now()

        def _complete(transaction: Any) -> OutboxEntry:
            snap = _txn_get_snapshot(transaction, ref)
            if snap is None or not snap.exists:
                raise ValueError(f"Outbox entry not found: {idempotency_key}")
            data = snap.to_dict() or {}
            existing = OutboxEntry.model_validate_json(data["entry_json"])
            if existing.status != OutboxStatus.DISPATCHING:
                raise ValueError(
                    f"Cannot transition outbox entry {idempotency_key!r} "
                    f"from {existing.status.value} to {target_status.value}."
                )
            updated = existing.model_copy(
                update={
                    "status": target_status,
                    "updated_at": now,
                    "error_summary": safe_error,
                }
            )
            transaction.update(
                ref,
                {
                    "status": updated.status.value,
                    "updated_at": updated.updated_at.isoformat(),
                    "error_summary": updated.error_summary,
                    "entry_json": updated.model_dump_json(),
                },
            )
            return updated

        return self._run_transaction(_complete)

    def get_outbox_entry(self, idempotency_key: str) -> Optional[OutboxEntry]:
        snap = self._doc("execution_outbox", idempotency_key).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return OutboxEntry.model_validate_json(data["entry_json"])

    def list_outbox_entries(self, limit: int = 100) -> List[OutboxEntry]:
        if limit <= 0:
            return []
        items: List[Tuple[int, str, OutboxEntry]] = []
        for snap in self._col("execution_outbox").stream():
            data = snap.to_dict() or {}
            items.append(
                (
                    int(data.get("order_ns", 0)),
                    data.get("created_at", ""),
                    OutboxEntry.model_validate_json(data["entry_json"]),
                )
            )
        items.sort(key=lambda triple: (triple[0], triple[1]), reverse=True)
        return [entry for _, _, entry in items[: int(limit)]]

    @staticmethod
    def _hash_doc_key(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    @staticmethod
    def _session_doc_payload(session: SessionRecord) -> Dict[str, Any]:
        return {
            "session_id": session.session_id,
            "token_hash": session.token_hash,
            "user_id": session.user_id,
            "revoked": session.revoked,
            "last_seen_at": session.last_seen_at.isoformat(),
            "expires_at": session.expires_at.isoformat(),
            "revoked_at": session.revoked_at.isoformat() if session.revoked_at else None,
            "record_json": session.model_dump_json(),
            "created_at": session.created_at.isoformat(),
        }

    # --- Users (Issue #14) ---
    def create_user(self, user: UserRecord) -> None:
        norm_username = user.username.strip().lower()
        if not norm_username:
            raise ValueError("Username must be non-empty.")
        normalized = user.model_copy(update={"username": norm_username})
        user_ref = self._doc("users", normalized.user_id)
        idx_ref = self._doc("users_by_username", self._hash_doc_key(norm_username))
        payload = {
            "user_id": normalized.user_id,
            "username": normalized.username,
            "is_active": normalized.is_active,
            "record_json": normalized.model_dump_json(),
            "created_at": normalized.created_at.isoformat(),
        }

        def _create(transaction: Any) -> None:
            existing_user = _txn_get_snapshot(transaction, user_ref)
            existing_idx = _txn_get_snapshot(transaction, idx_ref)
            if (existing_user is not None and existing_user.exists) or (
                existing_idx is not None and existing_idx.exists
            ):
                raise ValueError(
                    f"User already exists (user_id={normalized.user_id!r} or username={normalized.username!r})."
                )
            transaction.set(user_ref, payload)
            transaction.set(idx_ref, {"user_id": normalized.user_id})

        self._run_transaction(_create)

    def get_user_by_username(self, username: str) -> Optional[UserRecord]:
        norm_username = username.strip().lower()
        if not norm_username:
            return None
        idx_snap = self._doc("users_by_username", self._hash_doc_key(norm_username)).get()
        if not idx_snap.exists:
            return None
        idx_data = idx_snap.to_dict() or {}
        user_id = idx_data.get("user_id")
        if not user_id:
            return None
        return self.get_user_by_id(user_id)

    def get_user_by_id(self, user_id: str) -> Optional[UserRecord]:
        snap = self._doc("users", user_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return UserRecord.model_validate_json(data["record_json"])

    def clear_users(self) -> None:
        self._clear_collection("users")
        self._clear_collection("users_by_username")

    # --- Sessions (Issue #14) ---
    def create_session(self, session: SessionRecord) -> None:
        sess_ref = self._doc("auth_sessions", session.session_id)
        tok_ref = self._doc("auth_sessions_by_token_hash", session.token_hash)
        payload = self._session_doc_payload(session)

        def _create(transaction: Any) -> None:
            existing_sess = _txn_get_snapshot(transaction, sess_ref)
            existing_tok = _txn_get_snapshot(transaction, tok_ref)
            if (existing_sess is not None and existing_sess.exists) or (
                existing_tok is not None and existing_tok.exists
            ):
                raise ValueError(
                    f"Session already exists (session_id={session.session_id!r} or duplicate token_hash)."
                )
            transaction.set(sess_ref, payload)
            transaction.set(tok_ref, {"session_id": session.session_id})

        self._run_transaction(_create)

    def get_session_by_token_hash(self, token_hash: str) -> Optional[SessionRecord]:
        tok_snap = self._doc("auth_sessions_by_token_hash", token_hash).get()
        if not tok_snap.exists:
            return None
        tok_data = tok_snap.to_dict() or {}
        session_id = tok_data.get("session_id")
        if not session_id:
            return None
        return self.get_session_by_id(session_id)

    def get_session_by_id(self, session_id: str) -> Optional[SessionRecord]:
        snap = self._doc("auth_sessions", session_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return SessionRecord.model_validate_json(data["record_json"])

    def touch_session(self, session_id: str, last_seen_at: datetime) -> bool:
        ref = self._doc("auth_sessions", session_id)

        def _touch(transaction: Any) -> bool:
            snap = _txn_get_snapshot(transaction, ref)
            if snap is None or not snap.exists:
                return False
            data = snap.to_dict() or {}
            existing = SessionRecord.model_validate_json(data["record_json"])
            if existing.revoked:
                return False
            updated = existing.model_copy(update={"last_seen_at": last_seen_at})
            transaction.update(
                ref,
                {
                    "last_seen_at": updated.last_seen_at.isoformat(),
                    "record_json": updated.model_dump_json(),
                },
            )
            return True

        return self._run_transaction(_touch)

    def revoke_session(self, session_id: str, revoked_at: datetime) -> bool:
        ref = self._doc("auth_sessions", session_id)

        def _revoke(transaction: Any) -> bool:
            snap = _txn_get_snapshot(transaction, ref)
            if snap is None or not snap.exists:
                return False
            data = snap.to_dict() or {}
            existing = SessionRecord.model_validate_json(data["record_json"])
            if existing.revoked:
                return False
            updated = existing.model_copy(
                update={"revoked": True, "revoked_at": revoked_at}
            )
            transaction.update(
                ref,
                {
                    "revoked": True,
                    "revoked_at": revoked_at.isoformat(),
                    "record_json": updated.model_dump_json(),
                },
            )
            return True

        return self._run_transaction(_revoke)

    def revoke_all_user_sessions(self, user_id: str, revoked_at: datetime) -> int:
        """Atomically invalidate all sessions for user_id by bumping session_version.

        O(1) single-document Firestore transaction: eliminates both the
        pre-transaction scan TOCTOU race and Firestore's 500-write txn limit.
        Returns 1 when the user's session epoch is incremented (0 if user missing).
        """
        _ = revoked_at
        user_ref = self._doc("users", user_id)

        def _revoke_all(transaction: Any) -> int:
            snap = _txn_get_snapshot(transaction, user_ref)
            if snap is None or not snap.exists:
                return 0
            data = snap.to_dict() or {}
            existing_user = UserRecord.model_validate_json(data["record_json"])
            bumped_user = existing_user.model_copy(
                update={"session_version": existing_user.session_version + 1}
            )
            transaction.update(
                user_ref,
                {"record_json": bumped_user.model_dump_json()},
            )
            return 1

        return self._run_transaction(_revoke_all)

    def rotate_session(
        self,
        old_session_id: str,
        new_session: SessionRecord,
        revoked_at: datetime,
    ) -> SessionRecord:
        old_ref = self._doc("auth_sessions", old_session_id)
        new_ref = self._doc("auth_sessions", new_session.session_id)
        new_tok_ref = self._doc("auth_sessions_by_token_hash", new_session.token_hash)
        new_payload = self._session_doc_payload(new_session)
        revoked_iso = revoked_at.isoformat()

        def _rotate(transaction: Any) -> SessionRecord:
            old_snap = _txn_get_snapshot(transaction, old_ref)
            new_snap = _txn_get_snapshot(transaction, new_ref)
            new_tok_snap = _txn_get_snapshot(transaction, new_tok_ref)
            if old_snap is None or not old_snap.exists:
                raise ValueError(f"Old session not found: {old_session_id}")
            old_data = old_snap.to_dict() or {}
            old = SessionRecord.model_validate_json(old_data["record_json"])
            if old.revoked:
                raise ValueError(f"Old session already revoked: {old_session_id}")
            user_ref = self._doc("users", old.user_id)
            user_snap = _txn_get_snapshot(transaction, user_ref)
            if user_snap is not None and user_snap.exists:
                user_data = user_snap.to_dict() or {}
                user = UserRecord.model_validate_json(user_data["record_json"])
                if old.session_version != user.session_version:
                    raise ValueError(f"Old session already revoked: {old_session_id}")
            if new_session.session_version != old.session_version:
                raise ValueError("Rotated session must preserve session_version.")
            if (new_snap is not None and new_snap.exists) or (
                new_tok_snap is not None and new_tok_snap.exists
            ):
                raise ValueError(
                    f"Session already exists (session_id={new_session.session_id!r} or duplicate token_hash)."
                )
            revoked_old = old.model_copy(
                update={"revoked": True, "revoked_at": revoked_at}
            )
            transaction.update(
                old_ref,
                {
                    "revoked": True,
                    "revoked_at": revoked_iso,
                    "record_json": revoked_old.model_dump_json(),
                },
            )
            transaction.set(new_ref, new_payload)
            transaction.set(new_tok_ref, {"session_id": new_session.session_id})
            return new_session

        return self._run_transaction(_rotate)

    def clear_sessions(self) -> None:
        self._clear_collection("auth_sessions")
        self._clear_collection("auth_sessions_by_token_hash")

    # --- Resource owners (Issue #14) ---
    def set_resource_owner(
        self,
        resource_type: str,
        resource_id: str,
        owner_user_id: str,
        owner_session_id: Optional[str] = None,
    ) -> None:
        key = self._hash_doc_key(f"{resource_type}\x00{resource_id}")
        ref = self._doc("resource_owners", key)
        now_iso = _utc_now().isoformat()

        def _set_owner(transaction: Any) -> None:
            snap = _txn_get_snapshot(transaction, ref)
            if snap is not None and snap.exists:
                data = snap.to_dict() or {}
                if data.get("owner_user_id") != owner_user_id:
                    raise ValueError(
                        f"Resource ({resource_type}, {resource_id}) is already owned by a different user."
                    )
                return
            transaction.set(
                ref,
                {
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "owner_user_id": owner_user_id,
                    "owner_session_id": owner_session_id,
                    "created_at": now_iso,
                },
            )

        self._run_transaction(_set_owner)

    def get_resource_owner(
        self, resource_type: str, resource_id: str
    ) -> Optional[str]:
        key = self._hash_doc_key(f"{resource_type}\x00{resource_id}")
        snap = self._doc("resource_owners", key).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        owner = data.get("owner_user_id")
        return str(owner) if owner is not None else None

    def clear_resource_owners(self) -> None:
        self._clear_collection("resource_owners")

    # --- Chat orchestrator state (Issue #15) ---
    def create_chat_session(self, session: ChatSession) -> None:
        session_ref = self._doc("chat_sessions", session.session_id)
        owner_key = self._hash_doc_key(f"chat_session\x00{session.session_id}")
        owner_ref = self._doc("resource_owners", owner_key)
        now_iso = _utc_now().isoformat()
        session_payload = {
            "session_id": session.session_id,
            "owner_user_id": session.owner_user_id,
            "updated_at": session.updated_at.isoformat(),
            "created_at": session.created_at.isoformat(),
            "record_json": session.model_dump_json(),
        }

        def _create(transaction: Any) -> None:
            existing_sess = _txn_get_snapshot(transaction, session_ref)
            existing_owner = _txn_get_snapshot(transaction, owner_ref)
            if existing_sess is not None and existing_sess.exists:
                raise ValueError(
                    f"Chat session already exists: {session.session_id}"
                )
            if existing_owner is not None and existing_owner.exists:
                owner_data = existing_owner.to_dict() or {}
                if owner_data.get("owner_user_id") != session.owner_user_id:
                    raise ValueError(
                        f"Resource (chat_session, {session.session_id}) is already owned by a different user."
                    )
            transaction.set(session_ref, session_payload)
            if existing_owner is None or not existing_owner.exists:
                transaction.set(
                    owner_ref,
                    {
                        "resource_type": "chat_session",
                        "resource_id": session.session_id,
                        "owner_user_id": session.owner_user_id,
                        "owner_session_id": session.owner_auth_session_id,
                        "created_at": now_iso,
                    },
                )

        self._run_transaction(_create)

    def get_chat_session(self, session_id: str) -> Optional[ChatSession]:
        snap = self._doc("chat_sessions", session_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return ChatSession.model_validate_json(data["record_json"])

    def update_chat_session(self, session: ChatSession) -> None:
        ref = self._doc("chat_sessions", session.session_id)

        def _update(transaction: Any) -> None:
            snap = _txn_get_snapshot(transaction, ref)
            existing = None
            if snap is not None and snap.exists:
                data = snap.to_dict() or {}
                existing = ChatSession.model_validate_json(data["record_json"])
            _validate_chat_session_update(existing, session)
            transaction.update(
                ref,
                {
                    "updated_at": session.updated_at.isoformat(),
                    "record_json": session.model_dump_json(),
                },
            )

        self._run_transaction(_update)

    def list_chat_sessions(
        self, owner_user_id: str, limit: int = 50
    ) -> List[ChatSession]:
        if limit <= 0:
            return []
        sessions: List[ChatSession] = []
        for snap in self._col("chat_sessions").stream():
            data = snap.to_dict() or {}
            if data.get("owner_user_id") != owner_user_id:
                continue
            session = ChatSession.model_validate_json(data["record_json"])
            if session.owner_user_id == owner_user_id:
                sessions.append(session)
        sessions.sort(
            key=lambda s: (_to_utc_sort_key(s.updated_at), _to_utc_sort_key(s.created_at)),
            reverse=True,
        )
        return sessions[: int(limit)]

    def append_chat_message(self, message: ChatMessage) -> None:
        ref = self._doc("chat_messages", message.message_id)
        order_ns = self._next_order_ns()
        payload = {
            "message_id": message.message_id,
            "session_id": message.session_id,
            "created_at": message.created_at.isoformat(),
            "order_ns": order_ns,
            "record_json": message.model_dump_json(),
        }

        def _append(transaction: Any) -> None:
            snap = _txn_get_snapshot(transaction, ref)
            if snap is not None and snap.exists:
                raise ValueError(
                    f"Chat message already exists: {message.message_id}"
                )
            transaction.set(ref, payload)

        self._run_transaction(_append)

    def list_chat_messages(
        self, session_id: str, limit: int = 200
    ) -> List[ChatMessage]:
        if limit <= 0:
            return []
        items: List[Tuple[int, str, ChatMessage]] = []
        for snap in self._col("chat_messages").stream():
            data = snap.to_dict() or {}
            if data.get("session_id") != session_id:
                continue
            items.append(
                (
                    int(data.get("order_ns", 0)),
                    str(data.get("created_at", "")),
                    ChatMessage.model_validate_json(data["record_json"]),
                )
            )
        items.sort(key=lambda triple: (triple[0], triple[1]))
        lim = int(limit)
        if len(items) > lim:
            items = items[-lim:]
        return [msg for _, _, msg in items]

    def append_chat_tool_event(self, event: ToolEventRecord) -> None:
        ref = self._doc("chat_tool_events", event.event_id)
        order_ns = self._next_order_ns()
        payload = {
            "event_id": event.event_id,
            "session_id": event.session_id,
            "created_at": event.created_at.isoformat(),
            "order_ns": order_ns,
            "record_json": event.model_dump_json(),
        }

        def _append(transaction: Any) -> None:
            snap = _txn_get_snapshot(transaction, ref)
            if snap is not None and snap.exists:
                raise ValueError(
                    f"Chat tool event already exists: {event.event_id}"
                )
            transaction.set(ref, payload)

        self._run_transaction(_append)

    def list_chat_tool_events(
        self, session_id: str, limit: int = 200
    ) -> List[ToolEventRecord]:
        if limit <= 0:
            return []
        items: List[Tuple[int, str, ToolEventRecord]] = []
        for snap in self._col("chat_tool_events").stream():
            data = snap.to_dict() or {}
            if data.get("session_id") != session_id:
                continue
            items.append(
                (
                    int(data.get("order_ns", 0)),
                    str(data.get("created_at", "")),
                    ToolEventRecord.model_validate_json(data["record_json"]),
                )
            )
        items.sort(key=lambda triple: (triple[0], triple[1]))
        lim = int(limit)
        if len(items) > lim:
            items = items[-lim:]
        return [ev for _, _, ev in items]

    def clear_chat_state(self) -> None:
        self._clear_collection("chat_tool_events")
        self._clear_collection("chat_messages")
        self._clear_collection("chat_sessions")

    # --- Uploaded files (Issue #16) ---
    def create_uploaded_file(self, record: UploadedFileRecord) -> None:
        file_ref = self._doc("uploaded_files", record.file_id)
        owner_key = self._hash_doc_key(f"uploaded_file\x00{record.file_id}")
        owner_ref = self._doc("resource_owners", owner_key)
        now_iso = _utc_now().isoformat()
        file_payload = {
            "file_id": record.file_id,
            "owner_user_id": record.owner_user_id,
            "created_at": record.created_at.isoformat(),
            "record_json": record.model_dump_json(),
        }

        def _create(transaction: Any) -> None:
            existing_file = _txn_get_snapshot(transaction, file_ref)
            existing_owner = _txn_get_snapshot(transaction, owner_ref)
            if existing_file is not None and existing_file.exists:
                raise ValueError(
                    f"Uploaded file already exists: {record.file_id}"
                )
            if existing_owner is not None and existing_owner.exists:
                owner_data = existing_owner.to_dict() or {}
                if owner_data.get("owner_user_id") != record.owner_user_id:
                    raise ValueError(
                        f"Resource (uploaded_file, {record.file_id}) is already owned by a different user."
                    )
            transaction.set(file_ref, file_payload)
            if existing_owner is None or not existing_owner.exists:
                transaction.set(
                    owner_ref,
                    {
                        "resource_type": "uploaded_file",
                        "resource_id": record.file_id,
                        "owner_user_id": record.owner_user_id,
                        "owner_session_id": record.owner_session_id,
                        "created_at": now_iso,
                    },
                )

        self._run_transaction(_create)

    def get_uploaded_file(self, file_id: str) -> Optional[UploadedFileRecord]:
        snap = self._doc("uploaded_files", file_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return UploadedFileRecord.model_validate_json(data["record_json"])

    def list_uploaded_files(
        self, owner_user_id: str, limit: int = 100
    ) -> List[UploadedFileRecord]:
        if limit <= 0:
            return []
        records: List[UploadedFileRecord] = []
        for snap in self._col("uploaded_files").stream():
            data = snap.to_dict() or {}
            if data.get("owner_user_id") != owner_user_id:
                continue
            record = UploadedFileRecord.model_validate_json(data["record_json"])
            if record.owner_user_id == owner_user_id:
                records.append(record)
        records.sort(key=lambda r: _to_utc_sort_key(r.created_at), reverse=True)
        return records[: int(limit)]

    def delete_uploaded_file(self, file_id: str) -> bool:
        file_ref = self._doc("uploaded_files", file_id)
        owner_key = self._hash_doc_key(f"uploaded_file\x00{file_id}")
        owner_ref = self._doc("resource_owners", owner_key)

        def _delete(transaction: Any) -> bool:
            file_snap = _txn_get_snapshot(transaction, file_ref)
            owner_snap = _txn_get_snapshot(transaction, owner_ref)
            existed = file_snap is not None and file_snap.exists
            if existed:
                transaction.delete(file_ref)
            if owner_snap is not None and owner_snap.exists:
                transaction.delete(owner_ref)
            return existed

        return self._run_transaction(_delete)

    def clear_uploaded_files(self) -> None:
        self._clear_collection("uploaded_files")
        owners_col = self._col("resource_owners")
        for snap in list(owners_col.stream()):
            data = snap.to_dict() or {}
            if data.get("resource_type") == "uploaded_file":
                owners_col.document(snap.id).delete()

    # --- Email drafts (Issue #18) ---
    def create_email_draft(self, draft: EmailDraftRecord) -> None:
        if draft.status != EmailDraftStatus.DRAFT:
            raise ValueError(
                f"New email draft must start in DRAFT status, got {draft.status.value!r}."
            )
        draft_ref = self._doc("email_drafts", draft.draft_id)
        owner_key = self._hash_doc_key(f"email_draft\x00{draft.draft_id}")
        owner_ref = self._doc("resource_owners", owner_key)
        now_iso = _utc_now().isoformat()
        draft_payload = {
            "draft_id": draft.draft_id,
            "owner_user_id": draft.owner_user_id,
            "approval_id": draft.approval_id,
            "status": draft.status.value,
            "created_at": draft.created_at.isoformat(),
            "payload": draft.model_dump_json(),
        }

        def _create(transaction: Any) -> None:
            existing_draft = _txn_get_snapshot(transaction, draft_ref)
            existing_owner = _txn_get_snapshot(transaction, owner_ref)
            if existing_draft is not None and existing_draft.exists:
                raise ValueError(f"Email draft already exists: {draft.draft_id}")
            if existing_owner is not None and existing_owner.exists:
                owner_data = existing_owner.to_dict() or {}
                if owner_data.get("owner_user_id") != draft.owner_user_id:
                    raise ValueError(
                        f"Resource (email_draft, {draft.draft_id}) is already owned by a different user."
                    )
            transaction.set(draft_ref, draft_payload)
            if existing_owner is None or not existing_owner.exists:
                transaction.set(
                    owner_ref,
                    {
                        "resource_type": "email_draft",
                        "resource_id": draft.draft_id,
                        "owner_user_id": draft.owner_user_id,
                        "owner_session_id": draft.owner_session_id,
                        "created_at": now_iso,
                    },
                )

        self._run_transaction(_create)

    def get_email_draft(self, draft_id: str) -> Optional[EmailDraftRecord]:
        snap = self._doc("email_drafts", draft_id).get()
        if not snap.exists:
            return None
        data = snap.to_dict() or {}
        return EmailDraftRecord.model_validate_json(data["payload"])

    def get_email_draft_by_approval(
        self, approval_id: str
    ) -> Optional[EmailDraftRecord]:
        if not approval_id:
            return None
        for snap in self._col("email_drafts").stream():
            data = snap.to_dict() or {}
            if data.get("approval_id") != approval_id:
                continue
            record = EmailDraftRecord.model_validate_json(data["payload"])
            if record.approval_id == approval_id:
                return record
        return None

    def list_email_drafts(
        self, owner_user_id: Optional[str] = None, limit: int = 100
    ) -> List[EmailDraftRecord]:
        if limit <= 0:
            return []
        drafts: List[EmailDraftRecord] = []
        for snap in self._col("email_drafts").stream():
            data = snap.to_dict() or {}
            if owner_user_id is not None and data.get("owner_user_id") != owner_user_id:
                continue
            record = EmailDraftRecord.model_validate_json(data["payload"])
            if owner_user_id is not None and record.owner_user_id != owner_user_id:
                continue
            drafts.append(record)
        drafts.sort(key=lambda d: _to_utc_sort_key(d.created_at), reverse=True)
        return drafts[: int(limit)]

    def update_email_draft(
        self,
        draft_id: str,
        *,
        expected_status: Optional[EmailDraftStatus] = None,
        new_status: Optional[EmailDraftStatus] = None,
        to: Optional[str] = None,
        subject: Optional[str] = None,
        body: Optional[str] = None,
        approval_id: Optional[str] = None,
        clear_approval: bool = False,
        proposal_digest: Optional[str] = None,
        sent_at: Optional[datetime] = None,
    ) -> Tuple[bool, Optional[EmailDraftRecord], str]:
        draft_ref = self._doc("email_drafts", draft_id)
        new_approval_ref = (
            self._doc("email_draft_approvals", approval_id)
            if approval_id is not None and not clear_approval
            else None
        )

        def _update(transaction: Any) -> Tuple[bool, Optional[EmailDraftRecord], str]:
            snap = _txn_get_snapshot(transaction, draft_ref)
            new_approval_snap = (
                _txn_get_snapshot(transaction, new_approval_ref)
                if new_approval_ref is not None
                else None
            )
            existing = None
            if snap is not None and snap.exists:
                data = snap.to_dict() or {}
                existing = EmailDraftRecord.model_validate_json(data["payload"])
            ok, updated, reason = _evaluate_email_draft_update(
                existing,
                expected_status=expected_status,
                new_status=new_status,
                to=to,
                subject=subject,
                body=body,
                approval_id=approval_id,
                clear_approval=clear_approval,
                proposal_digest=proposal_digest,
                sent_at=sent_at,
            )
            if not ok or updated is None:
                return False, updated, reason
            if new_approval_snap is not None and new_approval_snap.exists:
                owner_data = new_approval_snap.to_dict() or {}
                if owner_data.get("draft_id") != draft_id:
                    return False, existing, "draft_invalid_transition"
            if clear_approval and existing is not None and existing.approval_id:
                old_approval_ref = self._doc("email_draft_approvals", existing.approval_id)
                transaction.delete(old_approval_ref)
            transaction.set(
                draft_ref,
                {
                    "draft_id": updated.draft_id,
                    "owner_user_id": updated.owner_user_id,
                    "approval_id": updated.approval_id,
                    "status": updated.status.value,
                    "created_at": updated.created_at.isoformat(),
                    "payload": updated.model_dump_json(),
                },
            )
            if new_approval_ref is not None and updated.approval_id is not None:
                transaction.set(
                    new_approval_ref,
                    {
                        "approval_id": updated.approval_id,
                        "draft_id": updated.draft_id,
                    },
                )
            return True, updated, "ok"

        return self._run_transaction(_update)

    def delete_email_draft(self, draft_id: str) -> bool:
        draft_ref = self._doc("email_drafts", draft_id)
        owner_key = self._hash_doc_key(f"email_draft\x00{draft_id}")
        owner_ref = self._doc("resource_owners", owner_key)

        def _delete(transaction: Any) -> bool:
            draft_snap = _txn_get_snapshot(transaction, draft_ref)
            owner_snap = _txn_get_snapshot(transaction, owner_ref)
            if draft_snap is None or not draft_snap.exists:
                return False
            data = draft_snap.to_dict() or {}
            existing = EmailDraftRecord.model_validate_json(data["payload"])
            if existing.status != EmailDraftStatus.DRAFT:
                return False
            transaction.delete(draft_ref)
            if owner_snap is not None and owner_snap.exists:
                transaction.delete(owner_ref)
            return True

        return self._run_transaction(_delete)

    def clear_email_drafts(self) -> None:
        self._clear_collection("email_drafts")
        self._clear_collection("email_draft_approvals")
        owners_col = self._col("resource_owners")
        for snap in list(owners_col.stream()):
            data = snap.to_dict() or {}
            if data.get("resource_type") == "email_draft":
                owners_col.document(snap.id).delete()

    def close(self) -> None:
        return None


def create_state_store(cfg: Config) -> StateStore:
    """Instantiate the configured StateStore backend without side effects."""
    backend = cfg.state_store_backend.strip().lower()
    if backend == "sqlite":
        return SQLiteStateStore(db_path=cfg.sqlite_path)
    if backend == "firestore":
        return FirestoreStateStore(collection_prefix=cfg.firestore_collection_prefix)
    raise ValueError(
        f"Invalid state_store_backend={cfg.state_store_backend!r}; expected 'sqlite' or 'firestore'."
    )


default_state_store: StateStore = create_state_store(config)
