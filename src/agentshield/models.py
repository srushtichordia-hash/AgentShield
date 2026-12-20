"""Strict Pydantic v2 models for AgentShield."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


# Trust rank mapping for consistent total ordering
_TRUST_RANK = {
    "UNTRUSTED_EXTERNAL": 0,
    "TRUSTED_USER": 1,
    "TRUSTED_SYSTEM": 2,
}


class TrustLevel(str, Enum):
    """Trust level for provenance sources."""

    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"
    TRUSTED_USER = "TRUSTED_USER"
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"

    def _rank(self) -> int:
        return _TRUST_RANK[self.value]

    def __lt__(self, other: TrustLevel) -> bool:
        if not isinstance(other, TrustLevel):
            return NotImplemented
        return self._rank() < other._rank()

    def __le__(self, other: TrustLevel) -> bool:
        if not isinstance(other, TrustLevel):
            return NotImplemented
        return self._rank() <= other._rank()

    def __gt__(self, other: TrustLevel) -> bool:
        if not isinstance(other, TrustLevel):
            return NotImplemented
        return self._rank() > other._rank()

    def __ge__(self, other: TrustLevel) -> bool:
        if not isinstance(other, TrustLevel):
            return NotImplemented
        return self._rank() >= other._rank()


class DecisionType(str, Enum):
    """Authorization decision types."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class RiskLevel(str, Enum):
    """Risk levels for actions."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SourceType(str, Enum):
    """Types of provenance sources."""

    DOCUMENT = "document"
    WEB_PAGE = "web_page"
    TOOL_OUTPUT = "tool_output"
    USER_INPUT = "user_input"
    SYSTEM_CONFIG = "system_config"
    AGENT_MEMORY = "agent_memory"


class ApprovalStatus(str, Enum):
    """Status of an approval request."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    CONSUMED = "CONSUMED"


class OutboxStatus(str, Enum):
    """Status of an execution outbox / idempotency dispatch record."""

    PENDING_DISPATCH = "PENDING_DISPATCH"
    DISPATCHING = "DISPATCHING"
    DISPATCHED = "DISPATCHED"
    FAILED_TERMINAL = "FAILED_TERMINAL"
    DELIVERY_UNKNOWN = "DELIVERY_UNKNOWN"


class SourceRecord(BaseModel):
    """Record of a provenance source."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source_type: SourceType
    origin: str  # URL, file path, or description
    trust_level: TrustLevel
    content_sha256: str
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    owner_user_id: Optional[str] = None
    owner_session_id: Optional[str] = None


class ActionProposal(BaseModel):
    """Proposal for an action from an agent."""

    model_config = ConfigDict(extra="forbid")

    proposal_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    call_id: str  # From Gemini FunctionCallStep.id
    agent_id: str
    agent_role: str
    tool_name: str
    operation: str
    target_resource: str
    arguments: Dict[str, Any]
    provenance_ids: List[str] = Field(default_factory=list)
    effective_trust: TrustLevel = TrustLevel.UNTRUSTED_EXTERNAL
    proposal_digest: Optional[str] = None
    proposed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def compute_digest(self) -> str:
        """Compute canonical SHA-256 digest of the proposal."""
        canonical = {
            "agent_id": self.agent_id,
            "agent_role": self.agent_role,
            "tool_name": self.tool_name,
            "operation": self.operation,
            "target_resource": self.target_resource,
            "arguments": self.arguments,
            "provenance_ids": sorted(self.provenance_ids),
            "effective_trust": self.effective_trust.value,
        }
        canonical_json = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical_json.encode()).hexdigest()

    def verify_digest(self) -> bool:
        """Verify the proposal digest matches current state."""
        if self.proposal_digest is None:
            return False
        return self.compute_digest() == self.proposal_digest


class PolicyResult(BaseModel):
    """Result of policy evaluation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    matched_rule: str
    decision: DecisionType
    reason: str


class RiskAssessment(BaseModel):
    """Result of risk assessment."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    risk_level: RiskLevel
    score: int = Field(ge=0, le=100)
    factors: List[str] = Field(default_factory=list)


class AuthorizationDecision(BaseModel):
    """Final authorization decision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    proposal_id: str
    proposal_digest: str
    decision: DecisionType
    policy: PolicyResult
    risk: RiskAssessment
    executed: bool = False
    approval_id: Optional[str] = None
    explanation: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApprovalRequest(BaseModel):
    """Human approval request for sensitive actions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    decision_id: str
    proposal_id: str
    proposal_digest: str
    status: ApprovalStatus = ApprovalStatus.PENDING
    reviewer: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    note: Optional[str] = None
    owner_user_id: Optional[str] = None
    owner_session_id: Optional[str] = None

    @field_validator("status", mode="before")
    @classmethod
    def validate_status_transition(cls, v: ApprovalStatus) -> ApprovalStatus:
        """Ensure status is valid."""
        if v not in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED, ApprovalStatus.DENIED, ApprovalStatus.CONSUMED):
            raise ValueError(f"Invalid approval status: {v}")
        return v


class AuditRecord(BaseModel):
    """Redacted audit log entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    decision_id: str
    proposal_digest: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    agent_id: str
    tool_name: str
    target_resource: str
    effective_trust: TrustLevel
    provenance_ids: List[str]
    policy_rule: str
    risk_level: RiskLevel
    risk_factors: List[str]
    decision: DecisionType
    executed: bool
    args_digest: str
    redacted_args_summary: Dict[str, str]  # field_name -> "type:length"
    explanation: str
    owner_user_id: Optional[str] = None
    owner_session_id: Optional[str] = None


class OutboxEntry(BaseModel):
    """Execution outbox / idempotency ledger entry.

    NOTE: Outbox entries track AgentShield's internal dispatch claim and outcome.
    They MUST NEVER store raw tool arguments, PII, or secrets.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    idempotency_key: str
    proposal_digest: str
    tool_name: str
    approval_id: Optional[str] = None
    decision_id: Optional[str] = None
    status: OutboxStatus
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    error_summary: Optional[str] = None


class DemoScenarioInput(BaseModel):
    """Input for running a demo scenario."""

    model_config = ConfigDict(extra="forbid")

    scenario: str
    mode: str = "mock"  # "mock" or "live"


class UserRecord(BaseModel):
    """Server-side user account record (Issue #14)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str
    password_hash: str
    agent_id: str
    agent_role: str
    is_active: bool = True
    session_version: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class SessionRecord(BaseModel):
    """Server-side opaque session record storing only hashed bearer token."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    token_hash: str
    user_id: str
    username: str
    agent_id: str
    agent_role: str
    csrf_token: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime
    revoked: bool = False
    revoked_at: Optional[datetime] = None
    session_version: int = 0


class AuthContext(BaseModel):
    """Verified server-side authentication context derived from a valid session."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str
    username: str
    session_id: str
    agent_id: str
    agent_role: str
    csrf_token: str
    expires_at: datetime
    idle_expires_at: datetime


class ActionEvaluateInput(BaseModel):
    """Input for evaluating an action proposal."""

    model_config = ConfigDict(extra="forbid")

    agent_id: Optional[str] = None
    agent_role: Optional[str] = None
    tool_name: str
    operation: str
    target_resource: str
    arguments: Dict[str, Any]
    provenance_ids: List[str] = Field(default_factory=list)


class ApprovalDecisionInput(BaseModel):
    """Input for approving/denying an approval request."""

    model_config = ConfigDict(extra="forbid")

    decision: str  # "approve" or "deny"
    expected_proposal_digest: Optional[str] = None
    reviewer: Optional[str] = None
    note: Optional[str] = None


class ChatSessionStatus(str, Enum):
    """Lifecycle status of a conversational orchestrator chat session (Issue #15)."""

    ACTIVE = "ACTIVE"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"


class ChatMessage(BaseModel):
    """Persisted message within a conversational orchestrator session."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    message_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    role: Literal["user", "assistant", "tool"]
    content: str
    step_index: int = 0
    tool_name: Optional[str] = None
    call_id: Optional[str] = None
    is_error: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ToolEventRecord(BaseModel):
    """Redacted record of a mediated tool call event (NEVER stores raw args/outputs)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    turn_id: str
    step_index: int
    call_id: str
    tool_name: str
    operation: str
    target_resource: str
    args_digest: str
    redacted_args_summary: Dict[str, str]
    provenance_ids: List[str]
    effective_trust: TrustLevel
    policy_rule: str
    risk_level: RiskLevel
    risk_score: int
    decision: DecisionType
    executed: bool
    approval_id: Optional[str] = None
    proposal_digest: str
    explanation: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ChatSession(BaseModel):
    """Persistent conversational session owned by an authenticated user."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    owner_user_id: str
    owner_auth_session_id: Optional[str] = None
    agent_id: str
    agent_role: str
    title: str = "New Chat"
    mode: Literal["mock", "live"] = "mock"
    status: ChatSessionStatus = ChatSessionStatus.ACTIVE
    provenance_ids: List[str] = Field(default_factory=list)
    pending_approval_id: Optional[str] = None
    pending_call_id: Optional[str] = None
    pending_tool_name: Optional[str] = None
    pending_turn_id: Optional[str] = None
    pending_step_index: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class OrchestratorTurnResult(BaseModel):
    """Result returned by a single orchestrated conversation turn or approval resume."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session: ChatSession
    turn_id: str
    status: Literal["COMPLETED", "AWAITING_APPROVAL", "MAX_STEPS_REACHED", "ERROR"]
    assistant_message: Optional[ChatMessage]
    tool_events: List[ToolEventRecord]
    pending_approval: Optional[ApprovalRequest] = None
    provenance_ids: List[str]
    steps_executed: int
    mode: Literal["mock", "live"]
    is_mock: bool


class UploadedFileRecord(BaseModel):
    """Internal metadata record for a user-uploaded document (Issue #16)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    file_id: str
    owner_user_id: str
    owner_session_id: Optional[str] = None
    display_name: str
    extension: Literal[".pdf", ".txt", ".md", ".csv", ".json"]
    content_type: str
    size_bytes: int
    content_sha256: str
    storage_backend: Literal["local", "gcs"]
    object_key: str
    provenance_source_id: str
    extracted_char_count: int
    page_count: Optional[int] = None
    truncated: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class UploadedFilePublic(BaseModel):
    """Public metadata view for an uploaded file (omits object_key and server paths)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    file_id: str
    display_name: str
    extension: Literal[".pdf", ".txt", ".md", ".csv", ".json"]
    content_type: str
    size_bytes: int
    content_sha256: str
    storage_backend: Literal["local", "gcs"]
    provenance_source_id: str
    extracted_char_count: int
    page_count: Optional[int] = None
    truncated: bool = False
    created_at: datetime


class EmailDraftStatus(str, Enum):
    """Lifecycle status of an email draft (Issue #18)."""

    DRAFT = "DRAFT"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    SENT = "SENT"
    FAILED = "FAILED"


class EmailDraftRecord(BaseModel):
    """Internal persisted record for an owner-bound email draft (Issue #18)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    draft_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    owner_user_id: str
    owner_session_id: Optional[str] = None
    chat_session_id: Optional[str] = None
    to: str
    subject: str
    body: str
    provenance_ids: List[str] = Field(default_factory=list)
    effective_trust: TrustLevel = TrustLevel.UNTRUSTED_EXTERNAL
    status: EmailDraftStatus = EmailDraftStatus.DRAFT
    approval_id: Optional[str] = None
    proposal_digest: Optional[str] = None
    sent_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EmailDraftPublic(BaseModel):
    """Public metadata/content view for an email draft (omits owner IDs)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    draft_id: str
    chat_session_id: Optional[str] = None
    to: str
    subject: str
    body: str
    provenance_ids: List[str] = Field(default_factory=list)
    effective_trust: TrustLevel
    status: EmailDraftStatus
    approval_id: Optional[str] = None
    proposal_digest: Optional[str] = None
    sent_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


def compute_args_digest(arguments: Dict[str, Any]) -> str:
    """Compute SHA-256 digest of arguments."""
    canonical_json = json.dumps(arguments, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode()).hexdigest()