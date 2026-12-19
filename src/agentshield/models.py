"""Strict Pydantic v2 models for AgentShield."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class TrustLevel(str, Enum):
    """Trust level for provenance sources."""

    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"
    TRUSTED_USER = "TRUSTED_USER"
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"

    def __ge__(self, other: TrustLevel) -> bool:
        """Compare trust levels (UNTRUSTED_EXTERNAL is lowest)."""
        order = {
            TrustLevel.UNTRUSTED_EXTERNAL: 0,
            TrustLevel.TRUSTED_USER: 1,
            TrustLevel.TRUSTED_SYSTEM: 2,
        }
        return order[self] >= order[other]

    def __gt__(self, other: TrustLevel) -> bool:
        order = {
            TrustLevel.UNTRUSTED_EXTERNAL: 0,
            TrustLevel.TRUSTED_USER: 1,
            TrustLevel.TRUSTED_SYSTEM: 2,
        }
        return order[self] > order[other]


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


class SourceRecord(BaseModel):
    """Record of a provenance source."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source_type: SourceType
    origin: str  # URL, file path, or description
    trust_level: TrustLevel
    content_sha256: str
    recorded_at: datetime = Field(default_factory=datetime.utcnow)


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
    proposed_at: datetime = Field(default_factory=datetime.utcnow)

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
    timestamp: datetime = Field(default_factory=datetime.utcnow)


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
    timestamp: datetime = Field(default_factory=datetime.utcnow)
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


class DemoScenarioInput(BaseModel):
    """Input for running a demo scenario."""

    model_config = ConfigDict(extra="forbid")

    scenario: str
    mode: str = "mock"  # "mock" or "live"


class ActionEvaluateInput(BaseModel):
    """Input for evaluating an action proposal."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str
    agent_role: str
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


def create_redacted_summary(arguments: Dict[str, Any]) -> Dict[str, str]:
    """Create a redacted summary of arguments (field names, types, lengths only)."""
    summary = {}
    for key, value in arguments.items():
        if value is None:
            summary[key] = "null"
        elif isinstance(value, str):
            summary[key] = f"str:{len(value)}"
        elif isinstance(value, int):
            summary[key] = "int"
        elif isinstance(value, float):
            summary[key] = "float"
        elif isinstance(value, bool):
            summary[key] = "bool"
        elif isinstance(value, list):
            summary[key] = f"list:{len(value)}"
        elif isinstance(value, dict):
            summary[key] = f"dict:{len(value)}"
        else:
            summary[key] = f"{type(value).__name__}"
    return summary


def compute_args_digest(arguments: Dict[str, Any]) -> str:
    """Compute SHA-256 digest of arguments."""
    canonical_json = json.dumps(arguments, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode()).hexdigest()