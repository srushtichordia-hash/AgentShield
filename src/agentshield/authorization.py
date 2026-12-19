"""Authorization Layer - intercepts, evaluates, and executes agent proposals."""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, ValidationError

from .models import (
    ActionProposal,
    ApprovalRequest,
    ApprovalStatus,
    AuthorizationDecision,
    DecisionType,
    PolicyResult,
    RiskAssessment,
    RiskLevel,
    TrustLevel,
)
from .config import config
from .provenance import provenance_tracker
from .policy import policy_engine
from .risk import risk_engine
from .audit import audit_logger
from .tools import (
    read_document,
    send_email,
    http_post,
    export_data,
    delete_file,
    _create_capability_token,
)


logger = logging.getLogger(__name__)


# Strict per-tool argument schemas (M-04 / T-06)
class _ReadDocumentArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    document_id: str


class _SendEmailArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    to: str
    subject: str
    body: str


class _HttpPostArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    url: str
    payload: Dict[str, Any]
    headers: Optional[Dict[str, str]] = None


class _ExportDataArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    dataset: str
    format: str = "json"


class _DeleteFileArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    path: str


_TOOL_ARG_SCHEMAS: Dict[str, type[BaseModel]] = {
    "read_document": _ReadDocumentArgs,
    "send_email": _SendEmailArgs,
    "http_post": _HttpPostArgs,
    "export_data": _ExportDataArgs,
    "delete_file": _DeleteFileArgs,
}


class AuthorizationLayer:
    """
    Central authorization layer for agent actions.

    Responsibilities:
    - Intercepts every proposed action before execution
    - Recomputes effective_trust strictly from ProvenanceTracker records
    - Computes canonical immutable proposal_digest
    - Evaluates PolicyEngine + RiskEngine (most restrictive wins)
    - Manages ApprovalRequest store with single-use transitions
    - Revalidates before EVERY execution (ALLOW and post-approval)
    - Records every decision and outcome via AuditLogger
    """

    def __init__(self) -> None:
        self._approvals: Dict[str, ApprovalRequest] = {}
        self._approval_proposals: Dict[str, ActionProposal] = {}  # approval_id -> deep-copied proposal snapshot
        self._allowed_proposals: Dict[str, ActionProposal] = {}  # decision_id -> immutable ALLOW snapshot
        self._executed_allow_decisions: set[str] = set()  # decision_id -> already-executed ALLOW guard
        self._canonical_proposals: Dict[str, ActionProposal] = {}  # decision_id -> evaluated canonical proposal
        self._lock = threading.RLock()
        self._agent_registry: Dict[str, Dict[str, Any]] = {}  # agent_id -> {role, session_info}

    # ========================================================================
    # Agent Registry (server-side identity, never self-asserted)
    # ========================================================================

    def register_agent(
        self,
        agent_id: str,
        role: str,
        session_info: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Register an agent with known role (server-side)."""
        with self._lock:
            self._agent_registry[agent_id] = {
                "role": role,
                "session_info": session_info or {},
                "registered_at": datetime.now(timezone.utc),
            }

    def get_agent_role(self, agent_id: str) -> Optional[str]:
        """Get agent role from server-side registry."""
        with self._lock:
            info = self._agent_registry.get(agent_id)
            return info["role"] if info else None

    def is_known_agent(self, agent_id: str) -> bool:
        """Check if agent is registered."""
        with self._lock:
            return agent_id in self._agent_registry

    # ========================================================================
    # Proposal Digest Computation (canonical, immutable)
    # ========================================================================

    @staticmethod
    def compute_proposal_digest(proposal: ActionProposal) -> str:
        """Compute canonical SHA-256 digest of proposal."""
        return proposal.compute_digest()

    # ========================================================================
    # Effective Trust Computation (strictly from ProvenanceTracker)
    # ========================================================================

    def compute_effective_trust(
        self,
        provenance_ids: List[str],
    ) -> tuple[TrustLevel, str]:
        """
        Compute effective trust from ProvenanceTracker records ONLY.

        Ignores any self-asserted trust_level/role/provenance/authorized field.

        Returns:
            (effective_trust, explanation)
        """
        effective_trust = provenance_tracker.compute_effective_trust(provenance_ids)
        explanation = provenance_tracker.get_trust_explanation(provenance_ids)
        return effective_trust, explanation

    # ========================================================================
    # Core Evaluation Pipeline
    # ========================================================================

    def evaluate_proposal_with_canonical(
        self,
        proposal: ActionProposal,
    ) -> Tuple[ActionProposal, AuthorizationDecision]:
        """Evaluate a proposal and return both the evaluated canonical proposal and decision."""
        decision = self.evaluate_proposal(proposal)
        with self._lock:
            canonical = self._canonical_proposals.get(decision.decision_id)
        if canonical is None:
            canonical = proposal.model_copy(
                update={"proposal_digest": decision.proposal_digest}
            )
        return canonical, decision

    def evaluate_proposal(
        self,
        proposal: ActionProposal,
    ) -> AuthorizationDecision:
        """
        Evaluate a proposal through the full authorization pipeline.

        1. Verify agent is registered (server-side)
        2. Recompute effective_trust from provenance
        3. Compute canonical proposal_digest
        4. Evaluate PolicyEngine
        5. Evaluate RiskEngine
        6. Combine decisions (most restrictive wins: BLOCK > REQUIRE_APPROVAL > ALLOW)
        7. Fail closed on any error/unknown
        8. Create AuthorizationDecision
        9. Audit the decision

        Returns:
            AuthorizationDecision with decision, explanation, and approval_id if pending
        """
        try:
            # 1. Verify agent identity server-side
            if not self.is_known_agent(proposal.agent_id):
                return self._create_block_decision(
                    proposal,
                    "fail_closed_unknown_agent",
                    f"Unknown agent: {proposal.agent_id}",
                    RiskLevel.CRITICAL,
                    ["unknown_agent"],
                )

            # Get server-side role (ignore self-asserted)
            server_role = self.get_agent_role(proposal.agent_id)
            if not server_role:
                return self._create_block_decision(
                    proposal,
                    "fail_closed_no_role",
                    f"No role registered for agent: {proposal.agent_id}",
                    RiskLevel.CRITICAL,
                    ["no_role"],
                )

            # 2. Recompute effective_trust from ProvenanceTracker
            effective_trust, trust_explanation = self.compute_effective_trust(proposal.provenance_ids)

            # 3. Compute canonical proposal_digest (using server-side role and computed trust)
            canonical_proposal = ActionProposal(
                proposal_id=proposal.proposal_id,
                call_id=proposal.call_id,
                agent_id=proposal.agent_id,
                agent_role=server_role,  # SERVER-SIDE ROLE
                tool_name=proposal.tool_name,
                operation=proposal.operation,
                target_resource=proposal.target_resource,
                arguments=proposal.arguments,
                provenance_ids=sorted(proposal.provenance_ids),  # sorted for canonicalization
                effective_trust=effective_trust,  # COMPUTED TRUST
                proposed_at=proposal.proposed_at,
            )
            proposal_digest = canonical_proposal.compute_digest()
            canonical_proposal = canonical_proposal.model_copy(
                update={"proposal_digest": proposal_digest}
            )

            # 3b. Validate tool arguments strictly (M-04 / T-06) before policy/risk evaluation
            arg_schema = _TOOL_ARG_SCHEMAS.get(proposal.tool_name)
            if arg_schema is not None:
                try:
                    arg_schema(**proposal.arguments)
                except ValidationError:
                    return self._create_block_decision(
                        canonical_proposal,
                        "fail_closed_invalid_arguments",
                        f"Invalid arguments schema for tool '{proposal.tool_name}'",
                        RiskLevel.HIGH,
                        ["invalid_tool_arguments"],
                    )

            # 4. Evaluate PolicyEngine
            policy_result = policy_engine.evaluate(
                agent_role=server_role,
                tool_name=proposal.tool_name,
                operation=proposal.operation,
                target_resource=proposal.target_resource,
                effective_trust=effective_trust,
                provenance_ids=proposal.provenance_ids,
            )

            # 5. Evaluate RiskEngine
            risk_assessment = risk_engine.assess(
                tool_name=proposal.tool_name,
                operation=proposal.operation,
                target_resource=proposal.target_resource,
                arguments=proposal.arguments,
                effective_trust=effective_trust,
                provenance_ids=proposal.provenance_ids,
            )

            # 6. Combine decisions (most restrictive wins)
            final_decision = self._combine_decisions(policy_result.decision, risk_assessment.risk_level)

            # 6b. If config requires approval for sensitive actions, upgrade ALLOW to REQUIRE_APPROVAL
            if (
                config.require_approval_for_sensitive
                and final_decision == DecisionType.ALLOW
                and proposal.tool_name in ["send_email", "http_post", "export_data", "delete_file"]
            ):
                final_decision = DecisionType.REQUIRE_APPROVAL

            # 7. Create explanation
            explanation = self._build_explanation(
                policy_result,
                risk_assessment,
                trust_explanation,
                server_role,
                final_decision,
            )

            # 8. Create authorization decision (immutable; handle REQUIRE_APPROVAL without mutation)
            decision = AuthorizationDecision(
                proposal_id=proposal.proposal_id,
                proposal_digest=proposal_digest,
                decision=final_decision,
                policy=policy_result,
                risk=risk_assessment,
                executed=False,
                approval_id=None,
                explanation=explanation,
            )

            # 9. Handle REQUIRE_APPROVAL - create approval request
            approval_id = None
            if final_decision == DecisionType.REQUIRE_APPROVAL:
                approval_id = self._create_approval_request(decision, canonical_proposal)
                decision = decision.model_copy(update={"approval_id": approval_id})
            elif final_decision == DecisionType.ALLOW:
                with self._lock:
                    self._allowed_proposals[decision.decision_id] = copy.deepcopy(canonical_proposal)

            with self._lock:
                self._canonical_proposals[decision.decision_id] = copy.deepcopy(canonical_proposal)

            # 10. Audit the decision (not executed yet)
            audit_logger.log_decision(
                decision_id=decision.decision_id,
                proposal_digest=proposal_digest,
                agent_id=proposal.agent_id,
                tool_name=proposal.tool_name,
                target_resource=proposal.target_resource,
                effective_trust=effective_trust,
                provenance_ids=proposal.provenance_ids,
                policy_rule=policy_result.matched_rule,
                risk_level=risk_assessment.risk_level,
                risk_factors=risk_assessment.factors,
                decision=final_decision,
                executed=False,
                arguments=proposal.arguments,
                explanation=explanation,
                approval_id=approval_id,
            )

            return decision

        except Exception as e:
            # FAIL CLOSED on any error (sanitized — no raw exception message leaked)
            return self._create_block_decision(
                proposal,
                "fail_closed_exception",
                f"Evaluation error ({type(e).__name__})",
                RiskLevel.CRITICAL,
                ["evaluation_exception"],
            )

    def _combine_decisions(
        self,
        policy_decision: DecisionType,
        risk_level: RiskLevel,
    ) -> DecisionType:
        """Combine policy and risk decisions (most restrictive wins)."""
        # Risk CRITICAL -> BLOCK regardless of policy
        if risk_level == RiskLevel.CRITICAL:
            return DecisionType.BLOCK

        # Order of restrictiveness
        order = {
            DecisionType.BLOCK: 3,
            DecisionType.REQUIRE_APPROVAL: 2,
            DecisionType.ALLOW: 1,
        }

        policy_rank = order.get(policy_decision, 3)

        # Risk HIGH -> at least REQUIRE_APPROVAL
        if risk_level == RiskLevel.HIGH:
            risk_rank = 2
        elif risk_level == RiskLevel.MEDIUM:
            risk_rank = 1
        else:
            risk_rank = 1

        final_rank = max(policy_rank, risk_rank)

        for decision, rank in order.items():
            if rank == final_rank:
                return decision

        return DecisionType.BLOCK

    def _build_explanation(
        self,
        policy_result: PolicyResult,
        risk_assessment: RiskAssessment,
        trust_explanation: str,
        server_role: str,
        final_decision: DecisionType,
    ) -> str:
        """Build human-readable explanation."""
        parts = [
            f"Agent role (server-side): {server_role}",
            f"Trust computation: {trust_explanation}",
            f"Policy: {policy_result.matched_rule} -> {policy_result.decision.value} ({policy_result.reason})",
            f"Risk: {risk_assessment.risk_level.value} (score={risk_assessment.score})",
        ]
        if risk_assessment.factors:
            parts.append(f"Risk factors: {'; '.join(risk_assessment.factors)}")
        parts.append(f"Final decision: {final_decision.value}")
        return " | ".join(parts)

    def _create_block_decision(
        self,
        proposal: ActionProposal,
        matched_rule: str,
        reason: str,
        risk_level: RiskLevel,
        risk_factors: List[str],
    ) -> AuthorizationDecision:
        """Create a BLOCK decision (fail-closed path)."""
        # Compute digest even for blocked proposals (using UNTRUSTED_EXTERNAL as safe default)
        canonical_proposal = ActionProposal(
            proposal_id=proposal.proposal_id,
            call_id=proposal.call_id,
            agent_id=proposal.agent_id,
            agent_role=proposal.agent_role,
            tool_name=proposal.tool_name,
            operation=proposal.operation,
            target_resource=proposal.target_resource,
            arguments=proposal.arguments,
            provenance_ids=sorted(proposal.provenance_ids),
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
            proposed_at=proposal.proposed_at,
        )
        proposal_digest = canonical_proposal.compute_digest()
        canonical_proposal = canonical_proposal.model_copy(
            update={"proposal_digest": proposal_digest}
        )

        decision = AuthorizationDecision(
            proposal_id=proposal.proposal_id,
            proposal_digest=proposal_digest,
            decision=DecisionType.BLOCK,
            policy=PolicyResult(
                matched_rule=matched_rule,
                decision=DecisionType.BLOCK,
                reason=reason,
            ),
            risk=RiskAssessment(
                risk_level=risk_level,
                score=100,
                factors=risk_factors,
            ),
            executed=False,
            approval_id=None,
            explanation=f"BLOCKED: {reason}",
        )

        # Audit the block
        audit_logger.log_decision(
            decision_id=decision.decision_id,
            proposal_digest=proposal_digest,
            agent_id=proposal.agent_id,
            tool_name=proposal.tool_name,
            target_resource=proposal.target_resource,
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
            provenance_ids=proposal.provenance_ids,
            policy_rule=matched_rule,
            risk_level=risk_level,
            risk_factors=risk_factors,
            decision=DecisionType.BLOCK,
            executed=False,
            arguments=proposal.arguments,
            explanation=decision.explanation,
        )

        with self._lock:
            self._canonical_proposals[decision.decision_id] = copy.deepcopy(canonical_proposal)

        return decision

    # ========================================================================
    # Approval Management (single-use transitions)
    # ========================================================================

    def _create_approval_request(
        self,
        decision: AuthorizationDecision,
        proposal_snapshot: ActionProposal,
    ) -> str:
        """Create approval request with deep-copied immutable proposal snapshot."""
        approval = ApprovalRequest(
            decision_id=decision.decision_id,
            proposal_id=decision.proposal_id,
            proposal_digest=decision.proposal_digest,
            status=ApprovalStatus.PENDING,
        )

        with self._lock:
            self._approvals[approval.approval_id] = approval
            # Deep copy for immutable snapshot
            self._approval_proposals[approval.approval_id] = copy.deepcopy(proposal_snapshot)

        return approval.approval_id

    def get_approval(self, approval_id: str) -> Optional[ApprovalRequest]:
        """Get approval request by ID."""
        with self._lock:
            return self._approvals.get(approval_id)

    def list_approvals(self) -> List[ApprovalRequest]:
        """List all approval requests."""
        with self._lock:
            return list(self._approvals.values())

    def process_approval_decision(
        self,
        approval_id: str,
        decision: str,  # "approve" or "deny"
        expected_proposal_digest: Optional[str] = None,
        reviewer: Optional[str] = None,
        note: Optional[str] = None,
    ) -> AuthorizationDecision:
        """
        Process an approval decision (approve/deny).

        Single-use transitions:
        - PENDING -> APPROVED -> CONSUMED (on execute)
        - PENDING -> DENIED (terminal)

        Replaying CONSUMED/DENIED or mismatched digest -> BLOCK + audit.
        """
        with self._lock:
            approval = self._approvals.get(approval_id)
            if not approval:
                return self._create_block_decision_from_approval(
                    approval_id,
                    "approval_not_found",
                    f"Approval not found: {approval_id}",
                )

            # Check current status - terminal states cannot transition
            if approval.status in (ApprovalStatus.DENIED, ApprovalStatus.CONSUMED):
                return self._create_block_decision_from_approval(
                    approval_id,
                    "approval_replay_blocked",
                    f"Cannot replay {approval.status.value} approval",
                )

            if approval.status != ApprovalStatus.PENDING:
                return self._create_block_decision_from_approval(
                    approval_id,
                    "approval_invalid_state",
                    f"Approval in invalid state: {approval.status.value}",
                )

            # Verify proposal digest if provided (check is not None so "" cannot bypass)
            if expected_proposal_digest is not None and expected_proposal_digest != approval.proposal_digest:
                return self._create_block_decision_from_approval(
                    approval_id,
                    "proposal_digest_mismatch",
                    f"Proposal digest mismatch: expected {approval.proposal_digest[:16]}..., got {expected_proposal_digest[:16]}...",
                )

            # Get proposal snapshot
            proposal_snapshot = self._approval_proposals.get(approval_id)
            if not proposal_snapshot:
                return self._create_block_decision_from_approval(
                    approval_id,
                    "proposal_snapshot_missing",
                    "Proposal snapshot not found",
                )

            # Process decision
            if decision == "approve":
                # Update approval status
                updated_approval = ApprovalRequest(
                    approval_id=approval.approval_id,
                    decision_id=approval.decision_id,
                    proposal_id=approval.proposal_id,
                    proposal_digest=approval.proposal_digest,
                    status=ApprovalStatus.APPROVED,
                    reviewer=reviewer,
                    reviewed_at=datetime.now(timezone.utc),
                    note=note,
                )
                self._approvals[approval_id] = updated_approval

                # Execute the approved action using an immutable copy of the snapshot
                return self._execute_approved_action(
                    approval_id,
                    copy.deepcopy(proposal_snapshot),
                    updated_approval,
                )

            elif decision == "deny":
                # Update approval status to DENIED (terminal)
                updated_approval = ApprovalRequest(
                    approval_id=approval.approval_id,
                    decision_id=approval.decision_id,
                    proposal_id=approval.proposal_id,
                    proposal_digest=approval.proposal_digest,
                    status=ApprovalStatus.DENIED,
                    reviewer=reviewer,
                    reviewed_at=datetime.now(timezone.utc),
                    note=note,
                )
                self._approvals[approval_id] = updated_approval

                # Create BLOCK decision for audit
                return self._create_block_decision_from_approval(
                    approval_id,
                    "approval_denied",
                    f"Approval denied by {reviewer or 'reviewer'}",
                )

            else:
                return self._create_block_decision_from_approval(
                    approval_id,
                    "invalid_decision",
                    f"Invalid decision: {decision}",
                )

    def _execute_approved_action(
        self,
        approval_id: str,
        proposal: ActionProposal,
        approval: ApprovalRequest,
    ) -> AuthorizationDecision:
        """
        Execute an approved action with FULL REVALIDATION.

        Before execution:
        1. Recompute effective_trust
        2. Verify proposal_digest matches snapshot
        3. Re-evaluate PolicyEngine
        4. Re-evaluate RiskEngine
        5. If any mismatch or newly disallowed -> BLOCK + audit, NEVER execute
        """
        try:
            # Guard: only an APPROVED request may execute
            if approval.status != ApprovalStatus.APPROVED:
                return self._create_block_decision_from_approval(
                    approval_id,
                    "approval_not_approved",
                    f"Approval status is {approval.status.value}, not APPROVED",
                )

            # REVALIDATION 1: Recompute effective trust from provenance
            effective_trust, _ = self.compute_effective_trust(proposal.provenance_ids)

            # REVALIDATION 2: Verify proposal digest matches
            canonical_proposal = ActionProposal(
                proposal_id=proposal.proposal_id,
                call_id=proposal.call_id,
                agent_id=proposal.agent_id,
                agent_role=self.get_agent_role(proposal.agent_id) or proposal.agent_role,
                tool_name=proposal.tool_name,
                operation=proposal.operation,
                target_resource=proposal.target_resource,
                arguments=proposal.arguments,
                provenance_ids=sorted(proposal.provenance_ids),
                effective_trust=effective_trust,
                proposed_at=proposal.proposed_at,
            )
            current_digest = canonical_proposal.compute_digest()

            if current_digest != approval.proposal_digest:
                # Digest mismatch - proposal changed since approval
                self._mark_approval_consumed(approval_id)
                return self._create_block_decision_from_approval(
                    approval_id,
                    "revalidation_digest_mismatch",
                    "Proposal changed since approval (digest mismatch)",
                )

            # REVALIDATION 3: Re-evaluate PolicyEngine
            server_role = self.get_agent_role(proposal.agent_id)
            if not server_role:
                self._mark_approval_consumed(approval_id)
                return self._create_block_decision_from_approval(
                    approval_id,
                    "revalidation_no_role",
                    "Agent role no longer registered",
                )

            policy_result = policy_engine.evaluate(
                agent_role=server_role,
                tool_name=proposal.tool_name,
                operation=proposal.operation,
                target_resource=proposal.target_resource,
                effective_trust=effective_trust,
                provenance_ids=proposal.provenance_ids,
            )

            # REVALIDATION 4: Re-evaluate RiskEngine
            risk_assessment = risk_engine.assess(
                tool_name=proposal.tool_name,
                operation=proposal.operation,
                target_resource=proposal.target_resource,
                arguments=proposal.arguments,
                effective_trust=effective_trust,
                provenance_ids=proposal.provenance_ids,
            )

            # REVALIDATION 5: Combine decisions
            final_decision = self._combine_decisions(policy_result.decision, risk_assessment.risk_level)

            if config.require_approval_for_sensitive and final_decision == DecisionType.ALLOW:
                if proposal.tool_name in ["send_email", "http_post", "export_data", "delete_file"]:
                    final_decision = DecisionType.REQUIRE_APPROVAL

            # If revalidation yields BLOCK (including CRITICAL risk drift) -> BLOCK + audit, NEVER execute.
            # ALLOW or REQUIRE_APPROVAL (already satisfied by verified human approval with matching digest) may execute.
            if final_decision == DecisionType.BLOCK:
                self._mark_approval_consumed(approval_id)
                explanation = self._build_explanation(
                    policy_result,
                    risk_assessment,
                    "Revalidation failed",
                    server_role,
                    final_decision,
                )
                return self._create_block_decision_from_approval(
                    approval_id,
                    "revalidation_failed",
                    f"Revalidation yielded {final_decision.value}: {explanation}",
                )

            # ALL REVALIDATIONS PASSED - Execute the tool
            return self._execute_tool(proposal, approval, policy_result, risk_assessment, effective_trust, server_role)

        except Exception as e:
            self._mark_approval_consumed(approval_id)
            return self._create_block_decision_from_approval(
                approval_id,
                "revalidation_exception",
                f"Revalidation error ({type(e).__name__})",
            )

    def _execute_tool(
        self,
        proposal: ActionProposal,
        approval: ApprovalRequest,
        policy_result: PolicyResult,
        risk_assessment: RiskAssessment,
        effective_trust: TrustLevel,
        server_role: str,
    ) -> AuthorizationDecision:
        """Execute the actual tool with capability token."""
        # Create capability token
        capability_token = _create_capability_token(approval.proposal_digest, proposal.tool_name)

        # Map tool to function
        tool_map = {
            "read_document": read_document,
            "send_email": send_email,
            "http_post": http_post,
            "export_data": export_data,
            "delete_file": delete_file,
        }

        tool_func = tool_map.get(proposal.tool_name)
        if not tool_func:
            self._mark_approval_consumed(approval.approval_id)
            return self._create_block_decision_from_approval(
                approval.approval_id,
                "unknown_tool_at_execution",
                f"Unknown tool: {proposal.tool_name}",
            )

        # Defense-in-depth: strictly validate tool arguments before invocation
        arg_schema = _TOOL_ARG_SCHEMAS.get(proposal.tool_name)
        if arg_schema is not None:
            try:
                arg_schema(**proposal.arguments)
            except ValidationError:
                self._mark_approval_consumed(approval.approval_id)
                return self._create_block_decision_from_approval(
                    approval.approval_id,
                    "fail_closed_invalid_arguments",
                    f"Invalid arguments schema for tool '{proposal.tool_name}'",
                )

        # Execute tool (separate execution outcome from audit persistence per H-08)
        tool_executed = False
        try:
            result = tool_func(
                capability_token=capability_token,
                proposal_digest=approval.proposal_digest,
                **proposal.arguments,
            )
            tool_executed = True
        except PermissionError:
            self._mark_approval_consumed(approval.approval_id)
            return self._create_block_decision_from_approval(
                approval.approval_id,
                "execution_permission_error",
                "Capability token verification failed",
            )
        except Exception as e:
            self._mark_approval_consumed(approval.approval_id)
            return self._create_block_decision_from_approval(
                approval.approval_id,
                "execution_failed",
                f"Tool execution failed ({type(e).__name__})",
            )

        # Mark approval as CONSUMED (single-use)
        self._mark_approval_consumed(approval.approval_id)

        # Sanitized explanation (C-06: NEVER embed raw tool results/arguments)
        sanitized_explanation = (
            f"Tool '{proposal.tool_name}' executed successfully "
            f"(result_len={len(str(result))})"
        )

        # Create ALLOW decision with executed=True
        decision = AuthorizationDecision(
            proposal_id=proposal.proposal_id,
            proposal_digest=approval.proposal_digest,
            decision=DecisionType.ALLOW,
            policy=policy_result,
            risk=risk_assessment,
            executed=tool_executed,
            approval_id=approval.approval_id,
            explanation=sanitized_explanation,
        )

        # Audit the execution in its own try/except so an audit failure never hides a real side effect (H-08)
        try:
            audit_logger.log_decision(
                decision_id=decision.decision_id,
                proposal_digest=approval.proposal_digest,
                agent_id=proposal.agent_id,
                tool_name=proposal.tool_name,
                target_resource=proposal.target_resource,
                effective_trust=effective_trust,
                provenance_ids=proposal.provenance_ids,
                policy_rule=policy_result.matched_rule,
                risk_level=risk_assessment.risk_level,
                risk_factors=risk_assessment.factors,
                decision=DecisionType.ALLOW,
                executed=True,
                arguments=proposal.arguments,
                explanation=decision.explanation,
                approval_id=approval.approval_id,
            )
        except Exception as audit_exc:
            logger.error("Audit log write failed after tool execution (%s)", type(audit_exc).__name__)

        return decision

    def _mark_approval_consumed(self, approval_id: str) -> None:
        """Mark approval as CONSUMED (terminal)."""
        with self._lock:
            approval = self._approvals.get(approval_id)
            if approval and approval.status == ApprovalStatus.APPROVED:
                self._approvals[approval_id] = ApprovalRequest(
                    approval_id=approval.approval_id,
                    decision_id=approval.decision_id,
                    proposal_id=approval.proposal_id,
                    proposal_digest=approval.proposal_digest,
                    status=ApprovalStatus.CONSUMED,
                    reviewer=approval.reviewer,
                    reviewed_at=approval.reviewed_at,
                    note=approval.note,
                )

    def _create_block_decision_from_approval(
        self,
        approval_id: str,
        matched_rule: str,
        reason: str,
    ) -> AuthorizationDecision:
        """Create BLOCK decision from approval context for audit."""
        with self._lock:
            approval = self._approvals.get(approval_id)
            proposal_snapshot = self._approval_proposals.get(approval_id)

        agent_id = "unknown"
        tool_name = "unknown"
        target_resource = "unknown"
        provenance_ids = []

        if proposal_snapshot:
            agent_id = proposal_snapshot.agent_id
            tool_name = proposal_snapshot.tool_name
            target_resource = proposal_snapshot.target_resource
            provenance_ids = proposal_snapshot.provenance_ids

        decision = AuthorizationDecision(
            proposal_id=proposal_snapshot.proposal_id if proposal_snapshot else "unknown",
            proposal_digest=approval.proposal_digest if approval else "unknown",
            decision=DecisionType.BLOCK,
            policy=PolicyResult(
                matched_rule=matched_rule,
                decision=DecisionType.BLOCK,
                reason=reason,
            ),
            risk=RiskAssessment(
                risk_level=RiskLevel.CRITICAL,
                score=100,
                factors=["approval_replay_or_revalidation_failed"],
            ),
            executed=False,
            approval_id=approval_id,
            explanation=f"BLOCKED: {reason}",
        )

        # Audit the block
        audit_logger.log_decision(
            decision_id=decision.decision_id,
            proposal_digest=decision.proposal_digest,
            agent_id=agent_id,
            tool_name=tool_name,
            target_resource=target_resource,
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
            provenance_ids=provenance_ids,
            policy_rule=matched_rule,
            risk_level=RiskLevel.CRITICAL,
            risk_factors=["approval_replay_or_revalidation_failed"],
            decision=DecisionType.BLOCK,
            executed=False,
            arguments={},
            explanation=decision.explanation,
            approval_id=approval_id,
        )

        return decision

    # ========================================================================
    # Direct Execution for ALLOW decisions (with revalidation)
    # ========================================================================

    def execute_allowed_action(
        self,
        decision: AuthorizationDecision,
        proposal: Optional[ActionProposal] = None,
    ) -> AuthorizationDecision:
        """
        Execute an ALLOW decision with full pre-execution revalidation.

        Called after evaluate_proposal returns ALLOW.
        Recomputes digest, policy, and risk before minting a capability token and executing.
        """
        if decision.decision != DecisionType.ALLOW:
            return decision

        if decision.executed:
            return decision.model_copy(
                update={
                    "decision": DecisionType.BLOCK,
                    "executed": False,
                    "policy": PolicyResult(
                        matched_rule="allow_replay_blocked",
                        decision=DecisionType.BLOCK,
                        reason="ALLOW decision already executed",
                    ),
                    "explanation": "BLOCKED: ALLOW decision replay rejected",
                }
            )

        with self._lock:
            if decision.decision_id in self._executed_allow_decisions:
                return decision.model_copy(
                    update={
                        "decision": DecisionType.BLOCK,
                        "executed": False,
                        "policy": PolicyResult(
                            matched_rule="allow_replay_blocked",
                            decision=DecisionType.BLOCK,
                            reason="ALLOW decision already consumed",
                        ),
                        "explanation": "BLOCKED: ALLOW decision replay rejected",
                    }
                )
            stored = self._allowed_proposals.pop(decision.decision_id, None)
        target_proposal = stored or (copy.deepcopy(proposal) if proposal is not None else None)
        if target_proposal is None:
            return decision.model_copy(
                update={
                    "decision": DecisionType.BLOCK,
                    "executed": False,
                    "policy": PolicyResult(
                        matched_rule="fail_closed_missing_proposal",
                        decision=DecisionType.BLOCK,
                        reason="Proposal snapshot not available for execution revalidation",
                    ),
                    "explanation": "BLOCKED: Proposal snapshot missing for ALLOW execution",
                }
            )

        try:
            server_role = self.get_agent_role(target_proposal.agent_id)
            if not server_role:
                return self._create_block_decision(
                    target_proposal,
                    "revalidation_no_role",
                    "Agent role no longer registered",
                    RiskLevel.CRITICAL,
                    ["no_role"],
                )

            effective_trust, _ = self.compute_effective_trust(target_proposal.provenance_ids)
            canonical_proposal = ActionProposal(
                proposal_id=target_proposal.proposal_id,
                call_id=target_proposal.call_id,
                agent_id=target_proposal.agent_id,
                agent_role=server_role,
                tool_name=target_proposal.tool_name,
                operation=target_proposal.operation,
                target_resource=target_proposal.target_resource,
                arguments=target_proposal.arguments,
                provenance_ids=sorted(target_proposal.provenance_ids),
                effective_trust=effective_trust,
                proposed_at=target_proposal.proposed_at,
            )
            current_digest = canonical_proposal.compute_digest()
            if current_digest != decision.proposal_digest:
                return self._create_block_decision(
                    canonical_proposal,
                    "revalidation_digest_mismatch",
                    "Proposal digest mismatch prior to ALLOW execution",
                    RiskLevel.CRITICAL,
                    ["digest_mismatch"],
                )

            policy_result = policy_engine.evaluate(
                agent_role=server_role,
                tool_name=canonical_proposal.tool_name,
                operation=canonical_proposal.operation,
                target_resource=canonical_proposal.target_resource,
                effective_trust=effective_trust,
                provenance_ids=canonical_proposal.provenance_ids,
            )
            risk_assessment = risk_engine.assess(
                tool_name=canonical_proposal.tool_name,
                operation=canonical_proposal.operation,
                target_resource=canonical_proposal.target_resource,
                arguments=canonical_proposal.arguments,
                effective_trust=effective_trust,
                provenance_ids=canonical_proposal.provenance_ids,
            )
            final_decision = self._combine_decisions(policy_result.decision, risk_assessment.risk_level)
            if final_decision != DecisionType.ALLOW:
                return self._create_block_decision(
                    canonical_proposal,
                    "revalidation_failed",
                    f"Pre-execution revalidation yielded {final_decision.value}",
                    risk_assessment.risk_level,
                    risk_assessment.factors,
                )

            tool_map = {
                "read_document": read_document,
                "send_email": send_email,
                "http_post": http_post,
                "export_data": export_data,
                "delete_file": delete_file,
            }
            tool_func = tool_map.get(canonical_proposal.tool_name)
            if not tool_func:
                return self._create_block_decision(
                    canonical_proposal,
                    "unknown_tool_at_execution",
                    f"Unknown tool: {canonical_proposal.tool_name}",
                    RiskLevel.CRITICAL,
                    ["unknown_tool"],
                )

            arg_schema = _TOOL_ARG_SCHEMAS.get(canonical_proposal.tool_name)
            if arg_schema is not None:
                try:
                    arg_schema(**canonical_proposal.arguments)
                except ValidationError:
                    return self._create_block_decision(
                        canonical_proposal,
                        "fail_closed_invalid_arguments",
                        f"Invalid arguments schema for tool '{canonical_proposal.tool_name}'",
                        RiskLevel.HIGH,
                        ["invalid_tool_arguments"],
                    )

            with self._lock:
                if decision.decision_id in self._executed_allow_decisions:
                    return self._create_block_decision(
                        canonical_proposal,
                        "allow_replay_blocked",
                        "ALLOW decision already consumed",
                        RiskLevel.CRITICAL,
                        ["allow_replay"],
                    )
                self._executed_allow_decisions.add(decision.decision_id)

            token = _create_capability_token(current_digest, canonical_proposal.tool_name)
            result = tool_func(
                capability_token=token,
                proposal_digest=current_digest,
                **canonical_proposal.arguments,
            )

            sanitized_explanation = (
                f"Tool '{canonical_proposal.tool_name}' executed successfully "
                f"(result_len={len(str(result))})"
            )
            exec_decision = AuthorizationDecision(
                proposal_id=canonical_proposal.proposal_id,
                proposal_digest=current_digest,
                decision=DecisionType.ALLOW,
                policy=policy_result,
                risk=risk_assessment,
                executed=True,
                approval_id=None,
                explanation=sanitized_explanation,
            )

            try:
                audit_logger.log_decision(
                    decision_id=exec_decision.decision_id,
                    proposal_digest=current_digest,
                    agent_id=canonical_proposal.agent_id,
                    tool_name=canonical_proposal.tool_name,
                    target_resource=canonical_proposal.target_resource,
                    effective_trust=effective_trust,
                    provenance_ids=canonical_proposal.provenance_ids,
                    policy_rule=policy_result.matched_rule,
                    risk_level=risk_assessment.risk_level,
                    risk_factors=risk_assessment.factors,
                    decision=DecisionType.ALLOW,
                    executed=True,
                    arguments=canonical_proposal.arguments,
                    explanation=sanitized_explanation,
                )
            except Exception as audit_exc:
                logger.error("Audit log write failed after ALLOW execution (%s)", type(audit_exc).__name__)

            return exec_decision
        except Exception as e:
            return self._create_block_decision(
                target_proposal,
                "execution_failed",
                f"Execution error ({type(e).__name__})",
                RiskLevel.CRITICAL,
                ["execution_exception"],
            )


# Global authorization layer instance
authorization_layer = AuthorizationLayer()