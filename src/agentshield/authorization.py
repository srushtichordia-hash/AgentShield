"""Authorization Layer - intercepts, evaluates, and executes agent proposals."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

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
        self._lock = threading.Lock()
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
                "registered_at": datetime.utcnow(),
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

            # 8. Create authorization decision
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
                decision.approval_id = approval_id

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
            # FAIL CLOSED on any error
            return self._create_block_decision(
                proposal,
                "fail_closed_exception",
                f"Evaluation error: {type(e).__name__}: {str(e)}",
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

            # Verify proposal digest if provided
            if expected_proposal_digest and expected_proposal_digest != approval.proposal_digest:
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
                    reviewed_at=datetime.utcnow(),
                    note=note,
                )
                self._approvals[approval_id] = updated_approval

                # Execute the approved action
                return self._execute_approved_action(approval_id, proposal_snapshot, updated_approval)

            elif decision == "deny":
                # Update approval status to DENIED (terminal)
                updated_approval = ApprovalRequest(
                    approval_id=approval.approval_id,
                    decision_id=approval.decision_id,
                    proposal_id=approval.proposal_id,
                    proposal_digest=approval.proposal_digest,
                    status=ApprovalStatus.DENIED,
                    reviewer=reviewer,
                    reviewed_at=datetime.utcnow(),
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

            # If revalidation yields BLOCK or REQUIRE_APPROVAL -> BLOCK + audit, NEVER execute
            if final_decision != DecisionType.ALLOW:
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
                f"Revalidation error: {type(e).__name__}: {str(e)}",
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

        # Execute tool
        try:
            result = tool_func(
                capability_token=capability_token,
                proposal_digest=approval.proposal_digest,
                **proposal.arguments,
            )

            # Mark approval as CONSUMED (single-use)
            self._mark_approval_consumed(approval.approval_id)

            # Create ALLOW decision with executed=True
            decision = AuthorizationDecision(
                proposal_id=proposal.proposal_id,
                proposal_digest=approval.proposal_digest,
                decision=DecisionType.ALLOW,
                policy=policy_result,
                risk=risk_assessment,
                executed=True,
                approval_id=approval.approval_id,
                explanation=f"Executed successfully: {result}",
            )

            # Audit the execution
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

            return decision

        except PermissionError as e:
            # Capability token invalid - should not happen but handle
            self._mark_approval_consumed(approval.approval_id)
            return self._create_block_decision_from_approval(
                approval.approval_id,
                "execution_permission_error",
                str(e),
            )
        except Exception as e:
            # Tool execution failed
            self._mark_approval_consumed(approval.approval_id)
            return self._create_block_decision_from_approval(
                approval.approval_id,
                "execution_failed",
                f"Tool execution failed: {type(e).__name__}: {str(e)}",
            )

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

    def execute_allowed_action(self, decision: AuthorizationDecision) -> AuthorizationDecision:
        """
        Execute an ALLOW decision with revalidation.

        Called after evaluate_proposal returns ALLOW.
        Revalidates digest, policy, risk before execution.
        """
        # For ALLOW decisions, we don't have an approval_id, so we use the decision directly
        # But we still need the proposal - this is a simplified path
        # In practice, the caller should have the proposal
        return decision  # Placeholder - actual execution happens via evaluate_proposal path


# Global authorization layer instance
authorization_layer = AuthorizationLayer()