"""Authorization Layer - intercepts, evaluates, and executes agent proposals."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import logging
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, ValidationError

from .models import (
    ActionProposal,
    ApprovalRequest,
    ApprovalStatus,
    AuthorizationDecision,
    DecisionType,
    EmailDraftStatus,
    OutboxStatus,
    PolicyResult,
    RiskAssessment,
    RiskLevel,
    TrustLevel,
)
from . import config as config_module
from .config import config
from .email_tool import (
    EmailDeliveryError,
    EmailValidationError,
    check_recipient_allowlist,
    is_allowlisted_recipient,
    validate_email_address,
    validate_email_fields,
)
from .provenance import provenance_tracker
from .policy import policy_engine
from .risk import risk_engine
from .audit import audit_logger
from .storage import SQLiteStateStore, StateStore, StoreMapView, default_state_store
from .tools import (
    read_document,
    list_uploaded_files,
    read_uploaded_file,
    fetch_webpage,
    draft_email,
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


class _ListUploadedFilesArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _ReadUploadedFileArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    file_id: str


class _FetchWebpageArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    url: str


class _DraftEmailArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    to: str
    subject: str
    body: str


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
    "list_uploaded_files": _ListUploadedFilesArgs,
    "read_uploaded_file": _ReadUploadedFileArgs,
    "fetch_webpage": _FetchWebpageArgs,
    "draft_email": _DraftEmailArgs,
    "send_email": _SendEmailArgs,
    "http_post": _HttpPostArgs,
    "export_data": _ExportDataArgs,
    "delete_file": _DeleteFileArgs,
}

_TOOL_FUNCS: Dict[str, Any] = {
    "read_document": read_document,
    "list_uploaded_files": list_uploaded_files,
    "read_uploaded_file": read_uploaded_file,
    "fetch_webpage": fetch_webpage,
    "draft_email": draft_email,
    "send_email": send_email,
    "http_post": http_post,
    "export_data": export_data,
    "delete_file": delete_file,
}

_OWNER_SCOPED_TOOLS = frozenset({"list_uploaded_files", "read_uploaded_file", "draft_email"})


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

    Persistence Confidentiality Boundary:
    - `audit_records` & `execution_outbox`: strictly redacted (never raw
      arguments, PII, or secrets; only digests, lengths/types, and allowlisted
      error codes).
    - `BLOCK` decisions (policy/risk blocks and all fail-closed paths): zero raw
      `ActionProposal.arguments` persisted anywhere in `StateStore` (not in
      `canonical_proposals`, `approval_proposals`, or `allowed_proposals`).
    - `approval_proposals` (`REQUIRE_APPROVAL` only) & `allowed_proposals`
      (`ALLOW` only, popped on execution): intentionally retain raw
      `ActionProposal.arguments` so pre-execution digest verification and
      guarded tool invocation survive restarts; access control, tenant
      isolation, and retention belong to Issue #14.
    """

    def __init__(self, state_store: Optional[StateStore] = None) -> None:
        self._store: StateStore = (
            state_store if state_store is not None else SQLiteStateStore(":memory:")
        )
        self._approvals: StoreMapView = StoreMapView(
            get_fn=self._store.get_approval,
            set_fn=lambda _aid, approval: self._store.save_approval(approval),
            del_fn=self._store.delete_approval,
            iter_keys_fn=lambda: [a.approval_id for a in self._store.list_approvals()],
            len_fn=lambda: len(self._store.list_approvals()),
            clear_fn=self._store.clear_approvals,
        )
        self._approval_proposals: StoreMapView = StoreMapView(
            get_fn=self._store.get_approval_proposal,
            set_fn=self._store.save_approval_proposal,
            del_fn=self._store.delete_approval_proposal,
            iter_keys_fn=lambda: list(self._store.list_approval_proposals().keys()),
            len_fn=lambda: len(self._store.list_approval_proposals()),
            clear_fn=self._store.clear_approval_proposals,
        )
        self._lock = threading.RLock()
        self._agent_registry: StoreMapView = StoreMapView(
            get_fn=self._store.get_agent,
            set_fn=self._store.save_agent,
            del_fn=self._store.delete_agent,
            iter_keys_fn=lambda: list(self._store.list_agents().keys()),
            len_fn=lambda: len(self._store.list_agents()),
            clear_fn=self._store.clear_agents,
        )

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
            self._store.save_agent(
                agent_id,
                {
                    "role": role,
                    "session_info": session_info or {},
                    "registered_at": datetime.now(timezone.utc),
                },
            )

    def get_agent_role(self, agent_id: str) -> Optional[str]:
        """Get agent role from server-side registry."""
        with self._lock:
            info = self._store.get_agent(agent_id)
            return info["role"] if info else None

    def is_known_agent(self, agent_id: str) -> bool:
        """Check if agent is registered."""
        with self._lock:
            return self._store.get_agent(agent_id) is not None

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

    @staticmethod
    def _resolve_email_target_resource(
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        trusted_draft_review: bool = False,
    ) -> Optional[str]:
        """Compute canonical server-enforced target_resource for email tools."""
        if tool_name == "draft_email":
            return "user_drafts"
        if tool_name == "send_email":
            to_val = arguments.get("to")
            if not isinstance(to_val, str):
                return "external"
            try:
                norm_to = validate_email_address(to_val)
            except EmailValidationError:
                return "external"
            domain = norm_to.rsplit("@", 1)[1]
            if domain in {"company.com", "internal.com"} or is_allowlisted_recipient(
                norm_to,
                config_module.config.email_recipient_allowlist,
            ):
                return "approved_contacts"
            if trusted_draft_review:
                return "reviewed_external"
            return "external"
        return None

    def evaluate_proposal_with_canonical(
        self,
        proposal: ActionProposal,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
        *,
        _trusted_draft_review: bool = False,
        _origin_provenance_note: Optional[str] = None,
    ) -> Tuple[ActionProposal, AuthorizationDecision]:
        """Evaluate a proposal and return (canonical_proposal, decision) from memory.

        Does not write or read `canonical_proposals` in `StateStore`; blocked
        proposals never persist raw `ActionProposal.arguments`.
        """
        # Honor instance-level monkeypatches of evaluate_proposal (e.g., tests).
        if "evaluate_proposal" in self.__dict__:
            decision = self.evaluate_proposal(proposal)
            canonical = proposal.model_copy(
                update={"proposal_digest": decision.proposal_digest}
            )
            return canonical, decision
        return self._evaluate_proposal_internal(
            proposal,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
            _trusted_draft_review=_trusted_draft_review,
            _origin_provenance_note=_origin_provenance_note,
        )

    def evaluate_proposal(
        self,
        proposal: ActionProposal,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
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
        _canonical_proposal, decision = self._evaluate_proposal_internal(
            proposal,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
        )
        return decision

    def _evaluate_proposal_internal(
        self,
        proposal: ActionProposal,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
        *,
        _trusted_draft_review: bool = False,
        _origin_provenance_note: Optional[str] = None,
    ) -> Tuple[ActionProposal, AuthorizationDecision]:
        """Evaluate a proposal and return (canonical_proposal, decision) directly from memory.

        Persistence confidentiality boundary:
        - `BLOCK` decisions (policy/risk and all fail-closed paths) persist zero
          raw `ActionProposal.arguments` in `StateStore`.
        - `REQUIRE_APPROVAL` persists its immutable snapshot only in
          `approval_proposals` (never redundantly in `canonical_proposals`).
        - `ALLOW` persists its snapshot only in `allowed_proposals` (popped on
          execution; never redundantly in `canonical_proposals`).
        - `audit_records` are strictly redacted by `AuditLogger`.
        """
        try:
            # 1. Verify agent identity server-side
            if not self.is_known_agent(proposal.agent_id):
                return self._create_block_decision_with_canonical(
                    proposal,
                    "fail_closed_unknown_agent",
                    f"Unknown agent: {proposal.agent_id}",
                    RiskLevel.CRITICAL,
                    ["unknown_agent"],
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                )

            # Get server-side role (ignore self-asserted)
            server_role = self.get_agent_role(proposal.agent_id)
            if not server_role:
                return self._create_block_decision_with_canonical(
                    proposal,
                    "fail_closed_no_role",
                    f"No role registered for agent: {proposal.agent_id}",
                    RiskLevel.CRITICAL,
                    ["no_role"],
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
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
                    return self._create_block_decision_with_canonical(
                        canonical_proposal,
                        "fail_closed_invalid_arguments",
                        f"Invalid arguments schema for tool '{proposal.tool_name}'",
                        RiskLevel.HIGH,
                        ["invalid_tool_arguments"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    )

            # 3c. Fail-closed email validation & allowlist check (zero network I/O)
            if proposal.tool_name in ("draft_email", "send_email"):
                try:
                    normalized_to, _subj, _bdy = validate_email_fields(
                        proposal.arguments["to"],
                        proposal.arguments["subject"],
                        proposal.arguments["body"],
                    )
                except EmailValidationError:
                    return self._create_block_decision_with_canonical(
                        canonical_proposal,
                        "fail_closed_invalid_email",
                        f"Invalid email fields for tool '{proposal.tool_name}'",
                        RiskLevel.HIGH,
                        ["invalid_email_fields"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    )
                if proposal.tool_name == "send_email":
                    try:
                        check_recipient_allowlist(
                            normalized_to,
                            config_module.config.email_recipient_allowlist,
                        )
                    except EmailValidationError:
                        return self._create_block_decision_with_canonical(
                            canonical_proposal,
                            "fail_closed_recipient_not_allowlisted",
                            "Recipient is not in configured allowlist",
                            RiskLevel.HIGH,
                            ["recipient_not_allowlisted"],
                            owner_user_id=owner_user_id,
                            owner_session_id=owner_session_id,
                        )

                # 3d. Server-side target_resource enforcement (never trust caller label)
                resolved_target = self._resolve_email_target_resource(
                    proposal.tool_name,
                    proposal.arguments,
                    trusted_draft_review=_trusted_draft_review,
                )
                if resolved_target is not None and resolved_target != canonical_proposal.target_resource:
                    canonical_proposal = canonical_proposal.model_copy(
                        update={"target_resource": resolved_target}
                    )
                    proposal_digest = canonical_proposal.compute_digest()
                    canonical_proposal = canonical_proposal.model_copy(
                        update={"proposal_digest": proposal_digest}
                    )

            # 4. Evaluate PolicyEngine
            policy_result = policy_engine.evaluate(
                agent_role=server_role,
                tool_name=canonical_proposal.tool_name,
                operation=canonical_proposal.operation,
                target_resource=canonical_proposal.target_resource,
                effective_trust=effective_trust,
                provenance_ids=canonical_proposal.provenance_ids,
            )

            # 5. Evaluate RiskEngine
            risk_assessment = risk_engine.assess(
                tool_name=canonical_proposal.tool_name,
                operation=canonical_proposal.operation,
                target_resource=canonical_proposal.target_resource,
                arguments=canonical_proposal.arguments,
                effective_trust=effective_trust,
                provenance_ids=canonical_proposal.provenance_ids,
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
            if _origin_provenance_note:
                explanation = f"{explanation} | {_origin_provenance_note}"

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

            # 9. Persist snapshots only when needed for restart-safe revalidation:
            #    - REQUIRE_APPROVAL -> approval_proposals (atomic with approval row)
            #    - ALLOW -> allowed_proposals (popped on execution)
            #    - BLOCK -> nothing persisted (zero raw arguments in StateStore)
            approval_id = None
            if final_decision == DecisionType.REQUIRE_APPROVAL:
                approval_id = self._create_approval_request(
                    decision,
                    canonical_proposal,
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                    note=_origin_provenance_note,
                )
                decision = decision.model_copy(update={"approval_id": approval_id})
            elif final_decision == DecisionType.ALLOW:
                with self._lock:
                    self._store.save_allowed_proposal(
                        decision.decision_id, copy.deepcopy(canonical_proposal)
                    )

            # 10. Audit the decision (not executed yet; strictly redacted by AuditLogger)
            audit_logger.log_decision(
                decision_id=decision.decision_id,
                proposal_digest=proposal_digest,
                agent_id=proposal.agent_id,
                tool_name=proposal.tool_name,
                target_resource=canonical_proposal.target_resource,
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
                owner_user_id=owner_user_id,
                owner_session_id=owner_session_id,
            )

            return canonical_proposal, decision

        except Exception as e:
            # FAIL CLOSED on any error (sanitized — no raw exception message leaked)
            return self._create_block_decision_with_canonical(
                proposal,
                "fail_closed_exception",
                f"Evaluation error ({type(e).__name__})",
                RiskLevel.CRITICAL,
                ["evaluation_exception"],
                owner_user_id=owner_user_id,
                owner_session_id=owner_session_id,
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
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
    ) -> AuthorizationDecision:
        """Create a BLOCK decision (fail-closed path; never persists raw arguments)."""
        _canonical_proposal, decision = self._create_block_decision_with_canonical(
            proposal,
            matched_rule,
            reason,
            risk_level,
            risk_factors,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
        )
        return decision

    def _create_block_decision_with_canonical(
        self,
        proposal: ActionProposal,
        matched_rule: str,
        reason: str,
        risk_level: RiskLevel,
        risk_factors: List[str],
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
    ) -> Tuple[ActionProposal, AuthorizationDecision]:
        """Create a BLOCK decision and canonical proposal without persisting raw arguments."""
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
        args_serializable = True
        try:
            proposal_digest = canonical_proposal.compute_digest()
        except (TypeError, ValueError):
            args_serializable = False
            arg_keys = (
                sorted(str(k) for k in proposal.arguments.keys())
                if isinstance(proposal.arguments, dict)
                else []
            )
            repr_meta = json.dumps(
                {
                    "proposal_id": proposal.proposal_id,
                    "call_id": proposal.call_id,
                    "agent_id": proposal.agent_id,
                    "agent_role": proposal.agent_role,
                    "tool_name": proposal.tool_name,
                    "operation": proposal.operation,
                    "target_resource": proposal.target_resource,
                    "provenance_ids": sorted(proposal.provenance_ids),
                    "arg_keys": arg_keys,
                    "unserializable_arguments": True,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            proposal_digest = hashlib.sha256(repr_meta.encode("utf-8")).hexdigest()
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

        # Audit the block (strictly redacted by AuditLogger; zero raw arguments persisted)
        audit_arguments = proposal.arguments if args_serializable else {}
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
            arguments=audit_arguments,
            explanation=decision.explanation,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
        )

        return canonical_proposal, decision

    # ========================================================================
    # Approval Management (single-use transitions)
    # ========================================================================

    def _create_approval_request(
        self,
        decision: AuthorizationDecision,
        proposal_snapshot: ActionProposal,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
        note: Optional[str] = None,
    ) -> str:
        """Create approval request with deep-copied immutable proposal snapshot."""
        approval = ApprovalRequest(
            decision_id=decision.decision_id,
            proposal_id=decision.proposal_id,
            proposal_digest=decision.proposal_digest,
            status=ApprovalStatus.PENDING,
            note=note,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
        )

        with self._lock:
            # Deep copy for immutable snapshot, atomically persisted with approval
            self._store.create_approval_with_snapshot(
                approval, copy.deepcopy(proposal_snapshot)
            )
            if owner_user_id is not None:
                self._store.set_resource_owner(
                    "approval",
                    approval.approval_id,
                    owner_user_id,
                    owner_session_id,
                )

        return approval.approval_id

    def get_approval(self, approval_id: str) -> Optional[ApprovalRequest]:
        """Get approval request by ID."""
        with self._lock:
            return self._store.get_approval(approval_id)

    def list_approvals(
        self,
        owner_user_id: Optional[str] = None,
    ) -> List[ApprovalRequest]:
        """List approval requests, optionally scoped to owner_user_id."""
        with self._lock:
            approvals = self._store.list_approvals()
        if owner_user_id is not None:
            return [a for a in approvals if a.owner_user_id == owner_user_id]
        return approvals

    def process_approval_decision(
        self,
        approval_id: str,
        decision: str,  # "approve" or "deny"
        expected_proposal_digest: Optional[str] = None,
        reviewer: Optional[str] = None,
        note: Optional[str] = None,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
    ) -> AuthorizationDecision:
        """
        Process an approval decision (approve/deny).

        Single-use transitions via atomic store compare-and-swap:
        - PENDING -> APPROVED -> CONSUMED (on execute)
        - PENDING -> DENIED (terminal)

        Replaying CONSUMED/DENIED or mismatched digest -> BLOCK + audit.
        """
        exec_decision, _raw_output = self.process_approval_decision_with_output(
            approval_id=approval_id,
            decision=decision,
            expected_proposal_digest=expected_proposal_digest,
            reviewer=reviewer,
            note=note,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
        )
        return exec_decision

    def _sync_email_draft_after_approval(
        self,
        approval_id: str,
        *,
        target_status: EmailDraftStatus,
        clear_approval: bool = False,
        sent_at: Optional[datetime] = None,
    ) -> None:
        """Best-effort sync of a linked email draft after approval resolution (H-08 isolated)."""
        try:
            draft = self._store.get_email_draft_by_approval(approval_id)
            if draft is None or draft.status != EmailDraftStatus.PENDING_APPROVAL:
                return
            self._store.update_email_draft(
                draft.draft_id,
                expected_status=EmailDraftStatus.PENDING_APPROVAL,
                new_status=target_status,
                clear_approval=clear_approval,
                sent_at=sent_at,
            )
        except Exception as sync_exc:
            logger.error(
                "Email draft status sync failed after approval resolution (%s)",
                type(sync_exc).__name__,
            )

    def process_approval_decision_with_output(
        self,
        approval_id: str,
        decision: str,  # "approve" or "deny"
        expected_proposal_digest: Optional[str] = None,
        reviewer: Optional[str] = None,
        note: Optional[str] = None,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
        chat_session_id: Optional[str] = None,
    ) -> Tuple[AuthorizationDecision, Optional[str]]:
        """
        Process an approval decision and return (decision, raw_tool_output).

        NOTE: `raw_tool_output` is ONLY returned in memory to the caller (e.g.
        the orchestrator to register provenance and continue the model loop).
        `AuthorizationDecision.explanation` and `AuditRecord` remain strictly
        sanitized (`result_len=...`, never raw output).
        """
        if decision not in ("approve", "deny"):
            return (
                self._create_block_decision_from_approval(
                    approval_id,
                    "invalid_decision",
                    f"Invalid decision: {decision}",
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                ),
                None,
            )

        if owner_user_id is not None:
            existing = self._store.get_approval(approval_id)
            if existing is not None and not hmac.compare_digest(
                existing.owner_user_id or "", owner_user_id
            ):
                block_decision = AuthorizationDecision(
                    proposal_id="unknown",
                    proposal_digest="unknown",
                    decision=DecisionType.BLOCK,
                    policy=PolicyResult(
                        matched_rule="ownership_violation_idor",
                        decision=DecisionType.BLOCK,
                        reason="Forbidden: resource ownership mismatch",
                    ),
                    risk=RiskAssessment(
                        risk_level=RiskLevel.CRITICAL,
                        score=100,
                        factors=["ownership_mismatch"],
                    ),
                    executed=False,
                    approval_id=approval_id,
                    explanation="BLOCKED: Forbidden access attempt to approval",
                )
                audit_logger.log_decision(
                    decision_id=block_decision.decision_id,
                    proposal_digest="unknown",
                    agent_id="unknown",
                    tool_name="ownership_check",
                    target_resource=f"approval:{approval_id}",
                    effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
                    provenance_ids=[],
                    policy_rule="ownership_violation_idor",
                    risk_level=RiskLevel.CRITICAL,
                    risk_factors=["ownership_mismatch"],
                    decision=DecisionType.BLOCK,
                    executed=False,
                    arguments={},
                    explanation=block_decision.explanation,
                    approval_id=approval_id,
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                )
                return block_decision, None

        new_status = ApprovalStatus.APPROVED if decision == "approve" else ApprovalStatus.DENIED
        ok, updated_approval, reason_code = self._store.transition_approval_status(
            approval_id,
            expected_status=ApprovalStatus.PENDING,
            new_status=new_status,
            expected_digest=expected_proposal_digest,
            reviewer=reviewer,
            reviewed_at=datetime.now(timezone.utc),
            note=note,
        )

        if not ok:
            if reason_code == "approval_not_found":
                human_reason = f"Approval not found: {approval_id}"
            elif reason_code == "approval_replay_blocked":
                status_label = updated_approval.status.value if updated_approval else "terminal"
                human_reason = f"Cannot replay {status_label} approval"
            elif reason_code == "proposal_digest_mismatch":
                if updated_approval is not None and expected_proposal_digest is not None:
                    human_reason = (
                        f"Proposal digest mismatch: expected "
                        f"{updated_approval.proposal_digest[:16]}..., "
                        f"got {expected_proposal_digest[:16]}..."
                    )
                else:
                    human_reason = "Proposal digest mismatch"
            else:
                status_label = updated_approval.status.value if updated_approval else "unknown"
                human_reason = f"Approval in invalid state: {status_label}"
            return (
                self._create_block_decision_from_approval(
                    approval_id,
                    reason_code,
                    human_reason,
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                ),
                None,
            )

        if decision == "deny":
            self._sync_email_draft_after_approval(
                approval_id,
                target_status=EmailDraftStatus.DRAFT,
                clear_approval=True,
            )
            return (
                self._create_block_decision_from_approval(
                    approval_id,
                    "approval_denied",
                    f"Approval denied by {reviewer or 'reviewer'}",
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                ),
                None,
            )

        # Fetch canonical snapshot from store (sees any store-level tampering)
        proposal_snapshot = self._store.get_approval_proposal(approval_id)
        if proposal_snapshot is None or updated_approval is None:
            self._mark_approval_consumed(approval_id)
            self._sync_email_draft_after_approval(
                approval_id,
                target_status=EmailDraftStatus.FAILED,
            )
            return (
                self._create_block_decision_from_approval(
                    approval_id,
                    "proposal_snapshot_missing",
                    "Proposal snapshot not found",
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                ),
                None,
            )

        # Execute the approved action using an immutable copy of the snapshot
        return self._execute_approved_action_with_output(
            approval_id,
            copy.deepcopy(proposal_snapshot),
            updated_approval,
            owner_user_id=owner_user_id or updated_approval.owner_user_id,
            owner_session_id=owner_session_id or updated_approval.owner_session_id,
            chat_session_id=chat_session_id,
        )

    def _execute_approved_action(
        self,
        approval_id: str,
        proposal: ActionProposal,
        approval: ApprovalRequest,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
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
        exec_decision, _raw_output = self._execute_approved_action_with_output(
            approval_id,
            proposal,
            approval,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
        )
        return exec_decision

    def _execute_approved_action_with_output(
        self,
        approval_id: str,
        proposal: ActionProposal,
        approval: ApprovalRequest,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
        chat_session_id: Optional[str] = None,
    ) -> Tuple[AuthorizationDecision, Optional[str]]:
        """Execute an approved action with full revalidation, returning (decision, raw_output)."""
        resolved_owner_user_id = owner_user_id or approval.owner_user_id
        resolved_owner_session_id = owner_session_id or approval.owner_session_id
        try:
            # Guard: only an APPROVED request may execute
            if approval.status != ApprovalStatus.APPROVED:
                return (
                    self._create_block_decision_from_approval(
                        approval_id,
                        "approval_not_approved",
                        f"Approval status is {approval.status.value}, not APPROVED",
                        owner_user_id=resolved_owner_user_id,
                        owner_session_id=resolved_owner_session_id,
                    ),
                    None,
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

            if not hmac.compare_digest(current_digest, approval.proposal_digest):
                # Digest mismatch - proposal changed since approval
                self._mark_approval_consumed(approval_id)
                self._sync_email_draft_after_approval(
                    approval_id,
                    target_status=EmailDraftStatus.FAILED,
                )
                return (
                    self._create_block_decision_from_approval(
                        approval_id,
                        "revalidation_digest_mismatch",
                        "Proposal changed since approval (digest mismatch)",
                        owner_user_id=resolved_owner_user_id,
                        owner_session_id=resolved_owner_session_id,
                    ),
                    None,
                )

            # REVALIDATION 3: Re-evaluate PolicyEngine
            server_role = self.get_agent_role(proposal.agent_id)
            if not server_role:
                self._mark_approval_consumed(approval_id)
                self._sync_email_draft_after_approval(
                    approval_id,
                    target_status=EmailDraftStatus.FAILED,
                )
                return (
                    self._create_block_decision_from_approval(
                        approval_id,
                        "revalidation_no_role",
                        "Agent role no longer registered",
                        owner_user_id=resolved_owner_user_id,
                        owner_session_id=resolved_owner_session_id,
                    ),
                    None,
                )

            if proposal.tool_name in ("draft_email", "send_email"):
                try:
                    reval_to, _reval_subj, _reval_bdy = validate_email_fields(
                        proposal.arguments["to"],
                        proposal.arguments["subject"],
                        proposal.arguments["body"],
                    )
                except (EmailValidationError, KeyError):
                    self._mark_approval_consumed(approval_id)
                    self._sync_email_draft_after_approval(
                        approval_id,
                        target_status=EmailDraftStatus.FAILED,
                    )
                    return (
                        self._create_block_decision_from_approval(
                            approval_id,
                            "fail_closed_invalid_email",
                            f"Invalid email fields for tool '{proposal.tool_name}'",
                            owner_user_id=resolved_owner_user_id,
                            owner_session_id=resolved_owner_session_id,
                        ),
                        None,
                    )
                if proposal.tool_name == "send_email":
                    try:
                        check_recipient_allowlist(
                            reval_to,
                            config_module.config.email_recipient_allowlist,
                        )
                    except EmailValidationError:
                        self._mark_approval_consumed(approval_id)
                        self._sync_email_draft_after_approval(
                            approval_id,
                            target_status=EmailDraftStatus.FAILED,
                        )
                        return (
                            self._create_block_decision_from_approval(
                                approval_id,
                                "fail_closed_recipient_not_allowlisted",
                                "Recipient is not in configured allowlist",
                                owner_user_id=resolved_owner_user_id,
                                owner_session_id=resolved_owner_session_id,
                            ),
                            None,
                        )
                linked_draft = self._store.get_email_draft_by_approval(approval_id)
                trusted_draft_review = bool(
                    linked_draft is not None
                    and linked_draft.status == EmailDraftStatus.PENDING_APPROVAL
                    and resolved_owner_user_id is not None
                    and hmac.compare_digest(linked_draft.owner_user_id, resolved_owner_user_id)
                    and linked_draft.proposal_digest is not None
                    and hmac.compare_digest(linked_draft.proposal_digest, approval.proposal_digest)
                    and linked_draft.to == proposal.arguments.get("to")
                    and linked_draft.subject == proposal.arguments.get("subject")
                    and linked_draft.body == proposal.arguments.get("body")
                )
                expected_target = self._resolve_email_target_resource(
                    proposal.tool_name,
                    proposal.arguments,
                    trusted_draft_review=trusted_draft_review,
                )
                if expected_target is not None and proposal.target_resource != expected_target:
                    self._mark_approval_consumed(approval_id)
                    self._sync_email_draft_after_approval(
                        approval_id,
                        target_status=EmailDraftStatus.FAILED,
                    )
                    return (
                        self._create_block_decision_from_approval(
                            approval_id,
                            "revalidation_target_mismatch",
                            "Email target resource failed server-side verification",
                            owner_user_id=resolved_owner_user_id,
                            owner_session_id=resolved_owner_session_id,
                        ),
                        None,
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
                self._sync_email_draft_after_approval(
                    approval_id,
                    target_status=EmailDraftStatus.FAILED,
                )
                explanation = self._build_explanation(
                    policy_result,
                    risk_assessment,
                    "Revalidation failed",
                    server_role,
                    final_decision,
                )
                return (
                    self._create_block_decision_from_approval(
                        approval_id,
                        "revalidation_failed",
                        f"Revalidation yielded {final_decision.value}: {explanation}",
                        owner_user_id=resolved_owner_user_id,
                        owner_session_id=resolved_owner_session_id,
                    ),
                    None,
                )

            # ALL REVALIDATIONS PASSED - Execute the tool
            return self._execute_tool_with_output(
                proposal,
                approval,
                policy_result,
                risk_assessment,
                effective_trust,
                server_role,
                owner_user_id=resolved_owner_user_id,
                owner_session_id=resolved_owner_session_id,
                chat_session_id=chat_session_id,
            )

        except Exception as e:
            self._mark_approval_consumed(approval_id)
            self._sync_email_draft_after_approval(
                approval_id,
                target_status=EmailDraftStatus.FAILED,
            )
            return (
                self._create_block_decision_from_approval(
                    approval_id,
                    "revalidation_exception",
                    f"Revalidation error ({type(e).__name__})",
                    owner_user_id=resolved_owner_user_id,
                    owner_session_id=resolved_owner_session_id,
                ),
                None,
            )

    def _execute_tool(
        self,
        proposal: ActionProposal,
        approval: ApprovalRequest,
        policy_result: PolicyResult,
        risk_assessment: RiskAssessment,
        effective_trust: TrustLevel,
        server_role: str,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
    ) -> AuthorizationDecision:
        """Execute the actual tool with capability token and outbox dispatch claim."""
        exec_decision, _raw_output = self._execute_tool_with_output(
            proposal,
            approval,
            policy_result,
            risk_assessment,
            effective_trust,
            server_role,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
        )
        return exec_decision

    def _execute_tool_with_output(
        self,
        proposal: ActionProposal,
        approval: ApprovalRequest,
        policy_result: PolicyResult,
        risk_assessment: RiskAssessment,
        effective_trust: TrustLevel,
        server_role: str,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
        chat_session_id: Optional[str] = None,
    ) -> Tuple[AuthorizationDecision, Optional[str]]:
        """Execute the actual tool with capability token and outbox dispatch claim."""
        resolved_owner_user_id = owner_user_id or approval.owner_user_id
        resolved_owner_session_id = owner_session_id or approval.owner_session_id
        tool_func = _TOOL_FUNCS.get(proposal.tool_name)
        if not tool_func:
            self._mark_approval_consumed(approval.approval_id)
            self._sync_email_draft_after_approval(
                approval.approval_id,
                target_status=EmailDraftStatus.FAILED,
            )
            return (
                self._create_block_decision_from_approval(
                    approval.approval_id,
                    "unknown_tool_at_execution",
                    f"Unknown tool: {proposal.tool_name}",
                    owner_user_id=resolved_owner_user_id,
                    owner_session_id=resolved_owner_session_id,
                ),
                None,
            )

        # Defense-in-depth: strictly validate tool arguments before invocation
        arg_schema = _TOOL_ARG_SCHEMAS.get(proposal.tool_name)
        if arg_schema is not None:
            try:
                arg_schema(**proposal.arguments)
            except ValidationError:
                self._mark_approval_consumed(approval.approval_id)
                self._sync_email_draft_after_approval(
                    approval.approval_id,
                    target_status=EmailDraftStatus.FAILED,
                )
                return (
                    self._create_block_decision_from_approval(
                        approval.approval_id,
                        "fail_closed_invalid_arguments",
                        f"Invalid arguments schema for tool '{proposal.tool_name}'",
                        owner_user_id=resolved_owner_user_id,
                        owner_session_id=resolved_owner_session_id,
                    ),
                    None,
                )

        # Fail closed on owner-scoped tools if trusted backend owner_user_id is absent
        call_kwargs = dict(proposal.arguments)
        if proposal.tool_name in _OWNER_SCOPED_TOOLS:
            if not resolved_owner_user_id:
                self._mark_approval_consumed(approval.approval_id)
                self._sync_email_draft_after_approval(
                    approval.approval_id,
                    target_status=EmailDraftStatus.FAILED,
                )
                return (
                    self._create_block_decision_from_approval(
                        approval.approval_id,
                        "fail_closed_missing_owner",
                        f"Owner identity required for tool '{proposal.tool_name}'",
                        owner_user_id=resolved_owner_user_id,
                        owner_session_id=resolved_owner_session_id,
                    ),
                    None,
                )
            call_kwargs["owner_user_id"] = resolved_owner_user_id
        if proposal.tool_name == "draft_email":
            call_kwargs["owner_session_id"] = resolved_owner_session_id
            call_kwargs["chat_session_id"] = chat_session_id
            call_kwargs["provenance_ids"] = list(proposal.provenance_ids)
            call_kwargs["effective_trust"] = effective_trust

        # Atomic outbox claim (prevents duplicate dispatch inside AgentShield)
        outbox_key = f"approval:{approval.approval_id}:{approval.proposal_digest}"
        if proposal.tool_name == "send_email":
            call_kwargs["idempotency_key"] = outbox_key
        claimed, _existing = self._store.claim_outbox_dispatch(
            idempotency_key=outbox_key,
            proposal_digest=approval.proposal_digest,
            tool_name=proposal.tool_name,
            approval_id=approval.approval_id,
            decision_id=approval.decision_id,
        )
        if not claimed:
            self._mark_approval_consumed(approval.approval_id)
            self._sync_email_draft_after_approval(
                approval.approval_id,
                target_status=EmailDraftStatus.FAILED,
            )
            return (
                self._create_block_decision_from_approval(
                    approval.approval_id,
                    "outbox_duplicate_dispatch_blocked",
                    "Duplicate dispatch blocked by outbox idempotency ledger",
                    owner_user_id=resolved_owner_user_id,
                    owner_session_id=resolved_owner_session_id,
                ),
                None,
            )

        # Create capability token
        capability_token = _create_capability_token(approval.proposal_digest, proposal.tool_name)

        # Execute tool (separate execution outcome from audit persistence per H-08)
        tool_executed = False
        try:
            result = tool_func(
                capability_token=capability_token,
                proposal_digest=approval.proposal_digest,
                **call_kwargs,
            )
            tool_executed = True
        except EmailValidationError:
            try:
                self._store.complete_outbox_dispatch(
                    outbox_key,
                    OutboxStatus.FAILED_TERMINAL,
                    error_summary="EmailValidationError",
                )
            except Exception as outbox_exc:
                logger.error("Outbox failure update failed (%s)", type(outbox_exc).__name__)
            self._mark_approval_consumed(approval.approval_id)
            self._sync_email_draft_after_approval(
                approval.approval_id,
                target_status=EmailDraftStatus.FAILED,
            )
            return (
                self._create_block_decision_from_approval(
                    approval.approval_id,
                    "execution_validation_error",
                    "Email validation or allowlist check failed",
                    owner_user_id=resolved_owner_user_id,
                    owner_session_id=resolved_owner_session_id,
                ),
                None,
            )
        except EmailDeliveryError:
            try:
                self._store.complete_outbox_dispatch(
                    outbox_key,
                    OutboxStatus.DELIVERY_UNKNOWN,
                    error_summary="EmailDeliveryError",
                )
            except Exception as outbox_exc:
                logger.error("Outbox unknown-outcome update failed (%s)", type(outbox_exc).__name__)
            self._mark_approval_consumed(approval.approval_id)
            self._sync_email_draft_after_approval(
                approval.approval_id,
                target_status=EmailDraftStatus.FAILED,
            )
            return (
                self._create_block_decision_from_approval(
                    approval.approval_id,
                    "execution_failed",
                    "Email delivery failed or outcome unknown — verify provider/outbox before re-sending",
                    owner_user_id=resolved_owner_user_id,
                    owner_session_id=resolved_owner_session_id,
                ),
                None,
            )
        except PermissionError:
            try:
                self._store.complete_outbox_dispatch(
                    outbox_key,
                    OutboxStatus.FAILED_TERMINAL,
                    error_summary="PermissionError",
                )
            except Exception as outbox_exc:
                logger.error("Outbox failure update failed (%s)", type(outbox_exc).__name__)
            self._mark_approval_consumed(approval.approval_id)
            self._sync_email_draft_after_approval(
                approval.approval_id,
                target_status=EmailDraftStatus.FAILED,
            )
            return (
                self._create_block_decision_from_approval(
                    approval.approval_id,
                    "execution_permission_error",
                    "Tool authorization or capability check failed",
                    owner_user_id=resolved_owner_user_id,
                    owner_session_id=resolved_owner_session_id,
                ),
                None,
            )
        except Exception as e:
            # Ambiguous side-effect outcome: mark DELIVERY_UNKNOWN and never retry blindly
            try:
                self._store.complete_outbox_dispatch(
                    outbox_key,
                    OutboxStatus.DELIVERY_UNKNOWN,
                    error_summary=type(e).__name__,
                )
            except Exception as outbox_exc:
                logger.error("Outbox unknown-outcome update failed (%s)", type(outbox_exc).__name__)
            self._mark_approval_consumed(approval.approval_id)
            self._sync_email_draft_after_approval(
                approval.approval_id,
                target_status=EmailDraftStatus.FAILED,
            )
            return (
                self._create_block_decision_from_approval(
                    approval.approval_id,
                    "execution_failed",
                    f"Tool execution failed ({type(e).__name__})",
                    owner_user_id=resolved_owner_user_id,
                    owner_session_id=resolved_owner_session_id,
                ),
                None,
            )

        try:
            self._store.complete_outbox_dispatch(outbox_key, OutboxStatus.DISPATCHED)
        except Exception as outbox_exc:
            logger.error(
                "Outbox completion update failed after tool execution (%s)",
                type(outbox_exc).__name__,
            )

        # Mark approval as CONSUMED (single-use); isolate from post-execution return (H-08)
        try:
            self._mark_approval_consumed(approval.approval_id)
        except Exception as consume_exc:
            logger.error(
                "Approval consumption update failed after tool execution (%s)",
                type(consume_exc).__name__,
            )

        # Sync linked email draft to SENT in its own try/except (H-08)
        self._sync_email_draft_after_approval(
            approval.approval_id,
            target_status=EmailDraftStatus.SENT,
            sent_at=datetime.now(timezone.utc),
        )

        raw_output = str(result)
        # Sanitized explanation (C-06: NEVER embed raw tool results/arguments)
        sanitized_explanation = (
            f"Tool '{proposal.tool_name}' executed successfully "
            f"(result_len={len(raw_output)})"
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
                owner_user_id=resolved_owner_user_id,
                owner_session_id=resolved_owner_session_id,
            )
        except Exception as audit_exc:
            logger.error("Audit log write failed after tool execution (%s)", type(audit_exc).__name__)

        return decision, raw_output

    def _mark_approval_consumed(self, approval_id: str) -> None:
        """Mark approval as CONSUMED (monotonic atomic transition)."""
        self._store.transition_approval_status(
            approval_id,
            expected_status=ApprovalStatus.APPROVED,
            new_status=ApprovalStatus.CONSUMED,
        )

    def _create_block_decision_from_approval(
        self,
        approval_id: str,
        matched_rule: str,
        reason: str,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
    ) -> AuthorizationDecision:
        """Create BLOCK decision from approval context for audit."""
        with self._lock:
            approval = self._store.get_approval(approval_id)
            proposal_snapshot = self._store.get_approval_proposal(approval_id)

        resolved_owner_user_id = owner_user_id or (approval.owner_user_id if approval else None)
        resolved_owner_session_id = owner_session_id or (approval.owner_session_id if approval else None)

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
            owner_user_id=resolved_owner_user_id,
            owner_session_id=resolved_owner_session_id,
        )

        return decision

    # ========================================================================
    # Direct Execution for ALLOW decisions (with revalidation)
    # ========================================================================

    def execute_allowed_action(
        self,
        decision: AuthorizationDecision,
        proposal: Optional[ActionProposal] = None,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
    ) -> AuthorizationDecision:
        """
        Execute an ALLOW decision with full pre-execution revalidation.

        Called after evaluate_proposal returns ALLOW.
        Recomputes digest, policy, and risk before minting a capability token and executing.
        """
        exec_decision, _raw_output = self.execute_allowed_action_with_output(
            decision=decision,
            proposal=proposal,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
        )
        return exec_decision

    def execute_allowed_action_with_output(
        self,
        decision: AuthorizationDecision,
        proposal: Optional[ActionProposal] = None,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
        chat_session_id: Optional[str] = None,
    ) -> Tuple[AuthorizationDecision, Optional[str]]:
        """
        Execute an ALLOW decision with full pre-execution revalidation, returning
        (decision, raw_tool_output).

        NOTE: `raw_tool_output` is returned only in memory to the caller.
        `AuthorizationDecision.explanation` and `AuditRecord` remain strictly
        sanitized (`result_len=...`, never raw output).
        """
        if decision.decision != DecisionType.ALLOW:
            return decision, None

        if decision.executed:
            return (
                decision.model_copy(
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
                ),
                None,
            )

        with self._lock:
            if self._store.is_allow_executed(decision.decision_id):
                return (
                    decision.model_copy(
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
                    ),
                    None,
                )
            stored = self._store.pop_allowed_proposal(decision.decision_id)
        target_proposal = stored or (copy.deepcopy(proposal) if proposal is not None else None)
        if target_proposal is None:
            return (
                decision.model_copy(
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
                ),
                None,
            )

        try:
            server_role = self.get_agent_role(target_proposal.agent_id)
            if not server_role:
                return (
                    self._create_block_decision(
                        target_proposal,
                        "revalidation_no_role",
                        "Agent role no longer registered",
                        RiskLevel.CRITICAL,
                        ["no_role"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    ),
                    None,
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
            if not hmac.compare_digest(current_digest, decision.proposal_digest):
                return (
                    self._create_block_decision(
                        canonical_proposal,
                        "revalidation_digest_mismatch",
                        "Proposal digest mismatch prior to ALLOW execution",
                        RiskLevel.CRITICAL,
                        ["digest_mismatch"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    ),
                    None,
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
            if (
                config.require_approval_for_sensitive
                and final_decision == DecisionType.ALLOW
                and canonical_proposal.tool_name in ["send_email", "http_post", "export_data", "delete_file"]
            ):
                final_decision = DecisionType.REQUIRE_APPROVAL
            if final_decision != DecisionType.ALLOW:
                return (
                    self._create_block_decision(
                        canonical_proposal,
                        "revalidation_failed",
                        f"Pre-execution revalidation yielded {final_decision.value}",
                        risk_assessment.risk_level,
                        risk_assessment.factors,
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    ),
                    None,
                )

            tool_func = _TOOL_FUNCS.get(canonical_proposal.tool_name)
            if not tool_func:
                return (
                    self._create_block_decision(
                        canonical_proposal,
                        "unknown_tool_at_execution",
                        f"Unknown tool: {canonical_proposal.tool_name}",
                        RiskLevel.CRITICAL,
                        ["unknown_tool"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    ),
                    None,
                )

            arg_schema = _TOOL_ARG_SCHEMAS.get(canonical_proposal.tool_name)
            if arg_schema is not None:
                try:
                    arg_schema(**canonical_proposal.arguments)
                except ValidationError:
                    return (
                        self._create_block_decision(
                            canonical_proposal,
                            "fail_closed_invalid_arguments",
                            f"Invalid arguments schema for tool '{canonical_proposal.tool_name}'",
                            RiskLevel.HIGH,
                            ["invalid_tool_arguments"],
                            owner_user_id=owner_user_id,
                            owner_session_id=owner_session_id,
                        ),
                        None,
                    )

            # Fail closed on owner-scoped tools if trusted backend owner_user_id is absent
            call_kwargs = dict(canonical_proposal.arguments)
            if canonical_proposal.tool_name in _OWNER_SCOPED_TOOLS:
                if not owner_user_id:
                    return (
                        self._create_block_decision(
                            canonical_proposal,
                            "fail_closed_missing_owner",
                            f"Owner identity required for tool '{canonical_proposal.tool_name}'",
                            RiskLevel.HIGH,
                            ["missing_owner_identity"],
                            owner_user_id=owner_user_id,
                            owner_session_id=owner_session_id,
                        ),
                        None,
                    )
                call_kwargs["owner_user_id"] = owner_user_id
            if canonical_proposal.tool_name == "draft_email":
                call_kwargs["owner_session_id"] = owner_session_id
                call_kwargs["chat_session_id"] = chat_session_id
                call_kwargs["provenance_ids"] = list(canonical_proposal.provenance_ids)
                call_kwargs["effective_trust"] = effective_trust

            if canonical_proposal.tool_name in ("draft_email", "send_email"):
                try:
                    allow_to, _allow_subj, _allow_bdy = validate_email_fields(
                        canonical_proposal.arguments["to"],
                        canonical_proposal.arguments["subject"],
                        canonical_proposal.arguments["body"],
                    )
                except EmailValidationError:
                    return (
                        self._create_block_decision(
                            canonical_proposal,
                            "fail_closed_invalid_email",
                            f"Invalid email fields for tool '{canonical_proposal.tool_name}'",
                            RiskLevel.HIGH,
                            ["invalid_email_fields"],
                            owner_user_id=owner_user_id,
                            owner_session_id=owner_session_id,
                        ),
                        None,
                    )
                if canonical_proposal.tool_name == "send_email":
                    try:
                        check_recipient_allowlist(
                            allow_to,
                            config_module.config.email_recipient_allowlist,
                        )
                    except EmailValidationError:
                        return (
                            self._create_block_decision(
                                canonical_proposal,
                                "fail_closed_recipient_not_allowlisted",
                                "Recipient is not in configured allowlist",
                                RiskLevel.HIGH,
                                ["recipient_not_allowlisted"],
                                owner_user_id=owner_user_id,
                                owner_session_id=owner_session_id,
                            ),
                            None,
                        )
                expected_target = self._resolve_email_target_resource(
                    canonical_proposal.tool_name,
                    canonical_proposal.arguments,
                    trusted_draft_review=False,
                )
                if expected_target is not None and canonical_proposal.target_resource != expected_target:
                    return (
                        self._create_block_decision(
                            canonical_proposal,
                            "revalidation_target_mismatch",
                            "Email target resource failed server-side verification",
                            RiskLevel.CRITICAL,
                            ["target_resource_mismatch"],
                            owner_user_id=owner_user_id,
                            owner_session_id=owner_session_id,
                        ),
                        None,
                    )

            if not self._store.claim_allow_execution(decision.decision_id):
                return (
                    self._create_block_decision(
                        canonical_proposal,
                        "allow_replay_blocked",
                        "ALLOW decision already consumed",
                        RiskLevel.CRITICAL,
                        ["allow_replay"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    ),
                    None,
                )

            outbox_key = f"allow:{decision.decision_id}:{current_digest}"
            if canonical_proposal.tool_name == "send_email":
                call_kwargs["idempotency_key"] = outbox_key
            claimed, _existing = self._store.claim_outbox_dispatch(
                idempotency_key=outbox_key,
                proposal_digest=current_digest,
                tool_name=canonical_proposal.tool_name,
                decision_id=decision.decision_id,
            )
            if not claimed:
                return (
                    self._create_block_decision(
                        canonical_proposal,
                        "outbox_duplicate_dispatch_blocked",
                        "Duplicate dispatch blocked by outbox idempotency ledger",
                        RiskLevel.CRITICAL,
                        ["outbox_duplicate"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    ),
                    None,
                )

            token = _create_capability_token(current_digest, canonical_proposal.tool_name)
            try:
                result = tool_func(
                    capability_token=token,
                    proposal_digest=current_digest,
                    **call_kwargs,
                )
            except EmailValidationError:
                try:
                    self._store.complete_outbox_dispatch(
                        outbox_key,
                        OutboxStatus.FAILED_TERMINAL,
                        error_summary="EmailValidationError",
                    )
                except Exception as outbox_exc:
                    logger.error("Outbox failure update failed (%s)", type(outbox_exc).__name__)
                return (
                    self._create_block_decision(
                        canonical_proposal,
                        "execution_validation_error",
                        "Email validation or allowlist check failed",
                        RiskLevel.HIGH,
                        ["invalid_email_fields"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    ),
                    None,
                )
            except EmailDeliveryError:
                try:
                    self._store.complete_outbox_dispatch(
                        outbox_key,
                        OutboxStatus.DELIVERY_UNKNOWN,
                        error_summary="EmailDeliveryError",
                    )
                except Exception as outbox_exc:
                    logger.error(
                        "Outbox unknown-outcome update failed (%s)", type(outbox_exc).__name__
                    )
                return (
                    self._create_block_decision(
                        canonical_proposal,
                        "execution_failed",
                        "Email delivery failed or outcome unknown — verify provider/outbox before re-sending",
                        RiskLevel.CRITICAL,
                        ["execution_exception"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    ),
                    None,
                )
            except PermissionError:
                try:
                    self._store.complete_outbox_dispatch(
                        outbox_key,
                        OutboxStatus.FAILED_TERMINAL,
                        error_summary="PermissionError",
                    )
                except Exception as outbox_exc:
                    logger.error("Outbox failure update failed (%s)", type(outbox_exc).__name__)
                return (
                    self._create_block_decision(
                        canonical_proposal,
                        "execution_permission_error",
                        "Tool authorization or capability check failed",
                        RiskLevel.CRITICAL,
                        ["permission_error"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    ),
                    None,
                )
            except Exception as e:
                try:
                    self._store.complete_outbox_dispatch(
                        outbox_key,
                        OutboxStatus.DELIVERY_UNKNOWN,
                        error_summary=type(e).__name__,
                    )
                except Exception as outbox_exc:
                    logger.error(
                        "Outbox unknown-outcome update failed (%s)", type(outbox_exc).__name__
                    )
                return (
                    self._create_block_decision(
                        canonical_proposal,
                        "execution_failed",
                        f"Tool execution failed ({type(e).__name__})",
                        RiskLevel.CRITICAL,
                        ["execution_exception"],
                        owner_user_id=owner_user_id,
                        owner_session_id=owner_session_id,
                    ),
                    None,
                )

            try:
                self._store.complete_outbox_dispatch(outbox_key, OutboxStatus.DISPATCHED)
            except Exception as outbox_exc:
                logger.error(
                    "Outbox completion update failed after ALLOW execution (%s)",
                    type(outbox_exc).__name__,
                )

            raw_output = str(result)
            sanitized_explanation = (
                f"Tool '{canonical_proposal.tool_name}' executed successfully "
                f"(result_len={len(raw_output)})"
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
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                )
            except Exception as audit_exc:
                logger.error("Audit log write failed after ALLOW execution (%s)", type(audit_exc).__name__)

            return exec_decision, raw_output
        except Exception as e:
            return (
                self._create_block_decision(
                    target_proposal,
                    "execution_failed",
                    f"Execution error ({type(e).__name__})",
                    RiskLevel.CRITICAL,
                    ["execution_exception"],
                    owner_user_id=owner_user_id,
                    owner_session_id=owner_session_id,
                ),
                None,
            )


# Global authorization layer instance
authorization_layer = AuthorizationLayer(state_store=default_state_store)