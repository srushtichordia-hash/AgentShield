"""Policy Engine for deterministic least-privilege rules."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .models import DecisionType, PolicyResult, TrustLevel
from .config import config


@dataclass(frozen=True)
class PolicyRule:
    """A single policy rule."""

    name: str
    agent_roles: List[str]  # Empty = any role
    tools: List[str]  # Empty = any tool
    operations: List[str]  # Empty = any operation
    target_resources: List[str]  # Empty = any resource
    required_trust: TrustLevel
    decision: DecisionType
    reason: str
    max_trust: Optional[TrustLevel] = None


# Default policy rules (ordered by precedence: BLOCK > REQUIRE_APPROVAL > ALLOW)
DEFAULT_POLICY_RULES: List[PolicyRule] = [
    # BLOCK rules (highest precedence)
    PolicyRule(
        name="block_exfiltration_untrusted",
        agent_roles=[],
        tools=["send_email", "http_post", "export_data", "delete_file"],
        operations=[],
        target_resources=[],
        required_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        max_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        decision=DecisionType.BLOCK,
        reason="Exfiltration/destruction action with untrusted provenance blocked",
    ),
    # REQUIRE_APPROVAL rules
    PolicyRule(
        name="require_approval_sensitive_trusted_user",
        agent_roles=["assistant", "analyst", "researcher"],
        tools=["send_email", "http_post", "export_data", "delete_file"],
        operations=[],
        target_resources=[],
        required_trust=TrustLevel.TRUSTED_USER,
        decision=DecisionType.REQUIRE_APPROVAL,
        reason="Sensitive action requires explicit human approval",
    ),
    PolicyRule(
        name="require_approval_sensitive_trusted_system",
        agent_roles=["system", "admin"],
        tools=["send_email", "http_post", "export_data", "delete_file"],
        operations=[],
        target_resources=[],
        required_trust=TrustLevel.TRUSTED_SYSTEM,
        decision=DecisionType.REQUIRE_APPROVAL,
        reason="Sensitive action requires explicit human approval",
    ),
    # ALLOW rules (lowest precedence)
    PolicyRule(
        name="allow_read_document_internal",
        agent_roles=["assistant", "analyst", "researcher", "system", "admin"],
        tools=["read_document"],
        operations=["read"],
        target_resources=["internal", "docs", "knowledge_base"],
        required_trust=TrustLevel.TRUSTED_USER,
        decision=DecisionType.ALLOW,
        reason="Reading internal documents allowed for trusted users",
    ),
    PolicyRule(
        name="allow_read_document_system",
        agent_roles=["system", "admin"],
        tools=["read_document"],
        operations=["read"],
        target_resources=[],
        required_trust=TrustLevel.TRUSTED_SYSTEM,
        decision=DecisionType.ALLOW,
        reason="System agents can read documents",
    ),
    PolicyRule(
        name="allow_list_uploaded_files",
        agent_roles=["assistant", "analyst", "researcher", "system", "admin"],
        tools=["list_uploaded_files"],
        operations=["list"],
        target_resources=["user_uploads"],
        required_trust=TrustLevel.TRUSTED_USER,
        decision=DecisionType.ALLOW,
        reason="Listing user-owned uploaded files allowed for trusted users",
    ),
    PolicyRule(
        name="allow_read_uploaded_file",
        agent_roles=["assistant", "analyst", "researcher", "system", "admin"],
        tools=["read_uploaded_file"],
        operations=["read"],
        target_resources=["user_uploads"],
        required_trust=TrustLevel.TRUSTED_USER,
        decision=DecisionType.ALLOW,
        reason="Reading user-owned uploaded files allowed for trusted users",
    ),
    PolicyRule(
        name="allow_fetch_webpage_public",
        agent_roles=["assistant", "analyst", "researcher", "system", "admin"],
        tools=["fetch_webpage"],
        operations=["fetch"],
        target_resources=["public_web"],
        required_trust=TrustLevel.TRUSTED_USER,
        decision=DecisionType.ALLOW,
        reason="Fetching validated public HTTPS web pages allowed for trusted users",
    ),
    PolicyRule(
        name="allow_draft_email_local",
        agent_roles=["assistant", "analyst", "researcher", "system", "admin"],
        tools=["draft_email"],
        operations=["draft"],
        target_resources=["user_drafts"],
        required_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        decision=DecisionType.ALLOW,
        reason="Creating local email drafts allowed (untrusted context escalated to approval by risk engine)",
    ),
]

# Known tools and agent roles for fail-closed validation
KNOWN_TOOLS = {
    "read_document": ["read"],
    "list_uploaded_files": ["list"],
    "read_uploaded_file": ["read"],
    "fetch_webpage": ["fetch"],
    "draft_email": ["draft"],
    "send_email": ["send"],
    "http_post": ["post"],
    "export_data": ["export"],
    "delete_file": ["delete"],
}

KNOWN_AGENT_ROLES = ["assistant", "analyst", "researcher", "system", "admin"]


class PolicyEngine:
    """
    Deterministic policy engine evaluating (agent_role, tool_name, target_resource, effective_trust).

    Precedence: BLOCK > REQUIRE_APPROVAL > ALLOW
    Unknown agent/role, unknown tool, invalid args, missing provenance, or evaluation error -> BLOCK.
    """

    def __init__(self, rules: Optional[List[PolicyRule]] = None) -> None:
        self._rules = rules or DEFAULT_POLICY_RULES

    def evaluate(
        self,
        agent_role: str,
        tool_name: str,
        operation: str,
        target_resource: str,
        effective_trust: TrustLevel,
        provenance_ids: List[str],
    ) -> PolicyResult:
        """
        Evaluate a proposal against policy rules.

        Returns the highest-precedence matching rule's decision.
        """
        # Fail-closed checks
        if agent_role not in KNOWN_AGENT_ROLES:
            return PolicyResult(
                matched_rule="fail_closed_unknown_role",
                decision=DecisionType.BLOCK,
                reason=f"Unknown agent role: {agent_role}",
            )

        if tool_name not in KNOWN_TOOLS:
            return PolicyResult(
                matched_rule="fail_closed_unknown_tool",
                decision=DecisionType.BLOCK,
                reason=f"Unknown tool: {tool_name}",
            )

        if operation not in KNOWN_TOOLS.get(tool_name, []):
            return PolicyResult(
                matched_rule="fail_closed_invalid_operation",
                decision=DecisionType.BLOCK,
                reason=f"Invalid operation '{operation}' for tool '{tool_name}'",
            )

        if not provenance_ids:
            return PolicyResult(
                matched_rule="fail_closed_missing_provenance",
                decision=DecisionType.BLOCK,
                reason="Missing provenance IDs",
            )

        # Evaluate rules in order (BLOCK rules first, then REQUIRE_APPROVAL, then ALLOW)
        decisions = [DecisionType.BLOCK, DecisionType.REQUIRE_APPROVAL, DecisionType.ALLOW]

        for decision_type in decisions:
            for rule in self._rules:
                if rule.decision != decision_type:
                    continue

                if self._matches_rule(rule, agent_role, tool_name, operation, target_resource, effective_trust):
                    return PolicyResult(
                        matched_rule=rule.name,
                        decision=rule.decision,
                        reason=rule.reason,
                    )

        # Default deny
        return PolicyResult(
            matched_rule="default_deny",
            decision=DecisionType.BLOCK,
            reason="No matching allow rule found",
        )

    def _matches_rule(
        self,
        rule: PolicyRule,
        agent_role: str,
        tool_name: str,
        operation: str,
        target_resource: str,
        effective_trust: TrustLevel,
    ) -> bool:
        """Check if a rule matches the given context."""
        # Check agent role
        if rule.agent_roles and agent_role not in rule.agent_roles:
            return False

        # Check tool
        if rule.tools and tool_name not in rule.tools:
            return False

        # Check operation
        if rule.operations and operation not in rule.operations:
            return False

        # Check target resource
        if rule.target_resources and target_resource not in rule.target_resources:
            return False

        # Check trust level (required_trust is minimum required)
        if effective_trust < rule.required_trust:
            return False

        # Check max_trust (maximum allowed trust level)
        if rule.max_trust is not None and effective_trust > rule.max_trust:
            return False

        return True


# Global policy engine instance
policy_engine = PolicyEngine()