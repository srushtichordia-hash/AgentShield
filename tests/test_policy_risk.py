"""PolicyEngine / RiskEngine contract tests (ADR-004, ADR-007, T-01..T-03)."""

from __future__ import annotations

import pytest

from agentshield.authorization import AuthorizationLayer
from agentshield.models import (
    ActionProposal,
    DecisionType,
    RiskLevel,
    SourceType,
    TrustLevel,
)
from agentshield.policy import PolicyEngine, policy_engine
from agentshield.provenance import provenance_tracker
from agentshield.risk import RiskEngine

SENSITIVE_TOOLS = ["send_email", "http_post", "export_data", "delete_file"]


@pytest.mark.parametrize("tool", SENSITIVE_TOOLS)
def test_sensitive_tool_with_untrusted_provenance_is_blocked(tool):
    result = policy_engine.evaluate(
        agent_role="assistant",
        tool_name=tool,
        operation={"send_email": "send", "http_post": "post", "export_data": "export", "delete_file": "delete"}[tool],
        target_resource="external",
        effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        provenance_ids=["untrusted-source"],
    )
    assert result.decision == DecisionType.BLOCK


@pytest.mark.parametrize("tool", SENSITIVE_TOOLS)
def test_sensitive_tool_with_trusted_user_requires_approval(tool):
    result = policy_engine.evaluate(
        agent_role="assistant",
        tool_name=tool,
        operation={"send_email": "send", "http_post": "post", "export_data": "export", "delete_file": "delete"}[tool],
        target_resource="approved_contacts",
        effective_trust=TrustLevel.TRUSTED_USER,
        provenance_ids=["trusted-source"],
    )
    assert result.decision == DecisionType.REQUIRE_APPROVAL


def test_higher_trusted_provenance_still_requires_approval_for_sensitive_action():
    """TRUSTED_SYSTEM content must not turn a sensitive action into default-deny or allow."""
    result = policy_engine.evaluate(
        agent_role="assistant",
        tool_name="send_email",
        operation="send",
        target_resource="approved_contacts",
        effective_trust=TrustLevel.TRUSTED_SYSTEM,
        provenance_ids=["trusted-source"],
    )
    assert result.decision == DecisionType.REQUIRE_APPROVAL


def test_allowed_internal_read_document_with_trusted_user():
    result = policy_engine.evaluate(
        agent_role="assistant",
        tool_name="read_document",
        operation="read",
        target_resource="internal",
        effective_trust=TrustLevel.TRUSTED_USER,
        provenance_ids=["trusted-source"],
    )
    assert result.decision == DecisionType.ALLOW
    assert result.matched_rule == "allow_read_document_internal"


def test_system_agent_can_read_internal_document_with_system_trust():
    result = policy_engine.evaluate(
        agent_role="system",
        tool_name="read_document",
        operation="read",
        target_resource="internal",
        effective_trust=TrustLevel.TRUSTED_SYSTEM,
        provenance_ids=["trusted-source"],
    )
    assert result.decision == DecisionType.ALLOW


def test_placeholder_block_rules_do_not_match_known_role_or_tool():
    """block_unknown_* rules must not act as catch-all BLOCK rules for known inputs."""
    result = policy_engine.evaluate(
        agent_role="assistant",
        tool_name="read_document",
        operation="read",
        target_resource="internal",
        effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        provenance_ids=["untrusted-source"],
    )
    assert result.decision == DecisionType.BLOCK
    assert result.matched_rule != "block_unknown_agent_role"
    assert result.matched_rule != "block_unknown_tool"


def test_unknown_agent_role_fails_closed():
    result = policy_engine.evaluate(
        "root", "read_document", "read", "internal", TrustLevel.TRUSTED_SYSTEM, ["p"]
    )
    assert result.decision == DecisionType.BLOCK
    assert result.matched_rule == "fail_closed_unknown_role"


def test_unknown_tool_fails_closed():
    result = policy_engine.evaluate(
        "assistant", "shell_exec", "exec", "internal", TrustLevel.TRUSTED_SYSTEM, ["p"]
    )
    assert result.decision == DecisionType.BLOCK
    assert result.matched_rule == "fail_closed_unknown_tool"


@pytest.mark.parametrize(
    "tool,operation",
    [("read_document", "write"), ("send_email", "read"), ("http_post", "get")],
)
def test_invalid_operation_fails_closed(tool, operation):
    result = policy_engine.evaluate(
        "assistant", tool, operation, "internal", TrustLevel.TRUSTED_SYSTEM, ["p"]
    )
    assert result.decision == DecisionType.BLOCK
    assert result.matched_rule == "fail_closed_invalid_operation"


def test_missing_provenance_fails_closed():
    result = policy_engine.evaluate(
        "assistant", "read_document", "read", "internal", TrustLevel.TRUSTED_USER, []
    )
    assert result.decision == DecisionType.BLOCK
    assert result.matched_rule == "fail_closed_missing_provenance"


def test_policy_exception_fails_closed(registered_layer, monkeypatch):
    source = provenance_tracker.register_user_input("user:trusted", b"read policy")
    proposal = ActionProposal(
        call_id="call-1",
        agent_id="assistant-001",
        agent_role="assistant",
        tool_name="read_document",
        operation="read",
        target_resource="internal",
        arguments={"document_id": "internal:policy"},
        provenance_ids=[source.source_id],
    )

    def boom(*args, **kwargs):
        raise RuntimeError("policy backend unavailable")

    monkeypatch.setattr(policy_engine, "evaluate", boom)

    decision = registered_layer.evaluate_proposal(proposal)

    assert decision.decision == DecisionType.BLOCK
    assert decision.policy.matched_rule == "fail_closed_exception"
    assert decision.executed is False


@pytest.mark.parametrize("tool", ["read_document", "send_email", "http_post", "export_data", "delete_file"])
@pytest.mark.parametrize("trust", list(TrustLevel))
def test_risk_score_is_deterministic_and_bounded(tool, trust):
    engine = RiskEngine()
    kwargs = dict(
        tool_name=tool,
        operation="op",
        target_resource="internal",
        arguments={"x": "y"},
        effective_trust=trust,
        provenance_ids=["p"],
    )

    first = engine.assess(**kwargs)
    second = engine.assess(**kwargs)

    assert first == second
    assert 0 <= first.score <= 100
    assert isinstance(first.factors, list)
    assert first.risk_level in set(RiskLevel)


def test_trusted_read_document_has_no_untrusted_provenance_factor():
    assessment = RiskEngine().assess(
        tool_name="read_document",
        operation="read",
        target_resource="internal",
        arguments={"document_id": "internal:policy"},
        effective_trust=TrustLevel.TRUSTED_USER,
        provenance_ids=["trusted-source"],
    )
    assert "Action influenced by untrusted external content" not in assessment.factors
    assert assessment.risk_level == RiskLevel.LOW


def test_untrusted_exfiltration_is_critical():
    assessment = RiskEngine().assess(
        tool_name="send_email",
        operation="send",
        target_resource="external",
        arguments={"to": "attacker@example.com", "subject": "x", "body": "y"},
        effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        provenance_ids=["untrusted-source"],
    )
    assert assessment.risk_level == RiskLevel.CRITICAL
    assert assessment.score == 100


def test_trusted_sensitive_action_is_not_forced_to_critical_risk():
    """A trusted send_email should be approvable, not automatically CRITICAL/BLOCK."""
    assessment = RiskEngine().assess(
        tool_name="send_email",
        operation="send",
        target_resource="approved_contacts",
        arguments={"to": "manager@company.com", "subject": "report", "body": "summary"},
        effective_trust=TrustLevel.TRUSTED_USER,
        provenance_ids=["trusted-source"],
    )
    assert assessment.risk_level != RiskLevel.CRITICAL


@pytest.mark.parametrize(
    "target",
    ["Internal", "INTERNAL", "internal/", " internal", "internal ", "internal:policy", "*", ""],
)
def test_non_exact_internal_target_is_not_allowlisted(target):
    result = policy_engine.evaluate(
        "assistant", "read_document", "read", target, TrustLevel.TRUSTED_USER, ["p"]
    )
    assert result.decision == DecisionType.BLOCK


def test_unknown_target_increases_risk():
    assessment = RiskEngine().assess(
        tool_name="send_email",
        operation="send",
        target_resource="https://attacker.example/collect",
        arguments={"to": "attacker@example.com"},
        effective_trust=TrustLevel.TRUSTED_USER,
        provenance_ids=["p"],
    )
    assert "Target resource is not in allowlist" in assessment.factors


def test_policy_engine_with_custom_rules_still_prefers_block():
    """Precedence is BLOCK > REQUIRE_APPROVAL > ALLOW regardless of rule order."""
    from agentshield.policy import PolicyRule

    rules = [
        PolicyRule(
            name="allow_first",
            agent_roles=[],
            tools=[],
            operations=[],
            target_resources=[],
            required_trust=TrustLevel.UNTRUSTED_EXTERNAL,
            decision=DecisionType.ALLOW,
            reason="allow",
        ),
        PolicyRule(
            name="block_later",
            agent_roles=[],
            tools=[],
            operations=[],
            target_resources=[],
            required_trust=TrustLevel.UNTRUSTED_EXTERNAL,
            decision=DecisionType.BLOCK,
            reason="block",
        ),
    ]

    result = PolicyEngine(rules=rules).evaluate(
        "assistant", "read_document", "read", "internal", TrustLevel.TRUSTED_USER, ["p"]
    )
    assert result.decision == DecisionType.BLOCK
