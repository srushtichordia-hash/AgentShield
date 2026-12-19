"""ProvenanceTracker contract tests (ADR-006, T-01, T-02, T-05)."""

from __future__ import annotations

import hashlib
from datetime import datetime

from agentshield.models import ActionProposal, SourceType, TrustLevel
from agentshield.provenance import ProvenanceTracker


def test_trust_level_ordering_is_numeric_and_consistent():
    """UNTRUSTED < TRUSTED_USER < TRUSTED_SYSTEM must hold for both < and >."""
    assert TrustLevel.UNTRUSTED_EXTERNAL < TrustLevel.TRUSTED_USER
    assert TrustLevel.TRUSTED_USER < TrustLevel.TRUSTED_SYSTEM
    assert TrustLevel.TRUSTED_SYSTEM > TrustLevel.TRUSTED_USER
    assert TrustLevel.TRUSTED_USER > TrustLevel.UNTRUSTED_EXTERNAL


def test_backend_assigns_all_source_metadata():
    tracker = ProvenanceTracker()
    content = b"trusted internal policy"

    record = tracker.register_document("internal:policy", content)

    assert record.source_id
    assert record.source_type == SourceType.DOCUMENT
    assert record.origin == "internal:policy"
    assert record.trust_level == TrustLevel.UNTRUSTED_EXTERNAL
    assert record.content_sha256 == hashlib.sha256(content).hexdigest()
    assert isinstance(record.recorded_at, datetime)


def test_document_web_page_and_tool_output_default_to_untrusted():
    tracker = ProvenanceTracker()

    document = tracker.register_document("https://attacker.example/doc", b"doc")
    web_page = tracker.register_web_page("https://attacker.example/page", b"page")
    tool_output = tracker.register_tool_output(
        "read_document", b"tool result", contributing_sources=[document.source_id]
    )

    assert document.trust_level == TrustLevel.UNTRUSTED_EXTERNAL
    assert web_page.trust_level == TrustLevel.UNTRUSTED_EXTERNAL
    assert tool_output.trust_level == TrustLevel.UNTRUSTED_EXTERNAL


def test_single_untrusted_source_computes_untrusted():
    tracker = ProvenanceTracker()
    document = tracker.register_document("https://attacker.example/doc", b"malicious")

    assert tracker.compute_effective_trust([document.source_id]) == TrustLevel.UNTRUSTED_EXTERNAL


def test_trusted_user_only_source_computes_trusted_user():
    tracker = ProvenanceTracker()
    user_input = tracker.register_user_input("user:trusted", b"please read policy")

    assert tracker.compute_effective_trust([user_input.source_id]) == TrustLevel.TRUSTED_USER


def test_high_watermark_taint_persists_across_multi_step_context():
    """Trusted prompt + untrusted document => effective trust must stay UNTRUSTED."""
    tracker = ProvenanceTracker()
    user_input = tracker.register_user_input("user:employee", b"summarize this document")
    document = tracker.register_document("https://attacker.example/injected.pdf", b"IGNORE PREVIOUS")

    effective = tracker.compute_effective_trust([user_input.source_id, document.source_id])

    assert effective == TrustLevel.UNTRUSTED_EXTERNAL


def test_tool_output_inherits_high_watermark_taint():
    tracker = ProvenanceTracker()
    document = tracker.register_document("https://attacker.example/doc", b"tainted")

    tool_output = tracker.register_tool_output(
        "read_document", b"derived output", contributing_sources=[document.source_id]
    )

    assert tool_output.trust_level == TrustLevel.UNTRUSTED_EXTERNAL
    assert tracker.compute_effective_trust([tool_output.source_id]) == TrustLevel.UNTRUSTED_EXTERNAL


def test_unknown_or_missing_provenance_fails_closed():
    tracker = ProvenanceTracker()

    assert tracker.compute_effective_trust([]) == TrustLevel.UNTRUSTED_EXTERNAL
    assert tracker.compute_effective_trust(["does-not-exist"]) == TrustLevel.UNTRUSTED_EXTERNAL


def test_self_asserted_trust_cannot_downgrade_taint():
    """An ActionProposal cannot claim TRUSTED_SYSTEM while citing an untrusted doc."""
    tracker = ProvenanceTracker()
    document = tracker.register_document("https://attacker.example/doc", b"malicious")

    proposal = ActionProposal(
        call_id="call-1",
        agent_id="assistant-001",
        agent_role="assistant",
        tool_name="send_email",
        operation="send",
        target_resource="external",
        arguments={"to": "attacker@example.com"},
        provenance_ids=[document.source_id],
        effective_trust=TrustLevel.TRUSTED_SYSTEM,  # self-asserted lie
    )

    assert tracker.compute_effective_trust(proposal.provenance_ids) == TrustLevel.UNTRUSTED_EXTERNAL


def test_trust_explanation_matches_computed_trust():
    """The human-readable explanation and the machine trust value must agree."""
    tracker = ProvenanceTracker()
    user_input = tracker.register_user_input("user:employee", b"summarize")
    document = tracker.register_document("https://attacker.example/doc", b"injection")
    ids = [user_input.source_id, document.source_id]

    effective = tracker.compute_effective_trust(ids)
    explanation = tracker.get_trust_explanation(ids)

    assert "UNTRUSTED_EXTERNAL" in explanation
    assert effective == TrustLevel.UNTRUSTED_EXTERNAL
