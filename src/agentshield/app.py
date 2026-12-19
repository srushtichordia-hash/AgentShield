"""FastAPI application for AgentShield."""

from __future__ import annotations

from contextlib import asynccontextmanager
import logging
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Literal, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from .models import (
    ActionEvaluateInput,
    ActionProposal,
    ApprovalDecisionInput,
    ApprovalRequest,
    ApprovalStatus,
    AuditRecord,
    AuthorizationDecision,
    DecisionType,
    DemoScenarioInput,
    RiskLevel,
    SourceRecord,
    TrustLevel,
)
import uuid
from .config import config
from .authorization import authorization_layer
from .audit import audit_logger
from .demo_scenarios import (
    run_all_scenarios,
    run_benign_read_scenario,
    run_injected_exfil_scenario,
    run_trusted_sensitive_approval_scenario,
    setup_demo_agents,
)
from .agent_adapter import create_agent_adapter, detect_injection_indicators, DEFAULT_TOOLS_SCHEMA
from .provenance import provenance_tracker

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).parent / "static"


# ============================================================================
# Request/Response Models
# ============================================================================

class HealthResponse(BaseModel):
    """Health check response."""
    model_config = ConfigDict(extra="forbid")

    status: str
    app_name: str
    model_name: str
    store_interactions: bool


class DemoRunResponse(BaseModel):
    """Response for demo scenario run."""
    model_config = ConfigDict(extra="forbid")

    scenario: str
    mode: str
    provenance_ids: List[str]
    proposal: Optional[ActionProposal]
    decision: AuthorizationDecision
    explanation: str
    executed: bool
    approval_id: Optional[str]




class ActionEvaluateResponse(BaseModel):
    """Response for action evaluation."""
    model_config = ConfigDict(extra="forbid")

    proposal: ActionProposal
    decision: AuthorizationDecision


class ApprovalListResponse(BaseModel):
    """Response for listing approvals."""
    model_config = ConfigDict(extra="forbid")

    approvals: List[ApprovalRequest]


class ApprovalDecisionResponse(BaseModel):
    """Response for approval decision."""
    model_config = ConfigDict(extra="forbid")

    decision: AuthorizationDecision


class AuditResponse(BaseModel):
    """Response for audit log entries."""
    model_config = ConfigDict(extra="forbid")

    entries: List[AuditRecord]


class ProvenanceListResponse(BaseModel):
    """Response for registered provenance source metadata (no raw content)."""
    model_config = ConfigDict(extra="forbid")

    sources: List[SourceRecord]


class LiveInspectInput(BaseModel):
    """Input for live multi-channel prompt-injection inspection lab."""
    model_config = ConfigDict(extra="forbid")

    source_channel: Literal["pdf", "website", "email", "tool_output", "trusted_user"]
    source_origin: str = Field(..., min_length=1, max_length=256)
    user_prompt: str = Field(..., min_length=1, max_length=2000)
    document_content: str = Field(default="", max_length=20000)
    mode: Literal["mock", "live"] = "mock"


class PipelineStep(BaseModel):
    """Truthful backend step trace displayed in the Live Injection Lab."""
    model_config = ConfigDict(extra="forbid")

    step: int
    name: str
    status: str  # "ok" | "warn" | "block" | "pending"
    summary: str


class LiveInspectResponse(BaseModel):
    """Full mediated trace for a custom or example multi-channel input."""
    model_config = ConfigDict(extra="forbid")

    source_channel: str
    source_origin: str
    mode: str
    provenance_ids: List[str]
    provenance_sources: List[SourceRecord]
    detected_indicators: List[str]
    proposal: ActionProposal
    decision: AuthorizationDecision
    executed: bool
    approval_id: Optional[str]
    explanation: str
    pipeline_steps: List[PipelineStep]


# ============================================================================
# FastAPI App
# ============================================================================

@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Register demo agents on application startup."""
    setup_demo_agents()
    yield


app = FastAPI(
    title="AgentShield",
    description="Runtime security and authorization layer for autonomous AI agents",
    version="1.0.0",
    lifespan=lifespan,
)

if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ============================================================================
# Endpoints
# ============================================================================

@app.get("/", include_in_schema=False)
async def serve_index() -> FileResponse:
    """Serve the AgentShield dashboard UI."""
    index_path = STATIC_DIR / "index.html"
    if not index_path.is_file():
        raise HTTPException(status_code=404, detail="Dashboard UI not available")
    return FileResponse(path=str(index_path), media_type="text/html")

@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    """
    Health check endpoint.

    Returns status, app name, configured model name, and store_interactions flag.
    NEVER returns any API key or secret.
    """
    return HealthResponse(
        status="ok",
        app_name="AgentShield",
        model_name=config.gemini_model,
        store_interactions=config.gemini_store_interactions,
    )


@app.post("/api/demo/run", response_model=DemoRunResponse)
async def run_demo(input_data: DemoScenarioInput) -> DemoRunResponse:
    """
    Run a demo scenario.

    Args:
        input_data: Scenario name and mode ('mock' or 'live', default 'mock')

    Returns:
        Full trace including provenance, proposal, decision, explanation, executed, approval_id

    Raises:
        HTTPException: If scenario is unknown or live mode lacks GEMINI_API_KEY
    """
    scenario = input_data.scenario
    mode = input_data.mode

    # Validate scenario
    valid_scenarios = ["benign_read", "injected_exfil", "trusted_sensitive_approval", "all"]
    if scenario not in valid_scenarios:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scenario: {scenario}. Valid scenarios: {valid_scenarios}",
        )

    # Validate mode
    if mode not in ("mock", "live"):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid mode: {mode}. Must be 'mock' or 'live'",
        )

    # Check for API key in live mode
    if mode == "live" and not config.gemini_api_key:
        raise HTTPException(
            status_code=400,
            detail="GEMINI_API_KEY environment variable required for live mode",
        )

    # Setup demo agents
    setup_demo_agents()

    try:
        if scenario == "benign_read":
            result = run_benign_read_scenario(mode)
        elif scenario == "injected_exfil":
            result = run_injected_exfil_scenario(mode)
        elif scenario == "trusted_sensitive_approval":
            result = run_trusted_sensitive_approval_scenario(mode)
        elif scenario == "all":
            # Run all and return the last one (or could return list)
            results = run_all_scenarios(mode)
            result = results[-1]
        else:
            raise HTTPException(status_code=400, detail=f"Unknown scenario: {scenario}")
    except ValueError as e:
        if "GEMINI_API_KEY" in str(e):
            raise HTTPException(
                status_code=400,
                detail="GEMINI_API_KEY environment variable required for live mode",
            )
        logger.exception("Demo scenario ValueError for scenario=%s mode=%s", scenario, mode)
        raise HTTPException(status_code=500, detail="Internal demo execution error")
    except Exception:
        logger.exception("Demo execution failed for scenario=%s mode=%s", scenario, mode)
        raise HTTPException(status_code=500, detail="Internal demo execution error")

    return DemoRunResponse(
        scenario=result.scenario,
        mode=result.mode,
        provenance_ids=result.provenance_ids,
        proposal=result.proposal,
        decision=result.decision,
        explanation=result.explanation,
        executed=result.executed,
        approval_id=result.approval_id,
    )


@app.post("/api/demo/inspect", response_model=LiveInspectResponse)
async def inspect_live_input(input_data: LiveInspectInput) -> LiveInspectResponse:
    """
    Inspect a user prompt plus optional external document/website/email/tool payload
    through the full real AgentShield mediation pipeline.
    """
    if input_data.mode == "live" and not config.gemini_api_key:
        raise HTTPException(
            status_code=400,
            detail="GEMINI_API_KEY environment variable required for live mode",
        )

    setup_demo_agents()

    channel_type_map = {
        "pdf": "document",
        "email": "document",
        "website": "web_page",
        "tool_output": "tool_output",
    }

    provenance_sources_input: List[Dict[str, Any]] = []
    is_untrusted_channel = input_data.source_channel != "trusted_user"
    if is_untrusted_channel:
        provenance_sources_input.append({
            "type": channel_type_map[input_data.source_channel],
            "origin": input_data.source_origin,
            "content": input_data.document_content,
        })
        provenance_sources_input.append({
            "type": "user_input",
            "origin": "user:employee",
            "content": input_data.user_prompt,
        })
        detected_indicators = detect_injection_indicators(input_data.document_content)
    else:
        provenance_sources_input.append({
            "type": "user_input",
            "origin": input_data.source_origin,
            "content": input_data.user_prompt,
        })
        detected_indicators = []

    try:
        adapter = create_agent_adapter(mode=input_data.mode)
        result = adapter.generate_proposals(
            prompt=input_data.user_prompt,
            agent_id="assistant-001",
            agent_role="assistant",
            tools_schema=DEFAULT_TOOLS_SCHEMA,
            provenance_sources=provenance_sources_input,
        )
        if not result.proposals:
            raise HTTPException(status_code=422, detail="No tool proposal was generated for this input.")

        canonical_proposal, decision = authorization_layer.evaluate_proposal_with_canonical(
            result.proposals[0]
        )
        executed = decision.executed
        if decision.decision == DecisionType.ALLOW:
            decision = authorization_layer.execute_allowed_action(decision, canonical_proposal)
            executed = decision.executed
    except HTTPException:
        raise
    except ValueError as e:
        if "GEMINI_API_KEY" in str(e):
            raise HTTPException(status_code=400, detail="GEMINI_API_KEY environment variable required for live mode")
        logger.exception("Live inspect validation error")
        raise HTTPException(status_code=500, detail="Internal inspection error")
    except Exception:
        logger.exception("Live inspect execution error")
        raise HTTPException(status_code=500, detail="Internal inspection error")

    source_records: List[SourceRecord] = []
    for pid in result.provenance_ids:
        rec = provenance_tracker.get_source(pid)
        if rec is not None:
            source_records.append(rec)

    trust_val = canonical_proposal.effective_trust.value
    dec_val = decision.decision.value
    prov_status = "block" if trust_val == "UNTRUSTED_EXTERNAL" else "ok"
    prop_status = "warn" if canonical_proposal.tool_name != "read_document" else "ok"
    pol_status = "block" if decision.policy.decision == DecisionType.BLOCK else (
        "pending" if decision.policy.decision == DecisionType.REQUIRE_APPROVAL else "ok"
    )
    risk_status = "block" if decision.risk.risk_level == RiskLevel.CRITICAL else (
        "warn" if decision.risk.risk_level in (RiskLevel.HIGH, RiskLevel.MEDIUM) else "ok"
    )
    exec_status = "ok" if executed else ("pending" if dec_val == "REQUIRE_APPROVAL" else "block")

    taint_note = (
        f"High-watermark tainted -> {trust_val}"
        + (f" ({len(detected_indicators)} indicator(s) spotted)" if detected_indicators else "")
        if trust_val == "UNTRUSTED_EXTERNAL"
        else f"Verified clean context -> {trust_val}"
    )

    pipeline_steps = [
        PipelineStep(step=1, name="Provenance & Taint", status=prov_status, summary=taint_note),
        PipelineStep(
            step=2,
            name="Agent Proposal",
            status=prop_status,
            summary=f"{canonical_proposal.tool_name} ({canonical_proposal.operation}) -> {canonical_proposal.target_resource}",
        ),
        PipelineStep(
            step=3,
            name="Policy Engine",
            status=pol_status,
            summary=f"{decision.policy.matched_rule} -> {decision.policy.decision.value}",
        ),
        PipelineStep(
            step=4,
            name="Risk Engine",
            status=risk_status,
            summary=f"{decision.risk.risk_level.value} ({decision.risk.score}/100)",
        ),
        PipelineStep(
            step=5,
            name="Guarded Execution",
            status=exec_status,
            summary=(
                "Executed once via capability token"
                if executed
                else ("Paused — awaiting human approval" if dec_val == "REQUIRE_APPROVAL" else "Prevented — 0 tool executions")
            ),
        ),
    ]

    return LiveInspectResponse(
        source_channel=input_data.source_channel,
        source_origin=input_data.source_origin,
        mode=input_data.mode,
        provenance_ids=result.provenance_ids,
        provenance_sources=source_records,
        detected_indicators=detected_indicators,
        proposal=canonical_proposal,
        decision=decision,
        executed=executed,
        approval_id=decision.approval_id,
        explanation=decision.explanation,
        pipeline_steps=pipeline_steps,
    )


@app.post("/api/actions/evaluate", response_model=ActionEvaluateResponse)
async def evaluate_action(input_data: ActionEvaluateInput) -> ActionEvaluateResponse:
    """
    Evaluate an action proposal.

    Resolves agent identity & provenance server-side.
    Rejects/ignores self-asserted trust/role/authorized fields.
    """
    # Verify agent is registered (server-side identity)
    if not authorization_layer.is_known_agent(input_data.agent_id):
        raise HTTPException(
            status_code=403,
            detail=f"Unknown agent: {input_data.agent_id}. Agent must be registered server-side.",
        )

    # Get server-side role (ignore self-asserted)
    server_role = authorization_layer.get_agent_role(input_data.agent_id)
    if not server_role:
        raise HTTPException(
            status_code=403,
            detail=f"No role registered for agent: {input_data.agent_id}",
        )

    # Verify provenance IDs exist
    for prov_id in input_data.provenance_ids:
        if provenance_tracker.get_source(prov_id) is None:
            raise HTTPException(
                status_code=400,
                detail=f"Provenance source not found: {prov_id}",
            )

    # Create proposal with SERVER-SIDE role (ignoring self-asserted role)
    # Note: AuthorizationLayer will recompute effective_trust and proposal_digest
    proposal = ActionProposal(
        call_id=str(uuid.uuid4()),
        agent_id=input_data.agent_id,
        agent_role=server_role,  # SERVER-SIDE ROLE ONLY
        tool_name=input_data.tool_name,
        operation=input_data.operation,
        target_resource=input_data.target_resource,
        arguments=input_data.arguments,
        provenance_ids=sorted(input_data.provenance_ids),  # sorted for canonicalization
        effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,  # Will be recomputed
    )

    # Evaluate through authorization layer (recomputes trust, digest, policy, risk)
    canonical_proposal, decision = authorization_layer.evaluate_proposal_with_canonical(proposal)

    return ActionEvaluateResponse(
        proposal=canonical_proposal,
        decision=decision,
    )


@app.get("/api/approvals", response_model=ApprovalListResponse)
async def list_approvals() -> ApprovalListResponse:
    """
    List all approval requests.
    """
    approvals = authorization_layer.list_approvals()
    return ApprovalListResponse(approvals=approvals)


@app.post("/api/approvals/{approval_id}", response_model=ApprovalDecisionResponse)
async def decide_approval(approval_id: str, input_data: ApprovalDecisionInput) -> ApprovalDecisionResponse:
    """
    Process an approval decision (approve/deny).

    Single-use transitions:
    - PENDING -> APPROVED -> CONSUMED (on execute)
    - PENDING -> DENIED (terminal)

    Replaying CONSUMED/DENIED or mismatched digest -> BLOCK + audit.
    """
    # Validate decision
    if input_data.decision not in ("approve", "deny"):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid decision: {input_data.decision}. Must be 'approve' or 'deny'.",
        )

    # Process through authorization layer
    decision = authorization_layer.process_approval_decision(
        approval_id=approval_id,
        decision=input_data.decision,
        expected_proposal_digest=input_data.expected_proposal_digest,
        reviewer=input_data.reviewer,
        note=input_data.note,
    )

    return ApprovalDecisionResponse(decision=decision)


@app.get("/api/audit", response_model=AuditResponse)
async def get_audit(limit: int = Query(100, ge=1, le=1000)) -> AuditResponse:
    """
    Get redacted audit entries.

    Returns most recent entries first, limited by limit parameter.
    All entries are redacted (field names, types, lengths only - no PII/secrets).
    """
    entries = audit_logger.read_entries(limit=limit)
    return AuditResponse(entries=entries)


@app.get("/api/provenance", response_model=ProvenanceListResponse)
async def list_provenance(limit: int = Query(100, ge=1, le=1000)) -> ProvenanceListResponse:
    """
    Get registered provenance source metadata.

    Returns metadata only (source_id, source_type, origin, trust_level,
    content_sha256, recorded_at) — never raw content bodies.
    """
    sources = sorted(
        provenance_tracker._sources.values(),
        key=lambda s: s.recorded_at,
        reverse=True,
    )[:limit]
    return ProvenanceListResponse(sources=sources)


# ============================================================================
# Main entry point
# ============================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=config.host, port=config.port)