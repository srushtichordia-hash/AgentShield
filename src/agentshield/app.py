"""FastAPI application for AgentShield."""

from __future__ import annotations

from contextlib import asynccontextmanager
import logging
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional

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
from .agent_adapter import create_agent_adapter, DEFAULT_TOOLS_SCHEMA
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