"""FastAPI application for AgentShield."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta
import logging
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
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
    AuthContext,
    AuthorizationDecision,
    ChatMessage,
    ChatSession,
    DecisionType,
    DemoScenarioInput,
    OrchestratorTurnResult,
    RiskLevel,
    SessionRecord,
    SourceRecord,
    ToolEventRecord,
    TrustLevel,
)
import uuid
from . import config as config_module
from .auth import (
    _log_security_event,
    auth_service,
    require_auth,
    require_auth_and_csrf,
)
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
from .orchestrator import SessionConflictError, agent_orchestrator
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


class ChatSessionCreateInput(BaseModel):
    """Input for creating a conversational orchestrator session (Issue #15)."""
    model_config = ConfigDict(extra="forbid")

    title: Optional[str] = Field(default="New Chat", max_length=120)
    mode: Optional[Literal["mock", "live"]] = None


class ChatSessionCreateResponse(BaseModel):
    """Response for creating a conversational orchestrator session."""
    model_config = ConfigDict(extra="forbid")

    session: ChatSession
    is_mock: bool


class ChatSessionListResponse(BaseModel):
    """Response for listing conversational orchestrator sessions."""
    model_config = ConfigDict(extra="forbid")

    sessions: List[ChatSession]


class ChatSessionDetailResponse(BaseModel):
    """Response for reading full state of a conversational orchestrator session."""
    model_config = ConfigDict(extra="forbid")

    session: ChatSession
    messages: List[ChatMessage]
    tool_events: List[ToolEventRecord]
    provenance_sources: List[SourceRecord]
    pending_approval: Optional[ApprovalRequest] = None
    is_mock: bool


class ChatMessageInput(BaseModel):
    """Input for sending a user message to an orchestrated chat session."""
    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=1, max_length=4000)
    max_steps: Optional[int] = Field(default=None, ge=1, le=20)


class LoginInput(BaseModel):
    """Input for password-based authentication."""
    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=512)


class AuthContextResponse(BaseModel):
    """Safe authentication context response (never exposes raw session token or password hash)."""
    model_config = ConfigDict(extra="forbid")

    user_id: str
    username: str
    session_id: str
    agent_id: str
    agent_role: str
    csrf_token: str
    expires_at: datetime
    idle_expires_at: datetime


class LogoutResponse(BaseModel):
    """Response for session logout."""
    model_config = ConfigDict(extra="forbid")

    status: str
    revoked_count: Optional[int] = None


def _session_to_auth_response(session: SessionRecord) -> AuthContextResponse:
    idle_delta = timedelta(seconds=config_module.config.session_idle_timeout_seconds)
    idle_expires_at = min(session.expires_at, session.last_seen_at + idle_delta)
    return AuthContextResponse(
        user_id=session.user_id,
        username=session.username,
        session_id=session.session_id,
        agent_id=session.agent_id,
        agent_role=session.agent_role,
        csrf_token=session.csrf_token,
        expires_at=session.expires_at,
        idle_expires_at=idle_expires_at,
    )


def _auth_context_to_response(auth: AuthContext) -> AuthContextResponse:
    return AuthContextResponse(
        user_id=auth.user_id,
        username=auth.username,
        session_id=auth.session_id,
        agent_id=auth.agent_id,
        agent_role=auth.agent_role,
        csrf_token=auth.csrf_token,
        expires_at=auth.expires_at,
        idle_expires_at=auth.idle_expires_at,
    )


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
        model_name=config_module.config.gemini_model,
        store_interactions=config_module.config.gemini_store_interactions,
    )


@app.post("/api/auth/login", response_model=AuthContextResponse)
async def login(
    input_data: LoginInput,
    request: Request,
    response: Response,
) -> AuthContextResponse:
    """Authenticate with username/password and issue a hardened HttpOnly session cookie."""
    auth_service.validate_origin_header(request)
    existing_raw_token = request.cookies.get(config_module.config.session_cookie_name)
    try:
        session, raw_token = auth_service.login_with_password(
            input_data.username,
            input_data.password,
            existing_raw_token=existing_raw_token,
        )
    except ValueError:
        _log_security_event(
            policy_rule="auth_login_failed",
            explanation="BLOCKED: Invalid login credentials",
            agent_id="anonymous",
            tool_name="auth_login",
            target_resource="session",
            risk_level=RiskLevel.HIGH,
            risk_factors=["invalid_credentials"],
        )
        raise HTTPException(status_code=401, detail="Invalid credentials")

    auth_service.set_session_cookie(response, raw_token)
    return _session_to_auth_response(session)


@app.post("/api/auth/dev-login", response_model=AuthContextResponse)
async def dev_login(
    request: Request,
    response: Response,
) -> AuthContextResponse:
    """Opt-in non-admin demo login (disabled unless AGENTSHIELD_DEV_DEMO_LOGIN=true)."""
    auth_service.validate_origin_header(request)
    existing_raw_token = request.cookies.get(config_module.config.session_cookie_name)
    try:
        session, raw_token = auth_service.login_dev_demo(
            existing_raw_token=existing_raw_token,
        )
    except PermissionError:
        _log_security_event(
            policy_rule="dev_login_disabled",
            explanation="BLOCKED: Dev demo login attempt while disabled",
            agent_id="anonymous",
            tool_name="auth_dev_login",
            target_resource="session",
            risk_level=RiskLevel.MEDIUM,
            risk_factors=["dev_login_disabled"],
        )
        raise HTTPException(status_code=403, detail="Dev demo login is disabled")

    auth_service.set_session_cookie(response, raw_token)
    return _session_to_auth_response(session)


@app.get("/api/auth/me", response_model=AuthContextResponse)
async def auth_me(auth: AuthContext = Depends(require_auth)) -> AuthContextResponse:
    """Return the authenticated session context and current CSRF token."""
    return _auth_context_to_response(auth)


@app.post("/api/auth/rotate", response_model=AuthContextResponse)
async def rotate_session(
    response: Response,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> AuthContextResponse:
    """Atomically rotate the current session to a fresh ID, cookie token, and CSRF token."""
    try:
        new_session, raw_token = auth_service.rotate_current_session(auth)
    except ValueError:
        raise HTTPException(status_code=401, detail="Authentication required")

    auth_service.set_session_cookie(response, raw_token)
    return _session_to_auth_response(new_session)


@app.post("/api/auth/logout", response_model=LogoutResponse)
async def logout(
    response: Response,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> LogoutResponse:
    """Revoke the current session and clear the session cookie."""
    auth_service.logout_session(auth)
    auth_service.clear_session_cookie(response)
    return LogoutResponse(status="logged_out")


@app.post("/api/auth/logout-all", response_model=LogoutResponse)
async def logout_all(
    response: Response,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> LogoutResponse:
    """Revoke all active sessions for the authenticated user and clear the cookie."""
    revoked_count = auth_service.logout_all_sessions(auth)
    auth_service.clear_session_cookie(response)
    return LogoutResponse(status="logged_out", revoked_count=revoked_count)


@app.post("/api/demo/run", response_model=DemoRunResponse)
async def run_demo(
    input_data: DemoScenarioInput,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> DemoRunResponse:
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
    if mode == "live" and not config_module.config.gemini_api_key:
        raise HTTPException(
            status_code=400,
            detail="GEMINI_API_KEY environment variable required for live mode",
        )

    # Setup demo agents
    setup_demo_agents()

    try:
        if scenario == "benign_read":
            result = run_benign_read_scenario(
                mode,
                owner_user_id=auth.user_id,
                owner_session_id=auth.session_id,
            )
        elif scenario == "injected_exfil":
            result = run_injected_exfil_scenario(
                mode,
                owner_user_id=auth.user_id,
                owner_session_id=auth.session_id,
            )
        elif scenario == "trusted_sensitive_approval":
            result = run_trusted_sensitive_approval_scenario(
                mode,
                owner_user_id=auth.user_id,
                owner_session_id=auth.session_id,
            )
        elif scenario == "all":
            # Run all and return the last one (or could return list)
            results = run_all_scenarios(
                mode,
                owner_user_id=auth.user_id,
                owner_session_id=auth.session_id,
            )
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
async def inspect_live_input(
    input_data: LiveInspectInput,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> LiveInspectResponse:
    """
    Inspect a user prompt plus optional external document/website/email/tool payload
    through the full real AgentShield mediation pipeline.
    """
    if input_data.mode == "live" and not config_module.config.gemini_api_key:
        raise HTTPException(
            status_code=400,
            detail="GEMINI_API_KEY environment variable required for live mode",
        )

    setup_demo_agents()
    if not authorization_layer.is_known_agent(auth.agent_id):
        raise HTTPException(
            status_code=403,
            detail=f"Unknown agent: {auth.agent_id}. Agent must be registered server-side.",
        )
    server_role = authorization_layer.get_agent_role(auth.agent_id)
    if not server_role:
        raise HTTPException(
            status_code=403,
            detail=f"No role registered for agent: {auth.agent_id}",
        )
    if server_role != auth.agent_role:
        _log_security_event(
            policy_rule="agent_role_mismatch_blocked",
            explanation="BLOCKED: Authenticated session role does not match server registry",
            agent_id=auth.agent_id,
            tool_name="demo_inspect",
            target_resource=input_data.source_origin,
            risk_level=RiskLevel.CRITICAL,
            risk_factors=["agent_role_mismatch"],
            owner_user_id=auth.user_id,
            owner_session_id=auth.session_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Authenticated session role mismatch",
        )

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
            agent_id=auth.agent_id,
            agent_role=auth.agent_role,
            tools_schema=DEFAULT_TOOLS_SCHEMA,
            provenance_sources=provenance_sources_input,
        )
        for pid in result.provenance_ids:
            provenance_tracker.bind_source_owner(
                pid,
                owner_user_id=auth.user_id,
                owner_session_id=auth.session_id,
            )
        if not result.proposals:
            raise HTTPException(status_code=422, detail="No tool proposal was generated for this input.")

        canonical_proposal, decision = authorization_layer.evaluate_proposal_with_canonical(
            result.proposals[0],
            owner_user_id=auth.user_id,
            owner_session_id=auth.session_id,
        )
        executed = decision.executed
        if decision.decision == DecisionType.ALLOW:
            decision = authorization_layer.execute_allowed_action(
                decision,
                canonical_proposal,
                owner_user_id=auth.user_id,
                owner_session_id=auth.session_id,
            )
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
async def evaluate_action(
    input_data: ActionEvaluateInput,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> ActionEvaluateResponse:
    """
    Evaluate an action proposal.

    Resolves agent identity & provenance server-side from the authenticated session.
    Rejects cross-agent spoofing and cross-user provenance access.
    """
    # Prevent caller from spoofing another agent's identity
    if input_data.agent_id is not None and input_data.agent_id != auth.agent_id:
        _log_security_event(
            policy_rule="agent_identity_spoof_blocked",
            explanation="BLOCKED: Caller agent_id does not match authenticated session",
            agent_id=auth.agent_id,
            tool_name=input_data.tool_name,
            target_resource=input_data.target_resource,
            risk_level=RiskLevel.CRITICAL,
            risk_factors=["agent_identity_spoof"],
            owner_user_id=auth.user_id,
            owner_session_id=auth.session_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Caller agent_id does not match authenticated session",
        )

    # Verify authenticated agent is registered (server-side identity)
    if not authorization_layer.is_known_agent(auth.agent_id):
        raise HTTPException(
            status_code=403,
            detail=f"Unknown agent: {auth.agent_id}. Agent must be registered server-side.",
        )

    server_role = authorization_layer.get_agent_role(auth.agent_id)
    if not server_role:
        raise HTTPException(
            status_code=403,
            detail=f"No role registered for agent: {auth.agent_id}",
        )
    if server_role != auth.agent_role:
        _log_security_event(
            policy_rule="agent_role_mismatch_blocked",
            explanation="BLOCKED: Authenticated session role does not match server registry",
            agent_id=auth.agent_id,
            tool_name=input_data.tool_name,
            target_resource=input_data.target_resource,
            risk_level=RiskLevel.CRITICAL,
            risk_factors=["agent_role_mismatch"],
            owner_user_id=auth.user_id,
            owner_session_id=auth.session_id,
        )
        raise HTTPException(
            status_code=403,
            detail="Authenticated session role mismatch",
        )

    # Verify provenance IDs exist AND belong to the authenticated user
    for prov_id in input_data.provenance_ids:
        src = provenance_tracker.get_source(prov_id)
        if src is None:
            raise HTTPException(
                status_code=400,
                detail=f"Provenance source not found: {prov_id}",
            )
        auth_service.enforce_ownership(auth, src.owner_user_id, "provenance", prov_id)

    # Create proposal strictly bound to authenticated session identity
    # (ignores caller-supplied agent_role; AuthorizationLayer recomputes trust & digest)
    proposal = ActionProposal(
        call_id=str(uuid.uuid4()),
        agent_id=auth.agent_id,
        agent_role=auth.agent_role,
        tool_name=input_data.tool_name,
        operation=input_data.operation,
        target_resource=input_data.target_resource,
        arguments=input_data.arguments,
        provenance_ids=sorted(input_data.provenance_ids),
        effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,  # Will be recomputed
    )

    canonical_proposal, decision = authorization_layer.evaluate_proposal_with_canonical(
        proposal,
        owner_user_id=auth.user_id,
        owner_session_id=auth.session_id,
    )

    return ActionEvaluateResponse(
        proposal=canonical_proposal,
        decision=decision,
    )


@app.get("/api/approvals", response_model=ApprovalListResponse)
async def list_approvals(
    auth: AuthContext = Depends(require_auth),
) -> ApprovalListResponse:
    """List approval requests owned by the authenticated user."""
    approvals = authorization_layer.list_approvals(owner_user_id=auth.user_id)
    return ApprovalListResponse(approvals=approvals)


@app.get("/api/approvals/{approval_id}", response_model=ApprovalRequest)
async def get_approval(
    approval_id: str,
    auth: AuthContext = Depends(require_auth),
) -> ApprovalRequest:
    """Get a single approval request owned by the authenticated user."""
    approval = authorization_layer.get_approval(approval_id)
    if approval is None:
        raise HTTPException(status_code=404, detail="Approval not found")
    auth_service.enforce_ownership(auth, approval.owner_user_id, "approval", approval_id)
    return approval


@app.post("/api/approvals/{approval_id}", response_model=ApprovalDecisionResponse)
async def decide_approval(
    approval_id: str,
    input_data: ApprovalDecisionInput,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> ApprovalDecisionResponse:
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

    existing = authorization_layer.get_approval(approval_id)
    if existing is not None:
        auth_service.enforce_ownership(auth, existing.owner_user_id, "approval", approval_id)

    # Bind reviewer server-side (ignore caller-supplied input_data.reviewer)
    decision = authorization_layer.process_approval_decision(
        approval_id=approval_id,
        decision=input_data.decision,
        expected_proposal_digest=input_data.expected_proposal_digest,
        reviewer=auth.username,
        note=input_data.note,
        owner_user_id=auth.user_id,
        owner_session_id=auth.session_id,
    )

    return ApprovalDecisionResponse(decision=decision)


@app.get("/api/audit", response_model=AuditResponse)
async def get_audit(
    limit: int = Query(100, ge=1, le=1000),
    auth: AuthContext = Depends(require_auth),
) -> AuditResponse:
    """
    Get redacted audit entries owned by the authenticated user.

    Returns most recent entries first, limited by limit parameter.
    All entries are redacted (field names, types, lengths only - no PII/secrets).
    """
    entries = audit_logger.read_entries(limit=limit, owner_user_id=auth.user_id)
    return AuditResponse(entries=entries)


@app.get("/api/provenance", response_model=ProvenanceListResponse)
async def list_provenance(
    limit: int = Query(100, ge=1, le=1000),
    auth: AuthContext = Depends(require_auth),
) -> ProvenanceListResponse:
    """
    Get registered provenance source metadata owned by the authenticated user.

    Returns metadata only (source_id, source_type, origin, trust_level,
    content_sha256, recorded_at) — never raw content bodies.
    """
    sources = provenance_tracker.list_sources(limit=limit, owner_user_id=auth.user_id)
    return ProvenanceListResponse(sources=sources)


# ============================================================================
# Conversational Agent Orchestrator Endpoints (Issue #15)
# ============================================================================

@app.post(
    "/api/chat/sessions",
    response_model=ChatSessionCreateResponse,
    status_code=201,
)
async def create_chat_session(
    input_data: ChatSessionCreateInput,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> ChatSessionCreateResponse:
    """Create a new owner-bound conversational orchestrator session."""
    try:
        session, is_mock = agent_orchestrator.create_session(
            auth=auth,
            title=input_data.title or "New Chat",
            mode=input_data.mode,
        )
    except HTTPException:
        raise
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except SessionConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        logger.exception("Failed to create chat session")
        raise HTTPException(status_code=500, detail="Internal orchestrator error")

    return ChatSessionCreateResponse(session=session, is_mock=is_mock)


@app.get("/api/chat/sessions", response_model=ChatSessionListResponse)
async def list_chat_sessions(
    limit: int = Query(50, ge=1, le=200),
    auth: AuthContext = Depends(require_auth),
) -> ChatSessionListResponse:
    """List conversational orchestrator sessions owned by the authenticated user."""
    try:
        sessions = agent_orchestrator.list_sessions(auth=auth, limit=limit)
    except HTTPException:
        raise
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except Exception:
        logger.exception("Failed to list chat sessions")
        raise HTTPException(status_code=500, detail="Internal orchestrator error")

    return ChatSessionListResponse(sessions=sessions)


@app.get("/api/chat/sessions/{session_id}", response_model=ChatSessionDetailResponse)
async def get_chat_session_detail(
    session_id: str,
    auth: AuthContext = Depends(require_auth),
) -> ChatSessionDetailResponse:
    """Get a chat session's messages, redacted tool events, provenance metadata, and pending approval."""
    try:
        detail = agent_orchestrator.get_session_detail(auth=auth, session_id=session_id)
    except HTTPException:
        raise
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except SessionConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        logger.exception("Failed to fetch chat session detail")
        raise HTTPException(status_code=500, detail="Internal orchestrator error")

    return ChatSessionDetailResponse(**detail)


@app.post(
    "/api/chat/sessions/{session_id}/messages",
    response_model=OrchestratorTurnResult,
)
async def send_chat_message(
    session_id: str,
    input_data: ChatMessageInput,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> OrchestratorTurnResult:
    """Send a user message and run a bounded, fully mediated multi-step agent turn."""
    try:
        return agent_orchestrator.run_turn(
            auth=auth,
            session_id=session_id,
            user_message=input_data.message,
            max_steps=input_data.max_steps,
        )
    except HTTPException:
        raise
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except SessionConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        logger.exception("Failed to execute orchestrated chat turn")
        raise HTTPException(status_code=500, detail="Internal orchestrator error")


@app.post(
    "/api/chat/sessions/{session_id}/approvals/{approval_id}",
    response_model=OrchestratorTurnResult,
)
async def resolve_chat_approval(
    session_id: str,
    approval_id: str,
    input_data: ApprovalDecisionInput,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> OrchestratorTurnResult:
    """Resolve a pending approval for a paused chat session and resume continuation turn."""
    try:
        # Ignore caller-supplied reviewer; always bind authenticated auth.username server-side.
        return agent_orchestrator.resolve_pending_approval(
            auth=auth,
            session_id=session_id,
            approval_id=approval_id,
            decision=input_data.decision,
            expected_proposal_digest=input_data.expected_proposal_digest,
            note=input_data.note,
        )
    except HTTPException:
        raise
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except SessionConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        logger.exception("Failed to resolve chat session approval")
        raise HTTPException(status_code=500, detail="Internal orchestrator error")


# ============================================================================
# Main entry point
# ============================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=config_module.config.host, port=config_module.config.port)