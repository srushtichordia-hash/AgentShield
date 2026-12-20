"""FastAPI application for AgentShield."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
import json
import logging
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Literal, Optional

from fastapi import Body, Depends, FastAPI, File, HTTPException, Query, Request, Response, UploadFile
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
    EmailDraftPublic,
    EmailDraftRecord,
    EmailDraftStatus,
    OrchestratorTurnResult,
    RiskLevel,
    SessionRecord,
    SourceRecord,
    SourceType,
    ToolEventRecord,
    TrustLevel,
    UploadedFilePublic,
    UploadedFileRecord,
)
import hashlib
import uuid
import weakref
from . import config as config_module
from . import email_tool as email_tool_module
from . import file_store as file_store_module
from . import storage as storage_module
from .email_tool import (
    EmailValidationError,
    check_recipient_allowlist,
    is_allowlisted_recipient,
    validate_email_fields,
)
from .file_store import (
    UploadTooLargeError,
    UploadValidationError,
    validate_and_extract_upload,
)
from .auth import (
    RateLimitError,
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


class UploadedFileListResponse(BaseModel):
    """Response for owner-scoped uploaded file metadata (no object_key or paths)."""
    model_config = ConfigDict(extra="forbid")

    files: List[UploadedFilePublic]


class UploadedFileDeleteResponse(BaseModel):
    """Response for deleting an uploaded file."""
    model_config = ConfigDict(extra="forbid")

    status: str
    file_id: str


def _uploaded_file_to_public(record: UploadedFileRecord) -> UploadedFilePublic:
    return UploadedFilePublic(
        file_id=record.file_id,
        display_name=record.display_name,
        extension=record.extension,
        content_type=record.content_type,
        size_bytes=record.size_bytes,
        content_sha256=record.content_sha256,
        storage_backend=record.storage_backend,
        provenance_source_id=record.provenance_source_id,
        extracted_char_count=record.extracted_char_count,
        page_count=record.page_count,
        truncated=record.truncated,
        created_at=record.created_at,
    )


class EmailDraftListResponse(BaseModel):
    """Response for owner-scoped email drafts plus honest adapter status."""
    model_config = ConfigDict(extra="forbid")

    drafts: List[EmailDraftPublic]
    email_backend: str
    simulated: bool


class EmailDraftUpdateInput(BaseModel):
    """Input for updating an email draft while in DRAFT status."""
    model_config = ConfigDict(extra="forbid")

    to: Optional[str] = Field(default=None, max_length=254)
    subject: Optional[str] = Field(default=None, max_length=200)
    body: Optional[str] = Field(default=None, max_length=50_000)


class EmailDraftDeleteResponse(BaseModel):
    """Response for deleting an email draft."""
    model_config = ConfigDict(extra="forbid")

    status: str
    draft_id: str


class DraftSendRequestInput(BaseModel):
    """Optional body for requesting send approval of a reviewed email draft."""
    model_config = ConfigDict(extra="forbid")

    acknowledge_untrusted_origin: bool = False


class DraftSendRequestResponse(BaseModel):
    """Response for requesting approval-gated send of a reviewed email draft."""
    model_config = ConfigDict(extra="forbid")

    draft: EmailDraftPublic
    approval: Optional[ApprovalRequest] = None
    decision: AuthorizationDecision
    email_backend: str
    simulated: bool


def _draft_to_public(record: EmailDraftRecord) -> EmailDraftPublic:
    return EmailDraftPublic(
        draft_id=record.draft_id,
        chat_session_id=record.chat_session_id,
        to=record.to,
        subject=record.subject,
        body=record.body,
        provenance_ids=list(record.provenance_ids),
        effective_trust=record.effective_trust,
        status=record.status,
        approval_id=record.approval_id,
        proposal_digest=record.proposal_digest,
        sent_at=record.sent_at,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


def _get_email_adapter_status() -> tuple[str, bool]:
    """Return honest (provider_name, simulated) without leaking secrets or crashing."""
    try:
        adapter = email_tool_module.get_email_adapter()
        return adapter.provider_name, bool(adapter.is_simulated)
    except Exception:
        backend = config_module.config.email_backend
        return backend, backend == "sandbox"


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

def _bootstrap_initial_user() -> None:
    """Optionally create a single initial user from env / Secret Manager on startup.

    Idempotent across restarts and concurrent Cloud Run instance startups:
    never overwrites an existing user, fails closed on agent/role mismatch,
    and never logs credentials.
    """
    cfg = config_module.config
    if not cfg.bootstrap_username or not cfg.bootstrap_password:
        return

    existing_role = authorization_layer.get_agent_role(cfg.bootstrap_agent_id)
    if existing_role is None:
        authorization_layer.register_agent(
            cfg.bootstrap_agent_id,
            cfg.bootstrap_agent_role,
        )
    elif existing_role != cfg.bootstrap_agent_role:
        raise ValueError(
            "Bootstrap agent_id is already registered with a different role."
        )

    existing = storage_module.default_state_store.get_user_by_username(
        cfg.bootstrap_username
    )
    if existing is not None:
        if (
            existing.agent_id != cfg.bootstrap_agent_id
            or existing.agent_role != cfg.bootstrap_agent_role
        ):
            raise ValueError(
                "Bootstrap user already exists with a mismatched agent_id or agent_role."
            )
        return

    try:
        auth_service.create_user(
            username=cfg.bootstrap_username,
            password=cfg.bootstrap_password,
            agent_id=cfg.bootstrap_agent_id,
            agent_role=cfg.bootstrap_agent_role,
        )
    except ValueError as exc:
        if (
            "already exists" in str(exc).lower()
            and authorization_layer.get_agent_role(cfg.bootstrap_agent_id)
            == cfg.bootstrap_agent_role
        ):
            raced_user = storage_module.default_state_store.get_user_by_username(
                cfg.bootstrap_username
            )
            if raced_user is not None and (
                raced_user.agent_id != cfg.bootstrap_agent_id
                or raced_user.agent_role != cfg.bootstrap_agent_role
            ):
                raise ValueError(
                    "Bootstrap user already exists with a mismatched agent_id or agent_role."
                ) from exc
            logger.info("Bootstrap user creation skipped (user already exists).")
            return
        raise


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Register demo agents and optional bootstrap user on application startup."""
    setup_demo_agents()
    _bootstrap_initial_user()
    yield


_UPLOAD_MULTIPART_OVERHEAD_BYTES = 256 * 1024
_UPLOAD_IO_TIMEOUT_SECONDS = 15.0
_UPLOAD_EXTRACT_CONCURRENCY = 4
_UPLOAD_EXTRACT_SEMAPHORES: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]" = (
    weakref.WeakKeyDictionary()
)


def _get_upload_extract_semaphore() -> asyncio.Semaphore:
    """Return a per-event-loop bounded semaphore guarding PDF/upload extraction."""
    loop = asyncio.get_running_loop()
    sem = _UPLOAD_EXTRACT_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(_UPLOAD_EXTRACT_CONCURRENCY)
        _UPLOAD_EXTRACT_SEMAPHORES[loop] = sem
    return sem


_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


class _SecurityHeadersMiddleware:
    """Pure ASGI middleware applying hardened HTTP security headers to every response."""

    def __init__(self, asgi_app: Any) -> None:
        self._app = asgi_app

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        path = scope.get("path", "")
        is_api = path == "/api" or path.startswith("/api/")

        async def send_with_headers(message: Dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                raw_headers = list(message.get("headers") or ())
                existing = {k.lower() for k, _v in raw_headers}
                defaults = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"content-security-policy", _CONTENT_SECURITY_POLICY.encode("ascii")),
                ]
                if config_module.config.cookie_secure:
                    defaults.append(
                        (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
                    )
                if is_api:
                    defaults.append((b"cache-control", b"no-store"))
                for key, val in defaults:
                    if key not in existing:
                        raw_headers.append((key, val))
                message = dict(message)
                message["headers"] = raw_headers
            await send(message)

        await self._app(scope, receive, send_with_headers)


class _UploadBodyTooLargeError(Exception):
    """Internal sentinel raised when streamed upload body exceeds the hard limit."""


class _UploadBodyLimitMiddleware:
    """Pure ASGI middleware bounding POST /api/files/upload body size before multipart parsing."""

    def __init__(self, asgi_app: Any) -> None:
        self._app = asgi_app

    @staticmethod
    async def _send_json_error(send: Any, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}, separators=(",", ":")).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if (
            scope.get("type") != "http"
            or scope.get("method") != "POST"
            or scope.get("path", "").rstrip("/") != "/api/files/upload"
        ):
            await self._app(scope, receive, send)
            return

        max_upload_bytes = config_module.config.max_upload_bytes
        max_body_bytes = max_upload_bytes + _UPLOAD_MULTIPART_OVERHEAD_BYTES

        for raw_key, raw_val in scope.get("headers", ()):
            if raw_key.lower() == b"content-length":
                try:
                    content_length = int(raw_val.decode("ascii").strip())
                except (UnicodeDecodeError, ValueError):
                    await self._send_json_error(send, 400, "Invalid Content-Length header.")
                    return
                if content_length < 0:
                    await self._send_json_error(send, 400, "Invalid Content-Length header.")
                    return
                if content_length > max_body_bytes:
                    await self._send_json_error(
                        send,
                        413,
                        f"Uploaded file exceeds maximum allowed size ({max_upload_bytes} bytes).",
                    )
                    return

        received_bytes = 0
        response_started = False

        async def limited_receive() -> Dict[str, Any]:
            nonlocal received_bytes
            message = await receive()
            if message.get("type") == "http.request":
                body_chunk = message.get("body", b"") or b""
                received_bytes += len(body_chunk)
                if received_bytes > max_body_bytes:
                    raise _UploadBodyTooLargeError()
            return message

        async def tracked_send(message: Dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self._app(scope, limited_receive, tracked_send)
        except _UploadBodyTooLargeError:
            if not response_started:
                await self._send_json_error(
                    send,
                    413,
                    f"Uploaded file exceeds maximum allowed size ({max_upload_bytes} bytes).",
                )
            else:
                raise


app = FastAPI(
    title="AgentShield",
    description="Runtime security and authorization layer for autonomous AI agents",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(_UploadBodyLimitMiddleware)
app.add_middleware(_SecurityHeadersMiddleware)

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
def login(
    input_data: LoginInput,
    request: Request,
    response: Response,
) -> AuthContextResponse:
    """Authenticate with username/password and issue a hardened HttpOnly session cookie."""
    auth_service.validate_origin_header(
        request,
        require_origin=config_module.config.auth_require_origin_on_login,
    )
    existing_raw_token = request.cookies.get(config_module.config.session_cookie_name)
    try:
        session, raw_token = auth_service.login_with_password(
            input_data.username,
            input_data.password,
            existing_raw_token=existing_raw_token,
        )
    except RateLimitError:
        _log_security_event(
            policy_rule="auth_login_rate_limited",
            explanation="BLOCKED: Login rate limit exceeded",
            agent_id="anonymous",
            tool_name="auth_login",
            target_resource="session",
            risk_level=RiskLevel.HIGH,
            risk_factors=["login_rate_limited"],
        )
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Please try again later.",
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
def dev_login(
    request: Request,
    response: Response,
) -> AuthContextResponse:
    """Opt-in non-admin demo login (disabled unless AGENTSHIELD_DEV_DEMO_LOGIN=true)."""
    auth_service.validate_origin_header(
        request,
        require_origin=config_module.config.auth_require_origin_on_login,
    )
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
def decide_approval(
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
# Secure File Upload Endpoints (Issue #16)
# ============================================================================

_UPLOAD_CHUNK_BYTES = 64 * 1024


@app.post(
    "/api/files/upload",
    response_model=UploadedFilePublic,
    status_code=201,
)
async def upload_file(
    file: UploadFile = File(...),
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> UploadedFilePublic:
    """Upload a document to private storage and register it as untrusted provenance."""
    cfg = config_module.config
    max_bytes = cfg.max_upload_bytes
    buf = bytearray()
    try:
        while True:
            chunk = await file.read(_UPLOAD_CHUNK_BYTES)
            if not chunk:
                break
            if len(buf) + len(chunk) > max_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"Uploaded file exceeds maximum allowed size ({max_bytes} bytes).",
                )
            buf.extend(chunk)
    finally:
        await file.close()

    raw_bytes = bytes(buf)
    del buf

    try:
        async with _get_upload_extract_semaphore():
            extracted = await asyncio.wait_for(
                asyncio.to_thread(
                    validate_and_extract_upload,
                    file.filename,
                    raw_bytes,
                    file.content_type,
                    max_bytes=cfg.max_upload_bytes,
                    pdf_max_pages=cfg.pdf_max_pages,
                    pdf_max_chars=cfg.pdf_max_chars,
                ),
                timeout=_UPLOAD_IO_TIMEOUT_SECONDS,
            )
    except asyncio.TimeoutError:
        raise HTTPException(status_code=400, detail="Uploaded file validation timed out.")
    except UploadTooLargeError:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded file exceeds maximum allowed size ({max_bytes} bytes).",
        )
    except UploadValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    file_id = str(uuid.uuid4())
    object_key = f"uploads/{file_id}{extracted.extension}"
    fstore = file_store_module.get_file_store()
    backend_name = fstore.backend_name
    if backend_name not in ("local", "gcs"):
        raise HTTPException(status_code=500, detail="Invalid file storage backend configuration")

    try:
        await asyncio.wait_for(
            asyncio.to_thread(fstore.put_bytes, object_key, raw_bytes, extracted.content_type),
            timeout=_UPLOAD_IO_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        try:
            await asyncio.to_thread(fstore.delete_bytes, object_key)
        except Exception:
            logger.error("Best-effort rollback delete failed after storage timeout")
        raise HTTPException(status_code=500, detail="Failed to store uploaded file")
    except Exception:
        logger.exception("Failed to write uploaded file bytes")
        raise HTTPException(status_code=500, detail="Failed to store uploaded file")

    source_record: Optional[SourceRecord] = None
    try:
        source_record = provenance_tracker.register_source(
            source_type=SourceType.DOCUMENT,
            origin=f"upload:{file_id}",
            content=extracted.extracted_text.encode("utf-8"),
            trust_level=TrustLevel.UNTRUSTED_EXTERNAL,
            owner_user_id=auth.user_id,
            owner_session_id=auth.session_id,
        )
        record = UploadedFileRecord(
            file_id=file_id,
            owner_user_id=auth.user_id,
            owner_session_id=auth.session_id,
            display_name=extracted.display_name,
            extension=extracted.extension,  # type: ignore[arg-type]
            content_type=extracted.content_type,
            size_bytes=extracted.size_bytes,
            content_sha256=extracted.content_sha256,
            storage_backend=backend_name,  # type: ignore[arg-type]
            object_key=object_key,
            provenance_source_id=source_record.source_id,
            extracted_char_count=len(extracted.extracted_text),
            page_count=extracted.page_count,
            truncated=extracted.truncated,
        )
        storage_module.default_state_store.create_uploaded_file(record)
    except Exception:
        try:
            await asyncio.to_thread(fstore.delete_bytes, object_key)
        except Exception:
            logger.error("Best-effort rollback delete failed for uploaded file")
        if source_record is not None:
            try:
                provenance_tracker._store.delete_source(source_record.source_id)
            except Exception:
                logger.error("Best-effort provenance rollback failed for uploaded file")
        logger.exception("Failed to persist uploaded file metadata")
        raise HTTPException(status_code=500, detail="Failed to persist uploaded file metadata")

    try:
        event_id = str(uuid.uuid4())
        digest = hashlib.sha256(f"file_uploaded:{file_id}:{event_id}".encode("utf-8")).hexdigest()
        audit_logger.log_decision(
            decision_id=event_id,
            proposal_digest=digest,
            agent_id=auth.agent_id,
            tool_name="file_upload",
            target_resource=f"uploaded_file:{file_id}",
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
            provenance_ids=[source_record.source_id],
            policy_rule="file_uploaded",
            risk_level=RiskLevel.LOW,
            risk_factors=[],
            decision=DecisionType.ALLOW,
            executed=True,
            arguments={
                "extension": extracted.extension,
                "size_bytes": extracted.size_bytes,
                "extracted_char_count": len(extracted.extracted_text),
            },
            explanation=(
                f"Uploaded file stored (ext={extracted.extension}, "
                f"bytes={extracted.size_bytes}, chars={len(extracted.extracted_text)})"
            ),
            owner_user_id=auth.user_id,
            owner_session_id=auth.session_id,
        )
    except Exception:
        logger.error("Failed to write redacted file_uploaded audit event")

    return _uploaded_file_to_public(record)


@app.get("/api/files", response_model=UploadedFileListResponse)
async def list_files(
    limit: int = Query(100, ge=1, le=200),
    auth: AuthContext = Depends(require_auth),
) -> UploadedFileListResponse:
    """List uploaded file metadata owned by the authenticated user."""
    records = storage_module.default_state_store.list_uploaded_files(
        owner_user_id=auth.user_id,
        limit=limit,
    )
    return UploadedFileListResponse(
        files=[_uploaded_file_to_public(rec) for rec in records]
    )


@app.delete("/api/files/{file_id}", response_model=UploadedFileDeleteResponse)
async def delete_file_endpoint(
    file_id: str,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> UploadedFileDeleteResponse:
    """Delete an owner-verified uploaded file and its stored bytes."""
    try:
        parsed_uuid = uuid.UUID(file_id)
    except (ValueError, AttributeError):
        raise HTTPException(status_code=404, detail="Uploaded file not found")
    if str(parsed_uuid) != file_id:
        raise HTTPException(status_code=404, detail="Uploaded file not found")

    record = storage_module.default_state_store.get_uploaded_file(file_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Uploaded file not found")
    auth_service.enforce_ownership(auth, record.owner_user_id, "uploaded_file", file_id)

    deleted = storage_module.default_state_store.delete_uploaded_file(file_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Uploaded file not found")

    try:
        await asyncio.wait_for(
            asyncio.to_thread(file_store_module.get_file_store().delete_bytes, record.object_key),
            timeout=_UPLOAD_IO_TIMEOUT_SECONDS,
        )
    except ValueError:
        logger.error("Invalid object key encountered while deleting uploaded file")
        raise HTTPException(status_code=500, detail="Failed to delete uploaded file")
    except Exception:
        logger.exception("Failed to delete uploaded file bytes")
        raise HTTPException(status_code=500, detail="Failed to delete uploaded file")

    try:
        event_id = str(uuid.uuid4())
        digest = hashlib.sha256(f"file_deleted:{file_id}:{event_id}".encode("utf-8")).hexdigest()
        audit_logger.log_decision(
            decision_id=event_id,
            proposal_digest=digest,
            agent_id=auth.agent_id,
            tool_name="file_delete",
            target_resource=f"uploaded_file:{file_id}",
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
            provenance_ids=[record.provenance_source_id],
            policy_rule="file_deleted",
            risk_level=RiskLevel.LOW,
            risk_factors=[],
            decision=DecisionType.ALLOW,
            executed=True,
            arguments={"extension": record.extension, "size_bytes": record.size_bytes},
            explanation="Uploaded file deleted",
            owner_user_id=auth.user_id,
            owner_session_id=auth.session_id,
        )
    except Exception:
        logger.error("Failed to write redacted file_deleted audit event")

    return UploadedFileDeleteResponse(status="deleted", file_id=file_id)


# ============================================================================
# Safe Email Draft Endpoints (Issue #18)
# ============================================================================

@app.get("/api/drafts", response_model=EmailDraftListResponse)
async def list_drafts(
    limit: int = Query(100, ge=1, le=200),
    auth: AuthContext = Depends(require_auth),
) -> EmailDraftListResponse:
    """List email drafts owned by the authenticated user."""
    records = storage_module.default_state_store.list_email_drafts(
        owner_user_id=auth.user_id,
        limit=limit,
    )
    backend_name, simulated = _get_email_adapter_status()
    return EmailDraftListResponse(
        drafts=[_draft_to_public(rec) for rec in records],
        email_backend=backend_name,
        simulated=simulated,
    )


@app.get("/api/drafts/{draft_id}", response_model=EmailDraftPublic)
async def get_draft(
    draft_id: str,
    auth: AuthContext = Depends(require_auth),
) -> EmailDraftPublic:
    """Fetch a single owner-verified email draft."""
    record = storage_module.default_state_store.get_email_draft(draft_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Email draft not found")
    auth_service.enforce_ownership(auth, record.owner_user_id, "email_draft", draft_id)
    return _draft_to_public(record)


@app.patch("/api/drafts/{draft_id}", response_model=EmailDraftPublic)
async def update_draft(
    draft_id: str,
    input_data: EmailDraftUpdateInput,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> EmailDraftPublic:
    """Edit draft fields strictly while status is DRAFT."""
    record = storage_module.default_state_store.get_email_draft(draft_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Email draft not found")
    auth_service.enforce_ownership(auth, record.owner_user_id, "email_draft", draft_id)
    if record.status != EmailDraftStatus.DRAFT:
        raise HTTPException(
            status_code=409,
            detail=f"Cannot edit email draft in status {record.status.value}",
        )

    candidate_to = input_data.to if input_data.to is not None else record.to
    candidate_subject = input_data.subject if input_data.subject is not None else record.subject
    candidate_body = input_data.body if input_data.body is not None else record.body
    try:
        normalized_to, valid_subject, valid_body = validate_email_fields(
            candidate_to,
            candidate_subject,
            candidate_body,
        )
    except EmailValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    ok, updated, reason = storage_module.default_state_store.update_email_draft(
        draft_id,
        expected_status=EmailDraftStatus.DRAFT,
        new_status=EmailDraftStatus.DRAFT,
        to=normalized_to if input_data.to is not None else None,
        subject=valid_subject if input_data.subject is not None else None,
        body=valid_body if input_data.body is not None else None,
    )
    if not ok or updated is None:
        if reason == "draft_not_found":
            raise HTTPException(status_code=404, detail="Email draft not found")
        raise HTTPException(status_code=409, detail="Email draft cannot be edited in its current state")
    return _draft_to_public(updated)


@app.delete("/api/drafts/{draft_id}", response_model=EmailDraftDeleteResponse)
async def delete_draft(
    draft_id: str,
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> EmailDraftDeleteResponse:
    """Delete an owner-verified email draft strictly while status is DRAFT."""
    record = storage_module.default_state_store.get_email_draft(draft_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Email draft not found")
    auth_service.enforce_ownership(auth, record.owner_user_id, "email_draft", draft_id)
    if record.status != EmailDraftStatus.DRAFT:
        raise HTTPException(
            status_code=409,
            detail=f"Cannot delete email draft in status {record.status.value}",
        )

    deleted = storage_module.default_state_store.delete_email_draft(draft_id)
    if not deleted:
        refreshed = storage_module.default_state_store.get_email_draft(draft_id)
        if refreshed is None:
            raise HTTPException(status_code=404, detail="Email draft not found")
        raise HTTPException(
            status_code=409,
            detail=f"Cannot delete email draft in status {refreshed.status.value}",
        )
    return EmailDraftDeleteResponse(status="deleted", draft_id=draft_id)


@app.post("/api/drafts/{draft_id}/request-send", response_model=DraftSendRequestResponse)
def request_draft_send(
    draft_id: str,
    input_data: Optional[DraftSendRequestInput] = Body(default=None),
    auth: AuthContext = Depends(require_auth_and_csrf),
) -> DraftSendRequestResponse:
    """Atomically lock a reviewed draft and submit an approval-gated send_email proposal."""
    record = storage_module.default_state_store.get_email_draft(draft_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Email draft not found")
    auth_service.enforce_ownership(auth, record.owner_user_id, "email_draft", draft_id)
    if record.status != EmailDraftStatus.DRAFT:
        raise HTTPException(
            status_code=409,
            detail=f"Cannot request send for email draft in status {record.status.value}",
        )

    acknowledge_untrusted = bool(
        input_data.acknowledge_untrusted_origin if input_data is not None else False
    )
    if record.effective_trust == TrustLevel.UNTRUSTED_EXTERNAL and not acknowledge_untrusted:
        raise HTTPException(
            status_code=400,
            detail="Explicit acknowledgement required to request sending a draft derived from untrusted content.",
        )

    # Validate fields and configured allowlist BEFORE transitioning draft state
    try:
        normalized_to, valid_subject, valid_body = validate_email_fields(
            record.to,
            record.subject,
            record.body,
        )
        check_recipient_allowlist(
            normalized_to,
            config_module.config.email_recipient_allowlist,
        )
    except EmailValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # Atomically claim DRAFT -> PENDING_APPROVAL first to prevent concurrent double request-send
    claimed, locked_draft, claim_reason = storage_module.default_state_store.update_email_draft(
        draft_id,
        expected_status=EmailDraftStatus.DRAFT,
        new_status=EmailDraftStatus.PENDING_APPROVAL,
    )
    if not claimed or locked_draft is None:
        if claim_reason == "draft_not_found":
            raise HTTPException(status_code=404, detail="Email draft not found")
        raise HTTPException(
            status_code=409,
            detail="Email draft is not in DRAFT status",
        )

    backend_name, simulated = _get_email_adapter_status()

    try:
        setup_demo_agents()
        if not authorization_layer.is_known_agent(auth.agent_id):
            raise PermissionError("Unknown agent")
        server_role = authorization_layer.get_agent_role(auth.agent_id)
        if not server_role or server_role != auth.agent_role:
            raise PermissionError("Agent role mismatch")

        sorted_origin_ids = sorted(record.provenance_ids)
        canonical_review_bytes = json.dumps(
            {
                "draft_id": draft_id,
                "to": normalized_to,
                "subject": valid_subject,
                "body": valid_body,
                "origin_effective_trust": record.effective_trust.value,
                "origin_provenance_ids": sorted_origin_ids,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        review_source = provenance_tracker.register_source(
            source_type=SourceType.USER_INPUT,
            origin=f"user:draft_review:{draft_id}",
            content=canonical_review_bytes,
            trust_level=TrustLevel.TRUSTED_USER,
            contributing_sources=sorted_origin_ids,
            owner_user_id=auth.user_id,
            owner_session_id=auth.session_id,
        )

        origin_note = (
            f"origin_effective_trust={record.effective_trust.value} "
            f"origin_provenance_count={len(sorted_origin_ids)}"
        )
        if record.effective_trust == TrustLevel.UNTRUSTED_EXTERNAL:
            origin_note = f"{origin_note} untrusted_origin_acknowledged=true"

        domain = normalized_to.rsplit("@", 1)[1]
        if domain in {"company.com", "internal.com"} or is_allowlisted_recipient(
            normalized_to,
            config_module.config.email_recipient_allowlist,
        ):
            target_resource = "approved_contacts"
        else:
            target_resource = "reviewed_external"

        proposal = ActionProposal(
            call_id=str(uuid.uuid4()),
            agent_id=auth.agent_id,
            agent_role=server_role,
            tool_name="send_email",
            operation="send",
            target_resource=target_resource,
            arguments={
                "to": normalized_to,
                "subject": valid_subject,
                "body": valid_body,
            },
            provenance_ids=[review_source.source_id],
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,  # Recomputed by AuthorizationLayer
        )

        _canonical, decision = authorization_layer.evaluate_proposal_with_canonical(
            proposal,
            owner_user_id=auth.user_id,
            owner_session_id=auth.session_id,
            _trusted_draft_review=True,
            _origin_provenance_note=origin_note,
        )
    except PermissionError as exc:
        storage_module.default_state_store.update_email_draft(
            draft_id,
            expected_status=EmailDraftStatus.PENDING_APPROVAL,
            new_status=EmailDraftStatus.DRAFT,
            clear_approval=True,
        )
        raise HTTPException(status_code=403, detail=str(exc))
    except Exception as exc:
        storage_module.default_state_store.update_email_draft(
            draft_id,
            expected_status=EmailDraftStatus.PENDING_APPROVAL,
            new_status=EmailDraftStatus.DRAFT,
            clear_approval=True,
        )
        logger.error("Draft send request evaluation failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Failed to submit draft for approval")

    if decision.decision != DecisionType.REQUIRE_APPROVAL or not decision.approval_id:
        _ok, rolled_back, _reason = storage_module.default_state_store.update_email_draft(
            draft_id,
            expected_status=EmailDraftStatus.PENDING_APPROVAL,
            new_status=EmailDraftStatus.DRAFT,
            clear_approval=True,
        )
        return DraftSendRequestResponse(
            draft=_draft_to_public(rolled_back or locked_draft),
            approval=None,
            decision=decision,
            email_backend=backend_name,
            simulated=simulated,
        )

    try:
        ok_bind, bound_draft, _bind_reason = storage_module.default_state_store.update_email_draft(
            draft_id,
            expected_status=EmailDraftStatus.PENDING_APPROVAL,
            new_status=EmailDraftStatus.PENDING_APPROVAL,
            approval_id=decision.approval_id,
            proposal_digest=decision.proposal_digest,
        )
    except Exception as bind_exc:
        storage_module.default_state_store.update_email_draft(
            draft_id,
            expected_status=EmailDraftStatus.PENDING_APPROVAL,
            new_status=EmailDraftStatus.DRAFT,
            clear_approval=True,
        )
        logger.error("Draft approval binding failed (%s)", type(bind_exc).__name__)
        raise HTTPException(status_code=500, detail="Failed to bind approval to draft")
    if not ok_bind or bound_draft is None:
        storage_module.default_state_store.update_email_draft(
            draft_id,
            expected_status=EmailDraftStatus.PENDING_APPROVAL,
            new_status=EmailDraftStatus.DRAFT,
            clear_approval=True,
        )
        raise HTTPException(status_code=409, detail="Failed to bind approval to draft")

    approval = authorization_layer.get_approval(decision.approval_id)
    return DraftSendRequestResponse(
        draft=_draft_to_public(bound_draft),
        approval=approval,
        decision=decision,
        email_backend=backend_name,
        simulated=simulated,
    )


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
def send_chat_message(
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
def resolve_chat_approval(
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