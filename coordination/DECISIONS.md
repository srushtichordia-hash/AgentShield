# AgentShield — Architectural Decisions Log (ADR)

> **Status:** `ADR-001`–`ADR-008` **APPROVED** by the human project owner on 2026-12-19, incorporating all required security corrections (backend-controlled provenance, immutable digest-bound non-replayable human approvals with pre-execution revalidation, `store=False` privacy default, bounded SDK versions, and verified API key status).

---

## ADR-001: Single WSL Python Virtual Environment
- **Status:** ACCEPTED
- **Context:** Claude Code and Hermes run on Windows; OpenCode (independent reviewer/tester) runs in WSL Ubuntu on `/mnt/c/Users/srush/Desktop/AgentShield`. Mixing Windows and Linux virtual environments breaks binaries and symlinks.
- **Decision:** Use a single dedicated WSL Linux virtual environment at `/mnt/c/Users/srush/Desktop/AgentShield/.venv` (Python 3.14.4). Exclude `.venv/` via `.gitignore`.
- **Installed minimal versions (verified 2026-12-19):**
  - `fastapi==0.168.3` (`>=0.115,<1.0`)
  - `uvicorn==0.58.0` (`uvicorn[standard]>=0.30,<1.0`)
  - `pydantic==2.14.4` (`>=2.0,<3.0`)
  - `google-genai==3.12.0` (`>=3.8.0,<4.0.0`)
  - `pytest==9.2.0` (`>=8.0,<10.0`, dev)
  - `httpx==0.29.0` (`>=0.27,<1.0`, dev)
- **Consequence:** All Python/pytest verification runs through WSL `.venv/bin/python` / `.venv/bin/pytest`.

## ADR-002: Explicit CLI Orchestration & Repo-Based Coordination
- **Status:** ACCEPTED
- **Context:** Verified CLI launchers exist (`fcc-claude`, `hermes`, WSL `/home/srushti/.opencode/bin/opencode`), with no shared native inter-agent bus. Default sandbox blocks `Get-Command` and `wsl`.
- **Decision:** Antigravity invokes specialists via verified non-interactive CLI flags and tracks state via `coordination/TASKS.md`, `DECISIONS.md`, `HANDOFFS.md`, and Git diffs. Always invoke OpenCode by absolute path with `</dev/null`. Preserve `opencode.json` untouched locally and exclude it from Git (machine-specific MCP config).

## ADR-003: Google Ecosystem, Billing & API Key Posture
- **Status:** ACCEPTED
- **Context:** `gcloud`, `gsutil`, `bq`, and `docker` are not installed locally. GCP billing activation remains unresolved. **Correction from `PREP-001`:** Direct Python verification showed `GEMINI_API_KEY` is currently **UNSET** in Windows (process/user/machine) and **UNSET** in WSL (`bash -lc` and `bash -ic`); `GOOGLE_API_KEY` is also unset. (The earlier `PREP-001` `WSL_GEMINI_API_KEY=SET` output was a shell-quoting false positive in `[ -n $EMPTY ]`.)
- **Decision:**
  - Do not modify GCP billing, create paid resources, or deploy without explicit approval.
  - Keep `GEMINI_API_KEY` strictly in runtime env or untracked `.env`; never print, commit, or expose it.
  - Do not assume `gemini-4-hydrogen` access or billing tier until a real synthetic smoke test passes with a valid key.
  - Reuse the already-installed `gemini-api_gemini-api-docs` MCP server; defer `developerknowledge.googleapis.com/mcp` and `run.googleapis.com/mcp` until GCP setup/deployment.
  - Billing separation: Gemini API Free Tier (AI Studio) requires no card (rate-limited; prompts may be used by Google for product improvement), whereas Cloud Run Always Free requires an active GCP billing account.

## ADR-004: Smallest Viable MVP Architecture (Modular Monolith)
- **Status:** APPROVED
- **Decision:** Single modular Python/FastAPI package (`src/agentshield/`):
  1. `AgentAdapter` — Gemini Interactions API (`v1`) proposal adapter (no auto-execution).
  2. `ProvenanceTracker` — backend-assigned source registry + high-watermark taint propagation.
  3. `PolicyEngine` — deterministic least-privilege rules (`agent × tool × resource × effective_trust`).
  4. `RiskEngine` — deterministic impact score (0–100) + `LOW | MEDIUM | HIGH | CRITICAL` + factors.
  5. `AuthorizationLayer` — merges policy + risk (`BLOCK > REQUIRE_APPROVAL > ALLOW`), digest-bound single-use human approval queue, and pre-execution revalidation.
  6. `AuditLogger` — append-only redacted JSONL decision log.
  7. `Tools` — sandboxed demo tools callable **only** through `AuthorizationLayer`.
  8. Minimal static HTML/JS demo UI served by FastAPI (`IMPL-002`; defer React unless needed).

## ADR-005: Gemini Integration Boundary & Data Retention
- **Status:** APPROVED
- **Decision:**
  - Use official `google-genai>=3.8.0,<4.0.0` (verified installed: `3.12.0`) and stable `v1` Interactions API (`client.interactions.create`).
  - Configurable `GEMINI_MODEL` env var (default `gemini-4-hydrogen`; never legacy `gemini-2.5-*`/`2.0-*`/`1.5-*`).
  - **Data retention (verified via official docs):** Interactions API defaults to `store=True` (Paid Tier: 55 days; Free Tier: 1 day). AgentShield **defaults to `store=False`** via `GEMINI_STORE_INTERACTIONS=false` to opt out of server-side storage logs. (`store=False` disables `previous_interaction_id` and `background=True`, which are not needed for stateless single-step MVP evaluation where AgentShield owns context and provenance.)
  - Never send real PII, credentials, or secrets in prompts or demo documents.
  - **Proposal-only boundary:** Declare tool schemas without automatic execution callbacks. Treat returned `FunctionCallStep` (`id`, `name`, `arguments`) strictly as an untrusted proposal; validate with Pydantic v2 (`extra="forbid"`).

## ADR-006: Backend-Controlled Provenance & High-Watermark Taint Propagation
- **Status:** APPROVED (strengthened with owner security correction #2)
- **Decision:**
  - **Backend authority:** `ProvenanceTracker` is the sole writer of `source_id`, `source_type`, `origin`, `trust_level`, `content_sha256`, and `recorded_at`. Agent identity (`agent_id`, `agent_role`) comes solely from backend session/request context — **never** from Gemini tool arguments or untrusted documents. Any self-asserted `identity`, `trust_level`, `provenance_ids`, or `authorized` field proposed by the model is rejected or ignored.
  - Default trust: external documents, web pages, retrieved content, and external tool outputs default to `UNTRUSTED_EXTERNAL`.
  - **High-watermark propagation:** `AuthorizationLayer` recomputes `effective_trust` directly from `ProvenanceTracker` records for all contributing `provenance_ids`. Any context containing `UNTRUSTED_EXTERNAL` yields `effective_trust = UNTRUSTED_EXTERNAL`, persisting across steps with full source-level traceability and human-readable explanations.
  - Note: Coarse high-watermark taint may cause false-positive `BLOCK`s (label creep, as noted in `docs/security-threat-model.md` / Fides prior art). Never disable checks to silence false positives; refine policies explicitly.

## ADR-007: Fail-Closed Authorization, Immutable Digest-Bound Approval & Audit Redaction
- **Status:** APPROVED (strengthened with owner security corrections #3 & #4)
- **Core Pydantic v2 Schemas (`extra="forbid"` on untrusted inputs):**
  - `TrustLevel`: `TRUSTED_SYSTEM | TRUSTED_USER | UNTRUSTED_EXTERNAL`
  - `DecisionType`: `ALLOW | BLOCK | REQUIRE_APPROVAL`
  - `RiskLevel`: `LOW | MEDIUM | HIGH | CRITICAL`
  - `SourceRecord`: `source_id`, `source_type`, `origin`, `trust_level`, `content_sha256`, `recorded_at`
  - `ActionProposal`: `proposal_id`, `call_id`, `agent_id`, `agent_role`, `tool_name`, `operation`, `target_resource`, `arguments`, `provenance_ids`, `effective_trust`, `proposal_digest`, `proposed_at`
  - `PolicyResult`: `matched_rule`, `decision`, `reason`
  - `RiskAssessment`: `risk_level`, `score` (0–100), `factors` (`list[str]`)
  - `AuthorizationDecision`: `decision_id`, `proposal_id`, `proposal_digest`, `decision`, `policy`, `risk`, `executed`, `approval_id`, `explanation`, `timestamp`
  - `ApprovalRequest`: `approval_id`, `decision_id`, `proposal_id`, `proposal_digest`, `status` (`PENDING | APPROVED | DENIED | CONSUMED`), `reviewer`, `reviewed_at`, `note`
  - `AuditRecord`: `event_id`, `decision_id`, `proposal_digest`, `timestamp`, `agent_id`, `tool_name`, `target_resource`, `effective_trust`, `provenance_ids`, `policy_rule`, `risk_level`, `risk_factors`, `decision`, `executed`, `args_digest`, `redacted_args_summary`, `explanation`
- **Hard invariants:**
  1. **Fail closed:** Unknown agent/role, unknown tool, schema/validation error, missing provenance, or policy evaluation exception → **`BLOCK`**.
  2. **Precedence:** `BLOCK > REQUIRE_APPROVAL > ALLOW`.
  3. **Immutable proposal digest:** `proposal_digest` = SHA-256 over canonical JSON (`sort_keys=True`, compact separators) of `{agent_id, agent_role, tool_name, operation, target_resource, arguments, provenance_ids, effective_trust}`.
  4. **Digest-bound non-replayable human approval:** Approval is stored against the exact immutable proposal copy + `proposal_digest`. Status transitions are monotonic (`PENDING → APPROVED → CONSUMED` or `PENDING → DENIED`). Replaying a `CONSUMED` or `DENIED` approval fails closed (`BLOCK` + audit event).
  5. **Pre-execution revalidation:** Immediately before tool execution (including after human approval), `AuthorizationLayer` recomputes `proposal_digest` and re-runs `PolicyEngine` + `RiskEngine` against current state. Any mismatch or newly forbidden condition → **`BLOCK`**, never execute, record audit event.
  6. **Minimal redacted audit:** Record `args_digest` (SHA-256) and `redacted_args_summary` (field names, types, lengths only — never raw values, secrets, tokens, credentials, or raw document bodies).

## ADR-008: Minimal Dependencies
- **Status:** APPROVED
- **Runtime:** `fastapi>=0.115,<1.0`, `uvicorn[standard]>=0.30,<1.0`, `pydantic>=2.0,<3.0`, `google-genai>=3.8.0,<4.0.0`.
- **Dev/Test:** `pytest>=8.0,<10.0`, `httpx>=0.27,<1.0`.
- No vector DBs, embeddings, extra agent frameworks, or unnecessary cloud SDKs in MVP.

---

# Production-Oriented Platform ADRs (`ADR-009`–`ADR-014`)

> **Status:** **APPROVED** by the human project owner on 2026-12-20. Extends `ADR-001`–`ADR-008` without weakening any security invariant.

## ADR-009: Common `StateStore` Interface (SQLite WAL + Firestore) & Outbox/Idempotency Ledger
- **Status:** IMPLEMENTED (`#13`, PR `#22` squash-merged to `main` @ `ff48762`)
- **Context:** In-memory dicts lose provenance, approvals, and replay guards on restart and cannot coordinate multiple Cloud Run instances. Additionally, **Firestore transactions alone cannot guarantee exactly-once delivery** to external side-effect APIs (e.g., SMTP/email) if a process crashes or times out after the external call succeeds.
- **Decision:**
  - Define a storage-agnostic `StateStore` interface (`src/agentshield/storage.py`) backing provenance, approvals, immutable proposal snapshots, replay guards, audit events, chat sessions/messages, uploaded file metadata, email drafts, auth sessions, and the execution outbox.
  - Local dev/tests: **SQLite (WAL mode)** with `BEGIN IMMEDIATE` transactions and `0o600` file permissions.
  - Cloud Run: **Firestore (Native mode)** with `@firestore.transactional` compare-and-swap (lazy optional import).
  - **Idempotency & Outbox Ledger:** Track external side-effect executions under a unique `idempotency_key` (`proposal_digest` + `approval_id`/`decision_id`) with monotonic states `PENDING_DISPATCH → DISPATCHING → DISPATCHED | FAILED_TERMINAL`. Guarantees at-most-once dispatch claim inside AgentShield and records ambiguous dispatch failures truthfully — never blindly auto-retrying non-idempotent side effects.

## ADR-010: Production Session Authentication, Lifecycle, CSRF & Ownership Isolation
- **Status:** IMPLEMENTED (`#14`, PR `#23` squash-merged to `main` @ `7451fe3`)
- **Context:** A superficial signed cookie alone does not support revocation, idle timeout, rotation, or strong server-side isolation.
- **Decision:**
  - Issue cryptographically random opaque session tokens; store **SHA-256 hashes only** in `StateStore`.
  - Enforce server-side absolute TTL, idle timeout, session rotation on login/re-auth, and explicit logout/revocation.
  - Cookie flags: `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` (`AGENTSHIELD_COOKIE_SECURE=true` outside explicit local HTTP dev).
  - Require constant-time per-session CSRF token validation (`X-CSRF-Token`) plus `Origin`/`Referer` check on every state-mutating request.
  - Bind `(user_id, session_id, agent_id, agent_role)` strictly server-side; enforce ownership checks (`403`) on sessions, files, drafts, and approvals. Never trust caller-supplied identity fields.

## ADR-011: Secure File Uploads & Private Persistent Cloud Run Storage
- **Status:** IMPLEMENTED (`#16`, PR `#25` squash-merged to `main` @ `ac4cb44`; Issue `#15` PR `#24` @ `7fa70b0`)
- **Decision:**
  - Use a `FileStore` interface: isolated local directory (`0o700`, outside `static/`) in dev, and **persistent private Cloud Storage (GCS) bucket** in Cloud Run (never the container filesystem).
  - Allowlist `.pdf`, `.txt`, `.md`, `.csv`, `.json`; enforce magic-byte/MIME validation, `<= 5 MB` streaming cap, server-generated UUID object keys (no path traversal), and pure-Python `pypdf` extraction with page/character caps (zero shell execution).
  - Always register extracted content as `SourceType.DOCUMENT` → `TrustLevel.UNTRUSTED_EXTERNAL` + `content_sha256`.

## ADR-012: SSRF-Hardened Controlled Website Retrieval
- **Status:** IMPLEMENTED (`#17`, PR `#26` squash-merged to `main` @ `64695e0`)
- **Decision:**
  - Guarded `fetch_webpage` tool: `https://` only, reject userinfo and non-standard ports, explicitly block `localhost`, `*.local`, and `metadata.google.internal`.
  - Resolve DNS and validate **every** IPv4/IPv6 address (blocking loopback, RFC1918, link-local/`169.254.169.254`, CGNAT, multicast, reserved, and IPv4-mapped IPv6 bypasses).
  - Disable automatic redirects; re-validate scheme, host, DNS, and IP on every hop (max 3 hops). Enforce `connect=5s`, `read=10s`, `<= 512 KB` streaming cap, and safe HTML-to-text stripping.
  - Always register fetched output as `SourceType.WEB_PAGE` → `TrustLevel.UNTRUSTED_EXTERNAL` + `content_sha256`.

## ADR-013: Tiered Email Safety (Drafting First, Approval-Gated Idempotent Sending)
- **Status:** IMPLEMENTED (`#18`, PR `#28` squash-merged to `main` @ `7643c17`)
- **Decision:**
  - Prioritize safe persisted in-app **`draft_email`** (zero external network traffic).
  - Gate **`send_email`** behind explicit digest-bound human approval, recipient allowlist support, CRLF header-injection sanitization, and `#13`'s outbox/idempotency ledger to prevent duplicate sends.
  - Pluggable adapter (`SandboxEmailAdapter` default when credentials unset; SMTP/transactional API via Secret Manager when configured). Full Gmail OAuth inbox integration is explicitly deferred past Release 1 so OAuth verification does not block launch.

## ADR-014: Honest Google Cloud Cost, Quota & Explicit Approval Governance
- **Status:** APPROVED (`#21`)
- **Decision:**
  - Never describe Firestore, Cloud Run, Cloud Storage, Secret Manager, or Gemini API as guaranteed zero-cost.
  - Before enabling any API, changing billing/IAM, creating cloud resources, or deploying, perform read-only `gcloud` inspection, document exact free quotas, billing requirements, and potential metered charges, and obtain **explicit human project-owner approval**.
