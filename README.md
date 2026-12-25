# AgentShield

**Trust the Agent. Verify Every Action.**

AgentShield is a runtime security and provenance-aware authorization gateway for autonomous AI agents, built for the **Gemini 4 Sprints** challenge.

**Core principle:** *Gemini proposes actions. AgentShield authorizes actions.*

- **Live Demo (Free Render Tier, Mock Mode):** https://agentshield-ptju.onrender.com *(click **Dev Demo Sign-In**; first request after idle may take ~30–50s to wake)*
- **Demo Video (Narrated Walkthrough on LinkedIn):** https://www.linkedin.com/feed/update/urn:li:activity:7542257676693532673/

---

## Why AgentShield?

Autonomous AI agents can read documents, browse websites, draft and send emails, and call external tools. When an agent ingests untrusted content — a PDF attachment, a webpage, an email body, or a tool output — hidden malicious instructions (**indirect prompt injection**) can steer the agent into proposing unauthorized actions such as exfiltrating data, escalating privileges, or calling internal metadata endpoints.

AgentShield sits between the AI agent and every protected tool. Proposed tool calls are **proposals, never permission grants**. Before any tool executes, AgentShield independently validates:

- **Server-controlled identity** — agent identity, role, user ownership, and session validity.
- **Provenance & high-watermark taint** — origin and trust level propagated across multi-step workflows (`TRUSTED_SYSTEM` → `TRUSTED_USER` → `UNTRUSTED_EXTERNAL`).
- **Deterministic policy** — least-privilege rule evaluation (`BLOCK > REQUIRE_APPROVAL > ALLOW`).
- **Independent risk score** — action sensitivity, target scope, and untrusted-provenance risk factors.
- **Human approval & replay defense** — immutable, SHA-256 digest-bound, single-use approvals with atomic compare-and-swap (CAS) and pre-execution revalidation.
- **Guarded execution** — capability tokens issued only after authorization passes, with zero direct unprotected routes from the model to tools.

> **Honest enforcement boundary:** AgentShield does not claim to eliminate all prompt injection. It enforces deterministic **tool-execution authorization boundaries** and taint traceability; it cannot guarantee that pure-text LLM summaries derived from untrusted input are semantically faithful or harmless.

---

## Key Capabilities

- **Interactive Conversational Workspace (`src/agentshield/static/`)** — Light, minimal web workspace featuring chat, private file uploads, inline human approvals, safe email drafting, a Security Inspection Lab, and a redacted Audit Trail. Pure-DOM rendering via `textContent` only — zero `innerHTML`, zero `eval`, zero web-storage tokens.
- **Backend-Controlled Provenance & Strict Validation** — Pydantic v2 models (`extra="forbid"`) reject schema smuggling. The model can never self-assert identity, role, trust level, provenance IDs, or authorization status.
- **Fail-Closed Policy & Risk Engines** — Unknown agents, tools, operations, target resources, missing provenance, invalid arguments, or evaluation errors always fail closed to `BLOCK`.
- **Storage-Enforced Approval Lifecycle** — Strict state machine (`PENDING → APPROVED → CONSUMED` or `PENDING → DENIED`) enforced inside both SQLite and Firestore storage APIs. Duplicate IDs, invalid transitions, terminal metadata edits, digest mismatches, and replays are rejected.
- **Idempotent Execution Outbox** — Tracks external side-effect dispatch state to prevent unsafe duplicate retries after ambiguous failures (without claiming exactly-once delivery to external third-party providers).
- **Controlled Guarded Tool Suite:**
  - `read_document` — reads synthetic/internal knowledge-base documents.
  - `list_uploaded_files` / `read_uploaded_file` — owner-scoped private file access.
  - `fetch_webpage` — SSRF-hardened HTTPS retrieval (DNS/IP pinning, private/loopback/link-local/metadata blocking, manual validated redirects, strict port/header/size/deadline bounds).
  - `draft_email` — saves local drafts for human review with zero network traffic.
  - `send_email` — approval-gated external send (`sandbox` simulated backend by default; optional allowlisted SMTP).
  - `http_post`, `export_data`, `delete_file` — mediated mock sensitive/destructive tools for policy and approval testing.
- **Hardened Session Authentication** — `scrypt` password hashing, `HttpOnly; Secure; SameSite` cookies, idle and absolute TTLs, atomic session rotation, CSRF token + `Origin`/`Referer` enforcement, login rate limiting, per-user ownership isolation, and ASGI security response headers.
- **Pluggable Persistence & File Storage** — Common `StateStore` (`SQLiteStateStore` with WAL mode locally, `FirestoreStateStore` on Cloud Run) and private file store (`LocalFileStore` locally, `GCSFileStore` on Cloud Run).
- **Redacted Append-Only Audit Trail** — Records `args_digest`, policy rule, risk level/score, provenance IDs, decision, execution outcome, and safe explanation without persisting raw passwords, API keys, cookies, CSRF tokens, or raw tool arguments for blocked proposals.

---

## Architecture

```mermaid
flowchart LR
    U["User Browser (Workspace UI)"] -->|"HTTPS + Cookie + CSRF"| API["FastAPI Gateway (app.py / auth.py)"]
    API --> ORCH["Orchestrator (orchestrator.py)"]
    ORCH --> ADAPTER["Agent Adapter (mock / Gemini)"]
    ADAPTER -->|"Proposed Tool Calls"| AUTHZ["Authorization Layer (authorization.py)"]
    PROV["Provenance Tracker (provenance.py)"] --> AUTHZ
    POLICY["Policy Engine (policy.py)"] --> AUTHZ
    RISK["Risk Engine (risk.py)"] --> AUTHZ
    AUTHZ -->|"ALLOW / Approved + Capability Token"| TOOLS["Guarded Tools (tools.py)"]
    AUTHZ -->|"REQUIRE_APPROVAL"| STORE["StateStore (SQLite / Firestore)"]
    AUTHZ -->|"BLOCK / Decision"| AUDIT["Redacted Audit Log (audit.py)"]
    TOOLS --> FSTORE["Private File Store (Local / GCS)"]
    TOOLS --> WEB["SSRF-Hardened Fetch (web_tool.py)"]
    TOOLS --> MAIL["Email Adapter (Sandbox / SMTP)"]
    STORE --- AUDIT
```

### Module Layout (`src/agentshield/`)

| Module | Responsibility |
| --- | --- |
| `__init__.py` | Package marker and version metadata |
| `app.py` | FastAPI routes, lifespan startup (including optional idempotent bootstrap user), ASGI security headers middleware, and static workspace serving |
| `auth.py` | `scrypt` hashing, server-side session lifecycle, rotation, CSRF/`Origin` validation, rate limiting, and ownership enforcement |
| `orchestrator.py` | Bounded multi-step conversational turn loop, mid-turn revocation checks, tool mediation, and approval pause/resume |
| `agent_adapter.py` | Mock-mode deterministic proposal generator and live Gemini Interactions API adapter (enforces `store=False`, `input`, timeout/retry bounds) |
| `provenance.py` | Backend-controlled source registration and high-watermark taint propagation |
| `policy.py` | Deterministic least-privilege `PolicyEngine` and `KNOWN_TOOLS` allowlist |
| `risk.py` | Independent impact and untrusted-provenance `RiskEngine` |
| `authorization.py` | Mediation pipeline, canonical SHA-256 proposal digest, single-use approvals, pre-execution revalidation, outbox coordination, and capability-token issuance |
| `tools.py` | Capability-guarded tool entrypoints and redacted execution registry |
| `file_store.py` | Upload validation (type, size, path traversal), bounded PDF/text extraction, and `LocalFileStore` / `GCSFileStore` backends |
| `web_tool.py` | SSRF-hardened HTTPS fetcher with DNS/IP pinning, redirect re-validation, and response limits |
| `email_tool.py` | Email validation, allowlist matching, `SandboxEmailAdapter` (default), and optional TLS SMTP adapter |
| `storage.py` | Common `StateStore` interface, `SQLiteStateStore` (WAL, `0600`), `FirestoreStateStore` (transactional CAS), approval FSM, and execution outbox |
| `audit.py` | Redacted append-only JSONL + `StateStore` audit logger (`0600` file permissions) |
| `models.py` | Frozen/strict Pydantic v2 schemas for proposals, decisions, provenance, approvals, chat, uploads, and drafts |
| `config.py` | Fail-closed environment configuration loader and validators (secrets marked `repr=False`) |
| `demo_scenarios.py` | Synthetic benign, prompt-injection, and approval-required demo scenario definitions |
| `static/` | Conversational workspace UI (`index.html`, `styles.css`, `app.js`) |

---

## Quickstart (Local Development — Mock Mode Default)

No `GEMINI_API_KEY` is required to run AgentShield locally. Mock Mode runs completely offline with deterministic proposals and real security enforcement.

### Prerequisites
- Python `>=3.12`

### 1. Install Dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

*(To include optional Google Cloud Firestore and Cloud Storage client libraries: `pip install -e ".[gcp,dev]"`.)*

### 2. Run Locally in Mock Mode

```bash
AGENTSHIELD_COOKIE_SECURE=false \
AGENTSHIELD_DEV_DEMO_LOGIN=true \
GEMINI_STORE_INTERACTIONS=false \
uvicorn agentshield.app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/` in your browser.

> **Local HTTP warning:** `AGENTSHIELD_COOKIE_SECURE=false` and `AGENTSHIELD_DEV_DEMO_LOGIN=true` are **for local HTTP development only**. Always keep `AGENTSHIELD_COOKIE_SECURE=true` and `AGENTSHIELD_DEV_DEMO_LOGIN=false` in production/HTTPS deployments.

### 3. Optional Startup Bootstrap User

When `AGENTSHIELD_DEV_DEMO_LOGIN=false`, configure an idempotent initial login account via environment variables (password must be `12..512` characters, non-whitespace-only, with no NUL bytes; inject via Secret Manager in production — never commit it):

```bash
export AGENTSHIELD_BOOTSTRAP_USERNAME="operator"
export AGENTSHIELD_BOOTSTRAP_PASSWORD="<12+ char strong password>"
export AGENTSHIELD_BOOTSTRAP_AGENT_ID="assistant-001"
export AGENTSHIELD_BOOTSTRAP_AGENT_ROLE="assistant"
```

### 4. Optional Live Gemini Mode

To enable the live Gemini Interactions API adapter instead of Mock Mode, set `GEMINI_API_KEY` in your runtime environment (copy `.env.example` to `.env` locally; never commit `.env`):

```bash
export GEMINI_API_KEY="<your-gemini-api-key>"
export GEMINI_MODEL="gemini-4-hydrogen"
export GEMINI_STORE_INTERACTIONS=false
```

`GEMINI_STORE_INTERACTIONS=false` passes `store=False` to opt out of server-side Interactions API storage. Never send real personal data, credentials, or secrets in prompts. Live Gemini end-to-end checks are opt-in and remain unverified when `GEMINI_API_KEY` is unset.

---

## API Overview

All state-changing endpoints require an authenticated session cookie **and** `X-CSRF-Token` (plus `Origin`/`Referer` validation when configured).

| Group | Endpoints | Purpose |
| --- | --- | --- |
| Health & UI | `GET /health`, `GET /` | Liveness/config status (`store_interactions: false`, zero secrets) and workspace UI |
| Auth | `POST /api/auth/login`, `POST /api/auth/dev-login`, `GET /api/auth/me`, `POST /api/auth/rotate`, `POST /api/auth/logout`, `POST /api/auth/logout-all` | Session login, opt-in dev demo login, rotation, and revocation |
| Chat Orchestrator | `POST/GET /api/chat/sessions`, `GET /api/chat/sessions/{id}`, `POST /api/chat/sessions/{id}/messages`, `POST /api/chat/sessions/{id}/approvals/{approval_id}` | Owner-scoped multi-step chat turns and inline approval resume |
| Files | `POST /api/files/upload`, `GET /api/files`, `DELETE /api/files/{id}` | Private upload to local/GCS storage registered as `UNTRUSTED_EXTERNAL` provenance |
| Email Drafts | `GET /api/drafts`, `GET/PATCH/DELETE /api/drafts/{id}`, `POST /api/drafts/{id}/request-send` | Review, edit, and submit approval-gated `send_email` proposals |
| Gateway & Approvals | `POST /api/actions/evaluate`, `GET /api/approvals`, `GET/POST /api/approvals/{id}` | Direct action evaluation and single-use digest-bound approval handling |
| Visibility & Demo | `GET /api/audit`, `GET /api/provenance`, `POST /api/demo/run`, `POST /api/demo/inspect` | Redacted audit trail, provenance listing, and synthetic security lab probes |

---

## Configuration

See [`.env.example`](.env.example) for the complete, commented variable reference. Key defaults:

| Variable | Default | Notes |
| --- | --- | --- |
| `GEMINI_MODEL` | `gemini-4-hydrogen` | Configurable model identifier |
| `GEMINI_STORE_INTERACTIONS` | `false` | Opt-out of server-side Interactions API storage |
| `AGENTSHIELD_STORE_BACKEND` | `sqlite` | `sqlite` (local WAL) or `firestore` (Cloud Run) |
| `AGENTSHIELD_FILE_STORE_BACKEND` | `local` | `local` (outside `static/`) or `gcs` (private bucket) |
| `AGENTSHIELD_EMAIL_BACKEND` | `sandbox` | `sandbox` (offline simulated) or `smtp` (TLS + allowlist) |
| `AGENTSHIELD_COOKIE_SECURE` | `true` | Keep `true` for HTTPS / production |
| `AGENTSHIELD_DEV_DEMO_LOGIN` | `false` | Fail-closed; enable only for local demos |
| `AGENTSHIELD_REQUIRE_ORIGIN_ON_LOGIN` | `false` | Set `true` for strict browser-only deployments |
| `AGENTSHIELD_ALLOWED_ORIGINS` | *(empty)* | Explicit external `https://` origin allowlist behind TLS proxies |
| `AGENTSHIELD_ORCHESTRATOR_MAX_STEPS` | `5` | Bounded agent loop steps (`1..20`) |
| `AGENTSHIELD_WEB_ALLOWED_PORTS` | `443` | Restricts `fetch_webpage` destination ports |

---

## Testing & Verification

Run the offline Pytest suite:

```bash
pytest -v --tb=short
```

**Latest verified offline suite result:** **`814 passed, 3 skipped, 0 failed`** (`3 skipped` = opt-in live Gemini smoke tests in `tests/test_live_gemini_smoke.py`).

Test coverage spans 16 files under `tests/`:
- **Core security & mediation:** `test_provenance.py`, `test_policy_risk.py`, `test_authorization.py`, `test_api_mediation.py`, `test_audit_redaction.py`
- **Persistence & auth:** `test_storage_persistence.py`, `test_auth_sessions.py`
- **Agent & tools:** `test_agent_adapter.py`, `test_orchestrator.py`, `test_file_upload_security.py`, `test_web_ssrf.py`, `test_email_safety.py`, `test_live_gemini_smoke.py`
- **UI, deployment & regression:** `test_workspace_ui.py`, `test_deployment_config.py`, `test_prod_security_regression.py`

---

## Google Cloud Run Deployment

AgentShield ships with a hardened container image ([`Dockerfile`](Dockerfile) and [`.dockerignore`](.dockerignore)):
- `python:3.12-slim` base installing package-only `.[gcp]`.
- Non-root runtime user (`agentshield`, UID/GID `10001`).
- `/app` root-owned read-only; writable runtime directories under `/tmp` (`0700`).
- Safe production defaults baked into `ENV` (`GEMINI_STORE_INTERACTIONS=false`, `AGENTSHIELD_COOKIE_SECURE=true`, `AGENTSHIELD_DEV_DEMO_LOGIN=false`, `AGENTSHIELD_EMAIL_BACKEND=sandbox`, `$PORT`-compatible `uvicorn` entrypoint).

See **[`docs/deploy-cloud-run.md`](docs/deploy-cloud-run.md)** for the complete Cloud Shell preflight, Artifact Registry, Firestore Native, private GCS, Secret Manager, Mock Mode Cloud Run deploy, and post-deployment E2E verification runbook.

> **Cost & billing note (`ADR-014`):** None of the GCP or Gemini services (Cloud Run, Firestore, Cloud Storage, Secret Manager, Cloud Build, Artifact Registry, or Gemini API) are guaranteed zero-cost. An active billing account is required and metered charges apply beyond free quotas. Set a billing budget alert and a GCS upload lifecycle TTL rule before running production workloads.

### Live Deployment Status
- **Public Live Demo (Render Free Web Service, Mock Mode):** https://agentshield-ptju.onrender.com *(runs the hardened Docker image in Mock Mode with SQLite, local private uploads, `AGENTSHIELD_EMAIL_BACKEND=sandbox`, `AGENTSHIELD_DEV_DEMO_LOGIN=true`, and `GEMINI_STORE_INTERACTIONS=false`; free-tier instances spin down after 15 minutes of inactivity).*
- **Sprint Cloud Run Verification (Historical):** AgentShield was also verified live over HTTPS on Google Cloud Run in **Mock Mode** with Firestore Native persistence, private GCS uploads (uniform bucket-level access and enforced public-access prevention), Secret Manager bootstrap credentials, revision-recycle durability, and redacted Cloud Run logs (**`16/16` live HTTPS E2E checks passed**, including direct `POST /api/actions/evaluate` SSRF checks for `http://169.254.169.254/latest/meta-data/` on both `external_disallowed` and `public_web` returning `BLOCK` / `executed=False`; note Mock Mode chat itself does not synthesize `fetch_webpage` proposals — see [`coordination/HANDOFFS.md`](coordination/HANDOFFS.md) for the redacted report). That temporary sprint lab environment was reclaimed after the event ended.

Watch the narrated end-to-end walkthrough on LinkedIn: https://www.linkedin.com/feed/update/urn:li:activity:7542257676693532673/

---

## Known Limitations

- **Live Gemini mode:** Mock Mode is the default. Live Gemini API execution is opt-in and unverified on deployments where `GEMINI_API_KEY` is unset.
- **Email delivery:** The default `SandboxEmailAdapter` is simulated (zero real emails sent). Live SMTP requires explicit configuration and secrets; Gmail OAuth is deferred past Release 1.
- **Outbox semantics:** AgentShield prevents unsafe duplicate retries after ambiguous failures, but does not claim exactly-once delivery across external third-party providers.
- **Firestore offline testing:** Offline unit tests exercise `FirestoreStateStore` via a fake client; real multi-instance Firestore contention testing remains an operational consideration.
- **Stranded-record recovery & query indexing:** Operational recovery helpers for stranded `PENDING_APPROVAL` drafts or orphaned `DISPATCHING` outbox entries and indexed `list_*` queries are tracked as deferred hardening items.
- **Lab deployment service account:** In restricted lab environments lacking IAM/service-account admin roles, deploying with a dedicated least-privilege runtime service account requires a project owner to create and bind the SA.

---

## Documentation & Governance

- [`AGENTS.md`](AGENTS.md) — product vision, security requirements, and engineering rules
- [`docs/security-threat-model.md`](docs/security-threat-model.md) — threat model, attack scenarios (`T-01`–`T-07`), and prior-art positioning
- [`docs/deploy-cloud-run.md`](docs/deploy-cloud-run.md) — Cloud Shell & Google Cloud Run deployment runbook
- [`coordination/DECISIONS.md`](coordination/DECISIONS.md) — architectural decision records (`ADR-001`–`ADR-014`)
- [`coordination/TASKS.md`](coordination/TASKS.md) — roadmap, branch topology, and issue tracking status
- [`coordination/HANDOFFS.md`](coordination/HANDOFFS.md) — verified implementation, review, test, and deployment handoffs
