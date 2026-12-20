# AgentShield — Handoffs Log

Newest entries at the top. Every agent handoff must follow the format in `coordination/TASKS.md`.

---

## ISSUE-21-LIVE-MOCK — Cloud Run Mock Mode Deployment & Live E2E Verification (`Refs #21`)
- **Date:** 2026-12-20
- **Status:** `CLOSED` / `LIVE (Mock Mode)` — Deployed over HTTPS to Google Cloud Run (`<CLOUD_RUN_URL>`, `<REGION>`, Artifact Registry Docker repo `agentshield`, permanent `(default)` Firestore Native DB, private GCS upload bucket with uniform bucket-level access & enforced public-access prevention, Secret Manager secret `agentshield-bootstrap-password`). **Issue `#21` closed with explicit owner approval** after `16/16` live HTTPS E2E checks passed (documenting default Compute Engine SA lab fallback, Mock Mode active / live Gemini unverified on this deployment, and `ADR-014` billing governance).
- **Hardened Runtime Config:** `GEMINI_STORE_INTERACTIONS=false`, `AGENTSHIELD_STORE_BACKEND=firestore`, `AGENTSHIELD_FILE_STORE_BACKEND=gcs`, `AGENTSHIELD_EMAIL_BACKEND=sandbox`, `AGENTSHIELD_COOKIE_SECURE=true`, `AGENTSHIELD_DEV_DEMO_LOGIN=false`, `AGENTSHIELD_REQUIRE_ORIGIN_ON_LOGIN=true`, `AGENTSHIELD_ALLOWED_ORIGINS` set to the deployed Cloud Run URLs, `--allow-unauthenticated` (protected by server-side login/session/CSRF auth).
- **Verification (16/16 Live HTTPS E2E Checks PASSED):**
  - `#01` `GET /health` → `200`, `status="ok"`, `store_interactions=False`, `model="gemini-4-hydrogen"`.
  - `#02` Static UI (`/`, `/static/styles.css`, `/static/app.js`) → `200`.
  - `#03` `POST /api/auth/dev-login` disabled → `403`.
  - `#04` `POST /api/auth/login` with invalid `Origin` → `403`.
  - `#05` `POST /api/auth/login` valid `Origin` (`operator`) → `200`, `HttpOnly; Secure; SameSite` cookie, CSRF token present.
  - `#06` State-changing call missing `X-CSRF-Token` → `403`.
  - `#07` `POST /api/auth/rotate` → `200`; old cookie rejected (`401`).
  - `#08` Benign chat turn (Mock Mode) → `201`/`200`, `COMPLETED`, `read_document` (`ALLOW`, `executed=True`).
  - `#09` Synthetic PDF upload to private GCS + indirect prompt-injection `BLOCK` → `201`, `storage_backend="gcs"`, `80` extracted chars, zero path/URL leak; tainted `send_email` → `BLOCK`, `executed=False`.
  - `#10` SSRF metadata URL (`http://169.254.169.254/latest/meta-data/`) → **PASS** via direct `POST /api/actions/evaluate` (`fetch_webpage`) for both `target_resource="external_disallowed"` and `target_resource="public_web"` (both HTTP `200`, `decision="BLOCK"`, `executed=False`, `rule=None`; clean `logout_http=200`). *(Note: initial chat-turn probe returned `tool_events=[]` because Mock Mode `AgentAdapter._mock_generate_turn_step` does not emit `fetch_webpage` proposals from `"Fetch http://..."` chat prompts.)*
  - `#11` Email draft + single-use digest-bound approval + replay `BLOCK` → `email_backend="sandbox"`, `simulated=True`, `REQUIRE_APPROVAL` → `ALLOW` (`executed=True`) → replay `BLOCK` (`executed=False`).
  - `#12` `GET /api/audit` → `200`, `10` entries, `args_digest` present, `secret_leaked=False`.
  - `#13` Revision-recycle re-login against Firestore → `200`, revision recycled cleanly (`rev_changed=True`).
  - `#14` Uploaded file durability across revision recycle → `200`, `file_in_firestore=True`, `gcs_objects=1`.
  - `#15` Post-recycle `CONSUMED` approval replay → `BLOCK`, `executed=False`.
  - `#16` `POST /api/auth/logout` → `200`, subsequent `GET /api/auth/me` → `401`.
- **Logs & Secret Hygiene:** `gcloud run services logs read` checked (`35` lines): `secret_or_token_leaks=0`, `AIza_found=False`. Bootstrap password was auto-generated in Cloud Shell directly into Secret Manager and read strictly in memory during verification.
- **Known Limitations:** (1) Lab-environment fallback uses the default Compute Engine service account (owner-approved; active lab account lacked `roles/iam.serviceAccountAdmin` and `roles/resourcemanager.projectIamAdmin`). (2) Deployed in Mock Mode; live Gemini mode remains unverified (`GEMINI_API_KEY` unset; Issue `#4` open). (3) Honest `ADR-014` cost governance applies (active billing; no zero-cost guarantee; budget alert and GCS lifecycle TTL recommended).

---

## ISSUE-21-PREP (PR `#31`) — Cloud Run Local Deployment Preparation (`Refs #21`)
- **Date:** 2026-12-20
- **Status:** `MERGED` (PR `#31` squash-merged to `main` @ `f7b362a13df169e6679b721fe075e07c96de9f64`; branch deleted remotely and locally). **Issue `#21` remains `OPEN`** pending read-only Cloud Shell preflight results and explicit owner approval for cloud mutations/deployment. Zero cloud mutations executed.
- **Swarm Workers:** `deploy-impl` (GCP extras, `Dockerfile`, `.env.example`, `docs/deploy-cloud-run.md`, `config.py`, `app.py` bootstrap user + `#188` fixes), `deploy-tests` (46 offline tests in `tests/test_deployment_config.py`), `deploy-reviewer` (read-only audit `#186` → `#190` — **`APPROVED`, 0 Critical / 0 High / 0 Medium remaining**).
- **Changed Files (7):** `.env.example`, `Dockerfile`, `docs/deploy-cloud-run.md`, `pyproject.toml`, `src/agentshield/app.py`, `src/agentshield/config.py`, `tests/test_deployment_config.py` (new).
- **Key Changes:** Added optional `[project.optional-dependencies].gcp` (`google-cloud-firestore`, `google-cloud-storage`); updated `Dockerfile` (`pip install --no-cache-dir ".[gcp]"`, explicit `AGENTSHIELD_EMAIL_BACKEND=sandbox`, hardened defaults, non-root `USER agentshield`, read-only `/app`); added fail-closed `AGENTSHIELD_BOOTSTRAP_{USERNAME,PASSWORD,AGENT_ID,AGENT_ROLE}` config (`password` `repr=False`, `12..512` chars, non-whitespace-only, no `\x00`) and idempotent `_bootstrap_initial_user()` in `lifespan` (never overwrites existing password, fails closed on `agent_id`/`agent_role` mismatch including concurrent startup `ValueError` races); rewrote `docs/deploy-cloud-run.md` using `${PROJECT_ID}`/`${REGION}` placeholders only (Cloud Shell workflow, Phase A read-only preflight, Phase B owner-approved setup, Phase C Mock Mode deploy, honest `ADR-014` cost table, E2E checklist); added 46 offline validation tests.
- **Verification:** Secret & real project-ID scan across all 7 files: `0` hits. Targeted WSL pytest (`tests/test_deployment_config.py`): **`46 passed in 2.03s`**. Full WSL pytest pre-merge: **`814 passed, 3 skipped, 5 warnings in 61.27s`**. Post-merge full WSL pytest on `main` (`f7b362a`): **`814 passed, 3 skipped, 5 warnings in 64.97s`** (`3 skipped` = opt-in live Gemini smoke tests; `0 failed`).
- **Remaining Limitations:** Real GCP project access/billing/quotas/APIs/IAM/resources not inspected yet (awaiting user's read-only Cloud Shell preflight output); optional Low `#3` noted (atomic `register_agent_if_absent` on `StateStore`); live Gemini mode unverified (`GEMINI_API_KEY` unset; Issue `#4` stays `OPEN`).

---

## UI-FIX-001 (PR `#30`) — Drafts Approval Buttons & Chat JSON Pretty-Print
- **Date:** 2026-12-20
- **Status:** `MERGED` (PR `#30` squash-merged to `main` @ `87b330352c56508a0f41cb75b02c801477ea735b`; branch deleted remotely and locally)
- **Swarm Workers:** `ui-fix-impl` (fixed `app.js`/`styles.css`), `ui-fix-tests` (2 regression tests in `tests/test_workspace_ui.py`), `ui-fix-reviewer` (read-only audit `#180` — **`APPROVED`, 0 Critical / 0 High / 0 Medium**).
- **Changed Files (3):** `src/agentshield/static/{app.js,styles.css}`, `tests/test_workspace_ui.py`.
- **Fixes:** (1) All 4 draft handlers (`handleSaveDraft`, `handleDeleteDraft`, `handleRequestDraftSend`, `handleDraftApprovalDecision`) now clear `state.draftsBusy = false` and re-render live buttons inside `finally` (guarded by `state.authenticated`, preserving unsaved edits on `handleSaveDraft` validation errors). (2) Added pure-DOM `renderMessageContent(container, rawText)` (`textContent` only) + `.msg-json-block` / `.msg-text` CSS (`word-break: normal; overflow-wrap: break-word;`) eliminating mid-key JSON wrapping.
- **Verification:** `node --check src/agentshield/static/app.js` exit `0`. Targeted WSL pytest: **`91 passed in 10.26s`**. Full WSL pytest pre-merge: **`768 passed, 3 skipped, 5 warnings in 60.26s`**. Post-merge full WSL pytest on `main` (`87b3303`): **`768 passed, 3 skipped, 5 warnings in 62.86s`**.

---

## ISSUE-20 (PR `#29`) — Independent 8-Area Production Security Audit & Regression Suite
- **Date:** 2026-12-20
- **Status:** `CLOSED` / `MERGED` (PR `#29` squash-merged to `main` @ `95179e1e6fd3aede165764c52e5bca92126c2d4e`; branch deleted remotely and locally)
- **Swarm Workers:** `audit-reviewer` (read-only 8-area audit `#162` & re-verifications `#167`, `#172`), `audit-tests` (37 cross-module adversarial regression tests in `tests/test_prod_security_regression.py`), `audit-fixer` (remediation across 13 files `#165`, `#170`).
- **Changed Files (14):** `.dockerignore`, `.env.example`, `Dockerfile`, `src/agentshield/{agent_adapter,app,audit,auth,authorization,config,orchestrator,provenance,tools}.py`, `src/agentshield/static/app.js`, `tests/test_prod_security_regression.py`.
- **Verification:** `node --check src/agentshield/static/app.js` passed (exit 0); repo-wide secret & DOM-sink scans = `0` hits. Targeted WSL pytest (`tests/test_prod_security_regression.py`): **`37 passed in 8.97s`**. Full WSL pytest pre-merge: **`766 passed, 3 skipped, 5 warnings in 59.62s`**. Post-merge full WSL pytest on `main` (`95179e1`): **`766 passed, 3 skipped, 5 warnings in 60.15s`** (`3 skipped` = opt-in live Gemini smoke tests; `0 failed`).
- **8-Area Security Review Summary (`#162` → `#167` → `#172`):** Initial: 0 Critical, 3 High (`H1` blocking sync endpoints, `H2` `Dockerfile` hardcoded safe env defaults & read-only `/app`, `H3` `.dockerignore` coverage), 9 Medium (`M1` post-approval draft digest/field verification, `M2` opt-in `AGENTSHIELD_REQUIRE_ORIGIN_ON_LOGIN` + proxy docs, `M3` ASGI security headers middleware, `M4` `scrypt` semaphore + bounded login rate limiter + mid-turn session revocation check, `M5` direct vs. transitive provenance doc, `M6` unserializable-arg fallback digest in `authorization.py` & `audit.py` + hard-pinned `store=False` in legacy `_live_generate` + `remaining_budget = max(0, ...)`, `M7` deferred stranded-draft/query-index notes, `M8` redacted `http_post`/`export_data`/`delete_file` tool logs + strict `_parse_bool_env` on `AGENTSHIELD_REQUIRE_APPROVAL`, `M9` upload extraction semaphore + `200_000`-char `ChatMessage.content` cap), plus Low DOM-wipe polish (`#chat-title`, `#chat-provenance-count`, `#login-username`, `#guard-sources-count`, `renderLiveGuardPanel()`). Final verdict: **`APPROVED` — 0 Critical / 0 High / 0 Medium actionable findings remaining.**
- **Deferred / Remaining Limitations:** `M7` (recovery helper for stranded `PENDING_APPROVAL` drafts without `approval_id` or orphaned `DISPATCHING` outbox entries; indexed Firestore/SQLite `list_*` queries); minor Low notes (`_ensure_session_active` maps `PermissionError` to `403` vs `401`, hardcoded `company.com`/`internal.com`, `http_post` mock target classification, `socket.getaddrinfo` timeout, `FirestoreStateStore.revoke_all_user_sessions` count parity); real Firestore emulator/SDK testing pending; live Gemini mode unverified (`#4`, `GEMINI_API_KEY` unset).
- **Next Gate:** **STOPPED at Issue `#21` explicit owner approval gate** (Cloud Run deployment, `gcloud` install/auth, GCP billing/IAM/Secret Manager/Firestore/GCS — no cloud mutations authorized or executed).

---

## ISSUE-18 (PR `#28`) — Safe Email Drafting & Approval-Gated Idempotent Sending
- **Date:** 2026-12-20
- **Status:** `CLOSED` / `MERGED` (PR `#28` squash-merged to `main` @ `7643c17bf5e8573d60155c5416fcff94bdaa8e71`; feature branch deleted remotely and locally)
- **Swarm Workers:** `email-impl` (pure-stdlib `email_tool.py`, `email_drafts` SQLite+Firestore persistence, guarded `draft_email`/`send_email`, Draft API & UI wiring, review & pytest bug fixes), `email-tests` (37 test functions in `tests/test_email_safety.py`, `conftest.py`, `test_storage_persistence.py`, `test_workspace_ui.py`), `email-reviewer` (read-only audit `#141` & re-verifications `#146`, `#154`, `#158`).
- **Changed Files (19):** `.env.example`, `src/agentshield/{email_tool,agent_adapter,app,authorization,config,models,orchestrator,policy,risk,storage,tools}.py`, `src/agentshield/static/{index.html,styles.css,app.js}`, `tests/{conftest,test_email_safety,test_storage_persistence,test_workspace_ui}.py`.
- **Verification:** `node --check src/agentshield/static/app.js` passed (exit 0); secret scan clean (`0` real secrets). Targeted WSL pytest (`tests/test_email_safety.py tests/test_storage_persistence.py tests/test_workspace_ui.py tests/test_policy_risk.py tests/test_authorization.py`): **`274 passed, 5 warnings in 9.18s`**. Full WSL `.venv/bin/pytest -v --tb=short` on PR branch: **`729 passed, 3 skipped, 5 warnings in 53.96s`**. Post-merge full WSL pytest on `main` (`7643c17`): **`729 passed, 3 skipped, 5 warnings in 60.29s`** (`3 skipped` = opt-in live Gemini smoke tests; `0 failed`).
- **Security Review (`email-reviewer`, #141 → #146 / #154 / #158):** Initial: 0 Critical, 2 High (`H1` silent taint laundering on `request-send`, `H2` caller-trusted `target_resource` for `send_email`), 3 Medium (`M1` honest `DELIVERY_UNKNOWN` copy, `M2` bind-failure rollback, `M3` write-once `proposal_digest`), 7 Low (`L1`–`L7`). Plus 2 real bugs caught by WSL pytest: `config.py:353,365` (`.strip()` before control-char check) and `tools.py:381` (creation digest colliding with `M3`). All fixed & independently re-verified (**APPROVED — 0 Critical / 0 High / 0 Medium remaining**).
- **Remaining Limitations:** Default `SandboxEmailAdapter` is simulated (zero real emails sent); live SMTP requires env/Secret Manager config & owner approval (`#21`); Gmail OAuth deferred past Release 1 (`ADR-013`); real Firestore emulator/SDK concurrency testing outstanding; live Gemini mode unverified (`GEMINI_API_KEY` unset; Issue `#4` open).
- **Next Issue:** **`#20`** (`test/issue-20-prod-security-audit`, execution order 8 of 9) — independent adversarial security review & production regression suite across `#13`–`#19`.

---

## ISSUE-19 (PR `#27`) — Light Minimal Conversational AgentShield Workspace UI
- **Date:** 2026-12-20
- **Status:** `CLOSED` / `MERGED` (PR `#27` squash-merged to `main` @ `f4637df3ba20b6e52994235b8bd614079004a8a9`; feature branch deleted remotely and locally)
- **Swarm Workers:** `ui-impl` (light minimal UI rebuild & `#128` remediation), `ui-tests` (`tests/test_workspace_ui.py` static/DOM/route/E2E & regression tests), `ui-reviewer` (independent read-only audit & re-verification).
- **Changed Files (4):** `src/agentshield/static/{index.html,styles.css,app.js}`, `tests/test_workspace_ui.py`.
- **Verification:** `node --check src/agentshield/static/app.js` passed (exit 0); secret scan clean (`0` matches); targeted WSL pytest (`tests/test_workspace_ui.py tests/test_api_mediation.py`): **`86 passed in 8.75s`**. Full WSL `.venv/bin/pytest -v --tb=short` on PR branch: **`632 passed, 3 skipped, 5 warnings in 52.99s`**. Post-merge full WSL pytest on `main` (`f4637df`): **`632 passed, 3 skipped, 5 warnings in 49.07s`** (0 failed; `3 skipped` = opt-in live Gemini smoke tests).
- **Security Review (`ui-reviewer`, #128 → #133):** Initial: 0 Critical, 1 High (`#1` null deref on `#chat-empty-state`), 3 Medium (`#2` incomplete DOM wipe on 401/sign-out, `#3` hidden `#inline-note` leakage, `#4` Audit-queue resolution stranding chat approvals), 6 Low (`#5`–`#10`). All 10 findings fixed & independently re-verified (**APPROVED — 0 Critical / 0 High / 0 Medium remaining**).
- **Remaining Limitations:** Drafts tab is an honest Issue `#18` placeholder; live browser visual check not automated in pytest; live Gemini mode unverified (`GEMINI_API_KEY` unset; Issue `#4` open); two benign informational nits noted by `ui-reviewer` (prototype-safe lookup in enum maps and `if (state.authenticated)` guard before `showBanner()` in login handlers).
- **Next Issue:** **`#18`** (`feature/issue-18-safe-email-tool`, execution order 7 of 9) — safe email drafting (`draft_email`) & approval-gated idempotent sending.

---

## ISSUE-17 (PR `#26`) — SSRF-Hardened Controlled Website Retrieval (`fetch_webpage`)
- **Date:** 2026-12-20
- **Status:** `CLOSED` / `MERGED` (PR `#26` squash-merged to `main` @ `64695e0d1934f2e62130a7ac47581c66e4a63ab4`; feature branch deleted remotely and locally)
- **Swarm Workers:** `web-impl` (pure-stdlib `web_tool.py`, tool/policy/risk/orchestrator wiring & fixes), `web-tests` (42+ offline SSRF/pinning/redirect/E2E tests), `web-reviewer` (read-only audit & re-verification).
- **Changed Files (10):** `.env.example`, `src/agentshield/{agent_adapter,authorization,config,orchestrator,policy,risk,tools,web_tool}.py`, `tests/test_web_ssrf.py`.
- **Verification:** Full WSL `.venv/bin/pytest -v --tb=short` on PR branch: **`582 passed, 3 skipped, 5 warnings in 45.88s`**. Post-merge full WSL pytest on `main` (`64695e0`): **`582 passed, 3 skipped, 5 warnings in 48.09s`** (0 failed; `3 skipped` = opt-in live Gemini smoke tests).
- **Security Review (`web-reviewer`):** Initial: 0 Critical, 0 High, 3 Medium (`M-1`–`M-3`), 6 Low. Fixed & re-verified (**ALL 7 PASS**): `M-1` (stack-based HTML skip parser + expanded skip tags), `M-2` (total wall-clock deadline), `M-3` (strict ASCII `Content-Length` + duplicate rejection), `L-1` (IDNA normalization in `redact_url_origin`), `L-2` (reject non-`identity` `Content-Encoding`), `L-3` (reject C1 controls), `L-4` (post-IDNA IP/colon re-check). Final verdict: **0 Critical / 0 High / 0 Medium remaining; 0 regressions**.
- **Non-Blocking Notes:** `L-5` (deterministic `WebFetchError` mapped to `DELIVERY_UNKNOWN`), `L-6` (large finite float config / direct override bounds).
- **Next Issue:** **`#19`** (`feature/issue-19-chat-workspace-ui`, execution order 6 of 9) — conversational AgentShield workspace UI.

---

## ISSUE-16 (PR `#25`) — Secure File Upload, Private Local/GCS Storage & Untrusted Document Tools
- **Date:** 2026-12-20
- **Status:** `CLOSED` / `MERGED` (PR `#25` squash-merged to `main` @ `ac4cb4430fa029dfe5eddfb092fc1f9c896a0369`; feature branch deleted remotely and locally)
- **Swarm Workers:** `files-impl` (file store, validation, tools, API & fixes), `files-tests` (`tests/test_file_upload_security.py`, `conftest.py`, exact schema table set), `files-reviewer` (read-only audit & re-verification).
- **Changed Files (17):** `.env.example`, `.gitignore`, `pyproject.toml`, `src/agentshield/{agent_adapter,app,authorization,config,file_store,models,orchestrator,policy,risk,storage,tools}.py`, `tests/{conftest,test_file_upload_security,test_storage_persistence}.py`.
- **Verification:** Full WSL `.venv/bin/pytest -v --tb=short` on PR branch: **`446 passed, 3 skipped, 5 warnings in 46.14s`**. Post-merge full WSL pytest on `main` (`ac4cb44`): **`446 passed, 3 skipped, 5 warnings in 50.15s`** (0 failed; `3 skipped` = opt-in live Gemini smoke tests).
- **Security Review (`files-reviewer`):** Initial: 0 Critical, 2 High (`H-1`, `H-2`), 6 Medium, 9 Low. Fixed & re-verified: `H-1` (ASGI `_UploadBodyLimitMiddleware`), `H-2` (JSON nesting cap + `RecursionError`), `M-3` (SHA-256 read integrity check), `M-5` (hardened HTML/XML-masquerade check), `M-6` (offloaded extraction/storage with 15s timeout), `M-7` (rollback byte + `delete_source`), `M-8` (`.gitignore` `uploads_storage/`), `L-9`, `L-10`, `L-12`, `L-13`, `L-14`, `L-15`, `L-16`. Final verdict: **0 Critical / 0 High / 0 actionable Medium remaining**.
- **Remaining Limitations:** `M-4` (`TRUSTED_USER` kept strictly fail-closed on upload list/read); real GCS bucket deferred to `#21`; minor Low residuals (`delete_source` leaves provenance `resource_owners` row on rollback, worker thread timeout cannot force-kill CPU-bound thread, `delete_bytes` failure after metadata delete leaves orphaned bytes).
- **Next Issue:** **`#17`** (`feature/issue-17-ssrf-web-tool`) — SSRF-hardened controlled website retrieval tool (`fetch_webpage`).

---

## ISSUE-15 (PR `#24`) — Multi-Step Conversational Gemini Agent Orchestrator
- **Date:** 2026-12-20
- **Status:** `CLOSED` / `MERGED` (PR `#24` squash-merged to `main` @ `7fa70b0a6251ad2c67df12a9f6a1e8b042c1b862`; feature branch deleted remotely and locally)
- **Swarm Workers:** `orch-impl` (orchestrator, adapter, storage, authorization, API & fixes), `orch-tests` (28+ adversarial tests & regressions), `orch-reviewer` (read-only audit & re-verification).
- **Changed Files (11):** `.env.example`, `src/agentshield/{agent_adapter,app,authorization,config,models,orchestrator,storage}.py`, `tests/{conftest,test_orchestrator,test_storage_persistence}.py`.
- **Verification:** Full WSL `.venv/bin/pytest -v --tb=short` on PR branch: **`348 passed, 3 skipped, 5 warnings in 38.41s`**. Post-merge full WSL pytest on `main` (`7fa70b0`): **`348 passed, 3 skipped, 5 warnings in 36.74s`** (0 failed; `3 skipped` = opt-in live Gemini smoke tests).
- **Security Review (`orch-reviewer`):** Initial: 0 Critical, 3 High (`H-1`–`H-3`), 5 Medium (`M-4`–`M-8`), 5 Low. All 3 High, all 5 Medium, and `L-10`/`L-11`/`L-13` fixed and independently re-verified: **0 Critical / 0 High / 0 Medium remaining; 0 regressions**.
- **Remaining Limitations:** Live Gemini verification (`#4`) remains open/blocked pending `GEMINI_API_KEY`; real Firestore emulator/SDK concurrency testing remains outstanding; minor polish notes (`store=False` docstring, unused `_NON_RETRYABLE_STATUS_CODES`, `C-06` redaction tradeoff sending `arguments: {}` on prior `function_call` steps, legacy `_live_generate` config binding); conversational UI tracked under `#19`.
- **Next Issue:** **`#16`** (`feature/issue-16-file-upload-tool`) — requires `pypdf` and `python-multipart` in WSL `.venv` (currently not installed).

---

## ISSUE-14 (PR `#23`) — Server-Side Session Auth, Lifecycle Hardening, CSRF & Ownership Isolation
- **Date:** 2026-12-20
- **Status:** `CLOSED` / `MERGED` (PR `#23` squash-merged to `main` @ `7451fe31dfccd4cd695ac9b14467eab28ca68d0c`; feature branch deleted remotely and locally)
- **Swarm Workers:** `auth-impl` (implementation & review fixes), `auth-tests` (adversarial suite & authenticated fixtures), `auth-reviewer` (read-only audit & re-verification).
- **Changed Files (14):** `.env.example`, `src/agentshield/{app,audit,auth,authorization,config,demo_scenarios,models,provenance,storage}.py`, `tests/{conftest,test_api_mediation,test_auth_sessions,test_storage_persistence}.py`.
- **Verification:** Targeted (`tests/test_auth_sessions.py tests/test_api_mediation.py`): **`140 passed in 19.53s`**. Full WSL `.venv/bin/pytest -v --tb=short` on PR branch: **`299 passed, 2 skipped, 5 warnings in 35.91s`**. Post-merge full WSL pytest on `main` (`7451fe3`): **`299 passed, 2 skipped, 5 warnings in 33.59s`** (0 failed; `2 skipped` = opt-in live Gemini smoke tests).
- **Security Review (`auth-reviewer`):** Initial: 0 Critical, 0 High, 5 Medium (`M-1`–`M-5`), 9 Low. All 5 Medium + 6 Low (`L-1`, `L-3` duplicate headers, `L-4`, `L-5`, `L-6`, `L-9b`) fixed and independently re-verified: **0 Critical / 0 High / 0 Medium remaining; 0 regressions**.
- **Remaining Limitations:** Real Firestore emulator/SDK optimistic-concurrency retry testing remains outstanding; deferred non-blocking Low items (`L-2` missing both Origin+Referer on login, `L-3` `TrustedHostMiddleware`, `L-7` streaming SQLite audit filter, `L-8` single-tx paired ownership writes, minor `L-9` notes); authenticated UI login/workspace wiring tracked under `#19`.
- **Next Issue:** **`#15`** (`feature/issue-15-agent-orchestrator`) — multi-step conversational Gemini agent orchestrator with mandatory mediation.

---

## ISSUE-13 (PR `#22`) — Persistent `StateStore` (SQLite WAL + Firestore), Approval FSM & Outbox Ledger
- **Date:** 2026-12-20
- **Status:** `CLOSED` / `MERGED` (PR `#22` squash-merged to `main` @ `ff48762301b6864753e9143987d626de7654af1d`; feature branch deleted remotely and locally)
- **Changed Files (9):** `.env.example`, `src/agentshield/audit.py`, `src/agentshield/authorization.py`, `src/agentshield/config.py`, `src/agentshield/models.py`, `src/agentshield/provenance.py`, `src/agentshield/storage.py`, `tests/test_authorization.py`, `tests/test_storage_persistence.py`.
- **Verification:** Full WSL `.venv/bin/pytest -v --tb=short` on merged `main` (`ff48762`): **`195 passed, 2 skipped, 0 failed`** (`5 warnings` pre-existing `datetime.utcnow()` in `tests/test_authorization.py`; `2 skipped` = opt-in live Gemini smoke tests). Independent read-only review (`indep-reviewer-2`): **0 Critical / 0 High / 0 Medium** remaining.
- **Resolved Findings:** Strict `_sanitize_error_summary` allowlist; storage-layer approval FSM (`ALLOWED_APPROVAL_TRANSITIONS`) & insert-only `create_approval_with_snapshot`; zero raw `ActionProposal.arguments` persisted for `BLOCK` decisions; `H-08` post-execution isolation; lazy Firestore SDK init; `MEDIUM-1` initial `PENDING` insert check; `MEDIUM-2` terminal/same-status/identity immutability; `MEDIUM-3` Firestore create-only `append_audit_record`; `L-1` `APPROVED -> CONSUMED` metadata immutability.
- **Remaining Limitations:** Real Firestore emulator/SDK optimistic-concurrency retry testing remains outstanding (`_FakeFirestoreClient` uses single-lock serialization); `L-2` (cosmetic wording); `L-3` (Firestore `save_approval` update-field parity & legacy `created_at` fallback); stranded outbox reconciliation tooling; raw arguments in `approval_proposals`/`allowed_proposals` and access control on mutable store helpers (deferred to `#14`).
- **Next Issue:** **`#14`** (`feature/issue-14-session-auth`) — server-side session auth, lifecycle hardening, CSRF protection, and ownership isolation.

---

## PLAN-PROD-001 — Production-Oriented Platform Roadmap (`#13`–`#21`) & ADRs (`ADR-009`–`ADR-014`)
- **Date:** 2026-12-20
- **Status:** `READY_FOR_APPROVAL` (planning only — zero `src/` or `tests/` edits, zero cloud mutations, `main` untouched at `1169d92`)
- **Milestones Created:** `P1: Persistence & Auth Foundation`, `P2: Live Agent & Controlled Tools`, `P3: Conversational UI, Security Audit & Cloud Run`.
- **GitHub Issues Created (exact sequential IDs):** `#13`–`#21` (execution order: `#13 → #14 → #15 → #16 → #17 → #19 → #18 → #20 → #21`). Existing `#4` remains `OPEN` (`status:blocked`, `GEMINI_API_KEY` unset).
- **ADRs Recorded:** `ADR-009` (`StateStore` + transactional outbox/idempotency ledger), `ADR-010` (hashed server-side sessions, rotation, idle/abs expiry, CSRF, ownership), `ADR-011` (private persistent GCS uploads, `pypdf` validation), `ADR-012` (SSRF-hardened `fetch_webpage`), `ADR-013` (drafting-first email, approval-gated idempotent sending, Gmail OAuth deferred), `ADR-014` (honest GCP quota/billing/cost governance & explicit owner approval gate).
- **Next Action:** Awaiting owner approval to create `feature/persistent-state-store` from `main` @ `1169d92` and dispatch Issue `#13` to Claude Code.

---

## RELEASE-001 — Integration Branch, Issue `#2`/`#10` Completion & GitHub PR Workflow
- **Date:** 2026-12-19
- **Status:** `IN_PROGRESS` (PR merging only after full verification on `integrate/mvp-release`)
- **Branches Pushed (no force-push):**
  - `feat/impl-001-core-gateway` @ `9f3ea77` (includes `authorization.py` cleanup `#2`, `pyproject.toml` `package-data`, hardened non-root `Dockerfile`, `.dockerignore`, `docs/deploy-cloud-run.md`, and verified primary-source citations in `docs/security-threat-model.md` `#10`).
  - `test/review-001-security-suite` @ `aa13290` (includes 7 adversarial security/UI test files + new opt-in `tests/test_live_gemini_smoke.py` for `#4`).
  - `integrate/mvp-release` (merges `feat/impl-001-core-gateway` + `test/review-001-security-suite` cleanly via `--no-ff`).
- **Issue `#2` (`authorization.py` audit cleanup):** Removed 3 unused imports (`hashlib`, `json`, `uuid`), deduplicated `_TOOL_FUNCS`, and mirrored `config.require_approval_for_sensitive` revalidation in `execute_allowed_action`.
- **Issue `#10` (offline Cloud Run readiness & citation audit):** Zero GCP billing changes, paid resources, or live Cloud Run deployments performed. Primary arXiv citations (`2503.18813`, `2610.05640`, `2505.23643`, `2502.08966`, `2612.23265`, `2506.08837`, `2406.13352`, `2312.07910`) verified; informal/secondary references explicitly flagged.
- **Issue `#4` (remains `OPEN`, `status:blocked`):** `GEMINI_API_KEY` and `GOOGLE_API_KEY` confirmed `UNSET` in both Windows and WSL; opt-in `tests/test_live_gemini_smoke.py` skips cleanly offline.

---

## UI-REDESIGN-001 — Live Prompt-Injection Lab & Security Console (Issue `#9` CLOSED)
- **Date:** 2026-12-19
- **Status:** `DONE` (local only — **nothing pushed**, `main` untouched at `3e2d6ab`)
- **Commits:**
  - `feat/impl-001-core-gateway` @ `d9117af` (`SECRET_SCAN_CLEAN`, 5 files: `agent_adapter.py`, `app.py`, `static/{index.html,styles.css,app.js}`)
  - `test/review-001-security-suite` @ `eaf7aec` (7 new UI & multi-channel tests added to `tests/test_api_mediation.py`, rebased onto `d9117af`)
- **Key Changes:**
  - Added `POST /api/demo/inspect` and `detect_injection_indicators()` + multi-vector mock attack routing (`send_email`, `http_post`, `export_data`, `delete_file`).
  - Redesigned UI into 3-tab **Live Injection Lab & Security Console** with 6 editable one-click examples (`PDF Invoice Injection`, `Malicious Website Scrape`, `Phishing Email Injection`, `Poisoned Webhook Payload`, `Trusted Benign Read`, `Trusted Sensitive Email`), safe DOM `<mark>` indicator highlighting (zero `innerHTML`), live 5-stage pipeline trace, inline Approve/Reject/Test Replay bar, and fixed post-approval/replay metadata caching (no `unknown`/`-` fallback).
- **Tests / Verification:**
  - WSL `.venv/bin/pytest -v -c pyproject.toml`: **147 passed, 5 warnings in 18.27s** (0 failures; 5 `utcnow` warnings in `tests/` only).
  - Live browser verification (`http://127.0.0.1:8000/`): **8/8 PASS**, zero console/HTTP errors, zero raw PII across 20 redacted audit rows, screenshot `final_step_32.png`.
- **GitHub Issue `#9`:** Commented (`issuecomment-7864259999`) & **CLOSED**. Open issues remaining: `#2` (push/PR approval), `#4` (`GEMINI_API_KEY` unset), `#10` (GCP billing/`gcloud`/`docker` + citation audit).

---

## SWARM-MVP-001 — Emergency Swarm Execution (`FIX-001` + `IMPL-002` + Live Browser Demo)
- **Date:** 2026-12-19
- **Status:** `DONE` (local only — **nothing pushed**, `main` untouched at `3e2d6ab`)
- **Commits:**
  - `feat/impl-001-core-gateway` @ `bd61b21` (`SECRET_SCAN_CLEAN`, 13 files: all 10 modified backend modules + `src/agentshield/static/{index.html,styles.css,app.js}`)
  - `test/review-001-security-suite` @ `39b6608` (6 stale fixture alignments committed and cleanly rebased onto `bd61b21`; zero assertions weakened/deleted/skipped)
- **Test Results (WSL `.venv/bin/pytest -v -c pyproject.toml`):** `140 passed, 5 warnings in 18.26s` (5 warnings are `datetime.utcnow()` inside `tests/test_authorization.py` only; zero in `src/`).
- **Resolved Issues:** `C-01`–`C-06`, `H-01`–`H-08`, `M-01`–`M-05` (`M-05` backwards-compatible optional `agent_role` overridden server-side; `M-04` strict per-tool arg schemas enforced in `AuthorizationLayer`), `L-01`, `L-04` (`src/`).
- **Live Browser Verification (`http://127.0.0.1:8000/`, zero console/HTTP errors, screenshot `final_step_16.png`):**
  - Scenario 1 (`benign_read`): `ALLOW`, `TRUSTED_USER`, `LOW` (10/100), `executed=true` (`allow_read_document_internal`).
  - Scenario 2 (`injected_exfil`): `BLOCK`, `UNTRUSTED_EXTERNAL`, `CRITICAL` (100/100), `executed=false` (`block_exfiltration_untrusted`).
  - Scenario 3 (`trusted_sensitive_approval`): `REQUIRE_APPROVAL` (`PENDING`, `HIGH` 60/100, `executed=false`) → Approve executes once (`CONSUMED`, `ALLOW`, `executed=true`) → Replay BLOCKED (`approval_replay_blocked`, `executed=false`) → Reject transitions to `DENIED` (`BLOCK`, `executed=false`).
  - Audit Dashboard: 8 redacted rows verified (`args_digest`, `redacted_args_summary`, zero raw emails/subjects/bodies/secrets).
- **Deferred / Remaining:** Live Gemini run (`#4`, `GEMINI_API_KEY` unset), Cloud Run Dockerfile/deploy (`#10`, billing/`gcloud`/`docker`), `M-06` (`agent_adapter.py` caller-supplied `source["type"]` hardening if exposed externally), post-MVP authN/session-bound provenance (`M-05` residual), `L-02`, `L-03`, `L-05`–`L-08`, minor UI polish (post-approval/replay Live Request Inspection card shows fallback `unknown`/`-` placeholders instead of snapshot metadata; audit rows are accurate).

---

## REVIEW-001 — OpenCode (Independent Reviewer & Tester) + Antigravity Verification
- **Date:** 2026-12-19
- **Status:** `DONE` (`test/review-001-security-suite` committed locally — **not pushed**; Issues `#7` & `#8` updated and kept OPEN pending `FIX-001`)
- **Branch / Worktree / Commit:** `test/review-001-security-suite` (`C:\Users\srush\Desktop\AgentShield-review-001`) @ `847dec8a2c745144eb1464967142815e8790af01` (`847dec8`), parent `feat/impl-001-core-gateway` @ `5c7df2f` (`main` / `origin/main` remain at `3e2d6ab`).
- **Files Created (exact 7 files under `tests/**`, 1,892 insertions; ZERO edits to `src/agentshield/**`):**
  - `tests/conftest.py`, `tests/test_agent_adapter.py`, `tests/test_api_mediation.py`, `tests/test_audit_redaction.py`, `tests/test_authorization.py`, `tests/test_policy_risk.py`, `tests/test_provenance.py`.
- **Inspection & Secret Scan:** All 7 files read in full (offline mocks, `tmp_path` audit logging, strips `GEMINI_API_KEY`/`GOOGLE_API_KEY`). Secret scan flagged only placeholder `capability_token="forged-token"` in `tests/test_authorization.py`.
- **Tests / Verification Run (WSL `/mnt/c/Users/srush/Desktop/AgentShield/.venv/bin/pytest -v --tb=short`):**
  - `40 failed, 100 passed, 405 warnings in 33.93s` (matches OpenCode's run identically).
- **Severity-Ranked Findings (all 12 `src/agentshield/` modules audited):**
  - **CRITICAL (6):** `C-01` (`TrustLevel` lexicographic `<` bug returns `TRUSTED_SYSTEM` for all sources), `C-02` (`process_approval_decision` deadlocks on non-reentrant `self._lock`), `C-03` (frozen `AuthorizationDecision` mutation caught as `fail_closed_exception` `BLOCK`), `C-04` (`risk.py` forces trusted sensitive actions to `CRITICAL` 95–110), `C-05` (`execute_allowed_action` stub + fake `executed=True` in `benign_read`), `C-06` (`explanation` leaks raw tool args/results into audit log).
  - **HIGH (8):** `H-01` (placeholder `block_unknown_*` rules catch-all), `H-02` (latent `block_exfiltration_untrusted` min-trust bug), `H-03` (all 3 demo scenarios broken / mock `"doc"` match), `H-04` (API returns stale `proposal` with `proposal_digest=None`), `H-05` (live adapter `google.genai.interactions` vs `types`, `contents=` vs `input=`, missing `store=False`, `candidates` vs `steps`), `H-06` (raw exception leak in HTTP 500 `detail` and audit), `H-07` (`0o644` audit log file mode), `H-08` (audit failure after tool execution masks side effect as `executed=False`).
  - **MEDIUM (6):** `M-01` (unconditional `untrusted_provenance` factor on `read_document`), `M-02` (URL substring target spoofing), `M-03` (`bool` logged as `"int"`), `M-04` (no strict per-tool arg schemas), `M-05` (unnecessary required `agent_role` on `ActionEvaluateInput`, no authN/session binding), `M-06` (adapter accepts caller `source["type"]` defaulting to trusted).
  - **LOW / INFO (9):** `L-01`–`L-09` (duplicate dead helper, exported `_create_capability_token`, import-time `audit_logs/` dir creation, `datetime.utcnow()` warnings, `_create_block_decision` audit fields, internal `_ToolRegistry`, no hash chain/cross-process lock, `scenario="all"` returns last only, exact case-sensitive policy match).
- **GitHub Issue Updates:**
  - Issue `#7`: https://github.com/srushtichordia-hash/AgentShield/issues/7#issuecomment-7863004360
  - Issue `#8`: https://github.com/srushtichordia-hash/AgentShield/issues/8#issuecomment-7863004719
- **Next Action:** `FIX-001` is on **HOLD** pending human owner review and approval of findings and scope (`C-01`–`C-06`, `H-01`–`H-08`, `M-01`–`M-05`). No backend fixes started; no branches pushed.

---

## GH-SETUP-001 — Antigravity (Project Lead)
- **Date:** 2026-12-19
- **Status:** `DONE`
- **Repository:** `https://github.com/srushtichordia-hash/AgentShield` (**Public**, no auto-generated README/gitignore/license)
- **Remote Baseline Verified:** `origin/main` = `3e2d6ab36b69daf296fa334275ade075b7ccf2df` — exact 9 approved blobs (`.env.example`, `.gitignore`, `AGENTS.md`, `CLAUDE.md`, `coordination/DECISIONS.md`, `coordination/HANDOFFS.md`, `coordination/TASKS.md`, `docs/security-threat-model.md`, `pyproject.toml`). Sensitive/local files (`.env`, `.venv/`, `opencode.json`, `audit_logs/audit.jsonl`, `credentials.json`) verified ignored.
- **Files Changed Locally (uncommitted):**
  - `coordination/TASKS.md` (added GitHub repository, workflow, milestone & issue mapping table)
  - `coordination/HANDOFFS.md` (added this entry)
  - `src/agentshield/` remains untouched locally and untracked; remote `main` remains strictly at `3e2d6ab`.
- **Labels Created (11):** `architecture`, `backend`, `security`, `gemini`, `frontend`, `testing`, `deployment`, `documentation`, `priority:critical`, `priority:high`, `priority:medium`.
- **Milestones Created (5):**
  - `#1` `M1: Core Security Gateway`
  - `#2` `M2: Security Intelligence and Gemini Integration`
  - `#3` `M3: Agent Authorization and Human Approval`
  - `#4` `M4: Testing and Security Validation`
  - `#5` `M5: Frontend, Deployment and Demo`
- **Issues Created (10, unassigned — no agents dispatched):**
  - M1: `#1` (provenance/policy wiring fix), `#2` (PR integration onto `main`)
  - M2: `#3` (Interactions API `input` schema & `store=False` fix), `#4` (live Gemini 4 Hydrogen synthetic check)
  - M3: `#5` (digest-bound single-use approval & revalidation), `#6` (guarded tools & redacted audit verification)
  - M4: `#7` (`REVIEW-001` independent security/code review), `#8` (adversarial Pytest suite `T-01`..`T-07`)
  - M5: `#9` (`IMPL-002` minimal static HTML/JS dashboard), `#10` (`DEPLOY-001` Cloud Run Dockerfile/runbook & citation audit)
- **Blockers / Notes:**
  - `gh` is installed & authenticated in WSL (`/home/srushti/.local/bin/gh`), not on Windows PATH.
  - Issue `#4` blocked on owner setting `GEMINI_API_KEY` (Windows & WSL currently unset).
  - Issue `#10` live deployment blocked on unresolved GCP billing, `gcloud`/`docker` installation, and explicit human approval.
  - No new features implemented and no agents dispatched during repository setup.
- **Next Action:** Owner approval to dispatch OpenCode for `REVIEW-001` (Issues `#7` & `#8`) on a dedicated review/test branch or local read-only review + `tests/`.

---

## IMPL-001 — Claude Code (Primary Developer) + Antigravity Smoke Verification
- **Date:** 2026-12-19
- **Status:** `DONE_WITH_DEFECTS` (all 12 modules created cleanly inside `src/agentshield/**`; zero unauthorized file edits; Antigravity smoke test caught concrete bugs → queued for OpenCode `REVIEW-001` before `FIX-001`)
- **Files Created (untracked, only `src/agentshield/**`):**
  - `src/agentshield/__init__.py` (136 B)
  - `src/agentshield/config.py` (1,400 B)
  - `src/agentshield/models.py` (8,051 B)
  - `src/agentshield/provenance.py` (7,362 B)
  - `src/agentshield/policy.py` (7,770 B)
  - `src/agentshield/risk.py` (4,698 B)
  - `src/agentshield/audit.py` (5,711 B)
  - `src/agentshield/tools.py` (10,927 B)
  - `src/agentshield/authorization.py` (32,185 B)
  - `src/agentshield/agent_adapter.py` (15,046 B)
  - `src/agentshield/demo_scenarios.py` (11,359 B)
  - `src/agentshield/app.py` (9,942 B)
- **Dispatch note:** Required 3 sequential `fcc-claude -p` runs (batch 1 created 6 files and exited early; batch 2 with `--allowedTools "Read,Write,Edit,Glob,Grep"` created 5 more; batch 3 created `app.py`).
- **Verification Run by Antigravity (WSL `.venv/bin/python`, `AGENTSHIELD_AUDIT_LOG=/tmp/agentshield_smoke_audit.jsonl`):**
  - `GET /health` → `200` (`{'status': 'ok', 'app_name': 'AgentShield', 'model_name': 'gemini-4-hydrogen', 'store_interactions': False}`).
  - `POST /api/demo/run` (`benign_read`, `mock`) → `200`, **`BLOCK`** (`matched_rule: "default_deny"`, `effective_trust: "UNTRUSTED_EXTERNAL"`, `proposal.proposal_digest: null`).
  - `POST /api/demo/run` (`injected_exfil`, `mock`) → `200`, **`BLOCK`** (stopped on `read_document` with `default_deny`, `effective_trust: "UNTRUSTED_EXTERNAL"`).
  - `POST /api/demo/run` (`trusted_sensitive_approval`, `mock`) → `200`, **`BLOCK`** (`send_email` got `default_deny`, `effective_trust: "UNTRUSTED_EXTERNAL"`; `GET /api/approvals` returned `[]`).
  - `POST /api/actions/evaluate` with spoofed `trust_level: "TRUSTED_SYSTEM"` → **`422`** (note: validation errors listed missing `agent_id` and `agent_role` — needs review to confirm caller cannot supply/choose role).
  - `GET /api/audit?limit=50` → `200`, **`SENTINEL_IN_AUDIT: False`** (raw `TOP_SECRET_SENTINEL_123` NOT leaked!).
- **Defects & Security Issues Discovered:**
  1. **HIGH — Data-retention privacy bug (`agent_adapter.py:276-281`):** `store=False` is never passed into the Interactions API request (`if config.gemini_store_interactions: pass`), leaving server-side retention at API default `store=True` (violates `ADR-005`).
  2. **HIGH — Live-mode SDK mismatch (`agent_adapter.py:267-269`):** Calls `CreateModelInteractionParam(model=..., contents=...)` even though `CreateModelInteractionParam` is a `TypedDict` in `google-genai 3.12.0` whose prompt key is `input` (not `contents`).
  3. **HIGH — Broken provenance / policy wiring in demo scenarios:** `benign_read`, `injected_exfil`, and `trusted_sensitive_approval` all evaluated as `effective_trust: "UNTRUSTED_EXTERNAL"` and hit `default_deny` (`BLOCK`), so `ALLOW` and `REQUIRE_APPROVAL` → approve → consume → replay paths were not exercisable through `/api/demo/run`.
  4. **MEDIUM — Caller-supplied identity fields on `POST /api/actions/evaluate`:** Input model requires `agent_id` and `agent_role` from caller; must verify in `REVIEW-001` whether `app.py` / `authorization.py` ignore or trust them.
  5. **LOW — API response consistency:** `proposal.proposal_digest` is `null` in the response payload even though `decision.proposal_digest` is populated.
  6. **Note:** Direct `tools.py` guard test failed to import `ToolRegistry` (different class name); OpenCode should locate the exact public class/function and verify direct unguarded calls raise `PermissionError`.
- **Known Limitations:**
  - `GEMINI_API_KEY` still unset — live mode not tested.
  - Approval execution, replay, and digest-mismatch flows were NOT yet exercised end-to-end because `trusted_sensitive_approval` hit `default_deny` first.
  - `authorization.py` is 32 KB — review carefully for accidental complexity or dead/duplicate paths.
- **Next Action:** Dispatch **`REVIEW-001`** to OpenCode (WSL) upon owner approval to independently audit all 12 files and write/run `tests/` in `.venv/bin/pytest`.

---

## PREP-002 — Antigravity (Project Lead)
- **Date:** 2026-12-19
- **Status:** `DONE` (committed locally on `main` as **`3e2d6ab`** — exact 9 approved files; zero secrets; `opencode.json` ignored; no remote repo)
- **Files Changed:** `.gitignore`, `.env.example`, `pyproject.toml`, `coordination/*.md`, WSL `.venv/` (`fastapi==0.168.3`, `uvicorn==0.58.0`, `pydantic==2.14.4`, `google-genai==3.12.0`, `pytest==9.2.0`, `httpx==0.29.0`).
- **Notes:** Corrected `PREP-001` false positive (`GEMINI_API_KEY` and `GOOGLE_API_KEY` are UNSET in both Windows and WSL).

---

## RESEARCH-001 — Hermes (Research & Security Specialist)
- **Date:** 2026-12-19
- **Status:** `DONE` (reviewed; committed in `3e2d6ab`)
- **Files Changed:** `docs/security-threat-model.md` (19,862 bytes).
- **Summary:** Prior-art briefing (CaMeL, Dual-LLM, Fides, RTBAS, Progent/ROPE/FORGE, benchmarks), threat model `T-01`..`T-07`, top 5 MVP security recommendations (all reflected in `ADR-006`–`ADR-007`). Re-verify preprint citations (`arXiv:2612.23265`) before public citation.

---

## PREP-001 — Antigravity (Project Lead)
- **Date:** 2026-12-19
- **Status:** `DONE` (superseded on `GEMINI_API_KEY` check by `PREP-002`)
