# AgentShield — Tasks & Coordination Board

> **Tagline:** Trust the Agent. Verify Every Action.  
> **Authoritative spec:** `AGENTS.md` | **GitHub Repo:** https://github.com/srushtichordia-hash/AgentShield (Public) | **Current phase:** Deployed (Mock Mode) on Cloud Run — `main` @ `58eaf66` (PRs `#11`, `#12`, `#22`–`#31` merged; **814 passed, 3 skipped, 0 failed** offline; **15/16 live HTTPS E2E passed** with revision-recycle durability & `0` log/audit leaks). Issues `#13`–`#20` are `CLOSED`; **`#4`** (`GEMINI_API_KEY` unset) and **`#21`** (live Mock Mode deployed; standalone SSRF probe `#10`, least-privilege SA / owner acceptance, and `#4` remain) stay `OPEN`.

## Branch Topology

| Branch | Commit SHA | Worktree | Pushed? |
|---|---|---|---|
| `main` | `f7b362a` | `C:\Users\srush\Desktop\AgentShield` | Yes (PRs `#11`, `#12`, `#22`–`#31` merged) |
| `feat/impl-001-core-gateway` | `9f3ea77` | *(merged history)* | Yes |
| `test/review-001-security-suite` | `aa13290` | `C:\Users\srush\Desktop\AgentShield-review-001` | Yes |
| `integrate/mvp-release` | `c63ac02` | *(merged history)* | Yes |
| `feat/light-minimal-ui` | `80fd90e` | *(merged history)* | Yes |

## GitHub Repository & Workflow

- **Repository:** `https://github.com/srushtichordia-hash/AgentShield` (Public; remote `origin`)
- **Official tracking:** GitHub Issues (#1–#10) are the official source of task tracking, synchronized here with `coordination/TASKS.md` and `coordination/HANDOFFS.md`.
- **Branch & PR policy:**
  - Keep `main` at reviewed commits only (currently `3e2d6ab`).
  - Use dedicated feature branches for independent work (e.g., `fix/provenance-policy`, `test/security-suite`).
  - Open Pull Requests for code review and link them to issues with `Closes #<issue_number>`.
- **Milestones & Issue Mapping:**

| Milestone | Issue | Title | Agent Label | GitHub Status | Maps To |
|---|---|---|---|---|---|
| **M1: Core Security Gateway** | `#1` | Fix backend-controlled provenance wiring and policy evaluation in core gateway | `agent:claude-code` | `CLOSED` (`status:verified-local`) | `FIX-001` |
| **M1: Core Security Gateway** | `#2` | Integrate core security gateway backend onto main via reviewed feature branch PR | `agent:antigravity` | `PR_OPEN` (`integrate/mvp-release` → `main`) | `IMPL-001` → PR |
| **M2: Security Intelligence and Gemini Integration** | `#3` | Fix Gemini Interactions API v1 request schema and enforce `store=False` privacy default | `agent:claude-code` | `CLOSED` (`status:verified-local`) | `FIX-001` |
| **M2: Security Intelligence and Gemini Integration** | `#4` | Verify live Gemini 4 Hydrogen function-calling proposal flow with synthetic prompt | `agent:antigravity` | `OPEN` (`status:blocked` — `GEMINI_API_KEY` unset; opt-in test added) | Live check |
| **M3: Agent Authorization and Human Approval** | `#5` | Harden immutable digest-bound single-use human approval and pre-execution revalidation | `agent:claude-code` | `CLOSED` (`status:verified-local`) | `FIX-001` |
| **M3: Agent Authorization and Human Approval** | `#6` | Verify guarded tool execution boundary and redacted append-only audit trail | `agent:claude-code` | `CLOSED` (`status:verified-local`) | `FIX-001` |
| **M4: Testing and Security Validation** | `#7` | Perform independent security and code review of `IMPL-001` backend (`REVIEW-001`) | `agent:opencode` | `CLOSED` (`status:verified-local`) | `REVIEW-001` |
| **M4: Testing and Security Validation** | `#8` | Build adversarial Pytest security test suite covering `T-01`..`T-07` | `agent:opencode` | `CLOSED` (`status:verified-local`) | `REVIEW-001` |
| **M5: Frontend, Deployment and Demo** | `#9` | Build minimal static HTML/JS demonstration dashboard (`IMPL-002`) | `agent:claude-code` | `CLOSED` (`status:verified-local` — `d9117af` / `eaf7aec`, 147/147 green) | `IMPL-002` |
| **M5: Frontend, Deployment and Demo** | `#10` | Prepare Cloud Run Dockerfile, deployment runbook, and threat-model citation audit (`DEPLOY-001`) | `agent:hermes` | `CLOSED` (`status:verified-local` — PR `#11`) | `DEPLOY-001` |

### Production-Oriented Roadmap (Exact Execution Sequence)

> **First Product Vertical Slice Milestone:** Authenticated user opens AgentShield → enters natural-language task → Gemini proposes tool call(s) → AgentShield independently evaluates → authorized tools execute, unsafe calls block, sensitive actions pause for digest-bound human approval → results & security explanations appear inline in conversation → redacted audit events persist.

| Order | Issue | Milestone | Title | Branch | Owner / Reviewer | Depends On | Status |
|---|---|---|---|---|---|---|---|
| **1** | `#13` | `P1` | Persistent `StateStore` (SQLite WAL + Firestore) + idempotency/outbox ledger | `feature/persistent-state-store` *(deleted post-merge)* | Swarm (`storage-fsm-2`, `test-hardener`, `indep-reviewer-2`) | `main` @ `1169d92` | `CLOSED` (PR `#22` @ `ff48762`, **195 passed, 2 skipped, 0 failed**) |
| **2** | `#14` | `P1` | Server-side session auth, lifecycle hardening, CSRF & ownership isolation | `feature/issue-14-session-auth` *(deleted post-merge)* | Swarm (`auth-impl`, `auth-tests`, `auth-reviewer`) | `#13` | `CLOSED` (PR `#23` @ `7451fe3`, **299 passed, 2 skipped, 0 failed**) |
| **3** | `#15` | `P2` | Multi-step conversational Gemini agent orchestrator (mandatory mediation) | `feature/issue-15-agent-orchestrator` *(deleted post-merge)* | Swarm (`orch-impl`, `orch-tests`, `orch-reviewer`) | `#13`, `#14` (`#4` for live check) | `CLOSED` (PR `#24` @ `7fa70b0`, **348 passed, 3 skipped, 0 failed**) |
| **4** | `#16` | `P2` | Secure file upload, private GCS storage & untrusted document tool | `feature/issue-16-file-upload-tool` *(deleted post-merge)* | Swarm (`files-impl`, `files-tests`, `files-reviewer`) | `#13`, `#14`, `#15` | `CLOSED` (PR `#25` @ `ac4cb44`, **446 passed, 3 skipped, 0 failed**) |
| **5** | `#17` | `P2` | SSRF-hardened controlled website retrieval tool (`fetch_webpage`) | `feature/issue-17-ssrf-web-tool` *(deleted post-merge)* | Swarm (`web-impl`, `web-tests`, `web-reviewer`) | `#13`, `#15` | `CLOSED` (PR `#26` @ `64695e0`, **582 passed, 3 skipped, 0 failed**) |
| **6** | `#19` | `P3` | Conversational AgentShield workspace UI (chat, upload, inline approvals) | `feature/issue-19-chat-workspace-ui` *(deleted post-merge)* | Swarm (`ui-impl`, `ui-tests`, `ui-reviewer`) | `#15`, `#16`, `#17` | `CLOSED` (PR `#27` @ `f4637df`, **632 passed, 3 skipped, 0 failed**) |
| **7** | `#18` | `P2` | Safe email drafting (`draft_email`) & approval-gated idempotent sending | `feature/issue-18-safe-email-tool` *(deleted post-merge)* | Swarm (`email-impl`, `email-tests`, `email-reviewer`) | `#13`, `#14`, `#15` | `CLOSED` (PR `#28` @ `7643c17`, **729 passed, 3 skipped, 0 failed**) |
| **8** | `#20` | `P3` | Independent OpenCode adversarial security review & regression suite | `test/issue-20-prod-security-audit` *(deleted post-merge)* | Swarm (`audit-reviewer`, `audit-tests`, `audit-fixer`) | `#13`–`#19` | `CLOSED` (PR `#29` @ `95179e1`, **766 passed, 3 skipped, 0 failed**) |
| **9** | `#21` | `P3` | Google Cloud Run deployment (Secret Manager, Firestore, private GCS) | `feature/issue-21-cloud-run-prep` *(Step 3 prep merged via PR `#31` @ `f7b362a`, deleted)* | Swarm (`deploy-impl`, `deploy-tests`, `deploy-reviewer`) + Owner | `#20`, `#4`, Cloud Shell preflight, approval | `OPEN — LIVE (Mock Mode) on Cloud Run; 15/16 E2E passed (revision-recycle durable, 0 leaks); #10 standalone SSRF probe & #4 live Gemini pending` |

### Next Branch Plan — Issue `#13` (`feature/persistent-state-store`)
- **Base:** `main` @ `1169d92` (clean working tree)
- **Branch:** `feature/persistent-state-store`
- **Claude Code Allowed Scope:** `src/agentshield/storage.py`, minimal wiring in `config.py`, `provenance.py`, `authorization.py`, `audit.py`, `app.py`, `.env.example`
- **Forbidden:** `tests/**`, `AGENTS.md`, `CLAUDE.md`, `coordination/*`, `docs/*`, cloud mutations
- **OpenCode Review Scope:** Read-only audit of `src/agentshield/**` + adversarial restart/concurrency/outbox tests in `tests/test_storage_persistence.py`
- **Merge Gate:** All `147` existing tests + new persistence/concurrency/outbox tests pass, zero unresolved Critical/High findings, PR squash-merged with `Closes #13`.

## Team & Verified Invocation Matrix

| Agent | Role | Environment | Verified Invocation | Smoke Test |
|---|---|---|---|---|
| **Antigravity** | Lead Architect / Orchestrator | Windows (`agy` v1.6.0) | Current session | Active |
| **Claude Code** | Primary Developer | Windows (`fcc-claude` v2.1.330) | `fcc-claude -p "<prompt>" --output-format text --permission-mode acceptEdits --allowedTools "Read,Write,Edit,Glob,Grep"` | PASS (`claude-fable-5`, 11s) |
| **Hermes** | Research & Security Specialist | Windows (`hermes` v0.23.1) | `hermes -z "<prompt>" --in "C:\Users\srush\Desktop\AgentShield"` | PASS (`nvidia/nemotron-3.5-super-vl-120b-a12b`, 13s) |
| **OpenCode** | Independent Reviewer & Tester | WSL Ubuntu (`opencode` v2.0.16) | `wsl --cd /mnt/c/Users/srush/Desktop/AgentShield -e bash -lc "/home/srushti/.opencode/bin/opencode run --standalone '<prompt>' </dev/null"` | PASS (`DeepSeek V4.1 Flash 1214 Free`, ~6s) |

## Task Board

| ID | Task | Owner | Status | Scope (Allowed) | Forbidden | Dependencies | Acceptance Criteria |
|---|---|---|---|---|---|---|---|
| `PREP-001` | Repo inspection, CLI smoke tests, WSL `.venv`, coordination baseline | Antigravity | `DONE` | `.gitignore`, `coordination/*.md`, `.venv/` | Core app code, billing, deploy | None | Complete |
| `PREP-002` | Minimal deps in `.venv`, `pyproject.toml`, `.env.example`, retention/SDK checks, initial commit `3e2d6ab` | Antigravity | `DONE` | Baseline 9 files committed on `main` | `src/`, `tests/`, `opencode.json` in Git, remote repo | Owner approval | Commit `3e2d6ab` verified clean |
| `RESEARCH-001` | Threat model, prior art, T-01..T-07, top 5 recommendations | Hermes | `DONE` | `docs/security-threat-model.md` | Everything else | `PREP-001` | 19.9 KB doc delivered |
| `ARCH-001` | Corrected MVP architecture (`ADR-001`–`ADR-008`) | Antigravity | `APPROVED` | `coordination/DECISIONS.md` | Core app code | Owner approval | Approved |
| `IMPL-001` | Core backend (`src/agentshield/*.py`, 12 modules, mock default + live adapter) | Claude Code | `DONE_WITH_DEFECTS` (needs `REVIEW-001` → `FIX-001`) | `src/agentshield/**` (no `static/`) | Config, docs, coordination, `tests/` | `ARCH-001` | All 12 modules created & import cleanly; smoke test revealed defects documented in `HANDOFFS.md` |
| `REVIEW-001` | Independent security & code review + `pytest` suite in WSL `.venv/bin/pytest` | OpenCode | `DONE` (`test/review-001-security-suite` @ `847dec8`, 40 failed / 100 passed / 405 warnings, Issues `#7`/`#8` updated) | `tests/**`, handoff report (NO edits to `src/`) | `src/agentshield/**`, `AGENTS.md`, `CLAUDE.md`, `opencode.json`, config/docs | `IMPL-001` | All 12 modules audited; 7 test files committed locally; findings ranked `C-01`–`C-06`, `H-01`–`H-08`, `M-01`–`M-06`, `L-01`–`L-09` |
| `FIX-001` | Fix defects confirmed by `REVIEW-001` (`C-01`–`C-06`, `H-01`–`H-08`, `M-01`–`M-05`, `L-01`, `L-04`) | Claude Code + Swarm | `DONE` (`feat/impl-001-core-gateway` @ `bd61b21`, local only) | `src/agentshield/*.py` | Disabling security checks, pushing `main` | `REVIEW-001` | **140 passed, 0 failed, 5 warnings** (warnings in `tests/` only) |
| `IMPL-002` | Dark cybersecurity SaaS dashboard (`static/{index.html,styles.css,app.js}` + FastAPI routes) | Swarm (`frontend` + `api-gemini`) | `DONE` (`feat/impl-001-core-gateway` @ `bd61b21`, live at `http://127.0.0.1:8000/`) | `src/agentshield/static/**`, `app.py`, `demo_scenarios.py` | Secrets/bypasses in frontend | `FIX-001` | All 3 scenarios + Approve/Replay/Reject + redacted audit verified in browser |
| `DEPLOY-001` | Cloud Run Dockerfile, `.dockerignore`, deployment runbook & threat-model citation audit | Antigravity | `DONE` (offline readiness only; no live cloud/billing changes) | `Dockerfile`, `.dockerignore`, `pyproject.toml`, `docs/deploy-cloud-run.md`, `docs/security-threat-model.md` | Live billing/deploy | `IMPL-002` | Non-root Dockerfile, secret-free `.dockerignore`, runbook, verified citations |
| `RELEASE-001` | Push feature/test branches, combine on `integrate/mvp-release`, verify suite & merge PR to `main` | Antigravity | `IN_PROGRESS` | `integrate/mvp-release` PR → `main` | Force-push, secrets, weakening tests | Owner push/PR authorization | Full suite green before & after merge to `main` |

## Prepared Prompt Summary — `REVIEW-001` (OpenCode, NOT YET DISPATCHED)

- **Objective:** Perform an independent, adversarial security and correctness review of all 12 files in `src/agentshield/` against `AGENTS.md`, `coordination/DECISIONS.md` (`ADR-004`–`ADR-008`), and `docs/security-threat-model.md`, and build the `pytest` suite in `tests/`.
- **Allowed files:** `tests/**` ONLY (write `test_provenance.py`, `test_policy_risk.py`, `test_authorization.py`, `test_audit_redaction.py`, `test_api_mediation.py`, `test_agent_adapter.py`).
- **Forbidden:** Do NOT modify `src/agentshield/**` (report bugs/fixes only), `AGENTS.md`, `CLAUDE.md`, `opencode.json`, `.gitignore`, `.env.example`, `pyproject.toml`, `coordination/**`, or `docs/**`. Do NOT commit/push or install packages.
- **Must specifically verify / reproduce:**
  1. **Known smoke-test defects:** (a) why `benign_read` & `trusted_sensitive_approval` got `effective_trust=UNTRUSTED_EXTERNAL` and `default_deny` → `BLOCK`; (b) `agent_adapter.py` omitting `store=False` and using `contents=` + `CreateModelInteractionParam(...)` instead of a dict with `input=`; (c) `POST /api/actions/evaluate` requiring caller `agent_id`/`agent_role` — verify whether server ignores/overrides caller-supplied roles; (d) `proposal.proposal_digest` returned as `null`; (e) `injected_exfil` scenario stopping at `read_document` instead of demonstrating blocked exfiltration.
  2. **Security invariants (T-01..T-07):** indirect prompt injection blocked, multi-step taint persistence, self-asserted trust/identity/role/provenance ignored, schema smuggling (`extra="forbid"`), digest-bound immutable approval snapshot, replay of `CONSUMED`/`DENIED` blocked, tampered digest blocked, pre-execution revalidation (policy/risk drift between approval and execution), unguarded `tools.py` call raises `PermissionError`, audit JSONL redaction (no raw args/secrets/PII).
- **Execution command:** `.venv/bin/pytest -v` inside WSL (`/mnt/c/Users/srush/Desktop/AgentShield`).
- **Required handoff output:** Findings grouped by severity (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) with file:line, exact reproducer, root cause, recommended fix, and exact `pytest` pass/fail output.

## Required Handoff Format

Every specialist task report logged in `coordination/HANDOFFS.md` must include:
- **Task ID & Agent**, **Status**, **Files Changed**, **Summary of Decisions / Changes**, **Tests / Verification Run**, **Findings / Risks / Limitations** (with severity for reviews), **Open Questions / Next Action**.
