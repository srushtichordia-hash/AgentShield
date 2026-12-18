# AgentShield — Tasks & Coordination Board

> **Tagline:** Trust the Agent. Verify Every Action.  
> **Authoritative spec:** `AGENTS.md` | **Current phase:** `ARCH-001` approved with security corrections; `RESEARCH-001` done; ready for `IMPL-001` once owner sets `GEMINI_API_KEY` (for live check) and approves starting implementation.

## Team & Verified Invocation Matrix

| Agent | Role | Environment | Verified Invocation | Smoke Test |
|---|---|---|---|---|
| **Antigravity** | Lead Architect / Orchestrator | Windows (`agy` v1.6.0) | Current session | Active |
| **Claude Code** | Primary Developer | Windows (`fcc-claude` v2.1.330) | `fcc-claude -p "<prompt>" --output-format text` | PASS (`claude-fable-5`, 11s) |
| **Hermes** | Research & Security Specialist | Windows (`hermes` v0.23.1) | `hermes -z "<prompt>" --in "C:\Users\srush\Desktop\AgentShield"` | PASS (`nvidia/nemotron-3.5-super-vl-120b-a12b`, 13s) |
| **OpenCode** | Independent Reviewer & Tester | WSL Ubuntu (`opencode` v2.0.16) | `wsl --cd /mnt/c/Users/srush/Desktop/AgentShield -e bash -lc "/home/srushti/.opencode/bin/opencode run --standalone '<prompt>' </dev/null"` | PASS (`DeepSeek V4.1 Flash 1214 Free`, ~6s) |

> **Note:** No native cross-agent message bus exists. Orchestration runs through explicit CLI calls plus `coordination/*.md` and Git diffs as the shared source of truth. Always close stdin (`</dev/null`) for OpenCode.

## Task Board

| ID | Task | Owner | Status | Scope (Allowed) | Forbidden | Dependencies | Acceptance Criteria |
|---|---|---|---|---|---|---|---|
| `PREP-001` | Inspect repo, smoke-test CLIs, create WSL `.venv`, check Google ecosystem, populate coordination files & `.gitignore` | Antigravity | `DONE` | `.gitignore`, `coordination/*.md`, `.venv/` | Core app code, billing, deploy, remote repo, existing configs | None | Verified CLI responses; WSL `.venv` created; coordination baseline ready |
| `PREP-002` | Install minimal approved deps into WSL `.venv`, add `pyproject.toml` & `.env.example`, verify Interactions API docs/retention & `GEMINI_API_KEY`, update ADRs with security corrections, stage initial Git commit (do not commit/push yet) | Antigravity | `DONE` | `.gitignore`, `.env.example`, `pyproject.toml`, `coordination/*.md`, WSL `.venv/` | `src/`, `tests/`, `opencode.json` in Git, billing, deploy, remote repo | Owner approval | Deps verified in `.venv`; retention & SDK checks recorded; `GEMINI_API_KEY` gap honestly reported; approved files staged |
| `RESEARCH-001` | Threat model, indirect prompt injection taxonomy, prior-art briefing, fail-closed policy recommendations | Hermes | `DONE` | `docs/security-threat-model.md` | `src/`, `tests/`, `AGENTS.md`, `CLAUDE.md`, `opencode.json`, `.gitignore`, `coordination/*.md` | `PREP-001` | 19.9 KB briefing covering prior art, T-01..T-07, top 5 MVP recommendations, honest limitations |
| `ARCH-001` | Lock corrected MVP architecture (backend-assigned provenance, digest-bound single-use human approval, pre-execution revalidation, `store=False` default) | Antigravity | `APPROVED` | `coordination/DECISIONS.md`, `coordination/TASKS.md` | Core app code | Human owner review | Recorded in `ADR-004`–`ADR-008` |
| `IMPL-001` | Core backend implementation: `config`, `models`, `provenance`, `policy`, `risk`, `authorization`, `audit`, `tools`, `agent_adapter`, `demo_scenarios`, `app` | Claude Code | `READY_FOR_DISPATCH` (awaiting owner go-ahead) | `src/agentshield/**` (excluding `static/` if split) + handoff summary | `AGENTS.md`, `CLAUDE.md`, `opencode.json`, `.gitignore`, `docs/`, `pyproject.toml`, `tests/`, billing/deploy | Owner approves starting `IMPL-001` | Backend assigns provenance; digest-bound non-replayable approval with pre-exec revalidation; Gemini Interactions API `store=False` configurable; fail-closed precedence; redacted JSONL audit |
| `IMPL-002` | Minimal static HTML/JS demo interface served by FastAPI | Claude Code | `BLOCKED` | `src/agentshield/static/**`, static route wiring in `app.py` | Security bypasses, secrets in frontend | `IMPL-001` | Displays benign vs injected doc, provenance taint badges, decision + explanation, human approve/deny (digest shown), live redacted audit trail |
| `REVIEW-001` | Independent security & code review + `pytest` suite executed in WSL `.venv/bin/pytest` | OpenCode | `BLOCKED` | `tests/**`, handoff report (no silent edits to `src/`) | `src/agentshield/**`, `AGENTS.md`, `CLAUDE.md`, `opencode.json` | `IMPL-001` | Tests T-01..T-07 (injection block/gate, taint persistence, self-asserted trust ignored, approval digest mismatch & replay blocked, pre-exec revalidation, schema smuggling, audit redaction) |
| `FIX-001` | Resolve validated findings from `REVIEW-001` | Claude Code | `BLOCKED` | Flagged files only | Disabling security checks | `REVIEW-001` | High/Medium findings resolved and re-verified by OpenCode |
| `DEPLOY-001` | Cloud Run Dockerfile + runbook (no live deploy without billing & explicit approval) | Claude Code / Antigravity | `BACKLOG` | `Dockerfile`, `docs/deploy-cloud-run.md` | Live GCP billing/resources/deploy | `FIX-001` + human approval | Reproducible container build + secrets checklist |

## Prepared Prompt Summary — `IMPL-001` (Claude Code, NOT YET DISPATCHED)

- **Objective:** Implement the smallest end-to-end AgentShield MVP backend in `src/agentshield/` per `AGENTS.md`, `coordination/DECISIONS.md` (`ADR-004`–`ADR-008`), and `docs/security-threat-model.md`.
- **Allowed files:** `src/agentshield/**` only (`__init__.py`, `config.py`, `models.py`, `provenance.py`, `policy.py`, `risk.py`, `authorization.py`, `audit.py`, `tools.py`, `agent_adapter.py`, `demo_scenarios.py`, `app.py`).
- **Forbidden files:** `AGENTS.md`, `CLAUDE.md`, `opencode.json`, `.gitignore`, `.env.example`, `pyproject.toml`, `docs/**`, `tests/**`, `coordination/**`. Do not commit, push, deploy, touch billing, or print secrets.
- **Required invariants:**
  1. Backend-only provenance (`ProvenanceTracker` assigns `source_id`, `trust_level`, `content_sha256`; ignore any self-asserted identity/role/trust/provenance/auth fields from model output or untrusted inputs).
  2. High-watermark taint propagation with source-level traceability and human-readable explanations.
  3. Proposal-only Gemini adapter (`google-genai >=3.8.0,<4.0.0`, Interactions API `v1`, configurable `GEMINI_MODEL`, default `gemini-4-hydrogen`, `store=False` via `GEMINI_STORE_INTERACTIONS`, no auto-execution callbacks; treat `FunctionCallStep` as untrusted proposal).
  4. Strict Pydantic v2 validation (`extra="forbid"` on proposal/approval input models to prevent schema smuggling).
  5. Fail-closed precedence: `BLOCK > REQUIRE_APPROVAL > ALLOW`; unknown agent/tool, invalid args, missing provenance, or policy error → `BLOCK`.
  6. Immutable proposal digest (canonical JSON SHA-256 over proposal fields, canonical args, `provenance_ids`, `effective_trust`) bound to `ApprovalRequest`; single-use monotonic status transition (`PENDING → APPROVED | DENIED | CONSUMED`); reject replay/modified payload; revalidate digest + policy + risk immediately before tool execution.
  7. Sandboxed `tools.py` only callable through `AuthorizationLayer` (enforce runtime guard token or internal execution method so direct accidental calls are prevented in the adapter/routes).
  8. Minimal redacted append-only JSONL audit (`args_digest`, field names/types/lengths summary only; never log API keys, tokens, credentials, or raw document bodies).
  9. FastAPI endpoints: `GET /health`, `POST /api/demo/run` (supports `mode: "mock" | "live"` so MVP is testable without live API key and demoable with Gemini once `GEMINI_API_KEY` is set), `POST /api/actions/evaluate`, `GET /api/approvals`, `POST /api/approvals/{approval_id}`, `GET /api/audit`.
- **Verification before handoff:** Run `wsl --cd /mnt/c/Users/srush/Desktop/AgentShield -e .venv/bin/python -c "import agentshield.app"` (or syntax/import check via `.venv/bin/python`) and report changed files, key decisions, import check result, and known limitations. Do not write `tests/` (reserved for OpenCode `REVIEW-001`).

## Required Handoff Format

Every specialist task report logged in `coordination/HANDOFFS.md` must include:
- **Task ID & Agent**
- **Status** (`DONE` / `PARTIAL` / `BLOCKED`)
- **Files Changed** (exact paths)
- **Summary of Decisions / Changes**
- **Tests / Verification Run** (exact command + observed result)
- **Findings / Risks / Limitations** (with severity for reviews)
- **Open Questions / Next Action**
