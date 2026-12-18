# AgentShield — Handoffs Log

Newest entries at the top. Every agent handoff must follow the format in `coordination/TASKS.md`.

---

## PREP-002 — Antigravity (Project Lead)
- **Date:** 2026-12-19
- **Status:** `DONE` (awaiting owner approval to commit staged baseline, configure `GEMINI_API_KEY` for live check, and dispatch `IMPL-001`)
- **Files Changed:**
  - `.gitignore` (added `opencode.json` exclusion for machine-specific MCP config)
  - `.env.example` (created — variable names only, zero secrets, defaults `GEMINI_STORE_INTERACTIONS=false`)
  - `pyproject.toml` (created — bounded minimal dependencies matching installed WSL `.venv`)
  - `coordination/DECISIONS.md` (updated `ADR-001`–`ADR-008` with approved security corrections & honest `GEMINI_API_KEY` correction)
  - `coordination/TASKS.md` (updated task statuses + prepared `IMPL-001` specification for Claude Code)
  - `coordination/HANDOFFS.md` (this entry + `RESEARCH-001` summary)
  - `.venv/` (installed minimal approved packages in WSL Linux venv; untracked)
- **Verification / Checks Run:**
  - **WSL `.venv` install:** `fastapi==0.168.3`, `uvicorn==0.58.0`, `pydantic==2.14.4`, `google-genai==3.12.0`, `pytest==9.2.0`, `httpx==0.29.0` (exit 0).
  - **Interactions API retention docs (`gemini-api-guides/interactions-overview.md`):** Verified default is `store=True` (Paid Tier: 55 days, Free Tier: 1 day). `store=False` opts out of storage (disables `previous_interaction_id` and `background=True`). AgentShield defaults to `store=False`.
  - **Interactions API function calling docs (`gemini-api-guides/function-calling.md`):** Verified `tool_choice` (`allowed_tools` with `mode: auto|any|none|validated`) and `FunctionCallStep` (`id`, `name`, `arguments`, `type="function_call"`).
  - **`GEMINI_API_KEY` live smoke test:** **BLOCKED — key not actually set.** Python check returned `KEY_STATUS UNSET` (`SDK_VERSION 3.12.0`) in WSL login shell (`bash -lc`), and `env | cut -d= -f1` found no `GEMINI*`/`GOOGLE_API*` vars in either `bash -lc` or `bash -ic` (no `.env` file present). Windows process/user/machine env also `False` for `GEMINI_API_KEY` and `GOOGLE_API_KEY`. No API call was attempted; no secrets printed.
- **Correction to `PREP-001`:**
  - `PREP-001` previously reported `WSL_GEMINI_API_KEY=SET`. That was a **false positive** caused by PowerShell stripping inner double quotes inside `wsl.exe` arguments (`[ -n $GEMINI_API_KEY ]` evaluates true when empty). Corrected in `ADR-003` and here.
- **Open Questions / Next Action:**
  - Review staged Git file list (excluding `opencode.json`) and approve initial local commit.
  - Set `GEMINI_API_KEY` in WSL env or untracked `.env` to run the minimal `gemini-4-hydrogen` synthetic smoke test (or proceed with mocked mode first).
  - Approve dispatching `IMPL-001` to Claude Code.

---

## RESEARCH-001 — Hermes (Research & Security Specialist)
- **Date:** 2026-12-19
- **Status:** `DONE` (output received and reviewed; headings verified; strict file scope respected)
- **Files Changed:**
  - `docs/security-threat-model.md` (NEW, 19,862 bytes) — only file created/touched.
- **Key Findings:**
  - Benchmarked prior art (CaMeL `arXiv:2503.18813`, Dual-LLM, Fides `arXiv:2505.23643`, RTBAS `arXiv:2502.08966`, Progent/ROPE/FORGE, AgentDojo/hijack-bench/PromptBench). Honest differentiation: AgentShield is a thin FastAPI/Pydantic policy proxy with fail-closed invariants, digest-bound single-use approvals, and redacted audit — no formal noninterference guarantee or model-as-attacker defense; no unproven novelty claimed.
  - Modeled threats `T-01`..`T-07`: indirect prompt injection, multi-step taint propagation, confused-deputy tool misuse, approval replay/TOCTOU/modified-proposal, self-asserted identity/trust spoofing, schema smuggling, audit-log sensitive-data leakage.
  - Top 5 MVP recommendations directly reflected in `ADR-006` and `ADR-007` (backend-assigned provenance, immutable digest-bound single-use approvals, fail-closed precedence, pre-execution revalidation, minimal redacted audit).
- **Limitations / Uncertainties:**
  - Prior-art citations include arXiv preprints/recent refs (notably `arXiv:2612.23265`) — re-verify before any public hackathon citation.
  - Model still reads untrusted text directly (text-to-text / phishing unmediated; coarse high-watermark taint risks label creep).
  - No cryptographic agent authN or audit-log hash chain in MVP.

---

## PREP-001 — Antigravity (Project Lead)
- **Date:** 2026-12-19
- **Status:** `DONE` (superseded on `GEMINI_API_KEY` check by `PREP-002` — see correction above)
- **Files Changed:**
  - `.gitignore` (created)
  - `coordination/TASKS.md`, `coordination/DECISIONS.md`, `coordination/HANDOFFS.md` (populated from empty placeholders)
  - `.venv/` (created WSL Linux Python 3.14.4 virtual environment)
- **Verification / Smoke Tests Run:**
  - Claude Code (`fcc-claude`): PASS (`claude-fable-5`, 11s).
  - Hermes (`hermes -z`): PASS (`nvidia/nemotron-3.5-super-vl-120b-a12b`, 13s).
  - OpenCode (WSL, `</dev/null`): PASS (`DeepSeek V4.1 Flash 1214 Free`, ~6s). Note: `deepwiki` MCP connected; `filesystem` MCP failed (`Connection closed`).
  - `gcloud`, `gsutil`, `bq`, `docker` not found on Windows (`gcloud` not found on WSL).
