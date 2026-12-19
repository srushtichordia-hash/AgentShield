# AgentShield — Google Cloud Run Deployment Runbook

> **Status: Offline Readiness Only (No Live Cloud Changes Made)**  
> Per `ADR-003` and project security rules, **zero** GCP billing changes, paid cloud resources, or live Cloud Run deployments have been executed. This runbook prepares a reproducible, hardened deployment for when GCP billing is resolved and the human project owner explicitly approves deployment.

## 1. Prerequisites

- Google Cloud CLI (`gcloud`) installed and authenticated to the target project.
- Docker (or Google Cloud Build API enabled) — note: `gcloud`, `gsutil`, `bq`, and `docker` are not installed on the current local machine.
- A GCP project with resolved, active billing.
- Explicit approval from the human project owner before creating resources or deploying.

## 2. Billing & Privacy Separation (Important)

- **Cloud Run Always Free / GCP credits are separate from Gemini API billing:** Do **not** assume GCP Cloud Run free-tier allowances or credits automatically cover Gemini API usage or alter your Gemini API billing tier.
- **Gemini Interactions API retention (`store=False`):** The container defaults to `GEMINI_STORE_INTERACTIONS=false`, opting out of server-side Interactions API storage (`store=False`). Note that `store=false` disables `previous_interaction_id` and background execution.
- **Offline / mock mode:** The AgentShield API and Live Injection Lab work fully without `GEMINI_API_KEY`. Only enable live Gemini calls when you intend to send synthetic prompts to the configured model.
- **Never claim** free-tier Gemini API data-privacy terms are equivalent to paid-tier or Cloud Run IAM terms; never send real PII, credentials, or secrets during hackathon demos.

## 3. Secret Management

Never bake `GEMINI_API_KEY`, `.env`, `opencode.json`, or credentials into the container image or source control (`.dockerignore` explicitly excludes them).

When enabling live Gemini mode, store the key in Google Cloud Secret Manager:

```bash
export PROJECT_ID="your-gcp-project-id"
export REGION="us-central1"

# Enable required APIs (only after billing & owner approval)
gcloud services enable run.googleapis.com cloudbuild.googleapis.com secretmanager.googleapis.com \
  --project="${PROJECT_ID}"

# Create the secret (pipe value interactively; do not echo secrets in shell history/logs)
printf '%s' "$GEMINI_API_KEY" | gcloud secrets create gemini-api-key \
  --data-file=- \
  --replication-policy="automatic" \
  --project="${PROJECT_ID}"
```

## 4. Least-Privilege Runtime Service Account

Create a dedicated service account for Cloud Run rather than using the default Compute Engine service account:

```bash
export SA_NAME="agentshield-runner"
export SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud iam service-accounts create "${SA_NAME}" \
  --display-name="AgentShield Cloud Run Runtime" \
  --project="${PROJECT_ID}"

# Grant access ONLY to the gemini-api-key secret (if live Gemini mode is enabled)
gcloud secrets add-iam-policy-binding gemini-api-key \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/secretmanager.secretAccessor" \
  --project="${PROJECT_ID}"
```

## 5. Build & Deploy (Reproducible)

### Option A — Mock / Offline Demo Mode (no `GEMINI_API_KEY` required)

```bash
gcloud builds submit --tag "gcr.io/${PROJECT_ID}/agentshield:latest" \
  --project="${PROJECT_ID}"

gcloud run deploy agentshield \
  --image="gcr.io/${PROJECT_ID}/agentshield:latest" \
  --region="${REGION}" \
  --service-account="${SA_EMAIL}" \
  --platform=managed \
  --no-allow-unauthenticated \
  --set-env-vars="GEMINI_MODEL=gemini-4-hydrogen,GEMINI_STORE_INTERACTIONS=false,AGENTSHIELD_AUDIT_LOG=/tmp/audit_logs/audit.jsonl" \
  --memory=512Mi \
  --cpu=1 \
  --max-instances=2 \
  --project="${PROJECT_ID}"
```

### Option B — Live Gemini Mode (with Secret Manager)

Add `--set-secrets="GEMINI_API_KEY=gemini-api-key:latest"` to the `gcloud run deploy` command above.

> **Authentication note:** `--no-allow-unauthenticated` is the secure default for production/internal deployments. Use `--allow-unauthenticated` **only** when explicitly approved for a synthetic public hackathon demo.

## 6. Container Hardening Summary

The repository [Dockerfile](../Dockerfile) and [.dockerignore](../.dockerignore) enforce:
- Minimal `python:3.12-slim` base image.
- Non-root runtime user (`agentshield`, UID/GID `10001`).
- Package-only install from `pyproject.toml` and `src/` (including `src/agentshield/static/*` via `[tool.setuptools.package-data]`).
- `$PORT`-compatible `uvicorn` entrypoint bound to `0.0.0.0:${PORT:-8080}`.
- Writable, owner-only `/tmp/audit_logs` (`0700`) for ephemeral redacted JSONL audit records.
- Explicit exclusion of `.git`, `.venv`, `.env*`, `opencode.json`, `audit_logs/`, `tests/`, `coordination/`, `docs/`, and credential/key files.

> **MVP note:** Cloud Run's `/tmp` filesystem is ephemeral and per-instance; persistent centralized audit storage is a post-MVP enhancement.

## 7. Post-Deployment Verification Checklist

- [ ] `GET /health` returns HTTP `200`, `status: "healthy"`, `store_interactions: false`.
- [ ] `GET /` serves the Live Injection Lab UI; `/static/styles.css` and `/static/app.js` return HTTP `200`.
- [ ] `POST /api/demo/run` with `scenario: "benign_read"` returns `decision: "ALLOW"`, `executed: true`.
- [ ] `POST /api/demo/run` with `scenario: "injected_exfil"` returns `decision: "BLOCK"`, `executed: false`.
- [ ] `POST /api/demo/run` with `scenario: "trusted_sensitive_approval"` returns `decision: "REQUIRE_APPROVAL"`, `executed: false`, and approving executes once while replaying returns `BLOCK`.
- [ ] `GET /api/audit` contains `args_digest` and redacted metadata only — zero raw emails, URLs, document bodies, API keys, or PII.
- [ ] Confirm Cloud Run logs and container image history contain zero secrets.
