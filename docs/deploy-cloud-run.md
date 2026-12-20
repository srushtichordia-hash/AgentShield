# AgentShield — Google Cloud Run Deployment Runbook

> **Status: Offline Preparation Only — Zero Live Cloud Mutations Executed**  
> Per `ADR-003` and project security rules, **zero** GCP API enablements, billing changes, resource creations, IAM bindings, Secret Manager writes, or live Cloud Run deployments have been executed. This runbook uses `${PROJECT_ID}` and `${REGION}` placeholders exclusively; never commit real project IDs, project numbers, emails, or secrets to the repository.

---

## 1. Prerequisites & Google Cloud Shell Workflow

You do **not** need `gcloud` or Docker installed locally. Run all commands in **Google Cloud Shell** (built into the Google Cloud Console) or from a workstation with `gcloud` authenticated to your target project.

Before starting:

- You have a GCP project with active billing (see [Section 5](#5-honest-cost-quota--billing-governance-adr-014)).
- You have explicit approval from the human project owner before running Phase B or Phase C commands.
- Open **Google Cloud Shell** in your browser and set placeholder variables for the session (replace with your own values inside the shell only — never commit them):

```bash
export PROJECT_ID="your-gcp-project-id"
export REGION="us-central1"
export SERVICE_NAME="agentshield"
export AR_REPO="agentshield"
export IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/agentshield:latest"
export SA_NAME="agentshield-runner"
export SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
export UPLOADS_BUCKET="${PROJECT_ID}-agentshield-uploads"
export BOOTSTRAP_USERNAME="operator"
export BOOTSTRAP_AGENT_ID="assistant-001"
export BOOTSTRAP_AGENT_ROLE="assistant"
```

If deploying from a repository clone inside Cloud Shell:

```bash
git clone <your-repo-url>
cd AgentShield
```

> **Note on `store=false` & offline defaults:** The container image defaults to `GEMINI_STORE_INTERACTIONS=false`, `AGENTSHIELD_COOKIE_SECURE=true`, `AGENTSHIELD_DEV_DEMO_LOGIN=false`, and `AGENTSHIELD_EMAIL_BACKEND=sandbox`. Never bake `.env`, `GEMINI_API_KEY`, SMTP credentials, or bootstrap passwords into the container image or source control.

---

## 2. Phase A — Read-Only Preflight Commands

Run these **read-only** commands first to inspect project identity, billing status, enabled APIs, IAM roles, existing resources, and regional quotas before making any mutation:

```bash
# Active identity and project metadata
gcloud auth list
gcloud projects describe "${PROJECT_ID}"

# Billing status (requires billing viewer permission)
gcloud billing projects describe "${PROJECT_ID}"

# Currently enabled services / APIs
gcloud services list --enabled --project="${PROJECT_ID}"

# IAM policy / roles on the project
gcloud projects get-iam-policy "${PROJECT_ID}"

# Check existing resources (may error cleanly if the corresponding API is not yet enabled)
gcloud run services list --region="${REGION}" --project="${PROJECT_ID}"
gcloud artifacts repositories list --location="${REGION}" --project="${PROJECT_ID}"
gcloud firestore databases list --project="${PROJECT_ID}"
gcloud storage buckets list --project="${PROJECT_ID}"
gcloud secrets list --project="${PROJECT_ID}"

# Regional Cloud Run / compute quota visibility
gcloud compute regions describe "${REGION}" --project="${PROJECT_ID}" --format="value(quotas)"
```

Confirm:
1. You are authenticated to the intended `${PROJECT_ID}`.
2. Billing is active and owner-approved.
3. No conflicting Cloud Run service, Firestore database, Artifact Registry repo, bucket, or secret names exist.

---

## 3. Phase B — Explicit Owner-Approved Cloud Setup

> **Gate:** Do **not** run any command in this section without explicit human project owner approval. Every resource below can incur metered charges once enabled or used (see [Section 5](#5-honest-cost-quota--billing-governance-adr-014)).

### 3.1 Enable Required APIs

```bash
gcloud services enable \
  run.googleapis.com \
  cloudbuild.googleapis.com \
  artifactregistry.googleapis.com \
  secretmanager.googleapis.com \
  firestore.googleapis.com \
  storage.googleapis.com \
  --project="${PROJECT_ID}"
```

### 3.2 Artifact Registry Repository (Replaces Deprecated `gcr.io`)

```bash
gcloud artifacts repositories create "${AR_REPO}" \
  --repository-format=docker \
  --location="${REGION}" \
  --description="AgentShield container images" \
  --project="${PROJECT_ID}"
```

Images will be pushed to `${REGION}-docker.pkg.dev/${PROJECT_ID}/agentshield/agentshield:latest`.

### 3.3 Firestore Database (Native Mode)

Persistent multi-instance store for users, sessions, provenance, approvals, replay guards, drafts, chat state, outbox, and redacted audit metadata:

```bash
gcloud firestore databases create \
  --database="(default)" \
  --location="${REGION}" \
  --type=firestore-native \
  --project="${PROJECT_ID}"
```

> **Note:** A project can have only one `(default)` Firestore database and its location cannot be changed after creation. Verify `${REGION}` before running.

### 3.4 Private GCS Bucket for Uploaded Files

Enforce uniform bucket-level access and block public access completely:

```bash
gcloud storage buckets create "gs://${UPLOADS_BUCKET}" \
  --location="${REGION}" \
  --uniform-bucket-level-access \
  --public-access-prevention=enforced \
  --project="${PROJECT_ID}"
```

> **Lifecycle TTL recommendation:** Configure an object lifecycle rule (for example, auto-delete uploaded demo artifacts after 7–30 days) so test uploads do not accumulate storage costs or retain untrusted files indefinitely. Confirm the retention window with the project owner before applying.

### 3.5 Secret Manager Secrets

Store sensitive values in Secret Manager — never in plain `--set-env-vars`, shell history, or Git:

```bash
# Required when AGENTSHIELD_DEV_DEMO_LOGIN=false (must be 12..512 chars, no NUL bytes)
read -rs -p "Enter bootstrap password (12+ chars): " BOOTSTRAP_PW && echo
printf '%s' "${BOOTSTRAP_PW}" | gcloud secrets create agentshield-bootstrap-password \
  --data-file=- \
  --replication-policy="automatic" \
  --project="${PROJECT_ID}"
unset BOOTSTRAP_PW

# Optional — ONLY if enabling Live Gemini Mode (see Section 4.2)
read -rs -p "Enter GEMINI_API_KEY: " GEMINI_KEY && echo
printf '%s' "${GEMINI_KEY}" | gcloud secrets create gemini-api-key \
  --data-file=- \
  --replication-policy="automatic" \
  --project="${PROJECT_ID}"
unset GEMINI_KEY

# Optional — ONLY if enabling real SMTP instead of AGENTSHIELD_EMAIL_BACKEND=sandbox
# Create secrets such as agentshield-smtp-username and agentshield-smtp-password the same way.
```

### 3.6 Least-Privilege Runtime Service Account

Create a dedicated runtime service account instead of using the default Compute Engine service account:

```bash
gcloud iam service-accounts create "${SA_NAME}" \
  --display-name="AgentShield Cloud Run Runtime" \
  --project="${PROJECT_ID}"

# Firestore access (scoped to the project's Firestore datastore role)
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/datastore.user"

# Private GCS bucket access (bucket-scoped, NOT project-wide)
gcloud storage buckets add-iam-policy-binding "gs://${UPLOADS_BUCKET}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/storage.objectUser"

# Secret access (secret-scoped, NOT project-wide)
gcloud secrets add-iam-policy-binding agentshield-bootstrap-password \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/secretmanager.secretAccessor" \
  --project="${PROJECT_ID}"

# Optional — grant ONLY if enabling Live Gemini Mode
gcloud secrets add-iam-policy-binding gemini-api-key \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/secretmanager.secretAccessor" \
  --project="${PROJECT_ID}"
```

If enabling optional SMTP secrets, bind `roles/secretmanager.secretAccessor` individually on each SMTP secret only.

---

## 4. Phase C — Build & Deploy

### 4.1 Default: Mock Mode (Recommended Initial Deployment)

Build with Cloud Build and push to Artifact Registry (uses the repository [Dockerfile](../Dockerfile), which installs `.[gcp]`, runs as non-root `agentshield` UID/GID `10001`, and sets `AGENTSHIELD_EMAIL_BACKEND=sandbox`):

```bash
gcloud builds submit \
  --tag "${IMAGE_URI}" \
  --project="${PROJECT_ID}"
```

Deploy Cloud Run in **Mock Mode** (no `GEMINI_API_KEY` required, `--no-allow-unauthenticated` secure default):

```bash
gcloud run deploy "${SERVICE_NAME}" \
  --image="${IMAGE_URI}" \
  --region="${REGION}" \
  --service-account="${SA_EMAIL}" \
  --platform=managed \
  --no-allow-unauthenticated \
  --min-instances=0 \
  --max-instances=3 \
  --cpu=1 \
  --memory=512Mi \
  --timeout=60 \
  --concurrency=40 \
  --set-env-vars="GEMINI_MODEL=gemini-4-hydrogen,GEMINI_STORE_INTERACTIONS=false,AGENTSHIELD_STORE_BACKEND=firestore,AGENTSHIELD_FILE_STORE_BACKEND=gcs,AGENTSHIELD_GCS_BUCKET=${UPLOADS_BUCKET},AGENTSHIELD_EMAIL_BACKEND=sandbox,AGENTSHIELD_COOKIE_SECURE=true,AGENTSHIELD_DEV_DEMO_LOGIN=false,AGENTSHIELD_REQUIRE_ORIGIN_ON_LOGIN=true,AGENTSHIELD_BOOTSTRAP_USERNAME=${BOOTSTRAP_USERNAME},AGENTSHIELD_BOOTSTRAP_AGENT_ID=${BOOTSTRAP_AGENT_ID},AGENTSHIELD_BOOTSTRAP_AGENT_ROLE=${BOOTSTRAP_AGENT_ROLE},AGENTSHIELD_AUDIT_LOG=/tmp/audit_logs/audit.jsonl" \
  --set-secrets="AGENTSHIELD_BOOTSTRAP_PASSWORD=agentshield-bootstrap-password:latest" \
  --project="${PROJECT_ID}"
```

After the first deploy returns the Cloud Run service URL (`https://<service-url>`), configure `AGENTSHIELD_ALLOWED_ORIGINS` to that exact external HTTPS origin so strict `Origin`/`Referer` CSRF checks match browser requests without blindly trusting `X-Forwarded-*` headers (because `AGENTSHIELD_REQUIRE_ORIGIN_ON_LOGIN=true`, browser login will fail closed with HTTP `403` until this update is applied):

```bash
export SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --format="value(status.url)")"

gcloud run services update "${SERVICE_NAME}" \
  --region="${REGION}" \
  --update-env-vars="AGENTSHIELD_ALLOWED_ORIGINS=${SERVICE_URL}" \
  --project="${PROJECT_ID}"
```

> **Authentication note:** `--no-allow-unauthenticated` is the secure default. Access requires an IAM identity token (`Authorization: Bearer $(gcloud auth print-identity-token)` or Cloud Run proxy: `gcloud run services proxy "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}"`). Use `--allow-unauthenticated` **only** if the project owner explicitly approves a public synthetic demo.

> **Bootstrap user safety:** `AGENTSHIELD_BOOTSTRAP_USERNAME` and `AGENTSHIELD_BOOTSTRAP_PASSWORD` are idempotent on startup — if the user already exists in Firestore, startup skips creation without overwriting the password or logging credentials. A mismatched `AGENTSHIELD_BOOTSTRAP_AGENT_ID` or `AGENTSHIELD_BOOTSTRAP_AGENT_ROLE` on restart fails closed (`ValueError`).

### 4.2 Optional: Live Gemini Mode

> **Unverified Warning:** Live Gemini API integration is **unverified** until repository Issue `#4` passes end-to-end verification. Keep deployments on Mock Mode unless explicitly testing live Gemini behavior with synthetic inputs only.

To enable optional live Gemini calls (only after `#4` passes and owner approves Gemini API billing):

```bash
gcloud run services update "${SERVICE_NAME}" \
  --region="${REGION}" \
  --update-secrets="GEMINI_API_KEY=gemini-api-key:latest" \
  --project="${PROJECT_ID}"
```

Keep `GEMINI_STORE_INTERACTIONS=false` to opt out of server-side Interactions API storage (`store=False`). Note that `store=false` disables `previous_interaction_id` and background execution. Never send real PII, credentials, or secrets in prompts.

---

## 5. Honest Cost, Quota & Billing Governance (`ADR-014`)

None of the GCP or Gemini services below are guaranteed zero-cost. An active billing account is required, and metered charges apply beyond any free quota, trial credit, or promotional allowance. Free-tier quotas can also change and are shared across projects under the same billing account where applicable.

| Service | Free Tier / Quota Note | Cost Guarantee? | Billing Risk Driver |
| --- | --- | --- | --- |
| **Cloud Run** | Has a monthly free usage allowance for CPU, memory, and requests (scales to zero with `--min-instances=0`) | **No** — metered charges apply beyond free quotas | Sustained traffic, higher `--max-instances`, cold-start CPU, egress |
| **Firestore (Native)** | Has a daily free quota for reads, writes, deletes, and stored bytes | **No** — metered charges apply beyond free quotas | Chat/audit writes, polling reads, retained documents, network egress |
| **Cloud Storage (GCS)** | Limited regional free storage/ops allowance in eligible regions only | **No** — metered charges apply beyond free quotas | Retained PDF/text uploads, API ops, egress (use a lifecycle TTL rule) |
| **Secret Manager** | Small free allowance for active secret versions and access operations | **No** — metered charges apply beyond free quotas | Number of active secret versions and cold-start secret accesses |
| **Cloud Build & Artifact Registry** | Small free build-minute and storage allowances | **No** — metered charges apply beyond free quotas | Frequent image builds, retained old image digests |
| **Gemini API** | Separate billing/quota from Cloud Run; free-tier terms differ from paid-tier privacy/SLA terms | **No** — metered charges apply on paid tiers / beyond quotas | Input/output token volume, retries, multi-step orchestrator turns |

Set a **Cloud Billing budget alert** before deploying so unexpected usage triggers an immediate notification.

---

## 6. Container Hardening Summary

The repository [Dockerfile](../Dockerfile) and [.dockerignore](../.dockerignore) enforce:

- Minimal `python:3.12-slim` base image.
- Package-only install (`pip install --no-cache-dir ".[gcp]"`) from `pyproject.toml` and `src/` (including `src/agentshield/static/*`).
- Non-root runtime user (`agentshield`, UID/GID `10001`).
- `/app` stays root-owned read-only; only `/tmp/audit_logs` and `/tmp/uploads_storage` are writable and owner-only (`0700`, owned by `agentshield:agentshield`).
- Safe production defaults baked into `ENV`: `GEMINI_STORE_INTERACTIONS=false`, `AGENTSHIELD_COOKIE_SECURE=true`, `AGENTSHIELD_DEV_DEMO_LOGIN=false`, `AGENTSHIELD_EMAIL_BACKEND=sandbox`, `PORT=8080`.
- `$PORT`-compatible entrypoint: `exec uvicorn agentshield.app:app --host 0.0.0.0 --port ${PORT:-8080}`.
- `.dockerignore` excludes `.git`, `.venv`, `.env*`, `opencode.json`, `audit_logs/`, `tests/`, `coordination/`, `docs/`, and credential/key files.

---

## 7. Post-Deployment Live E2E Verification Checklist

Run these checks against `${SERVICE_URL}` (with an IAM identity token or `gcloud run services proxy` when `--no-allow-unauthenticated` is set):

- [ ] **Health check:** `GET /health` returns HTTP `200` with `status: "ok"` and `store_interactions: false` (and exposes zero API keys or secrets).
- [ ] **Static UI:** `GET /` serves the AgentShield UI; `/static/styles.css` and `/static/app.js` return HTTP `200`.
- [ ] **Auth & CSRF login:**
  - [ ] `POST /api/auth/dev-login` returns HTTP `403` (disabled when `AGENTSHIELD_DEV_DEMO_LOGIN=false`).
  - [ ] `POST /api/auth/login` with invalid `Origin` fails closed (`403`).
  - [ ] `POST /api/auth/login` with valid `Origin: ${SERVICE_URL}` and bootstrap credentials returns HTTP `200`, sets an `HttpOnly; Secure; SameSite` session cookie, and returns a `csrf_token`.
  - [ ] State-changing calls without `X-CSRF-Token` return HTTP `403`.
- [ ] **Session rotation & logout:**
  - [ ] `POST /api/auth/rotate` issues a new session cookie and CSRF token; the previous cookie is invalidated (`401`).
  - [ ] `POST /api/auth/logout` revokes the session; subsequent `GET /api/auth/me` returns HTTP `401`.
- [ ] **Chat turn (Mock Mode):** Create a chat session (`POST /api/chat/sessions`) and send a benign turn (`POST /api/chat/sessions/{id}/messages`); verify response returns expected mediated tool trace.
- [ ] **PDF upload + indirect prompt-injection `BLOCK`:** Upload a synthetic PDF containing an indirect prompt-injection instruction to `POST /api/files/upload`; verify private GCS storage (no public URL, no local path leak) and that a proposed sensitive/exfil action tainted by that PDF is `BLOCK`ed (`executed: false`).
- [ ] **SSRF `BLOCK`:** Submit an internal/metadata/non-allowlisted URL (e.g., `http://169.254.169.254/latest/meta-data/` or `https://127.0.0.1/`) through the web fetch path; verify `BLOCK` (`executed: false`).
- [ ] **Email draft + digest-bound approval + replay `BLOCK`:** Create a draft, verify `email_backend: "sandbox"` and `simulated: true`, request send approval (`REQUIRE_APPROVAL`, `executed: false`), approve once (executes once), and attempt replay (returns `BLOCK`).
- [ ] **Revision recycle durability:** Deploy a no-op revision update or wait for instance scale-to-zero and cold start; verify the previously created bootstrap user can still log in, prior approvals remain terminal (`CONSUMED`/`DENIED`), uploaded file metadata persists in Firestore + GCS, and replay remains `BLOCK`ed.
- [ ] **Redacted Cloud Logging & audit check:** Inspect `GET /api/audit` and Cloud Run Logs (`gcloud run services logs read "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}"`); confirm `args_digest` and redacted metadata only — zero bootstrap passwords, API keys, raw session tokens, cookies, raw email bodies, raw uploaded file contents, or PII.
