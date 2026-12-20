"""Offline validation tests for Cloud Run deployment preparation (Issue #21)."""

from __future__ import annotations

from dataclasses import replace
import logging
from pathlib import Path
import re
import tomllib

from fastapi.testclient import TestClient
import pytest

from agentshield import app as app_module
from agentshield import config as config_module
from agentshield.app import _bootstrap_initial_user, app
from agentshield.audit import audit_logger
from agentshield.authorization import authorization_layer
from agentshield.config import Config, load_config
from agentshield.storage import default_state_store

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
DOCKERFILE_PATH = REPO_ROOT / "Dockerfile"
DOCKERIGNORE_PATH = REPO_ROOT / ".dockerignore"
RUNBOOK_PATH = REPO_ROOT / "docs" / "deploy-cloud-run.md"

# Assemble forbidden repository literals dynamically so this test file itself
# never contains raw project IDs, project numbers, or secret-like prefixes.
_FORBIDDEN_PROJECT_LITERALS = (
    "geminisprints" + "26pnq-4898",
    "12523" + "008397",
)
_FORBIDDEN_SECRET_PATTERNS = (
    r"AIza" + r"Sy[0-9A-Za-z_-]{20,}",
    r"ya29\.[0-9A-Za-z_-]{20,}",
    r"-----BEGIN " + r"(?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"ghp_" + r"[0-9A-Za-z]{20,}",
    r"sk-" + r"[0-9A-Za-z]{20,}",
)

_BOOTSTRAP_PASSWORD_VALID = "S3cure-CloudRun-Bootstrap!2026"
_BOOTSTRAP_PASSWORD_ALT = "Another-Strong-Password!9999"


def _logical_dockerfile_lines(text: str) -> list[str]:
    """Join Dockerfile backslash continuations and drop blank/comment lines."""
    joined = re.sub(r"\\\r?\n\s*", " ", text)
    return [
        line.strip()
        for line in joined.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _assert_no_forbidden_literals_or_secrets(text: str, *, label: str) -> None:
    for literal in _FORBIDDEN_PROJECT_LITERALS:
        assert literal not in text, f"{label} must not contain hardcoded project literal"
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert re.search(pattern, text) is None, f"{label} appears to contain a hardcoded secret"


def _clear_cloud_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Clear env vars relevant to Cloud Run config loading and isolate local paths."""
    for name in (
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "GEMINI_MODEL",
        "GEMINI_STORE_INTERACTIONS",
        "AGENTSHIELD_STORE_BACKEND",
        "AGENTSHIELD_FILE_STORE_BACKEND",
        "AGENTSHIELD_GCS_BUCKET",
        "AGENTSHIELD_GCS_PREFIX",
        "AGENTSHIELD_EMAIL_BACKEND",
        "AGENTSHIELD_EMAIL_FROM",
        "AGENTSHIELD_SMTP_HOST",
        "AGENTSHIELD_SMTP_PORT",
        "AGENTSHIELD_SMTP_USERNAME",
        "AGENTSHIELD_SMTP_PASSWORD",
        "AGENTSHIELD_COOKIE_SECURE",
        "AGENTSHIELD_DEV_DEMO_LOGIN",
        "AGENTSHIELD_REQUIRE_ORIGIN_ON_LOGIN",
        "AGENTSHIELD_ALLOWED_ORIGINS",
        "AGENTSHIELD_BOOTSTRAP_USERNAME",
        "AGENTSHIELD_BOOTSTRAP_PASSWORD",
        "AGENTSHIELD_BOOTSTRAP_AGENT_ID",
        "AGENTSHIELD_BOOTSTRAP_AGENT_ROLE",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AGENTSHIELD_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AGENTSHIELD_SQLITE_PATH", str(tmp_path / "state.db"))
    monkeypatch.setenv("AGENTSHIELD_UPLOADS_DIR", str(tmp_path / "uploads"))


# ============================================================================
# 1. pyproject.toml packaging & optional GCP extras
# ============================================================================


def test_pyproject_gcp_extras_bounded_and_core_minimal() -> None:
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))

    core_deps = data["project"]["dependencies"]
    gcp_deps = data["project"]["optional-dependencies"]["gcp"]

    assert not any(dep.lower().startswith("google-cloud-firestore") for dep in core_deps)
    assert not any(dep.lower().startswith("google-cloud-storage") for dep in core_deps)

    for pkg in ("google-cloud-firestore", "google-cloud-storage"):
        matches = [dep for dep in gcp_deps if dep.lower().startswith(pkg)]
        assert len(matches) == 1, f"Expected exactly one {pkg} entry in [project.optional-dependencies].gcp"
        spec = matches[0]
        assert ">=" in spec and "<" in spec, f"{pkg} spec must be bounded with >= and <: {spec!r}"

    assert data["tool"]["setuptools"]["package-data"]["agentshield"] == ["static/*"]


# ============================================================================
# 2. Dockerfile & .dockerignore hardening
# ============================================================================


def test_dockerfile_hardening_and_defaults() -> None:
    raw = DOCKERFILE_PATH.read_text(encoding="utf-8")
    _assert_no_forbidden_literals_or_secrets(raw, label="Dockerfile")

    lines = _logical_dockerfile_lines(raw)

    assert any('pip install --no-cache-dir ".[gcp]"' in line for line in lines)
    assert any(line == "USER agentshield" for line in lines)

    env_lines = "\n".join(line for line in lines if line.startswith("ENV "))
    for expected_env in (
        "GEMINI_STORE_INTERACTIONS=false",
        "AGENTSHIELD_COOKIE_SECURE=true",
        "AGENTSHIELD_DEV_DEMO_LOGIN=false",
        "AGENTSHIELD_EMAIL_BACKEND=sandbox",
        "AGENTSHIELD_AUDIT_LOG=/tmp/audit_logs/audit.jsonl",
        "AGENTSHIELD_SQLITE_PATH=/tmp/audit_logs/agentshield.db",
        "AGENTSHIELD_UPLOADS_DIR=/tmp/uploads_storage",
    ):
        assert expected_env in env_lines, f"Missing hardened ENV setting: {expected_env}"

    assert any(
        "chmod 700 /tmp/audit_logs /tmp/uploads_storage" in line for line in lines
    )

    for line in lines:
        if "chown" in line:
            assert "/app" not in line, f"Dockerfile must keep /app root-owned, not chowned: {line}"

    cmd_lines = [line for line in lines if line.startswith("CMD ")]
    assert cmd_lines, "Dockerfile must define a CMD entrypoint"
    assert "${PORT:-8080}" in cmd_lines[-1]
    assert "agentshield.app:app" in cmd_lines[-1]


def test_dockerignore_excludes_secrets_state_and_dev_artifacts() -> None:
    raw = DOCKERIGNORE_PATH.read_text(encoding="utf-8")
    _assert_no_forbidden_literals_or_secrets(raw, label=".dockerignore")

    entries = {line.strip() for line in raw.splitlines() if line.strip() and not line.strip().startswith("#")}
    for required in (
        ".git",
        ".venv",
        ".env",
        ".env.*",
        "opencode.json",
        "audit_logs",
        "uploads_storage",
        "*.db",
        "*.jsonl",
        "credentials*.json",
        "service-account*.json",
        "*.key",
        "*.pem",
        "tests",
        "docs",
        "coordination",
    ):
        assert required in entries, f"Missing .dockerignore entry: {required}"


# ============================================================================
# 3. Cloud Run runbook accuracy & safety
# ============================================================================


def test_deploy_runbook_contracts_and_no_hardcoded_identifiers() -> None:
    raw = RUNBOOK_PATH.read_text(encoding="utf-8")
    _assert_no_forbidden_literals_or_secrets(raw, label="docs/deploy-cloud-run.md")

    assert 'status: "ok"' in raw
    assert 'status: "healthy"' not in raw
    assert "store_interactions: false" in raw

    assert "docker.pkg.dev" in raw
    assert "gcr.io/" not in raw

    assert "firestore-native" in raw
    assert "--uniform-bucket-level-access" in raw
    assert "--public-access-prevention=enforced" in raw

    assert "Secret Manager" in raw
    assert "--set-secrets=" in raw
    for role in (
        "roles/datastore.user",
        "roles/storage.objectUser",
        "roles/secretmanager.secretAccessor",
    ):
        assert role in raw, f"Missing least-privilege IAM role in runbook: {role}"

    assert "ADR-014" in raw
    assert "zero-cost" in raw.lower()
    assert "metered charges" in raw.lower()

    assert "Mock Mode" in raw
    assert "unverified" in raw.lower()
    assert "#4" in raw

    assert "${PROJECT_ID}" in raw
    assert "${REGION}" in raw


# ============================================================================
# 4. Cloud Run Config & load_config() validation profiles
# ============================================================================


def test_load_config_valid_cloud_run_profile(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _clear_cloud_env(monkeypatch, tmp_path)
    monkeypatch.setenv("GEMINI_STORE_INTERACTIONS", "false")
    monkeypatch.setenv("AGENTSHIELD_STORE_BACKEND", "firestore")
    monkeypatch.setenv("AGENTSHIELD_FILE_STORE_BACKEND", "gcs")
    monkeypatch.setenv("AGENTSHIELD_GCS_BUCKET", "example-uploads-bucket")
    monkeypatch.setenv("AGENTSHIELD_EMAIL_BACKEND", "sandbox")
    monkeypatch.setenv("AGENTSHIELD_COOKIE_SECURE", "true")
    monkeypatch.setenv("AGENTSHIELD_DEV_DEMO_LOGIN", "false")
    monkeypatch.setenv("AGENTSHIELD_REQUIRE_ORIGIN_ON_LOGIN", "true")
    monkeypatch.setenv("AGENTSHIELD_ALLOWED_ORIGINS", "https://agentshield.example.run.app")
    monkeypatch.setenv("AGENTSHIELD_BOOTSTRAP_USERNAME", "operator")
    monkeypatch.setenv("AGENTSHIELD_BOOTSTRAP_PASSWORD", _BOOTSTRAP_PASSWORD_VALID)
    monkeypatch.setenv("AGENTSHIELD_BOOTSTRAP_AGENT_ID", "ops-assistant-01")
    monkeypatch.setenv("AGENTSHIELD_BOOTSTRAP_AGENT_ROLE", "analyst")

    cfg = load_config()
    assert cfg.gemini_api_key is None
    assert cfg.gemini_store_interactions is False
    assert cfg.state_store_backend == "firestore"
    assert cfg.file_store_backend == "gcs"
    assert cfg.gcs_uploads_bucket == "example-uploads-bucket"
    assert cfg.email_backend == "sandbox"
    assert cfg.cookie_secure is True
    assert cfg.auth_dev_demo_login is False
    assert cfg.auth_require_origin_on_login is True
    assert cfg.auth_allowed_origins == ("https://agentshield.example.run.app",)
    assert cfg.bootstrap_username == "operator"
    assert cfg.bootstrap_password == _BOOTSTRAP_PASSWORD_VALID
    assert cfg.bootstrap_agent_id == "ops-assistant-01"
    assert cfg.bootstrap_agent_role == "analyst"


def test_config_requires_gcs_bucket_when_gcs_backend_selected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with pytest.raises(ValueError, match="AGENTSHIELD_GCS_BUCKET"):
        Config(file_store_backend="gcs", gcs_uploads_bucket=None)

    _clear_cloud_env(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENTSHIELD_FILE_STORE_BACKEND", "gcs")
    monkeypatch.setenv("AGENTSHIELD_GCS_BUCKET", "   ")
    with pytest.raises(ValueError, match="AGENTSHIELD_GCS_BUCKET"):
        load_config()


@pytest.mark.parametrize(
    "username,password",
    [
        ("operator", None),
        ("operator", ""),
        (None, _BOOTSTRAP_PASSWORD_VALID),
        ("", _BOOTSTRAP_PASSWORD_VALID),
    ],
)
def test_config_rejects_partial_bootstrap_credentials(
    username: str | None, password: str | None
) -> None:
    with pytest.raises(ValueError, match="must both be set or both be unset"):
        Config(bootstrap_username=username, bootstrap_password=password)


def test_load_config_rejects_partial_bootstrap_credentials(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _clear_cloud_env(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENTSHIELD_BOOTSTRAP_USERNAME", "operator")
    with pytest.raises(ValueError, match="must both be set or both be unset"):
        load_config()

    _clear_cloud_env(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENTSHIELD_BOOTSTRAP_PASSWORD", _BOOTSTRAP_PASSWORD_VALID)
    with pytest.raises(ValueError, match="must both be set or both be unset"):
        load_config()


@pytest.mark.parametrize(
    "bad_password",
    [
        "short12345!",  # 11 chars (< 12)
        "x" * 513,  # > 512 chars
        "ValidLongPass\x00word!",
        " " * 12,  # whitespace-only (Low #4)
    ],
)
def test_config_rejects_invalid_bootstrap_password(bad_password: str) -> None:
    with pytest.raises(ValueError, match="AGENTSHIELD_BOOTSTRAP_PASSWORD"):
        Config(bootstrap_username="operator", bootstrap_password=bad_password)


@pytest.mark.parametrize(
    "bad_username",
    [
        " operator",
        "operator ",
        "op erator",
        "op\terator",
        "op\nerator",
        "op\x00erator",
        "op\x7ferator",
        "op\u0085erator",
        "op\u2028erator",
    ],
)
def test_config_rejects_control_or_whitespace_in_bootstrap_username(bad_username: str) -> None:
    with pytest.raises(ValueError, match="AGENTSHIELD_BOOTSTRAP_USERNAME"):
        Config(bootstrap_username=bad_username, bootstrap_password=_BOOTSTRAP_PASSWORD_VALID)


@pytest.mark.parametrize(
    "bad_agent_id",
    [
        "",
        " assistant-001",
        "assistant-001 ",
        "assistant 001",
        "assistant\t001",
        "assistant\n001",
        "assistant\x00001",
        "assistant\x7f001",
        "assistant\u2029001",
    ],
)
def test_config_rejects_control_or_whitespace_in_bootstrap_agent_id(bad_agent_id: str) -> None:
    with pytest.raises(ValueError, match="AGENTSHIELD_BOOTSTRAP_AGENT_ID"):
        Config(bootstrap_agent_id=bad_agent_id)


@pytest.mark.parametrize("bad_role", ["", "superadmin", "owner", "assistant "])
def test_config_rejects_invalid_bootstrap_agent_role(bad_role: str) -> None:
    with pytest.raises(ValueError, match="AGENTSHIELD_BOOTSTRAP_AGENT_ROLE"):
        Config(bootstrap_agent_role=bad_role)


def test_config_repr_redacts_secrets() -> None:
    bootstrap_secret = "Bootstrap-Super-Secret-Value-987654"
    smtp_secret = "SMTP-Super-Secret-Value-123456"
    gemini_secret = "Gemini-Dummy-Key-For-Repr-Test-0000"
    cfg = Config(
        gemini_api_key=gemini_secret,
        bootstrap_username="operator",
        bootstrap_password=bootstrap_secret,
        smtp_password=smtp_secret,
    )
    rendered = repr(cfg)
    assert bootstrap_secret not in rendered
    assert smtp_secret not in rendered
    assert gemini_secret not in rendered
    assert "bootstrap_password" not in rendered
    assert "smtp_password" not in rendered
    assert "gemini_api_key" not in rendered


# ============================================================================
# 5. Startup bootstrap user (_bootstrap_initial_user / lifespan)
# ============================================================================


def test_lifespan_bootstrap_user_login_and_dev_login_disabled(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            auth_dev_demo_login=False,
            cookie_secure=True,
            auth_require_origin_on_login=True,
            auth_allowed_origins=("https://testserver",),
            bootstrap_username="cloud-operator",
            bootstrap_password=_BOOTSTRAP_PASSWORD_VALID,
            bootstrap_agent_id="ops-agent-01",
            bootstrap_agent_role="analyst",
        ),
    )

    with caplog.at_level(logging.DEBUG):
        with TestClient(app, base_url="https://testserver") as tc:
            assert authorization_layer.get_agent_role("ops-agent-01") == "analyst"

            dev_resp = tc.post("/api/auth/dev-login", headers={"Origin": "https://testserver"})
            assert dev_resp.status_code == 403

            login_resp = tc.post(
                "/api/auth/login",
                headers={"Origin": "https://testserver"},
                json={
                    "username": "cloud-operator",
                    "password": _BOOTSTRAP_PASSWORD_VALID,
                },
            )
            assert login_resp.status_code == 200
            body = login_resp.json()
            assert body["username"] == "cloud-operator"
            assert body["agent_id"] == "ops-agent-01"
            assert body["agent_role"] == "analyst"
            assert isinstance(body["csrf_token"], str) and body["csrf_token"]
            assert _BOOTSTRAP_PASSWORD_VALID not in login_resp.text

    assert _BOOTSTRAP_PASSWORD_VALID not in caplog.text
    audit_path = Path(audit_logger._log_path)
    if audit_path.exists():
        assert _BOOTSTRAP_PASSWORD_VALID not in audit_path.read_text(encoding="utf-8")


def test_bootstrap_initial_user_idempotent_does_not_overwrite_existing_password(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            auth_dev_demo_login=False,
            bootstrap_username="operator",
            bootstrap_password=_BOOTSTRAP_PASSWORD_VALID,
            bootstrap_agent_id="ops-agent-02",
            bootstrap_agent_role="researcher",
        ),
    )
    _bootstrap_initial_user()
    original_user = default_state_store.get_user_by_username("operator")
    assert original_user is not None

    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            bootstrap_password=_BOOTSTRAP_PASSWORD_ALT,
        ),
    )
    with caplog.at_level(logging.DEBUG):
        _bootstrap_initial_user()

    after_user = default_state_store.get_user_by_username("operator")
    assert after_user is not None
    assert after_user.user_id == original_user.user_id
    assert after_user.password_hash == original_user.password_hash

    tc = TestClient(app, base_url="https://testserver")
    ok_resp = tc.post(
        "/api/auth/login",
        json={"username": "operator", "password": _BOOTSTRAP_PASSWORD_VALID},
    )
    assert ok_resp.status_code == 200

    bad_resp = tc.post(
        "/api/auth/login",
        json={"username": "operator", "password": _BOOTSTRAP_PASSWORD_ALT},
    )
    assert bad_resp.status_code == 401

    assert _BOOTSTRAP_PASSWORD_VALID not in caplog.text
    assert _BOOTSTRAP_PASSWORD_ALT not in caplog.text


def test_bootstrap_initial_user_handles_duplicate_race_cleanly(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            auth_dev_demo_login=False,
            bootstrap_username="race-operator",
            bootstrap_password=_BOOTSTRAP_PASSWORD_VALID,
            bootstrap_agent_id="race-agent-01",
            bootstrap_agent_role="assistant",
        ),
    )

    def _simulate_race_create_user(**_kwargs):
        raise ValueError("Username 'race-operator' already exists.")

    monkeypatch.setattr(app_module.auth_service, "create_user", _simulate_race_create_user)

    with caplog.at_level(logging.DEBUG):
        _bootstrap_initial_user()

    assert _BOOTSTRAP_PASSWORD_VALID not in caplog.text
    assert "skipped" in caplog.text.lower()


def test_bootstrap_initial_user_fails_closed_on_agent_role_conflict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    authorization_layer.register_agent("conflict-agent", "assistant")
    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            auth_dev_demo_login=False,
            bootstrap_username="conflict-user",
            bootstrap_password=_BOOTSTRAP_PASSWORD_VALID,
            bootstrap_agent_id="conflict-agent",
            bootstrap_agent_role="admin",
        ),
    )

    with pytest.raises(ValueError, match="different role"):
        _bootstrap_initial_user()

    assert default_state_store.get_user_by_username("conflict-user") is None
    assert authorization_layer.get_agent_role("conflict-agent") == "assistant"


@pytest.mark.parametrize(
    "restart_agent_id,restart_agent_role,expected_match",
    [
        ("other-agent-01", "analyst", "mismatched agent_id or agent_role"),
        ("ops-agent-03", "admin", "already registered with a different role"),
    ],
)
def test_bootstrap_initial_user_fails_closed_on_existing_user_agent_or_role_mismatch(
    monkeypatch: pytest.MonkeyPatch,
    restart_agent_id: str,
    restart_agent_role: str,
    expected_match: str,
) -> None:
    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            auth_dev_demo_login=False,
            bootstrap_username="mismatch-operator",
            bootstrap_password=_BOOTSTRAP_PASSWORD_VALID,
            bootstrap_agent_id="ops-agent-03",
            bootstrap_agent_role="analyst",
        ),
    )
    _bootstrap_initial_user()
    original_user = default_state_store.get_user_by_username("mismatch-operator")
    assert original_user is not None

    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            bootstrap_agent_id=restart_agent_id,
            bootstrap_agent_role=restart_agent_role,
        ),
    )
    with pytest.raises(ValueError, match=expected_match):
        _bootstrap_initial_user()

    unchanged = default_state_store.get_user_by_username("mismatch-operator")
    assert unchanged is not None
    assert unchanged.agent_id == original_user.agent_id
    assert unchanged.agent_role == original_user.agent_role


def test_bootstrap_initial_user_does_not_swallow_non_duplicate_error_on_race(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            auth_dev_demo_login=False,
            bootstrap_username="race-conflict-user",
            bootstrap_password=_BOOTSTRAP_PASSWORD_VALID,
            bootstrap_agent_id="race-conflict-agent",
            bootstrap_agent_role="assistant",
        ),
    )

    class _FakeUser:
        agent_id = "race-conflict-agent"
        agent_role = "assistant"

    calls = {"count": 0}

    def _get_user_returns_on_second_call(_username: str):
        calls["count"] += 1
        return None if calls["count"] == 1 else _FakeUser()

    def _raise_role_conflict(**_kwargs):
        raise ValueError("Agent 'race-conflict-agent' is already registered with a different role.")

    monkeypatch.setattr(
        app_module.storage_module.default_state_store,
        "get_user_by_username",
        _get_user_returns_on_second_call,
    )
    monkeypatch.setattr(app_module.auth_service, "create_user", _raise_role_conflict)

    with pytest.raises(ValueError, match="different role"):
        _bootstrap_initial_user()


# ============================================================================
# 6. GET /health contract
# ============================================================================


def test_health_endpoint_contract_and_no_secret_exposure(
    unauth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gemini_secret = "Dummy-Gemini-Secret-For-Health-Check"
    bootstrap_secret = "Dummy-Bootstrap-Secret-For-Health-Check"
    smtp_secret = "Dummy-SMTP-Secret-For-Health-Check"
    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            gemini_api_key=gemini_secret,
            gemini_store_interactions=False,
            bootstrap_username="operator",
            bootstrap_password=bootstrap_secret,
            smtp_password=smtp_secret,
        ),
    )

    resp = unauth_client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["store_interactions"] is False
    assert data["app_name"] == "AgentShield"
    assert isinstance(data["model_name"], str) and data["model_name"]
    assert set(data.keys()) == {"status", "app_name", "model_name", "store_interactions"}

    for secret in (gemini_secret, bootstrap_secret, smtp_secret):
        assert secret not in resp.text
