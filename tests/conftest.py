"""Shared pytest fixtures for the independent AgentShield security review.

The production modules create a global AuditLogger at import time.  We set an
isolated /tmp path *before* importing any agentshield module so that merely
collecting tests never creates or writes to the repository's audit_logs/.
Each test then redirects the global logger to its own tmp_path.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

_IMPORT_AUDIT_DIR = Path(tempfile.gettempdir()) / "opencode" / "agentshield_review"
_IMPORT_AUDIT_DIR.mkdir(parents=True, exist_ok=True)
os.environ.setdefault("AGENTSHIELD_AUDIT_LOG", str(_IMPORT_AUDIT_DIR / "import_audit.jsonl"))
os.environ.setdefault("AGENTSHIELD_SQLITE_PATH", str(_IMPORT_AUDIT_DIR / "import_state.db"))
os.environ.setdefault("AGENTSHIELD_UPLOADS_DIR", str(_IMPORT_AUDIT_DIR / "import_uploads"))
os.environ["GEMINI_STORE_INTERACTIONS"] = "false"
os.environ.pop("GEMINI_API_KEY", None)
os.environ.pop("GOOGLE_API_KEY", None)

from agentshield import config as config_module  # noqa: E402
from agentshield import email_tool  # noqa: E402
from agentshield import tools  # noqa: E402
from agentshield.audit import audit_logger  # noqa: E402
from agentshield.auth import auth_service  # noqa: E402
from agentshield.authorization import authorization_layer  # noqa: E402
from agentshield.provenance import provenance_tracker  # noqa: E402
from agentshield.storage import default_state_store  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_global_state(tmp_path, monkeypatch):
    """Redirect audit output and reset every process-global singleton."""
    monkeypatch.setattr(audit_logger, "_log_path", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(
        config_module,
        "config",
        replace(config_module.config, local_uploads_dir=str(tmp_path / "uploads")),
    )

    with authorization_layer._lock:
        authorization_layer._approvals.clear()
        authorization_layer._approval_proposals.clear()
        authorization_layer._agent_registry.clear()

    provenance_tracker._sources.clear()
    provenance_tracker._provenance_chain.clear()
    default_state_store.clear_users()
    default_state_store.clear_sessions()
    default_state_store.clear_resource_owners()
    default_state_store.clear_chat_state()
    default_state_store.clear_uploaded_files()
    default_state_store.clear_email_drafts()
    email_tool.reset_email_adapter()
    tools._clear_registry()

    yield

    tools._clear_registry()
    email_tool.reset_email_adapter()
    provenance_tracker._sources.clear()
    provenance_tracker._provenance_chain.clear()
    default_state_store.clear_users()
    default_state_store.clear_sessions()
    default_state_store.clear_resource_owners()
    default_state_store.clear_chat_state()
    default_state_store.clear_uploaded_files()
    default_state_store.clear_email_drafts()


@pytest.fixture
def unauth_client():
    from fastapi.testclient import TestClient

    from agentshield.app import app

    return TestClient(app, base_url="https://testserver")


@pytest.fixture
def make_authenticated_client():
    """Factory creating a real session-authenticated TestClient over HTTPS."""
    from fastapi.testclient import TestClient

    from agentshield.app import app

    def _factory(
        username: str = "test-user",
        password: str = "CorrectHorseBatteryStaple!9",
        agent_id: str = "assistant-001",
        agent_role: str = "assistant",
    ) -> TestClient:
        auth_service.create_user(
            username=username,
            password=password,
            agent_id=agent_id,
            agent_role=agent_role,
        )
        tc = TestClient(app, base_url="https://testserver")
        resp = tc.post(
            "/api/auth/login",
            json={"username": username, "password": password},
        )
        assert resp.status_code == 200, f"Login failed: {resp.status_code} {resp.text}"
        data = resp.json()
        tc.headers["X-CSRF-Token"] = data["csrf_token"]
        tc.user_id = data["user_id"]
        tc.username = data["username"]
        tc.csrf_token = data["csrf_token"]
        tc.session_id = data["session_id"]
        return tc

    return _factory


@pytest.fixture
def client(make_authenticated_client):
    return make_authenticated_client(
        username="assistant-user",
        password="CorrectHorseBatteryStaple!9",
        agent_id="assistant-001",
        agent_role="assistant",
    )


@pytest.fixture
def registered_layer():
    """A fresh AuthorizationLayer with the standard demo agents registered."""
    from agentshield.authorization import AuthorizationLayer

    layer = AuthorizationLayer()
    for agent_id, role in (
        ("assistant-001", "assistant"),
        ("analyst-001", "analyst"),
        ("researcher-001", "researcher"),
        ("system-001", "system"),
        ("admin-001", "admin"),
    ):
        layer.register_agent(agent_id, role)
    return layer


@pytest.fixture
def demo_agents():
    from agentshield.demo_scenarios import setup_demo_agents

    setup_demo_agents()
