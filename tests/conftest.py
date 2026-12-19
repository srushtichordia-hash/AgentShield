"""Shared pytest fixtures for the independent AgentShield security review.

The production modules create a global AuditLogger at import time.  We set an
isolated /tmp path *before* importing any agentshield module so that merely
collecting tests never creates or writes to the repository's audit_logs/.
Each test then redirects the global logger to its own tmp_path.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

_IMPORT_AUDIT_DIR = Path(tempfile.gettempdir()) / "opencode" / "agentshield_review"
_IMPORT_AUDIT_DIR.mkdir(parents=True, exist_ok=True)
os.environ.setdefault("AGENTSHIELD_AUDIT_LOG", str(_IMPORT_AUDIT_DIR / "import_audit.jsonl"))
os.environ["GEMINI_STORE_INTERACTIONS"] = "false"
os.environ.pop("GEMINI_API_KEY", None)
os.environ.pop("GOOGLE_API_KEY", None)

from agentshield import tools  # noqa: E402
from agentshield.audit import audit_logger  # noqa: E402
from agentshield.authorization import authorization_layer  # noqa: E402
from agentshield.provenance import provenance_tracker  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_global_state(tmp_path, monkeypatch):
    """Redirect audit output and reset every process-global singleton."""
    monkeypatch.setattr(audit_logger, "_log_path", str(tmp_path / "audit.jsonl"))

    with authorization_layer._lock:
        authorization_layer._approvals.clear()
        authorization_layer._approval_proposals.clear()
        authorization_layer._agent_registry.clear()

    provenance_tracker._sources.clear()
    provenance_tracker._provenance_chain.clear()
    tools._clear_registry()

    yield

    tools._clear_registry()
    provenance_tracker._sources.clear()
    provenance_tracker._provenance_chain.clear()


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from agentshield.app import app

    return TestClient(app)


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
