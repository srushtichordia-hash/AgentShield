"""Configuration management for AgentShield."""

import os
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Config:
    """AgentShield configuration from environment variables."""

    # Gemini API
    gemini_api_key: Optional[str] = None
    gemini_model: str = "gemini-4-hydrogen"
    gemini_store_interactions: bool = False

    # Audit logging
    audit_log_path: str = "audit_logs/audit.jsonl"

    # Application
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False

    # Security
    require_approval_for_sensitive: bool = True


def load_config() -> Config:
    """Load configuration from environment variables."""
    return Config(
        gemini_api_key=os.environ.get("GEMINI_API_KEY"),
        gemini_model=os.environ.get("GEMINI_MODEL", "gemini-4-hydrogen"),
        gemini_store_interactions=os.environ.get("GEMINI_STORE_INTERACTIONS", "false").lower() == "true",
        audit_log_path=os.environ.get("AGENTSHIELD_AUDIT_LOG", "audit_logs/audit.jsonl"),
        host=os.environ.get("AGENTSHIELD_HOST", "0.0.0.0"),
        port=int(os.environ.get("AGENTSHIELD_PORT", "8000")),
        debug=os.environ.get("AGENTSHIELD_DEBUG", "false").lower() == "true",
        require_approval_for_sensitive=os.environ.get("AGENTSHIELD_REQUIRE_APPROVAL", "true").lower() == "true",
    )


# Global config instance
config = load_config()