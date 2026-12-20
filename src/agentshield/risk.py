"""Risk Engine for deterministic impact scoring."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from .models import RiskAssessment, RiskLevel, TrustLevel
from .config import config


@dataclass(frozen=True)
class RiskFactor:
    """A risk factor with its weight."""

    name: str
    weight: int
    description: str


# Base risk scores per tool (calibrated so trusted sensitive actions land at HIGH, not CRITICAL)
TOOL_BASE_RISK: Dict[str, int] = {
    "read_document": 10,
    "list_uploaded_files": 5,
    "read_uploaded_file": 10,
    "fetch_webpage": 15,
    "draft_email": 5,
    "send_email": 25,
    "http_post": 30,
    "export_data": 35,
    "delete_file": 40,
}

# Risk factors that increase score
RISK_FACTORS: List[RiskFactor] = [
    RiskFactor("untrusted_provenance", 30, "Action influenced by untrusted external content"),
    RiskFactor("external_network_call", 15, "Action makes external network call"),
    RiskFactor("data_exfiltration", 20, "Action exports or sends data externally"),
    RiskFactor("destructive_action", 30, "Action deletes or modifies data"),
    RiskFactor("privileged_operation", 15, "Action requires elevated privileges"),
    RiskFactor("unknown_target", 20, "Target resource is not in allowlist"),
    RiskFactor("large_payload", 10, "Action involves large data payload"),
]

# Trust level risk modifiers
TRUST_RISK_MODIFIER: Dict[TrustLevel, int] = {
    TrustLevel.TRUSTED_SYSTEM: -10,
    TrustLevel.TRUSTED_USER: 0,
    TrustLevel.UNTRUSTED_EXTERNAL: 40,
}

# Tool-specific risk factors (untrusted_provenance removed from read_document, added contextually)
TOOL_RISK_FACTORS: Dict[str, List[str]] = {
    "read_document": [],
    "list_uploaded_files": [],
    "read_uploaded_file": [],
    "fetch_webpage": [],
    "draft_email": [],
    "send_email": ["external_network_call", "data_exfiltration"],
    "http_post": ["external_network_call", "data_exfiltration"],
    "export_data": ["data_exfiltration", "large_payload"],
    "delete_file": ["destructive_action"],
}


class RiskEngine:
    """
    Deterministic risk engine computing 0-100 score + risk factors.

    Risk level bands:
    - LOW: 0-25
    - MEDIUM: 26-50
    - HIGH: 51-75
    - CRITICAL: 76-100
    """

    def __init__(self) -> None:
        pass

    def assess(
        self,
        tool_name: str,
        operation: str,
        target_resource: str,
        arguments: Dict[str, any],
        effective_trust: TrustLevel,
        provenance_ids: List[str],
    ) -> RiskAssessment:
        """
        Assess risk of a proposed action.

        Returns RiskAssessment with level, score (0-100), and factors.
        """
        # Base score from tool
        base_score = TOOL_BASE_RISK.get(tool_name, 50)

        # Trust modifier
        trust_modifier = TRUST_RISK_MODIFIER.get(effective_trust, 0)

        # Tool-specific factors
        factors: List[str] = []
        factor_score = 0

        tool_factors = TOOL_RISK_FACTORS.get(tool_name, [])
        for factor_name in tool_factors:
            factor = next((f for f in RISK_FACTORS if f.name == factor_name), None)
            if factor:
                factors.append(factor.description)
                factor_score += factor.weight

        # Additional context-based factors
        # Add untrusted_provenance contextually when effective_trust is UNTRUSTED_EXTERNAL
        if effective_trust == TrustLevel.UNTRUSTED_EXTERNAL:
            factor = next((f for f in RISK_FACTORS if f.name == "untrusted_provenance"), None)
            if factor and factor.description not in factors:
                factors.append(factor.description)
                factor_score += factor.weight

        if target_resource not in [
            "internal",
            "docs",
            "knowledge_base",
            "approved_contacts",
            "reviewed_external",
            "internal_systems",
            "user_uploads",
            "user_drafts",
            "public_web",
        ]:
            factor = next((f for f in RISK_FACTORS if f.name == "unknown_target"), None)
            if factor and factor.description not in factors:
                factors.append(factor.description)
                factor_score += factor.weight

        # Check for large payload
        total_arg_size = sum(len(str(v)) for v in arguments.values())
        if total_arg_size > 10000:
            factor = next((f for f in RISK_FACTORS if f.name == "large_payload"), None)
            if factor and factor.description not in factors:
                factors.append(factor.description)
                factor_score += factor.weight

        # Compute final score
        score = base_score + trust_modifier + factor_score
        score = max(0, min(100, score))  # Clamp to 0-100

        # Determine risk level
        if score <= 25:
            risk_level = RiskLevel.LOW
        elif score <= 50:
            risk_level = RiskLevel.MEDIUM
        elif score <= 75:
            risk_level = RiskLevel.HIGH
        else:
            risk_level = RiskLevel.CRITICAL

        return RiskAssessment(
            risk_level=risk_level,
            score=score,
            factors=factors,
        )


# Global risk engine instance
risk_engine = RiskEngine()