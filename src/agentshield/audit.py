"""Append-only redacted JSONL Audit Logger."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime
from typing import Any, Dict, List, Optional

from .models import AuditRecord, DecisionType, RiskLevel, TrustLevel
from .config import config
from .storage import StateStore, default_state_store


class AuditLogger:
    """
    Append-only redacted JSONL audit logger.

    Records every decision and execution outcome with full traceability
    but zero PII/secrets exposure (field names, types, lengths only).
    """

    def __init__(
        self,
        log_path: Optional[str] = None,
        state_store: Optional[StateStore] = None,
    ) -> None:
        self._log_path = log_path or config.audit_log_path
        self._initial_log_path = self._log_path
        self._store: Optional[StateStore] = state_store
        self._lock = threading.Lock()
        self._ensure_log_directory()

    def _ensure_log_directory(self) -> None:
        """Ensure the log directory exists with restrictive permissions (0o700)."""
        log_dir = os.path.dirname(self._log_path)
        if log_dir:
            existed = os.path.exists(log_dir)
            os.makedirs(log_dir, mode=0o700, exist_ok=True)
            if not existed:
                try:
                    os.chmod(log_dir, 0o700)
                except OSError:
                    pass

    def log_decision(
        self,
        decision_id: str,
        proposal_digest: str,
        agent_id: str,
        tool_name: str,
        target_resource: str,
        effective_trust: TrustLevel,
        provenance_ids: List[str],
        policy_rule: str,
        risk_level: RiskLevel,
        risk_factors: List[str],
        decision: DecisionType,
        executed: bool,
        arguments: Dict[str, Any],
        explanation: str,
        approval_id: Optional[str] = None,
        owner_user_id: Optional[str] = None,
        owner_session_id: Optional[str] = None,
    ) -> AuditRecord:
        """
        Log an authorization decision and execution outcome.

        Args:
            decision_id: Unique decision identifier
            proposal_digest: Canonical SHA-256 of the proposal
            agent_id: Agent identifier
            tool_name: Tool name from proposal
            target_resource: Target resource from proposal
            effective_trust: Computed effective trust level
            provenance_ids: List of provenance source IDs
            policy_rule: Matched policy rule name
            risk_level: Assessed risk level
            risk_factors: List of risk factor descriptions
            decision: Authorization decision (ALLOW/BLOCK/REQUIRE_APPROVAL)
            executed: Whether the action was actually executed
            arguments: Original arguments (will be redacted)
            explanation: Human-readable explanation
            approval_id: Optional approval request ID

        Returns:
            The created AuditRecord
        """
        args_digest = self._compute_args_digest(arguments)
        redacted_args_summary = self._create_redacted_summary(arguments)

        record = AuditRecord(
            decision_id=decision_id,
            proposal_digest=proposal_digest,
            agent_id=agent_id,
            tool_name=tool_name,
            target_resource=target_resource,
            effective_trust=effective_trust,
            provenance_ids=provenance_ids,
            policy_rule=policy_rule,
            risk_level=risk_level,
            risk_factors=risk_factors,
            decision=decision,
            executed=executed,
            args_digest=args_digest,
            redacted_args_summary=redacted_args_summary,
            explanation=explanation,
            owner_user_id=owner_user_id,
            owner_session_id=owner_session_id,
        )

        self._write_record(record)
        return record

    def _compute_args_digest(self, arguments: Dict[str, Any]) -> str:
        """Compute SHA-256 digest of arguments (falls back to type-only metadata if unserializable)."""
        import hashlib
        try:
            canonical_json = json.dumps(arguments, sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError):
            type_meta = (
                {str(k): type(v).__name__ for k, v in sorted(arguments.items(), key=lambda kv: str(kv[0]))}
                if isinstance(arguments, dict)
                else {"_type": type(arguments).__name__}
            )
            canonical_json = json.dumps(
                {"unserializable_arguments": True, "types": type_meta},
                sort_keys=True,
                separators=(",", ":"),
            )
        return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    def _create_redacted_summary(self, arguments: Dict[str, Any]) -> Dict[str, str]:
        """Create redacted summary: field names, types, lengths ONLY."""
        summary = {}
        for key, value in arguments.items():
            if value is None:
                summary[key] = "null"
            elif isinstance(value, str):
                summary[key] = f"str:{len(value)}"
            elif isinstance(value, bool):
                summary[key] = "bool"
            elif isinstance(value, int):
                summary[key] = "int"
            elif isinstance(value, float):
                summary[key] = "float"
            elif isinstance(value, list):
                summary[key] = f"list:{len(value)}"
            elif isinstance(value, dict):
                summary[key] = f"dict:{len(value)}"
            else:
                summary[key] = f"{type(value).__name__}"
        return summary

    def _write_record(self, record: AuditRecord) -> None:
        """Thread-safe append to JSONL log file with 0o600 permissions."""
        with self._lock:
            self._ensure_log_directory()
            fd = os.open(self._log_path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
            try:
                with os.fdopen(fd, "a", encoding="utf-8") as f:
                    f.write(record.model_dump_json() + "\n")
            finally:
                try:
                    os.chmod(self._log_path, 0o600)
                except OSError:
                    pass
            if self._store is not None and self._log_path == self._initial_log_path:
                self._store.append_audit_record(record)

    def read_entries(
        self,
        limit: int = 100,
        owner_user_id: Optional[str] = None,
    ) -> List[AuditRecord]:
        """
        Read recent audit entries (most recent first).

        Args:
            limit: Maximum number of entries to return
            owner_user_id: Optional owner filter for tenant/user isolation

        Returns:
            List of AuditRecord objects, newest first
        """
        if self._store is not None and self._log_path == self._initial_log_path:
            if owner_user_id is None:
                return self._store.list_audit_records(limit)
            return self._store.list_audit_records(limit, owner_user_id=owner_user_id)

        if not os.path.exists(self._log_path):
            return []

        entries = []
        with open(self._log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        data = json.loads(line)
                        record = AuditRecord(**data)
                        if owner_user_id is not None and record.owner_user_id != owner_user_id:
                            continue
                        entries.append(record)
                    except (json.JSONDecodeError, ValueError):
                        # Skip malformed lines
                        continue

        # Return most recent first
        entries.reverse()
        return entries[:limit]


# Global audit logger instance
audit_logger = AuditLogger(state_store=default_state_store)