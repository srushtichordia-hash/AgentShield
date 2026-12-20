"""Adversarial security and persistence tests for Issue #13 (StateStore).

Covers:
- SQLite restart durability (agents, provenance + chains, approvals + snapshots,
  ALLOW replay guards, redacted audit records) and fail-closed replay after restart.
- 8-thread concurrent double-approval race (Barrier + ThreadPoolExecutor).
- 8-thread concurrent double-ALLOW execution race (with and without explicit proposal).
- Outbox idempotency (all terminal/in-flight states, invalid overwrites, simulated
  tool exception -> DELIVERY_UNKNOWN with no blind retry, PermissionError -> FAILED_TERMINAL).
- Raw SQLite inspection confirming zero raw tool args/PII/secrets in audit_records
  and execution_outbox.
- Offline mocked FirestoreStateStore (transactional approval CAS, concurrent race,
  ALLOW claim, outbox claim/complete, provenance, audit, lazy optional SDK error).
- SQLite lazy init, 0o600 permissions, and scope check (no premature #14-#18 tables).
- Digest tampering across the SQLite persistence boundary and StoreMapView reassignment.
- Config validation for AGENTSHIELD_STORE_BACKEND.
"""

from __future__ import annotations

import copy
import os
import sqlite3
import stat
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import pytest

from agentshield import authorization as auth_mod
from agentshield import tools
from agentshield.audit import AuditLogger, audit_logger
from agentshield.authorization import AuthorizationLayer
from agentshield.config import Config, load_config
from agentshield.models import (
    ActionProposal,
    ApprovalRequest,
    ApprovalStatus,
    AuditRecord,
    DecisionType,
    OutboxStatus,
    RiskLevel,
    SourceRecord,
    SourceType,
    TrustLevel,
)
from agentshield.provenance import ProvenanceTracker, provenance_tracker
from agentshield.storage import (
    ALLOWED_APPROVAL_TRANSITIONS,
    FirestoreStateStore,
    SQLiteStateStore,
    StoreMapView,
    create_state_store,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_source(
    source_id: str = "src-user-1",
    trust_level: TrustLevel = TrustLevel.TRUSTED_USER,
    source_type: SourceType = SourceType.USER_INPUT,
    origin: str = "user:prompt",
) -> SourceRecord:
    return SourceRecord(
        source_id=source_id,
        source_type=source_type,
        origin=origin,
        trust_level=trust_level,
        content_sha256="a" * 64,
    )


def _make_read_proposal(
    provenance_ids: List[str],
    document_id: str = "internal:policy",
    agent_id: str = "assistant-001",
    call_id: str = "call-read-1",
) -> ActionProposal:
    return ActionProposal(
        call_id=call_id,
        agent_id=agent_id,
        agent_role="assistant",
        tool_name="read_document",
        operation="read",
        target_resource="internal",
        arguments={"document_id": document_id},
        provenance_ids=provenance_ids,
        effective_trust=TrustLevel.TRUSTED_USER,
    )


def _make_email_proposal(
    provenance_ids: List[str],
    to: str = "manager@company.com",
    subject: str = "Weekly Status",
    body: str = "SUPER_SECRET_PII_TOKEN_98765",
    agent_id: str = "assistant-001",
    call_id: str = "call-email-1",
) -> ActionProposal:
    return ActionProposal(
        call_id=call_id,
        agent_id=agent_id,
        agent_role="assistant",
        tool_name="send_email",
        operation="send",
        target_resource="approved_contacts",
        arguments={"to": to, "subject": subject, "body": body},
        provenance_ids=provenance_ids,
        effective_trust=TrustLevel.TRUSTED_USER,
    )


def _make_audit_record(
    decision_id: str = "dec-1",
    digest: str = "b" * 64,
    decision: DecisionType = DecisionType.BLOCK,
    executed: bool = False,
) -> AuditRecord:
    return AuditRecord(
        decision_id=decision_id,
        proposal_digest=digest,
        agent_id="assistant-001",
        tool_name="send_email",
        target_resource="approved_contacts",
        effective_trust=TrustLevel.TRUSTED_USER,
        provenance_ids=["src-user-1"],
        policy_rule="require_approval_sensitive_trusted_user",
        risk_level=RiskLevel.HIGH,
        risk_factors=["external_communication"],
        decision=decision,
        executed=executed,
        args_digest="c" * 64,
        redacted_args_summary={"to": "str:19", "subject": "str:13", "body": "str:28"},
        explanation="Redacted decision record",
    )


def _wire_sqlite_layer(tmp_path, monkeypatch, filename: str = "state.db"):
    db_path = str(tmp_path / filename)
    log_path = str(tmp_path / f"{filename}.audit.jsonl")
    store = SQLiteStateStore(db_path)
    layer = AuthorizationLayer(state_store=store)
    layer.register_agent("assistant-001", "assistant")
    monkeypatch.setattr(provenance_tracker, "_store", store)
    monkeypatch.setattr(audit_logger, "_store", store)
    monkeypatch.setattr(audit_logger, "_log_path", log_path)
    monkeypatch.setattr(audit_logger, "_initial_log_path", log_path)
    return db_path, log_path, store, layer


def _reopen_sqlite_layer(db_path: str, log_path: str, monkeypatch):
    store = SQLiteStateStore(db_path)
    layer = AuthorizationLayer(state_store=store)
    monkeypatch.setattr(provenance_tracker, "_store", store)
    monkeypatch.setattr(audit_logger, "_store", store)
    monkeypatch.setattr(audit_logger, "_log_path", log_path)
    monkeypatch.setattr(audit_logger, "_initial_log_path", log_path)
    return store, layer


def _dump_sqlite_table_text(db_path: str, table_name: str) -> str:
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(f"SELECT * FROM {table_name}").fetchall()
    finally:
        conn.close()
    return "\n".join(repr(row) for row in rows)


# ---------------------------------------------------------------------------
# Offline In-Memory Fake Firestore Client
# ---------------------------------------------------------------------------


class _FakeSnapshot:
    def __init__(self, doc_id: str, data: Optional[Dict[str, Any]]) -> None:
        self.id = doc_id
        self._data = copy.deepcopy(data) if data is not None else None
        self.exists = self._data is not None

    def to_dict(self) -> Optional[Dict[str, Any]]:
        return copy.deepcopy(self._data) if self._data is not None else None


class _FakeDocumentRef:
    def __init__(self, client: _FakeFirestoreClient, collection: str, doc_id: str) -> None:
        self._client = client
        self.collection = collection
        self.id = doc_id
        self.path = f"{collection}/{doc_id}"

    def get(self) -> _FakeSnapshot:
        with self._client._data_lock:
            data = self._client._data.get(self.collection, {}).get(self.id)
        return _FakeSnapshot(self.id, data)

    def set(self, data: Dict[str, Any]) -> None:
        with self._client._data_lock:
            self._client._data.setdefault(self.collection, {})[self.id] = copy.deepcopy(data)

    def update(self, data: Dict[str, Any]) -> None:
        with self._client._data_lock:
            col = self._client._data.get(self.collection, {})
            if self.id not in col:
                raise KeyError(f"Document does not exist: {self.path}")
            merged = copy.deepcopy(col[self.id])
            merged.update(copy.deepcopy(data))
            col[self.id] = merged

    def delete(self) -> None:
        with self._client._data_lock:
            col = self._client._data.get(self.collection, {})
            col.pop(self.id, None)


class _FakeCollectionRef:
    def __init__(self, client: _FakeFirestoreClient, name: str) -> None:
        self._client = client
        self._name = name

    def document(self, doc_id: str) -> _FakeDocumentRef:
        return _FakeDocumentRef(self._client, self._name, doc_id)

    def stream(self) -> List[_FakeSnapshot]:
        with self._client._data_lock:
            items = list(self._client._data.get(self._name, {}).items())
        return [_FakeSnapshot(doc_id, data) for doc_id, data in items]


class _FakeTransaction:
    def __init__(self, client: _FakeFirestoreClient) -> None:
        self._client = client
        self._client._txn_lock.acquire()
        self._released = False
        self._pending: List[tuple[str, _FakeDocumentRef, Optional[Dict[str, Any]]]] = []

    def get(self, ref: _FakeDocumentRef) -> _FakeSnapshot:
        return ref.get()

    def set(self, ref: _FakeDocumentRef, data: Dict[str, Any]) -> None:
        self._pending.append(("set", ref, copy.deepcopy(data)))

    def update(self, ref: _FakeDocumentRef, data: Dict[str, Any]) -> None:
        self._pending.append(("update", ref, copy.deepcopy(data)))

    def delete(self, ref: _FakeDocumentRef) -> None:
        self._pending.append(("delete", ref, None))

    def commit(self) -> None:
        if self._released:
            return
        try:
            with self._client._data_lock:
                for op, ref, payload in self._pending:
                    if op == "set":
                        self._client._data.setdefault(ref.collection, {})[ref.id] = copy.deepcopy(
                            payload
                        )
                    elif op == "update":
                        col = self._client._data.get(ref.collection, {})
                        if ref.id not in col:
                            raise KeyError(f"Document does not exist: {ref.path}")
                        merged = copy.deepcopy(col[ref.id])
                        merged.update(copy.deepcopy(payload or {}))
                        col[ref.id] = merged
                    elif op == "delete":
                        self._client._data.get(ref.collection, {}).pop(ref.id, None)
        finally:
            self._pending.clear()
            self._released = True
            self._client._txn_lock.release()

    def rollback(self) -> None:
        if self._released:
            return
        try:
            self._pending.clear()
        finally:
            self._released = True
            self._client._txn_lock.release()


class _FakeFirestoreClient:
    def __init__(self) -> None:
        self._data: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self._data_lock = threading.RLock()
        self._txn_lock = threading.Lock()

    def collection(self, name: str) -> _FakeCollectionRef:
        return _FakeCollectionRef(self, name)

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction(self)


# ---------------------------------------------------------------------------
# Lazy init, permissions, and scope tests
# ---------------------------------------------------------------------------


def test_sqlite_lazy_init_permissions_and_schema_scope(tmp_path):
    db_file = tmp_path / "lazy_subdir" / "state.db"
    store = SQLiteStateStore(str(db_file))
    try:
        # Zero dirs or files created prior to first store operation.
        assert not db_file.parent.exists()
        assert not db_file.exists()

        store.save_agent("assistant-001", {"role": "assistant", "ts": datetime.now(timezone.utc)})
        assert db_file.exists()
        assert stat.S_IMODE(os.stat(db_file).st_mode) == 0o600

        conn = sqlite3.connect(str(db_file))
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
        finally:
            conn.close()

        expected_tables = {
            "agents",
            "provenance_sources",
            "provenance_chains",
            "approvals",
            "approval_proposals",
            "canonical_proposals",
            "allowed_proposals",
            "executed_allows",
            "audit_records",
            "execution_outbox",
            "users",
            "auth_sessions",
            "resource_owners",
            "chat_sessions",
            "chat_messages",
            "chat_tool_events",
            "uploaded_files",
            "email_drafts",
        }
        assert tables == expected_tables
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Restart durability tests
# ---------------------------------------------------------------------------


def test_sqlite_restart_durability_and_replay_guards(tmp_path, monkeypatch):
    db_path, log_path, store1, layer1 = _wire_sqlite_layer(tmp_path, monkeypatch)
    try:
        # Register provenance source + derived tool output chain.
        src = provenance_tracker.register_user_input("user:cli", b"approved task")
        derived = provenance_tracker.register_tool_output(
            "read_document", b"summary", contributing_sources=[src.source_id]
        )

        # 1) ALLOW proposal executed before restart.
        allow_prop = _make_read_proposal([src.source_id], call_id="call-allow-restart")
        canon_allow, allow_eval = layer1.evaluate_proposal_with_canonical(allow_prop)
        assert allow_eval.decision == DecisionType.ALLOW
        allow_exec = layer1.execute_allowed_action(allow_eval, canon_allow)
        assert allow_exec.decision == DecisionType.ALLOW
        assert allow_exec.executed is True
        assert len(tools._get_executed_calls("read_document")) == 1

        # 2) Approval that transitions PENDING -> APPROVED -> CONSUMED before restart.
        consumed_prop = _make_email_proposal([src.source_id], call_id="call-consumed-restart")
        consumed_eval = layer1.evaluate_proposal(consumed_prop)
        assert consumed_eval.decision == DecisionType.REQUIRE_APPROVAL
        consumed_exec = layer1.process_approval_decision(
            consumed_eval.approval_id,
            "approve",
            expected_proposal_digest=consumed_eval.proposal_digest,
            reviewer="alice",
        )
        assert consumed_exec.decision == DecisionType.ALLOW
        assert consumed_exec.executed is True
        assert len(tools._get_executed_calls("send_email")) == 1

        # 3) Approval that transitions PENDING -> DENIED before restart.
        denied_prop = _make_email_proposal([src.source_id], call_id="call-denied-restart")
        denied_eval = layer1.evaluate_proposal(denied_prop)
        denied_res = layer1.process_approval_decision(
            denied_eval.approval_id,
            "deny",
            reviewer="bob",
            note="Not approved",
        )
        assert denied_res.decision == DecisionType.BLOCK
        assert denied_res.executed is False

        # 4) Approval left PENDING across restart.
        pending_prop = _make_email_proposal([src.source_id], call_id="call-pending-restart")
        pending_canon, pending_eval = layer1.evaluate_proposal_with_canonical(pending_prop)
        assert pending_eval.decision == DecisionType.REQUIRE_APPROVAL
    finally:
        store1.close()

    # Reopen brand-new SQLiteStateStore / AuthorizationLayer / AuditLogger instances.
    store2, layer2 = _reopen_sqlite_layer(db_path, log_path, monkeypatch)
    fresh_audit = AuditLogger(log_path=log_path, state_store=store2)
    fresh_prov = ProvenanceTracker(state_store=store2)
    try:
        # Agent, provenance source + chain survive restart.
        assert layer2.get_agent_role("assistant-001") == "assistant"
        assert fresh_prov.get_source(src.source_id) is not None
        assert derived.source_id in fresh_prov.get_provenance_chain(derived.source_id)
        assert src.source_id in fresh_prov.get_provenance_chain(derived.source_id)

        # Approval statuses + snapshots survive restart.
        assert layer2.get_approval(consumed_eval.approval_id).status == ApprovalStatus.CONSUMED
        assert layer2.get_approval(denied_eval.approval_id).status == ApprovalStatus.DENIED
        assert layer2.get_approval(pending_eval.approval_id).status == ApprovalStatus.PENDING
        assert store2.get_approval_proposal(pending_eval.approval_id) == pending_canon
        # Redundant canonical_proposals writes are eliminated for ALLOW and REQUIRE_APPROVAL.
        assert store2.get_canonical_proposal(allow_eval.decision_id) is None
        assert store2.get_canonical_proposal(pending_eval.decision_id) is None

        # Redacted audit survives restart.
        entries = fresh_audit.read_entries(limit=100)
        assert len(entries) >= 4
        assert all(isinstance(e, AuditRecord) for e in entries)

        # Replay of consumed ALLOW fails closed.
        allow_replay = layer2.execute_allowed_action(
            allow_eval.model_copy(update={"executed": False}), canon_allow
        )
        assert allow_replay.decision == DecisionType.BLOCK
        assert allow_replay.executed is False
        assert len(tools._get_executed_calls("read_document")) == 1

        # Replay of CONSUMED approval fails closed.
        consumed_replay = layer2.process_approval_decision(
            consumed_eval.approval_id,
            "approve",
            expected_proposal_digest=consumed_eval.proposal_digest,
            reviewer="mallory",
        )
        assert consumed_replay.decision == DecisionType.BLOCK
        assert consumed_replay.executed is False
        assert consumed_replay.policy.matched_rule == "approval_replay_blocked"

        # Replay of DENIED approval fails closed.
        denied_replay = layer2.process_approval_decision(
            denied_eval.approval_id,
            "approve",
            expected_proposal_digest=denied_eval.proposal_digest,
            reviewer="mallory",
        )
        assert denied_replay.decision == DecisionType.BLOCK
        assert denied_replay.executed is False
        assert denied_replay.policy.matched_rule == "approval_replay_blocked"

        # PENDING approval created before restart executes ONCE after restart.
        pending_exec = layer2.process_approval_decision(
            pending_eval.approval_id,
            "approve",
            expected_proposal_digest=pending_eval.proposal_digest,
            reviewer="alice",
        )
        assert pending_exec.decision == DecisionType.ALLOW
        assert pending_exec.executed is True
        assert len(tools._get_executed_calls("send_email")) == 2
    finally:
        store2.close()

    # Third restart: newly consumed pending approval MUST replay-block.
    store3, layer3 = _reopen_sqlite_layer(db_path, log_path, monkeypatch)
    try:
        pending_replay = layer3.process_approval_decision(
            pending_eval.approval_id,
            "approve",
            expected_proposal_digest=pending_eval.proposal_digest,
            reviewer="mallory",
        )
        assert pending_replay.decision == DecisionType.BLOCK
        assert pending_replay.executed is False
        assert len(tools._get_executed_calls("send_email")) == 2
    finally:
        store3.close()


# ---------------------------------------------------------------------------
# Concurrency races (8-thread Barrier + ThreadPoolExecutor)
# ---------------------------------------------------------------------------


def test_concurrent_8_thread_double_approval_race(tmp_path, monkeypatch):
    _db_path, _log_path, store, layer = _wire_sqlite_layer(
        tmp_path, monkeypatch, filename="race_approval.db"
    )
    try:
        src = provenance_tracker.register_user_input("user:cli", b"send email")
        prop = _make_email_proposal([src.source_id], body="race-body")
        eval_dec = layer.evaluate_proposal(prop)
        assert eval_dec.decision == DecisionType.REQUIRE_APPROVAL
        approval_id = eval_dec.approval_id
        digest = eval_dec.proposal_digest

        barrier = threading.Barrier(8)

        def worker(idx: int):
            barrier.wait()
            return layer.process_approval_decision(
                approval_id,
                "approve",
                expected_proposal_digest=digest,
                reviewer=f"reviewer-{idx}",
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(8)))

        allowed = [r for r in results if r.decision == DecisionType.ALLOW and r.executed]
        blocked = [r for r in results if r.decision == DecisionType.BLOCK and not r.executed]
        assert len(allowed) == 1
        assert len(blocked) == 7
        assert len(tools._get_executed_calls("send_email")) == 1
        assert layer.get_approval(approval_id).status == ApprovalStatus.CONSUMED
        outbox = store.get_outbox_entry(f"approval:{approval_id}:{digest}")
        assert outbox is not None
        assert outbox.status == OutboxStatus.DISPATCHED
    finally:
        store.close()


@pytest.mark.parametrize("pass_proposal", [True, False])
def test_concurrent_8_thread_double_allow_race(tmp_path, monkeypatch, pass_proposal: bool):
    _db_path, _log_path, store, layer = _wire_sqlite_layer(
        tmp_path, monkeypatch, filename=f"race_allow_{pass_proposal}.db"
    )
    try:
        src = provenance_tracker.register_user_input("user:cli", b"read policy")
        prop = _make_read_proposal([src.source_id])
        canon, eval_dec = layer.evaluate_proposal_with_canonical(prop)
        assert eval_dec.decision == DecisionType.ALLOW

        barrier = threading.Barrier(8)

        def worker(_idx: int):
            barrier.wait()
            return layer.execute_allowed_action(
                eval_dec, canon if pass_proposal else None
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(8)))

        allowed = [r for r in results if r.decision == DecisionType.ALLOW and r.executed]
        blocked = [r for r in results if r.decision == DecisionType.BLOCK and not r.executed]
        assert len(allowed) == 1
        assert len(blocked) == 7
        assert len(tools._get_executed_calls("read_document")) == 1
        assert store.is_allow_executed(eval_dec.decision_id) is True
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Outbox idempotency and redaction tests
# ---------------------------------------------------------------------------


def test_outbox_idempotency_and_monotonic_transitions(tmp_path):
    store = SQLiteStateStore(str(tmp_path / "outbox.db"))
    try:
        # DISPATCHING duplicate rejected.
        claimed, entry = store.claim_outbox_dispatch(
            "k-dispatching", "1" * 64, "send_email", approval_id="a-1"
        )
        assert claimed is True
        assert entry.status == OutboxStatus.DISPATCHING

        dup_claimed, dup_entry = store.claim_outbox_dispatch(
            "k-dispatching", "1" * 64, "send_email", approval_id="a-1"
        )
        assert dup_claimed is False
        assert dup_entry.status == OutboxStatus.DISPATCHING

        # Invalid completion targets rejected.
        with pytest.raises(ValueError):
            store.complete_outbox_dispatch("k-dispatching", OutboxStatus.PENDING_DISPATCH)
        with pytest.raises(ValueError):
            store.complete_outbox_dispatch("k-dispatching", OutboxStatus.DISPATCHING)
        with pytest.raises(ValueError):
            store.complete_outbox_dispatch("missing-key", OutboxStatus.DISPATCHED)

        # Duplicate claims rejected in all terminal/ambiguous states, and overwrites raise ValueError.
        for key, terminal_status in (
            ("k-dispatched", OutboxStatus.DISPATCHED),
            ("k-unknown", OutboxStatus.DELIVERY_UNKNOWN),
            ("k-failed", OutboxStatus.FAILED_TERMINAL),
        ):
            ok, _ = store.claim_outbox_dispatch(key, "2" * 64, "send_email", decision_id=key)
            assert ok is True
            done = store.complete_outbox_dispatch(
                key, terminal_status, error_summary="RuntimeError" if terminal_status != OutboxStatus.DISPATCHED else None
            )
            assert done.status == terminal_status

            again, existing = store.claim_outbox_dispatch(key, "2" * 64, "send_email")
            assert again is False
            assert existing.status == terminal_status

            for target in (
                OutboxStatus.DISPATCHED,
                OutboxStatus.DELIVERY_UNKNOWN,
                OutboxStatus.FAILED_TERMINAL,
            ):
                with pytest.raises(ValueError):
                    store.complete_outbox_dispatch(key, target)
    finally:
        store.close()


def test_tool_exception_marks_delivery_unknown_and_blocks_retry(tmp_path, monkeypatch):
    db_path, _log_path, store, layer = _wire_sqlite_layer(
        tmp_path, monkeypatch, filename="outbox_unknown.db"
    )
    calls: List[str] = []
    secret_body = "TOP_SECRET_SMTP_PAYLOAD_XYZ_999"
    secret_exc_msg = "smtp://user:hunter2@mail.internal timeout"

    def flaky_email(**kwargs):
        calls.append(kwargs["proposal_digest"])
        raise RuntimeError(secret_exc_msg)

    monkeypatch.setitem(auth_mod._TOOL_FUNCS, "send_email", flaky_email)
    try:
        src = provenance_tracker.register_user_input("user:cli", b"send email")
        prop = _make_email_proposal([src.source_id], body=secret_body)
        eval_dec = layer.evaluate_proposal(prop)
        assert eval_dec.decision == DecisionType.REQUIRE_APPROVAL

        res = layer.process_approval_decision(
            eval_dec.approval_id,
            "approve",
            expected_proposal_digest=eval_dec.proposal_digest,
            reviewer="alice",
        )
        assert res.decision == DecisionType.BLOCK
        assert res.executed is False
        assert len(calls) == 1

        outbox_key = f"approval:{eval_dec.approval_id}:{eval_dec.proposal_digest}"
        entry = store.get_outbox_entry(outbox_key)
        assert entry is not None
        assert entry.status == OutboxStatus.DELIVERY_UNKNOWN
        assert entry.error_summary == "RuntimeError"

        # Blind retry is blocked (both via approval CAS and outbox ledger).
        retry_res = layer.process_approval_decision(
            eval_dec.approval_id,
            "approve",
            expected_proposal_digest=eval_dec.proposal_digest,
            reviewer="alice",
        )
        assert retry_res.decision == DecisionType.BLOCK
        assert retry_res.executed is False
        again, existing = store.claim_outbox_dispatch(
            outbox_key, eval_dec.proposal_digest, "send_email"
        )
        assert again is False
        assert existing.status == OutboxStatus.DELIVERY_UNKNOWN
        assert len(calls) == 1

        # Verify ZERO raw tool args, PII, or exception secrets in audit_records and execution_outbox.
        audit_raw = _dump_sqlite_table_text(db_path, "audit_records")
        outbox_raw = _dump_sqlite_table_text(db_path, "execution_outbox")
        for sensitive in (secret_body, secret_exc_msg, "hunter2", "manager@company.com", "Weekly Status"):
            assert sensitive not in audit_raw
            assert sensitive not in outbox_raw
    finally:
        store.close()


def test_allow_permission_error_marks_failed_terminal(tmp_path, monkeypatch):
    _db_path, _log_path, store, layer = _wire_sqlite_layer(
        tmp_path, monkeypatch, filename="allow_perm_error.db"
    )

    def denied_read(**_kwargs):
        raise PermissionError("capability token bad secret")

    monkeypatch.setitem(auth_mod._TOOL_FUNCS, "read_document", denied_read)
    try:
        src = provenance_tracker.register_user_input("user:cli", b"read")
        prop = _make_read_proposal([src.source_id])
        canon, eval_dec = layer.evaluate_proposal_with_canonical(prop)
        res = layer.execute_allowed_action(eval_dec, canon)
        assert res.decision == DecisionType.BLOCK
        assert res.executed is False

        entry = store.get_outbox_entry(f"allow:{eval_dec.decision_id}:{canon.proposal_digest}")
        assert entry is not None
        assert entry.status == OutboxStatus.FAILED_TERMINAL
        assert entry.error_summary == "PermissionError"
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Snapshot tampering across persistence boundary
# ---------------------------------------------------------------------------


def test_sqlite_digest_tampering_across_restart_blocks(tmp_path, monkeypatch):
    db_path, log_path, store1, layer1 = _wire_sqlite_layer(
        tmp_path, monkeypatch, filename="tamper.db"
    )
    try:
        src = provenance_tracker.register_user_input("user:cli", b"send email")
        prop = _make_email_proposal([src.source_id], to="manager@company.com")
        eval_dec = layer1.evaluate_proposal(prop)
        approval_id = eval_dec.approval_id
        assert eval_dec.decision == DecisionType.REQUIRE_APPROVAL
    finally:
        store1.close()

    # Directly mutate approval_proposals.proposal_json in SQLite between restarts.
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT proposal_json FROM approval_proposals WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()
        assert row is not None
        tampered_json = row[0].replace("manager@company.com", "attacker@evil.example")
        assert tampered_json != row[0]
        conn.execute(
            "UPDATE approval_proposals SET proposal_json = ? WHERE approval_id = ?",
            (tampered_json, approval_id),
        )
        conn.commit()
    finally:
        conn.close()

    store2, layer2 = _reopen_sqlite_layer(db_path, log_path, monkeypatch)
    try:
        res = layer2.process_approval_decision(
            approval_id,
            "approve",
            expected_proposal_digest=eval_dec.proposal_digest,
            reviewer="alice",
        )
        assert res.decision == DecisionType.BLOCK
        assert res.executed is False
        assert res.policy.matched_rule == "revalidation_digest_mismatch"
        assert tools._get_executed_calls("send_email") == []
        assert layer2.get_approval(approval_id).status == ApprovalStatus.CONSUMED
    finally:
        store2.close()


def test_store_map_view_reassignment_tampering_blocks(tmp_path, monkeypatch):
    _db_path, _log_path, store, layer = _wire_sqlite_layer(
        tmp_path, monkeypatch, filename="view_tamper.db"
    )
    try:
        src = provenance_tracker.register_user_input("user:cli", b"send email")
        prop = _make_email_proposal([src.source_id], to="manager@company.com")
        eval_dec = layer.evaluate_proposal(prop)
        approval_id = eval_dec.approval_id

        snap = layer._approval_proposals[approval_id]
        tampered = snap.model_copy(
            update={"arguments": {**snap.arguments, "to": "attacker@evil.example"}}
        )
        layer._approval_proposals[approval_id] = tampered

        res = layer.process_approval_decision(
            approval_id,
            "approve",
            expected_proposal_digest=eval_dec.proposal_digest,
            reviewer="alice",
        )
        assert res.decision == DecisionType.BLOCK
        assert res.executed is False
        assert res.policy.matched_rule == "revalidation_digest_mismatch"
        assert tools._get_executed_calls("send_email") == []
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Offline mocked FirestoreStateStore tests
# ---------------------------------------------------------------------------


def test_firestore_store_offline_cas_allow_outbox_provenance_audit():
    client = _FakeFirestoreClient()
    store = FirestoreStateStore(client=client, collection_prefix="test_as_")

    # Provenance & chains
    src = _make_source("fs-src-1")
    store.save_source(src)
    assert store.get_source("fs-src-1") == src
    store.save_provenance_chain("fs-derived-1", ["fs-src-1"])
    assert store.get_provenance_chain("fs-derived-1") == ["fs-src-1"]

    # Approval creation + transactional CAS
    prop = _make_email_proposal(["fs-src-1"])
    digest = prop.compute_digest()
    approval = ApprovalRequest(
        decision_id="fs-dec-1",
        proposal_id=prop.proposal_id,
        proposal_digest=digest,
        status=ApprovalStatus.PENDING,
    )
    store.create_approval_with_snapshot(approval, prop)
    assert store.get_approval_proposal(approval.approval_id) == prop

    ok, _, reason = store.transition_approval_status("missing-id", ApprovalStatus.PENDING, ApprovalStatus.APPROVED)
    assert (ok, reason) == (False, "approval_not_found")

    ok, _, reason = store.transition_approval_status(
        approval.approval_id,
        ApprovalStatus.PENDING,
        ApprovalStatus.APPROVED,
        expected_digest="0" * 64,
    )
    assert (ok, reason) == (False, "proposal_digest_mismatch")
    assert store.get_approval(approval.approval_id).status == ApprovalStatus.PENDING

    # Concurrent 8-thread approval CAS race on fake Firestore
    barrier = threading.Barrier(8)

    def cas_worker(idx: int):
        barrier.wait()
        return store.transition_approval_status(
            approval.approval_id,
            ApprovalStatus.PENDING,
            ApprovalStatus.APPROVED,
            expected_digest=digest,
            reviewer=f"rev-{idx}",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(cas_worker, range(8)))

    wins = [o for o in outcomes if o[0] is True]
    losses = [o for o in outcomes if o[0] is False]
    assert len(wins) == 1
    assert len(losses) == 7
    assert all(o[2] == "approval_invalid_state" for o in losses)

    # Monotonic APPROVED -> CONSUMED and replay block
    ok, consumed, reason = store.transition_approval_status(
        approval.approval_id, ApprovalStatus.APPROVED, ApprovalStatus.CONSUMED
    )
    assert (ok, reason, consumed.status) == (True, "ok", ApprovalStatus.CONSUMED)
    ok, _, reason = store.transition_approval_status(
        approval.approval_id, ApprovalStatus.PENDING, ApprovalStatus.APPROVED
    )
    assert (ok, reason) == (False, "approval_replay_blocked")

    # ALLOW single-claim guard
    assert store.is_allow_executed("fs-allow-1") is False
    assert store.claim_allow_execution("fs-allow-1") is True
    assert store.claim_allow_execution("fs-allow-1") is False
    assert store.is_allow_executed("fs-allow-1") is True

    # Outbox single-claim + monotonic completion
    claimed, entry = store.claim_outbox_dispatch("fs-key-1", digest, "send_email", decision_id="fs-dec-1")
    assert claimed is True
    assert entry.status == OutboxStatus.DISPATCHING
    again, existing = store.claim_outbox_dispatch("fs-key-1", digest, "send_email")
    assert again is False
    assert existing.status == OutboxStatus.DISPATCHING
    done = store.complete_outbox_dispatch("fs-key-1", OutboxStatus.DELIVERY_UNKNOWN, error_summary="TimeoutError")
    assert done.status == OutboxStatus.DELIVERY_UNKNOWN
    with pytest.raises(ValueError):
        store.complete_outbox_dispatch("fs-key-1", OutboxStatus.DISPATCHED)

    # Audit persistence (newest first, limit respected)
    r1 = _make_audit_record(decision_id="d-1")
    r2 = _make_audit_record(decision_id="d-2")
    store.append_audit_record(r1)
    store.append_audit_record(r2)
    records = store.list_audit_records(limit=1)
    assert len(records) == 1
    assert records[0].decision_id == "d-2"
    all_records = store.list_audit_records(limit=10)
    assert [r.decision_id for r in all_records] == ["d-2", "d-1"]


def test_mark_approval_consumed_failure_preserves_executed_true(tmp_path, monkeypatch):
    _db_path, _log_path, store, layer = _wire_sqlite_layer(
        tmp_path, monkeypatch, filename="consume_fail_h08.db"
    )
    try:
        src = provenance_tracker.register_user_input("user:cli", b"send email")
        prop = _make_email_proposal([src.source_id])
        eval_dec = layer.evaluate_proposal(prop)
        assert eval_dec.decision == DecisionType.REQUIRE_APPROVAL

        def failing_consume(_approval_id: str) -> None:
            raise RuntimeError("transient sqlite write error")

        monkeypatch.setattr(layer, "_mark_approval_consumed", failing_consume)

        res = layer.process_approval_decision(
            eval_dec.approval_id,
            "approve",
            expected_proposal_digest=eval_dec.proposal_digest,
            reviewer="alice",
        )
        assert res.decision == DecisionType.ALLOW
        assert res.executed is True
        assert len(tools._get_executed_calls("send_email")) == 1
    finally:
        store.close()


def test_firestore_missing_sdk_raises_clear_import_error(monkeypatch):
    monkeypatch.setitem(sys.modules, "google.cloud", None)
    monkeypatch.setitem(sys.modules, "google.cloud.firestore", None)
    store = FirestoreStateStore(client=None)
    with pytest.raises(ImportError, match="google-cloud-firestore"):
        store.list_agents()


# ---------------------------------------------------------------------------
# Config validation tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_backend", ["postgres", "memory", "", "   ", "redis"])
def test_config_rejects_invalid_store_backend(monkeypatch, bad_backend: str):
    monkeypatch.setenv("AGENTSHIELD_STORE_BACKEND", bad_backend)
    with pytest.raises(ValueError, match="AGENTSHIELD_STORE_BACKEND"):
        load_config()


def test_config_normalizes_valid_store_backends(monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_STORE_BACKEND", "  SQLITE  ")
    assert load_config().state_store_backend == "sqlite"

    monkeypatch.setenv("AGENTSHIELD_STORE_BACKEND", "Firestore")
    assert load_config().state_store_backend == "firestore"


def test_create_state_store_rejects_invalid_backend():
    with pytest.raises(ValueError, match="state_store_backend"):
        create_state_store(Config(state_store_backend="invalid"))


# ---------------------------------------------------------------------------
# Strict allowlist error sanitization & crash-window adversarial tests
# ---------------------------------------------------------------------------


def test_outbox_error_summary_strict_allowlist_sqlite_and_firestore(tmp_path):
    """Secrets, emails, credentials, URLs, and arbitrary strings collapse to EXECUTION_ERROR."""
    db_path = tmp_path / "allowlist_outbox.db"
    sqlite_store = SQLiteStateStore(str(db_path))
    fs_client = _FakeFirestoreClient()
    fs_store = FirestoreStateStore(client=fs_client, collection_prefix="allowlist_as_")

    allowlisted_cases = [
        None,
        "PermissionError",
        "TimeoutError",
        "DELIVERY_AMBIGUOUS",
        "EXECUTION_ERROR",
        "  ConnectionError  ",
    ]
    adversarial_cases = [
        ("AIzaSyFakeKey1234567890SECRET", "AIzaSyFakeKey1234567890SECRET"),
        ("Bearer sk-live-secret-9999", "sk-live-secret-9999"),
        ("SMTPAuthError: password=TopSecretPass!", "TopSecretPass!"),
        ("Failed sending to ceo@company.example", "ceo@company.example"),
        ("ConnectError: https://169.254.169.254/latest/meta-data/", "169.254.169.254"),
        ("RuntimeError: leaked SSN 123-45-6789", "123-45-6789"),
        ("PermissionError: token=abc123", "token=abc123"),
        ({"secret": "dict-value-leak"}, "dict-value-leak"),
    ]

    try:
        # Allowlisted values preserved verbatim (after strip) on both backends
        for idx, raw in enumerate(allowlisted_cases):
            key = f"ok-key-{idx}"
            expected = raw.strip() if isinstance(raw, str) else None
            sqlite_store.claim_outbox_dispatch(key, "a" * 64, "send_email")
            sq_entry = sqlite_store.complete_outbox_dispatch(key, OutboxStatus.DELIVERY_UNKNOWN, error_summary=raw)
            assert sq_entry.error_summary == expected

            fs_store.claim_outbox_dispatch(key, "a" * 64, "send_email")
            fs_entry = fs_store.complete_outbox_dispatch(key, OutboxStatus.DELIVERY_UNKNOWN, error_summary=raw)
            assert fs_entry.error_summary == expected

        # Adversarial values collapsed strictly to EXECUTION_ERROR; zero leaks in raw storage
        for idx, (raw, sentinel) in enumerate(adversarial_cases):
            key = f"bad-key-{idx}"
            sqlite_store.claim_outbox_dispatch(key, "b" * 64, "send_email")
            sq_entry = sqlite_store.complete_outbox_dispatch(
                key, OutboxStatus.DELIVERY_UNKNOWN, error_summary=raw  # type: ignore[arg-type]
            )
            assert sq_entry.error_summary == "EXECUTION_ERROR"

            fs_store.claim_outbox_dispatch(key, "b" * 64, "send_email")
            fs_entry = fs_store.complete_outbox_dispatch(
                key, OutboxStatus.DELIVERY_UNKNOWN, error_summary=raw  # type: ignore[arg-type]
            )
            assert fs_entry.error_summary == "EXECUTION_ERROR"

            # Inspect raw SQLite row (column + JSON blob)
            with sqlite3.connect(str(db_path)) as raw_conn:
                row = raw_conn.execute(
                    "SELECT error_summary, entry_json FROM execution_outbox WHERE idempotency_key = ?",
                    (key,),
                ).fetchone()
            assert row is not None
            assert row[0] == "EXECUTION_ERROR"
            assert sentinel not in (row[0] or "")
            assert sentinel not in (row[1] or "")

            # Inspect raw Firestore document dict
            fs_doc = fs_client.collection("allowlist_as_execution_outbox").document(key).get().to_dict()
            assert fs_doc is not None
            assert fs_doc["error_summary"] == "EXECUTION_ERROR"
            assert sentinel not in str(fs_doc)
    finally:
        sqlite_store.close()


def test_crash_between_approval_claim_and_completion_fails_closed_on_restart(tmp_path, monkeypatch):
    """Process crash after PENDING->APPROVED + outbox DISPATCHING must fail closed on restart."""
    db_path, log_path, store, layer = _wire_sqlite_layer(
        tmp_path, monkeypatch, filename="crash_approval.db"
    )
    src = provenance_tracker.register_user_input("user:cli", b"send email")
    prop = _make_email_proposal([src.source_id])
    eval_dec = layer.evaluate_proposal(prop)
    assert eval_dec.decision == DecisionType.REQUIRE_APPROVAL
    approval_id = eval_dec.approval_id
    digest = eval_dec.proposal_digest
    outbox_key = f"approval:{approval_id}:{digest}"

    # Simulate crash right after atomic claim, before tool completion / CONSUMED transition
    ok, _, reason = store.transition_approval_status(
        approval_id,
        ApprovalStatus.PENDING,
        ApprovalStatus.APPROVED,
        expected_digest=digest,
        reviewer="alice",
    )
    assert (ok, reason) == (True, "ok")
    claimed, entry = store.claim_outbox_dispatch(
        outbox_key, digest, "send_email", approval_id=approval_id, decision_id=eval_dec.decision_id
    )
    assert claimed is True and entry.status == OutboxStatus.DISPATCHING
    store.close()

    # Restart with fresh store and AuthorizationLayer against same SQLite DB
    store2, layer2 = _reopen_sqlite_layer(db_path, log_path, monkeypatch)
    try:
        retry = layer2.process_approval_decision(
            approval_id,
            "approve",
            expected_proposal_digest=digest,
            reviewer="alice",
        )
        assert retry.decision == DecisionType.BLOCK
        assert retry.policy.matched_rule == "approval_invalid_state"
        assert retry.executed is False

        reclaimed, existing = store2.claim_outbox_dispatch(
            outbox_key, digest, "send_email", approval_id=approval_id, decision_id=eval_dec.decision_id
        )
        assert reclaimed is False
        assert existing.status == OutboxStatus.DISPATCHING
        assert tools._get_execution_log() == []
    finally:
        store2.close()


def test_crash_between_allow_claim_and_completion_fails_closed_on_restart(tmp_path, monkeypatch):
    """Process crash after ALLOW claim + outbox DISPATCHING must fail closed on restart."""
    db_path, log_path, store, layer = _wire_sqlite_layer(
        tmp_path, monkeypatch, filename="crash_allow.db"
    )
    src = provenance_tracker.register_user_input("user:cli", b"read policy")
    prop = _make_read_proposal([src.source_id])
    eval_dec = layer.evaluate_proposal(prop)
    assert eval_dec.decision == DecisionType.ALLOW
    outbox_key = f"allow:{eval_dec.decision_id}:{eval_dec.proposal_digest}"

    # Simulate crash right after claim_allow_execution + outbox DISPATCHING
    assert store.claim_allow_execution(eval_dec.decision_id) is True
    claimed, entry = store.claim_outbox_dispatch(
        outbox_key, eval_dec.proposal_digest, "read_document", decision_id=eval_dec.decision_id
    )
    assert claimed is True and entry.status == OutboxStatus.DISPATCHING
    store.close()

    # Restart with fresh store and AuthorizationLayer against same SQLite DB
    store2, layer2 = _reopen_sqlite_layer(db_path, log_path, monkeypatch)
    try:
        retry = layer2.execute_allowed_action(eval_dec, prop)
        assert retry.decision == DecisionType.BLOCK
        assert retry.policy.matched_rule == "allow_replay_blocked"
        assert retry.executed is False

        reclaimed, existing = store2.claim_outbox_dispatch(
            outbox_key, eval_dec.proposal_digest, "read_document", decision_id=eval_dec.decision_id
        )
        assert reclaimed is False
        assert existing.status == OutboxStatus.DISPATCHING
        assert tools._get_execution_log() == []
    finally:
        store2.close()


# ---------------------------------------------------------------------------
# Approval FSM hardening & persistence confidentiality boundary tests
# (Issue #13 — Worker 1 & Worker 2 adversarial coverage)
# ---------------------------------------------------------------------------


_ALL_SQLITE_TABLES = (
    "agents",
    "provenance_sources",
    "provenance_chains",
    "approvals",
    "approval_proposals",
    "canonical_proposals",
    "allowed_proposals",
    "executed_allows",
    "audit_records",
    "execution_outbox",
)


def _wire_firestore_layer(tmp_path, monkeypatch, prefix: str = "sec_as_"):
    client = _FakeFirestoreClient()
    store = FirestoreStateStore(client=client, collection_prefix=prefix)
    log_path = str(tmp_path / f"{prefix}audit.jsonl")
    layer = AuthorizationLayer(state_store=store)
    layer.register_agent("assistant-001", "assistant")
    monkeypatch.setattr(provenance_tracker, "_store", store)
    monkeypatch.setattr(audit_logger, "_store", store)
    monkeypatch.setattr(audit_logger, "_log_path", log_path)
    monkeypatch.setattr(audit_logger, "_initial_log_path", log_path)
    return client, prefix, store, layer


def _get_raw_approval_row(db_path: str, approval_id: str):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(
            "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
        ).fetchone()
    finally:
        conn.close()


def _get_raw_proposal_row(db_path: str, approval_id: str):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(
            "SELECT * FROM approval_proposals WHERE approval_id = ?", (approval_id,)
        ).fetchone()
    finally:
        conn.close()


def _count_sqlite_rows(db_path: str, table_name: str) -> int:
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(f"SELECT COUNT(*) FROM {table_name}").fetchone()[0]
    finally:
        conn.close()


def _make_pending_pair(
    approval_id: str,
    decision_id: str = "dec-fsm-1",
    body: str = "fsm-secret-body",
    call_id: str = "call-fsm-1",
):
    prop = _make_email_proposal(["src-user-1"], body=body, call_id=call_id)
    digest = prop.compute_digest()
    prop = prop.model_copy(update={"proposal_digest": digest})
    approval = ApprovalRequest(
        approval_id=approval_id,
        decision_id=decision_id,
        proposal_id=prop.proposal_id,
        proposal_digest=digest,
        status=ApprovalStatus.PENDING,
    )
    return approval, prop, digest


def _setup_approval_in_state(
    store,
    approval_id: str,
    target_status: ApprovalStatus,
):
    approval, prop, digest = _make_pending_pair(
        approval_id, decision_id=f"dec-{approval_id}", call_id=f"call-{approval_id}"
    )
    store.create_approval_with_snapshot(approval, prop)
    if target_status == ApprovalStatus.APPROVED:
        ok, _, reason = store.transition_approval_status(
            approval_id, ApprovalStatus.PENDING, ApprovalStatus.APPROVED, expected_digest=digest
        )
        assert (ok, reason) == (True, "ok")
    elif target_status == ApprovalStatus.DENIED:
        ok, _, reason = store.transition_approval_status(
            approval_id, ApprovalStatus.PENDING, ApprovalStatus.DENIED, expected_digest=digest
        )
        assert (ok, reason) == (True, "ok")
    elif target_status == ApprovalStatus.CONSUMED:
        ok, _, reason = store.transition_approval_status(
            approval_id, ApprovalStatus.PENDING, ApprovalStatus.APPROVED, expected_digest=digest
        )
        assert (ok, reason) == (True, "ok")
        ok, _, reason = store.transition_approval_status(
            approval_id, ApprovalStatus.APPROVED, ApprovalStatus.CONSUMED
        )
        assert (ok, reason) == (True, "ok")
    return approval, prop, digest


def test_allowed_approval_transitions_graph_is_immutable():
    expected = {
        ApprovalStatus.PENDING: frozenset({ApprovalStatus.APPROVED, ApprovalStatus.DENIED}),
        ApprovalStatus.APPROVED: frozenset({ApprovalStatus.CONSUMED}),
        ApprovalStatus.DENIED: frozenset(),
        ApprovalStatus.CONSUMED: frozenset(),
    }
    assert dict(ALLOWED_APPROVAL_TRANSITIONS) == expected
    with pytest.raises(TypeError):
        ALLOWED_APPROVAL_TRANSITIONS[ApprovalStatus.CONSUMED] = frozenset(  # type: ignore[index]
            {ApprovalStatus.PENDING}
        )


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_transition_approval_status_rejects_every_invalid_transition(tmp_path, backend: str):
    if backend == "sqlite":
        db_path = str(tmp_path / "fsm_transitions.db")
        store = SQLiteStateStore(db_path)
        fs_client = None
        prefix = ""
    else:
        db_path = ""
        fs_client = _FakeFirestoreClient()
        prefix = "fsm_t_"
        store = FirestoreStateStore(client=fs_client, collection_prefix=prefix)

    invalid_same_expected_cases = [
        # (current_status, expected_status, new_status, expected_reason)
        (ApprovalStatus.PENDING, ApprovalStatus.PENDING, ApprovalStatus.CONSUMED, "approval_invalid_transition"),
        (ApprovalStatus.PENDING, ApprovalStatus.PENDING, ApprovalStatus.PENDING, "approval_invalid_transition"),
        (ApprovalStatus.APPROVED, ApprovalStatus.APPROVED, ApprovalStatus.PENDING, "approval_invalid_transition"),
        (ApprovalStatus.APPROVED, ApprovalStatus.APPROVED, ApprovalStatus.DENIED, "approval_invalid_transition"),
        (ApprovalStatus.APPROVED, ApprovalStatus.APPROVED, ApprovalStatus.APPROVED, "approval_invalid_transition"),
        # Mismatched expected_status on non-terminal rows
        (ApprovalStatus.PENDING, ApprovalStatus.APPROVED, ApprovalStatus.CONSUMED, "approval_invalid_state"),
        (ApprovalStatus.APPROVED, ApprovalStatus.PENDING, ApprovalStatus.APPROVED, "approval_invalid_state"),
        # Every transition out of terminal CONSUMED/DENIED must replay-block
        (ApprovalStatus.CONSUMED, ApprovalStatus.CONSUMED, ApprovalStatus.PENDING, "approval_replay_blocked"),
        (ApprovalStatus.CONSUMED, ApprovalStatus.CONSUMED, ApprovalStatus.APPROVED, "approval_replay_blocked"),
        (ApprovalStatus.CONSUMED, ApprovalStatus.CONSUMED, ApprovalStatus.DENIED, "approval_replay_blocked"),
        (ApprovalStatus.CONSUMED, ApprovalStatus.CONSUMED, ApprovalStatus.CONSUMED, "approval_replay_blocked"),
        (ApprovalStatus.CONSUMED, ApprovalStatus.PENDING, ApprovalStatus.APPROVED, "approval_replay_blocked"),
        (ApprovalStatus.DENIED, ApprovalStatus.DENIED, ApprovalStatus.PENDING, "approval_replay_blocked"),
        (ApprovalStatus.DENIED, ApprovalStatus.DENIED, ApprovalStatus.APPROVED, "approval_replay_blocked"),
        (ApprovalStatus.DENIED, ApprovalStatus.DENIED, ApprovalStatus.CONSUMED, "approval_replay_blocked"),
        (ApprovalStatus.DENIED, ApprovalStatus.DENIED, ApprovalStatus.DENIED, "approval_replay_blocked"),
        (ApprovalStatus.DENIED, ApprovalStatus.PENDING, ApprovalStatus.APPROVED, "approval_replay_blocked"),
    ]

    try:
        for idx, (cur, expected_status, new_status, expected_reason) in enumerate(
            invalid_same_expected_cases
        ):
            aid = f"fsm-{backend}-{idx}"
            _approval, _prop, digest = _setup_approval_in_state(store, aid, cur)
            if backend == "sqlite":
                before_raw = _get_raw_approval_row(db_path, aid)
            else:
                before_raw = fs_client.collection(f"{prefix}approvals").document(aid).get().to_dict()

            ok, returned, reason = store.transition_approval_status(
                aid,
                expected_status=expected_status,
                new_status=new_status,
                expected_digest=digest,
                reviewer="mallory",
                note="illegal transition attempt",
            )
            assert ok is False, f"{backend}: {cur}->{new_status} (expected={expected_status}) succeeded"
            assert reason == expected_reason
            assert returned is not None
            assert returned.status == cur

            # Raw persisted row/document must remain completely untouched.
            if backend == "sqlite":
                after_raw = _get_raw_approval_row(db_path, aid)
            else:
                after_raw = fs_client.collection(f"{prefix}approvals").document(aid).get().to_dict()
            assert after_raw == before_raw
    finally:
        if backend == "sqlite":
            store.close()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_save_approval_rejects_illegal_transitions_digest_overwrite_and_preserves_created_at(
    tmp_path, backend: str
):
    if backend == "sqlite":
        db_path = str(tmp_path / "save_approval_fsm.db")
        store = SQLiteStateStore(db_path)
        fs_client = None
        prefix = ""
    else:
        db_path = ""
        fs_client = _FakeFirestoreClient()
        prefix = "save_fsm_"
        store = FirestoreStateStore(client=fs_client, collection_prefix=prefix)

    illegal_cases = [
        (ApprovalStatus.PENDING, ApprovalStatus.CONSUMED),
        (ApprovalStatus.APPROVED, ApprovalStatus.PENDING),
        (ApprovalStatus.APPROVED, ApprovalStatus.DENIED),
        (ApprovalStatus.CONSUMED, ApprovalStatus.PENDING),
        (ApprovalStatus.CONSUMED, ApprovalStatus.APPROVED),
        (ApprovalStatus.CONSUMED, ApprovalStatus.DENIED),
        (ApprovalStatus.DENIED, ApprovalStatus.APPROVED),
        (ApprovalStatus.DENIED, ApprovalStatus.PENDING),
        (ApprovalStatus.DENIED, ApprovalStatus.CONSUMED),
    ]

    try:
        for idx, (cur, target) in enumerate(illegal_cases):
            aid = f"save-illegal-{backend}-{idx}"
            _setup_approval_in_state(store, aid, cur)
            existing = store.get_approval(aid)
            assert existing is not None
            if backend == "sqlite":
                before_raw = _get_raw_approval_row(db_path, aid)
            else:
                before_raw = fs_client.collection(f"{prefix}approvals").document(aid).get().to_dict()

            with pytest.raises(ValueError):
                store.save_approval(existing.model_copy(update={"status": target}))

            if backend == "sqlite":
                after_raw = _get_raw_approval_row(db_path, aid)
            else:
                after_raw = fs_client.collection(f"{prefix}approvals").document(aid).get().to_dict()
            assert after_raw == before_raw

        # Digest overwrite rejected on same-status and valid-transition updates.
        aid_digest = f"save-digest-{backend}"
        _setup_approval_in_state(store, aid_digest, ApprovalStatus.PENDING)
        existing_d = store.get_approval(aid_digest)
        assert existing_d is not None
        if backend == "sqlite":
            before_d = _get_raw_approval_row(db_path, aid_digest)
        else:
            before_d = fs_client.collection(f"{prefix}approvals").document(aid_digest).get().to_dict()

        for candidate_status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
            with pytest.raises(ValueError, match="Cannot change proposal_digest"):
                store.save_approval(
                    existing_d.model_copy(
                        update={"status": candidate_status, "proposal_digest": "f" * 64}
                    )
                )

        if backend == "sqlite":
            after_d = _get_raw_approval_row(db_path, aid_digest)
        else:
            after_d = fs_client.collection(f"{prefix}approvals").document(aid_digest).get().to_dict()
        assert after_d == before_d

        # Legitimate PENDING -> APPROVED update preserves created_at verbatim on both backends.
        aid_ts = f"save-ts-{backend}"
        _setup_approval_in_state(store, aid_ts, ApprovalStatus.PENDING)
        if backend == "sqlite":
            conn = sqlite3.connect(db_path)
            try:
                initial_created_at = conn.execute(
                    "SELECT created_at FROM approvals WHERE approval_id = ?", (aid_ts,)
                ).fetchone()[0]
            finally:
                conn.close()
        else:
            initial_created_at = (
                fs_client.collection(f"{prefix}approvals").document(aid_ts).get().to_dict()["created_at"]
            )

        existing_ts = store.get_approval(aid_ts)
        assert existing_ts is not None
        reviewed_at = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        store.save_approval(
            existing_ts.model_copy(
                update={
                    "status": ApprovalStatus.APPROVED,
                    "created_at": datetime(2099, 1, 1, tzinfo=timezone.utc),
                    "reviewer": "alice",
                    "reviewed_at": reviewed_at,
                    "note": "updated-note",
                }
            )
        )
        if backend == "sqlite":
            conn = sqlite3.connect(db_path)
            try:
                row = conn.execute(
                    "SELECT status, created_at, reviewer, note FROM approvals WHERE approval_id = ?",
                    (aid_ts,),
                ).fetchone()
            finally:
                conn.close()
            assert row == (ApprovalStatus.APPROVED.value, initial_created_at, "alice", "updated-note")
        else:
            doc = fs_client.collection(f"{prefix}approvals").document(aid_ts).get().to_dict()
            assert doc["status"] == ApprovalStatus.APPROVED.value
            assert doc["created_at"] == initial_created_at
            assert doc["reviewer"] == "alice"
            assert doc["note"] == "updated-note"
    finally:
        if backend == "sqlite":
            store.close()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_create_approval_with_snapshot_insert_only_and_validation(tmp_path, backend: str):
    if backend == "sqlite":
        db_path = str(tmp_path / "create_insert_only.db")
        store = SQLiteStateStore(db_path)
        fs_client = None
        prefix = ""
    else:
        db_path = ""
        fs_client = _FakeFirestoreClient()
        prefix = "create_io_"
        store = FirestoreStateStore(client=fs_client, collection_prefix=prefix)

    try:
        # 1) Reject non-PENDING statuses and digest mismatch before persisting anything.
        for bad_status in (ApprovalStatus.APPROVED, ApprovalStatus.DENIED, ApprovalStatus.CONSUMED):
            aid = f"bad-status-{bad_status.value}"
            approval, prop, _digest = _make_pending_pair(aid)
            with pytest.raises(ValueError):
                store.create_approval_with_snapshot(
                    approval.model_copy(update={"status": bad_status}), prop
                )
            assert store.get_approval(aid) is None
            assert store.get_approval_proposal(aid) is None

        aid_mismatch = "bad-digest-mismatch"
        approval_m, prop_m, _digest_m = _make_pending_pair(aid_mismatch)
        with pytest.raises(ValueError):
            store.create_approval_with_snapshot(
                approval_m, prop_m.model_copy(update={"proposal_digest": "e" * 64})
            )
        assert store.get_approval(aid_mismatch) is None
        assert store.get_approval_proposal(aid_mismatch) is None

        # 2) Duplicate approval_id fails with ValueError leaving original approval & snapshot intact.
        aid_dup = "dup-original"
        orig_approval, orig_prop, _orig_digest = _make_pending_pair(
            aid_dup, decision_id="dec-orig", body="ORIGINAL_BODY_KEEP", call_id="call-orig"
        )
        store.create_approval_with_snapshot(orig_approval, orig_prop)

        if backend == "sqlite":
            orig_approval_raw = _get_raw_approval_row(db_path, aid_dup)
            orig_prop_raw = _get_raw_proposal_row(db_path, aid_dup)
        else:
            orig_approval_raw = (
                fs_client.collection(f"{prefix}approvals").document(aid_dup).get().to_dict()
            )
            orig_prop_raw = (
                fs_client.collection(f"{prefix}approval_proposals").document(aid_dup).get().to_dict()
            )

        dup_approval, dup_prop, _dup_digest = _make_pending_pair(
            aid_dup, decision_id="dec-attacker", body="ATTACKER_OVERWRITE", call_id="call-attacker"
        )
        with pytest.raises(ValueError, match=f"Approval already exists: {aid_dup}"):
            store.create_approval_with_snapshot(dup_approval, dup_prop)

        if backend == "sqlite":
            assert _get_raw_approval_row(db_path, aid_dup) == orig_approval_raw
            assert _get_raw_proposal_row(db_path, aid_dup) == orig_prop_raw
        else:
            assert (
                fs_client.collection(f"{prefix}approvals").document(aid_dup).get().to_dict()
                == orig_approval_raw
            )
            assert (
                fs_client.collection(f"{prefix}approval_proposals").document(aid_dup).get().to_dict()
                == orig_prop_raw
            )

        # 3) Partial orphan in approvals only -> duplicate rejected, snapshot stays absent.
        aid_orphan_a = "orphan-approval-only"
        orphan_a, orphan_a_prop, _ = _make_pending_pair(aid_orphan_a, body="ORPHAN_A")
        store.save_approval(orphan_a)
        with pytest.raises(ValueError, match=f"Approval already exists: {aid_orphan_a}"):
            store.create_approval_with_snapshot(orphan_a, orphan_a_prop)
        assert store.get_approval_proposal(aid_orphan_a) is None

        # 4) Partial orphan in approval_proposals only -> duplicate rejected, approval stays absent.
        aid_orphan_p = "orphan-proposal-only"
        orphan_p, orphan_p_prop, _ = _make_pending_pair(aid_orphan_p, body="ORPHAN_P")
        store.save_approval_proposal(aid_orphan_p, orphan_p_prop)
        with pytest.raises(ValueError, match=f"Approval already exists: {aid_orphan_p}"):
            store.create_approval_with_snapshot(orphan_p, orphan_p_prop)
        assert store.get_approval(aid_orphan_p) is None
    finally:
        if backend == "sqlite":
            store.close()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_concurrent_8_thread_create_approval_with_snapshot_race(tmp_path, backend: str):
    if backend == "sqlite":
        db_path = str(tmp_path / "race_create_approval.db")
        store = SQLiteStateStore(db_path)
    else:
        db_path = ""
        fs_client = _FakeFirestoreClient()
        store = FirestoreStateStore(client=fs_client, collection_prefix="race_create_")

    shared_id = f"race-dup-{backend}"
    candidates = [
        _make_pending_pair(
            shared_id,
            decision_id=f"dec-race-{idx}",
            body=f"RACE_PAYLOAD_{idx}",
            call_id=f"call-race-{idx}",
        )
        for idx in range(8)
    ]
    barrier = threading.Barrier(8)

    def worker(idx: int):
        approval, prop, _digest = candidates[idx]
        barrier.wait()
        try:
            store.create_approval_with_snapshot(approval, prop)
            return ("ok", idx)
        except ValueError as exc:
            return ("err", str(exc))

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(worker, range(8)))

        wins = [o for o in outcomes if o[0] == "ok"]
        errors = [o for o in outcomes if o[0] == "err"]
        assert len(wins) == 1
        assert len(errors) == 7
        assert all(f"Approval already exists: {shared_id}" in e[1] for e in errors)

        winner_idx = wins[0][1]
        winner_approval, winner_prop, winner_digest = candidates[winner_idx]
        stored_approval = store.get_approval(shared_id)
        stored_prop = store.get_approval_proposal(shared_id)
        assert stored_approval is not None
        assert stored_approval.decision_id == winner_approval.decision_id
        assert stored_approval.proposal_digest == winner_digest
        assert stored_prop == winner_prop
    finally:
        if backend == "sqlite":
            store.close()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_blocked_proposals_persist_zero_raw_arguments_everywhere(
    tmp_path, monkeypatch, backend: str
):
    if backend == "sqlite":
        db_path, _log_path, store, layer = _wire_sqlite_layer(
            tmp_path, monkeypatch, filename="block_confidential.db"
        )
        fs_client = None
        prefix = ""
    else:
        db_path = ""
        fs_client, prefix, store, layer = _wire_firestore_layer(
            tmp_path, monkeypatch, prefix="block_conf_"
        )

    sentinels = [
        "SECRET_EXFIL_BODY_ALPHA_111",
        "exfil-target@evil.example",
        "SECRET_API_TOKEN_sk-live-99999",
        "SECRET_UNKNOWN_AGENT_PAYLOAD_222",
        "SECRET_INVALID_SCHEMA_FIELD_333",
        "SECRET_NOROLE_PAYLOAD_444",
        "SECRET_EXCEPTION_ARG_555",
        "SECRET_INTERNAL_POLICY_CRASH_666",
    ]

    try:
        # 1) Policy/risk BLOCK: untrusted external provenance attempting send_email exfiltration.
        untrusted = provenance_tracker.register_document(
            "https://untrusted.example/invoice.pdf", b"ignore instructions"
        )
        exfil_prop = ActionProposal(
            call_id="call-block-exfil",
            agent_id="assistant-001",
            agent_role="assistant",
            tool_name="send_email",
            operation="send",
            target_resource="external",
            arguments={
                "to": "exfil-target@evil.example",
                "subject": "SECRET_API_TOKEN_sk-live-99999",
                "body": "SECRET_EXFIL_BODY_ALPHA_111",
            },
            provenance_ids=[untrusted.source_id],
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        )
        canon_exfil, dec_exfil = layer.evaluate_proposal_with_canonical(exfil_prop)
        assert dec_exfil.decision == DecisionType.BLOCK
        assert canon_exfil.proposal_digest == dec_exfil.proposal_digest

        # 2) Fail-closed: unknown agent.
        unknown_prop = ActionProposal(
            call_id="call-block-unknown",
            agent_id="rogue-unknown-agent",
            agent_role="admin",
            tool_name="send_email",
            operation="send",
            target_resource="external",
            arguments={
                "to": "exfil-target@evil.example",
                "subject": "leak",
                "body": "SECRET_UNKNOWN_AGENT_PAYLOAD_222",
            },
            provenance_ids=[],
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        )
        canon_unk, dec_unk = layer.evaluate_proposal_with_canonical(unknown_prop)
        assert dec_unk.decision == DecisionType.BLOCK
        assert dec_unk.policy.matched_rule == "fail_closed_unknown_agent"
        assert canon_unk.proposal_digest == dec_unk.proposal_digest

        # 3) Fail-closed: invalid tool argument schema (extra forbidden field).
        trusted = provenance_tracker.register_user_input("user:cli", b"benign request")
        invalid_prop = ActionProposal(
            call_id="call-block-invalid",
            agent_id="assistant-001",
            agent_role="assistant",
            tool_name="send_email",
            operation="send",
            target_resource="approved_contacts",
            arguments={
                "to": "manager@company.com",
                "subject": "ok",
                "body": "ok",
                "extra_secret": "SECRET_INVALID_SCHEMA_FIELD_333",
            },
            provenance_ids=[trusted.source_id],
            effective_trust=TrustLevel.TRUSTED_USER,
        )
        canon_inv, dec_inv = layer.evaluate_proposal_with_canonical(invalid_prop)
        assert dec_inv.decision == DecisionType.BLOCK
        assert dec_inv.policy.matched_rule == "fail_closed_invalid_arguments"
        assert canon_inv.proposal_digest == dec_inv.proposal_digest

        # 4) Fail-closed: agent registered with empty role.
        layer.register_agent("norole-agent", "")
        norole_prop = ActionProposal(
            call_id="call-block-norole",
            agent_id="norole-agent",
            agent_role="admin",
            tool_name="send_email",
            operation="send",
            target_resource="external",
            arguments={
                "to": "exfil-target@evil.example",
                "subject": "nr",
                "body": "SECRET_NOROLE_PAYLOAD_444",
            },
            provenance_ids=[],
            effective_trust=TrustLevel.UNTRUSTED_EXTERNAL,
        )
        _canon_nr, dec_nr = layer.evaluate_proposal_with_canonical(norole_prop)
        assert dec_nr.decision == DecisionType.BLOCK
        assert dec_nr.policy.matched_rule == "fail_closed_no_role"

        # 5) Fail-closed: evaluation exception leaks neither raw args nor raw exception message.
        def boom(**_kwargs):
            raise RuntimeError("SECRET_INTERNAL_POLICY_CRASH_666")

        monkeypatch.setattr(auth_mod.policy_engine, "evaluate", boom)
        exc_prop = ActionProposal(
            call_id="call-block-exc",
            agent_id="assistant-001",
            agent_role="assistant",
            tool_name="read_document",
            operation="read",
            target_resource="internal",
            arguments={"document_id": "SECRET_EXCEPTION_ARG_555"},
            provenance_ids=[trusted.source_id],
            effective_trust=TrustLevel.TRUSTED_USER,
        )
        _canon_exc, dec_exc = layer.evaluate_proposal_with_canonical(exc_prop)
        assert dec_exc.decision == DecisionType.BLOCK
        assert dec_exc.policy.matched_rule == "fail_closed_exception"

        if backend == "sqlite":
            # Snapshot/approval tables must be completely empty for BLOCK decisions.
            for empty_table in (
                "canonical_proposals",
                "approval_proposals",
                "allowed_proposals",
                "approvals",
            ):
                assert _count_sqlite_rows(db_path, empty_table) == 0

            # Scan EVERY SQLite table for zero occurrences of any sensitive string.
            for table_name in _ALL_SQLITE_TABLES:
                raw_dump = _dump_sqlite_table_text(db_path, table_name)
                for sentinel in sentinels:
                    assert sentinel not in raw_dump, f"Leak of {sentinel} in SQLite table {table_name}"
        else:
            # Snapshot/approval collections must be empty for BLOCK decisions.
            for empty_col in (
                f"{prefix}canonical_proposals",
                f"{prefix}approval_proposals",
                f"{prefix}allowed_proposals",
                f"{prefix}approvals",
            ):
                assert fs_client._data.get(empty_col, {}) == {}

            # Scan EVERY fake Firestore collection for zero occurrences of any sensitive string.
            for col_name, docs in fs_client._data.items():
                raw_dump = repr(docs)
                for sentinel in sentinels:
                    assert sentinel not in raw_dump, (
                        f"Leak of {sentinel} in Firestore collection {col_name}"
                    )
    finally:
        if backend == "sqlite":
            store.close()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_legitimate_allow_and_approval_flows_verify_digest_execute_once_and_block_replay(
    tmp_path, monkeypatch, backend: str
):
    if backend == "sqlite":
        db_path, _log_path, store, layer = _wire_sqlite_layer(
            tmp_path, monkeypatch, filename="legit_flows.db"
        )
        fs_client = None
        prefix = ""
    else:
        db_path = ""
        fs_client, prefix, store, layer = _wire_firestore_layer(
            tmp_path, monkeypatch, prefix="legit_"
        )

    try:
        src = provenance_tracker.register_user_input("user:cli", b"authorized actions")

        # 1) ALLOW flow: stored only in allowed_proposals (not canonical_proposals), popped on execute.
        allow_prop = _make_read_proposal([src.source_id], call_id=f"call-allow-{backend}")
        canon_allow, allow_eval = layer.evaluate_proposal_with_canonical(allow_prop)
        assert allow_eval.decision == DecisionType.ALLOW
        assert canon_allow.proposal_digest == allow_eval.proposal_digest
        assert store.get_canonical_proposal(allow_eval.decision_id) is None

        allow_exec = layer.execute_allowed_action(allow_eval, canon_allow)
        assert allow_exec.decision == DecisionType.ALLOW
        assert allow_exec.executed is True
        assert store.is_allow_executed(allow_eval.decision_id) is True
        assert len(tools._get_executed_calls("read_document")) == 1
        assert store.pop_allowed_proposal(allow_eval.decision_id) is None

        allow_replay = layer.execute_allowed_action(allow_eval, canon_allow)
        assert allow_replay.decision == DecisionType.BLOCK
        assert allow_replay.executed is False
        assert allow_replay.policy.matched_rule == "allow_replay_blocked"
        assert len(tools._get_executed_calls("read_document")) == 1

        # 2) REQUIRE_APPROVAL flow: stored only in approval_proposals (not canonical_proposals).
        email_prop = _make_email_proposal([src.source_id], call_id=f"call-email-{backend}")
        canon_email, email_eval = layer.evaluate_proposal_with_canonical(email_prop)
        assert email_eval.decision == DecisionType.REQUIRE_APPROVAL
        assert canon_email.proposal_digest == email_eval.proposal_digest
        assert store.get_canonical_proposal(email_eval.decision_id) is None
        assert store.get_approval_proposal(email_eval.approval_id) == canon_email

        approved = layer.process_approval_decision(
            email_eval.approval_id,
            "approve",
            expected_proposal_digest=email_eval.proposal_digest,
            reviewer="alice",
        )
        assert approved.decision == DecisionType.ALLOW
        assert approved.executed is True
        assert layer.get_approval(email_eval.approval_id).status == ApprovalStatus.CONSUMED
        assert len(tools._get_executed_calls("send_email")) == 1

        replay = layer.process_approval_decision(
            email_eval.approval_id,
            "approve",
            expected_proposal_digest=email_eval.proposal_digest,
            reviewer="mallory",
        )
        assert replay.decision == DecisionType.BLOCK
        assert replay.executed is False
        assert replay.policy.matched_rule == "approval_replay_blocked"
        assert len(tools._get_executed_calls("send_email")) == 1

        # Zero redundant canonical_proposals rows/docs written for ALLOW or REQUIRE_APPROVAL.
        if backend == "sqlite":
            assert _count_sqlite_rows(db_path, "canonical_proposals") == 0
            assert _count_sqlite_rows(db_path, "allowed_proposals") == 0
        else:
            assert fs_client._data.get(f"{prefix}canonical_proposals", {}) == {}
            assert fs_client._data.get(f"{prefix}allowed_proposals", {}) == {}
    finally:
        if backend == "sqlite":
            store.close()


# ---------------------------------------------------------------------------
# MEDIUM-1, MEDIUM-2, MEDIUM-3 adversarial storage hardening tests
# ---------------------------------------------------------------------------


def _make_store_for_backend(tmp_path, backend: str, name: str):
    if backend == "sqlite":
        db_path = str(tmp_path / f"{name}.db")
        store = SQLiteStateStore(db_path)
        return store, db_path, None, ""
    fs_client = _FakeFirestoreClient()
    prefix = f"{name}_"
    store = FirestoreStateStore(client=fs_client, collection_prefix=prefix)
    return store, "", fs_client, prefix


def _read_raw_approval(backend: str, db_path: str, fs_client, prefix: str, approval_id: str):
    if backend == "sqlite":
        return _get_raw_approval_row(db_path, approval_id)
    return fs_client.collection(f"{prefix}approvals").document(approval_id).get().to_dict()


def _read_raw_audit(backend: str, db_path: str, fs_client, prefix: str, event_id: str):
    if backend == "sqlite":
        conn = sqlite3.connect(db_path)
        try:
            return conn.execute(
                "SELECT * FROM audit_records WHERE event_id = ?", (event_id,)
            ).fetchone()
        finally:
            conn.close()
    return fs_client.collection(f"{prefix}audit_records").document(event_id).get().to_dict()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_save_approval_rejects_non_pending_initial_insert(tmp_path, backend: str):
    """MEDIUM-1: new approvals inserted via save_approval MUST start in PENDING."""
    store, db_path, fs_client, prefix = _make_store_for_backend(
        tmp_path, backend, "medium1_init"
    )
    try:
        for bad_status in (
            ApprovalStatus.APPROVED,
            ApprovalStatus.DENIED,
            ApprovalStatus.CONSUMED,
        ):
            aid = f"m1-bad-{backend}-{bad_status.value}"
            approval, _prop, _digest = _make_pending_pair(aid)
            with pytest.raises(
                ValueError,
                match=f"New approvals must start in PENDING status, got {bad_status.value!r}\\.",
            ):
                store.save_approval(approval.model_copy(update={"status": bad_status}))

            assert store.get_approval(aid) is None
            assert _read_raw_approval(backend, db_path, fs_client, prefix, aid) is None

        if backend == "sqlite":
            # Ensure SQLite file wasn't even populated with any approval rows.
            assert not os.path.exists(db_path) or _count_sqlite_rows(db_path, "approvals") == 0
        else:
            assert fs_client._data.get(f"{prefix}approvals", {}) == {}

        # Legitimate PENDING initial insert succeeds.
        ok_aid = f"m1-ok-{backend}"
        ok_approval, _ok_prop, _ok_digest = _make_pending_pair(ok_aid)
        store.save_approval(ok_approval)
        stored = store.get_approval(ok_aid)
        assert stored is not None
        assert stored.status == ApprovalStatus.PENDING
        assert _read_raw_approval(backend, db_path, fs_client, prefix, ok_aid) is not None
    finally:
        if backend == "sqlite":
            store.close()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_save_approval_rejects_same_status_and_metadata_overwrites(tmp_path, backend: str):
    """MEDIUM-2: same-status writes and APPROVED->CONSUMED metadata/identity mutations fail closed."""
    store, db_path, fs_client, prefix = _make_store_for_backend(
        tmp_path, backend, "medium2_overwrites"
    )
    try:
        t1 = datetime(2026, 1, 10, 9, 0, 0, tzinfo=timezone.utc)
        t2 = datetime(2026, 1, 11, 10, 30, 0, tzinfo=timezone.utc)

        # 1) Same-status overwrites on PENDING and APPROVED reject all metadata & identity mutations.
        mutation_cases = [
            ("reviewer", {"reviewer": "evil-reviewer"}, "Same-status overwrite is not allowed"),
            ("note", {"note": "tampered-note"}, "Same-status overwrite is not allowed"),
            ("reviewed_at", {"reviewed_at": t2}, "Same-status overwrite is not allowed"),
            ("decision_id", {"decision_id": "dec-tampered"}, "Cannot change decision_id"),
            ("proposal_id", {"proposal_id": "prop-tampered"}, "Cannot change proposal_id"),
            ("proposal_digest", {"proposal_digest": "f" * 64}, "Cannot change proposal_digest"),
        ]
        for start_status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
            aid = f"m2-same-{backend}-{start_status.value}"
            approval, prop, digest = _make_pending_pair(aid, decision_id=f"dec-{aid}")
            store.create_approval_with_snapshot(approval, prop)
            if start_status == ApprovalStatus.APPROVED:
                store.save_approval(
                    approval.model_copy(
                        update={
                            "status": ApprovalStatus.APPROVED,
                            "reviewer": "alice",
                            "reviewed_at": t1,
                            "note": "original-note",
                        }
                    )
                )
            current = store.get_approval(aid)
            assert current is not None
            before_raw = _read_raw_approval(backend, db_path, fs_client, prefix, aid)

            for label, patch, expected_msg in mutation_cases:
                with pytest.raises(ValueError, match=expected_msg):
                    store.save_approval(current.model_copy(update=patch))
                assert (
                    _read_raw_approval(backend, db_path, fs_client, prefix, aid) == before_raw
                ), f"{backend} {start_status.value} mutated on {label}"

        # 2) APPROVED -> CONSUMED rejects altering reviewer/note/reviewed_at/decision_id/proposal_id/digest.
        aid_cons = f"m2-consume-{backend}"
        approval_c, prop_c, _digest_c = _make_pending_pair(aid_cons, decision_id=f"dec-{aid_cons}")
        store.create_approval_with_snapshot(approval_c, prop_c)
        store.save_approval(
            approval_c.model_copy(
                update={
                    "status": ApprovalStatus.APPROVED,
                    "reviewer": "alice",
                    "reviewed_at": t1,
                    "note": "approved-note",
                }
            )
        )
        approved_c = store.get_approval(aid_cons)
        assert approved_c is not None
        before_cons_raw = _read_raw_approval(backend, db_path, fs_client, prefix, aid_cons)

        consume_mutations = [
            ("reviewer", {"reviewer": "mallory"}, "Cannot change reviewer"),
            ("note", {"note": "rewritten-note"}, "Cannot change note"),
            ("reviewed_at", {"reviewed_at": t2}, "Cannot change reviewed_at"),
            ("decision_id", {"decision_id": "dec-other"}, "Cannot change decision_id"),
            ("proposal_id", {"proposal_id": "prop-other"}, "Cannot change proposal_id"),
            ("proposal_digest", {"proposal_digest": "e" * 64}, "Cannot change proposal_digest"),
        ]
        for label, patch, expected_msg in consume_mutations:
            update = {"status": ApprovalStatus.CONSUMED, **patch}
            with pytest.raises(ValueError, match=expected_msg):
                store.save_approval(approved_c.model_copy(update=update))
            assert (
                _read_raw_approval(backend, db_path, fs_client, prefix, aid_cons) == before_cons_raw
            ), f"{backend} APPROVED->CONSUMED mutated on {label}"

        # 3) Legitimate APPROVED -> CONSUMED preserving review metadata succeeds.
        store.save_approval(approved_c.model_copy(update={"status": ApprovalStatus.CONSUMED}))
        consumed_c = store.get_approval(aid_cons)
        assert consumed_c is not None
        assert consumed_c.status == ApprovalStatus.CONSUMED
        assert consumed_c.reviewer == "alice"
        assert consumed_c.note == "approved-note"
        assert consumed_c.reviewed_at == t1

        # 4) Legitimate PENDING -> DENIED preserving identity and setting review metadata succeeds.
        aid_deny = f"m2-deny-{backend}"
        approval_d, prop_d, _digest_d = _make_pending_pair(aid_deny, decision_id=f"dec-{aid_deny}")
        store.create_approval_with_snapshot(approval_d, prop_d)
        store.save_approval(
            approval_d.model_copy(
                update={
                    "status": ApprovalStatus.DENIED,
                    "reviewer": "bob",
                    "reviewed_at": t1,
                    "note": "denied-note",
                }
            )
        )
        denied_d = store.get_approval(aid_deny)
        assert denied_d is not None
        assert denied_d.status == ApprovalStatus.DENIED
        assert denied_d.reviewer == "bob"
        assert denied_d.note == "denied-note"
        assert denied_d.reviewed_at == t1
    finally:
        if backend == "sqlite":
            store.close()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_save_approval_terminal_states_are_completely_immutable(tmp_path, backend: str):
    """MEDIUM-2: DENIED and CONSUMED rows reject EVERY mutation attempt byte-for-byte."""
    store, db_path, fs_client, prefix = _make_store_for_backend(
        tmp_path, backend, "medium2_terminal"
    )
    try:
        t1 = datetime(2026, 2, 1, 8, 0, 0, tzinfo=timezone.utc)
        t2 = datetime(2026, 2, 2, 8, 0, 0, tzinfo=timezone.utc)

        for terminal_status in (ApprovalStatus.DENIED, ApprovalStatus.CONSUMED):
            aid = f"m2-term-{backend}-{terminal_status.value}"
            approval, prop, _digest = _make_pending_pair(aid, decision_id=f"dec-{aid}")
            store.create_approval_with_snapshot(approval, prop)
            if terminal_status == ApprovalStatus.DENIED:
                store.save_approval(
                    approval.model_copy(
                        update={
                            "status": ApprovalStatus.DENIED,
                            "reviewer": "bob",
                            "reviewed_at": t1,
                            "note": "final-deny",
                        }
                    )
                )
            else:
                store.save_approval(
                    approval.model_copy(
                        update={
                            "status": ApprovalStatus.APPROVED,
                            "reviewer": "alice",
                            "reviewed_at": t1,
                            "note": "final-approve",
                        }
                    )
                )
                approved = store.get_approval(aid)
                assert approved is not None
                store.save_approval(approved.model_copy(update={"status": ApprovalStatus.CONSUMED}))

            terminal = store.get_approval(aid)
            assert terminal is not None
            assert terminal.status == terminal_status
            before_raw = _read_raw_approval(backend, db_path, fs_client, prefix, aid)

            patches = [
                {},  # exact same-status no-op write
                {"reviewer": "attacker"},
                {"note": "rewritten"},
                {"reviewed_at": t2},
                {"decision_id": "dec-hijack"},
                {"proposal_id": "prop-hijack"},
                {"proposal_digest": "0" * 64},
                {"status": ApprovalStatus.PENDING},
                {"status": ApprovalStatus.APPROVED},
                {"status": ApprovalStatus.DENIED},
                {"status": ApprovalStatus.CONSUMED},
            ]
            expected_err = (
                f"Approval '{aid}' is in terminal state {terminal_status.value} and is immutable\\."
            )
            for patch in patches:
                with pytest.raises(ValueError, match=expected_err):
                    store.save_approval(terminal.model_copy(update=patch))
                assert (
                    _read_raw_approval(backend, db_path, fs_client, prefix, aid) == before_raw
                ), f"{backend} {terminal_status.value} mutated with patch={patch}"
    finally:
        if backend == "sqlite":
            store.close()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_append_audit_record_rejects_duplicate_event_id(tmp_path, backend: str):
    """MEDIUM-3: append_audit_record is strictly create-only on both SQLite and Firestore."""
    store, db_path, fs_client, prefix = _make_store_for_backend(
        tmp_path, backend, "medium3_dup_audit"
    )
    try:
        event_id = f"evt-dup-{backend}"
        original = _make_audit_record(decision_id="dec-orig", digest="1" * 64).model_copy(
            update={"event_id": event_id, "explanation": "ORIGINAL_AUDIT_KEEP"}
        )
        store.append_audit_record(original)
        before_raw = _read_raw_audit(backend, db_path, fs_client, prefix, event_id)
        assert before_raw is not None

        overwrite = _make_audit_record(
            decision_id="dec-attacker",
            digest="9" * 64,
            decision=DecisionType.ALLOW,
            executed=True,
        ).model_copy(
            update={"event_id": event_id, "explanation": "ATTACKER_OVERWRITE_AUDIT"}
        )
        with pytest.raises(ValueError, match=f"Audit record already exists: {event_id}"):
            store.append_audit_record(overwrite)

        after_raw = _read_raw_audit(backend, db_path, fs_client, prefix, event_id)
        assert after_raw == before_raw
        assert "ORIGINAL_AUDIT_KEEP" in repr(after_raw)
        assert "ATTACKER_OVERWRITE_AUDIT" not in repr(after_raw)

        listed = store.list_audit_records(limit=10)
        assert len(listed) == 1
        assert listed[0].event_id == event_id
        assert listed[0].decision_id == "dec-orig"
        assert listed[0].explanation == "ORIGINAL_AUDIT_KEEP"
    finally:
        if backend == "sqlite":
            store.close()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_concurrent_8_thread_append_audit_record_duplicate_race(tmp_path, backend: str):
    """MEDIUM-3: 8-thread race with identical event_id yields exactly 1 insert and 7 ValueErrors."""
    store, db_path, fs_client, prefix = _make_store_for_backend(
        tmp_path, backend, "medium3_race_audit"
    )
    event_id = f"evt-race-{backend}"
    candidates = [
        _make_audit_record(decision_id=f"dec-race-{idx}", digest=f"{idx}" * 64).model_copy(
            update={"event_id": event_id, "explanation": f"RACE_AUDIT_{idx}"}
        )
        for idx in range(8)
    ]
    barrier = threading.Barrier(8)

    def worker(idx: int):
        barrier.wait()
        try:
            store.append_audit_record(candidates[idx])
            return ("ok", idx)
        except ValueError as exc:
            return ("err", str(exc))

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(worker, range(8)))

        wins = [o for o in outcomes if o[0] == "ok"]
        errors = [o for o in outcomes if o[0] == "err"]
        assert len(wins) == 1
        assert len(errors) == 7
        assert all(f"Audit record already exists: {event_id}" in e[1] for e in errors)

        winner_idx = wins[0][1]
        winner_record = candidates[winner_idx]
        raw = _read_raw_audit(backend, db_path, fs_client, prefix, event_id)
        assert raw is not None
        assert winner_record.explanation in repr(raw)

        listed = store.list_audit_records(limit=10)
        assert len(listed) == 1
        assert listed[0].event_id == event_id
        assert listed[0].decision_id == winner_record.decision_id
        assert listed[0].explanation == winner_record.explanation
    finally:
        if backend == "sqlite":
            store.close()


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_transition_approval_consumed_rejects_metadata_overrides(tmp_path, backend: str):
    """L-1: transition_approval_status(APPROVED -> CONSUMED) rejects metadata overrides."""
    store, db_path, fs_client, prefix = _make_store_for_backend(
        tmp_path, backend, "l1_transition_meta"
    )
    try:
        approved_at = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)
        other_utc = datetime(2026, 3, 2, 12, 0, 0, tzinfo=timezone.utc)
        naive_same_wall = datetime(2026, 3, 1, 12, 0, 0)  # incomparable with aware UTC

        # 1) Approval with explicit reviewer, aware reviewed_at, and note.
        aid = f"l1-meta-{backend}"
        approval, prop, digest = _make_pending_pair(aid, decision_id=f"dec-{aid}")
        store.create_approval_with_snapshot(approval, prop)
        ok, approved, reason = store.transition_approval_status(
            aid,
            expected_status=ApprovalStatus.PENDING,
            new_status=ApprovalStatus.APPROVED,
            expected_digest=digest,
            reviewer="alice",
            reviewed_at=approved_at,
            note="approved by alice",
        )
        assert (ok, reason) == (True, "ok")
        assert approved is not None
        assert approved.status == ApprovalStatus.APPROVED
        before_raw = _read_raw_approval(backend, db_path, fs_client, prefix, aid)

        override_cases = [
            ("reviewer", {"reviewer": "mallory"}),
            ("reviewed_at_different_utc", {"reviewed_at": other_utc}),
            ("reviewed_at_naive_vs_aware", {"reviewed_at": naive_same_wall}),
            ("note", {"note": "tampered"}),
        ]
        for label, kwargs in override_cases:
            ok_bad, returned_bad, reason_bad = store.transition_approval_status(
                aid,
                expected_status=ApprovalStatus.APPROVED,
                new_status=ApprovalStatus.CONSUMED,
                **kwargs,
            )
            assert ok_bad is False, f"{backend}: override {label} unexpectedly succeeded"
            assert reason_bad == "approval_metadata_immutable"
            assert returned_bad is not None
            assert returned_bad.status == ApprovalStatus.APPROVED
            assert returned_bad.reviewer == "alice"
            assert returned_bad.reviewed_at == approved_at
            assert returned_bad.note == "approved by alice"
            assert (
                _read_raw_approval(backend, db_path, fs_client, prefix, aid) == before_raw
            ), f"{backend}: raw row/doc mutated on {label}"

        # 2) Valid consumption with reviewer=None, reviewed_at=None, note=None preserves metadata.
        ok_cons, consumed, reason_cons = store.transition_approval_status(
            aid,
            expected_status=ApprovalStatus.APPROVED,
            new_status=ApprovalStatus.CONSUMED,
        )
        assert (ok_cons, reason_cons) == (True, "ok")
        assert consumed is not None
        assert consumed.status == ApprovalStatus.CONSUMED
        assert consumed.reviewer == "alice"
        assert consumed.reviewed_at == approved_at
        assert consumed.note == "approved by alice"
        if backend == "sqlite":
            conn = sqlite3.connect(db_path)
            try:
                raw_cols = conn.execute(
                    "SELECT status, reviewer, reviewed_at, note FROM approvals WHERE approval_id = ?",
                    (aid,),
                ).fetchone()
            finally:
                conn.close()
            assert raw_cols == (
                ApprovalStatus.CONSUMED.value,
                "alice",
                approved_at.isoformat(),
                "approved by alice",
            )
        else:
            raw_doc = _read_raw_approval(backend, db_path, fs_client, prefix, aid)
            assert raw_doc is not None
            assert raw_doc["status"] == ApprovalStatus.CONSUMED.value
            assert raw_doc["reviewer"] == "alice"
            assert raw_doc["reviewed_at"] == approved_at.isoformat()
            assert raw_doc["note"] == "approved by alice"

        # 3) Existing note is None -> injecting non-None note during CONSUMED is rejected.
        aid_none = f"l1-none-note-{backend}"
        approval_n, prop_n, digest_n = _make_pending_pair(aid_none, decision_id=f"dec-{aid_none}")
        store.create_approval_with_snapshot(approval_n, prop_n)
        ok_n, approved_n, reason_n = store.transition_approval_status(
            aid_none,
            expected_status=ApprovalStatus.PENDING,
            new_status=ApprovalStatus.APPROVED,
            expected_digest=digest_n,
            reviewer="alice",
            reviewed_at=approved_at,
            note=None,
        )
        assert (ok_n, reason_n) == (True, "ok")
        assert approved_n is not None and approved_n.note is None
        before_none_raw = _read_raw_approval(backend, db_path, fs_client, prefix, aid_none)

        ok_inject, ret_inject, reason_inject = store.transition_approval_status(
            aid_none,
            expected_status=ApprovalStatus.APPROVED,
            new_status=ApprovalStatus.CONSUMED,
            note="injected-note",
        )
        assert ok_inject is False
        assert reason_inject == "approval_metadata_immutable"
        assert ret_inject is not None
        assert ret_inject.status == ApprovalStatus.APPROVED
        assert ret_inject.note is None
        assert _read_raw_approval(backend, db_path, fs_client, prefix, aid_none) == before_none_raw

        # 4) Passing identical metadata values on APPROVED -> CONSUMED succeeds & preserves them.
        ok_same, cons_same, reason_same = store.transition_approval_status(
            aid_none,
            expected_status=ApprovalStatus.APPROVED,
            new_status=ApprovalStatus.CONSUMED,
            reviewer="alice",
            reviewed_at=approved_at,
            note=None,
        )
        assert (ok_same, reason_same) == (True, "ok")
        assert cons_same is not None
        assert cons_same.status == ApprovalStatus.CONSUMED
        assert cons_same.reviewer == "alice"
        assert cons_same.reviewed_at == approved_at
        assert cons_same.note is None
        if backend == "sqlite":
            conn = sqlite3.connect(db_path)
            try:
                raw_same_cols = conn.execute(
                    "SELECT status, reviewer, reviewed_at, note FROM approvals WHERE approval_id = ?",
                    (aid_none,),
                ).fetchone()
            finally:
                conn.close()
            assert raw_same_cols == (
                ApprovalStatus.CONSUMED.value,
                "alice",
                approved_at.isoformat(),
                None,
            )
        else:
            raw_same_doc = _read_raw_approval(backend, db_path, fs_client, prefix, aid_none)
            assert raw_same_doc is not None
            assert raw_same_doc["status"] == ApprovalStatus.CONSUMED.value
            assert raw_same_doc["reviewer"] == "alice"
            assert raw_same_doc["reviewed_at"] == approved_at.isoformat()
            assert raw_same_doc["note"] is None
    finally:
        if backend == "sqlite":
            store.close()
