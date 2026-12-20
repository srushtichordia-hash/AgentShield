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
        assert store2.get_canonical_proposal(allow_eval.decision_id) == canon_allow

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
