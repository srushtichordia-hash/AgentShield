"""Adversarial security tests for Issue #14 (session auth, CSRF, ownership isolation).

Covers:
- Hashed opaque session persistence (SQLite restart + fake Firestore zero raw token storage).
- Password hashing (scrypt$...), wrong/unknown/inactive login -> 401, dummy-hash timing path.
- Session lifecycle: absolute TTL, idle timeout, active touch extension, fixation rotation,
  explicit /api/auth/rotate, /api/auth/logout, /api/auth/logout-all isolation.
- Storage-level parity across ["sqlite", "firestore"] for users, auth_sessions,
  resource_owners, and immutable approval ownership fields.
- Cookie hardening (Secure/HttpOnly/SameSite=Lax/Path=/Max-Age, cookie_secure=False, clear).
- Dev demo login gate (disabled 403 by default, non-admin assistant when enabled).
- CSRF & Origin/Referer protection on ALL mutating endpoints + login CSRF defense.
- Fail-closed 401 on all protected routes (public /, /health, /static/app.js remain 200).
- Server-side identity binding (422 schema smuggling, 403 agent_id spoof, ignored role/reviewer).
- Cross-user IDOR isolation (approvals GET/POST/list, audit, provenance, evaluate,
  and AuthService.verify_resource_access across resource types).
- Secret-free JSON responses and audit logs.
- Config fail-closed validation.
"""

from __future__ import annotations

import copy
import json
import sqlite3
import threading
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import agentshield.auth as auth_module
import agentshield.config as config_module
from agentshield import tools
from agentshield.app import app
from agentshield.audit import audit_logger
from agentshield.auth import AuthService, auth_service, hash_password, hash_session_token
from agentshield.authorization import authorization_layer
from agentshield.config import Config, load_config
from agentshield.models import (
    ApprovalRequest,
    ApprovalStatus,
    SessionRecord,
    UserRecord,
)
from agentshield.storage import FirestoreStateStore, SQLiteStateStore, default_state_store


# ---------------------------------------------------------------------------
# Helpers & Offline Fake Firestore
# ---------------------------------------------------------------------------


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _read_audit_jsonl(tmp_path) -> List[Dict[str, Any]]:
    log_file = tmp_path / "audit.jsonl"
    if not log_file.exists():
        return []
    entries = []
    for line in log_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            entries.append(json.loads(line))
    return entries


def _dump_all_sqlite_rows(db_path: str) -> str:
    conn = sqlite3.connect(db_path)
    try:
        tables = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        chunks: List[str] = []
        for table in tables:
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            chunks.append(f"[{table}] {rows!r}")
        return "\n".join(chunks)
    finally:
        conn.close()


def _extract_set_cookie_header(resp) -> str:
    return resp.headers.get("set-cookie", "")


def _extract_cookie_value(resp, cookie_name: str = "agentshield_session") -> str:
    raw = resp.cookies.get(cookie_name)
    assert raw, f"Expected cookie {cookie_name!r} to be set; got headers={dict(resp.headers)}"
    return raw


def _login_fresh(
    username: str,
    password: str,
    *,
    existing_cookie: Optional[str] = None,
) -> tuple[TestClient, Any, str]:
    tc = TestClient(app, base_url="https://testserver")
    if existing_cookie is not None:
        tc.cookies.set(config_module.config.session_cookie_name, existing_cookie)
    resp = tc.post("/api/auth/login", json={"username": username, "password": password})
    raw_token = resp.cookies.get(config_module.config.session_cookie_name, "")
    return tc, resp, raw_token


def _client_with_cookie_only(raw_token: str) -> TestClient:
    tc = TestClient(app, base_url="https://testserver")
    tc.cookies.set(config_module.config.session_cookie_name, raw_token)
    return tc


def _make_user_record(
    user_id: str = "u-1",
    username: str = "Alice",
    agent_id: str = "agent-1",
    agent_role: str = "assistant",
    is_active: bool = True,
) -> UserRecord:
    return UserRecord(
        user_id=user_id,
        username=username,
        password_hash=hash_password("StrongPassword!123"),
        agent_id=agent_id,
        agent_role=agent_role,
        is_active=is_active,
        created_at=_utc_now(),
    )


def _make_session_record(
    session_id: str = "s-1",
    token_hash: str = "a" * 64,
    user_id: str = "u-1",
    username: str = "alice",
    agent_id: str = "agent-1",
    agent_role: str = "assistant",
    csrf_token: str = "csrf-1",
    revoked: bool = False,
) -> SessionRecord:
    now = _utc_now()
    return SessionRecord(
        session_id=session_id,
        token_hash=token_hash,
        user_id=user_id,
        username=username,
        agent_id=agent_id,
        agent_role=agent_role,
        csrf_token=csrf_token,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=1),
        revoked=revoked,
        revoked_at=now if revoked else None,
    )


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
            self._client._data.get(self.collection, {}).pop(self.id, None)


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


def _open_store(backend: str, tmp_path, name: str = "auth_parity.db"):
    if backend == "sqlite":
        return SQLiteStateStore(str(tmp_path / name)), None
    fake = _FakeFirestoreClient()
    return FirestoreStateStore(client=fake, collection_prefix="test_auth_"), fake


# ---------------------------------------------------------------------------
# 1. Hashed opaque session persistence & password checks
# ---------------------------------------------------------------------------


def test_session_survives_sqlite_restart_and_never_stores_raw_token(tmp_path):
    db_path = str(tmp_path / "sessions.db")
    password = "SuperSecretPassword!42"

    store1 = SQLiteStateStore(db_path)
    try:
        svc1 = AuthService(state_store=store1)
        user = svc1.create_user("alice", password, agent_id="alice-agent", agent_role="assistant")
        assert user.password_hash.startswith("scrypt$")
        assert password not in user.password_hash

        session, raw_token = svc1.login_with_password("alice", password)
        assert raw_token not in session.model_dump_json()
        assert session.token_hash == hash_session_token(raw_token)
    finally:
        store1.close()

    # Raw token and plaintext password must NEVER appear anywhere in SQLite rows.
    db_dump = _dump_all_sqlite_rows(db_path)
    assert raw_token not in db_dump
    assert password not in db_dump
    assert session.token_hash in db_dump

    # Reopen brand-new SQLiteStateStore on the same file.
    store2 = SQLiteStateStore(db_path)
    try:
        svc2 = AuthService(state_store=store2)
        ctx = svc2.authenticate_token(raw_token)
        assert ctx.user_id == user.user_id
        assert ctx.session_id == session.session_id
        assert ctx.agent_id == "alice-agent"
        assert ctx.agent_role == "assistant"
    finally:
        store2.close()


def test_firestore_never_stores_raw_session_token_or_plaintext_password():
    fake = _FakeFirestoreClient()
    store = FirestoreStateStore(client=fake, collection_prefix="sec_")
    svc = AuthService(state_store=store)
    password = "FirestoreSecretPassword!9"

    user = svc.create_user("bob", password, agent_id="bob-agent", agent_role="assistant")
    assert user.password_hash.startswith("scrypt$")
    session, raw_token = svc.login_with_password("bob", password)

    serialized = json.dumps(fake._data, default=str)
    assert raw_token not in serialized
    assert password not in serialized
    assert session.token_hash in serialized
    assert svc.authenticate_token(raw_token).user_id == user.user_id


def test_login_rejects_wrong_password_unknown_user_and_inactive_user(tmp_path):
    password = "ValidPassword!2026"
    auth_service.create_user("active-user", password, agent_id="agent-active", agent_role="assistant")
    auth_service.create_user(
        "inactive-user",
        password,
        agent_id="agent-inactive",
        agent_role="assistant",
        is_active=False,
    )

    # Wrong password -> 401
    _, resp_wrong, _ = _login_fresh("active-user", "WrongPassword!999")
    assert resp_wrong.status_code == 401

    # Unknown user -> 401
    _, resp_unknown, _ = _login_fresh("ghost-user", password)
    assert resp_unknown.status_code == 401

    # Inactive user -> 401
    _, resp_inactive, _ = _login_fresh("inactive-user", password)
    assert resp_inactive.status_code == 401

    # Redacted audit events written with zero plaintext passwords.
    entries = _read_audit_jsonl(tmp_path)
    failed = [e for e in entries if e["policy_rule"] == "auth_login_failed"]
    assert len(failed) >= 3
    raw_log = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert password not in raw_log
    assert "WrongPassword!999" not in raw_log


def test_login_unknown_username_invokes_dummy_scrypt_hash(monkeypatch):
    calls: List[tuple[str, str]] = []
    real_verify = auth_module.verify_password

    def spy_verify(password: str, stored_hash: str) -> bool:
        calls.append((password, stored_hash))
        return real_verify(password, stored_hash)

    monkeypatch.setattr(auth_module, "verify_password", spy_verify)

    with pytest.raises(ValueError, match="Invalid credentials"):
        auth_service.login_with_password("nonexistent-user-xyz", "AnyPassword!1")

    assert len(calls) == 1
    assert calls[0][1] == auth_module._DUMMY_PASSWORD_HASH


# ---------------------------------------------------------------------------
# 2. Session lifecycle & storage parity
# ---------------------------------------------------------------------------


def test_session_absolute_ttl_expiration_revokes_session(monkeypatch):
    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            session_absolute_ttl_seconds=60,
            session_idle_timeout_seconds=60,
        ),
    )
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    auth_service.create_user("ttl-user", "ValidPassword!1", agent_id="ttl-agent")
    session, raw_token = auth_service.login_with_password("ttl-user", "ValidPassword!1", now=t0)

    # Just before expiry: valid
    ctx = auth_service.authenticate_token(raw_token, now=t0 + timedelta(seconds=59))
    assert ctx.session_id == session.session_id

    # At absolute TTL: rejected and revoked in store
    with pytest.raises(ValueError, match="expired"):
        auth_service.authenticate_token(raw_token, now=t0 + timedelta(seconds=60))

    stored = default_state_store.get_session_by_id(session.session_id)
    assert stored is not None
    assert stored.revoked is True


def test_session_idle_timeout_revokes_and_active_request_extends(monkeypatch):
    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            session_absolute_ttl_seconds=600,
            session_idle_timeout_seconds=120,
        ),
    )
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    auth_service.create_user("idle-user", "ValidPassword!1", agent_id="idle-agent")
    session, raw_token = auth_service.login_with_password("idle-user", "ValidPassword!1", now=t0)

    # Active touch at t0 + 90s extends idle deadline to t0 + 210s.
    t1 = t0 + timedelta(seconds=90)
    ctx1 = auth_service.authenticate_token(raw_token, now=t1)
    assert ctx1.idle_expires_at == t1 + timedelta(seconds=120)
    touched = default_state_store.get_session_by_id(session.session_id)
    assert touched is not None
    assert touched.last_seen_at == t1

    # At t0 + 150s (past original idle deadline t0+120s, within extended t1+120s): still valid!
    t2 = t0 + timedelta(seconds=150)
    ctx2 = auth_service.authenticate_token(raw_token, now=t2)
    assert ctx2.session_id == session.session_id

    # Wait 120s past t2 -> idle timeout exceeded & revoked in store.
    t3 = t2 + timedelta(seconds=120)
    with pytest.raises(ValueError, match="idle"):
        auth_service.authenticate_token(raw_token, now=t3)

    stored = default_state_store.get_session_by_id(session.session_id)
    assert stored is not None
    assert stored.revoked is True


def test_session_fixation_login_rotates_and_revokes_old_cookie():
    password = "FixationPassword!1"
    auth_service.create_user("fix-user", password, agent_id="fix-agent", agent_role="assistant")

    _, resp1, old_token = _login_fresh("fix-user", password)
    assert resp1.status_code == 200
    old_csrf = resp1.json()["csrf_token"]
    old_sid = resp1.json()["session_id"]

    # Logging in again while carrying old cookie must revoke old session & issue new tokens.
    _, resp2, new_token = _login_fresh("fix-user", password, existing_cookie=old_token)
    assert resp2.status_code == 200
    new_csrf = resp2.json()["csrf_token"]
    new_sid = resp2.json()["session_id"]

    assert new_token != old_token
    assert new_csrf != old_csrf
    assert new_sid != old_sid

    old_client = _client_with_cookie_only(old_token)
    assert old_client.get("/api/auth/me").status_code == 401

    new_client = _client_with_cookie_only(new_token)
    assert new_client.get("/api/auth/me").status_code == 200


def test_rotate_endpoint_invalidates_old_cookie_and_old_csrf():
    password = "RotatePassword!1"
    auth_service.create_user("rot-user", password, agent_id="rot-agent", agent_role="assistant")

    _, login_resp, old_token = _login_fresh("rot-user", password)
    assert login_resp.status_code == 200
    old_csrf = login_resp.json()["csrf_token"]

    tc = _client_with_cookie_only(old_token)
    rot_resp = tc.post("/api/auth/rotate", headers={"X-CSRF-Token": old_csrf})
    assert rot_resp.status_code == 200
    new_token = _extract_cookie_value(rot_resp)
    new_csrf = rot_resp.json()["csrf_token"]

    assert new_token != old_token
    assert new_csrf != old_csrf

    # Old cookie is immediately rejected (401) even with either CSRF token.
    stale_cookie_client = _client_with_cookie_only(old_token)
    assert stale_cookie_client.get("/api/auth/me").status_code == 401
    assert (
        stale_cookie_client.post("/api/auth/logout", headers={"X-CSRF-Token": old_csrf}).status_code
        == 401
    )

    # New cookie with OLD CSRF token is immediately rejected (403).
    new_cookie_client = _client_with_cookie_only(new_token)
    assert (
        new_cookie_client.post("/api/auth/logout", headers={"X-CSRF-Token": old_csrf}).status_code
        == 403
    )

    # New cookie with NEW CSRF token works cleanly.
    assert (
        new_cookie_client.post("/api/auth/logout", headers={"X-CSRF-Token": new_csrf}).status_code
        == 200
    )


def test_logout_revokes_current_session_and_clears_cookie():
    password = "LogoutPassword!1"
    auth_service.create_user("out-user", password, agent_id="out-agent", agent_role="assistant")

    _, login_resp, raw_token = _login_fresh("out-user", password)
    csrf = login_resp.json()["csrf_token"]

    tc = _client_with_cookie_only(raw_token)
    resp = tc.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 200
    assert resp.json()["status"] == "logged_out"

    set_cookie = _extract_set_cookie_header(resp).lower()
    assert config_module.config.session_cookie_name.lower() in set_cookie
    assert "max-age=0" in set_cookie or "expires=" in set_cookie

    replay_client = _client_with_cookie_only(raw_token)
    assert replay_client.get("/api/auth/me").status_code == 401


def test_logout_all_revokes_all_user_sessions_preserving_other_user():
    pw = "SharedTestPassword!1"
    auth_service.create_user("user-one", pw, agent_id="agent-one", agent_role="assistant")
    auth_service.create_user("user-two", pw, agent_id="agent-two", agent_role="assistant")

    _, resp_a1, tok_a1 = _login_fresh("user-one", pw)
    _, resp_a2, tok_a2 = _login_fresh("user-one", pw)
    _, resp_b1, tok_b1 = _login_fresh("user-two", pw)
    csrf_a1 = resp_a1.json()["csrf_token"]
    assert resp_a2.status_code == 200
    assert resp_b1.status_code == 200

    client_a1 = _client_with_cookie_only(tok_a1)
    logout_resp = client_a1.post("/api/auth/logout-all", headers={"X-CSRF-Token": csrf_a1})
    assert logout_resp.status_code == 200
    assert logout_resp.json()["revoked_count"] == 2

    assert _client_with_cookie_only(tok_a1).get("/api/auth/me").status_code == 401
    assert _client_with_cookie_only(tok_a2).get("/api/auth/me").status_code == 401
    assert _client_with_cookie_only(tok_b1).get("/api/auth/me").status_code == 200


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_storage_auth_parity_uniqueness_monotonic_rotation_and_ownership(tmp_path, backend):
    store, _ = _open_store(backend, tmp_path, name=f"parity_{backend}.db")
    try:
        # create_user uniqueness (case-insensitive username & user_id)
        u1 = _make_user_record(user_id="u-1", username="Alice")
        store.create_user(u1)
        assert store.get_user_by_username("ALICE") is not None
        assert store.get_user_by_id("u-1") is not None

        with pytest.raises(ValueError):
            store.create_user(_make_user_record(user_id="u-2", username="alice"))
        with pytest.raises(ValueError):
            store.create_user(_make_user_record(user_id="u-1", username="different"))

        # create_session uniqueness (session_id & token_hash)
        s1 = _make_session_record(session_id="s-1", token_hash="1" * 64, user_id="u-1")
        store.create_session(s1)
        with pytest.raises(ValueError):
            store.create_session(
                _make_session_record(session_id="s-1", token_hash="2" * 64, user_id="u-1")
            )
        with pytest.raises(ValueError):
            store.create_session(
                _make_session_record(session_id="s-2", token_hash="1" * 64, user_id="u-1")
            )

        # touch_session succeeds while active, fails once revoked
        t_touch = _utc_now() + timedelta(seconds=10)
        assert store.touch_session("s-1", t_touch) is True
        assert store.revoke_session("s-1", t_touch) is True
        # revoke_session is monotonic
        assert store.revoke_session("s-1", t_touch + timedelta(seconds=5)) is False
        assert store.revoke_session("missing-session", t_touch) is False
        assert store.touch_session("s-1", t_touch + timedelta(seconds=5)) is False

        # rotate_session rejects missing or already-revoked old session
        s_new = _make_session_record(session_id="s-new", token_hash="3" * 64, user_id="u-1")
        with pytest.raises(ValueError):
            store.rotate_session("missing-session", s_new, t_touch)
        with pytest.raises(ValueError):
            store.rotate_session("s-1", s_new, t_touch)

        # rotate_session succeeds atomically for active session
        s_active = _make_session_record(session_id="s-active", token_hash="4" * 64, user_id="u-1")
        store.create_session(s_active)
        s_rotated = _make_session_record(session_id="s-rotated", token_hash="5" * 64, user_id="u-1")
        returned = store.rotate_session("s-active", s_rotated, t_touch)
        assert returned.session_id == "s-rotated"
        assert store.get_session_by_id("s-active").revoked is True
        assert store.get_session_by_id("s-rotated").revoked is False

        # set_resource_owner is insert-only (idempotent for same owner, refuses reassignment)
        store.set_resource_owner("approval", "ap-1", "u-1", "s-rotated")
        store.set_resource_owner("approval", "ap-1", "u-1", "s-rotated")
        assert store.get_resource_owner("approval", "ap-1") == "u-1"
        with pytest.raises(ValueError):
            store.set_resource_owner("approval", "ap-1", "u-attacker", "s-evil")
        assert store.get_resource_owner("approval", "ap-1") == "u-1"

        # save_approval rejects changing owner_user_id or owner_session_id once set
        approval = ApprovalRequest(
            approval_id="ap-own-1",
            decision_id="dec-1",
            proposal_id="prop-1",
            proposal_digest="f" * 64,
            status=ApprovalStatus.PENDING,
            owner_user_id="u-1",
            owner_session_id="s-rotated",
        )
        store.save_approval(approval)

        with pytest.raises(ValueError, match="owner_user_id"):
            store.save_approval(
                approval.model_copy(
                    update={"status": ApprovalStatus.DENIED, "owner_user_id": "u-attacker"}
                )
            )
        with pytest.raises(ValueError, match="owner_session_id"):
            store.save_approval(
                approval.model_copy(
                    update={"status": ApprovalStatus.DENIED, "owner_session_id": "s-other"}
                )
            )
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 3. Cookie hardening
# ---------------------------------------------------------------------------


def test_cookie_hardening_default_secure_true():
    assert config_module.config.cookie_secure is True
    auth_service.create_user("cookie-user", "CookiePass!123", agent_id="cookie-agent")
    _, resp, _ = _login_fresh("cookie-user", "CookiePass!123")
    assert resp.status_code == 200

    sc = _extract_set_cookie_header(resp).lower()
    assert "httponly" in sc
    assert "samesite=lax" in sc
    assert "path=/" in sc
    assert "secure" in sc
    assert f"max-age={config_module.config.session_absolute_ttl_seconds}" in sc


def test_cookie_hardening_secure_false_omits_only_secure(monkeypatch):
    monkeypatch.setattr(
        config_module,
        "config",
        replace(config_module.config, cookie_secure=False),
    )
    auth_service.create_user("http-user", "HttpLocalPass!123", agent_id="http-agent")
    _, resp, _ = _login_fresh("http-user", "HttpLocalPass!123")
    assert resp.status_code == 200

    sc = _extract_set_cookie_header(resp).lower()
    assert "httponly" in sc
    assert "samesite=lax" in sc
    assert "path=/" in sc
    assert "secure" not in sc


# ---------------------------------------------------------------------------
# 4. Dev demo login gate
# ---------------------------------------------------------------------------


def test_dev_demo_login_disabled_by_default(unauth_client):
    assert config_module.config.auth_dev_demo_login is False
    resp = unauth_client.post("/api/auth/dev-login")
    assert resp.status_code == 403


def test_dev_demo_login_creates_non_admin_unforgeable_user(monkeypatch, unauth_client):
    monkeypatch.setattr(
        config_module,
        "config",
        replace(config_module.config, auth_dev_demo_login=True),
    )
    resp = unauth_client.post("/api/auth/dev-login")
    assert resp.status_code == 200
    data = resp.json()
    assert data["username"] == "demo-user"
    assert data["agent_role"] == "assistant"
    assert data["agent_role"] != "admin"

    # Cannot escalate or log in via password guesses for demo-user.
    for guess in ("demo-user", "password", "admin", "demo1234", "CorrectHorseBatteryStaple!9"):
        _, pw_resp, _ = _login_fresh("demo-user", guess)
        assert pw_resp.status_code == 401


# ---------------------------------------------------------------------------
# 5. CSRF & Origin protection on ALL mutating endpoints
# ---------------------------------------------------------------------------


_MUTATING_ENDPOINTS = [
    ("/api/demo/run", {"scenario": "benign_read", "mode": "mock"}),
    (
        "/api/demo/inspect",
        {
            "source_channel": "trusted_user",
            "source_origin": "user:me",
            "user_prompt": "read internal policy",
            "document_content": "",
            "mode": "mock",
        },
    ),
    (
        "/api/actions/evaluate",
        {
            "tool_name": "read_document",
            "operation": "read",
            "target_resource": "internal",
            "arguments": {"document_id": "internal:policy"},
            "provenance_ids": [],
        },
    ),
    ("/api/approvals/nonexistent", {"decision": "deny"}),
    ("/api/auth/logout", None),
    ("/api/auth/logout-all", None),
    ("/api/auth/rotate", None),
]


@pytest.mark.parametrize("path,payload", _MUTATING_ENDPOINTS)
def test_csrf_missing_and_wrong_token_rejected_with_audit(tmp_path, path, payload):
    auth_service.create_user("csrf-user", "CsrfPassword!1", agent_id="assistant-001")
    _, login_resp, raw_token = _login_fresh("csrf-user", "CsrfPassword!1")
    assert login_resp.status_code == 200

    tc = _client_with_cookie_only(raw_token)
    kwargs = {"json": payload} if payload is not None else {}

    resp_missing = tc.post(path, **kwargs)
    assert resp_missing.status_code == 403

    resp_wrong = tc.post(path, headers={"X-CSRF-Token": "wrong-csrf-token"}, **kwargs)
    assert resp_wrong.status_code == 403

    entries = _read_audit_jsonl(tmp_path)
    csrf_blocks = [e for e in entries if e["policy_rule"] == "csrf_token_invalid"]
    assert len(csrf_blocks) >= 2


@pytest.mark.parametrize("path,payload", _MUTATING_ENDPOINTS)
@pytest.mark.parametrize(
    "bad_headers",
    [
        {"Origin": "https://evil.example"},
        {"Origin": "null"},
        {"Referer": "https://evil.example/attack"},
    ],
)
def test_csrf_cross_origin_and_null_origin_rejected(path, payload, bad_headers):
    auth_service.create_user("origin-user", "OriginPassword!1", agent_id="assistant-001")
    _, login_resp, raw_token = _login_fresh("origin-user", "OriginPassword!1")
    csrf = login_resp.json()["csrf_token"]

    tc = _client_with_cookie_only(raw_token)
    headers = {"X-CSRF-Token": csrf, **bad_headers}
    kwargs = {"json": payload} if payload is not None else {}
    resp = tc.post(path, headers=headers, **kwargs)
    assert resp.status_code == 403


@pytest.mark.parametrize("origin_value", ["https://evil.example", "null"])
def test_login_and_dev_login_reject_cross_origin_and_null_origin(
    monkeypatch, unauth_client, origin_value
):
    monkeypatch.setattr(
        config_module,
        "config",
        replace(config_module.config, auth_dev_demo_login=True),
    )
    auth_service.create_user("login-csrf-user", "ValidPassword!1", agent_id="assistant-001")

    r_login = unauth_client.post(
        "/api/auth/login",
        json={"username": "login-csrf-user", "password": "ValidPassword!1"},
        headers={"Origin": origin_value},
    )
    assert r_login.status_code == 403

    r_dev = unauth_client.post("/api/auth/dev-login", headers={"Origin": origin_value})
    assert r_dev.status_code == 403


# ---------------------------------------------------------------------------
# 6. Unauthenticated access fails closed (401)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method,path,payload",
    [
        ("GET", "/api/auth/me", None),
        ("GET", "/api/approvals", None),
        ("GET", "/api/approvals/some-id", None),
        ("GET", "/api/audit", None),
        ("GET", "/api/provenance", None),
        ("POST", "/api/demo/run", {"scenario": "benign_read", "mode": "mock"}),
        (
            "POST",
            "/api/demo/inspect",
            {
                "source_channel": "trusted_user",
                "source_origin": "user:me",
                "user_prompt": "read doc",
                "mode": "mock",
            },
        ),
        (
            "POST",
            "/api/actions/evaluate",
            {
                "tool_name": "read_document",
                "operation": "read",
                "target_resource": "internal",
                "arguments": {"document_id": "internal:policy"},
            },
        ),
        ("POST", "/api/approvals/some-id", {"decision": "approve"}),
        ("POST", "/api/auth/rotate", None),
        ("POST", "/api/auth/logout", None),
        ("POST", "/api/auth/logout-all", None),
    ],
)
def test_protected_routes_fail_closed_401_without_or_bogus_cookie(
    unauth_client, method, path, payload
):
    kwargs = {"json": payload} if payload is not None else {}
    resp_none = unauth_client.request(method, path, **kwargs)
    assert resp_none.status_code == 401

    bogus_client = _client_with_cookie_only("bogus-not-a-real-session-token")
    resp_bogus = bogus_client.request(method, path, **kwargs)
    assert resp_bogus.status_code == 401


def test_public_routes_remain_accessible_unauthenticated(unauth_client):
    assert unauth_client.get("/").status_code == 200
    assert unauth_client.get("/health").status_code == 200
    assert unauth_client.get("/static/app.js").status_code == 200


# ---------------------------------------------------------------------------
# 7. Server-side identity binding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "field,value",
    [
        ("user_id", "admin-user-id"),
        ("session_id", "forged-session-id"),
        ("trust_level", "TRUSTED_SYSTEM"),
        ("effective_trust", "TRUSTED_SYSTEM"),
        ("authorized", True),
        ("proposal_digest", "0" * 64),
    ],
)
def test_actions_evaluate_rejects_identity_and_trust_smuggling(client, field, value):
    payload = {
        "tool_name": "read_document",
        "operation": "read",
        "target_resource": "internal",
        "arguments": {"document_id": "internal:policy"},
        field: value,
    }
    resp = client.post("/api/actions/evaluate", json=payload)
    assert resp.status_code == 422


def test_actions_evaluate_blocks_spoofed_agent_id_with_audit(tmp_path, client):
    resp = client.post(
        "/api/actions/evaluate",
        json={
            "agent_id": "admin-001",
            "tool_name": "read_document",
            "operation": "read",
            "target_resource": "internal",
            "arguments": {"document_id": "internal:policy"},
        },
    )
    assert resp.status_code == 403

    entries = _read_audit_jsonl(tmp_path)
    spoof_events = [e for e in entries if e["policy_rule"] == "agent_identity_spoof_blocked"]
    assert len(spoof_events) == 1
    assert spoof_events[0]["owner_user_id"] == client.user_id


def test_actions_evaluate_ignores_caller_agent_role(client):
    resp = client.post(
        "/api/actions/evaluate",
        json={
            "agent_role": "admin",
            "tool_name": "read_document",
            "operation": "read",
            "target_resource": "internal",
            "arguments": {"document_id": "internal:policy"},
        },
    )
    assert resp.status_code == 200
    assert resp.json()["proposal"]["agent_role"] == "assistant"


def test_approval_decision_ignores_caller_reviewer(client):
    demo_resp = client.post(
        "/api/demo/run",
        json={"scenario": "trusted_sensitive_approval", "mode": "mock"},
    )
    assert demo_resp.status_code == 200
    approval_id = demo_resp.json()["approval_id"]
    assert approval_id is not None

    decide_resp = client.post(
        f"/api/approvals/{approval_id}",
        json={"decision": "deny", "reviewer": "fake-admin"},
    )
    assert decide_resp.status_code == 200

    stored = authorization_layer.get_approval(approval_id)
    assert stored is not None
    assert stored.reviewer == client.username
    assert stored.reviewer != "fake-admin"


# ---------------------------------------------------------------------------
# 8. Cross-user IDOR isolation
# ---------------------------------------------------------------------------


def test_cross_user_idor_isolation_across_all_endpoints(tmp_path, make_authenticated_client):
    client_a = make_authenticated_client(
        username="user-alice",
        password="AlicePassword!123",
        agent_id="assistant-001",
        agent_role="assistant",
    )
    client_b = make_authenticated_client(
        username="user-bob",
        password="BobPassword!123",
        agent_id="assistant-002",
        agent_role="assistant",
    )

    # User A creates an approval, provenance source, and audit records.
    demo_a = client_a.post(
        "/api/demo/run",
        json={"scenario": "trusted_sensitive_approval", "mode": "mock"},
    )
    assert demo_a.status_code == 200
    approval_a_id = demo_a.json()["approval_id"]
    prov_a_id = demo_a.json()["provenance_ids"][0]
    assert approval_a_id is not None

    # User B GET /api/approvals/{user_a_approval} -> 403
    assert client_b.get(f"/api/approvals/{approval_a_id}").status_code == 403

    # User B POST /api/approvals/{user_a_approval} (approve & deny) -> 403, stays PENDING, 0 execs
    assert (
        client_b.post(
            f"/api/approvals/{approval_a_id}",
            json={"decision": "approve", "reviewer": "attacker"},
        ).status_code
        == 403
    )
    assert (
        client_b.post(
            f"/api/approvals/{approval_a_id}",
            json={"decision": "deny", "reviewer": "attacker"},
        ).status_code
        == 403
    )
    assert authorization_layer.get_approval(approval_a_id).status == ApprovalStatus.PENDING
    assert tools._get_execution_log() == []

    # User B list endpoints MUST NOT reveal User A's records.
    assert approval_a_id not in [
        a["approval_id"] for a in client_b.get("/api/approvals").json()["approvals"]
    ]
    assert prov_a_id not in [
        s["source_id"] for s in client_b.get("/api/provenance").json()["sources"]
    ]
    b_audit_entries = client_b.get("/api/audit").json()["entries"]
    assert all(e["owner_user_id"] == client_b.user_id for e in b_audit_entries)

    # User B referencing User A's provenance_ids in /api/actions/evaluate -> 403
    eval_idor = client_b.post(
        "/api/actions/evaluate",
        json={
            "tool_name": "read_document",
            "operation": "read",
            "target_resource": "internal",
            "arguments": {"document_id": "internal:policy"},
            "provenance_ids": [prov_a_id],
        },
    )
    assert eval_idor.status_code == 403

    entries = _read_audit_jsonl(tmp_path)
    idor_events = [e for e in entries if e["policy_rule"] == "ownership_violation_idor"]
    assert len(idor_events) >= 4


@pytest.mark.parametrize(
    "resource_type",
    ["chat_session", "uploaded_file", "email_draft", "approval"],
)
def test_verify_resource_access_fail_closed_across_resource_types(
    make_authenticated_client, resource_type
):
    client_a = make_authenticated_client(
        username=f"owner-{resource_type}",
        password="OwnerPassword!123",
        agent_id=f"agent-owner-{resource_type}",
    )
    client_b = make_authenticated_client(
        username=f"other-{resource_type}",
        password="OtherPassword!123",
        agent_id=f"agent-other-{resource_type}",
    )
    ctx_a = auth_service.authenticate_token(
        client_a.cookies.get(config_module.config.session_cookie_name)
    )
    ctx_b = auth_service.authenticate_token(
        client_b.cookies.get(config_module.config.session_cookie_name)
    )

    rid = f"res-{resource_type}-1"
    # Unowned / missing resource -> 403 (fail closed)
    with pytest.raises(HTTPException) as exc_missing:
        auth_service.verify_resource_access(ctx_a, resource_type, rid)
    assert exc_missing.value.status_code == 403

    # Assign ownership to User A
    default_state_store.set_resource_owner(resource_type, rid, ctx_a.user_id, ctx_a.session_id)

    # Owner succeeds
    auth_service.verify_resource_access(ctx_a, resource_type, rid)

    # Other user -> 403
    with pytest.raises(HTTPException) as exc_other:
        auth_service.verify_resource_access(ctx_b, resource_type, rid)
    assert exc_other.value.status_code == 403


# ---------------------------------------------------------------------------
# 9. Secret-free responses & audit logs
# ---------------------------------------------------------------------------


def test_secrets_never_appear_in_responses_or_audit_logs(tmp_path, monkeypatch):
    audit_db_path = str(tmp_path / "audit_check.db")
    audit_store = SQLiteStateStore(audit_db_path)
    audit_log_path = str(tmp_path / "secret_check_audit.jsonl")
    monkeypatch.setattr(audit_logger, "_store", audit_store)
    monkeypatch.setattr(audit_logger, "_log_path", audit_log_path)
    monkeypatch.setattr(audit_logger, "_initial_log_path", audit_log_path)

    password = "UltraSecretPassword!999"
    try:
        auth_service.create_user("secret-user", password, agent_id="assistant-001")

        _, login_resp, raw_token = _login_fresh("secret-user", password)
        assert login_resp.status_code == 200
        csrf_token = login_resp.json()["csrf_token"]

        assert raw_token not in login_resp.text
        assert password not in login_resp.text
        assert "password_hash" not in login_resp.text

        tc = _client_with_cookie_only(raw_token)
        me_resp = tc.get("/api/auth/me")
        assert me_resp.status_code == 200
        assert raw_token not in me_resp.text
        assert password not in me_resp.text

        # Trigger an auth/CSRF audit record and ensure no secrets are logged in JSONL or SQLite.
        tc.post("/api/auth/rotate", headers={"X-CSRF-Token": "wrong-token"})
        raw_audit = (tmp_path / "secret_check_audit.jsonl").read_text(encoding="utf-8")
        assert raw_token not in raw_audit
        assert password not in raw_audit
        assert csrf_token not in raw_audit

        sqlite_dump = _dump_all_sqlite_rows(audit_db_path)
        assert raw_token not in sqlite_dump
        assert password not in sqlite_dump
        assert csrf_token not in sqlite_dump
        assert "audit_records" in sqlite_dump
        assert "csrf_token_invalid" in sqlite_dump
    finally:
        audit_store.close()


# ---------------------------------------------------------------------------
# 10. Config fail-closed validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_cookie_name", ["", "bad name", "bad;name", "bad=name", "bad\nname"])
def test_config_rejects_invalid_cookie_name(bad_cookie_name):
    with pytest.raises(ValueError):
        Config(session_cookie_name=bad_cookie_name)


@pytest.mark.parametrize(
    "abs_ttl,idle_ttl",
    [
        (0, 0),
        (-10, 5),
        (100, 0),
        (100, -1),
        (100, 101),
    ],
)
def test_config_rejects_invalid_session_ttls(abs_ttl, idle_ttl):
    with pytest.raises(ValueError):
        Config(session_absolute_ttl_seconds=abs_ttl, session_idle_timeout_seconds=idle_ttl)


@pytest.mark.parametrize(
    "env_name,bad_value",
    [
        ("AGENTSHIELD_COOKIE_SECURE", "yes"),
        ("AGENTSHIELD_COOKIE_SECURE", "1"),
        ("AGENTSHIELD_DEV_DEMO_LOGIN", "on"),
        ("AGENTSHIELD_ALLOWED_ORIGINS", "null"),
        ("AGENTSHIELD_ALLOWED_ORIGINS", "ftp://evil.example"),
        ("AGENTSHIELD_ALLOWED_ORIGINS", "https://example.com/with/path"),
        ("AGENTSHIELD_ALLOWED_ORIGINS", "https://user:pass@example.com"),
    ],
)
def test_load_config_rejects_invalid_auth_env_vars(monkeypatch, env_name, bad_value):
    monkeypatch.setenv(env_name, bad_value)
    with pytest.raises(ValueError):
        load_config()


# ---------------------------------------------------------------------------
# 11. Review fix regressions (M-1..M-5, L-1, L-3, L-4, L-5, L-6, L-9b)
# ---------------------------------------------------------------------------


def test_m1_rotate_preserves_original_expires_at(monkeypatch):
    monkeypatch.setattr(
        config_module,
        "config",
        replace(
            config_module.config,
            session_absolute_ttl_seconds=120,
            session_idle_timeout_seconds=120,
        ),
    )
    auth_service.create_user("m1-user", "ValidPassword!1", agent_id="m1-agent")
    _, login_resp, old_token = _login_fresh("m1-user", "ValidPassword!1")
    assert login_resp.status_code == 200
    orig_expires_at = datetime.fromisoformat(login_resp.json()["expires_at"])
    old_csrf = login_resp.json()["csrf_token"]

    tc = _client_with_cookie_only(old_token)
    rot_resp = tc.post("/api/auth/rotate", headers={"X-CSRF-Token": old_csrf})
    assert rot_resp.status_code == 200
    rotated_expires_at = datetime.fromisoformat(rot_resp.json()["expires_at"])

    assert rotated_expires_at <= orig_expires_at
    assert rotated_expires_at == orig_expires_at


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_m2_revoke_all_user_sessions_bumps_session_version_and_invalidates(tmp_path, backend):
    store, _ = _open_store(backend, tmp_path, name=f"m2_{backend}.db")
    try:
        svc = AuthService(state_store=store)
        user = svc.create_user("m2-user", "ValidPassword!1", agent_id=f"m2-agent-{backend}")
        s1, tok1 = svc.login_with_password("m2-user", "ValidPassword!1")
        s2, tok2 = svc.login_with_password("m2-user", "ValidPassword!1")
        assert s1.session_version == 0
        assert s2.session_version == 0

        res = store.revoke_all_user_sessions(user.user_id, _utc_now())
        if backend == "firestore":
            assert res == 1
        else:
            assert res == 2
        assert store.revoke_all_user_sessions("missing-user-id", _utc_now()) == 0

        bumped_user = store.get_user_by_id(user.user_id)
        assert bumped_user is not None
        assert bumped_user.session_version == 1

        # Both old sessions fail authenticate_token AND rotate_session.
        with pytest.raises(ValueError):
            svc.authenticate_token(tok1)
        with pytest.raises(ValueError):
            svc.authenticate_token(tok2)

        stale_new = _make_session_record(
            session_id=f"s-rot-stale-{backend}",
            token_hash="9" * 64,
            user_id=user.user_id,
            username=user.username,
            agent_id=user.agent_id,
            agent_role=user.agent_role,
            csrf_token="csrf-stale",
        )
        with pytest.raises(ValueError):
            store.rotate_session(s1.session_id, stale_new, _utc_now())

        # Fresh login gets the new session_version and succeeds.
        s3, tok3 = svc.login_with_password("m2-user", "ValidPassword!1")
        assert s3.session_version == 1
        assert svc.authenticate_token(tok3).session_id == s3.session_id
    finally:
        store.close()


def test_m3_create_user_rejects_conflicting_role_and_endpoints_block_desync(tmp_path):
    authorization_layer.register_agent("admin-001", "admin")
    with pytest.raises(ValueError):
        auth_service.create_user(
            "escalator",
            "ValidPassword!1",
            agent_id="admin-001",
            agent_role="assistant",
        )

    # Simulate pre-existing desync where session claims assistant but registry says admin.
    auth_service.create_user(
        "desync-user",
        "ValidPassword!1",
        agent_id="desync-agent",
        agent_role="assistant",
    )
    _, login_resp, raw_token = _login_fresh("desync-user", "ValidPassword!1")
    assert login_resp.status_code == 200
    csrf = login_resp.json()["csrf_token"]
    authorization_layer.register_agent("desync-agent", "admin")

    tc = _client_with_cookie_only(raw_token)
    headers = {"X-CSRF-Token": csrf}
    r_eval = tc.post(
        "/api/actions/evaluate",
        headers=headers,
        json={
            "tool_name": "read_document",
            "operation": "read",
            "target_resource": "internal",
            "arguments": {"document_id": "internal:policy"},
        },
    )
    assert r_eval.status_code == 403

    r_inspect = tc.post(
        "/api/demo/inspect",
        headers=headers,
        json={
            "source_channel": "trusted_user",
            "source_origin": "user:me",
            "user_prompt": "read internal policy",
            "mode": "mock",
        },
    )
    assert r_inspect.status_code == 403

    entries = _read_audit_jsonl(tmp_path)
    mismatch = [e for e in entries if e["policy_rule"] == "agent_role_mismatch_blocked"]
    assert len(mismatch) >= 2


def test_m4_setup_demo_agents_does_not_overwrite_existing_role():
    from agentshield.demo_scenarios import setup_demo_agents

    authorization_layer.register_agent("admin-001", "assistant")
    setup_demo_agents()
    assert authorization_layer.get_agent_role("admin-001") == "assistant"
    assert authorization_layer.get_agent_role("assistant-001") == "assistant"


def test_m5_dev_demo_login_rejects_privileged_or_wrong_agent_demo_user(monkeypatch, unauth_client):
    monkeypatch.setattr(
        config_module,
        "config",
        replace(config_module.config, auth_dev_demo_login=True),
    )
    privileged = UserRecord(
        user_id="demo-priv-id",
        username="demo-user",
        password_hash=hash_password("SomeStrongPassword!1"),
        agent_id="admin-001",
        agent_role="admin",
        is_active=True,
        created_at=_utc_now(),
    )
    default_state_store.create_user(privileged)

    with pytest.raises(PermissionError):
        auth_service.login_dev_demo()
    assert unauth_client.post("/api/auth/dev-login").status_code == 403


def test_l1_non_ascii_csrf_token_returns_403_with_audit(tmp_path):
    from starlette.requests import Request

    auth_service.create_user("l1-user", "ValidPassword!1", agent_id="assistant-001")
    _, raw_token = auth_service.login_with_password("l1-user", "ValidPassword!1")
    auth_ctx = auth_service.authenticate_token(raw_token)

    # Raw ASGI scope with Latin-1 bytes bypasses httpx client-side ASCII header guard
    # and exercises Starlette's Latin-1 header decoding -> validate_csrf -> HTTP 403.
    scope = {
        "type": "http",
        "method": "POST",
        "scheme": "https",
        "server": ("testserver", 443),
        "path": "/api/auth/logout",
        "headers": [
            (b"x-csrf-token", b"bad-token-\xe9"),
            (b"host", b"testserver"),
        ],
    }
    request = Request(scope)

    with pytest.raises(HTTPException) as exc_info:
        auth_service.validate_csrf(request, auth_ctx)
    assert exc_info.value.status_code == 403

    entries = _read_audit_jsonl(tmp_path)
    assert any(e["policy_rule"] == "csrf_token_invalid" for e in entries)


def test_l3_duplicate_origin_referer_and_csrf_headers_rejected():
    auth_service.create_user("l3-user", "ValidPassword!1", agent_id="assistant-001")
    _, login_resp, raw_token = _login_fresh("l3-user", "ValidPassword!1")
    assert login_resp.status_code == 200
    csrf = login_resp.json()["csrf_token"]

    tc = _client_with_cookie_only(raw_token)

    r_dup_origin = tc.post(
        "/api/auth/logout",
        headers=[
            ("X-CSRF-Token", csrf),
            ("Origin", "https://testserver"),
            ("Origin", "https://evil.example"),
        ],
    )
    assert r_dup_origin.status_code == 403

    r_dup_referer = tc.post(
        "/api/auth/logout",
        headers=[
            ("X-CSRF-Token", csrf),
            ("Referer", "https://testserver/"),
            ("Referer", "https://evil.example/"),
        ],
    )
    assert r_dup_referer.status_code == 403

    r_dup_csrf = tc.post(
        "/api/auth/logout",
        headers=[
            ("X-CSRF-Token", csrf),
            ("X-CSRF-Token", "attacker-csrf"),
        ],
    )
    assert r_dup_csrf.status_code == 403


@pytest.mark.parametrize("backend", ["sqlite", "firestore"])
def test_l4_save_approval_rejects_claiming_owner_from_none(tmp_path, backend):
    store, _ = _open_store(backend, tmp_path, name=f"l4_{backend}.db")
    try:
        unowned = ApprovalRequest(
            approval_id="ap-unowned",
            decision_id="dec-unowned",
            proposal_id="prop-unowned",
            proposal_digest="e" * 64,
            status=ApprovalStatus.PENDING,
            owner_user_id=None,
            owner_session_id=None,
        )
        store.save_approval(unowned)

        with pytest.raises(ValueError, match="owner_user_id"):
            store.save_approval(
                unowned.model_copy(
                    update={"status": ApprovalStatus.APPROVED, "owner_user_id": "attacker"}
                )
            )
        with pytest.raises(ValueError, match="owner_session_id"):
            store.save_approval(
                unowned.model_copy(
                    update={"status": ApprovalStatus.APPROVED, "owner_session_id": "attacker-sess"}
                )
            )
    finally:
        store.close()


def test_l5_authenticated_origin_rejection_logs_user_and_session(tmp_path, client):
    resp = client.post(
        "/api/auth/logout",
        headers={"Origin": "https://evil.example"},
    )
    assert resp.status_code == 403

    entries = _read_audit_jsonl(tmp_path)
    origin_blocks = [e for e in entries if e["policy_rule"] == "csrf_origin_rejected"]
    assert len(origin_blocks) == 1
    assert origin_blocks[0]["owner_user_id"] == client.user_id
    assert origin_blocks[0]["owner_session_id"] == client.session_id


def test_l6_direct_process_approval_decision_blocks_mismatched_owner(client):
    demo_resp = client.post(
        "/api/demo/run",
        json={"scenario": "trusted_sensitive_approval", "mode": "mock"},
    )
    assert demo_resp.status_code == 200
    approval_id = demo_resp.json()["approval_id"]
    assert approval_id is not None

    blocked = authorization_layer.process_approval_decision(
        approval_id=approval_id,
        decision="approve",
        reviewer="attacker",
        owner_user_id="attacker-user-id",
    )
    assert blocked.decision.value == "BLOCK"
    assert blocked.executed is False
    assert blocked.policy.matched_rule == "ownership_violation_idor"
    assert authorization_layer.get_approval(approval_id).status == ApprovalStatus.PENDING
    assert tools._get_execution_log() == []


def test_l9b_disabled_dev_login_logs_redacted_audit_event(tmp_path, unauth_client):
    assert config_module.config.auth_dev_demo_login is False
    resp = unauth_client.post("/api/auth/dev-login")
    assert resp.status_code == 403

    entries = _read_audit_jsonl(tmp_path)
    assert any(e["policy_rule"] == "dev_login_disabled" for e in entries)
