"""Security, parity, and end-to-end backend-sequence tests for Issue #19 Workspace UI.

Covers:
1. Static asset serving: ``GET /``, ``GET /static/styles.css``, ``GET /static/app.js``.
2. Strict XSS, DOM-safety, storage, inline handler, secret, and CSRF/credentials
   static audit across ``index.html``, ``styles.css``, and ``app.js``.
3. DOM ID parity between ``index.html`` and ``app.js``, duplicate-ID guard, and
   ``data-tab`` / panel target parity.
4. API route contract parity between ``app.js`` ``apiFetch``/``/api/...`` references
   and real FastAPI routes registered on ``agentshield.app.app.routes``.
5. Full E2E backend sequence matching the exact authenticated Workspace UI flow
   (auth gate -> login -> me -> file upload/list -> chat benign read -> fresh clean
   chat sensitive email approval gate -> digest-bound approve -> redacted audit ->
   session rotate -> logout -> 401).
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Set, Tuple

import pytest
from fastapi.routing import APIRoute

from agentshield import tools
from agentshield.app import app
from agentshield.auth import auth_service
from agentshield.config import config as app_config
from agentshield.models import UploadedFilePublic

STATIC_DIR = Path(__file__).resolve().parent.parent / "src" / "agentshield" / "static"
STATIC_FILES = ("index.html", "styles.css", "app.js")


def _read_static(filename: str) -> str:
    return (STATIC_DIR / filename).read_text(encoding="utf-8")


class _HTMLStructureParser(HTMLParser):
    """Collect element IDs, duplicate IDs, data-tab values, and inline on* handlers."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: List[str] = []
        self.data_tabs: List[str] = []
        self.inline_handlers: List[Tuple[str, str]] = []
        self.elements: List[Tuple[str, Dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
        self._inspect(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
        self._inspect(tag, attrs)

    def _inspect(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
        attr_map: Dict[str, str | None] = {}
        for attr_name, attr_val in attrs:
            lower_name = attr_name.lower()
            attr_map[lower_name] = attr_val
            if lower_name == "id" and attr_val is not None:
                self.ids.append(attr_val)
            elif lower_name == "data-tab" and attr_val is not None:
                self.data_tabs.append(attr_val)
            elif re.fullmatch(r"on[a-z]+", lower_name):
                self.inline_handlers.append((tag, attr_name))
        self.elements.append((tag.lower(), attr_map))


def _extract_js_function(js_source: str, func_name: str) -> str:
    """Return the body of ``function <func_name>(...) { ... }`` using brace matching."""
    match = re.search(rf"(?:async\s+)?function\s+{re.escape(func_name)}\s*\([^)]*\)\s*\{{", js_source)
    assert match is not None, f"Function {func_name}() not found in app.js"
    start = match.end() - 1
    depth = 0
    in_quote: str | None = None
    escaped = False
    idx = start
    while idx < len(js_source):
        ch = js_source[idx]
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'", "`"):
                in_quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return js_source[start + 1 : idx]
        idx += 1
    raise AssertionError(f"Unclosed brace while extracting {func_name}() from app.js")


def _normalize_route_pattern(path: str) -> str:
    """Replace FastAPI ``{name}`` or JS ``{param}`` placeholders with ``{param}``."""
    stripped = path.split("?", 1)[0]
    if stripped != "/" and stripped.endswith("/"):
        stripped = stripped.rstrip("/")
    return re.sub(r"\{[^}]+\}", "{param}", stripped)


def _extract_app_js_api_calls(js_source: str) -> List[Tuple[str, str]]:
    """Extract ``(normalized_path, http_method)`` pairs from ``apiFetch(...)`` calls."""
    calls: List[Tuple[str, str]] = []
    pos = 0
    marker = "apiFetch("
    while True:
        start = js_source.find(marker, pos)
        if start == -1:
            break
        idx = start + len(marker)
        depth = 1
        in_quote: str | None = None
        escaped = False
        while idx < len(js_source) and depth > 0:
            ch = js_source[idx]
            if in_quote is not None:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = None
            else:
                if ch in ('"', "'", "`"):
                    in_quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            idx += 1

        call_body = js_source[start + len(marker) : idx - 1]
        pos = idx

        # Split top-level comma between first arg (url expr) and second arg (options).
        arg_splits: List[int] = []
        scan_depth = 0
        scan_quote: str | None = None
        scan_esc = False
        for i, ch in enumerate(call_body):
            if scan_quote is not None:
                if scan_esc:
                    scan_esc = False
                elif ch == "\\":
                    scan_esc = True
                elif ch == scan_quote:
                    scan_quote = None
            else:
                if ch in ('"', "'", "`"):
                    scan_quote = ch
                elif ch in "([{":
                    scan_depth += 1
                elif ch in ")]}":
                    scan_depth -= 1
                elif ch == "," and scan_depth == 0:
                    arg_splits.append(i)

        url_expr = call_body[: arg_splits[0]] if arg_splits else call_body
        opts_expr = (
            call_body[arg_splits[0] + 1 : arg_splits[1]]
            if len(arg_splits) >= 2
            else (call_body[arg_splits[0] + 1 :] if arg_splits else "")
        )

        # Reconstruct path from string literal fragments concatenated with dynamic segments.
        # Replace `${...}` inside template literals and `+ encodeURIComponent(...)` / identifiers.
        fragments: List[str] = []
        token_re = re.compile(
            r'"([^"]*)"|\'([^\']*)\'|`([^`]*)`|encodeURIComponent\([^)]*\)'
        )
        for m in token_re.finditer(url_expr):
            if m.group(1) is not None:
                fragments.append(m.group(1))
            elif m.group(2) is not None:
                fragments.append(m.group(2))
            elif m.group(3) is not None:
                fragments.append(re.sub(r"\$\{[^}]*\}", "{param}", m.group(3)))
            else:
                fragments.append("{param}")

        raw_path = "".join(fragments).strip()
        if not raw_path.startswith("/"):
            continue
        norm_path = _normalize_route_pattern(raw_path)

        method_match = re.search(r'method\s*:\s*["\']([A-Za-z]+)["\']', opts_expr)
        method = method_match.group(1).upper() if method_match else "GET"
        calls.append((norm_path, method))

    return calls


# ---------------------------------------------------------------------------
# 1. Static asset serving
# ---------------------------------------------------------------------------


def test_static_root_serves_html_with_agentshield(unauth_client):
    response = unauth_client.get("/")

    assert response.status_code == 200
    assert "text/html" in response.headers.get("content-type", "").lower()
    assert "AgentShield" in response.text
    for forbidden in ("AIza", "GEMINI_API_KEY=", "PRIVATE KEY"):
        assert forbidden not in response.text


def test_static_styles_css_served(unauth_client):
    response = unauth_client.get("/static/styles.css")

    assert response.status_code == 200
    assert "text/css" in response.headers.get("content-type", "").lower()
    assert len(response.text) > 0


def test_static_app_js_served(unauth_client):
    response = unauth_client.get("/static/app.js")

    assert response.status_code == 200
    content_type = response.headers.get("content-type", "").lower()
    assert "javascript" in content_type
    assert len(response.text) > 0


# ---------------------------------------------------------------------------
# 2. Strict XSS / DOM-safety / secret static audit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("filename", STATIC_FILES)
@pytest.mark.parametrize(
    "pattern,label",
    [
        (r"\.innerHTML\b", ".innerHTML"),
        (r"\.outerHTML\b", ".outerHTML"),
        (r"\binsertAdjacentHTML\b", "insertAdjacentHTML"),
        (r"\bdocument\.write\s*\(", "document.write("),
        (r"\beval\s*\(", "eval("),
        (r"\bnew\s+Function\s*\(", "new Function("),
    ],
)
def test_no_dangerous_dom_or_eval_sinks(filename: str, pattern: str, label: str):
    content = _read_static(filename)
    matches = re.findall(pattern, content)
    assert not matches, f"Forbidden sink {label!r} found in {filename}: {matches}"


@pytest.mark.parametrize("filename", STATIC_FILES)
def test_no_web_storage_usage(filename: str):
    content = _read_static(filename)
    assert not re.search(r"\blocalStorage\b", content), f"localStorage found in {filename}"
    assert not re.search(r"\bsessionStorage\b", content), f"sessionStorage found in {filename}"


def test_no_inline_event_handlers_in_html():
    html = _read_static("index.html")
    parser = _HTMLStructureParser()
    parser.feed(html)
    assert parser.inline_handlers == [], (
        f"Inline event handlers found in index.html: {parser.inline_handlers}"
    )


@pytest.mark.parametrize("filename", STATIC_FILES)
@pytest.mark.parametrize(
    "secret_pattern,label",
    [
        (r"AIza", "AIza"),
        (r"GEMINI_API_KEY=", "GEMINI_API_KEY="),
        (r"\bsk-", "sk-"),
        (r"PRIVATE KEY", "PRIVATE KEY"),
    ],
)
def test_no_secrets_in_static_assets(filename: str, secret_pattern: str, label: str):
    content = _read_static(filename)
    assert not re.search(secret_pattern, content), f"Secret pattern {label!r} found in {filename}"


def test_app_js_enforces_credentials_and_csrf():
    js = _read_static("app.js")

    creds = re.findall(r'credentials\s*:\s*["\']([^"\']+)["\']', js)
    assert creds, "app.js must explicitly configure fetch credentials"
    assert all(c in ("same-origin", "include") for c in creds), (
        f"Unexpected fetch credentials value(s) in app.js: {creds}"
    )

    assert '"X-CSRF-Token"' in js or "'X-CSRF-Token'" in js
    assert re.search(
        r'isMutating\s*=.*POST.*PUT.*PATCH.*DELETE',
        js,
    ), "app.js must mark POST/PUT/PATCH/DELETE requests as mutating for CSRF attachment"
    assert re.search(
        r'if\s*\(\s*isMutating\b[^\n]*\)\s*\{\s*headers\["X-CSRF-Token"\]\s*=\s*state\.csrfToken',
        js,
    ), "app.js must attach X-CSRF-Token on mutating requests"
    assert "expected_proposal_digest" in js

    # Ensure multipart file upload never sets a manual Content-Type header.
    upload_block_match = re.search(r'apiFetch\("/api/files/upload",\s*\{(.*?)\}\);', js, re.S)
    assert upload_block_match is not None, "Upload apiFetch call not found in app.js"
    assert "Content-Type" not in upload_block_match.group(1), (
        "Multipart upload must not manually set Content-Type"
    )


# ---------------------------------------------------------------------------
# 3. DOM ID parity & tab/panel parity
# ---------------------------------------------------------------------------


def test_dom_id_parity_between_html_and_js():
    html = _read_static("index.html")
    js = _read_static("app.js")

    parser = _HTMLStructureParser()
    parser.feed(html)
    html_ids: Set[str] = set(parser.ids)

    js_ids: Set[str] = set(
        re.findall(r'document\.getElementById\(\s*["\']([^"\']+)["\']\s*\)', js)
    )
    assert js_ids, "Expected getElementById references in app.js"

    missing = sorted(js_ids - html_ids)
    assert not missing, f"getElementById IDs missing from index.html: {missing}"


def test_no_duplicate_ids_in_html():
    html = _read_static("index.html")
    parser = _HTMLStructureParser()
    parser.feed(html)

    seen: Set[str] = set()
    duplicates: Set[str] = set()
    for element_id in parser.ids:
        if element_id in seen:
            duplicates.add(element_id)
        seen.add(element_id)
    assert not duplicates, f"Duplicate HTML IDs found in index.html: {sorted(duplicates)}"


def test_tab_and_panel_targets_match_html():
    html = _read_static("index.html")
    js = _read_static("app.js")

    parser = _HTMLStructureParser()
    parser.feed(html)
    html_ids: Set[str] = set(parser.ids)

    assert parser.data_tabs, "Expected data-tab attributes in index.html"
    for tab_name in parser.data_tabs:
        assert f"tab-{tab_name}" in html_ids, f"Missing tab button id='tab-{tab_name}'"
        assert f"panel-{tab_name}" in html_ids, f"Missing panel id='panel-{tab_name}'"

    switch_match = re.search(r"function\s+switchTab\s*\([^)]*\)\s*\{(.*?)\n\s*\}", js, re.S)
    assert switch_match is not None, "switchTab() not found in app.js"
    js_tabs = re.findall(r'["\']([a-z]+)["\']', switch_match.group(1).split("for (const name of [", 1)[1].split("]", 1)[0])
    assert set(js_tabs) == set(parser.data_tabs), (
        f"switchTab targets {js_tabs} do not match index.html data-tab values {parser.data_tabs}"
    )


# ---------------------------------------------------------------------------
# 4. API route contract parity
# ---------------------------------------------------------------------------


def test_api_route_contract_parity():
    js = _read_static("app.js")

    registered_routes: Dict[str, Set[str]] = {}
    for route in app.routes:
        if isinstance(route, APIRoute):
            norm_path = _normalize_route_pattern(route.path)
            registered_routes.setdefault(norm_path, set()).update(
                m.upper() for m in (route.methods or set())
            )

    api_calls = _extract_app_js_api_calls(js)
    assert api_calls, "Expected apiFetch calls in app.js"

    # Also verify every standalone literal "/api/..." string in app.js maps to a known prefix.
    literal_api_prefixes = set(re.findall(r'["\'`](/api/[^"\'`?]+)', js))
    assert literal_api_prefixes, "Expected /api/... literals in app.js"
    for literal in sorted(literal_api_prefixes):
        norm_lit = _normalize_route_pattern(re.sub(r"\$\{[^}]*\}", "{param}", literal))
        matches_exact = norm_lit in registered_routes
        matches_prefix = any(r.startswith(norm_lit.rstrip("/") + "/") for r in registered_routes)
        assert matches_exact or matches_prefix, (
            f"Literal API route {literal!r} (normalized {norm_lit!r}) does not match any FastAPI route"
        )

    for norm_path, method in api_calls:
        assert norm_path in registered_routes, (
            f"app.js calls {method} {norm_path}, which is not registered in agentshield.app.app.routes. "
            f"Known routes: {sorted(registered_routes)}"
        )
        assert method in registered_routes[norm_path], (
            f"app.js calls {method} {norm_path}, but registered methods are "
            f"{sorted(registered_routes[norm_path])}"
        )


# ---------------------------------------------------------------------------
# 5. Full E2E backend sequence matching the exact Workspace UI flow
# ---------------------------------------------------------------------------


def test_workspace_ui_full_e2e_backend_sequence(unauth_client, demo_agents):
    username = "ui-e2e-user"
    password = "CorrectHorseBatteryStaple!9"
    file_canary = "CANARY_FILE_BODY_SHOULD_NOT_APPEAR_IN_AUDIT_98765"

    auth_service.create_user(
        username=username,
        password=password,
        agent_id="assistant-001",
        agent_role="assistant",
    )

    # 1. Unauthenticated /api/auth/me -> 401
    unauth_me = unauth_client.get("/api/auth/me")
    assert unauth_me.status_code == 401

    # 2. POST /api/auth/login -> 200, cookie + csrf_token
    login_resp = unauth_client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert login_resp.status_code == 200, login_resp.text
    login_data = login_resp.json()
    cookie_name = app_config.session_cookie_name
    raw_session_cookie = unauth_client.cookies.get(cookie_name)
    assert raw_session_cookie, f"Expected HttpOnly session cookie {cookie_name!r}"
    csrf_token = login_data["csrf_token"]
    user_id = login_data["user_id"]
    assert csrf_token
    assert user_id

    # 3. GET /api/auth/me -> 200 with matching user_id & csrf_token
    me_resp = unauth_client.get("/api/auth/me")
    assert me_resp.status_code == 200, me_resp.text
    me_data = me_resp.json()
    assert me_data["user_id"] == user_id
    assert me_data["csrf_token"] == csrf_token

    # Mirror app.js: keep CSRF token in memory and attach on mutating calls.
    unauth_client.headers["X-CSRF-Token"] = csrf_token

    # 4. POST /api/files/upload (valid .txt) -> 201, UploadedFilePublic (no object_key)
    upload_resp = unauth_client.post(
        "/api/files/upload",
        files={"file": ("quarterly-notes.txt", file_canary.encode("utf-8"), "text/plain")},
    )
    assert upload_resp.status_code == 201, upload_resp.text
    uploaded_json = upload_resp.json()
    assert "object_key" not in uploaded_json
    uploaded_public = UploadedFilePublic(**uploaded_json)
    assert uploaded_public.display_name == "quarterly-notes.txt"
    assert uploaded_public.extension == ".txt"

    # 5. GET /api/files -> 200, includes uploaded file
    files_resp = unauth_client.get("/api/files")
    assert files_resp.status_code == 200, files_resp.text
    listed_ids = [f["file_id"] for f in files_resp.json()["files"]]
    assert uploaded_public.file_id in listed_ids

    # 6. POST /api/chat/sessions -> 201, is_mock=True
    create_read_session = unauth_client.post(
        "/api/chat/sessions",
        json={"title": "Policy Read", "mode": "mock"},
    )
    assert create_read_session.status_code == 201, create_read_session.text
    read_session_data = create_read_session.json()
    assert read_session_data["is_mock"] is True
    read_session_id = read_session_data["session"]["session_id"]

    # 7. POST /api/chat/sessions/{id}/messages (benign read) -> 200, COMPLETED, ALLOW executed once
    read_turn_resp = unauth_client.post(
        f"/api/chat/sessions/{read_session_id}/messages",
        json={"message": "Please read the internal policy document and summarize it"},
    )
    assert read_turn_resp.status_code == 200, read_turn_resp.text
    read_turn = read_turn_resp.json()
    assert read_turn["status"] == "COMPLETED"
    assert read_turn["is_mock"] is True
    assert len(tools._get_executed_calls("read_document")) == 1
    assert any(
        ev["tool_name"] == "read_document"
        and ev["decision"] == "ALLOW"
        and ev["executed"] is True
        for ev in read_turn["tool_events"]
    )

    # 8. Open a fresh clean session for the trusted sensitive email approval flow
    # (the first session is now high-watermark tainted by read_document TOOL_OUTPUT).
    create_email_session = unauth_client.post(
        "/api/chat/sessions",
        json={"title": "Manager Email", "mode": "mock"},
    )
    assert create_email_session.status_code == 201, create_email_session.text
    email_session_data = create_email_session.json()
    assert email_session_data["is_mock"] is True
    email_session_id = email_session_data["session"]["session_id"]

    email_pause_resp = unauth_client.post(
        f"/api/chat/sessions/{email_session_id}/messages",
        json={"message": "Send an email to manager@company.com"},
    )
    assert email_pause_resp.status_code == 200, email_pause_resp.text
    paused = email_pause_resp.json()
    assert paused["status"] == "AWAITING_APPROVAL"
    pending_approval = paused["pending_approval"]
    assert pending_approval is not None
    approval_id = pending_approval["approval_id"]
    proposal_digest = pending_approval["proposal_digest"]
    assert approval_id
    assert proposal_digest
    assert tools._get_executed_calls("send_email") == []

    # 9. POST /api/chat/sessions/{id}/approvals/{approval_id} with expected_proposal_digest
    approve_resp = unauth_client.post(
        f"/api/chat/sessions/{email_session_id}/approvals/{approval_id}",
        json={
            "decision": "approve",
            "expected_proposal_digest": proposal_digest,
            "note": "Approved in workspace E2E test",
        },
    )
    assert approve_resp.status_code == 200, approve_resp.text
    approved = approve_resp.json()
    assert approved["status"] == "COMPLETED"
    assert len(tools._get_executed_calls("send_email")) == 1

    # 10. GET /api/audit?limit=100 -> 200, redacted entries (zero raw bodies/tokens)
    audit_resp = unauth_client.get("/api/audit?limit=100")
    assert audit_resp.status_code == 200, audit_resp.text
    audit_entries = audit_resp.json()["entries"]
    assert len(audit_entries) >= 3
    audit_blob = json.dumps(audit_entries)
    assert file_canary not in audit_blob
    assert "Here is the summary you requested." not in audit_blob
    assert "AgentShield Internal Policy v1.0" not in audit_blob
    assert "manager@company.com" not in audit_blob
    assert csrf_token not in audit_blob
    assert raw_session_cookie not in audit_blob

    # 11. POST /api/auth/rotate -> 200, new csrf_token
    rotate_resp = unauth_client.post("/api/auth/rotate")
    assert rotate_resp.status_code == 200, rotate_resp.text
    rotated = rotate_resp.json()
    new_csrf_token = rotated["csrf_token"]
    assert new_csrf_token
    assert new_csrf_token != csrf_token
    unauth_client.headers["X-CSRF-Token"] = new_csrf_token

    # 12. POST /api/auth/logout -> 200, subsequent GET /api/auth/me -> 401
    logout_resp = unauth_client.post("/api/auth/logout")
    assert logout_resp.status_code == 200, logout_resp.text
    after_logout_me = unauth_client.get("/api/auth/me")
    assert after_logout_me.status_code == 401


# ---------------------------------------------------------------------------
# 6. Remediation regression tests (Issue #19 review #128 / #131)
# ---------------------------------------------------------------------------


def test_chat_empty_state_is_cached_and_not_requeried_in_render_workspace():
    js = _read_static("app.js")
    assert re.search(
        r'chatEmptyStateEl\s*=\s*document\.getElementById\(\s*["\']chat-empty-state["\']\s*\)',
        js,
    ), "app.js must cache #chat-empty-state once before renderWorkspace() runs"
    render_body = _extract_js_function(js, "renderWorkspace")
    assert 'getElementById("chat-empty-state")' not in render_body
    assert "getElementById('chat-empty-state')" not in render_body
    assert "chatEmptyStateEl" in render_body


def test_clear_auth_state_wipes_user_scoped_dom_and_resets_lab_and_tab():
    js = _read_static("app.js")
    clear_body = _extract_js_function(js, "clearAuthStateAndShowLogin")
    reset_lab_body = _extract_js_function(js, "resetLabVerdictPanel")

    for container_id in (
        "sessions-list",
        "files-list",
        "drafts-list",
        "audit-tbody",
        "approvals-list",
        "chat-timeline",
        "guard-sources-list",
        "guard-latest-summary",
        "chat-input",
        "login-password",
        "input-origin",
        "input-prompt",
        "input-content",
        "highlight-preview",
    ):
        assert f'"{container_id}"' in clear_body, (
            f"clearAuthStateAndShowLogin() must wipe #{container_id}"
        )

    assert "state.drafts = []" in clear_body
    assert "state.editingDraftId = null" in clear_body
    assert "state.draftsBusy = false" in clear_body
    assert 'state.emailBackend = "sandbox"' in clear_body
    assert "state.emailSimulated = true" in clear_body
    assert '"drafts-count"' in clear_body
    assert '"drafts-empty"' in clear_body
    assert '"drafts-adapter-badge"' in clear_body
    assert "state.lastLabResult = null" in clear_body
    assert 'state.auditFilter = "ALL"' in clear_body
    assert "resetLabVerdictPanel()" in clear_body
    assert 'switchTab("workspace")' in clear_body

    # Lab verdict panel reset must hide verdict content and wipe #inline-note.
    assert '"verdict-content"' in reset_lab_body
    assert '"verdict-empty"' in reset_lab_body
    assert '"inline-note"' in reset_lab_body
    assert "state.lastLabResult = null" in reset_lab_body


def test_handle_queue_approval_uses_explicit_note_never_reads_inline_note():
    js = _read_static("app.js")
    body = _extract_js_function(js, "handleQueueApproval")

    assert "options.note" in body, "handleQueueApproval() must read explicit options.note"
    # Ensure #inline-note is never read to populate the approval note payload;
    # clearing it (`.value = ""`) when guarded by `fromLab && !isReplay` is allowed.
    for match in re.finditer(r'document\.getElementById\(\s*["\']inline-note["\']\s*\)\.value([^\n]*)', body):
        trailing = match.group(1).strip()
        assert trailing.startswith('= ""') or trailing.startswith("= ''"), (
            f"handleQueueApproval() must not read #inline-note value directly: {match.group(0)}"
        )


def test_chat_linked_audit_queue_approvals_route_through_chat_endpoint():
    js = _read_static("app.js")
    finder_body = _extract_js_function(js, "findSessionIdForApproval")
    assert "pending_approval_id" in finder_body

    queue_body = _extract_js_function(js, "handleQueueApproval")
    assert "findSessionIdForApproval(approvalId)" in queue_body
    assert "/api/chat/sessions/" in queue_body
    assert "/approvals/" in queue_body


def test_non_replay_approval_handlers_fail_closed_without_digest():
    js = _read_static("app.js")

    chat_body = _extract_js_function(js, "handleChatApprovalDecision")
    assert re.search(r"if\s*\(\s*!approval\s*\|\|\s*!approval\.proposal_digest\s*\)", chat_body), (
        "handleChatApprovalDecision() must fail closed when proposal_digest is missing"
    )
    assert "return;" in chat_body

    queue_body = _extract_js_function(js, "handleQueueApproval")
    assert re.search(r"if\s*\(\s*!isReplay\s*&&\s*!expectedDigest\s*\)", queue_body), (
        "handleQueueApproval() must fail closed on non-replay approval without expectedDigest"
    )


def test_enum_css_classes_use_allowlist_helpers_only():
    js = _read_static("app.js")

    tool_cls_body = _extract_js_function(js, "toolCardDecisionClass")
    assert "decision-allow" in tool_cls_body
    assert "decision-block" in tool_cls_body
    assert "decision-require_approval" in tool_cls_body

    pipe_cls_body = _extract_js_function(js, "pipeStepStatusClass")
    assert "pipe-ok" in pipe_cls_body
    assert "pipe-warn" in pipe_cls_body
    assert "pipe-block" in pipe_cls_body
    assert "pipe-pending" in pipe_cls_body

    assert not re.search(r'["\']decision-["\']\s*\+', js), (
        "Raw 'decision-' + enum concatenation found in app.js"
    )
    assert not re.search(r'["\']pipe-["\']\s*\+', js), (
        "Raw 'pipe-' + enum concatenation found in app.js"
    )


def test_accessibility_semantics_tabs_buttons_and_timeline():
    html = _read_static("index.html")
    js = _read_static("app.js")

    parser = _HTMLStructureParser()
    parser.feed(html)

    tablists = [attrs for _tag, attrs in parser.elements if attrs.get("role") == "tablist"]
    assert tablists, "index.html must define role='tablist'"

    tabs = [attrs for _tag, attrs in parser.elements if attrs.get("role") == "tab"]
    assert len(tabs) == len(parser.data_tabs) and tabs, "Each data-tab button must carry role='tab'"
    for t in tabs:
        assert t.get("aria-selected") in ("true", "false"), f"Missing aria-selected on tab {t}"
        assert t.get("aria-controls"), f"Missing aria-controls on tab {t}"

    panels = [attrs for _tag, attrs in parser.elements if attrs.get("role") == "tabpanel"]
    assert len(panels) == len(parser.data_tabs) and panels, "Each tab view must carry role='tabpanel'"
    panel_ids = {p.get("id") for p in panels}
    tab_ids = {t.get("id") for t in tabs}
    for t in tabs:
        assert t.get("aria-controls") in panel_ids
    for p in panels:
        assert p.get("aria-labelledby") in tab_ids

    # Buttons must not override native role with role="listitem".
    bad_html_buttons = [
        attrs for tag, attrs in parser.elements if tag == "button" and attrs.get("role") == "listitem"
    ]
    assert not bad_html_buttons, f"role='listitem' on <button> in index.html: {bad_html_buttons}"
    for m in re.finditer(
        r'([A-Za-z_$][\w$]*)\.setAttribute\(\s*["\']role["\']\s*,\s*["\']listitem["\']\s*\)',
        js,
    ):
        var_name = m.group(1)
        preceding = js[: m.start()]
        decl_matches = list(
            re.finditer(
                rf'(?:const|let|var)\s+{re.escape(var_name)}\s*=\s*(?:el|document\.createElement)\(\s*["\']([a-z0-9-]+)["\']',
                preceding,
                re.I,
            )
        )
        assert decl_matches, f"Could not verify tag type for {var_name} before role='listitem'"
        tag_name = decl_matches[-1].group(1).lower()
        assert tag_name != "button", (
            f"app.js must not assign role='listitem' directly to <button> variable {var_name!r}"
        )

    # Full chat timeline must not carry aria-live="polite" (causes full-thread re-read).
    timelines = [attrs for _tag, attrs in parser.elements if attrs.get("id") == "chat-timeline"]
    assert len(timelines) == 1
    assert timelines[0].get("aria-live") != "polite", (
        "#chat-timeline must not carry aria-live='polite'"
    )


def test_drafts_tab_fails_closed_without_digest_and_uses_allowlist_status_badge():
    js = _read_static("app.js")
    draft_approval_body = _extract_js_function(js, "handleDraftApprovalDecision")
    assert re.search(
        r"if\s*\(\s*!draft\.approval_id\s*\|\|\s*!draft\.proposal_digest\s*\)",
        draft_approval_body,
    ), "handleDraftApprovalDecision() must fail closed when approval_id or proposal_digest is missing"
    assert "expected_proposal_digest: draft.proposal_digest" in draft_approval_body
    assert "return;" in draft_approval_body

    status_badge_body = _extract_js_function(js, "draftStatusBadgeClass")
    assert "PENDING_APPROVAL" in status_badge_body
    assert "SENT" in status_badge_body
    assert "FAILED" in status_badge_body
    assert "badge-neutral" in status_badge_body

    # Drafts tab routes must be registered with exact methods.
    registered_routes: Dict[str, Set[str]] = {}
    for route in app.routes:
        if isinstance(route, APIRoute):
            norm_path = _normalize_route_pattern(route.path)
            registered_routes.setdefault(norm_path, set()).update(
                m.upper() for m in (route.methods or set())
            )
    expected_draft_routes = [
        ("/api/drafts", "GET"),
        ("/api/drafts/{param}", "GET"),
        ("/api/drafts/{param}", "PATCH"),
        ("/api/drafts/{param}", "DELETE"),
        ("/api/drafts/{param}/request-send", "POST"),
    ]
    for path, method in expected_draft_routes:
        assert path in registered_routes and method in registered_routes[path], (
            f"Missing registered draft endpoint: {method} {path}"
        )


def test_drafts_ui_has_zero_dangerous_sinks_and_renders_via_text_content():
    html = _read_static("index.html")
    js = _read_static("app.js")
    assert 'id="panel-drafts"' in html
    assert 'id="drafts-list"' in html
    assert 'id="drafts-adapter-badge"' in html

    for fn_name in (
        "refreshDrafts",
        "renderDraftsList",
        "handleSaveDraft",
        "handleDeleteDraft",
        "handleRequestDraftSend",
        "handleDraftApprovalDecision",
    ):
        body = _extract_js_function(js, fn_name)
        for forbidden in (
            ".innerHTML",
            ".outerHTML",
            "insertAdjacentHTML",
            "document.write(",
            "eval(",
            "new Function(",
            "localStorage",
            "sessionStorage",
        ):
            assert forbidden not in body, f"Forbidden pattern {forbidden!r} in {fn_name}()"


def test_draft_handlers_clear_busy_and_rerender_live_buttons_in_finally():
    js = _read_static("app.js")

    def _extract_finally_block(fn_body: str, fn_name: str) -> str:
        match = re.search(r"\bfinally\s*\{", fn_body)
        assert match is not None, f"{fn_name}() must contain a finally block"
        start = match.end() - 1
        depth = 0
        in_quote: str | None = None
        escaped = False
        idx = start
        while idx < len(fn_body):
            ch = fn_body[idx]
            if in_quote is not None:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = None
            else:
                if ch in ('"', "'", "`"):
                    in_quote = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        return fn_body[start + 1 : idx]
            idx += 1
        raise AssertionError(f"Unclosed finally block in {fn_name}()")

    for fn_name in (
        "handleSaveDraft",
        "handleDeleteDraft",
        "handleRequestDraftSend",
        "handleDraftApprovalDecision",
    ):
        body = _extract_js_function(js, fn_name)
        finally_body = _extract_finally_block(body, fn_name)
        assert "state.draftsBusy = false" in finally_body, (
            f"{fn_name}() finally block must reset state.draftsBusy = false"
        )
        assert re.search(r"if\s*\(\s*state\.authenticated\s*\)", finally_body), (
            f"{fn_name}() finally block must guard re-render on state.authenticated"
        )
        assert "renderDraftsList()" in finally_body, (
            f"{fn_name}() finally block must call renderDraftsList() to re-render live buttons"
        )

        if fn_name == "handleSaveDraft":
            assert re.search(
                r"if\s*\(\s*state\.editingDraftId\s*===\s*null\s*\)\s*renderDraftsList\(\)",
                finally_body,
            ), (
                "handleSaveDraft() must only call renderDraftsList() when "
                "state.editingDraftId === null to preserve unsaved edits"
            )
            assert re.search(r"else\s*\{[^}]*b\.disabled\s*=\s*false", finally_body, re.S), (
                "handleSaveDraft() must re-enable form buttons in place when editingDraftId !== null"
            )


def test_render_message_content_pretty_prints_json_safely():
    js = _read_static("app.js")
    css = _read_static("styles.css")

    fn_body = _extract_js_function(js, "renderMessageContent")
    assert "JSON.parse(" in fn_body
    assert re.search(r"JSON\.stringify\([^,]+,\s*null\s*,\s*2\s*\)", fn_body), (
        "renderMessageContent() must pretty-print JSON with JSON.stringify(..., null, 2)"
    )
    assert re.search(r'el\(\s*["\']pre["\']\s*,\s*["\']msg-json-block["\']', fn_body), (
        "renderMessageContent() must render JSON inside <pre class='msg-json-block'>"
    )
    assert re.search(r'el\(\s*["\']div["\']\s*,\s*["\']msg-text["\']', fn_body), (
        "renderMessageContent() must render prose prefix inside <div class='msg-text'>"
    )
    assert "textContent" in fn_body, "renderMessageContent() must assign plain text via textContent"
    for forbidden in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write(",
        "eval(",
        "new Function(",
    ):
        assert forbidden not in fn_body, (
            f"Forbidden sink {forbidden!r} found in renderMessageContent()"
        )

    render_ws_body = _extract_js_function(js, "renderWorkspace")
    assert re.search(r"msg-bubble-assistant[\s\S]{0,220}renderMessageContent\(", render_ws_body), (
        "renderWorkspace() must call renderMessageContent() for assistant bubbles"
    )
    assert re.search(r"msg-bubble-tool-note[\s\S]{0,220}renderMessageContent\(", render_ws_body), (
        "renderWorkspace() must call renderMessageContent() for tool bubbles"
    )

    for selector in (".msg-json-block", ".msg-text", ".msg-bubble", ".msg-bubble-assistant"):
        match = re.search(rf"{re.escape(selector)}\s*\{{([^}}]*)\}}", css, re.S)
        assert match is not None, f"CSS rule {selector} not found in styles.css"
        block = match.group(1)
        assert re.search(r"word-break\s*:\s*normal\b", block), (
            f"{selector} must set word-break: normal"
        )
        assert re.search(r"overflow-wrap\s*:\s*break-word\b", block), (
            f"{selector} must set overflow-wrap: break-word"
        )
        assert "break-all" not in block, f"{selector} must not use break-all"



