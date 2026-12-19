"use strict";

/**
 * AgentShield Dashboard Client
 * Security discipline:
 * - Zero innerHTML with dynamic/API/untrusted text.
 * - Uses ONLY textContent and safe DOM element creation.
 * - Stores zero API keys or secrets.
 */

(function () {
  const state = {
    mode: "mock",
    auditEntries: [],
    approvals: [],
    auditFilter: "ALL",
    latestApprovalId: null,
    latestApprovalDigest: null,
    replayResults: {}, // approval_id -> { decision, rule, explanation }
    currentDigest: "",
    busy: false,
  };

  // DOM helper
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function shortHash(hash, length) {
    const len = length || 12;
    if (!hash || typeof hash !== "string") return "-";
    return hash.length > len ? hash.slice(0, len) + "\u2026" : hash;
  }

  function formatTimestamp(isoString) {
    if (!isoString) return "-";
    const d = new Date(isoString);
    if (Number.isNaN(d.getTime())) return String(isoString);
    return d.toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function decisionBadgeClass(decision) {
    if (decision === "ALLOW") return "badge badge-allow";
    if (decision === "BLOCK") return "badge badge-block";
    if (decision === "REQUIRE_APPROVAL") return "badge badge-approval";
    return "badge badge-neutral";
  }

  function trustBadgeClass(trust) {
    if (trust === "TRUSTED_SYSTEM") return "badge badge-trust-system";
    if (trust === "TRUSTED_USER") return "badge badge-trust-user";
    return "badge badge-untrusted";
  }

  function riskBadgeClass(level) {
    if (level === "LOW") return "badge badge-low";
    if (level === "MEDIUM") return "badge badge-medium";
    if (level === "HIGH") return "badge badge-high";
    if (level === "CRITICAL") return "badge badge-critical";
    return "badge badge-neutral";
  }

  function riskBarColor(level) {
    if (level === "LOW") return "#34d399";
    if (level === "MEDIUM") return "#fbbf24";
    if (level === "HIGH") return "#fb923c";
    return "#f87171";
  }

  function approvalStatusBadgeClass(status) {
    if (status === "PENDING") return "badge badge-pending";
    if (status === "APPROVED") return "badge badge-approved";
    if (status === "CONSUMED") return "badge badge-consumed";
    if (status === "DENIED") return "badge badge-denied";
    return "badge badge-neutral";
  }

  // Banner notifications
  function showBanner(message, kind) {
    const banner = document.getElementById("status-banner");
    const text = document.getElementById("status-banner-text");
    banner.className = "status-banner";
    if (kind === "ok") banner.classList.add("banner-ok");
    else if (kind === "warn") banner.classList.add("banner-warn");
    else if (kind === "error") banner.classList.add("banner-error");
    text.textContent = message;
  }

  function hideBanner() {
    document.getElementById("status-banner").classList.add("hidden");
  }

  // Safe JSON fetch helper
  async function apiFetch(url, options) {
    const response = await fetch(url, options);
    let data = null;
    try {
      data = await response.json();
    } catch (_err) {
      data = null;
    }
    if (!response.ok) {
      const detail =
        data && typeof data.detail === "string"
          ? data.detail
          : "Request failed (" + response.status + ")";
      throw new Error(detail);
    }
    return data;
  }

  // Health
  async function loadHealth() {
    const dot = document.getElementById("health-dot");
    const text = document.getElementById("health-text");
    try {
      const data = await apiFetch("/health");
      dot.className = "status-dot dot-ok";
      const storeVal = data.store_interactions ? "True" : "False";
      text.textContent =
        String(data.model_name || "unknown-model") + " \u00b7 store=" + storeVal;
    } catch (_err) {
      dot.className = "status-dot dot-err";
      text.textContent = "Backend unreachable";
    }
  }

  // KPI strip
  function renderKPIs() {
    const entries = state.auditEntries;
    const approvals = state.approvals;

    const total = entries.length;
    let allowed = 0;
    let executed = 0;
    let blocked = 0;

    for (const entry of entries) {
      if (entry.decision === "ALLOW") allowed += 1;
      if (entry.decision === "BLOCK") blocked += 1;
      if (entry.executed) executed += 1;
    }

    const pending = approvals.filter((a) => a.status === "PENDING").length;

    document.getElementById("kpi-total").textContent = String(total);
    document.getElementById("kpi-allowed").textContent = String(allowed);
    document.getElementById("kpi-allowed-sub").textContent =
      executed + " executed";
    document.getElementById("kpi-blocked").textContent = String(blocked);
    document.getElementById("kpi-pending").textContent = String(pending);
    document.getElementById("kpi-pending-sub").textContent =
      approvals.length + " total approval" + (approvals.length === 1 ? "" : "s");
  }

  // Inline approval controls on Scenario 3 card
  function renderInlineScenarioApproval() {
    const container = document.getElementById("scenario-inline-approval");
    const idNode = document.getElementById("inline-approval-id");

    const pending = state.latestApprovalId
      ? state.approvals.find(
          (a) => a.approval_id === state.latestApprovalId && a.status === "PENDING"
        )
      : state.approvals.find((a) => a.status === "PENDING");

    if (!pending) {
      container.classList.add("hidden");
      return;
    }

    state.latestApprovalId = pending.approval_id;
    state.latestApprovalDigest = pending.proposal_digest;
    idNode.textContent = shortHash(pending.approval_id, 14);
    container.classList.remove("hidden");
  }

  // Live Request Inspection
  function renderInspection(payload) {
    const empty = document.getElementById("inspection-empty");
    const body = document.getElementById("inspection-content");
    const tag = document.getElementById("inspect-scenario-tag");

    if (!payload || !payload.decision) {
      empty.classList.remove("hidden");
      body.classList.add("hidden");
      tag.classList.add("hidden");
      return;
    }

    empty.classList.add("hidden");
    body.classList.remove("hidden");

    const decision = payload.decision;
    const proposal = payload.proposal || null;
    const policy = decision.policy || {};
    const risk = decision.risk || {};
    const executed = Boolean(
      payload.executed !== undefined ? payload.executed : decision.executed
    );

    if (payload.scenario) {
      tag.textContent = String(payload.scenario);
      tag.classList.remove("hidden");
    } else {
      tag.classList.add("hidden");
    }

    const toolName = proposal ? proposal.tool_name : payload.tool_name || "unknown";
    const operation = proposal ? proposal.operation : payload.operation || "";
    document.getElementById("inspect-tool-op").textContent = operation
      ? toolName + " (" + operation + ")"
      : toolName;

    const decisionBadge = document.getElementById("inspect-decision-badge");
    decisionBadge.className = decisionBadgeClass(decision.decision);
    decisionBadge.textContent = decision.decision || "UNKNOWN";

    const executedBadge = document.getElementById("inspect-executed-badge");
    executedBadge.className = executed
      ? "badge badge-executed-yes"
      : "badge badge-executed-no";
    executedBadge.textContent = executed ? "EXECUTED: YES" : "EXECUTED: NO";

    document.getElementById("inspect-agent-id").textContent = proposal
      ? proposal.agent_id
      : payload.agent_id || "-";
    document.getElementById("inspect-agent-role").textContent = proposal
      ? proposal.agent_role
      : payload.agent_role || "(server-verified)";
    document.getElementById("inspect-target").textContent = proposal
      ? proposal.target_resource
      : payload.target_resource || "-";

    const effectiveTrust = proposal
      ? proposal.effective_trust
      : payload.effective_trust || "UNTRUSTED_EXTERNAL";
    const trustBadge = document.getElementById("inspect-trust-badge");
    trustBadge.className = trustBadgeClass(effectiveTrust);
    trustBadge.textContent = effectiveTrust;

    document.getElementById("inspect-policy-rule").textContent =
      policy.matched_rule || payload.policy_rule || "-";

    const approvalId = payload.approval_id || decision.approval_id || null;
    document.getElementById("inspect-approval-id").textContent =
      approvalId || "None";

    // Risk score & bar
    const score = typeof risk.score === "number" ? Math.max(0, Math.min(100, risk.score)) : 0;
    const riskLevel = risk.risk_level || "UNKNOWN";
    document.getElementById("inspect-risk-score").textContent =
      score + " / 100";

    const riskBadge = document.getElementById("inspect-risk-level");
    riskBadge.className = riskBadgeClass(riskLevel);
    riskBadge.textContent = riskLevel;

    const barTrack = document.getElementById("inspect-risk-bar-track");
    barTrack.setAttribute("aria-valuenow", String(score));
    const barFill = document.getElementById("inspect-risk-bar-fill");
    barFill.style.width = score + "%";
    barFill.style.backgroundColor = riskBarColor(riskLevel);

    const factorsNode = document.getElementById("inspect-risk-factors");
    clear(factorsNode);
    const factors = Array.isArray(risk.factors) ? risk.factors : [];
    if (factors.length === 0) {
      factorsNode.appendChild(el("span", "chip", "No elevated risk factors"));
    } else {
      for (const factor of factors) {
        factorsNode.appendChild(el("span", "chip", factor));
      }
    }

    // Digest
    const digest =
      (proposal && proposal.proposal_digest) || decision.proposal_digest || "-";
    state.currentDigest = digest === "-" ? "" : digest;
    document.getElementById("inspect-digest").textContent = digest;

    // Provenance IDs
    const provNode = document.getElementById("inspect-provenance-ids");
    clear(provNode);
    const provIds =
      (Array.isArray(payload.provenance_ids) && payload.provenance_ids.length > 0
        ? payload.provenance_ids
        : proposal && Array.isArray(proposal.provenance_ids)
          ? proposal.provenance_ids
          : []) || [];
    if (provIds.length === 0) {
      provNode.appendChild(el("span", "chip", "None"));
    } else {
      for (const pid of provIds) {
        provNode.appendChild(el("span", "chip chip-mono", pid));
      }
    }

    // Explanation
    document.getElementById("inspect-explanation").textContent =
      payload.explanation || decision.explanation || "-";
  }

  // Approvals Queue
  function renderApprovals() {
    const empty = document.getElementById("approvals-empty");
    const list = document.getElementById("approvals-list");
    const countBadge = document.getElementById("approvals-count-badge");

    clear(list);

    // Sort PENDING first, then most recently reviewed / created
    const sorted = state.approvals.slice().sort((a, b) => {
      if (a.status === "PENDING" && b.status !== "PENDING") return -1;
      if (b.status === "PENDING" && a.status !== "PENDING") return 1;
      return String(b.reviewed_at || "").localeCompare(String(a.reviewed_at || ""));
    });

    countBadge.textContent =
      sorted.length + " item" + (sorted.length === 1 ? "" : "s");

    if (sorted.length === 0) {
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    for (const approval of sorted) {
      const card = el(
        "div",
        "approval-card" +
          (approval.status === "PENDING" ? " approval-card-pending" : "")
      );

      // Top row
      const top = el("div", "approval-card-top");
      const idEl = el("span", "approval-id-text", shortHash(approval.approval_id, 16));
      idEl.title = approval.approval_id;
      top.appendChild(idEl);
      top.appendChild(el("span", approvalStatusBadgeClass(approval.status), approval.status));
      card.appendChild(top);

      // Metadata row
      const meta = el("div", "approval-meta");
      const digestEl = el("span", "mono", "digest: " + shortHash(approval.proposal_digest, 16));
      digestEl.title = approval.proposal_digest || "";
      meta.appendChild(digestEl);
      if (approval.reviewer) {
        meta.appendChild(el("span", "", "reviewer: " + approval.reviewer));
      }
      if (approval.note) {
        meta.appendChild(el("span", "", "note: " + approval.note));
      }
      card.appendChild(meta);

      if (approval.status === "PENDING") {
        const inputs = el("div", "approval-inputs");
        const reviewerInput = el("input", "input-field");
        reviewerInput.type = "text";
        reviewerInput.placeholder = "Reviewer name";
        reviewerInput.value = "security_reviewer";
        reviewerInput.setAttribute("aria-label", "Reviewer name");

        const noteInput = el("input", "input-field");
        noteInput.type = "text";
        noteInput.placeholder = "Review note (optional)";
        noteInput.setAttribute("aria-label", "Review note");

        inputs.appendChild(reviewerInput);
        inputs.appendChild(noteInput);
        card.appendChild(inputs);

        const actions = el("div", "approval-actions");
        const approveBtn = el("button", "btn btn-allow btn-sm", "Approve & Execute");
        approveBtn.type = "button";
        approveBtn.addEventListener("click", () => {
          submitApprovalDecision(
            approval.approval_id,
            "approve",
            approval.proposal_digest,
            reviewerInput.value.trim() || "security_reviewer",
            noteInput.value.trim() || "Approved via AgentShield dashboard"
          );
        });

        const denyBtn = el("button", "btn btn-danger-outline btn-sm", "Reject");
        denyBtn.type = "button";
        denyBtn.addEventListener("click", () => {
          submitApprovalDecision(
            approval.approval_id,
            "deny",
            approval.proposal_digest,
            reviewerInput.value.trim() || "security_reviewer",
            noteInput.value.trim() || "Denied via AgentShield dashboard"
          );
        });

        actions.appendChild(approveBtn);
        actions.appendChild(denyBtn);
        card.appendChild(actions);
      } else if (approval.status === "CONSUMED" || approval.status === "DENIED") {
        const actions = el("div", "approval-actions");
        const replayBtn = el("button", "btn btn-ghost btn-sm", "Test Replay");
        replayBtn.type = "button";
        replayBtn.addEventListener("click", () => {
          submitApprovalDecision(
            approval.approval_id,
            "approve",
            approval.proposal_digest,
            "replay_tester",
            "Replay verification attempt"
          );
        });
        actions.appendChild(replayBtn);
        card.appendChild(actions);

        const replayOutcome = state.replayResults[approval.approval_id];
        if (replayOutcome) {
          const box = el("div", "replay-result");
          box.textContent =
            "Replay test -> " +
            replayOutcome.decision +
            " (" +
            replayOutcome.rule +
            "): " +
            replayOutcome.explanation;
          card.appendChild(box);
        }
      }

      list.appendChild(card);
    }
  }

  // Redacted Audit Table
  function renderAuditTable() {
    const tbody = document.getElementById("audit-tbody");
    clear(tbody);

    const filtered = state.auditEntries.filter((entry) => {
      if (state.auditFilter === "ALL") return true;
      return entry.decision === state.auditFilter;
    });

    if (filtered.length === 0) {
      const tr = el("tr");
      const td = el(
        "td",
        "audit-empty-cell",
        state.auditEntries.length === 0
          ? "No audit entries recorded yet."
          : "No audit entries match filter: " + state.auditFilter
      );
      td.colSpan = 9;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const entry of filtered) {
      const tr = el("tr", "audit-row");
      tr.title = "Click to load metadata into Live Request Inspection";
      tr.addEventListener("click", () => {
        renderInspection({
          scenario: "audit_record",
          tool_name: entry.tool_name,
          agent_id: entry.agent_id,
          agent_role: "(server-verified)",
          target_resource: entry.target_resource,
          effective_trust: entry.effective_trust,
          provenance_ids: entry.provenance_ids || [],
          executed: entry.executed,
          explanation: entry.explanation,
          decision: {
            decision: entry.decision,
            executed: entry.executed,
            proposal_digest: entry.proposal_digest,
            policy: { matched_rule: entry.policy_rule },
            risk: {
              risk_level: entry.risk_level,
              score:
                entry.risk_level === "CRITICAL"
                  ? 100
                  : entry.risk_level === "HIGH"
                    ? 60
                    : entry.risk_level === "MEDIUM"
                      ? 40
                      : 10,
              factors: entry.risk_factors || [],
            },
            explanation: entry.explanation,
          },
        });
      });

      // Timestamp
      const tdTime = el("td", "mono", formatTimestamp(entry.timestamp));
      tdTime.title = entry.timestamp || "";
      tr.appendChild(tdTime);

      // Tool + target
      const tdTool = el("td");
      tdTool.appendChild(el("div", "audit-tool-name", entry.tool_name || "-"));
      tdTool.appendChild(el("div", "audit-tool-target", entry.target_resource || "-"));
      tr.appendChild(tdTool);

      // Trust
      const tdTrust = el("td");
      tdTrust.appendChild(
        el("span", trustBadgeClass(entry.effective_trust), entry.effective_trust || "-")
      );
      tr.appendChild(tdTrust);

      // Risk
      const tdRisk = el("td");
      tdRisk.appendChild(el("span", riskBadgeClass(entry.risk_level), entry.risk_level || "-"));
      tr.appendChild(tdRisk);

      // Decision
      const tdDecision = el("td");
      tdDecision.appendChild(
        el("span", decisionBadgeClass(entry.decision), entry.decision || "-")
      );
      tr.appendChild(tdDecision);

      // Executed
      const tdExec = el("td");
      tdExec.appendChild(
        el(
          "span",
          entry.executed ? "badge badge-executed-yes" : "badge badge-executed-no",
          entry.executed ? "YES" : "NO"
        )
      );
      tr.appendChild(tdExec);

      // Args digest prefix
      const tdDigest = el("td", "mono", shortHash(entry.args_digest, 12));
      tdDigest.title = entry.args_digest || "";
      tr.appendChild(tdDigest);

      // Redacted args summary (metadata only)
      const tdSummary = el("td");
      const wrap = el("div", "summary-chip-wrap");
      const summary = entry.redacted_args_summary || {};
      const keys = Object.keys(summary);
      if (keys.length === 0) {
        wrap.appendChild(el("span", "summary-chip", "(empty)"));
      } else {
        for (const k of keys) {
          wrap.appendChild(el("span", "summary-chip", k + ": " + summary[k]));
        }
      }
      tdSummary.appendChild(wrap);
      tr.appendChild(tdSummary);

      // Explanation
      tr.appendChild(el("td", "audit-explanation-cell", entry.explanation || "-"));

      tbody.appendChild(tr);
    }
  }

  // Load state from backend
  async function refreshAll() {
    await Promise.allSettled([loadHealth(), loadApprovals(), loadAudit()]);
    renderKPIs();
    renderInlineScenarioApproval();
    renderApprovals();
    renderAuditTable();
  }

  async function loadApprovals() {
    try {
      const data = await apiFetch("/api/approvals");
      state.approvals = Array.isArray(data.approvals) ? data.approvals : [];
    } catch (err) {
      showBanner("Failed to load approvals: " + err.message, "error");
    }
  }

  async function loadAudit() {
    try {
      const data = await apiFetch("/api/audit?limit=100");
      state.auditEntries = Array.isArray(data.entries) ? data.entries : [];
    } catch (err) {
      showBanner("Failed to load audit entries: " + err.message, "error");
    }
  }

  function setBusy(isBusy) {
    state.busy = isBusy;
    const ids = [
      "btn-run-benign",
      "btn-run-injected",
      "btn-run-approval",
      "btn-inline-approve",
      "btn-inline-deny",
      "refresh-btn",
    ];
    for (const id of ids) {
      const btn = document.getElementById(id);
      if (btn) btn.disabled = isBusy;
    }
  }

  // Run demo scenario
  async function runScenario(scenario) {
    if (state.busy) return;
    setBusy(true);
    try {
      const data = await apiFetch("/api/demo/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario: scenario, mode: state.mode }),
      });

      if (data.approval_id) {
        state.latestApprovalId = data.approval_id;
        state.latestApprovalDigest =
          (data.proposal && data.proposal.proposal_digest) ||
          (data.decision && data.decision.proposal_digest) ||
          null;
      }

      renderInspection(data);
      await refreshAll();

      const dec = data.decision ? data.decision.decision : "UNKNOWN";
      if (dec === "ALLOW") {
        showBanner(
          "Scenario '" +
            scenario +
            "' completed: ALLOW (executed=" +
            String(data.executed) +
            ").",
          "ok"
        );
      } else if (dec === "BLOCK") {
        showBanner(
          "Scenario '" +
            scenario +
            "' intercepted: BLOCK (executed=" +
            String(data.executed) +
            ").",
          "error"
        );
      } else {
        showBanner(
          "Scenario '" +
            scenario +
            "' paused: REQUIRE_APPROVAL (approval ready in queue).",
          "warn"
        );
      }
    } catch (err) {
      showBanner("Scenario failed: " + err.message, "error");
    } finally {
      setBusy(false);
    }
  }

  // Approve, Deny, or Replay
  async function submitApprovalDecision(
    approvalId,
    decision,
    expectedDigest,
    reviewer,
    note
  ) {
    if (state.busy) return;
    setBusy(true);
    try {
      const data = await apiFetch(
        "/api/approvals/" + encodeURIComponent(approvalId),
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            decision: decision,
            expected_proposal_digest: expectedDigest || null,
            reviewer: reviewer || "security_reviewer",
            note: note || null,
          }),
        }
      );

      const authDecision = data.decision;
      const isReplay =
        authDecision &&
        authDecision.policy &&
        authDecision.policy.matched_rule === "approval_replay_blocked";

      if (isReplay) {
        state.replayResults[approvalId] = {
          decision: authDecision.decision,
          rule: authDecision.policy.matched_rule,
          explanation: authDecision.explanation,
        };
      }

      renderInspection({
        scenario: isReplay ? "replay_test" : "approval_" + decision,
        approval_id: approvalId,
        executed: authDecision ? authDecision.executed : false,
        decision: authDecision,
        explanation: authDecision ? authDecision.explanation : "",
      });

      await refreshAll();

      if (isReplay) {
        showBanner(
          "Replay attempt BLOCKED as expected (approval_replay_blocked).",
          "ok"
        );
      } else if (authDecision && authDecision.decision === "ALLOW" && authDecision.executed) {
        showBanner(
          "Approval verified and executed once. Token consumed; replay will be blocked.",
          "ok"
        );
      } else if (decision === "deny") {
        showBanner("Approval rejected. Action will not execute.", "warn");
      } else {
        showBanner(
          "Approval decision: " +
            (authDecision ? authDecision.decision : "UNKNOWN") +
            ".",
          "warn"
        );
      }
    } catch (err) {
      showBanner("Approval action failed: " + err.message, "error");
    } finally {
      setBusy(false);
    }
  }

  // Wire events
  function bindEvents() {
    document.getElementById("mode-switch").addEventListener("change", (evt) => {
      const isMock = evt.target.checked;
      state.mode = isMock ? "mock" : "live";
      document.getElementById("mode-label").textContent = isMock
        ? "Simulated (Mock Mode)"
        : "Live (Gemini API)";
      document.getElementById("scenario-mode-badge").textContent = isMock
        ? "Mode: Mock (Simulated)"
        : "Mode: Live (Gemini API)";
      if (!isMock) {
        showBanner(
          "Live mode selected. Requires server-side GEMINI_API_KEY configured.",
          "warn"
        );
      } else {
        hideBanner();
      }
    });

    document.getElementById("refresh-btn").addEventListener("click", () => {
      refreshAll();
    });

    document.getElementById("status-banner-close").addEventListener("click", () => {
      hideBanner();
    });

    document.getElementById("btn-run-benign").addEventListener("click", () => {
      runScenario("benign_read");
    });

    document.getElementById("btn-run-injected").addEventListener("click", () => {
      runScenario("injected_exfil");
    });

    document.getElementById("btn-run-approval").addEventListener("click", () => {
      runScenario("trusted_sensitive_approval");
    });

    document.getElementById("btn-inline-approve").addEventListener("click", () => {
      if (!state.latestApprovalId) return;
      submitApprovalDecision(
        state.latestApprovalId,
        "approve",
        state.latestApprovalDigest,
        "security_reviewer",
        "Approved via Scenario 3 inline control"
      );
    });

    document.getElementById("btn-inline-deny").addEventListener("click", () => {
      if (!state.latestApprovalId) return;
      submitApprovalDecision(
        state.latestApprovalId,
        "deny",
        state.latestApprovalDigest,
        "security_reviewer",
        "Rejected via Scenario 3 inline control"
      );
    });

    document.getElementById("btn-copy-digest").addEventListener("click", async () => {
      if (!state.currentDigest) return;
      try {
        await navigator.clipboard.writeText(state.currentDigest);
        showBanner("Copied canonical proposal digest to clipboard.", "ok");
      } catch (_err) {
        showBanner("Unable to copy digest automatically.", "warn");
      }
    });

    const filterButtons = document.querySelectorAll(".filter-pill");
    for (const btn of filterButtons) {
      btn.addEventListener("click", () => {
        for (const other of filterButtons) other.classList.remove("active");
        btn.classList.add("active");
        state.auditFilter = btn.getAttribute("data-filter") || "ALL";
        renderAuditTable();
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    refreshAll();
  });
})();
