"use strict";

(function initMcpFirewallDashboard() {
  const elTotalReq = document.getElementById("statTotalReq");
  const elBlocked = document.getElementById("statBlocked");
  const elPinned = document.getElementById("statPinned");
  const elPendingApprovals = document.getElementById("statPendingApprovals");
  const elSseStatus = document.getElementById("sseStatusBadge");
  const elAuditIntegrity = document.getElementById("auditIntegrityBadge");
  const elVerdictLabel = document.getElementById("verdictLabel");
  const elVerdictBadge = document.getElementById("verdictBadge");
  const elVerdictSummary = document.getElementById("verdictSummary");
  const elVerdictRawJson = document.getElementById("verdictRawJson");
  const elApprovalList = document.getElementById("approvalList");
  const elPinsBody = document.getElementById("pinsTableBody");
  const elServersBody = document.getElementById("serversTableBody");
  const elTrafficBody = document.getElementById("trafficTableBody");
  const elToast = document.getElementById("toastBanner");
  const btnRefresh = document.getElementById("btnRefreshState");
  const btnToggleTheme = document.getElementById("btnToggleTheme");

  const simButtons = [
    document.getElementById("btnSimClean"),
    document.getElementById("btnSimPoison"),
    document.getElementById("btnSimRugPull"),
    document.getElementById("btnSimSsrf"),
    document.getElementById("btnSimPath"),
    document.getElementById("btnSimSqli"),
    document.getElementById("btnSimIndirect"),
    document.getElementById("btnSimHitl"),
    document.getElementById("btnSimReset"),
  ].filter(Boolean);

  let toastTimer = null;

  function showToast(msg) {
    if (!elToast) return;
    elToast.textContent = msg;
    elToast.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => elToast.classList.add("hidden"), 3500);
  }

  function escapeHtml(text) {
    return String(text ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString("vi-VN");
  }

  function badgeClassForAction(action) {
    if (action === "BLOCK") return "status-danger";
    if (action === "REQUIRE_HUMAN_APPROVAL" || action === "SANITIZE") return "status-warn";
    return "status-safe";
  }

  function labelForAction(action) {
    if (action === "BLOCK") return "Dừng lại";
    if (action === "REQUIRE_HUMAN_APPROVAL") return "Cần duyệt thủ công";
    if (action === "SANITIZE") return "Đã lọc sạch";
    return "Chưa thấy nguy hiểm";
  }

  function renderVerdict(data) {
    const rightPanel = elVerdictLabel ? elVerdictLabel.closest(".workbench-right") : null;
    const action = data.action || "ALLOW";
    if (elVerdictLabel) elVerdictLabel.textContent = labelForAction(action);
    if (elVerdictBadge) {
      elVerdictBadge.textContent = `${action} (Rủi ro ${data.riskScore ?? 0}/100)`;
      elVerdictBadge.className = `status-pill ${badgeClassForAction(action)}`;
    }
    if (rightPanel) {
      rightPanel.classList.remove("verdict-block", "verdict-warn", "verdict-safe");
      if (action === "BLOCK") rightPanel.classList.add("verdict-block");
      else if (action === "REQUIRE_HUMAN_APPROVAL" || action === "SANITIZE") rightPanel.classList.add("verdict-warn");
      else rightPanel.classList.add("verdict-safe");
    }

    const errMsg = data.response && data.response.error ? data.response.error.message : "";
    if (elVerdictSummary) {
      if (errMsg) {
        elVerdictSummary.textContent = errMsg;
      } else if (action === "SANITIZE") {
        elVerdictSummary.textContent = `Đã cô lập chỉ thị ẩn và che ${data.piiRedactedCount || 0} thực thể PII trước khi trả về LLM.`;
      } else {
        elVerdictSummary.textContent = "Gói tin hợp lệ, đã chuyển tiếp an toàn và cập nhật chữ ký ghim SHA-256.";
      }
    }
    if (elVerdictRawJson) {
      elVerdictRawJson.textContent = JSON.stringify(data.response || data, null, 2);
    }
  }

  function renderState(state) {
    if (!state) return;
    if (elTotalReq) elTotalReq.textContent = String(state.stats.totalRequests ?? 0);
    if (elBlocked) elBlocked.textContent = String(state.stats.actions.BLOCK ?? 0);
    if (elPinned) elPinned.textContent = String(state.stats.pinnedToolsCount ?? 0);
    if (elPendingApprovals) elPendingApprovals.textContent = String(state.stats.pendingApprovalsCount ?? 0);

    if (elAuditIntegrity && state.auditChain && state.auditChain.verification) {
      const ok = Boolean(state.auditChain.verification.ok);
      elAuditIntegrity.textContent = ok
        ? `Chuỗi kiểm toán hợp lệ (${state.auditChain.totalEntries} mục)`
        : "Phát hiện sai lệch chuỗi kiểm toán";
      elAuditIntegrity.className = `status-pill ${ok ? "status-safe" : "status-danger"}`;
    }

    if (elPinsBody) {
      const pins = state.pinnedTools || [];
      if (pins.length === 0) {
        elPinsBody.innerHTML = '<tr><td colspan="4" class="empty-cell">Chưa có công cụ nào được ghim.</td></tr>';
      } else {
        elPinsBody.innerHTML = pins
          .map(
            (p) =>
              `<tr>
                <td>${escapeHtml(p.serverId)}</td>
                <td class="mono">${escapeHtml(p.toolName)}</td>
                <td class="mono">${escapeHtml(p.schemaHash.slice(0, 20))}...</td>
                <td>${escapeHtml(formatTime(p.pinnedAt))}</td>
              </tr>`,
          )
          .join("");
      }
    }

    if (elServersBody) {
      const servers = state.servers || [];
      if (servers.length === 0) {
        elServersBody.innerHTML = '<tr><td colspan="4" class="empty-cell">Chưa ghi nhận máy chủ nào.</td></tr>';
      } else {
        elServersBody.innerHTML = servers
          .map(
            (s) =>
              `<tr>
                <td class="mono">${escapeHtml(s.serverId)}</td>
                <td>${escapeHtml(s.transport)}</td>
                <td>${escapeHtml(s.requests)}</td>
                <td>${escapeHtml(s.blocked)}</td>
              </tr>`,
          )
          .join("");
      }
    }

    if (elApprovalList) {
      const tickets = state.approvals || [];
      if (tickets.length === 0) {
        elApprovalList.innerHTML = '<p class="empty-note">Chưa có phiếu nào đang chờ duyệt.</p>';
      } else {
        elApprovalList.innerHTML = tickets
          .map((t) => {
            const actionButtons =
              t.status === "PENDING"
                ? `<div class="approval-actions">
                    <button type="button" class="btn btn-approve" data-decide-id="${escapeHtml(t.ticketId)}" data-decision="APPROVE">Phê duyệt</button>
                    <button type="button" class="btn btn-reject" data-decide-id="${escapeHtml(t.ticketId)}" data-decision="REJECT">Từ chối</button>
                  </div>`
                : `<span class="status-pill ${t.status === "APPROVED" || t.status === "CONSUMED" ? "status-safe" : "status-neutral"}">${escapeHtml(t.status)}</span>`;

            return `<div class="approval-row">
              <div>
                <div><strong class="mono">${escapeHtml(t.toolName)}</strong> · <span class="mono">${escapeHtml(t.ticketId)}</span></div>
                <div class="section-desc">${escapeHtml(t.reason)} (Hết hạn: ${escapeHtml(formatTime(t.expiresAt))})</div>
              </div>
              ${actionButtons}
            </div>`;
          })
          .join("");
      }
    }

    if (elTrafficBody) {
      const rows = state.recentTraffic || [];
      if (rows.length === 0) {
        elTrafficBody.innerHTML = '<tr><td colspan="6" class="empty-cell">Chưa có gói tin nào đi qua cổng 4006.</td></tr>';
      } else {
        elTrafficBody.innerHTML = rows
          .slice(0, 25)
          .map((ev) => {
            const detail =
              ev.violations && ev.violations.length > 0
                ? ev.violations[0].detail
                : ev.piiRedactedCount > 0
                  ? `Đã che ${ev.piiRedactedCount} thực thể PII`
                  : "Hợp lệ";
            const target = ev.toolName ? `${ev.method} (${ev.toolName})` : ev.method;
            return `<tr>
              <td>${escapeHtml(formatTime(ev.timestamp))}</td>
              <td>${escapeHtml(ev.direction)}</td>
              <td class="mono">${escapeHtml(target)}</td>
              <td><span class="status-pill ${badgeClassForAction(ev.action)}">${escapeHtml(ev.action)}</span></td>
              <td>${escapeHtml(ev.riskScore)}/100</td>
              <td>${escapeHtml(detail)}</td>
            </tr>`;
          })
          .join("");
      }
    }
  }

  async function fetchState() {
    try {
      const res = await fetch("/api/v1/mcp/state");
      const env = await res.json();
      if (env && env.success && env.data) {
        renderState(env.data);
      }
    } catch {
      showToast("Không thể tải trạng thái từ cổng 4006.");
    }
  }

  async function runScenario(scenario, buttonEl) {
    if (buttonEl) buttonEl.disabled = true;
    try {
      const res = await fetch("/api/v1/mcp/simulate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ scenario }),
      });
      const env = await res.json();
      if (env && env.success && env.data) {
        renderVerdict(env.data);
        await fetchState();
      } else {
        showToast((env && env.error && env.error.message) || "Không thể chạy kịch bản.");
      }
    } catch {
      showToast("Lỗi kết nối khi gửi gói tin MCP.");
    } finally {
      if (buttonEl) buttonEl.disabled = false;
    }
  }

  async function decideTicket(ticketId, decision) {
    try {
      const res = await fetch(`/api/v1/mcp/approvals/${encodeURIComponent(ticketId)}/decide`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ decision, approver: "dashboard-admin" }),
      });
      const env = await res.json();
      if (env && env.success) {
        showToast(decision === "APPROVE" ? `Đã phê duyệt phiếu ${ticketId}.` : `Đã từ chối phiếu ${ticketId}.`);
        await fetchState();
      } else {
        showToast((env && env.error && env.error.message) || "Không thể cập nhật phiếu.");
      }
    } catch {
      showToast("Lỗi kết nối khi duyệt phiếu.");
    }
  }

  for (const btn of simButtons) {
    btn.addEventListener("click", () => {
      const scenario = btn.getAttribute("data-scenario");
      if (scenario) runScenario(scenario, btn);
    });
  }

  if (elApprovalList) {
    elApprovalList.addEventListener("click", (event) => {
      const target = event.target instanceof HTMLElement ? event.target : null;
      if (!target) return;
      const ticketId = target.getAttribute("data-decide-id");
      const decision = target.getAttribute("data-decision");
      if (ticketId && decision) {
        decideTicket(ticketId, decision);
      }
    });
  }

  if (btnRefresh) {
    btnRefresh.addEventListener("click", () => fetchState());
  }

  const applyMcpTheme = (theme) => {
    const isDark = theme === "dark";
    if (isDark) {
      document.documentElement.setAttribute("data-theme", "dark");
      if (btnToggleTheme) btnToggleTheme.textContent = "Giao diện sáng";
      try { localStorage.setItem("mcp_ui_theme", "dark"); } catch {}
    } else {
      document.documentElement.removeAttribute("data-theme");
      if (btnToggleTheme) btnToggleTheme.textContent = "Giao diện tối";
      try { localStorage.setItem("mcp_ui_theme", "light"); } catch {}
    }
  };

  if (btnToggleTheme) {
    try {
      if (localStorage.getItem("mcp_ui_theme") === "dark") {
        applyMcpTheme("dark");
      }
    } catch {
      // ignore storage restrictions
    }
    btnToggleTheme.addEventListener("click", () => {
      const isDark = document.documentElement.getAttribute("data-theme") === "dark";
      applyMcpTheme(isDark ? "light" : "dark");
    });
  }

  window.addEventListener("message", (event) => {
    if (event.origin !== window.location.origin) return;
    if (event.data && event.data.type === "trustshield-theme") {
      applyMcpTheme(event.data.theme);
    }
  });

  // Lucian UX/UI #001 cursor-tracking highlight cho nút trên :4006
  if (!window.matchMedia || !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    document.addEventListener(
      "pointermove",
      (e) => {
        const btn = e.target instanceof Element ? e.target.closest(".btn") : null;
        if (!btn) return;
        const r = btn.getBoundingClientRect();
        btn.style.setProperty("--mx", `${Math.round(e.clientX - r.left)}px`);
        btn.style.setProperty("--my", `${Math.round(e.clientY - r.top)}px`);
      },
      { passive: true },
    );
  }

  // Luồng SSE thời gian thực
  if (typeof EventSource !== "undefined") {
    const es = new EventSource("/api/v1/mcp/stream");
    es.addEventListener("connected", () => {
      if (elSseStatus) {
        elSseStatus.textContent = "Đang theo dõi trực tiếp";
        elSseStatus.className = "status-pill status-safe";
      }
    });
    es.addEventListener("mcp_traffic", () => {
      fetchState();
    });
    es.onerror = () => {
      if (elSseStatus) {
        elSseStatus.textContent = "Đang kết nối lại";
        elSseStatus.className = "status-pill status-warn";
      }
    };
  }

  fetchState();
})();
