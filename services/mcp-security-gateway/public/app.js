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

  const formCustomRpc = document.getElementById("formCustomRpc");
  const inputRpcServerId = document.getElementById("inputRpcServerId");
  const selectRpcMethod = document.getElementById("selectRpcMethod");
  const inputRpcToolName = document.getElementById("inputRpcToolName");
  const inputRpcPayload = document.getElementById("inputRpcPayload");
  const btnSubmitCustomRpc = document.getElementById("btnSubmitCustomRpc");

  const formCustomManifest = document.getElementById("formCustomManifest");
  const inputManifestServerId = document.getElementById("inputManifestServerId");
  const inputManifestToolName = document.getElementById("inputManifestToolName");
  const inputManifestDesc = document.getElementById("inputManifestDesc");
  const btnSubmitManifest = document.getElementById("btnSubmitManifest");

  const simButtons = [
    document.getElementById("btnSimClean"),
    document.getElementById("btnSimPoison"),
    document.getElementById("btnSimRugPull"),
    document.getElementById("btnSimSsrf"),
    document.getElementById("btnSimPath"),
    document.getElementById("btnSimSqli"),
    document.getElementById("btnSimRce"),
    document.getElementById("btnSimIndirect"),
    document.getElementById("btnSimHitl"),
    document.getElementById("btnSimReset"),
  ].filter(Boolean);

  let toastTimer = null;

  function safeNum(v, fallback) {
    const n = Number(v);
    return Number.isFinite(n) ? n : fallback;
  }

  function safeStr(v, fallback) {
    if (v === null || v === undefined) return fallback;
    const s = String(v).trim();
    return s.length > 0 && s !== "undefined" && s !== "NaN" ? s : fallback;
  }

  function fetchWithTimeout(url, opts, ms) {
    const timeoutMs = safeNum(ms, 10000);
    const merged = Object.assign({}, opts || {});
    if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function" && !merged.signal) {
      merged.signal = AbortSignal.timeout(timeoutMs);
    }
    return fetch(url, merged);
  }

  async function withBtnBusy(btn, fn) {
    if (btn) {
      if (btn.disabled) return;
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
    }
    try {
      return await fn();
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.removeAttribute("aria-busy");
      }
    }
  }

  function bindEnterSubmit(el, formEl, allowShiftNewline) {
    if (!el || !formEl) return;
    el.addEventListener("keydown", (ev) => {
      if (ev.key !== "Enter" || ev.isComposing) return;
      if (allowShiftNewline && ev.shiftKey) return;
      ev.preventDefault();
      if (typeof formEl.requestSubmit === "function") formEl.requestSubmit();
      else formEl.dispatchEvent(new Event("submit", { cancelable: true }));
    });
  }

  function showToast(msg) {
    if (!elToast) return;
    elToast.textContent = safeStr(msg, "Đã hoàn tất.");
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
    if (!iso) return "—";
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? safeStr(iso, "—") : d.toLocaleTimeString("vi-VN");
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

  function pillTextForAction(action) {
    if (action === "BLOCK") return "ĐÃ CHẶN";
    if (action === "REQUIRE_HUMAN_APPROVAL") return "CHỜ DUYỆT";
    if (action === "SANITIZE") return "ĐÃ LỌC";
    return "CHO QUA";
  }

  function directionVi(dir) {
    if (dir === "RESPONSE") return "Phản hồi";
    if (dir === "REQUEST") return "Yêu cầu";
    return safeStr(dir, "Yêu cầu");
  }

  function localizeFirewallMessage(msg) {
    const s = safeStr(msg, "");
    if (!s) return "";
    return s
      .replace(/^MCP Security Firewall blocked\s*/i, "Tường lửa MCP đã chặn: ")
      .replace(/MCP Tool Poisoning detected/gi, "Phát hiện đầu độc mô tả công cụ MCP (Tool Poisoning)")
      .replace(/MCP Rug-Pull detected/gi, "Phát hiện tráo đổi mô tả công cụ MCP (Rug-Pull)")
      .replace(/Human-in-the-Loop approval required/gi, "Yêu cầu quản trị viên phê duyệt thủ công");
  }

  // Giữ thống kê tích lũy trong phiên trình duyệt để tránh nhảy về 0 trên hạ tầng serverless nhiều phiên bản
  const SESSION_STATE_KEY = "mcp_gateway_session_state_v1";
  let sessionCache = null;
  try {
    sessionCache = JSON.parse(sessionStorage.getItem(SESSION_STATE_KEY) || "null");
  } catch {
    sessionCache = null;
  }

  function saveSessionState(st) {
    sessionCache = st;
    try {
      sessionStorage.setItem(SESSION_STATE_KEY, JSON.stringify(st));
    } catch {
      // ignore storage restrictions
    }
  }

  function clearSessionState() {
    sessionCache = null;
    try {
      sessionStorage.removeItem(SESSION_STATE_KEY);
    } catch {
      // ignore
    }
  }

  function mergeWithSessionState(incoming) {
    if (!incoming) return sessionCache;
    if (!sessionCache) {
      saveSessionState(incoming);
      return incoming;
    }
    const inTotal = safeNum(incoming.stats?.totalRequests, 0);
    const cachedTotal = safeNum(sessionCache.stats?.totalRequests, 0);
    // Nếu server instance mới có số gói tin nhỏ hơn cache phiên hiện tại -> gộp giữ dữ liệu phiên
    if (inTotal < cachedTotal) {
      const merged = {
        ...incoming,
        stats: {
          ...(incoming.stats || {}),
          totalRequests: Math.max(inTotal, cachedTotal),
          pinnedToolsCount: Math.max(safeNum(incoming.stats?.pinnedToolsCount, 0), safeNum(sessionCache.stats?.pinnedToolsCount, 0)),
          pendingApprovalsCount: Math.max(safeNum(incoming.stats?.pendingApprovalsCount, 0), safeNum(sessionCache.stats?.pendingApprovalsCount, 0)),
          actions: {
            ...(incoming.stats?.actions || {}),
            BLOCK: Math.max(safeNum(incoming.stats?.actions?.BLOCK, 0), safeNum(sessionCache.stats?.actions?.BLOCK, 0)),
          },
        },
        pinnedTools:
          Array.isArray(incoming.pinnedTools) && incoming.pinnedTools.length >= (sessionCache.pinnedTools?.length || 0)
            ? incoming.pinnedTools
            : sessionCache.pinnedTools || [],
        servers:
          Array.isArray(incoming.servers) && incoming.servers.length >= (sessionCache.servers?.length || 0)
            ? incoming.servers
            : sessionCache.servers || [],
        recentTraffic:
          Array.isArray(incoming.recentTraffic) && incoming.recentTraffic.length >= (sessionCache.recentTraffic?.length || 0)
            ? incoming.recentTraffic
            : sessionCache.recentTraffic || [],
      };
      saveSessionState(merged);
      return merged;
    }
    saveSessionState(incoming);
    return incoming;
  }

  function bumpSessionCounter(action, method, toolName, riskScore, detail) {
    const base = sessionCache || {
      stats: { totalRequests: 0, pinnedToolsCount: 0, pendingApprovalsCount: 0, actions: { BLOCK: 0 } },
      pinnedTools: [],
      servers: [],
      approvals: [],
      recentTraffic: [],
    };
    base.stats = base.stats || { totalRequests: 0, pinnedToolsCount: 0, pendingApprovalsCount: 0, actions: { BLOCK: 0 } };
    base.stats.actions = base.stats.actions || { BLOCK: 0 };
    base.stats.totalRequests = safeNum(base.stats.totalRequests, 0) + 1;
    if (action === "BLOCK") base.stats.actions.BLOCK = safeNum(base.stats.actions.BLOCK, 0) + 1;
    base.recentTraffic = [
      {
        timestamp: new Date().toISOString(),
        direction: "REQUEST",
        method: method || "tools/call",
        toolName: toolName || "",
        action: action || "ALLOW",
        riskScore: safeNum(riskScore, 0),
        violations: detail ? [{ detail }] : [],
      },
      ...(Array.isArray(base.recentTraffic) ? base.recentTraffic.slice(0, 24) : []),
    ];
    saveSessionState(base);
    renderState(base);
  }

  function renderVerdict(data) {
    if (!data) return;
    const rightPanel = elVerdictLabel ? elVerdictLabel.closest(".workbench-right") : null;
    const action = safeStr(data.action, "ALLOW");
    const riskScore = safeNum(data.riskScore, 0);
    if (elVerdictLabel) elVerdictLabel.textContent = labelForAction(action);
    if (elVerdictBadge) {
      elVerdictBadge.textContent = `${pillTextForAction(action)} (Rủi ro ${riskScore}/100)`;
      elVerdictBadge.className = `status-pill ${badgeClassForAction(action)}`;
    }
    if (rightPanel) {
      rightPanel.classList.remove("verdict-block", "verdict-warn", "verdict-safe");
      if (action === "BLOCK") rightPanel.classList.add("verdict-block");
      else if (action === "REQUIRE_HUMAN_APPROVAL" || action === "SANITIZE") rightPanel.classList.add("verdict-warn");
      else rightPanel.classList.add("verdict-safe");
    }

    const errMsg = data.response && data.response.error ? localizeFirewallMessage(data.response.error.message) : "";
    if (elVerdictSummary) {
      if (errMsg) {
        elVerdictSummary.textContent = errMsg;
      } else if (action === "SANITIZE") {
        elVerdictSummary.textContent = `Đã cô lập chỉ thị ẩn và che ${safeNum(data.piiRedactedCount, 0)} thực thể PII trước khi trả về LLM.`;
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
    const stats = state.stats || {};
    const actions = stats.actions || {};
    if (elTotalReq) elTotalReq.textContent = String(safeNum(stats.totalRequests, 0));
    if (elBlocked) elBlocked.textContent = String(safeNum(actions.BLOCK, 0));
    if (elPinned) elPinned.textContent = String(safeNum(stats.pinnedToolsCount, 0));
    if (elPendingApprovals) elPendingApprovals.textContent = String(safeNum(stats.pendingApprovalsCount, 0));

    if (elAuditIntegrity && state.auditChain && state.auditChain.verification) {
      const ok = Boolean(state.auditChain.verification.ok);
      elAuditIntegrity.textContent = ok
        ? `Chuỗi kiểm toán hợp lệ (${safeNum(state.auditChain.totalEntries, 0)} mục)`
        : "Phát hiện sai lệch chuỗi kiểm toán";
      elAuditIntegrity.className = `status-pill ${ok ? "status-safe" : "status-danger"}`;
    }

    if (elPinsBody) {
      const pins = Array.isArray(state.pinnedTools) ? state.pinnedTools : [];
      if (pins.length === 0) {
        elPinsBody.innerHTML = '<tr><td colspan="4" class="empty-cell">Chưa có công cụ nào được ghim.</td></tr>';
      } else {
        elPinsBody.innerHTML = pins
          .map(
            (p) =>
              `<tr>
                <td>${escapeHtml(safeStr(p.serverId, "—"))}</td>
                <td class="mono">${escapeHtml(safeStr(p.toolName, "—"))}</td>
                <td class="mono">${escapeHtml(safeStr(p.schemaHash, "").slice(0, 20) || "—")}...</td>
                <td>${escapeHtml(formatTime(p.pinnedAt))}</td>
              </tr>`,
          )
          .join("");
      }
    }

    if (elServersBody) {
      const servers = Array.isArray(state.servers) ? state.servers : [];
      if (servers.length === 0) {
        elServersBody.innerHTML = '<tr><td colspan="4" class="empty-cell">Chưa ghi nhận máy chủ nào.</td></tr>';
      } else {
        elServersBody.innerHTML = servers
          .map(
            (s) =>
              `<tr>
                <td class="mono">${escapeHtml(safeStr(s.serverId, "—"))}</td>
                <td>${escapeHtml(safeStr(s.transport, "HTTP"))}</td>
                <td>${safeNum(s.requests, 0)}</td>
                <td>${safeNum(s.blocked, 0)}</td>
              </tr>`,
          )
          .join("");
      }
    }

    if (elApprovalList) {
      const tickets = Array.isArray(state.approvals) ? state.approvals : [];
      if (tickets.length === 0) {
        elApprovalList.innerHTML = '<p class="empty-note">Chưa có phiếu nào đang chờ duyệt.</p>';
      } else {
        elApprovalList.innerHTML = tickets
          .map((t) => {
            const actionButtons =
              t.status === "PENDING"
                ? `<div class="approval-actions">
                    <button type="button" class="btn btn-approve" data-decide-id="${escapeHtml(safeStr(t.ticketId, ""))}" data-decision="APPROVE">Phê duyệt</button>
                    <button type="button" class="btn btn-reject" data-decide-id="${escapeHtml(safeStr(t.ticketId, ""))}" data-decision="REJECT">Từ chối</button>
                  </div>`
                : `<span class="status-pill ${t.status === "APPROVED" || t.status === "CONSUMED" ? "status-safe" : "status-neutral"}">${escapeHtml(safeStr(t.status, "DONE"))}</span>`;

            return `<div class="approval-row">
              <div>
                <div><strong class="mono">${escapeHtml(safeStr(t.toolName, "tool"))}</strong> · <span class="mono">${escapeHtml(safeStr(t.ticketId, "—"))}</span></div>
                <div class="section-desc">${escapeHtml(safeStr(t.reason, "Yêu cầu duyệt thủ công"))} (Hết hạn: ${escapeHtml(formatTime(t.expiresAt))})</div>
              </div>
              ${actionButtons}
            </div>`;
          })
          .join("");
      }
    }

    if (elTrafficBody) {
      const rows = Array.isArray(state.recentTraffic) ? state.recentTraffic : [];
      if (rows.length === 0) {
        elTrafficBody.innerHTML = '<tr><td colspan="6" class="empty-cell">Chưa có gói tin nào đi qua tường lửa MCP.</td></tr>';
      } else {
        elTrafficBody.innerHTML = rows
          .slice(0, 25)
          .map((ev) => {
            const detail =
              ev.violations && ev.violations.length > 0
                ? safeStr(ev.violations[0].detail, "Vi phạm chính sách MCP")
                : safeNum(ev.piiRedactedCount, 0) > 0
                  ? `Đã che ${safeNum(ev.piiRedactedCount, 0)} thực thể PII`
                  : "Hợp lệ";
            const target = ev.toolName ? `${safeStr(ev.method, "rpc")} (${safeStr(ev.toolName, "")})` : safeStr(ev.method, "rpc");
            return `<tr>
              <td>${escapeHtml(formatTime(ev.timestamp))}</td>
              <td>${escapeHtml(directionVi(ev.direction))}</td>
              <td class="mono">${escapeHtml(target)}</td>
              <td><span class="status-pill ${badgeClassForAction(ev.action)}">${escapeHtml(pillTextForAction(safeStr(ev.action, "ALLOW")))}</span></td>
              <td>${safeNum(ev.riskScore, 0)}/100</td>
              <td>${escapeHtml(localizeFirewallMessage(detail))}</td>
            </tr>`;
          })
          .join("");
      }
    }
  }

  async function fetchState() {
    try {
      const res = await fetchWithTimeout("/api/v1/mcp/state", {}, 8000);
      const env = await res.json();
      if (res.ok && env && env.success && env.data) {
        renderState(mergeWithSessionState(env.data));
      }
    } catch {
      showToast("Không thể tải trạng thái từ tường lửa MCP.");
    }
  }

  async function runScenario(scenario, buttonEl) {
    await withBtnBusy(buttonEl, async () => {
      try {
        if (scenario === "reset_demo") clearSessionState();
        const res = await fetchWithTimeout(
          "/api/v1/mcp/simulate",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ scenario }),
          },
          10000,
        );
        const env = await res.json();
        if (res.ok && env && env.success && env.data) {
          renderVerdict(env.data);
          if (env.data.dashboardState) {
            renderState(scenario === "reset_demo" ? env.data.dashboardState : mergeWithSessionState(env.data.dashboardState));
            if (scenario === "reset_demo") saveSessionState(env.data.dashboardState);
          } else {
            await fetchState();
          }
        } else {
          showToast(safeStr(env?.error?.message, "Không thể chạy kịch bản."));
        }
      } catch {
        showToast("Lỗi kết nối khi gửi gói tin MCP.");
      }
    });
  }

  async function decideTicket(ticketId, decision, btnEl) {
    await withBtnBusy(btnEl, async () => {
      try {
        const res = await fetchWithTimeout(
          `/api/v1/mcp/approvals/${encodeURIComponent(ticketId)}/decide`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ decision, approver: "dashboard-admin" }),
          },
          10000,
        );
        const env = await res.json();
        if (res.ok && env && env.success) {
          showToast(decision === "APPROVE" ? `Đã phê duyệt phiếu ${ticketId}.` : `Đã từ chối phiếu ${ticketId}.`);
          await fetchState();
        } else {
          showToast(safeStr(env?.error?.message, "Không thể cập nhật phiếu."));
        }
      } catch {
        showToast("Lỗi kết nối khi duyệt phiếu.");
      }
    });
  }

  if (formCustomRpc) {
    formCustomRpc.addEventListener("submit", (e) => {
      e.preventDefault();
      void withBtnBusy(btnSubmitCustomRpc, async () => {
        try {
          const serverId = safeStr(inputRpcServerId?.value, "demo-enterprise-mcp");
          const method = safeStr(selectRpcMethod?.value, "tools/call");
          const toolName = safeStr(inputRpcToolName?.value, "fetch_url");
          const rawText = (inputRpcPayload?.value || "").trim();
          if (inputRpcPayload && inputRpcPayload.value !== rawText) inputRpcPayload.value = rawText;
          let parsedPayload;
          try {
            parsedPayload = rawText ? JSON.parse(rawText) : {};
          } catch {
            showToast("Tham số JSON không hợp lệ — hãy kiểm tra dấu ngoặc kép.");
            return;
          }

          let rpcBody;
          if (method === "raw_jsonrpc") {
            rpcBody = parsedPayload;
          } else if (method === "resources/read") {
            rpcBody = {
              jsonrpc: "2.0",
              id: `custom-${Date.now()}`,
              method: "resources/read",
              params: typeof parsedPayload === "object" && parsedPayload !== null ? parsedPayload : { uri: String(parsedPayload) },
            };
          } else {
            rpcBody = {
              jsonrpc: "2.0",
              id: `custom-${Date.now()}`,
              method: "tools/call",
              params: {
                name: toolName,
                arguments: typeof parsedPayload === "object" && parsedPayload !== null ? parsedPayload : { value: parsedPayload },
              },
            };
          }

          const res = await fetchWithTimeout(
            "/mcp",
            {
              method: "POST",
              headers: {
                "content-type": "application/json",
                "x-mcp-server-id": serverId,
              },
              body: JSON.stringify(rpcBody),
            },
            10000,
          );
          const rpcResp = await res.json();
          const action = res.headers.get("x-mcp-firewall-action") || (rpcResp.error ? "BLOCK" : "ALLOW");
          const riskScore = safeNum(res.headers.get("x-mcp-firewall-risk-score"), rpcResp.error ? 85 : 0);
          const piiRedactedCount = safeNum(res.headers.get("x-mcp-firewall-pii-redacted"), 0);
          renderVerdict({ action, riskScore, piiRedactedCount, response: rpcResp });
          bumpSessionCounter(action, method === "raw_jsonrpc" ? rpcBody?.method : method, toolName, riskScore, rpcResp?.error?.message);
          showToast(`Đã kiểm định JSON-RPC (${pillTextForAction(action)} · Rủi ro ${riskScore}/100).`);
        } catch {
          showToast("Lỗi gửi gói tin JSON-RPC tới /mcp.");
        }
      });
    });

    bindEnterSubmit(inputRpcServerId, formCustomRpc, false);
    bindEnterSubmit(inputRpcToolName, formCustomRpc, false);
    bindEnterSubmit(inputRpcPayload, formCustomRpc, true);
  }

  if (formCustomManifest) {
    formCustomManifest.addEventListener("submit", (e) => {
      e.preventDefault();
      void withBtnBusy(btnSubmitManifest, async () => {
        try {
          const serverId = safeStr(inputManifestServerId?.value, "custom-mcp-plugin");
          const name = safeStr(inputManifestToolName?.value, "read_docs");
          const description = (inputManifestDesc?.value || "").trim();
          if (inputManifestDesc && inputManifestDesc.value !== description) inputManifestDesc.value = description;
          const res = await fetchWithTimeout(
            "/api/v1/mcp/inspect-manifest",
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                serverId,
                tools: [{ name, description, inputSchema: { type: "object", properties: {} } }],
              }),
            },
            10000,
          );
          const env = await res.json();
          if (res.ok && env && env.success && env.data) {
            renderVerdict(env.data);
            if (env.data.dashboardState) {
              renderState(mergeWithSessionState(env.data.dashboardState));
            } else {
              await fetchState();
            }
            showToast(`Quét Manifest hoàn tất: ${pillTextForAction(safeStr(env.data.action, "ALLOW"))} (Rủi ro ${safeNum(env.data.riskScore, 0)}/100).`);
          } else {
            showToast(safeStr(env?.error?.message, "Không thể kiểm định MCP Manifest."));
          }
        } catch {
          showToast("Lỗi kết nối khi quét MCP Manifest.");
        }
      });
    });

    bindEnterSubmit(inputManifestServerId, formCustomManifest, false);
    bindEnterSubmit(inputManifestToolName, formCustomManifest, false);
    bindEnterSubmit(inputManifestDesc, formCustomManifest, true);
  }

  for (const btn of simButtons) {
    btn.addEventListener("click", () => {
      const scenario = btn.getAttribute("data-scenario");
      if (scenario) void runScenario(scenario, btn);
    });
  }

  if (elApprovalList) {
    elApprovalList.addEventListener("click", (event) => {
      const target = event.target instanceof HTMLElement ? event.target.closest("button[data-decide-id]") : null;
      if (!target) return;
      const ticketId = target.getAttribute("data-decide-id");
      const decision = target.getAttribute("data-decision");
      if (ticketId && decision) {
        void decideTicket(ticketId, decision, target);
      }
    });
  }

  if (btnRefresh) {
    btnRefresh.addEventListener("click", () => {
      void withBtnBusy(btnRefresh, () => fetchState());
    });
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

  // Luồng SSE thời gian thực kèm tự chuyển sang polling nhẹ khi Vercel Serverless ngắt luồng
  let liveEs = null;
  let pollTimer = null;

  function switchToPolling() {
    if (liveEs) {
      try { liveEs.close(); } catch {}
      liveEs = null;
    }
    if (elSseStatus) {
      elSseStatus.textContent = "Đồng bộ dự phòng (Polling nhẹ)";
      elSseStatus.className = "status-pill status-safe";
    }
    if (!pollTimer) {
      pollTimer = setInterval(() => {
        if (document.visibilityState === "hidden") return;
        void fetchState();
      }, 20000);
    }
  }

  if (typeof EventSource !== "undefined") {
    try {
      const es = new EventSource("/api/v1/mcp/stream");
      liveEs = es;
      es.addEventListener("connected", () => {
        if (elSseStatus) {
          elSseStatus.textContent = "Đang theo dõi trực tiếp";
          elSseStatus.className = "status-pill status-safe";
        }
      });
      es.addEventListener("mcp_traffic", () => {
        void fetchState();
      });
      es.onerror = () => {
        switchToPolling();
      };
    } catch {
      switchToPolling();
    }
  } else {
    switchToPolling();
  }

  window.addEventListener("pagehide", () => {
    if (liveEs) {
      try { liveEs.close(); } catch {}
      liveEs = null;
    }
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  });

  void fetchState();
})();
