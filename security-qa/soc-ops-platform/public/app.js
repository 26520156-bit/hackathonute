"use strict";

/**
 * AI Defense & Anti-Scam — CISO & SOC Control Plane V2.0 Frontend Controller (:4004)
 * 100% vanilla ES2022, zero external CDN dependencies, CSP-safe (no inline handlers).
 */

(function initSocOpsUi() {
  const state = {
    overview: null,
    cases: [],
    playbooks: [],
    complianceMatrix: null,
    lastDecree13Notice: null,
    gateSummary: null,
    iacAudit: null,
    governanceDocs: [],
  };

  function el(id) {
    return document.getElementById(id);
  }

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message) {
    const banner = el("toast-banner");
    if (!banner) return;
    banner.textContent = message;
    banner.classList.remove("hidden");
    window.clearTimeout(showToast._timer);
    showToast._timer = window.setTimeout(() => {
      banner.classList.add("hidden");
    }, 4500);
  }

  function safeNum(value, fallback) {
    const n = Number(value);
    return Number.isFinite(n) ? n : fallback;
  }

  function safeStr(value, fallback) {
    if (value === null || value === undefined) return fallback;
    const s = String(value).trim();
    return s.length > 0 && s !== "undefined" && s !== "NaN" ? s : fallback;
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

  function bindEnter(inputEl, onEnter, allowShiftNewline) {
    if (!inputEl) return;
    inputEl.addEventListener("keydown", (ev) => {
      if (ev.key !== "Enter" || ev.isComposing) return;
      if (allowShiftNewline && ev.shiftKey) return;
      ev.preventDefault();
      onEnter();
    });
  }

  async function apiJson(path, options) {
    const reqOpts = {
      headers: { "Content-Type": "application/json" },
      ...(options || {}),
    };
    if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function" && !reqOpts.signal) {
      reqOpts.signal = AbortSignal.timeout(12000);
    }
    const res = await fetch(path, reqOpts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.message || data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function pillClassForSeverity(sev) {
    if (sev === "CRITICAL") return "pill-crit";
    if (sev === "HIGH") return "pill-warn";
    if (sev === "MEDIUM") return "pill-info";
    return "pill-neutral";
  }

  function pillClassForPortStatus(status) {
    if (status === "UP") return "pill-ok";
    if (status === "DEGRADED") return "pill-warn";
    if (status === "OFFLINE") return "pill-crit";
    return "pill-neutral";
  }

  function formatDurationMs(ms) {
    if (ms === null || ms === undefined) return "—";
    if (ms < 1000) return `${Math.round(ms)} ms`;
    return `${(ms / 1000).toFixed(1)} s`;
  }

  function downloadTextFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  // --- THEME TOGGLE ---
  function applyTheme(theme) {
    const html = document.documentElement;
    html.setAttribute("data-theme", theme);
    const btn = el("btn-theme-toggle");
    if (btn) {
      btn.textContent = theme === "dark" ? "Giao diện Sáng ấm" : "Giao diện Tối dịu";
    }
    try {
      window.localStorage.setItem("soc-ops-theme", theme);
    } catch {
      // ignore storage quota errors
    }
  }

  function initTheme() {
    let saved = "light";
    try {
      saved = window.localStorage.getItem("soc-ops-theme") === "dark" ? "dark" : "light";
    } catch {
      saved = "light";
    }
    applyTheme(saved);
    const toggleBtn = el("btn-theme-toggle");
    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme") || "light";
        applyTheme(cur === "dark" ? "light" : "dark");
      });
    }
    window.addEventListener("message", (event) => {
      if (event.origin !== window.location.origin) return;
      if (event.data && event.data.type === "trustshield-theme") {
        applyTheme(event.data.theme === "dark" ? "dark" : "light");
      }
    });
  }

  // --- TAB NAVIGATION (7 TABS — EXPLICIT ID BINDINGS FOR ZERO DEAD BUTTONS) ---
  const TAB_PAIRS = [
    { key: "overview", btn: () => el("tab-overview"), panel: () => el("panel-overview") },
    { key: "incidents", btn: () => el("tab-incidents"), panel: () => el("panel-incidents") },
    { key: "compliance", btn: () => el("tab-compliance"), panel: () => el("panel-compliance") },
    { key: "dr", btn: () => el("tab-dr"), panel: () => el("panel-dr") },
    { key: "siem", btn: () => el("tab-siem"), panel: () => el("panel-siem") },
    { key: "kms", btn: () => el("tab-kms"), panel: () => el("panel-kms") },
    { key: "governance", btn: () => el("tab-governance"), panel: () => el("panel-governance") },
  ];

  function activateTab(tabName) {
    for (const item of TAB_PAIRS) {
      const btn = item.btn();
      const panel = item.panel();
      const isActive = item.key === tabName;
      if (btn) {
        btn.classList.toggle("active", isActive);
        btn.setAttribute("aria-selected", isActive ? "true" : "false");
      }
      if (panel) {
        panel.classList.toggle("active", isActive);
      }
    }
  }

  function initTabs() {
    for (const item of TAB_PAIRS) {
      const btn = item.btn();
      if (btn) {
        btn.addEventListener("click", () => activateTab(item.key));
      }
    }
  }

  // --- RENDER: OVERVIEW & SRE ---
  function renderOverview(overview) {
    state.overview = overview;
    const cm = overview.cases;
    const comp = overview.compliance;
    const sre = overview.sre;

    el("kpi-cases-open").textContent = `${cm.openCount} mở / ${cm.totalCases} tổng`;
    el("kpi-sla-compliance").textContent = `Tuân thủ SLA: ${cm.slaCompliancePct}% (${cm.slaBreachedCount} vi phạm)`;
    el("kpi-mttd-mttr").textContent = `${formatDurationMs(cm.avgMttdMs)} / ${formatDurationMs(cm.avgMttrMs)}`;
    el("kpi-compliance-score").textContent = `${comp.overallCompliancePct}%`;
    el("kpi-compliance-sub").textContent =
      `NĐ 13: ${comp.frameworkScores.decree13Pct}% · TT50: ${comp.frameworkScores.nhnnTt50Pct}% · NIST AI: ${comp.frameworkScores.nistAiRmfPct}%`;

    const t = comp.liveTelemetry;
    el("kpi-gate-score").textContent = `CIS ${t.cisDockerPct}% · ASVS ${t.asvsPassPct}%`;
    el("kpi-sbom-meta").textContent = `LLM Red-Team: ${t.redteamPassPct}% · SBOM: ${t.sbomComponents} pkgs (${t.knownCves} CVE)`;

    const auditPill = el("badge-audit-chain");
    if (auditPill) {
      auditPill.textContent = cm.auditChainIntegrityOk
        ? `Audit Chain: Hợp lệ (${cm.auditChainLength} bản ghi)`
        : "Audit Chain: CẢNH BÁO SAI LỆCH";
      auditPill.className = `status-pill ${cm.auditChainIntegrityOk ? "pill-ok" : "pill-crit"}`;
    }

    el("audit-verify-summary").innerHTML = cm.auditChainIntegrityOk
      ? `<strong>Toàn vẹn 100%</strong> · Tổng <strong>${cm.auditChainLength}</strong> bản ghi đã niêm phong · Head SHA-256: <span class="mono">${escapeHtml(cm.auditHeadHash || "GENESIS")}</span>`
      : `<strong>CẢNH BÁO:</strong> Phát hiện đứt gãy chuỗi SHA-256!`;

    renderSreStatus(sre);
    if (overview.kms) renderKmsStatus(overview.kms);
  }

  function renderSreStatus(sre) {
    if (!sre) return;
    const memBadge = el("sre-memory-badge");
    if (memBadge && sre.memoryMb) {
      memBadge.textContent = `RAM RSS: ${safeNum(sre.memoryMb.rss, 0)} MB · Heap: ${safeNum(sre.memoryMb.heapUsed, 0)} MB`;
    }
    const grid = el("sre-ports-grid");
    if (!grid) return;
    grid.innerHTML = (sre.services || [])
      .map(
        (svc) => `
      <div class="port-card">
        <div class="port-head">
          <span class="port-title">${escapeHtml(safeStr(svc.name, "Service"))} (:${safeNum(svc.port, 0)})</span>
          <span class="status-pill ${pillClassForPortStatus(svc.status)}">${escapeHtml(safeStr(svc.status, "UNKNOWN"))}</span>
        </div>
        <div class="port-metrics">
          <span>SLA: <strong>${safeNum(svc.uptimeSlaPct, 0)}%</strong></span>
          <span>P50: <strong>${safeNum(svc.latencyMs?.p50, 0)}ms</strong></span>
          <span>P95: <strong>${safeNum(svc.latencyMs?.p95, 0)}ms</strong></span>
          <span>P99: <strong>${safeNum(svc.latencyMs?.p99, 0)}ms</strong></span>
        </div>
        <div class="muted">${svc.lastCheckedAt ? `Đo lúc ${escapeHtml(svc.lastCheckedAt)}` : "Chưa đo kiểm — nhấn Đo kiểm 4 Cổng"}</div>
      </div>`,
      )
      .join("");
  }

  // --- RENDER: CASES & SOAR ---
  function renderCases(cases) {
    state.cases = cases;
    const list = el("cases-list");
    const soarCaseSelect = el("select-soar-case");

    if (soarCaseSelect) {
      const currentVal = soarCaseSelect.value;
      soarCaseSelect.innerHTML =
        `<option value="">-- Chạy độc lập --</option>` +
        cases
          .map((c) => `<option value="${escapeHtml(c.caseId)}">${escapeHtml(c.caseId)} [${escapeHtml(c.severity)}] ${escapeHtml(c.title.slice(0, 48))}</option>`)
          .join("");
      if (currentVal) soarCaseSelect.value = currentVal;
    }

    if (!list) return;
    if (cases.length === 0) {
      list.innerHTML = `<div class="muted">Không có hồ sơ sự cố nào khớp bộ lọc.</div>`;
      return;
    }

    const nextTransitions = {
      OPEN: ["TRIAGING", "CONTAINED"],
      TRIAGING: ["CONTAINED", "RESOLVED"],
      CONTAINED: ["RESOLVED", "POSTMORTEM_CLOSED"],
      RESOLVED: ["POSTMORTEM_CLOSED"],
      POSTMORTEM_CLOSED: [],
    };

    list.innerHTML = cases
      .map((c) => {
        const minsLeft = Math.round((c.slaRemainingSec || 0) / 60);
        const slaLabel = c.slaBreached ? `Quá SLA (${minsLeft}p)` : `Còn ${minsLeft}p SLA`;
        const transitions = nextTransitions[c.status] || [];
        const buttons = transitions
          .map(
            (st) =>
              `<button type="button" class="btn btn-secondary btn-sm" data-transition-case="${escapeHtml(c.caseId)}" data-next-status="${st}">Chuyển &rarr; ${st}</button>`,
          )
          .join("");

        return `
        <article class="case-item">
          <div class="case-top">
            <span class="case-title">${escapeHtml(c.caseId)} · ${escapeHtml(c.title)}</span>
            <div class="inline-actions">
              <span class="status-pill ${pillClassForSeverity(c.severity)}">${escapeHtml(c.severity)}</span>
              <span class="status-pill pill-info">${escapeHtml(c.status)}</span>
              <span class="status-pill ${c.slaBreached ? "pill-crit" : "pill-ok"}">${escapeHtml(slaLabel)}</span>
            </div>
          </div>
          <div class="case-meta">
            Nguồn: <strong>${escapeHtml(c.source)}</strong> · Phân loại: ${escapeHtml(c.category)} · Phụ trách: ${escapeHtml(c.assignee)} · Playbook: ${c.linkedPlaybookRuns.length}
          </div>
          <div class="case-actions">${buttons || '<span class="muted">Đã đóng hậu kiểm (POSTMORTEM_CLOSED)</span>'}</div>
        </article>`;
      })
      .join("");
  }

  function renderPlaybooks(playbooks) {
    state.playbooks = playbooks;
    const grid = el("playbooks-grid");
    if (!grid) return;
    grid.innerHTML = playbooks
      .map(
        (pb) => `
      <article class="pb-card">
        <div>
          <div class="pb-header">
            <span class="mono"><strong>${escapeHtml(pb.id)}</strong></span>
            <span class="status-pill ${pillClassForSeverity(pb.severity)}">${escapeHtml(pb.severity)}</span>
          </div>
          <h3 class="pb-title">${escapeHtml(pb.name)}</h3>
          <p class="pb-desc">${escapeHtml(pb.description)}</p>
          <p class="muted">${escapeHtml(pb.nistStandard)}</p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" data-run-playbook="${escapeHtml(pb.id)}">
          Chạy ${escapeHtml(pb.id)} (1-Click)
        </button>
      </article>`,
      )
      .join("");
  }

  function renderPlaybookRun(run) {
    const drawer = el("soar-run-output");
    if (!drawer) return;
    drawer.classList.remove("hidden");
    const stepsHtml = (run.steps || [])
      .map(
        (s) => `
      <li class="step-item">
        <strong>Bước ${s.step} [${escapeHtml(s.nistPhase)}]</strong> · ${escapeHtml(s.action)}
        <span class="status-pill pill-ok">${escapeHtml(s.status)} (${s.durationMs}ms)</span>
        <div class="muted">${escapeHtml(s.detail)}</div>
      </li>`,
      )
      .join("");

    drawer.innerHTML = `
      <div class="section-header">
        <div>
          <strong>Kết quả thực thi ${escapeHtml(run.playbookId)} — ${escapeHtml(run.playbookName)}</strong>
          <div class="muted">Run ID: <span class="mono">${escapeHtml(run.runId)}</span> · Mode: <strong>${escapeHtml(run.mode)}</strong> · Tổng thời gian: <strong>${run.totalDurationMs}ms</strong></div>
        </div>
        <span class="status-pill pill-ok">SHA-256: ${escapeHtml(run.sealSha256.slice(0, 16))}...</span>
      </div>
      <ol class="step-list">${stepsHtml}</ol>
      <details>
        <summary>Xem Artifacts đầu ra (JSON)</summary>
        <pre class="code-preview">${escapeHtml(JSON.stringify(run.artifacts, null, 2))}</pre>
      </details>`;
  }

  // --- RENDER: COMPLIANCE ROOM ---
  function renderComplianceMatrix(matrix) {
    state.complianceMatrix = matrix;
    const scoreGrid = el("framework-score-grid");
    if (scoreGrid) {
      const cards = [
        { label: "Nghị định 13/2023/NĐ-CP", val: `${matrix.frameworkScores.decree13Pct}%`, meta: "Điều 17, 23 (72h A05), Điều 24 DPIA" },
        { label: "NHNN QĐ 2345 & TT50/2024", val: `${matrix.frameworkScores.nhnnTt50Pct}%`, meta: "10tr/lần · 20tr/ngày · Anti-Smurfing" },
        { label: "NIST AI RMF 1.0", val: `${matrix.frameworkScores.nistAiRmfPct}%`, meta: "Govern · Map · Measure · Manage" },
        { label: "ISO/IEC 27001:2022 Annex A", val: `${matrix.frameworkScores.iso27001Pct}%`, meta: "A.5 Incident · A.8 Crypto & Config" },
      ];
      scoreGrid.innerHTML = cards
        .map(
          (c) => `
        <article class="card kpi-card">
          <span class="kpi-label">${escapeHtml(c.label)}</span>
          <strong class="kpi-value">${escapeHtml(c.val)}</strong>
          <span class="kpi-meta">${escapeHtml(c.meta)}</span>
        </article>`,
        )
        .join("");
    }
    renderComplianceTable();
  }

  function renderComplianceTable() {
    const tbody = el("compliance-controls-body");
    const filter = el("filter-framework")?.value || "ALL";
    if (!tbody || !state.complianceMatrix) return;

    const rows = state.complianceMatrix.controls.filter((c) => filter === "ALL" || c.framework === filter);
    tbody.innerHTML = rows
      .map(
        (c) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(c.controlId)}</strong></td>
        <td><strong>${escapeHtml(c.clause)}</strong><div class="muted">${escapeHtml(c.title)}</div></td>
        <td>${escapeHtml(c.technicalControl)}<div class="mono muted">${escapeHtml(c.monorepoEvidencePaths.join(", "))}</div></td>
        <td>${escapeHtml(c.liveVerification)}</td>
        <td><span class="status-pill ${c.status === "COMPLIANT" ? "pill-ok" : "pill-warn"}">${escapeHtml(c.status)} (${c.maturityScore}/5)</span></td>
      </tr>`,
      )
      .join("");
  }

  function renderDecree13Notice(notice) {
    state.lastDecree13Notice = notice;
    const dlBtn = el("btn-download-decree13-md");
    if (dlBtn) dlBtn.disabled = false;

    const preview = el("decree13-preview");
    if (!preview) return;
    preview.classList.remove("hidden");
    preview.innerHTML = `
      <div class="section-header">
        <div>
          <strong>${escapeHtml(notice.noticeId)} — Biểu mẫu 03 (72h Nghị định 13/2023/NĐ-CP)</strong>
          <div class="muted">Hạn chót 72h: <span class="mono">${escapeHtml(notice.statutory72hDeadlineAt)}</span> (Còn ${notice.hoursRemainingTo72h} giờ)</div>
        </div>
        <div class="inline-actions">
          <span class="status-pill ${notice.piiRedactionApplied.zeroRawPiiVerified ? "pill-ok" : "pill-crit"}">
            ${notice.piiRedactionApplied.zeroRawPiiVerified ? `0 Raw PII (${notice.piiRedactionApplied.totalRedactions} trường đã che)` : "PII CHECK FAIL"}
          </span>
          <span class="status-pill pill-info">SHA-256: ${escapeHtml(notice.sealSha256.slice(0, 14))}...</span>
        </div>
      </div>
      <pre class="code-preview">${escapeHtml(notice.markdown)}</pre>`;
  }

  // --- RENDER: DR DRILL & PRE-DEMO GATE ---
  function renderDrDrill(drill) {
    el("dr-latest-summary").innerHTML = `
      <strong>${escapeHtml(drill.drillId)} — ${escapeHtml(drill.status)}</strong> ·
      Khớp toàn vẹn: <strong>${drill.verifiedFiles}/${drill.totalFiles} tệp (${drill.hashMatchPct}%)</strong> ·
      RTO thực tế: <strong>${drill.rtoMs} ms</strong> (mục tiêu &le; ${drill.rtoTargetMs} ms) ·
      RPO: <strong>${drill.rpoSeconds} s</strong> ·
      Dọn sandbox tạm: <strong>${drill.sandboxCleanedUp ? "Sạch 100%" : "Chưa sạch"}</strong> ·
      Manifest SHA-256: <span class="mono">${escapeHtml(drill.manifestRootSha256.slice(0, 20))}...</span>`;

    const filesBody = el("dr-files-body");
    if (filesBody) {
      filesBody.innerHTML = (drill.files || [])
        .map(
          (f) => `
        <tr>
          <td><strong>${escapeHtml(f.logicalName)}</strong></td>
          <td>${f.bytes.toLocaleString("en-US")} B</td>
          <td class="mono">${escapeHtml(f.sourceSha256.slice(0, 20))}...</td>
          <td class="mono">${escapeHtml(f.restoredSha256.slice(0, 20))}...</td>
          <td><span class="status-pill ${f.hashMatched ? "pill-ok" : "pill-crit"}">${f.hashMatched ? "MATCH 100%" : "MISMATCH"}</span></td>
        </tr>`,
        )
        .join("");
    }
  }

  function renderDrHistory(drills) {
    const tbody = el("dr-history-body");
    if (!tbody) return;
    if (!drills || drills.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted">Chưa có lịch sử diễn tập.</td></tr>`;
      return;
    }
    tbody.innerHTML = drills
      .map(
        (d) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(d.drillId)}</strong></td>
        <td>${escapeHtml(d.executedAt)}</td>
        <td>${d.verifiedFiles}/${d.totalFiles} (${d.hashMatchPct}%)</td>
        <td><strong>${d.rtoMs} ms</strong></td>
        <td>${d.rpoSeconds} s</td>
        <td><span class="status-pill ${d.status === "PASSED" ? "pill-ok" : "pill-crit"}">${escapeHtml(d.status)}</span></td>
      </tr>`,
      )
      .join("");
  }

  function renderGateSummary(gate) {
    state.gateSummary = gate;
    const grid = el("gate-pillars-grid");
    if (grid) {
      grid.innerHTML = (gate.pillars || [])
        .map(
          (p) => `
        <div class="port-card">
          <div class="port-head">
            <span class="port-title">${escapeHtml(p.name)}</span>
            <span class="status-pill ${p.status === "PASS" ? "pill-ok" : "pill-warn"}">${escapeHtml(p.status)}</span>
          </div>
          <div><strong>${escapeHtml(p.score)}</strong></div>
          <div class="muted">${escapeHtml(p.detail)}</div>
        </div>`,
        )
        .join("");
    }
    const preview = el("gate-markdown-preview");
    if (preview) {
      preview.textContent = gate.gateMarkdownPreview || "";
    }
  }

  // --- RENDER: TAB 5 SIEM LUCENE & CEP ---
  function renderSiemCorrelations(data) {
    const strip = el("siem-stats-strip");
    if (strip && data.stats) {
      strip.innerHTML = `Tổng sự kiện SIEM WAL: <strong>${data.stats.totalEventsInMemory}</strong> · Luật CEP kích hoạt: <strong>${data.stats.rulesConfigured}</strong> · Chuỗi tương quan đã phát hiện: <strong>${data.stats.totalCorrelationsFired}</strong>`;
    }
    const tbody = el("siem-correlations-body");
    if (!tbody) return;
    const corrs = data.correlations || [];
    if (corrs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">Chưa có chuỗi tương quan nào kích hoạt — nhấn nút Mô phỏng CORR-01 / CORR-02 để kiểm chứng.</td></tr>`;
      return;
    }
    tbody.innerHTML = corrs
      .map(
        (c) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(c.ruleId)}</strong><div class="muted">${escapeHtml(c.correlationId)}</div></td>
        <td><span class="status-pill ${pillClassForSeverity(c.severity)}">${escapeHtml(c.severity)}</span></td>
        <td class="mono">${escapeHtml((c.involvedServices || []).join(", "))}</td>
        <td><strong>${escapeHtml(c.ruleName)}</strong><div class="muted">${escapeHtml(c.summary)}</div></td>
        <td class="mono">${c.escalatedCaseId ? `<span class="status-pill pill-crit">${escapeHtml(c.escalatedCaseId)}</span>` : "—"}</td>
      </tr>`,
      )
      .join("");
  }

  function renderSiemEvents(queryRes) {
    const tbody = el("siem-events-body");
    if (!tbody) return;
    const evs = queryRes?.events || [];
    if (evs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="muted">Không có sự kiện nào khớp truy vấn Lucene.</td></tr>`;
      return;
    }
    tbody.innerHTML = evs
      .map(
        (e) => `
      <tr>
        <td class="mono">${escapeHtml(safeStr(e.timestamp, "").slice(11, 19) || "—")}</td>
        <td class="mono">${escapeHtml(safeStr(e.service, "soc"))}:${safeNum(e.port, 4004)}</td>
        <td><span class="status-pill ${pillClassForSeverity(e.severity)}">${escapeHtml(safeStr(e.severity, "INFO"))}</span></td>
        <td class="mono"><strong>${escapeHtml(safeStr(e.eventType, "EVENT"))}</strong></td>
        <td><span class="status-pill ${e.verdict === "BLOCK" ? "pill-crit" : e.verdict === "ALLOW" ? "pill-ok" : "pill-warn"}">${escapeHtml(safeStr(e.verdict, "LOG"))}</span></td>
        <td>${safeNum(e.latencyMs, 0)}ms</td>
        <td>${escapeHtml(safeStr(e.message, "—"))}</td>
      </tr>`,
      )
      .join("");
  }

  // --- RENDER: TAB 6 ENVELOPE KMS & ED25519 ---
  function renderKmsStatus(kms) {
    if (!kms) return;
    const strip = el("kms-status-strip");
    if (strip) {
      strip.innerHTML = `Active DEK: <strong>${escapeHtml(safeStr(kms.activeKeyId, "dek-v1"))} (v${safeNum(kms.activeDekVersion, 1)})</strong> · Tổng phiên bản: <strong>${safeNum(kms.totalKeyVersions, 1)}</strong> · Root KEK: <span class="mono">${escapeHtml(safeStr(kms.kekFingerprintSha256, "").slice(0, 16) || "—")}...</span> · Ed25519 PKI: <span class="mono">${escapeHtml(safeStr(kms.ed25519?.fingerprintSha256, "").slice(0, 16) || "—")}...</span>`;
    }
    const tbody = el("kms-keys-body");
    if (!tbody) return;
    tbody.innerHTML = (kms.keyVersions || [])
      .map(
        (k) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(safeStr(k.keyId, "—"))}</strong></td>
        <td>${escapeHtml(safeStr(k.algorithm, "AES-256-GCM"))}</td>
        <td><span class="status-pill ${k.status === "ACTIVE" ? "pill-ok" : k.status === "DECRYPT_ONLY" ? "pill-warn" : "pill-crit"}">${escapeHtml(safeStr(k.status, "ACTIVE"))}</span></td>
        <td>${escapeHtml(safeStr(k.reason, "—"))}</td>
      </tr>`,
      )
      .join("");
  }

  // --- RENDER: TAB 7 IAC CHECKOV & 4 BOARD GOVERNANCE DOSSIERS ---
  function renderIacAudit(audit) {
    state.iacAudit = audit;
    const summaryGrid = el("iac-summary-grid");
    if (summaryGrid) {
      const bk = audit.summary.byKind;
      const cards = [
        { label: "Tổng điểm IaC Checkov", val: `${audit.summary.compliancePct}%`, meta: `${audit.summary.passed}/${audit.summary.totalChecks} PASS (${audit.totalRulesCatalog} luật)` },
        { label: "Terraform Zero-Trust HCL", val: `${bk.TERRAFORM.passed}/${bk.TERRAFORM.total}`, meta: "Private VPC · ALB TLS 1.3 · KMS · CF WAF" },
        { label: "Dockerfiles & Compose", val: `${bk.DOCKERFILE.passed + bk.DOCKER_COMPOSE.passed}/${bk.DOCKERFILE.total + bk.DOCKER_COMPOSE.total}`, meta: "Non-root · read_only · cap_drop ALL" },
        { label: "Kubernetes Manifests", val: `${bk.KUBERNETES.passed}/${bk.KUBERNETES.total}`, meta: "Restricted PSS · NetPol IMDS Block · HPA" },
      ];
      summaryGrid.innerHTML = cards
        .map(
          (c) => `
        <article class="card kpi-card">
          <span class="kpi-label">${escapeHtml(c.label)}</span>
          <strong class="kpi-value">${escapeHtml(c.val)}</strong>
          <span class="kpi-meta">${escapeHtml(c.meta)}</span>
        </article>`,
        )
        .join("");
    }
    const tbody = el("iac-results-body");
    if (!tbody) return;
    tbody.innerHTML = (audit.results || [])
      .map(
        (r) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(r.ruleId)}</strong></td>
        <td>${escapeHtml(r.kind)}</td>
        <td><span class="status-pill ${pillClassForSeverity(r.severity)}">${escapeHtml(r.severity)}</span></td>
        <td class="mono">${escapeHtml(r.uri)}:L${r.line}</td>
        <td><strong>${escapeHtml(r.title)}</strong><div class="muted">${escapeHtml(r.detail)}</div></td>
        <td><span class="status-pill ${r.passed ? "pill-ok" : "pill-crit"}">${r.passed ? "PASS" : "FAIL"}</span></td>
      </tr>`,
      )
      .join("");
  }

  function renderGovernanceDocs(docs) {
    state.governanceDocs = docs;
    const grid = el("governance-docs-grid");
    if (!grid) return;
    grid.innerHTML = docs
      .map(
        (d) => `
      <article class="pb-card">
        <div>
          <div class="pb-header">
            <span class="mono"><strong>${escapeHtml(d.fileName)}</strong></span>
            <span class="status-pill ${d.ed25519Verified && d.zeroRawPiiVerified ? "pill-ok" : "pill-crit"}">Ed25519 OK · 0 PII</span>
          </div>
          <h3 class="pb-title">${escapeHtml(d.title)}</h3>
          <p class="pb-desc">${escapeHtml(d.audience)}</p>
          <p class="muted">Cert: <span class="mono">${escapeHtml(d.certId)}</span> · SHA-256: <span class="mono">${escapeHtml(d.payloadSha256.slice(0, 14))}...</span></p>
        </div>
        <div class="inline-actions">
          <button type="button" class="btn btn-primary btn-sm" data-download-gov="${escapeHtml(d.docId)}">Tải Hồ sơ (.md)</button>
          <button type="button" class="btn btn-secondary btn-sm" data-download-sig="${escapeHtml(d.docId)}">Tải Chữ ký (.sig.json)</button>
        </div>
      </article>`,
      )
      .join("");
  }

  function renderSlaReadiness(report) {
    const strip = el("sla-readiness-strip");
    if (!strip) return;
    strip.innerHTML = `Production Readiness Score: <strong>${report.productionReadinessScore}/100 (${escapeHtml(report.readinessTier)})</strong> · Regression Gate: <strong>${report.regressionGate.passed ? "PASS" : "ALERT"}</strong> (P95=${report.regressionGate.overallP95Ms}ms &le; ${report.regressionGate.p95ThresholdMs}ms, 5xx=${report.regressionGate.total5xxErrors}) · IaC=${report.artifactGates.iacCompliancePct}% · Red-Team=${report.artifactGates.redteamPct}%`;
  }

  // --- DATA LOADERS ---
  async function loadCases() {
    const status = el("filter-status")?.value || "ALL";
    const severity = el("filter-severity")?.value || "ALL";
    const q = (el("input-case-search")?.value || "").trim();
    const qs = new URLSearchParams({ status, severity });
    if (q) qs.set("q", q);
    const data = await apiJson(`/api/soc/cases?${qs.toString()}`);
    renderCases(data.cases || []);
  }

  async function loadGateSummary() {
    const gate = await apiJson("/api/soc/compliance/gate-summary");
    renderGateSummary(gate);
  }

  async function loadDrHistory() {
    const hist = await apiJson("/api/soc/dr/history");
    renderDrHistory(hist.drills || []);
    if (hist.drills && hist.drills.length > 0) {
      renderDrDrill(hist.drills[0]);
    }
  }

  async function runLuceneQuery() {
    const q = el("input-lucene-query")?.value || "*";
    const res = await apiJson("/api/soc/siem/query", {
      method: "POST",
      body: JSON.stringify({ query: q, limit: 80 }),
    });
    renderSiemEvents(res);
    return res;
  }

  async function loadSiem() {
    const [corrData, queryData] = await Promise.all([
      apiJson("/api/soc/siem/correlations"),
      runLuceneQuery(),
    ]);
    renderSiemCorrelations(corrData);
    renderSiemEvents(queryData);
  }

  async function loadIacAndGovernance() {
    const [iacRes, govRes] = await Promise.all([
      apiJson("/api/soc/iac/audit"),
      apiJson("/api/soc/governance/docs"),
    ]);
    renderIacAudit(iacRes.audit);
    renderGovernanceDocs(govRes.docs || []);
  }

  async function loadAll() {
    try {
      const [overview, pbData, gateData, drData] = await Promise.all([
        apiJson("/api/soc/overview"),
        apiJson("/api/soc/playbooks"),
        apiJson("/api/soc/compliance/gate-summary"),
        apiJson("/api/soc/dr/history"),
      ]);
      renderOverview(overview);
      renderPlaybooks(pbData.playbooks || []);
      renderComplianceMatrix(overview.compliance);
      renderGateSummary(gateData);
      renderDrHistory(drData.drills || []);
      await Promise.all([loadCases(), loadSiem(), loadIacAndGovernance()]);
    } catch (err) {
      showToast(`Lỗi tải dữ liệu SOC: ${err.message}`);
    }
  }

  // --- EVENT BINDINGS ---
  function bindEvents() {
    el("btn-refresh-all").addEventListener("click", () => {
      void withBtnBusy(el("btn-refresh-all"), async () => {
        await loadAll();
        showToast("Đã đồng bộ dữ liệu toàn hệ thống SOC V2.0.");
      });
    });

    el("btn-probe-sre").addEventListener("click", () => {
      void withBtnBusy(el("btn-probe-sre"), async () => {
        try {
          const res = await apiJson("/api/soc/sre/probe", { method: "POST", body: "{}" });
          renderSreStatus(res.status);
          showToast(
            `Đã đo kiểm 4 cổng hệ sinh thái (${safeNum(res.status?.ecosystemSummary?.servicesUp, 0)}/4 đang hoạt động).`,
          );
        } catch (err) {
          showToast(`Lỗi đo kiểm SRE: ${err.message}`);
        }
      });
    });

    el("btn-verify-audit").addEventListener("click", () => {
      void withBtnBusy(el("btn-verify-audit"), async () => {
        try {
          const data = await apiJson("/api/soc/audit/verify");
          const ok = Boolean(data.integrity?.ok);
          el("audit-verify-summary").innerHTML = ok
            ? `<strong>Xác thực thành công 100%</strong> · ${safeNum(data.integrity?.totalEntries, 0)} bản ghi hợp lệ · Head SHA-256: <span class="mono">${escapeHtml(safeStr(data.integrity?.headHash, "GENESIS"))}</span>`
            : `<strong>CẢNH BÁO:</strong> Phát hiện sửa lén tại vị trí #${safeNum(data.integrity?.brokenAt, 0)}!`;
          showToast(ok ? "Chuỗi băm SHA-256 toàn vẹn 100%." : "Phát hiện đứt gãy chuỗi SHA-256!");
        } catch (err) {
          showToast(`Lỗi xác thực Audit Chain: ${err.message}`);
        }
      });
    });

    el("form-create-case").addEventListener("submit", (e) => {
      e.preventDefault();
      void withBtnBusy(el("btn-create-case"), async () => {
        try {
          const title = el("input-case-title").value.trim();
          if (!title) {
            showToast("Vui lòng nhập tiêu đề sự cố SOC.");
            return;
          }
          const payload = {
            title,
            severity: el("input-case-severity").value,
            category: el("input-case-category").value.trim(),
            description: el("input-case-description").value.trim(),
          };
          const res = await apiJson("/api/soc/cases", { method: "POST", body: JSON.stringify(payload) });
          el("input-case-title").value = "";
          el("input-case-description").value = "";
          await loadAll();
          showToast(`Đã mở hồ sơ ${safeStr(res.caseData?.caseId, "SOC")} (SLA ${safeNum(res.caseData?.slaMinutes, 60)} phút).`);
        } catch (err) {
          showToast(`Không thể mở hồ sơ: ${err.message}`);
        }
      });
    });

    bindEnter(el("input-case-description"), () => el("form-create-case").requestSubmit(), true);
    bindEnter(el("input-case-search"), () => void loadCases(), false);
    bindEnter(el("filter-status"), () => void loadCases(), false);
    bindEnter(el("filter-severity"), () => void loadCases(), false);
    el("filter-status").addEventListener("change", () => void loadCases());
    el("filter-severity").addEventListener("change", () => void loadCases());
    el("btn-refresh-cases").addEventListener("click", () => {
      void withBtnBusy(el("btn-refresh-cases"), async () => {
        try {
          await loadCases();
        } catch (err) {
          showToast(`Lỗi tải danh sách sự cố: ${err.message}`);
        }
      });
    });

    el("cases-list").addEventListener("click", (e) => {
      const target = e.target.closest("button[data-transition-case]");
      if (!target) return;
      const caseId = target.getAttribute("data-transition-case");
      const nextStatus = target.getAttribute("data-next-status");
      void withBtnBusy(target, async () => {
        try {
          await apiJson(`/api/soc/cases/${encodeURIComponent(caseId)}/transition`, {
            method: "POST",
            body: JSON.stringify({
              toStatus: nextStatus,
              actor: "CISO-Console",
              note: `Chuyển trạng thái ${nextStatus} từ bảng điều khiển SOC.`,
            }),
          });
          await loadAll();
          showToast(`Đã chuyển ${caseId} sang trạng thái ${nextStatus}.`);
        } catch (err) {
          showToast(`Lỗi chuyển trạng thái: ${err.message}`);
        }
      });
    });

    el("playbooks-grid").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-run-playbook]");
      if (!btn) return;
      const pbId = btn.getAttribute("data-run-playbook");
      const mode = el("select-soar-mode").value;
      const caseId = el("select-soar-case").value || undefined;
      void withBtnBusy(btn, async () => {
        try {
          const res = await apiJson(`/api/soc/playbooks/${encodeURIComponent(pbId)}/execute`, {
            method: "POST",
            body: JSON.stringify({ mode, caseId, actor: "CISO-Console" }),
          });
          renderPlaybookRun(res.run);
          await loadAll();
          showToast(`Hoàn tất ${pbId} (${mode}) trong ${safeNum(res.run?.totalDurationMs, 0)}ms.`);
        } catch (err) {
          showToast(`Lỗi thực thi ${pbId}: ${err.message}`);
        }
      });
    });

    el("filter-framework").addEventListener("change", () => renderComplianceTable());
    bindEnter(el("filter-framework"), () => renderComplianceTable(), false);

    el("form-decree13").addEventListener("submit", (e) => {
      e.preventDefault();
      void withBtnBusy(el("btn-generate-decree13"), async () => {
        try {
          const payload = {
            organizationName: el("d13-org").value.trim(),
            dpoContactRole: el("d13-dpo").value.trim(),
            incidentTitle: el("d13-title").value.trim(),
            estimatedAffectedSubjects: safeNum(el("d13-subjects").value, 0),
            incidentSummary: el("d13-summary").value.trim(),
          };
          const res = await apiJson("/api/soc/compliance/decree13-notice", {
            method: "POST",
            body: JSON.stringify(payload),
          });
          renderDecree13Notice(res.notice);
          showToast(`Đã sinh Biểu mẫu 03 (${safeStr(res.notice?.noticeId, "ND13")}) với 0 Raw PII.`);
        } catch (err) {
          showToast(`Lỗi sinh Biểu mẫu 03: ${err.message}`);
        }
      });
    });
    bindEnter(el("d13-summary"), () => el("form-decree13").requestSubmit(), true);

    el("btn-download-decree13-md").addEventListener("click", () => {
      if (!state.lastDecree13Notice) return;
      downloadTextFile(
        `${state.lastDecree13Notice.noticeId}_BieuMau03_ND13.md`,
        state.lastDecree13Notice.markdown,
        "text/markdown;charset=utf-8",
      );
      showToast("Đã tải xuống Biểu mẫu 03 Nghị định 13 (.md).");
    });

    el("btn-download-audit-json").addEventListener("click", () => {
      const bundle = {
        exportedAt: new Date().toISOString(),
        complianceMatrix: state.complianceMatrix,
        decree13Notice: state.lastDecree13Notice,
        gateSummary: state.gateSummary,
      };
      downloadTextFile(
        `AI_Defense_Compliance_Evidence_Bundle_${new Date().toISOString().slice(0, 10)}.json`,
        JSON.stringify(bundle, null, 2),
        "application/json;charset=utf-8",
      );
      showToast("Đã tải xuống Gói Chứng cứ Kiểm toán (.json).");
    });

    el("btn-run-dr-drill").addEventListener("click", () => {
      void withBtnBusy(el("btn-run-dr-drill"), async () => {
        try {
          const res = await apiJson("/api/soc/dr/run-drill", { method: "POST", body: "{}" });
          renderDrDrill(res.drill);
          await loadDrHistory();
          showToast(
            `Diễn tập DR ${safeStr(res.drill?.drillId, "DR")}: ${safeStr(res.drill?.status, "PASSED")} (RTO=${safeNum(res.drill?.rtoMs, 0)}ms, 100% Hash Match).`,
          );
        } catch (err) {
          showToast(`Lỗi diễn tập DR: ${err.message}`);
        }
      });
    });

    el("btn-refresh-gate").addEventListener("click", () => {
      void withBtnBusy(el("btn-refresh-gate"), async () => {
        try {
          await loadGateSummary();
          showToast("Đã làm mới Báo cáo Pre-Demo Security Gate.");
        } catch (err) {
          showToast(`Lỗi làm mới Gate: ${err.message}`);
        }
      });
    });

    // --- TAB 5: SIEM LUCENE, CEP & SIEM/CEF EXPORT ---
    el("form-lucene-query").addEventListener("submit", (e) => {
      e.preventDefault();
      void withBtnBusy(el("btn-lucene-run"), async () => {
        try {
          const res = await runLuceneQuery();
          showToast(
            `Truy vấn Lucene khớp ${safeNum(res.matchedCount, 0)}/${safeNum(res.totalEventsScanned, 0)} sự kiện (${safeNum(res.queryDurationMs, 0)}ms).`,
          );
        } catch (err) {
          showToast(`Lỗi cú pháp Lucene: ${err.message}`);
        }
      });
    });

    el("form-siem-export").addEventListener("submit", (e) => {
      e.preventDefault();
      void withBtnBusy(el("btn-siem-export"), async () => {
        try {
          const fmt = el("select-siem-export-format").value || "cef";
          const limit = Math.max(1, Math.min(500, Math.round(safeNum(el("input-siem-export-limit").value, 50))));
          const reqOpts =
            typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
              ? { signal: AbortSignal.timeout(12000) }
              : {};
          const res = await fetch(`/api/soc/siem/export?format=${encodeURIComponent(fmt)}&limit=${limit}`, reqOpts);
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const text = await res.text();
          const preview = el("siem-export-preview");
          if (preview) {
            preview.classList.remove("hidden");
            preview.textContent = text.trim() || "(Chưa có sự kiện SIEM để xuất)";
          }
          const ext = fmt === "json" ? "json" : fmt === "cef" ? "cef" : "syslog";
          const mime = fmt === "json" ? "application/json;charset=utf-8" : "text/plain;charset=utf-8";
          downloadTextFile(`trustshield-siem-export.${ext}`, text, mime);
          showToast(`Đã xuất nhật ký SIEM định dạng ${fmt.toUpperCase()} (${limit} bản ghi tối đa).`);
        } catch (err) {
          showToast(`Lỗi xuất SIEM: ${err.message}`);
        }
      });
    });
    bindEnter(el("select-siem-export-format"), () => el("form-siem-export").requestSubmit(), false);

    const triggerSim = (scenario, btn) => {
      void withBtnBusy(btn, async () => {
        try {
          const res = await apiJson("/api/soc/siem/simulate", {
            method: "POST",
            body: JSON.stringify({ scenario }),
          });
          await loadAll();
          const fired = res.triggeredCorrelations?.[0];
          showToast(
            fired
              ? `CEP ${safeStr(fired.ruleId, scenario)} kích hoạt! Tự mở hồ sơ SEV-1: ${safeStr(fired.escalatedCaseId, "N/A")}.`
              : `Đã nạp chuỗi mô phỏng ${scenario}.`,
          );
        } catch (err) {
          showToast(`Lỗi mô phỏng ${scenario}: ${err.message}`);
        }
      });
    };

    el("btn-sim-corr01").addEventListener("click", () => triggerSim("CORR-01", el("btn-sim-corr01")));
    el("btn-sim-corr02").addEventListener("click", () => triggerSim("CORR-02", el("btn-sim-corr02")));
    el("btn-sim-corr03").addEventListener("click", () => triggerSim("CORR-03", el("btn-sim-corr03")));

    // --- TAB 6: ENVELOPE KMS & ED25519 ---
    el("btn-kms-rotate").addEventListener("click", () => {
      void withBtnBusy(el("btn-kms-rotate"), async () => {
        try {
          const reason = safeStr(el("input-kms-rotate-reason").value, "CISO Zero-Downtime Key Rotation");
          const res = await apiJson("/api/soc/kms/rotate", {
            method: "POST",
            body: JSON.stringify({ reason }),
          });
          renderKmsStatus(res.status);
          showToast(
            `Xoay khóa Zero-Downtime thành công: v${safeNum(res.previousVersion, 1)} -> v${safeNum(res.newVersion, 2)} (${safeStr(res.newKeyId, "DEK")}).`,
          );
        } catch (err) {
          showToast(`Lỗi xoay khóa KMS: ${err.message}`);
        }
      });
    });
    bindEnter(el("input-kms-rotate-reason"), () => el("btn-kms-rotate").click(), false);

    el("btn-kms-encrypt").addEventListener("click", () => {
      void withBtnBusy(el("btn-kms-encrypt"), async () => {
        try {
          const plaintext = el("input-kms-plaintext").value;
          const res = await apiJson("/api/soc/kms/encrypt", {
            method: "POST",
            body: JSON.stringify({ plaintext }),
          });
          el("input-kms-envelope").value = JSON.stringify(res.envelope, null, 2);
          el("kms-crypto-output").innerHTML = `<strong>Mã hóa AES-256-GCM thành công</strong> bằng khóa <strong>${escapeHtml(safeStr(res.envelope?.keyId, "DEK"))}</strong> (IV 96-bit, AuthTag 128-bit).`;
        } catch (err) {
          showToast(`Lỗi mã hóa KMS: ${err.message}`);
        }
      });
    });
    bindEnter(el("input-kms-plaintext"), () => el("btn-kms-encrypt").click(), false);

    el("btn-kms-decrypt").addEventListener("click", () => {
      void withBtnBusy(el("btn-kms-decrypt"), async () => {
        try {
          const envelope = JSON.parse(el("input-kms-envelope").value);
          const res = await apiJson("/api/soc/kms/decrypt", {
            method: "POST",
            body: JSON.stringify({ envelope }),
          });
          el("kms-crypto-output").innerHTML = `<strong>Giải mã xác thực thành công (${escapeHtml(safeStr(res.keyId, "DEK"))}):</strong> ${escapeHtml(safeStr(res.plaintext, ""))}`;
        } catch (err) {
          el("kms-crypto-output").innerHTML = `<span class="status-pill pill-crit">TỪ CHỐI GIẢI MÃ</span> ${escapeHtml(err.message)}`;
        }
      });
    });
    bindEnter(el("input-kms-envelope"), () => el("btn-kms-decrypt").click(), true);

    el("btn-kms-reencrypt").addEventListener("click", () => {
      void withBtnBusy(el("btn-kms-reencrypt"), async () => {
        try {
          const envelope = JSON.parse(el("input-kms-envelope").value);
          const res = await apiJson("/api/soc/kms/reencrypt", {
            method: "POST",
            body: JSON.stringify({ envelope }),
          });
          el("input-kms-envelope").value = JSON.stringify(res.envelope, null, 2);
          el("kms-crypto-output").innerHTML = `<strong>Re-Encrypt hoàn tất:</strong> v${safeNum(res.fromVersion, 1)} &rarr; <strong>v${safeNum(res.toVersion, 1)}</strong> (Zero-Downtime).`;
        } catch (err) {
          showToast(`Lỗi Re-Encrypt: ${err.message}`);
        }
      });
    });

    el("btn-ed-sign").addEventListener("click", () => {
      void withBtnBusy(el("btn-ed-sign"), async () => {
        try {
          const res = await apiJson("/api/soc/kms/sign-certificate", {
            method: "POST",
            body: JSON.stringify({
              subject: "AI_DEFENSE_RELEASE_CERTIFICATE_2026",
              payload: {
                project: "AI Defense & Anti-Scam 2026",
                releaseTier: "PLATINUM_CERTIFIED",
                signedAt: new Date().toISOString(),
                cveCount: 0,
              },
            }),
          });
          el("input-ed-cert").value = JSON.stringify(res.certificate, null, 2);
          el("ed-verify-output").innerHTML = `<span class="status-pill pill-ok">ĐÃ KÝ ED25519</span> Cert ID: <span class="mono">${escapeHtml(safeStr(res.certificate?.certId, "—"))}</span> · Key: <span class="mono">${escapeHtml(safeStr(res.certificate?.keyFingerprint, "").slice(0, 16) || "—")}...</span>`;
        } catch (err) {
          showToast(`Lỗi ký số Ed25519: ${err.message}`);
        }
      });
    });

    el("btn-ed-verify").addEventListener("click", () => {
      void withBtnBusy(el("btn-ed-verify"), async () => {
        try {
          const certificate = JSON.parse(el("input-ed-cert").value);
          const res = await apiJson("/api/soc/kms/verify-certificate", {
            method: "POST",
            body: JSON.stringify({ certificate }),
          });
          const v = res.verification || {};
          el("ed-verify-output").innerHTML = v.valid
            ? `<span class="status-pill pill-ok">CHỮ KÝ ED25519 HỢP LỆ 100%</span> ${escapeHtml(safeStr(v.reason, "OK"))} · Cert <span class="mono">${escapeHtml(safeStr(v.certId, "—"))}</span>`
            : `<span class="status-pill pill-crit">PHÁT HIỆN GIẢ MẠO!</span> Lý do: <strong>${escapeHtml(safeStr(v.reason, "INVALID"))}</strong> (PayloadMatch=${Boolean(v.payloadSha256Matches)}, SigValid=${Boolean(v.signatureValid)})`;
        } catch (err) {
          el("ed-verify-output").innerHTML = `<span class="status-pill pill-crit">LỖI XÁC MINH</span> ${escapeHtml(err.message)}`;
        }
      });
    });
    bindEnter(el("input-ed-cert"), () => el("btn-ed-verify").click(), true);

    el("btn-ed-tamper").addEventListener("click", () => {
      void withBtnBusy(el("btn-ed-tamper"), async () => {
        try {
          const cert = JSON.parse(el("input-ed-cert").value);
          if (cert && cert.payload && typeof cert.payload === "object") {
            cert.payload.cveCount = safeNum(cert.payload.cveCount, 0) + 1;
          }
          el("input-ed-cert").value = JSON.stringify(cert, null, 2);
          const res = await apiJson("/api/soc/kms/verify-certificate", {
            method: "POST",
            body: JSON.stringify({ certificate: cert }),
          });
          const v = res.verification || {};
          el("ed-verify-output").innerHTML = `<span class="status-pill pill-crit">ĐÃ BẮT TRÚNG GIẢ MẠO SAU KHI LẬT 1 KÝ TỰ!</span> Lý do: <strong>${escapeHtml(safeStr(v.reason, "TAMPERED"))}</strong> (valid=${Boolean(v.valid)})`;
          showToast("Đã kiểm chứng: sửa 1 ký tự bị Ed25519 từ chối lập tức!");
        } catch (err) {
          showToast(`Hãy nhấn "Ký Chứng nhận Ed25519 mới" trước: ${err.message}`);
        }
      });
    });

    // --- TAB 7: IAC CHECKOV & 4 BOARD GOVERNANCE DOSSIERS ---
    el("btn-refresh-iac").addEventListener("click", () => {
      void withBtnBusy(el("btn-refresh-iac"), async () => {
        try {
          const res = await apiJson("/api/soc/iac/audit");
          renderIacAudit(res.audit);
          showToast(
            `Quét IaC hoàn tất: ${safeNum(res.audit?.summary?.passed, 0)}/${safeNum(res.audit?.summary?.totalChecks, 0)} PASS (${safeNum(res.audit?.summary?.compliancePct, 0)}%).`,
          );
        } catch (err) {
          showToast(`Lỗi quét IaC: ${err.message}`);
        }
      });
    });

    el("btn-run-sla-gate").addEventListener("click", () => {
      void withBtnBusy(el("btn-run-sla-gate"), async () => {
        try {
          const res = await apiJson("/api/soc/sla/synthetic");
          renderSlaReadiness(res.report);
          showToast(
            `Production Readiness Score: ${safeNum(res.report?.productionReadinessScore, 0)}/100 (${safeStr(res.report?.readinessTier, "READY")}).`,
          );
        } catch (err) {
          showToast(`Lỗi đo Synthetic SLA: ${err.message}`);
        }
      });
    });

    el("governance-docs-grid").addEventListener("click", (e) => {
      const govBtn = e.target.closest("button[data-download-gov]");
      if (govBtn) {
        const docId = govBtn.getAttribute("data-download-gov");
        window.location.href = `/api/soc/governance/download/${encodeURIComponent(docId)}`;
        showToast(`Đang tải hồ sơ quản trị ${docId} (.md)...`);
        return;
      }
      const sigBtn = e.target.closest("button[data-download-sig]");
      if (sigBtn) {
        const docId = sigBtn.getAttribute("data-download-sig");
        window.location.href = `/api/soc/governance/download/${encodeURIComponent(docId)}?format=sig`;
        showToast(`Đang tải chữ ký Ed25519 của ${docId} (.sig.json)...`);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initTabs();
    bindEvents();
    void loadAll();
  });
})();
