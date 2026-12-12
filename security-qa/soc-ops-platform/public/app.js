"use strict";

/**
 * AI Defense & Anti-Scam — CISO & SOC Ops Hub Frontend Controller (:4004)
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

  async function apiJson(path, options) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...(options || {}),
    });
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
  }

  // --- TAB NAVIGATION ---
  function activateTab(tabName) {
    const tabs = ["overview", "incidents", "compliance", "dr"];
    for (const name of tabs) {
      const btn = el(`tab-${name}`);
      const panel = el(`panel-${name}`);
      const isActive = name === tabName;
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
    const tabs = ["overview", "incidents", "compliance", "dr"];
    for (const name of tabs) {
      const btn = el(`tab-${name}`);
      if (btn) {
        btn.addEventListener("click", () => activateTab(name));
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
  }

  function renderSreStatus(sre) {
    const memBadge = el("sre-memory-badge");
    if (memBadge && sre.memoryMb) {
      memBadge.textContent = `RAM RSS: ${sre.memoryMb.rss} MB · Heap: ${sre.memoryMb.heapUsed} MB`;
    }
    const grid = el("sre-ports-grid");
    if (!grid) return;
    grid.innerHTML = (sre.services || [])
      .map(
        (svc) => `
      <div class="port-card">
        <div class="port-head">
          <span class="port-title">${escapeHtml(svc.name)} (:${svc.port})</span>
          <span class="status-pill ${pillClassForPortStatus(svc.status)}">${escapeHtml(svc.status)}</span>
        </div>
        <div class="port-metrics">
          <span>SLA: <strong>${svc.uptimeSlaPct}%</strong></span>
          <span>P50: <strong>${svc.latencyMs.p50}ms</strong></span>
          <span>P95: <strong>${svc.latencyMs.p95}ms</strong></span>
          <span>P99: <strong>${svc.latencyMs.p99}ms</strong></span>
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

  // --- DATA LOADERS ---
  async function loadCases() {
    const status = el("filter-status")?.value || "ALL";
    const severity = el("filter-severity")?.value || "ALL";
    const qs = new URLSearchParams({ status, severity });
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
      await loadCases();
    } catch (err) {
      showToast(`Lỗi tải dữ liệu SOC: ${err.message}`);
    }
  }

  // --- EVENT BINDINGS ---
  function bindEvents() {
    el("btn-refresh-all").addEventListener("click", async () => {
      await loadAll();
      showToast("Đã đồng bộ dữ liệu toàn hệ thống SOC.");
    });

    el("btn-probe-sre").addEventListener("click", async () => {
      try {
        const res = await apiJson("/api/soc/sre/probe", { method: "POST", body: "{}" });
        renderSreStatus(res.status);
        showToast(`Đã đo kiểm 4 cổng hệ sinh thái (${res.status.ecosystemSummary.servicesUp}/4 đang hoạt động).`);
      } catch (err) {
        showToast(`Lỗi đo kiểm SRE: ${err.message}`);
      }
    });

    el("btn-verify-audit").addEventListener("click", async () => {
      try {
        const data = await apiJson("/api/soc/audit/verify");
        const ok = data.integrity.ok;
        el("audit-verify-summary").innerHTML = ok
          ? `<strong>Xác thực thành công 100%</strong> · ${data.integrity.totalEntries} bản ghi hợp lệ · Head SHA-256: <span class="mono">${escapeHtml(data.integrity.headHash || "GENESIS")}</span>`
          : `<strong>CẢNH BÁO:</strong> Phát hiện sửa lén tại vị trí #${data.integrity.brokenAt}!`;
        showToast(ok ? "Chuỗi băm SHA-256 toàn vẹn 100%." : "Phát hiện đứt gãy chuỗi SHA-256!");
      } catch (err) {
        showToast(`Lỗi xác thực Audit Chain: ${err.message}`);
      }
    });

    el("form-create-case").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const payload = {
          title: el("input-case-title").value.trim(),
          severity: el("input-case-severity").value,
          category: el("input-case-category").value.trim(),
          description: el("input-case-description").value.trim(),
        };
        const res = await apiJson("/api/soc/cases", { method: "POST", body: JSON.stringify(payload) });
        el("input-case-title").value = "";
        el("input-case-description").value = "";
        await loadAll();
        showToast(`Đã mở hồ sơ ${res.caseData.caseId} (SLA ${res.caseData.slaMinutes} phút).`);
      } catch (err) {
        showToast(`Không thể mở hồ sơ: ${err.message}`);
      }
    });

    el("filter-status").addEventListener("change", () => void loadCases());
    el("filter-severity").addEventListener("change", () => void loadCases());
    el("btn-refresh-cases").addEventListener("click", () => void loadCases());

    el("cases-list").addEventListener("click", async (e) => {
      const target = e.target.closest("button[data-transition-case]");
      if (!target) return;
      const caseId = target.getAttribute("data-transition-case");
      const nextStatus = target.getAttribute("data-next-status");
      try {
        await apiJson(`/api/soc/cases/${encodeURIComponent(caseId)}/transition`, {
          method: "POST",
          body: JSON.stringify({ toStatus: nextStatus, actor: "CISO-Console", note: `Chuyển trạng thái ${nextStatus} từ bảng điều khiển SOC.` }),
        });
        await loadAll();
        showToast(`Đã chuyển ${caseId} sang trạng thái ${nextStatus}.`);
      } catch (err) {
        showToast(`Lỗi chuyển trạng thái: ${err.message}`);
      }
    });

    el("playbooks-grid").addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-run-playbook]");
      if (!btn) return;
      const pbId = btn.getAttribute("data-run-playbook");
      const mode = el("select-soar-mode").value;
      const caseId = el("select-soar-case").value || undefined;
      btn.disabled = true;
      try {
        const res = await apiJson(`/api/soc/playbooks/${encodeURIComponent(pbId)}/execute`, {
          method: "POST",
          body: JSON.stringify({ mode, caseId, actor: "CISO-Console" }),
        });
        renderPlaybookRun(res.run);
        await loadAll();
        showToast(`Hoàn tất ${pbId} (${mode}) trong ${res.run.totalDurationMs}ms.`);
      } catch (err) {
        showToast(`Lỗi thực thi ${pbId}: ${err.message}`);
      } finally {
        btn.disabled = false;
      }
    });

    el("filter-framework").addEventListener("change", () => renderComplianceTable());

    el("form-decree13").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const payload = {
          organizationName: el("d13-org").value.trim(),
          dpoContactRole: el("d13-dpo").value.trim(),
          incidentTitle: el("d13-title").value.trim(),
          estimatedAffectedSubjects: Number(el("d13-subjects").value || 0),
          incidentSummary: el("d13-summary").value.trim(),
        };
        const res = await apiJson("/api/soc/compliance/decree13-notice", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        renderDecree13Notice(res.notice);
        showToast(`Đã sinh Biểu mẫu 03 (${res.notice.noticeId}) với 0 Raw PII.`);
      } catch (err) {
        showToast(`Lỗi sinh Biểu mẫu 03: ${err.message}`);
      }
    });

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

    el("btn-run-dr-drill").addEventListener("click", async () => {
      const btn = el("btn-run-dr-drill");
      btn.disabled = true;
      try {
        const res = await apiJson("/api/soc/dr/run-drill", { method: "POST", body: "{}" });
        renderDrDrill(res.drill);
        await loadDrHistory();
        showToast(`Diễn tập DR ${res.drill.drillId}: ${res.drill.status} (RTO=${res.drill.rtoMs}ms, 100% Hash Match).`);
      } catch (err) {
        showToast(`Lỗi diễn tập DR: ${err.message}`);
      } finally {
        btn.disabled = false;
      }
    });

    el("btn-refresh-gate").addEventListener("click", async () => {
      try {
        await loadGateSummary();
        showToast("Đã làm mới Báo cáo Pre-Demo Security Gate.");
      } catch (err) {
        showToast(`Lỗi làm mới Gate: ${err.message}`);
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
