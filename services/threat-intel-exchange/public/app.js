(() => {
  "use strict";

  const state = {
    collection: "",
    status: "",
    search: "",
    simulateAgeDays: "0",
    exportFormat: "stix",
    itemsById: new Map(),
  };

  const els = {
    btnToggleTheme: document.getElementById("btnToggleTheme"),
    sseDot: document.getElementById("sseDot"),
    sseStatusText: document.getElementById("sseStatusText"),
    kpiTotal: document.getElementById("kpiTotal"),
    kpiConfirmed: document.getElementById("kpiConfirmed"),
    kpiPending: document.getElementById("kpiPending"),
    kpiDisputes: document.getElementById("kpiDisputes"),
    kpiAuditMeta: document.getElementById("kpiAuditMeta"),
    simDomainInput: document.getElementById("simDomainInput"),
    simCollectionSelect: document.getElementById("simCollectionSelect"),
    btnResetSim: document.getElementById("btnResetSim"),
    btnVoteVcb: document.getElementById("btnVoteVcb"),
    btnVoteMb: document.getElementById("btnVoteMb"),
    btnVoteViettel: document.getElementById("btnVoteViettel"),
    btnTestWhitelistPoison: document.getElementById("btnTestWhitelistPoison"),
    simStatusLabel: document.getElementById("simStatusLabel"),
    simScoreLabel: document.getElementById("simScoreLabel"),
    simProgressFill: document.getElementById("simProgressFill"),
    simFeedback: document.getElementById("simFeedback"),
    sseFeedList: document.getElementById("sseFeedList"),
    btnClearSse: document.getElementById("btnClearSse"),
    btnExportStix: document.getElementById("btnExportStix"),
    btnExportNginx: document.getElementById("btnExportNginx"),
    btnExportRpz: document.getElementById("btnExportRpz"),
    btnExportCloudflare: document.getElementById("btnExportCloudflare"),
    btnExportCsv: document.getElementById("btnExportCsv"),
    btnDownloadCurrentExport: document.getElementById("btnDownloadCurrentExport"),
    exportPreviewBox: document.getElementById("exportPreviewBox"),
    searchIndicatorInput: document.getElementById("searchIndicatorInput"),
    filterStatusSelect: document.getElementById("filterStatusSelect"),
    decayPreviewSelect: document.getElementById("decayPreviewSelect"),
    btnRefreshIndicators: document.getElementById("btnRefreshIndicators"),
    collectionTabs: document.getElementById("collectionTabs"),
    indicatorsTableBody: document.getElementById("indicatorsTableBody"),
    stixDetailBox: document.getElementById("stixDetailBox"),
    disputeForm: document.getElementById("disputeForm"),
    disputeIndicatorInput: document.getElementById("disputeIndicatorInput"),
    disputeOrgInput: document.getElementById("disputeOrgInput"),
    disputeReasonInput: document.getElementById("disputeReasonInput"),
    disputeFeedback: document.getElementById("disputeFeedback"),
    disputesTableBody: document.getElementById("disputesTableBody"),
  };

  function escapeHtml(text) {
    return String(text ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function statusBadgeHtml(status) {
    if (status === "CONFIRMED_MALICIOUS") {
      return '<span class="badge badge-confirmed">Đã xác nhận độc hại</span>';
    }
    if (status === "SUSPICIOUS") {
      return '<span class="badge badge-suspicious">Đang nghi vấn</span>';
    }
    if (status === "DISPUTED_UNBLOCKED") {
      return '<span class="badge badge-unblocked">Đã gỡ chặn khiếu nại</span>';
    }
    if (status === "EXPIRED_DECAYED") {
      return '<span class="badge badge-unverified">Suy giảm theo thời gian</span>';
    }
    return '<span class="badge badge-unverified">Chưa đủ xác minh</span>';
  }

  function setFeedback(el, text, variant) {
    el.textContent = text;
    el.className = "feedback-banner" + (variant ? " " + variant : "");
  }

  function prependSseItem(title, body, ts) {
    const item = document.createElement("div");
    item.className = "sse-item";
    const timeStr = ts ? new Date(ts).toLocaleTimeString("vi-VN") : new Date().toLocaleTimeString("vi-VN");
    item.innerHTML =
      '<div class="sse-item-head"><strong>' +
      escapeHtml(title) +
      '</strong><span class="mono">' +
      escapeHtml(timeStr) +
      "</span></div><div>" +
      escapeHtml(body) +
      "</div>";
    els.sseFeedList.prepend(item);
    while (els.sseFeedList.children.length > 25) {
      els.sseFeedList.removeChild(els.sseFeedList.lastChild);
    }
  }

  async function refreshStats() {
    const res = await fetch("/api/exchange/stats");
    if (!res.ok) return;
    const data = await res.json();
    const s = data.stats;
    els.kpiTotal.textContent = String(s.totalIndicators);
    els.kpiConfirmed.textContent = String(s.byStatus.CONFIRMED_MALICIOUS);
    els.kpiPending.textContent = String(s.byStatus.SUSPICIOUS + s.byStatus.UNVERIFIED);
    els.kpiDisputes.textContent = String(s.disputeCount);
    els.kpiAuditMeta.textContent =
      "Chuỗi SHA-256: " + (s.auditIntegrityOk ? "Toàn vẹn (" + s.auditEntries + " bản ghi)" : "Cảnh báo sai lệch");
  }

  async function refreshIndicators() {
    const qs = new URLSearchParams();
    qs.set("limit", "40");
    if (state.collection) qs.set("collection", state.collection);
    if (state.status) qs.set("status", state.status);
    if (state.search) qs.set("search", state.search);
    if (state.simulateAgeDays !== "0") qs.set("simulateAgeDays", state.simulateAgeDays);

    const res = await fetch("/api/exchange/indicators?" + qs.toString());
    if (!res.ok) return;
    const data = await res.json();
    state.itemsById.clear();

    if (!data.items || data.items.length === 0) {
      els.indicatorsTableBody.innerHTML = '<tr><td colspan="6">Không tìm thấy chỉ báo phù hợp bộ lọc.</td></tr>';
      return;
    }

    const rows = data.items.map((item) => {
      state.itemsById.set(item.stix.id, item);
      return (
        "<tr>" +
        '<td><div class="mono" style="font-weight:600">' +
        escapeHtml(item.stix.x_masked_display) +
        '</div><div style="font-size:12px;color:var(--ink-3)">' +
        escapeHtml(item.stix.name) +
        "</div></td>" +
        '<td class="mono" style="font-size:12px">' +
        escapeHtml(item.collectionId) +
        "</td>" +
        "<td>" +
        statusBadgeHtml(item.status) +
        "</td>" +
        '<td class="mono">' +
        escapeHtml(item.effectiveDecayedScore.toFixed(2)) +
        " / 0.85</td>" +
        '<td class="tnum">' +
        escapeHtml(String(item.uniqueOrgCount)) +
        "</td>" +
        '<td><button class="btn btn-sm" data-inspect-id="' +
        escapeHtml(item.stix.id) +
        '" type="button">Soi STIX</button> ' +
        '<button class="btn btn-sm" data-dispute-val="' +
        escapeHtml(item.stix.x_value) +
        '" type="button">Khiếu nại</button></td>' +
        "</tr>"
      );
    });
    els.indicatorsTableBody.innerHTML = rows.join("");
  }

  async function refreshDisputes() {
    const res = await fetch("/api/exchange/disputes");
    if (!res.ok) return;
    const data = await res.json();
    if (!data.disputes || data.disputes.length === 0) {
      els.disputesTableBody.innerHTML = '<tr><td colspan="5">Chưa có hồ sơ khiếu nại nào trong phiên này.</td></tr>';
      return;
    }
    els.disputesTableBody.innerHTML = data.disputes
      .map(
        (d) =>
          "<tr>" +
          '<td class="mono">' +
          escapeHtml(d.disputeId) +
          "</td>" +
          '<td class="mono">' +
          escapeHtml(d.indicatorValue) +
          "</td>" +
          "<td>" +
          escapeHtml(d.submittedBy) +
          "</td>" +
          "<td>" +
          statusBadgeHtml(d.status === "RESOLVED_UNBLOCKED" ? "DISPUTED_UNBLOCKED" : "SUSPICIOUS") +
          "</td>" +
          '<td class="mono" style="font-size:12px">' +
          escapeHtml(d.auditHash.slice(0, 18)) +
          "...</td>" +
          "</tr>",
      )
      .join("");
  }

  function updateSimProgress(indicator) {
    const pct = Math.min(100, Math.round((indicator.effectiveDecayedScore / 0.85) * 100));
    els.simProgressFill.style.width = pct + "%";
    els.simProgressFill.className =
      "progress-fill" +
      (indicator.status === "CONFIRMED_MALICIOUS"
        ? " confirmed"
        : indicator.status === "SUSPICIOUS"
          ? " suspicious"
          : "");
    els.simStatusLabel.textContent = "Trạng thái hiện tại: " + indicator.status;
    els.simScoreLabel.textContent =
      indicator.effectiveDecayedScore.toFixed(2) + " / 0.85 · " + indicator.uniqueOrgCount + "/2 tổ chức";
  }

  async function castSimulatorVote(orgId, overrideValue) {
    const targetValue = (overrideValue || els.simDomainInput.value || "").trim();
    const collectionId = els.simCollectionSelect.value;
    if (!targetValue) {
      setFeedback(els.simFeedback, "Vui lòng nhập tên miền hoặc chỉ báo trước khi bỏ phiếu.", "warn");
      return;
    }

    const res = await fetch("/api/exchange/quorum/vote", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        orgId,
        demoMode: true,
        collectionId,
        value: targetValue,
        note: "Xác nhận mô phỏng từ trình duyệt Sàn Tình Báo",
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setFeedback(els.simFeedback, "Bị chặn (" + res.status + "): " + (data.message || data.error), "danger");
      return;
    }

    updateSimProgress(data.indicator);
    const msg = data.newlyConfirmed
      ? "Đạt đồng thuận đa tổ chức! Đã nâng cấp lên CONFIRMED_MALICIOUS và đẩy sự kiện qua SSE/Webhook."
      : data.duplicateVote
        ? "Tổ chức '" + orgId + "' đã bỏ phiếu trước đó (trọng số không cộng trùng)."
        : "Đã ghi nhận phiếu từ '" + orgId + "'. Cần thêm tổ chức độc lập xác nhận để đạt ngưỡng chặn.";
    setFeedback(els.simFeedback, msg, data.indicator.status === "CONFIRMED_MALICIOUS" ? "danger" : "safe");
    await Promise.all([refreshStats(), refreshIndicators()]);
  }

  async function loadExportPreview(format) {
    state.exportFormat = format;
    els.btnDownloadCurrentExport.href = "/api/exchange/export?format=" + encodeURIComponent(format) + "&download=1";
    els.exportPreviewBox.textContent = "Đang tải định dạng " + format + "...";
    const res = await fetch("/api/exchange/export?format=" + encodeURIComponent(format));
    const txt = await res.text();
    const count = res.headers.get("X-Exchange-Export-Count") || "?";
    els.exportPreviewBox.textContent =
      "# Định dạng: " + format + " | Số mục đã đồng thuận: " + count + "\n\n" + txt.slice(0, 5000);
  }

  function connectSse() {
    const es = new EventSource("/api/exchange/stream");
    es.addEventListener("open", () => {
      els.sseDot.className = "dot";
      els.sseStatusText.textContent = "SSE trực tiếp";
    });
    es.addEventListener("error", () => {
      els.sseDot.className = "dot warn";
      els.sseStatusText.textContent = "Đang kết nối lại SSE...";
    });
    es.addEventListener("snapshot", (ev) => {
      try {
        const parsed = JSON.parse(ev.data);
        els.sseFeedList.innerHTML = "";
        prependSseItem(
          "Đã kết nối Sàn Tình Báo",
          "Tổng " + parsed.data.stats.totalIndicators + " chỉ báo · " + parsed.data.stats.byStatus.CONFIRMED_MALICIOUS + " đã đồng thuận chặn.",
          parsed.timestamp,
        );
      } catch {
        // ignore
      }
    });
    es.addEventListener("quorum_vote", (ev) => {
      const parsed = JSON.parse(ev.data);
      prependSseItem(
        "Phiếu đồng thuận · " + parsed.data.orgName,
        parsed.data.maskedDisplay + " → " + parsed.data.status + " (điểm " + parsed.data.effectiveDecayedScore + ")",
        parsed.timestamp,
      );
    });
    es.addEventListener("indicator_confirmed", (ev) => {
      const parsed = JSON.parse(ev.data);
      prependSseItem(
        "ĐỒNG THUẬN CHẶN · CONFIRMED_MALICIOUS",
        parsed.data.maskedDisplay + " đã vượt ngưỡng với " + parsed.data.uniqueOrgCount + " tổ chức độc lập.",
        parsed.timestamp,
      );
    });
    es.addEventListener("whitelist_poison_blocked", (ev) => {
      const parsed = JSON.parse(ev.data);
      prependSseItem(
        "CHẶN ĐẦU ĐỘC WHITELIST",
        "Từ chối đưa " + parsed.data.attemptedValue + " vào blocklist (miễn nhiễm vĩnh viễn).",
        parsed.timestamp,
      );
    });
    es.addEventListener("dispute_resolved", (ev) => {
      const parsed = JSON.parse(ev.data);
      prependSseItem(
        "Gỡ chặn khiếu nại · " + parsed.data.disputeId,
        parsed.data.indicatorValue + " → " + parsed.data.status + " (SHA-256: " + parsed.data.auditHash.slice(0, 12) + "...)",
        parsed.timestamp,
      );
    });
  }

  function applyTaxiiTheme(theme) {
    const isDark = theme === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "");
    if (els.btnToggleTheme) {
      els.btnToggleTheme.textContent = isDark ? "Giao diện sáng dịu" : "Giao diện tối dịu";
    }
  }

  // Event bindings
  els.btnToggleTheme.addEventListener("click", () => {
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    applyTaxiiTheme(isDark ? "light" : "dark");
  });

  window.addEventListener("message", (event) => {
    if (event.origin !== window.location.origin) return;
    if (event.data && event.data.type === "trustshield-theme") {
      applyTaxiiTheme(event.data.theme);
    }
  });

  els.btnResetSim.addEventListener("click", () => {
    const suffix = Math.floor(1000 + Math.random() * 9000);
    els.simDomainInput.value = "vcb-sinhtrac-" + suffix + ".top";
    els.simProgressFill.style.width = "0%";
    els.simProgressFill.className = "progress-fill";
    els.simStatusLabel.textContent = "Đã tạo tên miền mô phỏng mới";
    els.simScoreLabel.textContent = "0.00 / 0.85 · 0/2 tổ chức";
    setFeedback(els.simFeedback, "Sẵn sàng bấm bước 1 → bước 2 → bước 3 cho tên miền mới.", "");
  });

  els.btnVoteVcb.addEventListener("click", () => castSimulatorVote("vcb"));
  els.btnVoteMb.addEventListener("click", () => castSimulatorVote("mbbank"));
  els.btnVoteViettel.addEventListener("click", () => castSimulatorVote("viettel"));
  els.btnTestWhitelistPoison.addEventListener("click", () => castSimulatorVote("vcb", "vietcombank.com.vn"));

  els.btnClearSse.addEventListener("click", () => {
    els.sseFeedList.innerHTML = '<div class="sse-item">Đã dọn bảng dòng sự kiện SSE.</div>';
  });

  els.btnExportStix.addEventListener("click", () => loadExportPreview("stix"));
  els.btnExportNginx.addEventListener("click", () => loadExportPreview("nginx-deny"));
  els.btnExportRpz.addEventListener("click", () => loadExportPreview("dns-rpz"));
  els.btnExportCloudflare.addEventListener("click", () => loadExportPreview("cloudflare-waf"));
  els.btnExportCsv.addEventListener("click", () => loadExportPreview("csv"));

  els.collectionTabs.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-col]");
    if (!btn) return;
    for (const t of els.collectionTabs.querySelectorAll(".tab")) t.classList.remove("active");
    btn.classList.add("active");
    state.collection = btn.dataset.col || "";
    refreshIndicators();
  });

  els.searchIndicatorInput.addEventListener("input", () => {
    state.search = els.searchIndicatorInput.value.trim();
    refreshIndicators();
  });

  els.filterStatusSelect.addEventListener("change", () => {
    state.status = els.filterStatusSelect.value;
    refreshIndicators();
  });

  els.decayPreviewSelect.addEventListener("change", () => {
    state.simulateAgeDays = els.decayPreviewSelect.value;
    refreshIndicators();
  });

  els.btnRefreshIndicators.addEventListener("click", () => {
    refreshStats();
    refreshIndicators();
    refreshDisputes();
  });

  els.indicatorsTableBody.addEventListener("click", (e) => {
    const inspectBtn = e.target.closest("button[data-inspect-id]");
    if (inspectBtn) {
      const rec = state.itemsById.get(inspectBtn.dataset.inspectId);
      if (rec) {
        els.stixDetailBox.textContent = JSON.stringify(rec, null, 2);
      }
      return;
    }
    const disputeBtn = e.target.closest("button[data-dispute-val]");
    if (disputeBtn) {
      els.disputeIndicatorInput.value = disputeBtn.dataset.disputeVal || "";
      els.disputeIndicatorInput.focus();
    }
  });

  els.disputeForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await fetch("/api/exchange/disputes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        indicatorIdOrValue: els.disputeIndicatorInput.value.trim(),
        submittedBy: els.disputeOrgInput.value.trim(),
        reason: els.disputeReasonInput.value.trim(),
        action: "UNBLOCK",
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setFeedback(els.disputeFeedback, "Lỗi xử lý khiếu nại: " + (data.message || data.error), "danger");
      return;
    }
    setFeedback(
      els.disputeFeedback,
      "Đã gỡ chặn chỉ báo " + data.dispute.indicatorValue + " (Mã: " + data.dispute.disputeId + ", SHA-256: " + data.dispute.auditHash.slice(0, 16) + "...)",
      "safe",
    );
    await Promise.all([refreshStats(), refreshIndicators(), refreshDisputes()]);
  });

  // Boot
  refreshStats();
  refreshIndicators();
  refreshDisputes();
  loadExportPreview("nginx-deny");
  connectSse();
})();
