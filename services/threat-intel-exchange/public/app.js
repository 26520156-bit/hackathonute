(() => {
  "use strict";

  const EXPORT_FILENAMES = {
    stix: "vn-threat-exchange-stix21.json",
    csv: "vn-threat-exchange-iocs.csv",
    "nginx-deny": "vn-threat-exchange-nginx-deny.conf",
    "dns-rpz": "vn-threat-exchange.rpz.zone",
    "cloudflare-waf": "vn-threat-exchange-cloudflare-waf.json",
  };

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
    btnSubmitDispute: document.getElementById("btnSubmitDispute"),
    disputeFeedback: document.getElementById("disputeFeedback"),
    disputesTableBody: document.getElementById("disputesTableBody"),
  };

  function safeStr(val, fallback = "—") {
    if (val === null || val === undefined) return fallback;
    if (typeof val === "object") {
      try {
        return JSON.stringify(val);
      } catch {
        return fallback;
      }
    }
    const text = String(val).trim();
    if (!text || text === "undefined" || text === "NaN" || text === "[object Object]") {
      return fallback;
    }
    return text;
  }

  function safeNum(val, fallback = 0) {
    const n = Number(val);
    return Number.isFinite(n) ? n : fallback;
  }

  function escapeHtml(text) {
    return safeStr(text, "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function withButtonBusy(btn, busyLabel, fn) {
    if (!btn) return fn();
    if (btn.dataset.busy === "1") return;
    const origText = btn.textContent || "";
    btn.dataset.busy = "1";
    btn.disabled = true;
    btn.classList.add("is-loading");
    btn.setAttribute("aria-busy", "true");
    btn.textContent = busyLabel;
    try {
      return await fn();
    } finally {
      btn.textContent = origText;
      btn.classList.remove("is-loading");
      btn.removeAttribute("aria-busy");
      delete btn.dataset.busy;
      btn.disabled = false;
    }
  }

  function extractErrorMsg(data, status) {
    if (data && typeof data === "object") {
      if (typeof data.message === "string" && data.message.trim()) return data.message.trim();
      if (typeof data.description === "string" && data.description.trim()) return data.description.trim();
      if (data.error && typeof data.error === "object" && typeof data.error.message === "string") {
        return data.error.message.trim();
      }
      if (typeof data.error === "string" && data.error.trim()) return data.error.trim();
    }
    if (status === 400) return "Đầu vào không hợp lệ (HTTP 400).";
    if (status === 403) return "Bị chặn bởi chính sách bảo vệ Whitelist (HTTP 403).";
    if (status === 409) return "Chỉ báo đã được gỡ chặn qua khiếu nại trước đó (HTTP 409).";
    if (status === 422) return "Từ chối do chứa dữ liệu PII công dân thô chưa băm (HTTP 422).";
    if (status === 429) return "Quá giới hạn tần suất truy vấn (HTTP 429). Vui lòng thử lại sau giây lát.";
    return "Yêu cầu không thành công (HTTP " + (status || "NETWORK") + ").";
  }

  async function fetchJsonSafe(url, opts = {}, timeoutMs = 12000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, { ...opts, signal: controller.signal });
      const raw = await res.text();
      let parsed = null;
      if (raw) {
        try {
          parsed = JSON.parse(raw);
        } catch {
          parsed = null;
        }
      }
      if (!res.ok) {
        return {
          ok: false,
          status: res.status,
          data: parsed && typeof parsed === "object" ? parsed : null,
          errorMessage: extractErrorMsg(parsed, res.status),
        };
      }
      if (!parsed || typeof parsed !== "object") {
        return { ok: false, status: res.status, data: null, errorMessage: "Phản hồi JSON từ máy chủ TAXII không hợp lệ." };
      }
      return { ok: true, status: res.status, data: parsed, errorMessage: "" };
    } catch (err) {
      const isTimeout = err && err.name === "AbortError";
      return {
        ok: false,
        status: 0,
        data: null,
        errorMessage: isTimeout ? "Quá thời gian chờ phản hồi (12 giây)." : "Không thể kết nối tới Sàn Tình Báo TAXII 2.1.",
      };
    } finally {
      clearTimeout(timer);
    }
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
    if (!el) return;
    el.textContent = safeStr(text, "");
    el.className = "feedback-banner" + (variant ? " " + variant : "");
  }

  function prependSseItem(title, body, ts) {
    if (!els.sseFeedList) return;
    const item = document.createElement("div");
    item.className = "sse-item";
    const parsedTime = ts ? new Date(ts) : new Date();
    const timeStr = Number.isNaN(parsedTime.getTime())
      ? new Date().toLocaleTimeString("vi-VN")
      : parsedTime.toLocaleTimeString("vi-VN");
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
    const resp = await fetchJsonSafe("/api/exchange/stats");
    if (!resp.ok || !resp.data?.stats) return;
    const s = resp.data.stats;
    if (els.kpiTotal) els.kpiTotal.textContent = String(safeNum(s.totalIndicators, 0));
    if (els.kpiConfirmed) els.kpiConfirmed.textContent = String(safeNum(s.byStatus?.CONFIRMED_MALICIOUS, 0));
    if (els.kpiPending) {
      els.kpiPending.textContent = String(safeNum(s.byStatus?.SUSPICIOUS, 0) + safeNum(s.byStatus?.UNVERIFIED, 0));
    }
    if (els.kpiDisputes) els.kpiDisputes.textContent = String(safeNum(s.disputeCount, 0));
    if (els.kpiAuditMeta) {
      els.kpiAuditMeta.textContent =
        "Chuỗi SHA-256: " +
        (s.auditIntegrityOk ? "Toàn vẹn (" + safeNum(s.auditEntries, 0) + " bản ghi)" : "Cảnh báo sai lệch");
    }
  }

  async function refreshIndicators() {
    const qs = new URLSearchParams();
    qs.set("limit", "40");
    if (state.collection) qs.set("collection", state.collection);
    if (state.status) qs.set("status", state.status);
    if (state.search) qs.set("search", state.search);
    if (state.simulateAgeDays !== "0") qs.set("simulateAgeDays", state.simulateAgeDays);

    const resp = await fetchJsonSafe("/api/exchange/indicators?" + qs.toString());
    if (!resp.ok || !resp.data) {
      if (els.indicatorsTableBody) {
        els.indicatorsTableBody.innerHTML =
          '<tr><td colspan="6">⚠️ ' + escapeHtml(resp.errorMessage || "Không tải được danh sách chỉ báo.") + "</td></tr>";
      }
      return;
    }

    const data = resp.data;
    state.itemsById.clear();

    if (!Array.isArray(data.items) || data.items.length === 0) {
      if (els.indicatorsTableBody) {
        els.indicatorsTableBody.innerHTML = '<tr><td colspan="6">Không tìm thấy chỉ báo phù hợp bộ lọc.</td></tr>';
      }
      return;
    }

    const rows = data.items.map((item) => {
      const stix = item.stix || {};
      const stixId = safeStr(stix.id, "");
      if (stixId) state.itemsById.set(stixId, item);
      const score = safeNum(item.effectiveDecayedScore, 0);
      const orgCount = safeNum(item.uniqueOrgCount, 0);
      return (
        "<tr>" +
        '<td><div class="mono" style="font-weight:600">' +
        escapeHtml(safeStr(stix.x_masked_display, safeStr(stix.x_value, "—"))) +
        '</div><div style="font-size:12px;color:var(--ink-3)">' +
        escapeHtml(safeStr(stix.name, "Chỉ báo STIX 2.1")) +
        "</div></td>" +
        '<td class="mono" style="font-size:12px">' +
        escapeHtml(safeStr(item.collectionId, "—")) +
        "</td>" +
        "<td>" +
        statusBadgeHtml(safeStr(item.status, "UNVERIFIED")) +
        "</td>" +
        '<td class="mono">' +
        escapeHtml(score.toFixed(2)) +
        " / 0.85</td>" +
        '<td class="tnum">' +
        escapeHtml(String(orgCount)) +
        "</td>" +
        '<td><button class="btn btn-sm" data-inspect-id="' +
        escapeHtml(stixId) +
        '" type="button">Soi STIX</button> ' +
        '<button class="btn btn-sm" data-dispute-val="' +
        escapeHtml(safeStr(stix.x_value, stixId)) +
        '" type="button">Khiếu nại</button></td>' +
        "</tr>"
      );
    });
    if (els.indicatorsTableBody) els.indicatorsTableBody.innerHTML = rows.join("");
  }

  async function refreshDisputes() {
    const resp = await fetchJsonSafe("/api/exchange/disputes");
    if (!resp.ok || !resp.data) return;
    const disputes = Array.isArray(resp.data.disputes) ? resp.data.disputes : [];
    if (disputes.length === 0) {
      if (els.disputesTableBody) {
        els.disputesTableBody.innerHTML = '<tr><td colspan="5">Chưa có hồ sơ khiếu nại nào trong phiên này.</td></tr>';
      }
      return;
    }
    if (els.disputesTableBody) {
      els.disputesTableBody.innerHTML = disputes
        .map(
          (d) =>
            "<tr>" +
            '<td class="mono">' +
            escapeHtml(safeStr(d.disputeId, "DSP")) +
            "</td>" +
            '<td class="mono">' +
            escapeHtml(safeStr(d.indicatorValue, "—")) +
            "</td>" +
            "<td>" +
            escapeHtml(safeStr(d.submittedBy, "Thành viên")) +
            "</td>" +
            "<td>" +
            statusBadgeHtml(d.status === "RESOLVED_UNBLOCKED" ? "DISPUTED_UNBLOCKED" : "SUSPICIOUS") +
            "</td>" +
            '<td class="mono" style="font-size:12px">' +
            escapeHtml(safeStr(d.auditHash, "—").slice(0, 18)) +
            "...</td>" +
            "</tr>",
        )
        .join("");
    }
  }

  function updateSimProgress(indicator) {
    if (!indicator || typeof indicator !== "object") return;
    const score = safeNum(indicator.effectiveDecayedScore, 0);
    const orgCount = safeNum(indicator.uniqueOrgCount, 0);
    const status = safeStr(indicator.status, "UNVERIFIED");
    const pct = Math.min(100, Math.round((score / 0.85) * 100));
    if (els.simProgressFill) {
      els.simProgressFill.style.width = pct + "%";
      els.simProgressFill.className =
        "progress-fill" +
        (status === "CONFIRMED_MALICIOUS" ? " confirmed" : status === "SUSPICIOUS" ? " suspicious" : "");
    }
    if (els.simStatusLabel) els.simStatusLabel.textContent = "Trạng thái hiện tại: " + status;
    if (els.simScoreLabel) {
      els.simScoreLabel.textContent = score.toFixed(2) + " / 0.85 · " + orgCount + "/2 tổ chức";
    }
  }

  async function castSimulatorVote(orgId, overrideValue, triggerBtn = null) {
    const targetValue = String(overrideValue !== undefined ? overrideValue : els.simDomainInput?.value ?? "").trim();
    const collectionId = els.simCollectionSelect?.value || "vn-banking-phishing";
    if (!targetValue) {
      setFeedback(els.simFeedback, "⚠️ Vui lòng nhập tên miền, URL độc hoặc mã băm SHA-256 trước khi bỏ phiếu.", "warn");
      return;
    }

    return withButtonBusy(triggerBtn, "Đang gửi phiếu...", async () => {
      try {
        const resp = await fetchJsonSafe("/api/exchange/quorum/vote", {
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

        if (!resp.ok || !resp.data?.indicator) {
          setFeedback(els.simFeedback, "Bị chặn (" + (resp.status || "ERR") + "): " + resp.errorMessage, "danger");
          return;
        }

        const data = resp.data;
        updateSimProgress(data.indicator);
        const msg = data.newlyConfirmed
          ? "Đạt đồng thuận đa tổ chức! Đã nâng cấp lên CONFIRMED_MALICIOUS và đẩy sự kiện qua SSE/Webhook."
          : data.duplicateVote
            ? "Tổ chức '" + orgId + "' đã bỏ phiếu trước đó (trọng số không cộng trùng)."
            : "Đã ghi nhận phiếu từ '" + orgId + "'. Cần thêm tổ chức độc lập xác nhận để đạt ngưỡng chặn.";
        setFeedback(els.simFeedback, msg, data.indicator.status === "CONFIRMED_MALICIOUS" ? "danger" : "safe");
        await Promise.all([refreshStats(), refreshIndicators()]);
      } catch {
        setFeedback(els.simFeedback, "⚠️ Lỗi gửi phiếu đồng thuận. Vui lòng thử lại.", "danger");
      }
    });
  }

  async function loadExportPreview(format, triggerBtn = null) {
    state.exportFormat = format;
    const downloadUrl = "/api/exchange/export?format=" + encodeURIComponent(format) + "&download=1";
    if (els.btnDownloadCurrentExport) {
      els.btnDownloadCurrentExport.href = downloadUrl;
      els.btnDownloadCurrentExport.setAttribute("download", EXPORT_FILENAMES[format] || "vn-threat-exchange-export.txt");
    }

    return withButtonBusy(triggerBtn, "Đang tải...", async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 12000);
      try {
        if (els.exportPreviewBox) els.exportPreviewBox.textContent = "Đang tải định dạng " + format + "...";
        const res = await fetch("/api/exchange/export?format=" + encodeURIComponent(format), {
          signal: controller.signal,
        });
        const txt = await res.text();
        if (!res.ok) {
          if (els.exportPreviewBox) {
            els.exportPreviewBox.textContent = "⚠️ Không thể xuất danh sách định dạng '" + format + "' (HTTP " + res.status + ").";
          }
          return;
        }
        const count = safeStr(res.headers.get("X-Exchange-Export-Count"), "0");
        if (els.exportPreviewBox) {
          els.exportPreviewBox.textContent =
            "# Định dạng: " + format + " | Số mục đã đồng thuận: " + count + "\n\n" + txt.slice(0, 5000);
        }
      } catch {
        if (els.exportPreviewBox) {
          els.exportPreviewBox.textContent = "⚠️ Lỗi kết nối khi tải bản xem trước danh sách chặn.";
        }
      } finally {
        clearTimeout(timer);
      }
    });
  }

  function connectSse() {
    if (typeof EventSource === "undefined") return;
    try {
      const es = new EventSource("/api/exchange/stream");
      es.addEventListener("open", () => {
        if (els.sseDot) els.sseDot.className = "dot";
        if (els.sseStatusText) els.sseStatusText.textContent = "SSE trực tiếp";
      });
      es.addEventListener("error", () => {
        if (els.sseDot) els.sseDot.className = "dot warn";
        if (els.sseStatusText) els.sseStatusText.textContent = "Đang kết nối lại SSE...";
      });
      es.addEventListener("snapshot", (ev) => {
        try {
          const parsed = JSON.parse(ev.data);
          if (els.sseFeedList) els.sseFeedList.innerHTML = "";
          const total = safeNum(parsed?.data?.stats?.totalIndicators, 0);
          const confirmed = safeNum(parsed?.data?.stats?.byStatus?.CONFIRMED_MALICIOUS, 0);
          prependSseItem(
            "Đã kết nối Sàn Tình Báo",
            "Tổng " + total + " chỉ báo · " + confirmed + " đã đồng thuận chặn.",
            parsed.timestamp,
          );
        } catch {
          // ignore malformed SSE event
        }
      });
      es.addEventListener("quorum_vote", (ev) => {
        try {
          const parsed = JSON.parse(ev.data);
          const d = parsed?.data || {};
          prependSseItem(
            "Phiếu đồng thuận · " + safeStr(d.orgName, "Thành viên"),
            safeStr(d.maskedDisplay, "Chỉ báo") +
              " → " +
              safeStr(d.status, "UNVERIFIED") +
              " (điểm " +
              safeNum(d.effectiveDecayedScore, 0).toFixed(2) +
              ")",
            parsed.timestamp,
          );
        } catch {
          // ignore
        }
      });
      es.addEventListener("indicator_confirmed", (ev) => {
        try {
          const parsed = JSON.parse(ev.data);
          const d = parsed?.data || {};
          prependSseItem(
            "ĐỒNG THUẬN CHẶN · CONFIRMED_MALICIOUS",
            safeStr(d.maskedDisplay, "Chỉ báo") + " đã vượt ngưỡng với " + safeNum(d.uniqueOrgCount, 2) + " tổ chức độc lập.",
            parsed.timestamp,
          );
        } catch {
          // ignore
        }
      });
      es.addEventListener("whitelist_poison_blocked", (ev) => {
        try {
          const parsed = JSON.parse(ev.data);
          const d = parsed?.data || {};
          prependSseItem(
            "CHẶN ĐẦU ĐỘC WHITELIST",
            "Từ chối đưa " + safeStr(d.attemptedValue, "tên miền chính thức") + " vào blocklist (miễn nhiễm vĩnh viễn).",
            parsed.timestamp,
          );
        } catch {
          // ignore
        }
      });
      es.addEventListener("dispute_resolved", (ev) => {
        try {
          const parsed = JSON.parse(ev.data);
          const d = parsed?.data || {};
          prependSseItem(
            "Gỡ chặn khiếu nại · " + safeStr(d.disputeId, "DSP"),
            safeStr(d.indicatorValue, "Chỉ báo") +
              " → " +
              safeStr(d.status, "RESOLVED") +
              " (SHA-256: " +
              safeStr(d.auditHash, "—").slice(0, 12) +
              "...)",
            parsed.timestamp,
          );
        } catch {
          // ignore
        }
      });
    } catch {
      // ignore SSE init failure
    }
  }

  function applyTaxiiTheme(theme) {
    const isDark = theme === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "");
    if (els.btnToggleTheme) {
      els.btnToggleTheme.textContent = isDark ? "Giao diện sáng dịu" : "Giao diện tối dịu";
    }
  }

  // Event bindings
  els.btnToggleTheme?.addEventListener("click", () => {
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    applyTaxiiTheme(isDark ? "light" : "dark");
  });

  window.addEventListener("message", (event) => {
    if (event.origin !== window.location.origin) return;
    if (event.data && event.data.type === "trustshield-theme") {
      applyTaxiiTheme(event.data.theme);
    }
  });

  els.btnResetSim?.addEventListener("click", () => {
    const suffix = Math.floor(1000 + Math.random() * 9000);
    if (els.simDomainInput) els.simDomainInput.value = "vcb-sinhtrac-" + suffix + ".top";
    if (els.simProgressFill) {
      els.simProgressFill.style.width = "0%";
      els.simProgressFill.className = "progress-fill";
    }
    if (els.simStatusLabel) els.simStatusLabel.textContent = "Đã tạo tên miền mô phỏng mới";
    if (els.simScoreLabel) els.simScoreLabel.textContent = "0.00 / 0.85 · 0/2 tổ chức";
    setFeedback(els.simFeedback, "Sẵn sàng bấm bước 1 → bước 2 → bước 3 cho tên miền mới.", "");
  });

  els.simDomainInput?.addEventListener("keydown", (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === "Enter") {
      e.preventDefault();
      castSimulatorVote("vcb", undefined, els.btnVoteVcb);
    }
  });

  els.btnVoteVcb?.addEventListener("click", () => castSimulatorVote("vcb", undefined, els.btnVoteVcb));
  els.btnVoteMb?.addEventListener("click", () => castSimulatorVote("mbbank", undefined, els.btnVoteMb));
  els.btnVoteViettel?.addEventListener("click", () => castSimulatorVote("viettel", undefined, els.btnVoteViettel));
  els.btnTestWhitelistPoison?.addEventListener("click", () =>
    castSimulatorVote("vcb", "vietcombank.com.vn", els.btnTestWhitelistPoison),
  );

  els.btnClearSse?.addEventListener("click", () => {
    if (els.sseFeedList) els.sseFeedList.innerHTML = '<div class="sse-item">Đã dọn bảng dòng sự kiện SSE.</div>';
  });

  els.btnExportStix?.addEventListener("click", () => loadExportPreview("stix", els.btnExportStix));
  els.btnExportNginx?.addEventListener("click", () => loadExportPreview("nginx-deny", els.btnExportNginx));
  els.btnExportRpz?.addEventListener("click", () => loadExportPreview("dns-rpz", els.btnExportRpz));
  els.btnExportCloudflare?.addEventListener("click", () => loadExportPreview("cloudflare-waf", els.btnExportCloudflare));
  els.btnExportCsv?.addEventListener("click", () => loadExportPreview("csv", els.btnExportCsv));

  els.collectionTabs?.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-col]");
    if (!btn) return;
    for (const t of els.collectionTabs.querySelectorAll(".tab")) t.classList.remove("active");
    btn.classList.add("active");
    state.collection = btn.dataset.col || "";
    refreshIndicators();
  });

  els.searchIndicatorInput?.addEventListener("input", () => {
    state.search = (els.searchIndicatorInput.value || "").trim();
    refreshIndicators();
  });
  els.searchIndicatorInput?.addEventListener("keydown", (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === "Enter") {
      e.preventDefault();
      state.search = (els.searchIndicatorInput.value || "").trim();
      refreshIndicators();
    }
  });

  els.filterStatusSelect?.addEventListener("change", () => {
    state.status = els.filterStatusSelect.value;
    refreshIndicators();
  });

  els.decayPreviewSelect?.addEventListener("change", () => {
    state.simulateAgeDays = els.decayPreviewSelect.value;
    refreshIndicators();
  });

  els.btnRefreshIndicators?.addEventListener("click", () =>
    withButtonBusy(els.btnRefreshIndicators, "Đang làm mới...", async () => {
      await Promise.all([refreshStats(), refreshIndicators(), refreshDisputes()]);
    }),
  );

  els.indicatorsTableBody?.addEventListener("click", (e) => {
    const inspectBtn = e.target.closest("button[data-inspect-id]");
    if (inspectBtn) {
      const rec = state.itemsById.get(inspectBtn.dataset.inspectId);
      if (rec && els.stixDetailBox) {
        els.stixDetailBox.textContent = JSON.stringify(rec, null, 2);
      }
      return;
    }
    const disputeBtn = e.target.closest("button[data-dispute-val]");
    if (disputeBtn && els.disputeIndicatorInput) {
      els.disputeIndicatorInput.value = disputeBtn.dataset.disputeVal || "";
      els.disputeIndicatorInput.focus();
    }
  });

  async function submitDisputeRequest() {
    const indicatorIdOrValue = (els.disputeIndicatorInput?.value || "").trim();
    const submittedBy = (els.disputeOrgInput?.value || "").trim();
    const reason = (els.disputeReasonInput?.value || "").trim();
    if (!indicatorIdOrValue) {
      setFeedback(els.disputeFeedback, "⚠️ Vui lòng nhập ID chỉ báo hoặc tên miền cần gỡ chặn.", "warn");
      return;
    }

    return withButtonBusy(els.btnSubmitDispute, "Đang xử lý...", async () => {
      try {
        const resp = await fetchJsonSafe("/api/exchange/disputes", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            indicatorIdOrValue,
            submittedBy: submittedBy || "Vietcombank Compliance",
            reason: reason || "Xác minh gỡ chặn báo nhầm.",
            action: "UNBLOCK",
          }),
        });
        if (!resp.ok || !resp.data?.dispute) {
          setFeedback(els.disputeFeedback, "Lỗi xử lý khiếu nại: " + resp.errorMessage, "danger");
          return;
        }
        const d = resp.data.dispute;
        setFeedback(
          els.disputeFeedback,
          "Đã gỡ chặn chỉ báo " +
            safeStr(d.indicatorValue, indicatorIdOrValue) +
            " (Mã: " +
            safeStr(d.disputeId, "DSP") +
            ", SHA-256: " +
            safeStr(d.auditHash, "—").slice(0, 16) +
            "...)",
          "safe",
        );
        await Promise.all([refreshStats(), refreshIndicators(), refreshDisputes()]);
      } catch {
        setFeedback(els.disputeFeedback, "⚠️ Lỗi gửi hồ sơ khiếu nại. Vui lòng thử lại.", "danger");
      }
    });
  }

  els.disputeForm?.addEventListener("submit", (e) => {
    e.preventDefault();
    submitDisputeRequest();
  });

  [els.disputeIndicatorInput, els.disputeOrgInput, els.disputeReasonInput].forEach((inp) => {
    inp?.addEventListener("keydown", (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Enter") {
        e.preventDefault();
        submitDisputeRequest();
      }
    });
  });

  // Boot (default to STIX 2.1 so 1-click download exports valid STIX 2.1 JSON immediately)
  refreshStats();
  refreshIndicators();
  refreshDisputes();
  loadExportPreview("stix");
  connectSse();
})();
