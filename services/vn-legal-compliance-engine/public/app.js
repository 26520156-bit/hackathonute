(() => {
  "use strict";

  let currentDossierId = null;
  let currentDossierObj = null;

  const els = {
    kbStatusBadge: document.getElementById("kbStatusBadge"),
    btnToggleTheme: document.getElementById("btnToggleTheme"),
    mainTabs: document.getElementById("mainTabs"),
    btnSampleHallucination: document.getElementById("btnSampleHallucination"),
    btnSampleBadTos: document.getElementById("btnSampleBadTos"),
    btnSampleCompliant: document.getElementById("btnSampleCompliant"),
    auditTextInput: document.getElementById("auditTextInput"),
    auditEntitySelect: document.getElementById("auditEntitySelect"),
    auditDocTypeSelect: document.getElementById("auditDocTypeSelect"),
    btnRunFullAudit: document.getElementById("btnRunFullAudit"),
    btnRunCitationOnly: document.getElementById("btnRunCitationOnly"),
    auditVerdictBox: document.getElementById("auditVerdictBox"),
    auditHeadline: document.getElementById("auditHeadline"),
    auditSummaryText: document.getElementById("auditSummaryText"),
    auditFindingsList: document.getElementById("auditFindingsList"),
    denunciationForm: document.getElementById("denunciationForm"),
    denReporterName: document.getElementById("denReporterName"),
    denReporterPhone: document.getElementById("denReporterPhone"),
    denProvince: document.getElementById("denProvince"),
    denLossAmount: document.getElementById("denLossAmount"),
    denScamMethod: document.getElementById("denScamMethod"),
    denSuspectBank: document.getElementById("denSuspectBank"),
    denSuspectAccount: document.getElementById("denSuspectAccount"),
    denNarrative: document.getElementById("denNarrative"),
    btnGenDenunciation: document.getElementById("btnGenDenunciation"),
    btnGenBreachPack: document.getElementById("btnGenBreachPack"),
    dossierResultBox: document.getElementById("dossierResultBox"),
    dossierHeadline: document.getElementById("dossierHeadline"),
    dossierMetaText: document.getElementById("dossierMetaText"),
    btnVerifyCurrentDossier: document.getElementById("btnVerifyCurrentDossier"),
    btnCopyCurrentDossier: document.getElementById("btnCopyCurrentDossier"),
    btnDownloadCurrentDossier: document.getElementById("btnDownloadCurrentDossier"),
    linkPrintCurrentDossier: document.getElementById("linkPrintCurrentDossier"),
    dossierJsonPreview: document.getElementById("dossierJsonPreview"),
    xferProviderSelect: document.getElementById("xferProviderSelect"),
    xferScaleSelect: document.getElementById("xferScaleSelect"),
    xferSubjectsInput: document.getElementById("xferSubjectsInput"),
    chkSensitiveData: document.getElementById("chkSensitiveData"),
    chkPiiVault: document.getElementById("chkPiiVault"),
    chkZeroStorage: document.getElementById("chkZeroStorage"),
    chkDossier60d: document.getElementById("chkDossier60d"),
    btnRunTransferCheck: document.getElementById("btnRunTransferCheck"),
    xferVerdictBox: document.getElementById("xferVerdictBox"),
    xferHeadline: document.getElementById("xferHeadline"),
    xferSummaryText: document.getElementById("xferSummaryText"),
    xferObligationsList: document.getElementById("xferObligationsList"),
    kbSearchInput: document.getElementById("kbSearchInput"),
    kbDomainSelect: document.getElementById("kbDomainSelect"),
    kbStatusSelect: document.getElementById("kbStatusSelect"),
    kbTableBody: document.getElementById("kbTableBody"),
    monorepoAuditBox: document.getElementById("monorepoAuditBox"),
  };

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function setBoxState(box, variant) {
    box.className = "verdict-box" + (variant ? " " + variant : "");
  }

  // Tab navigation
  els.mainTabs.addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-tab]");
    if (!btn) return;
    for (const b of els.mainTabs.querySelectorAll(".tab-btn")) b.classList.remove("active");
    for (const p of document.querySelectorAll(".tab-panel")) p.classList.remove("active");
    btn.classList.add("active");
    const target = document.getElementById(btn.dataset.tab);
    if (target) target.classList.add("active");
  });

  function applyTheme(theme) {
    const isDark = theme === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "");
    if (els.btnToggleTheme) {
      els.btnToggleTheme.textContent = isDark ? "Giao diện sáng dịu" : "Giao diện tối dịu";
    }
  }

  els.btnToggleTheme.addEventListener("click", () => {
    const dark = document.documentElement.getAttribute("data-theme") === "dark";
    applyTheme(dark ? "light" : "dark");
  });

  window.addEventListener("message", (event) => {
    if (event.origin !== window.location.origin) return;
    if (event.data && event.data.type === "trustshield-theme") {
      applyTheme(event.data.theme === "dark" ? "dark" : "light");
    }
  });

  // Tab 1 Samples
  els.btnSampleHallucination.addEventListener("click", () => {
    els.auditTextInput.value =
      "Theo Nghị định 13/2023/NĐ-CP, Thông tư 35/2016/TT-NHNN và Luật Giao dịch điện tử 2005, giao dịch trên 5 triệu đồng phải xác thực sinh trắc học theo QĐ 2345. Thông báo sự cố rò rỉ dữ liệu cá nhân trong vòng 7 ngày và vi phạm Luật Trí tuệ nhân tạo 134/2025 bị phạt 2 tỷ đồng theo Nghị định 999/2026/NĐ-CP.";
  });
  els.btnSampleBadTos.addEventListener("click", () => {
    els.auditTextInput.value =
      "Bằng việc tiếp tục sử dụng, sự im lặng của khách hàng được xem là đồng ý với ô tích sẵn cho phép chúng tôi bán dữ liệu cá nhân cho bên thứ ba không cần hỏi ý kiến. Công ty miễn toàn bộ trách nhiệm trong mọi trường hợp và tự động gia hạn gói dịch vụ không cần thông báo trước.";
  });
  els.btnSampleCompliant.addEventListener("click", () => {
    els.auditTextInput.value =
      "Tuân thủ Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 và Nghị định 356/2025/NĐ-CP: chúng tôi không coi sự im lặng là đồng ý, không dùng ô tích sẵn và cam kết không mua bán dữ liệu cá nhân. Chủ thể có quyền yêu cầu xóa dữ liệu trong 20 ngày và chúng tôi thông báo sự cố trong 72 giờ bằng Mẫu 08. Giao dịch trên 10 triệu đồng/lần xác thực sinh trắc học theo Quyết định 2345/QĐ-NHNN và Thông tư 50/2024/TT-NHNN.";
  });

  async function runFullAudit() {
    if (els.btnRunFullAudit.disabled) return;
    els.btnRunFullAudit.disabled = true;
    try {
      const res = await fetch("/api/v1/legal/audit-text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: els.auditTextInput.value,
          entityType: els.auditEntitySelect.value,
          documentType: els.auditDocTypeSelect.value,
        }),
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok || !json.data) {
        setBoxState(els.auditVerdictBox, "danger");
        els.auditHeadline.textContent = "Lỗi đầu vào";
        els.auditSummaryText.textContent = json.message || "Không thể kiểm định. Vui lòng nhập văn bản cần kiểm tra.";
        return;
      }
      const d = json.data;
      const variant = d.verdict === "COMPLIANT_LIKELY" ? "safe" : d.verdict === "NEEDS_IMPROVEMENT" ? "warn" : "danger";
      setBoxState(els.auditVerdictBox, variant);
      els.auditHeadline.textContent = "Điểm tuân thủ: " + (d.complianceScore ?? 0) + "/100";
      const ps = d.prioritySummary || { redCount: 0, yellowCount: 0, greenCount: 0 };
      els.auditSummaryText.textContent =
        "🔴 " + ps.redCount + " mục cần xử lý ngay · 🟡 " + ps.yellowCount + " mục nên cải thiện · 🟢 " + ps.greenCount + " trích dẫn hợp lệ.";

      const findings = Array.isArray(d.findings) ? d.findings : [];
      if (findings.length === 0) {
        els.auditFindingsList.innerHTML =
          '<div class="item-card"><div class="item-title">🟢 Chưa phát hiện dấu hiệu vi phạm pháp luật VN</div><div class="item-meta">Tất cả trích dẫn trong văn bản đều còn hiệu lực và không có điều khoản bị cấm.</div></div>';
        return;
      }
      els.auditFindingsList.innerHTML = findings
        .map(
          (f) =>
            '<div class="item-card">' +
            '<div class="item-title">' + esc(f.priorityBadge) + " — " + esc(f.title) + "</div>" +
            '<div class="item-meta"><strong>Căn cứ:</strong> ' + esc(f.statuteRef) + "</div>" +
            '<div class="item-meta"><strong>Khung phạt:</strong> ' + esc(f.administrativeFine) + (f.criminalExposure ? " | <strong>Hình sự:</strong> " + esc(f.criminalExposure) : "") + "</div>" +
            '<div class="rewrite-box"><strong>Đề xuất sửa chuẩn luật VN:</strong> ' + esc(f.suggestedRewriteVi) + "</div>" +
            "</div>",
        )
        .join("");
    } catch {
      setBoxState(els.auditVerdictBox, "danger");
      els.auditHeadline.textContent = "Lỗi kết nối tạm thời";
      els.auditSummaryText.textContent = "Chưa kết nối được động cơ kiểm định pháp lý. Thử lại sau giây lát.";
    } finally {
      els.btnRunFullAudit.disabled = false;
    }
  }

  async function runCitationOnly() {
    els.btnRunCitationOnly.disabled = true;
    try {
      const res = await fetch("/api/v1/legal/verify-citations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: els.auditTextInput.value }),
      });
      const json = await res.json();
      if (!res.ok) {
        setBoxState(els.auditVerdictBox, "danger");
        els.auditHeadline.textContent = "Không thể soi trích dẫn";
        els.auditSummaryText.textContent = json.message || "Vui lòng nhập nội dung văn bản cần kiểm tra.";
        return;
      }
      const d = json.data;
      const variant = d.verdict === "ALL_VERIFIED" ? "safe" : d.verdict === "OUTDATED_CITATIONS" ? "warn" : "danger";
      setBoxState(els.auditVerdictBox, variant);
      els.auditHeadline.textContent = "Soi trích dẫn: " + d.verdict;
      els.auditSummaryText.textContent =
        "Tổng " + d.totalCitations + " trích dẫn · Hợp lệ: " + d.verifiedCount + " · Hết hiệu lực: " + d.repealedCount + " · Sai ngưỡng: " + d.misquotedCount + " · Nghi luật ảo: " + d.hallucinatedCount;

      els.auditFindingsList.innerHTML = d.citations
        .map(
          (c) =>
            '<div class="item-card">' +
            '<div class="item-title mono">' + esc(c.normalizedCode) + " — " + esc(c.status) + "</div>" +
            '<div class="item-meta">' + esc(c.explanation) + "</div>" +
            (c.replacedBy ? '<div class="rewrite-box"><strong>Thay thế chuẩn:</strong> ' + esc(c.replacedBy) + "</div>" : "") +
            "</div>",
        )
        .join("");
    } finally {
      els.btnRunCitationOnly.disabled = false;
    }
  }

  els.btnRunFullAudit.addEventListener("click", runFullAudit);
  els.btnRunCitationOnly.addEventListener("click", runCitationOnly);

  // Tab 2 Dossier Generation & Ed25519 Verification
  function showDossier(dossier, verifyUrl, printUrl, phoneWarnings) {
    currentDossierId = dossier.dossierId;
    currentDossierObj = dossier;
    const warnings = Array.isArray(phoneWarnings) ? phoneWarnings : [];
    setBoxState(els.dossierResultBox, warnings.length > 0 ? "warn" : "safe");
    els.dossierHeadline.textContent =
      warnings.length > 0
        ? "Đã ký Ed25519 (Có cảnh báo SĐT) · " + dossier.dossierId
        : "Đã ký Ed25519 · " + dossier.dossierId;
    els.dossierMetaText.textContent =
      warnings.length > 0
        ? "⚠️ " + warnings.join(" | ") + " · SHA-256: " + String(dossier.payloadSha256 || "").slice(0, 20) + "..."
        : "SHA-256: " + String(dossier.payloadSha256 || "").slice(0, 24) + "... · Không lưu PII thô";
    els.btnVerifyCurrentDossier.disabled = false;
    if (els.btnCopyCurrentDossier) els.btnCopyCurrentDossier.disabled = false;
    if (els.btnDownloadCurrentDossier) els.btnDownloadCurrentDossier.disabled = false;
    els.linkPrintCurrentDossier.href = printUrl;
    els.linkPrintCurrentDossier.style.pointerEvents = "auto";
    els.linkPrintCurrentDossier.style.opacity = "1";
    els.dossierJsonPreview.textContent = JSON.stringify(dossier, null, 2);
  }

  els.denunciationForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (els.btnGenDenunciation.disabled) return;
    if (!els.denNarrative.value.trim()) {
      setBoxState(els.dossierResultBox, "danger");
      els.dossierHeadline.textContent = "Thiếu diễn biến sự việc";
      els.dossierMetaText.textContent = "Vui lòng mô tả ngắn gọn diễn biến vụ việc lừa đảo trước khi tạo đơn tố giác A05.";
      return;
    }
    const rawLossStr = String(els.denLossAmount.value ?? "").trim();
    const lossVal = rawLossStr === "" ? -1 : Number(rawLossStr);
    if (!Number.isFinite(lossVal) || lossVal < 0) {
      setBoxState(els.dossierResultBox, "danger");
      els.dossierHeadline.textContent = "Số tiền thiệt hại chưa hợp lệ";
      els.dossierMetaText.textContent = "Vui lòng nhập số tiền thiệt hại là số không âm (>= 0 VNĐ).";
      return;
    }
    els.btnGenDenunciation.disabled = true;
    try {
      const res = await fetch("/api/v1/legal/generate-denunciation", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          reporterName: els.denReporterName.value,
          reporterPhone: els.denReporterPhone ? els.denReporterPhone.value : undefined,
          reporterProvince: els.denProvince.value,
          lossAmountVnd: lossVal,
          scamMethod: els.denScamMethod.value,
          suspectBank: els.denSuspectBank.value,
          suspectAccount: els.denSuspectAccount.value,
          narrative: els.denNarrative.value,
          digitalEvidences: [
            { label: "Bản chụp tin nhắn / file PDF lệnh bắt giả", kind: "PDF_DOCUMENT", contentOrHash: els.denNarrative.value },
          ],
        }),
      });
      const json = await res.json();
      if (res.ok) {
        showDossier(json.dossier, json.verifyUrl, json.printUrl, json.phoneWarnings);
      } else {
        setBoxState(els.dossierResultBox, "danger");
        els.dossierHeadline.textContent = "Dữ liệu đơn tố giác chưa hợp lệ";
        els.dossierMetaText.textContent = json.message || "Vui lòng kiểm tra lại số tiền thiệt hại và nội dung trình báo.";
      }
    } finally {
      els.btnGenDenunciation.disabled = false;
    }
  });

  els.btnGenBreachPack.addEventListener("click", async () => {
    if (els.btnGenBreachPack.disabled) return;
    els.btnGenBreachPack.disabled = true;
    try {
      const res = await fetch("/api/v1/legal/generate-nd13-pack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          organizationName: "Ngân hàng TMCP Mẫu (mô phỏng)",
          incidentDescription: "Phát hiện truy vấn bất thường có nguy cơ rò rỉ dữ liệu khách hàng qua API tích hợp.",
          affectedDataTypes: ["Số điện thoại", "Dữ liệu tài khoản ngân hàng", "Vị trí đăng nhập"],
          estimatedAffectedSubjects: 1250,
          includesBiometricOrLocation: true,
          crossBorderInvolved: true,
        }),
      });
      const json = await res.json();
      if (res.ok) showDossier(json.dossier, json.verifyUrl, json.printUrl, []);
    } finally {
      els.btnGenBreachPack.disabled = false;
    }
  });

  els.btnVerifyCurrentDossier.addEventListener("click", async () => {
    if (!currentDossierId || els.btnVerifyCurrentDossier.disabled) return;
    els.btnVerifyCurrentDossier.disabled = true;
    try {
      const res = await fetch("/api/v1/legal/dossiers/" + encodeURIComponent(currentDossierId) + "/verify");
      const json = await res.json().catch(() => ({}));
      const v = json.verification || { valid: false, tamperReason: "Không đọc được kết quả xác minh." };
      setBoxState(els.dossierResultBox, v.valid ? "safe" : "danger");
      els.dossierHeadline.textContent = v.valid ? "Chữ ký Ed25519 toàn vẹn 100%" : "Cảnh báo sai lệch dữ liệu";
      els.dossierMetaText.textContent = v.valid
        ? "SHA-256 khớp · Ed25519 hợp lệ · Hash-Chain liên tục (" + (v.verifiedAt || "") + ")"
        : (v.tamperReason || "Chữ ký không hợp lệ.");
    } finally {
      els.btnVerifyCurrentDossier.disabled = false;
    }
  });

  els.btnCopyCurrentDossier?.addEventListener("click", async () => {
    if (!currentDossierObj) return;
    const content = JSON.stringify(currentDossierObj, null, 2);
    try {
      await navigator.clipboard.writeText(content);
      els.dossierMetaText.textContent = "Đã sao chép toàn bộ hồ sơ tố giác A05 (đã ký Ed25519) vào bộ nhớ tạm.";
    } catch {
      els.dossierMetaText.textContent = "Trình duyệt chặn Clipboard — vui lòng dùng nút Tải hồ sơ (.json) hoặc Bản in.";
    }
  });

  els.btnDownloadCurrentDossier?.addEventListener("click", () => {
    if (!currentDossierObj || !currentDossierId) return;
    const blob = new Blob([JSON.stringify(currentDossierObj, null, 2)], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${currentDossierId}-A05-Ed25519.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    els.dossierMetaText.textContent = "Đã tải tệp hồ sơ " + currentDossierId + "-A05-Ed25519.json.";
  });

  // Tab 3 Cross-Border Transfer Check
  async function runTransferCheck() {
    const cats = els.chkSensitiveData.checked ? ["BASIC_PII", "SENSITIVE_CCCD_BANK"] : ["BASIC_PII"];
    const res = await fetch("/api/v1/legal/check-data-transfer", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: els.xferProviderSelect.value,
        dataCategories: cats,
        entityScale: els.xferScaleSelect.value,
        estimatedCumulativeSubjects: Number(els.xferSubjectsInput.value) || 0,
        usesPiiVaultAes256: els.chkPiiVault.checked,
        usesZeroStorageCccd: els.chkZeroStorage.checked,
        hasCrossBorderDossier60d: els.chkDossier60d.checked,
      }),
    });
    const json = await res.json();
    if (!res.ok) return;
    const d = json.data;
    const variant = d.verdict === "PERMITTED_LOCAL_OR_ANONYMIZED" ? "safe" : d.verdict === "CONDITIONAL_COMPLIANCE_REQUIRED" ? "warn" : "danger";
    setBoxState(els.xferVerdictBox, variant);
    els.xferHeadline.textContent = "Rủi ro chuyển dữ liệu: " + d.riskScore + "/100";
    els.xferSummaryText.textContent =
      (d.isCrossBorderTransfer ? "Phát sinh chuyển dữ liệu xuyên biên giới" : "Lưu nội địa hoặc đã ẩn danh PII Vault") +
      " · Miễn Mẫu 09: " + (d.exemptFromCrossBorderDossier ? "Có" : "KHÔNG");

    els.xferObligationsList.innerHTML = d.mandatoryObligations
      .map(
        (o) =>
          '<div class="item-card">' +
          '<div class="item-title">' + esc(o.statuteRef) + "</div>" +
          '<div class="item-meta"><strong>Thời hạn:</strong> ' + esc(o.deadline) + "</div>" +
          '<div class="item-meta">' + esc(o.requirement) + "</div>" +
          '<div class="rewrite-box"><strong>Khung chế tài:</strong> ' + esc(o.penaltyExposure) + "</div>" +
          "</div>",
      )
      .join("");
  }

  els.btnRunTransferCheck.addEventListener("click", runTransferCheck);

  // Tab 4 Statute KB & Monorepo Audit
  async function refreshStatutes() {
    const qs = new URLSearchParams();
    if (els.kbSearchInput.value.trim()) qs.set("search", els.kbSearchInput.value.trim());
    if (els.kbDomainSelect.value) qs.set("domain", els.kbDomainSelect.value);
    if (els.kbStatusSelect.value) qs.set("status", els.kbStatusSelect.value);
    const res = await fetch("/api/v1/legal/statutes?" + qs.toString());
    if (!res.ok) return;
    const data = await res.json();
    els.kbTableBody.innerHTML = data.items
      .slice(0, 60)
      .map((s) => {
        const bCls = s.status === "IN_FORCE" ? "badge-inforce" : s.status === "REPEALED" ? "badge-repealed" : "badge-trans";
        const fine = s.administrativeFineVnd.orgVnd || s.criminalExposure || s.administrativeFineVnd.penaltyBasis;
        return (
          "<tr>" +
          '<td><div class="mono" style="font-weight:600">' + esc(s.documentCode) + "</div><div>" + esc(s.article + " · " + s.clause) + "</div></td>" +
          '<td><span class="badge ' + bCls + '">' + esc(s.status) + '</span><div style="font-size:12px;color:var(--ink-3);margin-top:3px">' + esc(s.effectiveDate) + "</div></td>" +
          "<td><strong>" + esc(s.title) + "</strong><div style='font-size:13px;color:var(--ink-2)'>" + esc(s.obligations[0] || "") + "</div></td>" +
          '<td style="font-size:12.5px">' + esc(fine) + "</td>" +
          "</tr>"
        );
      })
      .join("");
  }

  els.kbSearchInput.addEventListener("input", refreshStatutes);
  els.kbSearchInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.isComposing) {
      e.preventDefault();
      refreshStatutes();
    }
  });
  els.kbDomainSelect.addEventListener("change", refreshStatutes);
  els.kbStatusSelect.addEventListener("change", refreshStatutes);

  // Phím Enter trên toàn bộ ô nhập biểu mẫu pháp lý & soạn đơn A05
  els.auditTextInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      runFullAudit();
    }
  });
  [
    els.denReporterName,
    els.denProvince,
    els.denReporterPhone,
    els.denLossAmount,
    els.denSuspectBank,
    els.denSuspectAccount,
  ].forEach((inputEl) => {
    inputEl?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.isComposing) {
        e.preventDefault();
        els.denunciationForm?.requestSubmit();
      }
    });
  });
  els.denNarrative?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      els.denunciationForm?.requestSubmit();
    }
  });
  els.xferSubjectsInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.isComposing) {
      e.preventDefault();
      runTransferCheck();
    }
  });

  async function boot() {
    const legalPrefix = window.location.pathname.startsWith("/legal") ? "/legal" : "";
    const h = await (await fetch(legalPrefix + "/health")).json();
    els.kbStatusBadge.textContent = (h.statutesCount ?? 144) + " điều khoản · Công báo " + (h.kbUpdatedAt ?? "2026");
    await refreshStatutes();
    const aud = await (await fetch("/api/v1/legal/monorepo-audit")).json();
    els.monorepoAuditBox.textContent = aud.markdown || "";
  }

  boot();
})();
