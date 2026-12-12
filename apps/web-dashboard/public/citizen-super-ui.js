(() => {
  const $ = (id) => document.getElementById(id);

  const guardianState = {
    challengeId: "",
    countdown: 0,
    timerId: null,
  };

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  const ui = window.ui;
  const { postJson } = ui;

  function setBadge(id, envOrMeta) {
    window.renderSourceBadge(id, envOrMeta, ":4002");
  }

  // ========================================================================
  // 1. 7-FACTOR XAI RISK FUSION (HORIZONTAL EXPLAINABLE BAR CHART)
  // ========================================================================
  async function runRiskFusion() {
    const payload = {
      amountVnd: Number($("xaiAmount").value || 29_500_000),
      dailyCumulativeVnd: Number($("xaiDaily").value || 39_000_000),
      isNewRecipient: $("xaiNewRecip").checked,
      hourOfDay: Number($("xaiHour").value || 2),
      // TP.HCM (10.7769, 106.7009) -> Hà Nội (21.0285, 105.8542) in 15m (~4,560 km/h)
      prevLat: 10.7769,
      prevLng: 106.7009,
      currLat: $("xaiImpossibleTravel").checked ? 21.0285 : 10.785,
      currLng: $("xaiImpossibleTravel").checked ? 105.8542 : 106.705,
      elapsedMinutes: 15,
      activeCallOrAccessibility: $("xaiActiveCall").checked,
      recipientAccount: $("xaiAccount").value.trim() || "990000000101",
      recentTransferCount15m: Number($("xaiTxCount").value || 3),
    };

    const env = await postJson("/api/scam/intel/risk-fusion", payload);
    if (!env.success || !env.data) return;
    const d = env.data;
    setBadge("xaiBadge", env.meta);

    $("xaiResult").classList.remove("hidden");
    const tone = ["BLOCK", "HOLD_GUARDIAN"].includes(d.verdict) ? "danger" : d.verdict === "WARN" ? "warn" : "safe";
    ui.verdict(
      "xaiVerdictBanner",
      tone,
      tone === "danger"
        ? "Giao dịch này cần người giám hộ duyệt và chờ 30 giây."
        : tone === "warn"
          ? "Có điểm bất thường. Xác minh người nhận trước khi chuyển."
          : "Bảy yếu tố đều trong mức bình thường.",
      `Điểm rủi ro ${d.totalRiskScore}/100`,
    );

    $("xaiBarsContainer").innerHTML = [...(d.factors || [])]
      .sort((a, b) => b.score - a.score)
      .map((f) => {
        const pct = Math.min(100, Math.round((f.score / Math.max(1, f.maxWeight)) * 100));
        return `
          <div class="bar-row">
            <div><span>${escapeHtml(f.label.replace(/^\d+\.\s*/, ""))}</span><strong>${f.triggered ? `+${f.score}` : "0"}</strong></div>
            ${f.triggered ? `<div class="bar-track"><div style="width:${pct}%"></div></div>` : ""}
            <p>${escapeHtml(ui.clean(f.explanation))}</p>
          </div>
        `;
      })
      .join("");
  }

  // ========================================================================
  // 2. GUARDIAN ESCROW 30s COOLING-OFF + ANTI-BRUTEFORCE PIN + PANIC LOCK 24H
  // ========================================================================
  function updateRing(secondsLeft) {
    const circle = $("grdRingProgress");
    const txt = $("grdCountdownText");
    if (txt) txt.textContent = `${secondsLeft}s`;
    if (circle) {
      const r = 46;
      const circ = 2 * Math.PI * r;
      const offset = circ * (1 - secondsLeft / 30);
      circle.style.strokeDasharray = `${circ}`;
      circle.style.strokeDashoffset = `${offset}`;
    }
  }

  async function startGuardianChallenge() {
    const env = await postJson("/api/scam/intel/guardian/challenge", {
      account: $("grdAccountInput")?.value.trim() || "990000000101",
      amountVnd: Number($("xaiAmount")?.value || 29_500_000),
      guardianPhone: $("grdPhoneInput")?.value.trim() || "0600000101",
    });
    if (!env.success || !env.data) return;
    const d = env.data;
    setBadge("grdEscrowBadge", env.meta);

    guardianState.challengeId = String(d.challengeId || "");
    guardianState.countdown = Number(d.coolingOffSeconds || 30);
    $("grdStatusBox").className = `audit-banner ${d.ok === false ? "fail" : "ok"}`;
    $("grdStatusBox").textContent = ui.clean(d.message);
    if (d.ok === false) {
      if (guardianState.timerId) {
        clearInterval(guardianState.timerId);
        guardianState.timerId = null;
      }
      $("grdControls")?.classList.add("hidden");
      updateRing(0);
      return;
    }
    $("grdControls").classList.remove("hidden");

    if (guardianState.timerId) clearInterval(guardianState.timerId);
    updateRing(guardianState.countdown);
    guardianState.timerId = setInterval(() => {
      guardianState.countdown -= 1;
      updateRing(Math.max(0, guardianState.countdown));
      if (guardianState.countdown <= 0) {
        clearInterval(guardianState.timerId);
        guardianState.timerId = null;
      }
    }, 1000);
  }

  async function sendGuardianDecision(decision, overridePin) {
    if (!guardianState.challengeId) {
      await startGuardianChallenge();
    }
    const pin = overridePin ?? ($("grdPinInput")?.value || "");
    const env = await postJson("/api/scam/intel/guardian/decide", {
      challengeId: guardianState.challengeId,
      decision,
      pin,
    });
    if (!env.success || !env.data) return;
    const d = env.data;
    const isOk = d.status === "APPROVED" || d.status === "REJECTED";
    $("grdStatusBox").className = `audit-banner ${isOk ? "done" : "fail"}`;
    $("grdStatusBox").textContent = ui.clean(d.message);
  }

  async function triggerPanicLock24h() {
    const env = await postJson("/api/scam/intel/guardian/panic-lock", {
      challengeId: guardianState.challengeId || undefined,
      account: $("grdAccountInput")?.value.trim() || "990000000101",
      reason: "Người giám hộ kích hoạt đóng băng khẩn cấp 24h chống lừa đảo",
    });
    if (!env.success || !env.data) return;
    const d = env.data;
    if (guardianState.timerId) clearInterval(guardianState.timerId);
    updateRing(0);
    $("grdStatusBox").className = "audit-banner fail";
    $("grdStatusBox").textContent = `${ui.clean(d.message)} Mã khóa: ${d.freezeCode}.`;
  }

  // ========================================================================
  // 3. CRYPTO / PIG-BUTCHERING & WEB3 DRAINER SCANNER
  // ========================================================================
  const CRYPTO_SAMPLES = {
    pig: "Chúc mừng tài khoản sàn USDT lãi suất 18% ngày đạt 45,000 USDT! Anh cần đóng thuế 20% (9,000 USDT) và phí giải băng trong hôm nay thì mới rút được tiền.",
    seed: "Bộ phận hỗ trợ ví MetaMask/TrustWallet yêu cầu anh nhập 12 từ khóa Seed Phrase (cụm từ khôi phục) vào https://wallet-sync.example để tránh mất tài sản.",
    drainer:
      "Claim Airdrop 5,000 USDT -> Connect Wallet -> Sign tx: 0x095ea7b3 approve(0xEvilDrainer, MAX_UINT256 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) & setApprovalForAll(true)",
  };

  async function runCryptoScan(overrideText) {
    const textOrTx = (overrideText ?? $("cryptoInput").value).trim();
    if (!textOrTx) {
      $("cryptoResult").classList.remove("hidden");
      ui.verdict("cryptoVerdictBanner", "warn", "Vui lòng nhập tin nhắn mời đầu tư hoặc lệnh giao dịch Web3 cần kiểm tra.");
      ui.list("cryptoIndicators", [], "Chưa có dữ liệu đầu vào.");
      $("cryptoAdvice").textContent = "Dán nội dung mời gọi hoặc mã lệnh approve(...) rồi bấm Kiểm tra.";
      return;
    }
    $("cryptoInput").value = textOrTx;

    const env = await postJson("/api/scam/analyze-crypto-scam", { textOrTx });
    if (!env.success || !env.data) return;
    const d = env.data;
    setBadge("cryptoBadge", env.meta);

    $("cryptoResult").classList.remove("hidden");
    const tone = d.riskScore >= 60 ? "danger" : d.riskScore >= 30 ? "warn" : "safe";
    ui.verdict(
      "cryptoVerdictBanner",
      tone,
      tone === "danger"
        ? "Đây là kiểu lừa lấy tiền số. Đừng chuyển thêm, đừng ký và đừng đưa cụm từ khôi phục."
        : tone === "warn"
          ? "Có điểm đáng ngờ. Kiểm tra tên miền sàn trước khi làm tiếp."
          : "Không thấy kiểu lừa quen thuộc. Vẫn đừng đưa cụm từ khôi phục cho ai.",
      `Điểm rủi ro ${d.riskScore}/100`,
    );
    ui.list("cryptoIndicators", d.indicators, "Không có dấu hiệu cụ thể nào.");
    $("cryptoAdvice").textContent = ui.clean(d.urgentAdvice);
  }

  function initCitizenSuperUi() {
    $("formRiskFusion")?.addEventListener("submit", (e) => {
      e.preventDefault();
      runRiskFusion();
    });

    $("btnStartGuardian")?.addEventListener("click", startGuardianChallenge);
    $("btnGuardianApprove")?.addEventListener("click", () => sendGuardianDecision("APPROVE"));
    $("btnGuardianReject")?.addEventListener("click", () => sendGuardianDecision("REJECT"));
    $("btnGuardianWrongPin")?.addEventListener("click", async () => {
      $("grdPinInput").value = "000000";
      await sendGuardianDecision("APPROVE", "000000");
    });
    $("btnGuardianPanicLock")?.addEventListener("click", triggerPanicLock24h);

    $("formCryptoScan")?.addEventListener("submit", (e) => {
      e.preventDefault();
      runCryptoScan();
    });

    document.querySelectorAll("[data-crypto-sample]").forEach((btn) => {
      btn.addEventListener("click", () => runCryptoScan(CRYPTO_SAMPLES[btn.dataset.cryptoSample]));
    });

    // Expose hook for Pitch Tour Step 6
    window.runPhase4GuardianShowcase = async () => {
      await runRiskFusion();
      await startGuardianChallenge();
    };
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initCitizenSuperUi);
  } else {
    initCitizenSuperUi();
  }
})();
