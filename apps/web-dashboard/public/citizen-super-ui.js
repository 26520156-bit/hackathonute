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

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    return res.json();
  }

  function setBadge(id, envOrMeta) {
    if (typeof window.renderSourceBadge === "function") {
      window.renderSourceBadge(id, envOrMeta, ":4002");
      return;
    }
    const el = $(id);
    if (!el || !envOrMeta) return;
    const isLive = envOrMeta.viaLiveService === true || envOrMeta.service === "anti-scam";
    const ms = envOrMeta.meta?.latencyMs ?? envOrMeta.latencyMs ?? 1;
    el.className = `engine-badge ${isLive ? "live" : "fallback"}`;
    el.textContent = isLive ? `● LIVE BACKEND (:4002) · ${ms}ms` : `⚡ LOCAL FALLBACK · ${ms}ms`;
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
    const tone = d.totalRiskScore >= 75 ? "danger" : d.totalRiskScore >= 45 ? "warn" : "safe";
    $("xaiVerdictBanner").className = `big-verdict-banner ${tone}`;
    $("xaiVerdictBanner").innerHTML = `<span>${escapeHtml(d.summary)}</span><span>XAI Score: ${d.totalRiskScore}/100 · GPS: ${d.haversineSpeedKmh.toLocaleString("vi-VN")} km/h</span>`;

    $("xaiBarsContainer").innerHTML = (d.factors || [])
      .map((f) => {
        const pct = Math.min(100, Math.round((f.score / Math.max(1, f.maxWeight)) * 100));
        const barCls = f.triggered ? (pct >= 75 ? "danger" : "warn") : "safe";
        return `
          <div class="xai-bar-row">
            <div class="xai-bar-head">
              <strong>${escapeHtml(f.label)}</strong>
              <span class="mono">+${f.score} / ${f.maxWeight}đ</span>
            </div>
            <div class="xai-bar-track">
              <div class="xai-bar-fill ${barCls}" style="width:${pct}%"></div>
            </div>
            <div class="xai-bar-note">${escapeHtml(f.explanation)}</div>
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
    $("grdStatusBox").className = "audit-banner ok";
    $("grdStatusBox").textContent = `${d.message} (Mã phiên: ${guardianState.challengeId})`;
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
    $("grdStatusBox").className = `audit-banner ${isOk ? "ok" : "fail"}`;
    $("grdStatusBox").textContent = d.message;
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
    $("grdStatusBox").textContent = `${d.message} · Mã niêm phong: ${d.freezeCode} (SHA-256: ${String(env.meta?.auditHash || "").slice(0, 14)}…)`;
  }

  // ========================================================================
  // 3. CRYPTO / PIG-BUTCHERING & WEB3 DRAINER SCANNER
  // ========================================================================
  const CRYPTO_SAMPLES = {
    pig: "Chúc mừng tài khoản sàn USDT lãi suất 18% ngày đạt 45,000 USDT! Để giải băng tài khoản USDT và rút tiền, anh cần đóng thuế 20% (9,000 USDT) trong hôm nay.",
    seed: "Bộ phận hỗ trợ ví MetaMask/TrustWallet yêu cầu anh nhập 12 từ khóa Seed Phrase (cụm từ khôi phục) vào https://wallet-sync.example để tránh mất tài sản.",
    drainer:
      "Claim Airdrop 5,000 USDT -> Connect Wallet -> Sign tx: 0x095ea7b3 approve(0xEvilDrainer, MAX_UINT256 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) & setApprovalForAll(true)",
  };

  async function runCryptoScan(overrideText) {
    const textOrTx = (overrideText ?? $("cryptoInput").value).trim();
    if (!textOrTx) return;
    $("cryptoInput").value = textOrTx;

    const env = await postJson("/api/scam/analyze-crypto-scam", { textOrTx });
    if (!env.success || !env.data) return;
    const d = env.data;
    setBadge("cryptoBadge", env.meta);

    $("cryptoResult").classList.remove("hidden");
    const tone = d.riskScore >= 60 ? "danger" : d.riskScore >= 30 ? "warn" : "safe";
    $("cryptoVerdictBanner").className = `big-verdict-banner ${tone}`;
    $("cryptoVerdictBanner").innerHTML = `<span>${tone === "danger" ? "🚨 NGUY HIỂM WEB3 / LỪA ĐẢO CRYPTO!" : "✅ CHƯA PHÁT HIỆN RỦI RO CRYPTO"}</span><span>${d.scamType} (${d.riskScore}/100)</span>`;
    $("cryptoIndicators").innerHTML = (d.indicators || []).map((i) => `<li>${escapeHtml(i)}</li>`).join("");
    $("cryptoAdvice").textContent = d.urgentAdvice;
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
