(() => {
  const $ = (id) => document.getElementById(id);

  const dojoState = {
    questions: [],
    currentIdx: 0,
    answers: {},
    lastStix: null,
  };

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    return res.json();
  }

  function renderBadge(id, env) {
    if (typeof window.renderSourceBadge === "function") {
      window.renderSourceBadge(id, env, ":4002");
    }
  }

  // ========================================================================
  // 1. BINARY JPEG DQT 8x8 THERMAL MATRIX + STIX 2.1 DOWNLOAD
  // ========================================================================
  function dqtHeatStyle(val, refVal) {
    const diff = Math.abs(val - refVal);
    if (diff === 0) return "background:rgba(16,185,129,0.18);color:#a7f3d0;border-color:rgba(16,185,129,0.4)";
    if (diff <= 3) return "background:rgba(245,158,11,0.24);color:#fde68a;border-color:rgba(245,158,11,0.55)";
    return "background:rgba(239,68,68,0.34);color:#fee2e2;border-color:#ef4444";
  }

  async function runBinaryDqt(preset) {
    const env = await postJson("/api/scam/omega/binary-forensics", { preset });
    if (!env.success || !env.data) return;
    const d = env.data;
    renderBadge("dqtBadge", env);

    const grid = $("dqtMatrixGrid");
    const mat = d.dqtMatrix || [];
    const ref = d.referencePhoneDqt || mat;
    if (grid) {
      let html = "";
      for (let r = 0; r < mat.length; r++) {
        for (let c = 0; c < mat[r].length; c++) {
          const v = mat[r][c];
          const rv = ref[r]?.[c] ?? v;
          html += `<span class="dqt-cell mono" style="${dqtHeatStyle(v, rv)}" title="DQT[${r},${c}]=${v} (Chuẩn điện thoại=${rv})">${v}</span>`;
        }
      }
      grid.innerHTML = html;
    }

    const banner = $("dqtVerdictBanner");
    if (banner) {
      const bad = d.verdict !== "AUTHENTIC_LIKELY";
      banner.className = `big-verdict-banner ${bad ? "danger" : "safe"}`;
      banner.innerHTML = `<span>${escapeHtml(d.dqtSignature)}</span><span class="mono">${d.verdict} (${d.riskScore}/100)</span>`;
    }
    if ($("dqtExifStatus")) $("dqtExifStatus").textContent = d.exifStatus;
    if ($("dqtCopyMoveCount")) $("dqtCopyMoveCount").textContent = `${d.copyMoveClonedBlocks} cặp khối`;
    if ($("dqtSignalsList")) {
      $("dqtSignalsList").innerHTML = (d.signals || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("");
    }
  }

  async function downloadStixBundle() {
    const env = await postJson("/api/scam/omega/stix-bundle", {
      indicatorValue: "vneid-capnhat.example",
      campaignName: "Vietnam Anti-Scam 2026 — Fake VNeID & Forged DQT Bill Campaign",
    });
    if (!env.success || !env.data) return;
    dojoState.lastStix = env.data;
    const content = JSON.stringify(env.data.stixBundle, null, 2);
    const blob = new Blob([content], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `stix-2.1-vietnam-antiscam-${Date.now().toString(36)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);

    if ($("stixDownloadStatus")) {
      $("stixDownloadStatus").textContent = `✓ Đã xuất OASIS STIX 2.1 (${env.data.objectCount} objects · SHA-256: ${String(env.data.bundleSha256).slice(0, 14)}…)`;
    }
  }

  // ========================================================================
  // 2. 10-LAYER TEENCODE & ANTI-OBFUSCATION NLP DECODER
  // ========================================================================
  async function runOmegaNlp(overrideText) {
    const text = (overrideText ?? $("omegaNlpInput")?.value ?? "").trim();
    if (!text) return;
    if ($("omegaNlpInput")) $("omegaNlpInput").value = text;

    const env = await postJson("/api/scam/omega/nlp-classify", { text });
    if (!env.success || !env.data) return;
    const d = env.data;
    renderBadge("omegaNlpBadge", env);

    $("omegaNlpResult")?.classList.remove("hidden");
    const bad = d.verdict === "BLOCK";
    $("omegaNlpBanner").className = `big-verdict-banner ${bad ? "danger" : d.verdict === "WARN" ? "warn" : "safe"}`;
    $("omegaNlpBanner").innerHTML = `<span>Giải mã: "${escapeHtml(d.decodedText)}"</span><span class="mono">${d.verdict} (${d.riskScore}/100)</span>`;

    $("omegaNlpLayers").innerHTML = (d.layers || [])
      .map(
        (l) => `
          <div class="nlp-step-row ${l.changed ? "changed" : ""}">
            <span class="mono step-num">L${l.step}</span>
            <strong>${escapeHtml(l.name)}</strong>
            <code class="mono">${escapeHtml(l.output)}</code>
          </div>
        `,
      )
      .join("");
  }

  // ========================================================================
  // 3. ANTI-SCAM DOJO (10 PRACTICAL 2026 VN SCENARIOS + SHA-256 CERT)
  // ========================================================================
  async function loadDojo() {
    try {
      const res = await fetch("/api/scam/omega/dojo/questions");
      const env = await res.json();
      if (!env.success || !env.data) return;
      dojoState.questions = env.data.questions || [];
      dojoState.currentIdx = 0;
      dojoState.answers = {};
      renderDojoQuestion();
    } catch {
      // ignore
    }
  }

  function renderDojoQuestion() {
    const q = dojoState.questions[dojoState.currentIdx];
    const progressEl = $("dojoProgressText");
    if (!q) return;

    if (progressEl) {
      progressEl.textContent = `Tình huống ${dojoState.currentIdx + 1} / ${dojoState.questions.length} · Kênh: ${q.channel}`;
    }
    if ($("dojoQuestionTitle")) $("dojoQuestionTitle").textContent = q.title;
    if ($("dojoQuestionPrompt")) $("dojoQuestionPrompt").textContent = q.prompt;
    if ($("dojoFeedbackBox")) $("dojoFeedbackBox").classList.add("hidden");
    $("dojoCertCard")?.classList.add("hidden");
    $("dojoQuestionCard")?.classList.remove("hidden");
  }

  async function answerDojo(choice) {
    const q = dojoState.questions[dojoState.currentIdx];
    if (!q) return;
    dojoState.answers[q.id] = choice;
    const isCorrect = choice === q.correctAnswer;

    const fb = $("dojoFeedbackBox");
    if (fb) {
      fb.classList.remove("hidden");
      fb.className = `audit-banner ${isCorrect ? "ok" : "fail"}`;
      fb.textContent = `${isCorrect ? "✅ CHÍNH XÁC!" : "❌ CHƯA ĐÚNG!"} ${q.explanation}`;
    }

    if (dojoState.currentIdx + 1 < dojoState.questions.length) {
      setTimeout(() => {
        dojoState.currentIdx += 1;
        renderDojoQuestion();
      }, 950);
    } else {
      setTimeout(() => finishDojo(), 850);
    }
  }

  async function finishDojo() {
    const playerName = $("dojoPlayerName")?.value.trim() || "Ban Giám Khảo Hackathon 2026";
    const env = await postJson("/api/scam/omega/dojo/submit", {
      playerName,
      answers: dojoState.answers,
    });
    if (!env.success || !env.data) return;
    const d = env.data;

    $("dojoQuestionCard")?.classList.add("hidden");
    $("dojoCertCard")?.classList.remove("hidden");
    if ($("dojoScoreNum")) $("dojoScoreNum").textContent = `${d.immunityScore}/100`;
    if ($("dojoRankText")) $("dojoRankText").textContent = `${d.rank} (${d.correctCount}/${d.totalQuestions} câu đúng)`;
    if ($("dojoCertPlayer")) $("dojoCertPlayer").textContent = d.playerName;
    if ($("dojoCertId")) $("dojoCertId").textContent = d.certId;
    if ($("dojoCertHash")) $("dojoCertHash").textContent = d.certificateSha256;
  }

  function initOmegaCitizen() {
    $("btnDqtPhone")?.addEventListener("click", () => runBinaryDqt("IPHONE_ORIGINAL"));
    $("btnDqtPhotoshop")?.addEventListener("click", () => runBinaryDqt("PHOTOSHOP_ZALO_NO_EXIF"));
    $("btnDqtCanva")?.addEventListener("click", () => runBinaryDqt("CANVA_COPY_MOVE"));
    $("btnDownloadStix")?.addEventListener("click", downloadStixBundle);

    $("formOmegaNlp")?.addEventListener("submit", (e) => {
      e.preventDefault();
      runOmegaNlp();
    });
    $("btnOmegaNlpDemo")?.addEventListener("click", () =>
      runOmegaNlp("c.0.n.g 4.n b4o ck g4p ko thi b4t, tai v n e i d . a p k & doc m4 0tp"),
    );

    $("btnDojoSafe")?.addEventListener("click", () => answerDojo("SAFE"));
    $("btnDojoScam")?.addEventListener("click", () => answerDojo("SCAM"));
    $("btnDojoQuickComplete")?.addEventListener("click", () => {
      dojoState.questions.forEach((q) => {
        dojoState.answers[q.id] = q.correctAnswer;
      });
      finishDojo();
    });
    $("btnDojoRestart")?.addEventListener("click", loadDojo);

    runBinaryDqt("PHOTOSHOP_ZALO_NO_EXIF");
    loadDojo();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initOmegaCitizen);
  } else {
    initOmegaCitizen();
  }
})();
