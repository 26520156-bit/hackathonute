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

  const ui = window.ui;
  const { postJson } = ui;

  function renderBadge(id, env) {
    window.renderSourceBadge(id, env, ":4002");
  }

  // ========================================================================
  // 1. BINARY JPEG DQT 8x8 THERMAL MATRIX + STIX 2.1 DOWNLOAD
  // ========================================================================
  function dqtHeatClass(val, refVal) {
    const diff = Math.abs(val - refVal);
    return diff === 0 ? "" : diff <= 3 ? "near" : "far";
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
          html += `<span class="dqt-cell ${dqtHeatClass(v, rv)}" title="Ô ${r + 1},${c + 1}: ${v}, ảnh điện thoại: ${rv}">${v}</span>`;
        }
      }
      grid.innerHTML = html;
    }

    const bad = d.verdict !== "AUTHENTIC_LIKELY";
    ui.verdict(
      "dqtVerdictBanner",
      bad ? "danger" : "safe",
      bad ? "Bảng nén không phải của điện thoại. Ảnh đã đi qua phần mềm chỉnh sửa." : "Bảng nén đúng của ảnh chụp bằng điện thoại.",
      `${d.dqtSignature}. Điểm nghi ngờ ${d.riskScore}/100`,
    );
    if ($("dqtExifStatus")) $("dqtExifStatus").textContent = d.exifStatus;
    if ($("dqtCopyMoveCount")) $("dqtCopyMoveCount").textContent = d.copyMoveClonedBlocks ? `${d.copyMoveClonedBlocks} cặp` : "Không có";
    ui.list("dqtSignalsList", d.signals);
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
      $("stixDownloadStatus").textContent = `Đã tải, gồm ${env.data.objectCount} đối tượng.`;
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
    ui.verdict(
      "omegaNlpBanner",
      bad ? "danger" : d.verdict === "WARN" ? "warn" : "safe",
      `Câu thật là: "${d.decodedText}"`,
      `Điểm rủi ro ${d.riskScore}/100`,
    );

    $("omegaNlpLayers").innerHTML = (d.layers || [])
      .map(
        (l) => `
          <div class="step ${l.changed ? "" : "same"}">
            <strong>${escapeHtml(l.name.replace(/^Tầng \d+ · /, ""))}</strong>
            <p class="mono">${l.changed ? escapeHtml(l.output) : "Không đổi"}</p>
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
      progressEl.textContent = `Tình huống ${dojoState.currentIdx + 1} trong ${dojoState.questions.length}, qua ${q.channel}`;
    }
    if ($("dojoQuestionTitle")) $("dojoQuestionTitle").textContent = q.title;
    if ($("dojoQuestionPrompt")) $("dojoQuestionPrompt").textContent = q.prompt;
    if ($("dojoFeedbackBox")) $("dojoFeedbackBox").classList.add("hidden");
    $("dojoCertCard")?.classList.add("hidden");
    $("dojoQuestionCard")?.classList.remove("hidden");
  }

  function waitForNext(label, next) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-primary";
    btn.textContent = label;
    btn.style.marginTop = "20px";
    $("dojoFeedbackBox").after(btn);
    btn.focus({ preventScroll: true });
    btn.addEventListener("click", () => {
      btn.remove();
      setAnswering(true);
      next();
    });
  }

  function setAnswering(on) {
    $("btnDojoSafe").disabled = !on;
    $("btnDojoScam").disabled = !on;
  }

  async function answerDojo(choice) {
    const q = dojoState.questions[dojoState.currentIdx];
    if (!q) return;
    setAnswering(false);
    dojoState.answers[q.id] = choice;
    const isCorrect = choice === q.correctAnswer;

    const fb = $("dojoFeedbackBox");
    if (fb) {
      fb.classList.remove("hidden");
      fb.className = `audit-banner ${isCorrect ? "done" : "fail"}`;
      fb.textContent = `${isCorrect ? "Đúng rồi." : "Chưa đúng."} ${ui.clean(q.explanation)}`;
    }

    if (dojoState.currentIdx + 1 < dojoState.questions.length) {
      waitForNext("Câu tiếp theo", () => {
        dojoState.currentIdx += 1;
        renderDojoQuestion();
      });
    } else {
      waitForNext("Xem kết quả", finishDojo);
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
    if ($("dojoRankText")) $("dojoRankText").textContent = `Đúng ${d.correctCount} trong ${d.totalQuestions} câu`;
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
      $("dojoFeedbackBox").nextElementSibling?.remove();
      setAnswering(true);
      dojoState.questions.forEach((q) => {
        dojoState.answers[q.id] = q.correctAnswer;
      });
      finishDojo();
    });
    $("btnDojoRestart")?.addEventListener("click", loadDojo);

    ui.onFirstOpen("dqt", () => runBinaryDqt("IPHONE_ORIGINAL"));
    ui.onFirstOpen("dojo", loadDojo);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initOmegaCitizen);
  } else {
    initOmegaCitizen();
  }
})();
