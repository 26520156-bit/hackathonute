(() => {
  const $ = (id) => document.getElementById(id);

  const cryptoState = {
    selectedLeaf: 0,
    flipBit: false,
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
  // 1. RFC 6962 INTERACTIVE MERKLE EVIDENCE TREE (SVG)
  // ========================================================================
  async function loadMerkleTree(leafIndex = cryptoState.selectedLeaf, flipBit = cryptoState.flipBit) {
    cryptoState.selectedLeaf = leafIndex;
    cryptoState.flipBit = flipBit;

    const env = await postJson("/api/scam/crypto/merkle-proof", { leafIndex, flipBit });
    if (!env.success || !env.data) return;
    const d = env.data;
    renderBadge("rfcMerkleBadge", env);

    const svg = $("rfcMerkleSvg");
    if (!svg) return;

    const W = 760;
    const H = 310;
    const coords = {
      root: { x: 380, y: 42 },
      "node-01": { x: 200, y: 138 },
      "node-23": { x: 560, y: 138 },
      "leaf-0": { x: 105, y: 248 },
      "leaf-1": { x: 295, y: 248 },
      "leaf-2": { x: 465, y: 248 },
      "leaf-3": { x: 655, y: 248 },
    };

    const proofIds = new Set(d.auditProofPathIds || []);
    const tamperedIds = new Set(d.tamperedNodeIds || []);

    const edgePairs = [
      ["leaf-0", "node-01"],
      ["leaf-1", "node-01"],
      ["leaf-2", "node-23"],
      ["leaf-3", "node-23"],
      ["node-01", "root"],
      ["node-23", "root"],
    ];

    const edgesSvg = edgePairs
      .map(([a, b]) => {
        const p1 = coords[a];
        const p2 = coords[b];
        const isTampered = tamperedIds.has(a) && tamperedIds.has(b);
        const isProof = proofIds.has(a) && proofIds.has(b);
        const stroke = isTampered ? "#ef4444" : isProof ? "#facc15" : "rgba(148,163,184,0.32)";
        const width = isTampered ? 4 : isProof ? 3 : 1.8;
        return `<line x1="${p1.x}" y1="${p1.y}" x2="${p2.x}" y2="${p2.y}" stroke="${stroke}" stroke-width="${width}" />`;
      })
      .join("");

    const drawBox = (id, title, hash, clickableIdx) => {
      const p = coords[id];
      const isTampered = tamperedIds.has(id);
      const isProof = proofIds.has(id);
      const isSelected = clickableIdx === leafIndex;
      const stroke = isTampered ? "#ef4444" : isSelected ? "#facc15" : isProof ? "#fbbf24" : "#38bdf8";
      const fill = isTampered ? "rgba(220,38,38,0.28)" : isProof ? "rgba(250,204,21,0.16)" : "#0b1222";
      const bw = id === "root" ? 230 : id.startsWith("node") ? 190 : 162;
      const bh = 52;
      const cursor = typeof clickableIdx === "number" ? 'style="cursor:pointer"' : "";
      const attr = typeof clickableIdx === "number" ? `data-merkle-leaf="${clickableIdx}"` : "";

      return `
        <g class="merkle-svg-node" ${attr} ${cursor}>
          <rect x="${p.x - bw / 2}" y="${p.y - bh / 2}" width="${bw}" height="${bh}" rx="10"
                fill="${fill}" stroke="${stroke}" stroke-width="${isTampered || isSelected ? 3 : 1.8}" />
          <text x="${p.x}" y="${p.y - 5}" fill="${isTampered ? "#fecaca" : "#f8fafc"}" font-size="10.5" font-weight="700"
                font-family="Inter, sans-serif" text-anchor="middle">${escapeHtml(title)}</text>
          <text x="${p.x}" y="${p.y + 13}" fill="${isTampered ? "#fca5a5" : "#fde68a"}" font-size="9.5"
                font-family="JetBrains Mono, monospace" text-anchor="middle">${escapeHtml(String(hash || "").slice(0, 18))}…</text>
        </g>
      `;
    };

    const leaves = d.leaves || [];
    const internals = d.internalNodes || [];
    const nodesSvg = [
      drawBox("root", d.proofVerified ? "MERKLE ROOT (VERIFIED)" : "🚨 MERKLE ROOT MISMATCH!", d.rootHash, null),
      ...internals.map((n) => drawBox(n.nodeId, n.label, n.hash, null)),
      ...leaves.map((l, i) => drawBox(l.nodeId, l.id + (i === leafIndex ? " ★" : ""), l.hash, i)),
    ].join("");

    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.innerHTML = `${edgesSvg}${nodesSvg}`;

    svg.querySelectorAll("[data-merkle-leaf]").forEach((g) => {
      g.addEventListener("click", () => loadMerkleTree(Number(g.dataset.merkleLeaf), false));
    });

    const banner = $("rfcMerkleBanner");
    if (banner) {
      banner.className = `big-verdict-banner ${d.proofVerified ? "safe" : "danger mcp-critical-flash"}`;
      banner.innerHTML = `<span>${d.proofVerified ? "✅ RFC 6962 AUDIT INCLUSION PROOF HỢP LỆ" : "🚨 TAMPER DETECTED — NHÁNH BỊ SỬA PHÁ VỠ MERKLE ROOT!"}</span><span class="mono">${escapeHtml(d.verdict)}</span>`;
    }

    const stepsEl = $("rfcMerkleSteps");
    if (stepsEl) {
      stepsEl.innerHTML = (d.auditSteps || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("");
    }
  }

  // ========================================================================
  // 2. CROSS-BANK BLOOM FILTER PSI 256-BIT GRID (16x16)
  // ========================================================================
  async function runBloomPsi(overrideAccount) {
    const queryAccount = (overrideAccount ?? $("psiAccountInput")?.value ?? "990000000101").trim();
    if ($("psiAccountInput")) $("psiAccountInput").value = queryAccount;

    const env = await postJson("/api/scam/crypto/bloom-psi", { queryAccount });
    if (!env.success || !env.data) return;
    const d = env.data;
    renderBadge("psiBadge", env);

    const grid = $("bloomBitGrid");
    if (grid) {
      const qSet = new Set(d.queryPositions || []);
      const inter = d.intersectionBits || [];
      const union = d.unionBits || [];

      let cells = "";
      for (let i = 0; i < 256; i++) {
        const isQueryHit = qSet.has(i) && inter[i] === 1;
        const isQueryBit = qSet.has(i);
        const isInter = inter[i] === 1;
        const isSet = union[i] === 1;
        const cls = isQueryHit
          ? "bit-query-match"
          : isQueryBit
            ? "bit-query"
            : isInter
              ? "bit-inter"
              : isSet
                ? "bit-on"
                : "bit-off";
        cells += `<span class="bloom-cell ${cls}" title="Bit #${i} · ${isQueryHit ? "MATCHED ACROSS ALL BANKS" : isSet ? "SET (1)" : "0"}">${isQueryBit ? "★" : isSet ? "1" : "0"}</span>`;
      }
      grid.innerHTML = cells;
    }

    const banner = $("psiVerdictBanner");
    if (banner) {
      const bad = d.verdict === "BLOCK";
      banner.className = `big-verdict-banner ${bad ? "danger" : "safe"}`;
      banner.innerHTML = `<span>${escapeHtml(d.summary)}</span><span class="mono">0 Bytes PII Exposed</span>`;
    }

    if ($("psiMetaChips")) {
      $("psiMetaChips").innerHTML = [
        `<span class="pii-chip">Account (Masked): ${escapeHtml(d.queryAccountMasked)}</span>`,
        `<span class="pii-chip">k=${d.hashFunctionsK} Hash Positions: [${(d.queryPositions || []).join(", ")}]</span>`,
        `<span class="pii-chip">Matched Banks: ${(d.matchedBanks || []).join(", ") || "None"}</span>`,
      ].join("");
    }
  }

  // ========================================================================
  // 3. MONEY LAUNDERING FLOW GRAPH vs CORPORATE PAYROLL (0% FALSE POSITIVE)
  // ========================================================================
  async function runLedgerFlow(mode) {
    const env = await postJson("/api/scam/flow/analyze-ledger", { mode });
    if (!env.success || !env.data) return;
    const d = env.data;
    renderBadge("flowBadge", env);

    const svg = $("ledgerFlowSvg");
    if (svg) {
      const W = 760;
      const H = 320;
      const map = new Map();
      (d.nodes || []).forEach((n) => {
        map.set(n.id, {
          ...n,
          px: Math.round((n.x / 100) * (W - 140) + 70),
          py: Math.round((n.y / 100) * (H - 80) + 40),
        });
      });

      const edgesSvg = (d.edges || [])
        .map((e) => {
          const a = map.get(e.from);
          const b = map.get(e.to);
          if (!a || !b) return "";
          const stroke = e.suspicious ? "#ef4444" : "#10b981";
          const mx = (a.px + b.px) / 2;
          const my = (a.py + b.py) / 2 - 8;
          return `
            <line x1="${a.px}" y1="${a.py}" x2="${b.px}" y2="${b.py}"
                  stroke="${stroke}" stroke-width="${e.suspicious ? 3 : 2.2}"
                  stroke-dasharray="7 4" class="edge-flow" />
            <text x="${mx}" y="${my}" fill="${e.suspicious ? "#fecaca" : "#a7f3d0"}" font-size="9.5"
                  font-family="JetBrains Mono, monospace" text-anchor="middle">${escapeHtml(e.label)}</text>
          `;
        })
        .join("");

      const nodesSvg = Array.from(map.values())
        .map((n) => {
          const isBad = n.risk >= 70;
          const stroke = isBad ? "#ef4444" : "#10b981";
          return `
            <g>
              <circle cx="${n.px}" cy="${n.py}" r="22" fill="#0b1222" stroke="${stroke}" stroke-width="2.8" />
              <text x="${n.px}" y="${n.py + 4}" fill="${stroke}" font-size="9.5" font-weight="800"
                    font-family="JetBrains Mono, monospace" text-anchor="middle">${escapeHtml(String(n.role).slice(0, 6))}</text>
              <rect x="${n.px - 74}" y="${n.py + 26}" width="148" height="19" rx="5" fill="rgba(5,9,20,0.9)" stroke="rgba(148,163,184,0.28)" />
              <text x="${n.px}" y="${n.py + 39}" fill="#f8fafc" font-size="9.5" font-weight="600"
                    font-family="JetBrains Mono, monospace" text-anchor="middle">${escapeHtml(n.label.slice(0, 22))}</text>
            </g>
          `;
        })
        .join("");

      svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
      svg.innerHTML = `${edgesSvg}${nodesSvg}`;
    }

    const banner = $("flowVerdictBanner");
    if (banner) {
      const bad = d.verdict === "BLOCK";
      banner.className = `big-verdict-banner ${bad ? "danger" : "safe"}`;
      banner.innerHTML = `<span>${escapeHtml(d.summary)}</span><span class="mono">${d.verdict} · Risk ${d.riskScore}/100</span>`;
    }

    const patList = $("flowPatternsList");
    if (patList) {
      patList.innerHTML = (d.patternsDetected || []).length
        ? d.patternsDetected.map((p) => `<li>${escapeHtml(p)}</li>`).join("")
        : "<li>0 mẫu hình rửa tiền — Xác nhận 0% False Positive trên giao dịch chi lương doanh nghiệp hợp lệ!</li>";
    }
  }

  function initCryptoVisualLab() {
    $("btnMerkleSelect0")?.addEventListener("click", () => loadMerkleTree(0, false));
    $("btnMerkleSelect1")?.addEventListener("click", () => loadMerkleTree(1, false));
    $("btnMerkleSelect2")?.addEventListener("click", () => loadMerkleTree(2, false));
    $("btnMerkleSelect3")?.addEventListener("click", () => loadMerkleTree(3, false));
    $("btnMerkleFlipBit")?.addEventListener("click", () => loadMerkleTree(cryptoState.selectedLeaf, true));

    $("formBloomPsi")?.addEventListener("submit", (e) => {
      e.preventDefault();
      runBloomPsi();
    });
    $("btnPsiSampleMule")?.addEventListener("click", () => runBloomPsi("990000000101"));
    $("btnPsiSampleClean")?.addEventListener("click", () => runBloomPsi("990000009999"));

    $("btnFlowMule")?.addEventListener("click", () => runLedgerFlow("MULE_LAUNDERING"));
    $("btnFlowPayroll")?.addEventListener("click", () => runLedgerFlow("CORPORATE_PAYROLL"));

    // Initial render
    loadMerkleTree(0, false);
    runBloomPsi("990000000101");
    runLedgerFlow("MULE_LAUNDERING");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initCryptoVisualLab);
  } else {
    initCryptoVisualLab();
  }
})();
