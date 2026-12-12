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

  const ui = window.ui;
  const { postJson } = ui;

  function renderBadge(id, env) {
    window.renderSourceBadge(id, env, ":4002");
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
        const stroke = isTampered ? "var(--danger)" : isProof ? "var(--accent)" : "var(--line-strong)";
        return `<line x1="${p1.x}" y1="${p1.y}" x2="${p2.x}" y2="${p2.y}" stroke="${stroke}" stroke-width="${isTampered || isProof ? 2 : 1.5}" />`;
      })
      .join("");

    const drawBox = (id, title, hash, clickableIdx) => {
      const p = coords[id];
      const isTampered = tamperedIds.has(id);
      const isProof = proofIds.has(id);
      const isSelected = clickableIdx === leafIndex;
      const stroke = isTampered ? "var(--danger)" : isProof || isSelected ? "var(--accent)" : "var(--line-strong)";
      const fill = isTampered ? "var(--danger-soft)" : isProof || isSelected ? "var(--accent-soft)" : "var(--surface)";
      const bw = id === "root" ? 230 : id.startsWith("node") ? 190 : 162;
      const bh = 52;
      const cursor = typeof clickableIdx === "number" ? 'style="cursor:pointer"' : "";
      const attr = typeof clickableIdx === "number" ? `data-merkle-leaf="${clickableIdx}"` : "";

      return `
        <g class="merkle-svg-node" ${attr} ${cursor}>
          <rect x="${p.x - bw / 2}" y="${p.y - bh / 2}" width="${bw}" height="${bh}" rx="10"
                fill="${fill}" stroke="${stroke}" stroke-width="${isSelected ? 2 : 1}" />
          <text x="${p.x}" y="${p.y - 4}" fill="var(--ink)" font-size="13" font-weight="500" text-anchor="middle">${escapeHtml(title)}</text>
          <text x="${p.x}" y="${p.y + 14}" fill="${isTampered ? "var(--danger-ink)" : "var(--ink-3)"}" font-size="11"
                font-family="var(--mono)" text-anchor="middle">${escapeHtml(String(hash || "").slice(0, 16))}</text>
        </g>
      `;
    };

    const leaves = d.leaves || [];
    const internals = d.internalNodes || [];
    const nodesSvg = [
      drawBox("root", d.proofVerified ? "Mã gốc, khớp" : "Mã gốc, không khớp", d.rootHash, null),
      ...internals.map((n, i) => drawBox(n.nodeId, `Nhánh ${i + 1}`, n.hash, null)),
      ...leaves.map((l, i) => drawBox(l.nodeId, `Hồ sơ ${i + 1}`, l.hash, i)),
    ].join("");

    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.innerHTML = `${edgesSvg}${nodesSvg}`;

    svg.querySelectorAll("[data-merkle-leaf]").forEach((g) => {
      g.addEventListener("click", () => loadMerkleTree(Number(g.dataset.merkleLeaf), false));
    });

    ui.verdict(
      "rfcMerkleBanner",
      d.proofVerified ? "safe" : "danger",
      d.proofVerified
        ? `Hồ sơ ${leafIndex + 1} đúng là nằm trong lô đã niêm phong. Không cần mở hồ sơ của người khác để biết điều đó.`
        : "Chỉ 1 bit bị đổi mà mã gốc đã khác hẳn. Hồ sơ này không còn là bản đã niêm phong.",
      "",
      d.proofVerified ? "Còn nguyên" : "Đã bị sửa",
    );
    ui.list("rfcMerkleSteps", (d.auditSteps || []).map((step) => step.replace(/^Bước \d+:\s*/, "")));
  }

  // ========================================================================
  // 2. CROSS-BANK BLOOM FILTER PSI 256-BIT GRID (16x16)
  // ========================================================================
  async function runBloomPsi(overrideAccount) {
    const rawVal = overrideAccount ?? $("psiAccountInput")?.value ?? "";
    const queryAccount = String(rawVal).trim();
    if ($("psiAccountInput")) $("psiAccountInput").value = queryAccount;
    if (!queryAccount) {
      ui.verdict(
        "psiVerdictBanner",
        "warn",
        "Vui lòng nhập số tài khoản ngân hàng cần đối chiếu liên ngân hàng.",
        "",
        "Chưa nhập tài khoản",
      );
      if ($("psiMetaChips")) $("psiMetaChips").innerHTML = "";
      return;
    }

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
        const cls = [isSet ? "on" : "", isInter ? "shared" : "", isQueryBit ? "asked" : ""].join(" ");
        cells += `<span class="bloom-cell ${cls}" title="Ô ${i}${isQueryHit ? ", cả ba ngân hàng đều đánh dấu" : ""}"></span>`;
      }
      grid.innerHTML = cells;
    }

    const bad = d.verdict === "BLOCK";
    ui.verdict(
      "psiVerdictBanner",
      bad ? "danger" : "safe",
      bad
        ? `${d.matchedBanks.length} ngân hàng cùng cảnh báo tài khoản này.`
        : "Không ngân hàng nào cảnh báo. Điều đó chưa có nghĩa là an toàn.",
      "",
      bad ? "" : "Chưa có cảnh báo",
    );

    if ($("psiMetaChips")) {
      $("psiMetaChips").innerHTML = [
        `<span class="pii-chip">Số đã che ${escapeHtml(d.queryAccountMasked)}</span>`,
        ...(d.matchedBanks || []).map((bank) => `<span class="pii-chip">${escapeHtml(bank)} (mô phỏng)</span>`),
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
          const stroke = e.suspicious ? "var(--danger)" : "var(--line-strong)";
          const dx = b.px - a.px;
          const dy = b.py - a.py;
          const len = Math.hypot(dx, dy) || 1;
          let mx = (a.px + b.px) / 2 + (-dy / len) * 12;
          let my = (a.py + b.py) / 2 + (dx / len) * 12 - 6;
          for (const n of map.values()) {
            if (Math.abs(mx - n.px) < 68 && my > n.py - 24 && my < n.py + 44) {
              my = my <= n.py + 8 ? n.py - 28 : n.py + 50;
            }
          }
          mx = Math.max(54, Math.min(W - 54, mx));
          my = Math.max(16, Math.min(H - 10, my));
          return `
            <line x1="${a.px}" y1="${a.py}" x2="${b.px}" y2="${b.py}"
                  stroke="${stroke}" stroke-width="1.5" />
            <text class="edge-label" x="${mx}" y="${my}" fill="var(--ink-3)" font-size="11" text-anchor="middle">${escapeHtml(e.label)}</text>
          `;
        })
        .join("");

      const nodesSvg = Array.from(map.values())
        .map((n) => {
          const isBad = n.risk >= 70;
          const tone = isBad ? "var(--danger-ink)" : "var(--ink-2)";
          const ROLE = { VICTIM: "Gửi", HUB: "Gom", MULE: "Trung gian", CRYPTO: "Ví", COMPANY: "Công ty", EMPLOYEE: "Nhận lương" };
          const role = ROLE[n.role] ?? (String(n.role).length > 10 ? `${String(n.role).slice(0, 9)}…` : n.role);
          return `
            <g>
              <rect x="${n.px - 44}" y="${n.py - 16}" width="88" height="32" rx="8" fill="var(--surface)" stroke="${tone}" stroke-width="1.5" />
              <text x="${n.px}" y="${n.py + 4}" fill="${tone}" font-size="12" font-weight="500" text-anchor="middle">${escapeHtml(role)}</text>
              <text x="${n.px}" y="${n.py + 33}" fill="var(--ink)" font-size="11.5" text-anchor="middle">${escapeHtml(n.label)}</text>
            </g>
          `;
        })
        .join("");

      svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
      svg.innerHTML = `${edgesSvg}${nodesSvg}`;
    }

    const bad = d.verdict === "BLOCK";
    ui.verdict(
      "flowVerdictBanner",
      bad ? "danger" : "safe",
      bad ? "Tiền gom về một nơi, đẩy đi ngay rồi đi vòng quay lại. Đây là cách rửa tiền quen thuộc." : "Một công ty trả lương cho nhiều người. Không ai chuyển tiền đi tiếp.",
      `Điểm rủi ro ${d.riskScore}/100`,
      bad ? "Giống rửa tiền" : "Bình thường",
    );
    const PATTERN = { FAN_IN_HUB: "Gom về một nơi", RAPID_PASS_THROUGH: "Vào là ra ngay", CIRCULAR_WASH: "Đi vòng quay lại", SMURFING_SPLIT: "Chia nhỏ lệnh" };
    ui.list(
      "flowPatternsList",
      (d.patternsDetected || []).map((p) => p.replace(/^([A-Z_]+):/, (m, key) => `${PATTERN[key] ?? key}:`)),
      "Không có hình dạng nào đáng ngờ.",
    );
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

    ui.onFirstOpen("merkle", () => loadMerkleTree(0, false));
    ui.onFirstOpen("bloom", () => runBloomPsi("990000009999"));
    ui.onFirstOpen("flow", () => runLedgerFlow("CORPORATE_PAYROLL"));
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initCryptoVisualLab);
  } else {
    initCryptoVisualLab();
  }
})();
