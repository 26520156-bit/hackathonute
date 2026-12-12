(() => {
  const $ = (id) => document.getElementById(id);

  const ui = window.ui;
  const NODE_NAME = {
    APK: ["APK", "Ứng dụng"],
    DOMAIN: ["Web", "Trang web"],
    PHONE: ["SĐT", "Số điện thoại"],
    BANK_ACCOUNT: ["STK", "Tài khoản ngân hàng"],
    SOCIAL: ["MXH", "Mạng xã hội"],
    CRYPTO: ["Ví", "Ví tiền số"],
    VICTIM: ["Nạn nhân", "Nạn nhân"],
  };

  const graphState = {
    campaigns: [],
    currentCampaign: null,
    selectedNodeId: null,
    activeHopLimit: 3,
    animTimer: null,
  };

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatVnd(n) {
    if (!n) return "Chưa rõ";
    if (n >= 1e9) return `${(n / 1e9).toLocaleString("vi-VN", { maximumFractionDigits: 2 })} tỷ đồng`;
    if (n >= 1e6) return `${(n / 1e6).toLocaleString("vi-VN", { maximumFractionDigits: 1 })} triệu đồng`;
    return `${n.toLocaleString("vi-VN")} đồng`;
  }

  async function loadCampaigns() {
    try {
      const res = await fetch("/api/scam/graph/campaigns");
      const envelope = await res.json();
      if (!envelope.success || !envelope.data) return;

      graphState.campaigns = envelope.data.campaigns || [];
      renderCampaignButtons();
      if (graphState.campaigns.length > 0 && !graphState.currentCampaign) {
        await selectCampaign(graphState.campaigns[0].id);
      }
    } catch {
      // ignore
    }
  }

  function renderCampaignButtons() {
    const bar = $("graphCampaignBar");
    if (!bar) return;
    bar.innerHTML = graphState.campaigns
      .map(
        (c) => `
          <button type="button" class="graph-camp-btn ${graphState.currentCampaign?.id === c.id ? "active" : ""}" data-camp-id="${escapeHtml(c.id)}">
            ${escapeHtml(c.name)}
          </button>
        `,
      )
      .join("");

    bar.querySelectorAll(".graph-camp-btn").forEach((btn) => {
      btn.addEventListener("click", () => selectCampaign(btn.dataset.campId));
    });
  }

  async function selectCampaign(campaignId) {
    try {
      const envelope = await ui.postJson("/api/scam/graph/investigate", { campaignId, maxHops: 3 });
      if (!envelope.success || !envelope.data?.campaign) return;

      graphState.currentCampaign = envelope.data.campaign;
      graphState.selectedNodeId = graphState.currentCampaign.nodes[0]?.id ?? null;

      const banner = $("graphQuarantineBanner");
      if (banner) {
        const isCampQuarantined = graphState.currentCampaign.nodes.some((n) => n.quarantined);
        if (!isCampQuarantined) {
          banner.classList.add("hidden");
          banner.textContent = "";
        }
      }

      window.renderSourceBadge("graphEngineBadge", envelope, ":4002");

      $("graphSummaryText").textContent = ui.clean(envelope.data.propagationSummary);
      renderCampaignButtons();
      playHopPropagation();
    } catch {
      // ignore
    }
  }

  function playHopPropagation() {
    if (graphState.animTimer) clearInterval(graphState.animTimer);
    graphState.activeHopLimit = 0;
    renderSvgGraph();
    renderNodeInspector();

    graphState.animTimer = setInterval(() => {
      graphState.activeHopLimit += 1;
      renderSvgGraph();
      if (graphState.activeHopLimit >= 3) {
        clearInterval(graphState.animTimer);
        graphState.animTimer = null;
      }
    }, 520);
  }

  const RELATION_NAME = {
    HOSTS_MALWARE: "chứa mã độc", SENDS_LINK_VIA_ZALO: "gửi link qua Zalo", OTP_DRAIN_TO: "rút bằng OTP", P2P_CASHOUT_3HOP: "đổi sang tiền số",
    CASHOUT_4MIN: "rút sau 4 phút", COERCES_TRANSFER_TO: "ép chuyển tiền", COORDINATES_CALL: "điều phối cuộc gọi", DEPOSIT_TARGET: "nơi nạp tiền",
    DIRECTS_DEPOSIT: "chỉ chỗ nạp tiền", FUNNELS_VICTIMS: "gom nạn nhân", HOP2_AGGREGATE: "gom tiền", HOP3_USDT_EXIT: "thoát sang USDT",
    INITIATES_DEEPFAKE_CALL: "gọi video giả mặt", LAUNDERS_TO: "rửa tiền qua", PROVIDES_TOOL: "cấp công cụ", REQUESTS_REFUND_TO: "đòi hoàn tiền về",
    SENDS_FORGED_RECEIPT: "gửi biên lai giả", STEALS_SESSION: "chiếm phiên đăng nhập",
  };

  function renderSvgGraph() {
    const svg = $("muleGraphSvg");
    const camp = graphState.currentCampaign;
    if (!svg || !camp) return;

    const W = 760;
    const H = 430;
    const nodeMap = new Map();
    camp.nodes.forEach((n) => {
      nodeMap.set(n.id, {
        ...n,
        px: Math.round((n.x / 100) * (W - 140) + 70),
        py: Math.round((n.y / 100) * (H - 100) + 50),
      });
    });

    const activeHop = graphState.activeHopLimit;
    const isQuarantined = camp.nodes.some((n) => n.quarantined);

    let edgesSvg = "";
    for (const edge of camp.edges) {
      const a = nodeMap.get(edge.from);
      const b = nodeMap.get(edge.to);
      if (!a || !b) continue;
      const edgeHop = Math.max(a.hop, b.hop);
      const visible = edgeHop <= activeHop;
      const isSelected = a.id === graphState.selectedNodeId || b.id === graphState.selectedNodeId;
      const stroke = isSelected && !isQuarantined ? "var(--accent)" : "var(--line-strong)";

      // Chỉ ghi nhãn cho các đường của nút đang chọn, đẩy lệch vuông góc & né vùng chữ của nút để tránh đè nhãn.
      const [near, far] = b.id === graphState.selectedNodeId ? [b, a] : [a, b];
      const dx = far.px - near.px;
      const dy = far.py - near.py;
      const len = Math.hypot(dx, dy) || 1;
      const nx = -dy / len;
      const ny = dx / len;
      let mx = near.px + dx * 0.52 + nx * 14;
      let my = near.py + dy * 0.52 + ny * 14;
      for (const n of nodeMap.values()) {
        if (Math.abs(mx - n.px) < 76 && my > n.py - 32 && my < n.py + 56) {
          my = my <= n.py + 12 ? n.py - 36 : n.py + 62;
        }
      }
      mx = Math.max(58, Math.min(W - 58, mx));
      my = Math.max(18, Math.min(H - 12, my));
      const label = RELATION_NAME[edge.relation] ?? edge.relation;

      edgesSvg += `
        <line x1="${a.px}" y1="${a.py}" x2="${b.px}" y2="${b.py}"
              stroke="${stroke}" stroke-width="${isSelected ? 2 : 1.5}" opacity="${visible ? 1 : 0.3}" />
        ${isSelected && visible ? `<text class="edge-label" x="${mx}" y="${my}" fill="var(--ink-2)" font-size="12" text-anchor="middle">${escapeHtml(label)}</text>` : ""}
      `;
    }

    let nodesSvg = "";
    for (const n of nodeMap.values()) {
      const active = n.hop <= activeHop;
      const selected = n.id === graphState.selectedNodeId;
      // Màu nói lên mức rủi ro; loại nút đã có chữ.
      const tone = n.quarantined ? "var(--safe-ink)" : n.riskScore >= 70 ? "var(--danger-ink)" : "var(--ink-2)";

      nodesSvg += `
        <g class="graph-node-group ${active ? "hop-lit" : "hop-dim"}" data-node-id="${escapeHtml(n.id)}" tabindex="0" role="button" aria-label="${escapeHtml(n.label)}" style="cursor:pointer">
          <circle cx="${n.px}" cy="${n.py}" r="26" fill="var(--surface)" stroke="${selected ? "var(--accent)" : tone}" stroke-width="${selected ? 3 : 1.5}" />
          <text x="${n.px}" y="${n.py + 4}" fill="${tone}" font-size="${n.type === "VICTIM" ? 9.5 : 12}" font-weight="600" text-anchor="middle">${n.quarantined ? "Khóa" : (NODE_NAME[n.type]?.[0] ?? "?")}</text>
          <text x="${n.px}" y="${n.py + 44}" fill="var(--ink)" font-size="12" text-anchor="middle">${escapeHtml(n.label.length > 22 ? `${n.label.slice(0, 21)}…` : n.label)}</text>
        </g>
      `;
    }

    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.innerHTML = edgesSvg + nodesSvg;

    svg.querySelectorAll(".graph-node-group").forEach((g) => {
      const select = () => {
        graphState.selectedNodeId = g.dataset.nodeId;
        renderSvgGraph();
        renderNodeInspector();
      };
      g.addEventListener("click", select);
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter") select();
      });
    });

    const hopStatus = $("graphHopBadge");
    if (hopStatus) {
      hopStatus.textContent = isQuarantined
        ? "Cả nhóm đã bị cô lập."
        : `Đang xem tới bước ${activeHop} trong 3. Bấm vào một nút để xem chi tiết.`;
    }
  }

  function renderNodeInspector() {
    const camp = graphState.currentCampaign;
    if (!camp) return;
    const node = camp.nodes.find((n) => n.id === graphState.selectedNodeId) || camp.nodes[0];
    if (!node) return;

    $("gnLabel").textContent = node.label;
    $("gnType").textContent = `${NODE_NAME[node.type]?.[1] ?? node.type}, bước ${node.hop}`;
    $("gnRisk").textContent = `${node.riskScore}/100`;
    $("gnProvider").textContent = node.bankOrProvider || "Không rõ";
    $("gnReports").textContent = String(node.reports ?? 0);
    $("gnVolume").textContent = formatVnd(node.totalVolumeVnd || camp.estimatedLossVnd);
    $("gnNotes").textContent = ui.clean(node.notes);
    $("gnCampaignDesc").textContent = ui.clean(camp.summary);

    const btnQ = $("btnQuarantineCluster");
    if (btnQ) {
      const isQ = Boolean(node.quarantined);
      btnQ.textContent = isQ ? "Đã cô lập" : "Cô lập cả nhóm";
      btnQ.disabled = isQ;
    }
  }

  async function quarantineCurrentCluster() {
    const camp = graphState.currentCampaign;
    if (!camp) return;
    const envelope = await ui.postJson("/api/scam/graph/quarantine", { campaignId: camp.id });
    if (!envelope.success || !envelope.data) return;

    camp.nodes = camp.nodes.map((n) => ({ ...n, quarantined: true }));
    $("graphQuarantineBanner").classList.remove("hidden");
    $("graphQuarantineBanner").textContent = ui.clean(envelope.data.message);
    renderSvgGraph();
    renderNodeInspector();
  }

  function initGraphVisualizer() {
    const btnReplay = $("btnReplayHops");
    if (btnReplay) btnReplay.addEventListener("click", playHopPropagation);

    const btnQ = $("btnQuarantineCluster");
    if (btnQ) btnQ.addEventListener("click", quarantineCurrentCluster);

    ui.onFirstOpen("graph", loadCampaigns);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initGraphVisualizer);
  } else {
    initGraphVisualizer();
  }
})();
