(() => {
  const $ = (id) => document.getElementById(id);

  const NODE_STYLES = {
    APK: { color: "#ef4444", icon: "APK" },
    DOMAIN: { color: "#f97316", icon: "URL" },
    PHONE: { color: "#eab308", icon: "TEL" },
    BANK_ACCOUNT: { color: "#38bdf8", icon: "STK" },
    SOCIAL: { color: "#a855f7", icon: "SOC" },
    CRYPTO: { color: "#ec4899", icon: "USDT" },
    VICTIM: { color: "#10b981", icon: "USR" },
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
    if (!n) return "—";
    if (n >= 1e9) return `${(n / 1e9).toFixed(2)} tỷ VNĐ`;
    if (n >= 1e6) return `${(n / 1e6).toFixed(1)} triệu VNĐ`;
    return `${n.toLocaleString("vi-VN")} VNĐ`;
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
            <span class="camp-tag">${escapeHtml(c.shortTag)}</span>
            <strong>${escapeHtml(c.name)}</strong>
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
      const res = await fetch("/api/scam/graph/investigate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ campaignId, maxHops: 3 }),
      });
      const envelope = await res.json();
      if (!envelope.success || !envelope.data?.campaign) return;

      graphState.currentCampaign = envelope.data.campaign;
      graphState.selectedNodeId = graphState.currentCampaign.nodes[0]?.id ?? null;

      const badge = $("graphEngineBadge");
      if (badge && envelope) {
        if (typeof window.renderSourceBadge === "function") {
          window.renderSourceBadge("graphEngineBadge", envelope, ":4002");
        } else {
          const isLive = envelope.viaLiveService === true || envelope.meta?.service === "anti-scam";
          badge.className = `engine-badge ${isLive ? "live" : "fallback"}`;
          badge.textContent = isLive
            ? `● LIVE BACKEND (:4002) · ${envelope.meta?.latencyMs ?? 1}ms`
            : `⚡ LOCAL FALLBACK · ${envelope.meta?.latencyMs ?? 1}ms`;
        }
      }

      $("graphSummaryText").textContent = envelope.data.propagationSummary;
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
      const stroke = isQuarantined
        ? "#64748b"
        : isSelected
          ? "#38bdf8"
          : visible
            ? "rgba(239,68,68,0.68)"
            : "rgba(148,163,184,0.12)";

      const mx = (a.px + b.px) / 2;
      const my = (a.py + b.py) / 2 - 8;

      edgesSvg += `
        <line x1="${a.px}" y1="${a.py}" x2="${b.px}" y2="${b.py}"
              stroke="${stroke}" stroke-width="${isSelected ? 3.2 : 2}"
              stroke-dasharray="${visible ? "6 4" : "2 6"}"
              class="${visible && !isQuarantined ? "edge-flow" : ""}" />
        <text x="${mx}" y="${my}" fill="${visible ? "#cbd5e1" : "#475569"}" font-size="9.5"
              font-family="JetBrains Mono, monospace" text-anchor="middle">${escapeHtml(edge.relation)}</text>
      `;
    }

    let nodesSvg = "";
    for (const n of nodeMap.values()) {
      const st = NODE_STYLES[n.type] || { color: "#38bdf8", icon: "ID" };
      const active = n.hop <= activeHop;
      const selected = n.id === graphState.selectedNodeId;
      const ringColor = n.quarantined ? "#10b981" : st.color;

      nodesSvg += `
        <g class="graph-node-group ${active ? "hop-lit" : "hop-dim"}" data-node-id="${escapeHtml(n.id)}" style="cursor:pointer">
          ${
            active && !n.quarantined
              ? `<circle cx="${n.px}" cy="${n.py}" r="33" fill="none" stroke="${ringColor}" stroke-opacity="0.32" stroke-width="2" class="node-pulse-ring" />`
              : ""
          }
          <circle cx="${n.px}" cy="${n.py}" r="${selected ? 26 : 22}"
                  fill="#0b1222" stroke="${selected ? "#ffffff" : ringColor}" stroke-width="${selected ? 3.5 : 2.5}" />
          <text x="${n.px}" y="${n.py + 4}" fill="${ringColor}" font-size="10.5" font-weight="800"
                font-family="JetBrains Mono, monospace" text-anchor="middle">${n.quarantined ? "LOCK" : st.icon}</text>
          <rect x="${n.px - 68}" y="${n.py + 29}" width="136" height="20" rx="6" fill="rgba(5,9,20,0.88)" stroke="rgba(148,163,184,0.28)" />
          <text x="${n.px}" y="${n.py + 42}" fill="#f8fafc" font-size="10.5" font-weight="600"
                font-family="JetBrains Mono, monospace" text-anchor="middle">${escapeHtml(n.label.slice(0, 20))}</text>
          <text x="${n.px + 20}" y="${n.py - 16}" fill="#fde68a" font-size="9.5" font-weight="700"
                font-family="JetBrains Mono, monospace">H${n.hop}</text>
        </g>
      `;
    }

    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.innerHTML = `
      <defs>
        <radialGradient id="graphGlow" cx="50%" cy="50%" r="55%">
          <stop offset="0%" stop-color="${isQuarantined ? "rgba(16,185,129,0.16)" : "rgba(239,68,68,0.14)"}" />
          <stop offset="100%" stop-color="rgba(5,9,20,0)" />
        </radialGradient>
      </defs>
      <rect width="${W}" height="${H}" fill="url(#graphGlow)" rx="12" />
      ${edgesSvg}
      ${nodesSvg}
    `;

    svg.querySelectorAll(".graph-node-group").forEach((g) => {
      g.addEventListener("click", () => {
        graphState.selectedNodeId = g.dataset.nodeId;
        renderSvgGraph();
        renderNodeInspector();
      });
    });

    const hopStatus = $("graphHopBadge");
    if (hopStatus) {
      hopStatus.textContent = isQuarantined
        ? "🔒 CỤM MULE ĐÃ CÔ LẬP"
        : `⚡ Lan truyền rủi ro: ${activeHop}-Hop / 3-Hop`;
    }
  }

  function renderNodeInspector() {
    const camp = graphState.currentCampaign;
    if (!camp) return;
    const node = camp.nodes.find((n) => n.id === graphState.selectedNodeId) || camp.nodes[0];
    if (!node) return;

    $("gnLabel").textContent = node.label;
    $("gnType").textContent = `${node.type} · Hop ${node.hop}`;
    $("gnRisk").textContent = `${node.riskScore}/100`;
    $("gnProvider").textContent = node.bankOrProvider || "Không rõ";
    $("gnReports").textContent = String(node.reports ?? 0);
    $("gnVolume").textContent = formatVnd(node.totalVolumeVnd || camp.estimatedLossVnd);
    $("gnNotes").textContent = node.notes;
    $("gnCampaignDesc").textContent = camp.summary;

    const btnQ = $("btnQuarantineCluster");
    if (btnQ) {
      const isQ = Boolean(node.quarantined);
      btnQ.textContent = isQ ? "✓ Cụm Mule đã bị Cô lập & Phong tỏa" : "🛑 Cô lập toàn bộ cụm Mule";
      btnQ.disabled = isQ;
    }
  }

  async function quarantineCurrentCluster() {
    const camp = graphState.currentCampaign;
    if (!camp) return;
    const res = await fetch("/api/scam/graph/quarantine", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ campaignId: camp.id }),
    });
    const envelope = await res.json();
    if (!envelope.success || !envelope.data) return;

    camp.nodes = camp.nodes.map((n) => ({ ...n, quarantined: true }));
    $("graphQuarantineBanner").classList.remove("hidden");
    $("graphQuarantineBanner").textContent = `${envelope.data.message} (SHA-256: ${String(envelope.meta?.auditHash ?? "").slice(0, 14)}…)`;
    renderSvgGraph();
    renderNodeInspector();
  }

  function initGraphVisualizer() {
    const btnReplay = $("btnReplayHops");
    if (btnReplay) btnReplay.addEventListener("click", playHopPropagation);

    const btnQ = $("btnQuarantineCluster");
    if (btnQ) btnQ.addEventListener("click", quarantineCurrentCluster);

    loadCampaigns();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initGraphVisualizer);
  } else {
    initGraphVisualizer();
  }
})();
