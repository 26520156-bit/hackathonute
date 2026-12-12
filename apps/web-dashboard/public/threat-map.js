(() => {
  const $ = (id) => document.getElementById(id);

  // Stylized Vietnam S-Curve Coordinates on 680x280 Cyber Radar Canvas
  const VN_HUBS = [
    { id: "HN", name: "Hà Nội (SOC Core)", x: 148, y: 74, color: "#38bdf8" },
    { id: "DN", name: "Đà Nẵng (Central)", x: 312, y: 126, color: "#06b6d4" },
    { id: "HCM", name: "TP.HCM (FinTech Hub)", x: 468, y: 194, color: "#10b981" },
    { id: "CT", name: "Cần Thơ (Mekong Shield)", x: 562, y: 232, color: "#a855f7" },
  ];

  const ATTACK_ORIGINS = [
    { name: "Cross-Border Botnet", x: 38, y: 42 },
    { name: "Offshore Phishing Node", x: 642, y: 44 },
    { name: "Rogue MCP Relay", x: 386, y: 28 },
    { name: "Smurfing Proxy Cluster", x: 626, y: 152 },
    { name: "Deepfake VoIP Gateway", x: 74, y: 214 },
  ];

  const mapState = {
    blockedTotal: 1284,
    savedVndTotal: 42_850_000_000,
    arcs: [],
    radarAngle: 0,
    pulse: 0,
  };

  function updateCounters() {
    if ($("tmBlockedCount")) {
      $("tmBlockedCount").textContent = mapState.blockedTotal.toLocaleString("vi-VN");
    }
    if ($("tmSavedVnd")) {
      $("tmSavedVnd").textContent = `${(mapState.savedVndTotal / 1e9).toFixed(2)} Tỷ VNĐ`;
    }
  }

  function fireThreatArc(label = "THREAT_BLOCKED", severity = "CRITICAL", savedVnd = 29_500_000) {
    const origin = ATTACK_ORIGINS[Math.floor(Math.random() * ATTACK_ORIGINS.length)];
    const target = VN_HUBS[Math.floor(Math.random() * VN_HUBS.length)];

    mapState.blockedTotal += 1;
    mapState.savedVndTotal += savedVnd;
    updateCounters();

    mapState.arcs.push({
      from: origin,
      to: target,
      label,
      color: severity === "CRITICAL" ? "#ef4444" : severity === "HIGH" ? "#f59e0b" : "#38bdf8",
      progress: 0,
      life: 1.0,
    });
    if (mapState.arcs.length > 14) mapState.arcs.shift();

    if ($("tmLastIntercept")) {
      $("tmLastIntercept").textContent = `⚡ Chặn [${label}] từ ${origin.name} → ${target.name} (+${(savedVnd / 1e6).toFixed(1)}tr VNĐ bảo vệ)`;
    }
  }

  function drawMapLoop() {
    const canvas = $("vnThreatMapCanvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const W = canvas.width;
    const H = canvas.height;
    const isLight = document.body.dataset.theme === "projector";

    ctx.fillStyle = isLight ? "#f8fafc" : "#050a18";
    ctx.fillRect(0, 0, W, H);

    // Subtle cyber grid
    ctx.strokeStyle = isLight ? "rgba(15,23,42,0.08)" : "rgba(56,189,248,0.08)";
    ctx.lineWidth = 1;
    for (let x = 0; x < W; x += 34) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, H);
      ctx.stroke();
    }
    for (let y = 0; y < H; y += 34) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(W, y);
      ctx.stroke();
    }

    // Vietnam Backbone S-Curve Corridor connecting HN -> DN -> HCM -> CT
    ctx.save();
    ctx.strokeStyle = isLight ? "rgba(2,132,199,0.45)" : "rgba(16,185,129,0.42)";
    ctx.lineWidth = 3;
    ctx.beginPath();
    ctx.moveTo(VN_HUBS[0].x, VN_HUBS[0].y);
    ctx.bezierCurveTo(220, 72, 260, 128, VN_HUBS[1].x, VN_HUBS[1].y);
    ctx.bezierCurveTo(380, 126, 420, 198, VN_HUBS[2].x, VN_HUBS[2].y);
    ctx.lineTo(VN_HUBS[3].x, VN_HUBS[3].y);
    ctx.stroke();
    ctx.restore();

    // Rotating Radar Sweep at Center
    mapState.radarAngle += 0.025;
    mapState.pulse += 0.05;
    const rx = 340;
    const ry = 140;
    [55, 105, 155].forEach((r) => {
      ctx.strokeStyle = isLight ? "rgba(2,132,199,0.16)" : "rgba(6,182,212,0.14)";
      ctx.beginPath();
      ctx.arc(rx, ry, r, 0, Math.PI * 2);
      ctx.stroke();
    });

    ctx.save();
    ctx.translate(rx, ry);
    ctx.rotate(mapState.radarAngle);
    const sweep = ctx.createLinearGradient(0, 0, 155, 0);
    sweep.addColorStop(0, "rgba(6,182,212,0.38)");
    sweep.addColorStop(1, "rgba(6,182,212,0)");
    ctx.fillStyle = sweep;
    ctx.beginPath();
    ctx.moveTo(0, 0);
    ctx.arc(0, 0, 155, 0, 0.42);
    ctx.closePath();
    ctx.fill();
    ctx.restore();

    // Draw Attack Origin Nodes
    for (const orig of ATTACK_ORIGINS) {
      ctx.fillStyle = "rgba(239,68,68,0.65)";
      ctx.beginPath();
      ctx.arc(orig.x, orig.y, 4, 0, Math.PI * 2);
      ctx.fill();
    }

    // Draw Animated Laser Arcs
    for (let i = mapState.arcs.length - 1; i >= 0; i--) {
      const a = mapState.arcs[i];
      a.progress = Math.min(1, a.progress + 0.045);
      if (a.progress >= 1) a.life -= 0.018;
      if (a.life <= 0) {
        mapState.arcs.splice(i, 1);
        continue;
      }

      const cx = (a.from.x + a.to.x) / 2;
      const cy = Math.min(a.from.y, a.to.y) - 52;

      ctx.save();
      ctx.globalAlpha = a.life;
      ctx.strokeStyle = a.color;
      ctx.lineWidth = 2.4;
      ctx.beginPath();
      const steps = 24;
      const maxStep = Math.max(1, Math.floor(steps * a.progress));
      for (let s = 0; s <= maxStep; s++) {
        const t = s / steps;
        const px = (1 - t) * (1 - t) * a.from.x + 2 * (1 - t) * t * cx + t * t * a.to.x;
        const py = (1 - t) * (1 - t) * a.from.y + 2 * (1 - t) * t * cy + t * t * a.to.y;
        if (s === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.stroke();

      // Impact shield burst when arc hits VN hub
      if (a.progress >= 0.95) {
        ctx.strokeStyle = "#10b981";
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(a.to.x, a.to.y, 12 + (1 - a.life) * 26, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.restore();
    }

    // Draw Vietnam Protected Hubs (HN, DN, HCM, CT)
    for (const hub of VN_HUBS) {
      const rPulse = 10 + Math.sin(mapState.pulse) * 3;
      ctx.strokeStyle = hub.color;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(hub.x, hub.y, rPulse, 0, Math.PI * 2);
      ctx.stroke();

      ctx.fillStyle = hub.color;
      ctx.beginPath();
      ctx.arc(hub.x, hub.y, 5.5, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = isLight ? "#0f172a" : "#f8fafc";
      ctx.font = "bold 11.5px JetBrains Mono, monospace";
      ctx.fillText(hub.name, hub.x + 12, hub.y + 4);
    }

    requestAnimationFrame(drawMapLoop);
  }

  function connectLiveStreamsToMap() {
    if (typeof EventSource === "undefined") return;
    try {
      const esDef = new EventSource("/api/defense/stream");
      esDef.addEventListener("threat", (e) => {
        try {
          const ev = JSON.parse(e.data);
          fireThreatArc(ev.eventKind || "AI_DEFENSE_BLOCK", ev.severity || "HIGH", 45_000_000);
        } catch {
          // ignore
        }
      });

      const esScam = new EventSource("/api/scam/stream");
      esScam.addEventListener("scam", (e) => {
        try {
          const ev = JSON.parse(e.data);
          fireThreatArc(ev.eventKind || "ANTI_SCAM_BLOCK", ev.severity || "CRITICAL", 29_500_000);
        } catch {
          // ignore
        }
      });
    } catch {
      // ignore
    }
  }

  function initThreatMap() {
    updateCounters();
    drawMapLoop();
    connectLiveStreamsToMap();
    window.fireVietnamThreatArc = fireThreatArc;

    $("btnSimulateMapWave")?.addEventListener("click", () => {
      fireThreatArc("PROMPT_INJECTION_HN", "CRITICAL", 80_000_000);
      setTimeout(() => fireThreatArc("VNEID_APK_HCM", "CRITICAL", 50_000_000), 320);
      setTimeout(() => fireThreatArc("SMURFING_MULE_DN", "HIGH", 29_200_000), 640);
    });

    // Gentle opening radar wave so stage looks alive immediately
    setTimeout(() => fireThreatArc("SYSTEM_SHIELD_READY", "LOW", 12_500_000), 900);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initThreatMap);
  } else {
    initThreatMap();
  }
})();
