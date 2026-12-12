(() => {
  const $ = (id) => document.getElementById(id);

  const ATTACK_CATALOG = [
    { label: "Prompt Injection (LLM01)", ring: 1, cat: "LLM", color: "#ef4444" },
    { label: "Morris II AI Worm", ring: 1, cat: "AGENT", color: "#f97316" },
    { label: "VNeID.apk Malware", ring: 1, cat: "SCAM", color: "#ef4444" },
    { label: "Bill Giả Photoshop ELA", ring: 1, cat: "FORGERY", color: "#eab308" },
    { label: "Scanner Probe /.env", ring: 0, cat: "WAF", color: "#fb7185" },
    { label: "MCP Rug-Pull SHA-256", ring: 1, cat: "AGENT", color: "#f43f5e" },
    { label: "Telegram-Exfil Phish", ring: 0, cat: "SCAM", color: "#f97316" },
    { label: "AES-256 PII Exfil", ring: 2, cat: "LLM", color: "#ec4899" },
  ];

  const wrState = {
    open: false,
    rafId: null,
    angleOuter: 0,
    angleMid: 0,
    angleCore: 0,
    particles: [],
    explosions: [],
    labels: [],
    latencyHistory: Array.from({ length: 60 }, (_, i) => 6 + Math.round(Math.sin(i * 0.25) * 3 + Math.random() * 4)),
    counts: { LLM: 38, SCAM: 44, FORGERY: 19, AGENT: 24, WAF: 17 },
    totalBlocked: 142,
    totalSafe: 2890,
    tickCounter: 0,
  };

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function appendWarRoomFeed(source, title, verdict, latencyMs) {
    const feed = $("warroomSseFeed");
    if (!feed) return;
    const isDanger = /BLOCK|DANGEROUS|FORGERY|TAMPER|HOLD/i.test(verdict);
    const row = document.createElement("div");
    row.className = `wr-feed-item ${isDanger ? "danger" : "safe"}`;
    row.innerHTML = `<span class="mono">[${new Date().toLocaleTimeString("vi-VN")}] ${escapeHtml(source)}</span> <strong>${escapeHtml(title)}</strong> → <em>${escapeHtml(verdict)}</em> (${escapeHtml(latencyMs)}ms)`;
    feed.prepend(row);
    while (feed.children.length > 18) feed.lastElementChild?.remove();
  }

  function spawnPacket(isAttack, customAttack) {
    const canvas = $("warroomReactorCanvas");
    if (!canvas) return;
    const w = canvas.width;
    const h = canvas.height;
    const cx = w / 2;
    const cy = h / 2;
    const theta = Math.random() * Math.PI * 2;
    const startR = Math.max(w, h) * 0.56;
    const sx = cx + Math.cos(theta) * startR;
    const sy = cy + Math.sin(theta) * startR;

    const ringRadii = [Math.min(w, h) * 0.41, Math.min(w, h) * 0.28, Math.min(w, h) * 0.15];
    const atk = customAttack || ATTACK_CATALOG[Math.floor(Math.random() * ATTACK_CATALOG.length)];
    const stopR = isAttack ? ringRadii[atk.ring] : 8;

    wrState.particles.push({
      x: sx,
      y: sy,
      cx,
      cy,
      theta,
      r: startR,
      stopR,
      speed: isAttack ? 3.8 + Math.random() * 1.6 : 2.6 + Math.random() * 1.1,
      isAttack,
      label: isAttack ? atk.label : "SAFE",
      cat: isAttack ? atk.cat : "SAFE",
      color: isAttack ? atk.color : "#10b981",
    });
  }

  function renderDonutSvg() {
    const svg = $("warroomDonutSvg");
    if (!svg) return;
    const entries = [
      { key: "LLM", label: "AI / LLM", val: wrState.counts.LLM, color: "#ef4444" },
      { key: "SCAM", label: "Anti-Scam", val: wrState.counts.SCAM, color: "#f97316" },
      { key: "AGENT", label: "Agent / MCP", val: wrState.counts.AGENT, color: "#8b5cf6" },
      { key: "FORGERY", label: "Forgery ELA", val: wrState.counts.FORGERY, color: "#eab308" },
      { key: "WAF", label: "Edge WAF", val: wrState.counts.WAF, color: "#06b6d4" },
    ];
    const total = Math.max(1, entries.reduce((a, b) => a + b.val, 0));
    const r = 42;
    const circ = 2 * Math.PI * r;
    let accOffset = 0;

    const segments = entries
      .map((e) => {
        const len = (e.val / total) * circ;
        const dash = `${len.toFixed(1)} ${(circ - len).toFixed(1)}`;
        const seg = `<circle cx="60" cy="60" r="${r}" fill="none" stroke="${e.color}" stroke-width="14" stroke-dasharray="${dash}" stroke-dashoffset="${(-accOffset).toFixed(1)}" transform="rotate(-90 60 60)" />`;
        accOffset += len;
        return seg;
      })
      .join("");

    svg.setAttribute("viewBox", "0 0 120 120");
    svg.innerHTML = `
      <circle cx="60" cy="60" r="${r}" fill="none" stroke="rgba(148,163,184,0.12)" stroke-width="14" />
      ${segments}
      <text x="60" y="57" fill="#f8fafc" font-size="16" font-weight="800" font-family="JetBrains Mono, monospace" text-anchor="middle">${wrState.totalBlocked}</text>
      <text x="60" y="72" fill="#94a3b8" font-size="8.5" font-family="JetBrains Mono, monospace" text-anchor="middle">BLOCKED</text>
    `;

    const leg = $("warroomDonutLegend");
    if (leg) {
      leg.innerHTML = entries
        .map(
          (e) =>
            `<span class="wr-leg-item"><i style="background:${e.color}"></i>${e.label}: <strong>${e.val}</strong></span>`,
        )
        .join("");
    }
  }

  function drawRollingLatencyCanvas() {
    const c = $("warroomLatencyCanvas");
    if (!c) return;
    const ctx = c.getContext("2d");
    const w = c.width;
    const h = c.height;
    ctx.fillStyle = "#040814";
    ctx.fillRect(0, 0, w, h);

    const data = wrState.latencyHistory;
    const maxV = Math.max(25, ...data);
    const step = w / Math.max(1, data.length - 1);

    ctx.strokeStyle = "rgba(56,189,248,0.12)";
    ctx.lineWidth = 1;
    for (let y = 20; y < h; y += 22) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    ctx.beginPath();
    data.forEach((v, i) => {
      const x = i * step;
      const y = h - 10 - (v / maxV) * (h - 20);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 2.2;
    ctx.stroke();

    ctx.lineTo(w, h);
    ctx.lineTo(0, h);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, "rgba(56,189,248,0.34)");
    grad.addColorStop(1, "rgba(56,189,248,0.01)");
    ctx.fillStyle = grad;
    ctx.fill();

    const latest = data[data.length - 1] ?? 0;
    if ($("wrLatencyNow")) $("wrLatencyNow").textContent = `${latest} ms`;
  }

  function updateTpsGauge() {
    const jitter = Math.round((Math.random() - 0.5) * 26);
    const totalTps = 1813 + jitter;
    if ($("wrCombinedTps")) $("wrCombinedTps").textContent = `${totalTps.toLocaleString("en-US")} TPS`;
    if ($("wrBlockedCounter")) $("wrBlockedCounter").textContent = String(wrState.totalBlocked);
    if ($("wrSafeCounter")) $("wrSafeCounter").textContent = String(wrState.totalSafe);
  }

  function drawReactorFrame() {
    if (!wrState.open) {
      wrState.rafId = null;
      return;
    }

    const canvas = $("warroomReactorCanvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    const cx = w / 2;
    const cy = h / 2;
    const rOuter = Math.min(w, h) * 0.41;
    const rMid = Math.min(w, h) * 0.28;
    const rCore = Math.min(w, h) * 0.15;

    wrState.tickCounter += 1;
    wrState.angleOuter += 0.008;
    wrState.angleMid -= 0.013;
    wrState.angleCore += 0.02;

    // Periodic ambient traffic so 60fps HUD stays vividly alive
    if (wrState.tickCounter % 18 === 0) spawnPacket(false);
    if (wrState.tickCounter % 55 === 0) spawnPacket(true);
    if (wrState.tickCounter % 60 === 0) {
      wrState.latencyHistory.push(4 + Math.round(Math.random() * 11));
      if (wrState.latencyHistory.length > 60) wrState.latencyHistory.shift();
      drawRollingLatencyCanvas();
      updateTpsGauge();
    }

    // Background radial glow
    ctx.fillStyle = "#030712";
    ctx.fillRect(0, 0, w, h);
    const bg = ctx.createRadialGradient(cx, cy, 10, cx, cy, rOuter * 1.35);
    bg.addColorStop(0, "rgba(16, 185, 129, 0.18)");
    bg.addColorStop(0.55, "rgba(6, 182, 212, 0.08)");
    bg.addColorStop(1, "rgba(3, 7, 18, 0)");
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, w, h);

    // Subtle polar grid spokes
    ctx.strokeStyle = "rgba(56, 189, 248, 0.08)";
    ctx.lineWidth = 1;
    for (let i = 0; i < 12; i++) {
      const a = (i * Math.PI) / 6;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(a) * (rOuter + 36), cy + Math.sin(a) * (rOuter + 36));
      ctx.stroke();
    }

    // 3 Orbital Shield Rings
    const drawOrbitalRing = (r, angle, color, dash, width, label) => {
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(angle);
      ctx.strokeStyle = color;
      ctx.lineWidth = width;
      ctx.setLineDash(dash);
      ctx.beginPath();
      ctx.arc(0, 0, r, 0, Math.PI * 2);
      ctx.stroke();
      ctx.setLineDash([]);
      // 4 glowing orbital nodes
      for (let i = 0; i < 4; i++) {
        const a = (i * Math.PI) / 2;
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(Math.cos(a) * r, Math.sin(a) * r, 4, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();

      ctx.fillStyle = color;
      ctx.font = "bold 10.5px JetBrains Mono, monospace";
      ctx.textAlign = "center";
      ctx.fillText(label, cx, cy - r - 8);
    };

    drawOrbitalRing(rOuter, wrState.angleOuter, "#06b6d4", [18, 8], 2.4, "RING 1 · EDGE WAF & RATE LIMIT");
    drawOrbitalRing(rMid, wrState.angleMid, "#8b5cf6", [12, 6], 2.8, "RING 2 · AI DEFENSE & ANTI-SCAM ENGINE");
    drawOrbitalRing(rCore, wrState.angleCore, "#10b981", [8, 4], 3.2, "CORE · AES-256 PII VAULT & MERKLE");

    // Inner Reactor Core Glow
    ctx.fillStyle = "rgba(16, 185, 129, 0.22)";
    ctx.beginPath();
    ctx.arc(cx, cy, rCore * 0.56 + Math.sin(wrState.angleCore * 2) * 3, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = "#a7f3d0";
    ctx.font = "bold 11px JetBrains Mono, monospace";
    ctx.textAlign = "center";
    ctx.fillText("ZERO TRUST", cx, cy + 4);

    // Update & draw particles
    for (let i = wrState.particles.length - 1; i >= 0; i--) {
      const p = wrState.particles[i];
      p.r -= p.speed;
      p.x = cx + Math.cos(p.theta) * p.r;
      p.y = cy + Math.sin(p.theta) * p.r;

      // Glowing tail
      const tx = cx + Math.cos(p.theta) * (p.r + 18);
      const ty = cy + Math.sin(p.theta) * (p.r + 18);
      ctx.strokeStyle = p.color;
      ctx.lineWidth = p.isAttack ? 3 : 2;
      ctx.beginPath();
      ctx.moveTo(tx, ty);
      ctx.lineTo(p.x, p.y);
      ctx.stroke();

      ctx.fillStyle = "#ffffff";
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.isAttack ? 4 : 2.8, 0, Math.PI * 2);
      ctx.fill();

      if (p.r <= p.stopR) {
        if (p.isAttack) {
          wrState.totalBlocked += 1;
          if (wrState.counts[p.cat] !== undefined) wrState.counts[p.cat] += 1;
          wrState.explosions.push({ x: p.x, y: p.y, r: 4, alpha: 1, color: p.color });
          wrState.labels.push({ x: p.x, y: p.y - 8, text: `BLOCKED · ${p.label}`, alpha: 1, color: p.color });
          renderDonutSvg();
        } else {
          wrState.totalSafe += 1;
          wrState.explosions.push({ x: cx, y: cy, r: 6, alpha: 0.75, color: "#10b981" });
        }
        wrState.particles.splice(i, 1);
      }
    }

    // Update & draw explosions
    for (let i = wrState.explosions.length - 1; i >= 0; i--) {
      const ex = wrState.explosions[i];
      ex.r += 2.2;
      ex.alpha -= 0.032;
      if (ex.alpha <= 0) {
        wrState.explosions.splice(i, 1);
        continue;
      }
      ctx.save();
      ctx.globalAlpha = ex.alpha;
      ctx.strokeStyle = ex.color;
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      ctx.arc(ex.x, ex.y, ex.r, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    }

    // Floating intercept labels
    for (let i = wrState.labels.length - 1; i >= 0; i--) {
      const lb = wrState.labels[i];
      lb.y -= 0.65;
      lb.alpha -= 0.015;
      if (lb.alpha <= 0) {
        wrState.labels.splice(i, 1);
        continue;
      }
      ctx.save();
      ctx.globalAlpha = lb.alpha;
      ctx.font = "bold 11px JetBrains Mono, monospace";
      ctx.fillStyle = "#fee2e2";
      ctx.textAlign = "center";
      ctx.fillText(lb.text, lb.x, lb.y);
      ctx.restore();
    }

    wrState.rafId = requestAnimationFrame(drawReactorFrame);
  }

  function launchWarRoomSalvo() {
    ATTACK_CATALOG.forEach((atk, idx) => {
      setTimeout(() => {
        spawnPacket(true, atk);
        const ms = 3 + Math.floor(Math.random() * 14);
        wrState.latencyHistory.push(ms);
        if (wrState.latencyHistory.length > 60) wrState.latencyHistory.shift();
        drawRollingLatencyCanvas();
        appendWarRoomFeed("SALVO", atk.label, "BLOCK", ms);
        updateTpsGauge();
      }, idx * 210);
    });
  }

  function setWarRoomOpen(open) {
    wrState.open = Boolean(open);
    const modal = $("warroomOverlay");
    if (!modal) return;
    modal.classList.toggle("hidden", !wrState.open);
    document.body.style.overflow = wrState.open ? "hidden" : "";
    if (wrState.open) {
      renderDonutSvg();
      drawRollingLatencyCanvas();
      updateTpsGauge();
      if (!wrState.rafId) drawReactorFrame();
    }
  }

  function connectWarRoomStreams() {
    if (typeof EventSource === "undefined") return;
    try {
      const es1 = new EventSource("/api/defense/stream");
      es1.addEventListener("threat", (e) => {
        try {
          const ev = JSON.parse(e.data);
          const ms = Number(ev.latencyMs ?? 5);
          wrState.latencyHistory.push(ms);
          if (wrState.latencyHistory.length > 60) wrState.latencyHistory.shift();
          appendWarRoomFeed("M2 :4001", ev.eventKind || "DEFENSE", ev.verdict || "BLOCK", ms);
          if (wrState.open) {
            spawnPacket(/BLOCK|WARN|SANITIZE/i.test(ev.verdict || ""), {
              label: ev.eventKind || "AI Defense",
              ring: 1,
              cat: "LLM",
              color: "#ef4444",
            });
            drawRollingLatencyCanvas();
          }
        } catch {
          // ignore
        }
      });

      const es2 = new EventSource("/api/scam/stream");
      es2.addEventListener("scam", (e) => {
        try {
          const ev = JSON.parse(e.data);
          const ms = Number(ev.latencyMs ?? 4);
          appendWarRoomFeed("M3 :4002", ev.eventKind || "ANTI-SCAM", ev.verdict || "BLOCK", ms);
          if (wrState.open) {
            spawnPacket(true, {
              label: ev.eventKind || "Anti-Scam",
              ring: 1,
              cat: "SCAM",
              color: "#f97316",
            });
          }
        } catch {
          // ignore
        }
      });
    } catch {
      // ignore
    }
  }

  function initWarRoom() {
    $("btnOpenWarRoom")?.addEventListener("click", () => setWarRoomOpen(true));
    $("btnCloseWarRoom")?.addEventListener("click", () => setWarRoomOpen(false));
    $("btnWarRoomSalvo")?.addEventListener("click", launchWarRoomSalvo);

    window.addEventListener("keydown", (e) => {
      if (e.altKey && (e.key === "w" || e.key === "W")) {
        e.preventDefault();
        setWarRoomOpen(!wrState.open);
      } else if (e.key === "Escape" && wrState.open) {
        setWarRoomOpen(false);
      }
    });

    connectWarRoomStreams();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initWarRoom);
  } else {
    initWarRoom();
  }
})();
