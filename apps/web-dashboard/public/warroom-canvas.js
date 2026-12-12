(() => {
  const $ = (id) => document.getElementById(id);

  const ui = window.ui;
  const ATTACK_CATALOG = [
    { label: "Lệnh cài cắm", ring: 1, cat: "LLM" },
    { label: "Sâu AI Morris II", ring: 1, cat: "AGENT" },
    { label: "VNeID.apk giả", ring: 1, cat: "SCAM" },
    { label: "Biên lai giả", ring: 1, cat: "FORGERY" },
    { label: "Dò tệp .env", ring: 0, cat: "WAF" },
    { label: "MCP bị tráo", ring: 1, cat: "AGENT" },
    { label: "Trang gửi OTP về Telegram", ring: 0, cat: "SCAM" },
    { label: "Rò rỉ thông tin cá nhân", ring: 2, cat: "LLM" },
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
    counts: { LLM: 0, SCAM: 0, FORGERY: 0, AGENT: 0, WAF: 0 },
    totalBlocked: 0,
    totalSafe: 0,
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
    row.innerHTML = `<time>${new Date().toLocaleTimeString("vi-VN")}, ${escapeHtml(source)}</time><br /><span class="verdict-pill ${isDanger ? "danger" : "safe"}">${isDanger ? "Đã chặn" : "Cho qua"}</span> ${escapeHtml(title)}`;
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
      color: isAttack ? "danger" : "safe",
    });
  }

  function renderDonutSvg() {
    const svg = $("warroomDonutSvg");
    if (!svg) return;
    const entries = [
      { key: "LLM", label: "Mô hình AI", val: wrState.counts.LLM, color: "var(--series-1)" },
      { key: "SCAM", label: "Lừa đảo", val: wrState.counts.SCAM, color: "var(--series-2)" },
      { key: "AGENT", label: "Agent, MCP", val: wrState.counts.AGENT, color: "var(--series-3)" },
      { key: "FORGERY", label: "Biên lai giả", val: wrState.counts.FORGERY, color: "var(--series-4)" },
      { key: "WAF", label: "Dò quét web", val: wrState.counts.WAF, color: "var(--series-5)" },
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
      <circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--sunken)" stroke-width="14" />
      ${segments}
      <text x="60" y="66" fill="var(--ink)" font-size="20" font-weight="500" text-anchor="middle">${wrState.totalBlocked}</text>
    `;

    const leg = $("warroomDonutLegend");
    if (leg) {
      leg.innerHTML = entries
        .map(
          (e) =>
            `<span class="wr-leg-item"><i style="background:${e.color}"></i>${e.label} <strong>${e.val}</strong></span>`,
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
    ctx.clearRect(0, 0, w, h);

    const data = wrState.latencyHistory;
    const maxV = Math.max(25, ...data);
    const step = w / Math.max(1, data.length - 1);

    ctx.strokeStyle = ui.color("line");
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
    ctx.strokeStyle = ui.color("accent");
    ctx.lineWidth = 1.75;
    ctx.stroke();

    const latest = data[data.length - 1] ?? 0;
    if ($("wrLatencyNow")) $("wrLatencyNow").textContent = `${latest} ms`;
  }

  function updateTpsGauge() {
    const totalTps = 1813;
    if ($("wrCombinedTps")) $("wrCombinedTps").textContent = `${totalTps.toLocaleString("vi-VN")}`;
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

    ctx.clearRect(0, 0, w, h);
    // Subtle polar grid spokes
    ctx.strokeStyle = ui.color("line");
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

      ctx.fillStyle = ui.color("ink-2");
      ctx.font = `500 13px ${ui.color("font")}`;
      ctx.textAlign = "center";
      ctx.fillText(label, cx, cy - r - 8);
    };

    drawOrbitalRing(rOuter, wrState.angleOuter, ui.color("series-3"), [18, 8], 1.5, "Lọc truy cập");
    drawOrbitalRing(rMid, wrState.angleMid, ui.color("series-2"), [12, 6], 2, "AI Defense và Anti-Scam");
    drawOrbitalRing(rCore, wrState.angleCore, ui.color("series-1"), [8, 4], 2.5, "Dữ liệu khách hàng");

    // Update & draw particles
    for (let i = wrState.particles.length - 1; i >= 0; i--) {
      const p = wrState.particles[i];
      p.r -= p.speed;
      p.x = cx + Math.cos(p.theta) * p.r;
      p.y = cy + Math.sin(p.theta) * p.r;

      // Glowing tail
      const tx = cx + Math.cos(p.theta) * (p.r + 18);
      const ty = cy + Math.sin(p.theta) * (p.r + 18);
      ctx.strokeStyle = ui.color(p.color);
      ctx.lineWidth = p.isAttack ? 2.5 : 1.5;
      ctx.beginPath();
      ctx.moveTo(tx, ty);
      ctx.lineTo(p.x, p.y);
      ctx.stroke();

      ctx.fillStyle = ui.color(p.color);
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.isAttack ? 4 : 2.5, 0, Math.PI * 2);
      ctx.fill();

      if (p.r <= p.stopR) {
        if (p.isAttack) {
          wrState.totalBlocked += 1;
          if (wrState.counts[p.cat] !== undefined) wrState.counts[p.cat] += 1;
          wrState.explosions.push({ x: p.x, y: p.y, r: 4, alpha: 1, color: p.color });
          wrState.labels.push({ x: p.x, y: p.y - 8, text: p.label, alpha: 1, color: p.color });
          renderDonutSvg();
        } else {
          wrState.totalSafe += 1;
          wrState.explosions.push({ x: cx, y: cy, r: 6, alpha: 0.75, color: "safe" });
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
      ctx.strokeStyle = ui.color(ex.color);
      ctx.lineWidth = 1.5;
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
      ctx.font = `500 13px ${ui.color("font")}`;
      ctx.fillStyle = ui.color("danger-ink");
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
        appendWarRoomFeed("mô phỏng", atk.label, "BLOCK", ms);
        updateTpsGauge();
      }, idx * 210);
    });
  }

  let focusBeforeWarRoom = null;

  function setWarRoomOpen(open) {
    if (Boolean(open) === Boolean(wrState.open)) return;
    wrState.open = Boolean(open);
    document.documentElement.style.overflow = wrState.open ? "hidden" : "";
    const modal = $("warroomOverlay");
    if (!modal) return;
    modal.classList.toggle("hidden", !wrState.open);
    document.body.style.overflow = wrState.open ? "hidden" : "";
    if (wrState.open) focusBeforeWarRoom = document.activeElement;
    for (const el of document.body.children) if (el !== modal) el.inert = wrState.open; // phím Tab không lọt ra nền phía sau
    (wrState.open ? $("btnCloseWarRoom") : focusBeforeWarRoom)?.focus();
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
      const es1 = ui.stream("/api/defense/stream");
      es1.addEventListener("threat", (e) => {
        try {
          const ev = JSON.parse(e.data);
          const ms = Number(ev.latencyMs ?? 5);
          wrState.latencyHistory.push(ms);
          if (wrState.latencyHistory.length > 60) wrState.latencyHistory.shift();
          appendWarRoomFeed("AI Defense", ui.eventName(ev), ev.verdict || "BLOCK", ms);
          if (wrState.open) {
            spawnPacket(/BLOCK|WARN|SANITIZE/i.test(ev.verdict || ""), {
              label: ev.eventKind || "AI Defense",
              ring: 1,
              cat: "LLM",
            });
            drawRollingLatencyCanvas();
          }
        } catch {
          // ignore
        }
      });

      const es2 = ui.stream("/api/scam/stream");
      es2.addEventListener("scam", (e) => {
        try {
          const ev = JSON.parse(e.data);
          const ms = Number(ev.latencyMs ?? 4);
          appendWarRoomFeed("Anti-Scam", ui.eventName(ev), ev.verdict || "BLOCK", ms);
          if (wrState.open) {
            spawnPacket(true, {
              label: ev.eventKind || "Anti-Scam",
              ring: 1,
              cat: "SCAM",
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
