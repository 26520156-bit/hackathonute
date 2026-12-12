(() => {
  const $ = (id) => document.getElementById(id);

  // ========================================================================
  // OFFLINE-SAFE VECTOR CONTINENTS & DETAILED VIETNAM POLYGONS (LON, LAT)
  // Ensures zero grey/blank map even offline or while ESA WMS tiles stream!
  // ========================================================================
  const VECTOR_POLYGONS = [
    // North America (simplified)
    [[-168, 66], [-140, 70], [-95, 71], [-65, 60], [-55, 50], [-70, 42], [-81, 25], [-97, 26], [-88, 15], [-79, 9], [-105, 20], [-117, 32], [-125, 49], [-150, 60], [-168, 66]],
    // South America
    [[-79, 9], [-62, 10], [-35, -6], [-40, -22], [-54, -34], [-68, -55], [-75, -46], [-71, -18], [-81, -4], [-79, 9]],
    // Europe + Eurasia + Asia Mainland
    [[-10, 36], [-9, 43], [-1, 49], [10, 54], [5, 61], [28, 71], [68, 73], [110, 74], [140, 72], [170, 66], [160, 56], [140, 52], [130, 42], [122, 37], [122, 30], [116, 22], [109, 21.5], [108, 16], [109.3, 12.2], [105, 8.6], [100, 13.5], [103.8, 1.3], [98, 8], [94, 18], [88, 22], [77, 8], [68, 23], [58, 25], [48, 30], [43, 12], [35, 31], [26, 39], [16, 40], [5, 43], [-10, 36]],
    // Africa
    [[-17, 15], [-5, 36], [11, 37], [33, 31], [43, 12], [51, 11], [40, -10], [32, -26], [19, -34], [12, -17], [9, 4], [-8, 5], [-17, 15]],
    // Australia
    [[114, -22], [130, -12], [142, -11], [153, -26], [148, -38], [136, -35], [115, -34], [114, -22]],
    // Greenland
    [[-52, 60], [-42, 60], [-20, 74], [-35, 82], [-65, 78], [-52, 60]],
    // Japan
    [[130, 31], [136, 34], [141, 38], [145, 43], [140, 41], [135, 35], [130, 31]],
    // Philippines
    [[120, 18], [123, 14], [126, 7], [122, 7], [120, 14], [120, 18]],
    // Indonesia (Sumatra + Java + Borneo)
    [[95, 5], [105, -6], [114, -8], [106, -7], [95, 5]],
    [[109, 1], [117, 5], [118, -3], [111, -3], [109, 1]],
    // UK & Ireland
    [[-6, 50], [2, 51], [-2, 58], [-6, 57], [-6, 50]],
  ];

  // High-detail Vietnam S-curve outline for crisp regional & city views
  const VIETNAM_OUTLINE = [
    [102.15, 22.40], [104.00, 22.80], [105.35, 23.35], [106.75, 22.85], [108.05, 21.55],
    [107.10, 20.90], [106.55, 20.40], [105.85, 19.65], [105.75, 18.75], [106.60, 17.55],
    [107.60, 16.55], [108.25, 16.08], [108.95, 15.15], [109.25, 13.75], [109.38, 12.25],
    [108.95, 11.45], [107.80, 10.65], [106.95, 10.35], [106.45, 9.65], [105.15, 8.60],
    [104.75, 9.15], [105.10, 10.05], [104.45, 10.40], [105.85, 10.95], [106.20, 11.65],
    [107.55, 12.20], [107.60, 14.55], [107.25, 15.85], [106.45, 16.75], [105.55, 17.95],
    [104.10, 19.35], [104.45, 20.30], [103.00, 21.10], [102.15, 22.40],
  ];

  const KEY_LANDMARKS = [
    { name: "Hà Nội", lat: 21.0285, lon: 105.8542, minZ: 4 },
    { name: "Đà Nẵng", lat: 16.0544, lon: 108.2022, minZ: 5 },
    { name: "TP.HCM", lat: 10.7769, lon: 106.7009, minZ: 4 },
    { name: "Cần Thơ", lat: 10.0342, lon: 105.7876, minZ: 6 },
    { name: "Hoàng Sa (VN)", lat: 16.5, lon: 112.0, minZ: 5 },
    { name: "Trường Sa (VN)", lat: 10.0, lon: 114.2, minZ: 5 },
    { name: "Singapore", lat: 1.3521, lon: 103.8198, minZ: 3 },
    { name: "Frankfurt (EU)", lat: 50.1109, lon: 8.6821, minZ: 2 },
    { name: "Ashburn (US)", lat: 39.0438, lon: -77.4874, minZ: 2 },
  ];

  const REGION_PRESETS = {
    global: { lat: 20, lon: 55, z: 2 },
    sea: { lat: 14.5, lon: 104.5, z: 5 },
    vn: { lat: 15.8, lon: 106.8, z: 6 },
    hcm: { lat: 10.7769, lon: 106.7009, z: 12 },
    hn: { lat: 21.0285, lon: 105.8542, z: 12 },
  };

  const state = {
    lat: 15.8,
    lon: 106.8,
    z: 6,
    layer: "worldcover_2021",
    opacity: 0.78,
    mode: "impossible_travel",
    clickTool: "inspect", // "inspect" | "drop_travel" | "drop_geofence"
    pendingPointA: null,
    customTravelResult: null,
    customGeofenceResult: null,
    selectedItem: null,
    feed: null,
    layersCatalog: null,
    tileCache: new Map(), // key -> { img, status: "loading"|"loaded"|"error" }
    tilesLoadedCount: 0,
    tilesErrorCount: 0,
    dragging: false,
    dragStartX: 0,
    dragStartY: 0,
    dragMoved: false,
    dragOriginWorldX: 0,
    dragOriginWorldY: 0,
    hitTargets: [],
    animPhase: 0,
    animId: null,
    reducedMotion: false,
    initialized: false,
  };

  const NAMED_COORDS = [
    { keys: ["ha noi", "hanoi", "hn"], name: "Hà Nội", lat: 21.0285, lon: 105.8542, z: 11 },
    { keys: ["tp hcm", "tphcm", "hcm", "ho chi minh", "sai gon", "saigon"], name: "TP. Hồ Chí Minh", lat: 10.7769, lon: 106.7009, z: 12 },
    { keys: ["da nang", "danang"], name: "Đà Nẵng", lat: 16.0544, lon: 108.2022, z: 11 },
    { keys: ["can tho", "cantho"], name: "Cần Thơ", lat: 10.0342, lon: 105.7876, z: 11 },
    { keys: ["hai phong", "haiphong"], name: "Hải Phòng", lat: 20.8449, lon: 106.6881, z: 11 },
    { keys: ["hue"], name: "Huế", lat: 16.4637, lon: 107.5909, z: 11 },
    { keys: ["nha trang", "nhatrang"], name: "Nha Trang", lat: 12.2388, lon: 109.1967, z: 11 },
    { keys: ["phu quoc", "phuquoc"], name: "Phú Quốc", lat: 10.2899, lon: 103.984, z: 10 },
    { keys: ["hoang sa", "hoangsa"], name: "Quần đảo Hoàng Sa (VN)", lat: 16.5, lon: 112.0, z: 8 },
    { keys: ["truong sa", "truongsa"], name: "Quần đảo Trường Sa (VN)", lat: 10.0, lon: 114.2, z: 8 },
    { keys: ["viet nam", "vietnam", "vn"], name: "Việt Nam", lat: 15.8, lon: 106.8, z: 6 },
    { keys: ["singapore", "sg"], name: "Singapore", lat: 1.3521, lon: 103.8198, z: 11 },
    { keys: ["tokyo", "japan", "nhat ban"], name: "Tokyo (Nhật Bản)", lat: 35.6762, lon: 139.6503, z: 10 },
    { keys: ["seoul", "korea", "han quoc"], name: "Seoul (Hàn Quốc)", lat: 37.5665, lon: 126.978, z: 10 },
    { keys: ["bangkok", "thailand", "thai lan"], name: "Bangkok (Thái Lan)", lat: 13.7563, lon: 100.5018, z: 10 },
    { keys: ["frankfurt", "eu", "germany"], name: "Frankfurt (EU)", lat: 50.1109, lon: 8.6821, z: 9 },
    { keys: ["london", "uk"], name: "London (UK)", lat: 51.5072, lon: -0.1276, z: 10 },
    { keys: ["new york", "nyc", "us", "usa"], name: "New York (US)", lat: 40.7128, lon: -74.006, z: 10 },
  ];

  function safeStr(v, fallback = "—") {
    if (v === null || v === undefined) return fallback;
    const s = String(v).trim();
    if (!s || s === "undefined" || s === "NaN" || s === "[object Object]") return fallback;
    return s;
  }

  function safeNum(v, fallback = 0) {
    const n = Number(v);
    return Number.isFinite(n) ? n : fallback;
  }

  function normSearchText(s) {
    return String(s ?? "")
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/[đĐ]/g, "d")
      .toLowerCase()
      .replace(/[^a-z0-9\s]/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  function esc(s) {
    return safeStr(s, "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  // ========================================================================
  // WEB MERCATOR EPSG:3857 PROJECTION MATH
  // ========================================================================
  function worldSize(z) {
    return 256 * Math.pow(2, z);
  }

  function lonToWorldX(lon, z) {
    return ((lon + 180) / 360) * worldSize(z);
  }

  function latToWorldY(lat, z) {
    const clamped = Math.max(-85.05112878, Math.min(85.05112878, lat));
    const rad = (clamped * Math.PI) / 180;
    const merc = Math.log(Math.tan(Math.PI / 4 + rad / 2));
    return ((1 - merc / Math.PI) / 2) * worldSize(z);
  }

  function worldXToLon(wx, z) {
    let lon = (wx / worldSize(z)) * 360 - 180;
    while (lon < -180) lon += 360;
    while (lon > 180) lon -= 360;
    return lon;
  }

  function worldYToLat(wy, z) {
    const n = Math.PI - (2 * Math.PI * wy) / worldSize(z);
    return (180 / Math.PI) * Math.atan(0.5 * (Math.exp(n) - Math.exp(-n)));
  }

  function latLonToScreen(lat, lon, canvasW, canvasH) {
    const cx = lonToWorldX(state.lon, state.z);
    const cy = latToWorldY(state.lat, state.z);
    const wx = lonToWorldX(lon, state.z);
    const wy = latToWorldY(lat, state.z);
    const ws = worldSize(state.z);
    let dx = wx - cx;
    if (dx > ws / 2) dx -= ws;
    if (dx < -ws / 2) dx += ws;
    return { x: canvasW / 2 + dx, y: canvasH / 2 + (wy - cy) };
  }

  function screenToLatLon(sx, sy, canvasW, canvasH) {
    const cx = lonToWorldX(state.lon, state.z);
    const cy = latToWorldY(state.lat, state.z);
    const wx = cx + (sx - canvasW / 2);
    const wy = Math.max(0, Math.min(worldSize(state.z), cy + (sy - canvasH / 2)));
    return { lat: worldYToLat(wy, state.z), lon: worldXToLon(wx, state.z) };
  }

  function metersToPixels(meters, lat, z) {
    const metersPerPixel = (156543.03392 * Math.cos((lat * Math.PI) / 180)) / Math.pow(2, z);
    return meters / Math.max(0.01, metersPerPixel);
  }

  // ========================================================================
  // TILE LOADER (PROXIED VIA /api/v1/sandbox/geo/tile — CSP & VERCEL SAFE)
  // ========================================================================
  function getOrRequestTile(layer, z, x, y) {
    const maxIdx = 1 << z;
    if (y < 0 || y >= maxIdx) return null;
    const normX = ((x % maxIdx) + maxIdx) % maxIdx;
    const key = `${layer}:${z}:${normX}:${y}`;
    const existing = state.tileCache.get(key);
    if (existing) return existing;

    if (state.tileCache.size > 140) {
      const oldest = state.tileCache.keys().next().value;
      if (oldest) state.tileCache.delete(oldest);
    }

    const entry = { img: new Image(), status: "loading" };
    state.tileCache.set(key, entry);
    entry.img.crossOrigin = "anonymous";
    entry.img.onload = () => {
      entry.status = "loaded";
      state.tilesLoadedCount += 1;
      updateTileStatusChip();
      renderMap();
    };
    entry.img.onerror = () => {
      entry.status = "error";
      state.tilesErrorCount += 1;
      updateTileStatusChip();
    };
    entry.img.src = `/api/v1/sandbox/geo/tile?layer=${encodeURIComponent(layer)}&z=${z}&x=${normX}&y=${y}`;
    return entry;
  }

  function updateTileStatusChip() {
    const chip = $("geoTileStatus");
    if (!chip) return;
    if (state.layer === "calm_vector") {
      chip.className = "status-chip online";
      chip.textContent = "Nền Vector Dịu Mắt (Offline 0ms)";
    } else if (state.tilesLoadedCount > 0) {
      chip.className = "status-chip online";
      chip.textContent = `ESA Terrascope Live (${state.tilesLoadedCount} tile)`;
    } else if (state.tilesErrorCount > 0) {
      chip.className = "status-chip";
      chip.textContent = "Đang dùng Vector Fallback (Mạng ESA chậm)";
    } else {
      chip.className = "status-chip";
      chip.textContent = "Đang tải tile ESA 10m…";
    }
  }

  // ========================================================================
  // CANVAS RENDERER (VECTOR BASE + ESA SATELLITE TILES + ARCS + GEO-FENCE)
  // ========================================================================
  function drawPolygon(ctx, coords, w, h, fill, stroke, lineWidth = 1) {
    if (!coords.length) return;
    ctx.beginPath();
    coords.forEach(([lon, lat], i) => {
      const pt = latLonToScreen(lat, lon, w, h);
      if (i === 0) ctx.moveTo(pt.x, pt.y);
      else ctx.lineTo(pt.x, pt.y);
    });
    ctx.closePath();
    if (fill) {
      ctx.fillStyle = fill;
      ctx.fill();
    }
    if (stroke) {
      ctx.strokeStyle = stroke;
      ctx.lineWidth = lineWidth;
      ctx.stroke();
    }
  }

  function drawVectorBase(ctx, w, h) {
    const isDark = document.body.dataset.theme === "dark";
    ctx.fillStyle = isDark ? "#131822" : "#eaf1f7";
    ctx.fillRect(0, 0, w, h);

    // Graticule grid
    const step = state.z <= 3 ? 30 : state.z <= 6 ? 5 : state.z <= 9 ? 1 : 0.25;
    ctx.strokeStyle = isDark ? "rgba(255,255,255,0.06)" : "rgba(30,79,143,0.09)";
    ctx.lineWidth = 1;
    for (let lon = -180; lon <= 180; lon += step) {
      const a = latLonToScreen(80, lon, w, h);
      const b = latLonToScreen(-70, lon, w, h);
      if (a.x < -50 || a.x > w + 50) continue;
      ctx.beginPath();
      ctx.moveTo(a.x, 0);
      ctx.lineTo(b.x, h);
      ctx.stroke();
    }
    for (let lat = -60; lat <= 75; lat += step) {
      const a = latLonToScreen(lat, state.lon, w, h);
      if (a.y < -30 || a.y > h + 30) continue;
      ctx.beginPath();
      ctx.moveTo(0, a.y);
      ctx.lineTo(w, a.y);
      ctx.stroke();
    }

    // Continents
    const landFill = isDark ? "#1e2531" : "#f5f4ef";
    const landStroke = isDark ? "#334155" : "#cbd5e1";
    for (const poly of VECTOR_POLYGONS) {
      drawPolygon(ctx, poly, w, h, landFill, landStroke, 1);
    }

    // Highlighted Vietnam S-curve mainland
    drawPolygon(
      ctx,
      VIETNAM_OUTLINE,
      w,
      h,
      isDark ? "#233044" : "#edf3ea",
      isDark ? "#60a5fa" : "#1e4f8f",
      1.35,
    );
  }

  function drawEsaTiles(ctx, w, h) {
    if (state.layer === "calm_vector") return;
    const zInt = Math.max(2, Math.min(13, Math.round(state.z)));
    const cx = lonToWorldX(state.lon, zInt);
    const cy = latToWorldY(state.lat, zInt);
    const minTileX = Math.floor((cx - w / 2) / 256);
    const maxTileX = Math.floor((cx + w / 2) / 256);
    const minTileY = Math.floor((cy - h / 2) / 256);
    const maxTileY = Math.floor((cy + h / 2) / 256);

    ctx.save();
    ctx.globalAlpha = state.opacity;
    for (let tx = minTileX; tx <= maxTileX; tx++) {
      for (let ty = minTileY; ty <= maxTileY; ty++) {
        const tile = getOrRequestTile(state.layer, zInt, tx, ty);
        if (tile && tile.status === "loaded") {
          const dx = Math.round(w / 2 + tx * 256 - cx);
          const dy = Math.round(h / 2 + ty * 256 - cy);
          ctx.drawImage(tile.img, dx, dy, 256, 256);
        }
      }
    }
    ctx.restore();
  }

  function drawGreatCircleArc(ctx, arcPoints, color, w, h, dashed = false) {
    if (!Array.isArray(arcPoints) || arcPoints.length < 2) return;
    ctx.save();
    ctx.beginPath();
    let prevX = null;
    arcPoints.forEach((pt, idx) => {
      const s = latLonToScreen(pt.lat, pt.lon, w, h);
      if (idx === 0 || (prevX !== null && Math.abs(s.x - prevX) > w * 0.6)) {
        ctx.moveTo(s.x, s.y);
      } else {
        ctx.lineTo(s.x, s.y);
      }
      prevX = s.x;
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = 2.6;
    if (dashed) ctx.setLineDash([6, 5]);
    ctx.stroke();

    // Smooth animated pulse dot along geodesic curve (disabled if prefers-reduced-motion)
    if (!state.reducedMotion && arcPoints.length >= 4) {
      const idx = Math.floor(state.animPhase * (arcPoints.length - 1));
      const p = arcPoints[Math.min(arcPoints.length - 1, idx)];
      const sp = latLonToScreen(p.lat, p.lon, w, h);
      ctx.setLineDash([]);
      ctx.beginPath();
      ctx.arc(sp.x, sp.y, 4.5, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = 1.5;
      ctx.stroke();
    }
    ctx.restore();
  }

  function drawMarker(ctx, lat, lon, color, label, w, h, hitPayload, radius = 6) {
    const pt = latLonToScreen(lat, lon, w, h);
    if (pt.x < -40 || pt.x > w + 40 || pt.y < -40 || pt.y > h + 40) return;

    ctx.save();
    ctx.beginPath();
    ctx.arc(pt.x, pt.y, radius + 3, 0, Math.PI * 2);
    ctx.fillStyle = "rgba(255,255,255,0.82)";
    ctx.fill();

    ctx.beginPath();
    ctx.arc(pt.x, pt.y, radius, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
    ctx.strokeStyle = "#111827";
    ctx.lineWidth = 1.2;
    ctx.stroke();

    if (label) {
      ctx.font = "600 12px Inter, system-ui, sans-serif";
      const tw = ctx.measureText(label).width;
      const bx = pt.x + 10;
      const by = pt.y - 10;
      ctx.fillStyle = "rgba(255,255,255,0.92)";
      ctx.strokeStyle = "rgba(17,24,39,0.22)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(bx - 4, by - 11, tw + 8, 17, 4);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "#111827";
      ctx.fillText(label, bx, by + 1);
    }
    ctx.restore();

    if (hitPayload) {
      state.hitTargets.push({ x: pt.x, y: pt.y, r: Math.max(14, radius + 8), payload: hitPayload });
    }
  }

  function drawSecurityOverlays(ctx, w, h) {
    state.hitTargets = [];
    const isDark = document.body.dataset.theme === "dark";

    // Draw reference city labels
    ctx.save();
    ctx.font = "500 11px Inter, system-ui, sans-serif";
    ctx.fillStyle = isDark ? "rgba(232,234,238,0.65)" : "rgba(17,24,39,0.58)";
    for (const lm of KEY_LANDMARKS) {
      if (state.z < lm.minZ) continue;
      const p = latLonToScreen(lm.lat, lm.lon, w, h);
      if (p.x > 10 && p.x < w - 10 && p.y > 10 && p.y < h - 10) {
        ctx.fillText(lm.name, p.x + 5, p.y - 4);
      }
    }
    ctx.restore();

    if (!state.feed || !state.feed.modes) return;
    const dangerCol = "#dc2626";
    const warnCol = "#d97706";
    const safeCol = "#059669";
    const accentCol = "#1e4f8f";

    if (state.mode === "impossible_travel") {
      const items = state.customTravelResult
        ? [state.customTravelResult]
        : state.feed.modes.impossible_travel.items || [];
      for (const item of items) {
        const col =
          item.verdict === "IMPOSSIBLE_TRAVEL_CRITICAL"
            ? dangerCol
            : item.verdict === "SUSPICIOUS_VELOCITY"
              ? warnCol
              : safeCol;
        drawGreatCircleArc(ctx, item.arcPoints, col, w, h, item.verdict === "NORMAL_TRAVEL");
        drawMarker(ctx, item.pointA.lat, item.pointA.lon, accentCol, item.pointA.label, w, h, { kind: "travel", item }, 6);
        drawMarker(ctx, item.pointB.lat, item.pointB.lon, col, `${item.pointB.label} (${item.requiredSpeedKmh} km/h)`, w, h, { kind: "travel", item }, 7);
      }
      if (state.pendingPointA) {
        drawMarker(ctx, state.pendingPointA.lat, state.pendingPointA.lon, accentCol, "Điểm A (chọn Điểm B trên bản đồ)", w, h, null, 7);
      }
    } else if (state.mode === "bts_phishing") {
      const items = state.feed.modes.bts_phishing.items || [];
      for (const bts of items) {
        const p = latLonToScreen(bts.lat, bts.lon, w, h);
        const radPx = Math.max(16, Math.min(80, metersToPixels(bts.radiusMeters, bts.lat, state.z)));
        ctx.save();
        ctx.beginPath();
        ctx.arc(p.x, p.y, radPx, 0, Math.PI * 2);
        ctx.fillStyle = "rgba(220, 38, 38, 0.16)";
        ctx.fill();
        ctx.strokeStyle = dangerCol;
        ctx.lineWidth = 1.5;
        ctx.stroke();
        ctx.restore();
        drawGreatCircleArc(ctx, bts.arcPoints, dangerCol, w, h, true);
        drawMarker(ctx, bts.lat, bts.lon, dangerCol, bts.brandSpoofed, w, h, { kind: "bts", item: bts }, 7);
        drawMarker(ctx, bts.c2Target.lat, bts.c2Target.lon, warnCol, bts.c2Target.label, w, h, { kind: "bts", item: bts }, 5);
      }
    } else if (state.mode === "pos_geofence") {
      const items = state.customGeofenceResult
        ? [state.customGeofenceResult]
        : state.feed.modes.pos_geofence.items || [];
      for (const pf of items) {
        const mPt = pf.merchantPoint || { lat: pf.merchantLat, lon: pf.merchantLon };
        const cPt = pf.customerPoint || { lat: pf.sampleScanLat, lon: pf.sampleScanLon };
        const p = latLonToScreen(mPt.lat, mPt.lon, w, h);
        const radPx = Math.max(14, Math.min(110, metersToPixels(pf.radiusMeters, mPt.lat, state.z)));
        const col = pf.verdict === "REMOTE_SPOOF_ALERT" ? dangerCol : pf.verdict === "NEARBY_DELIVERY" ? warnCol : safeCol;

        ctx.save();
        ctx.beginPath();
        ctx.arc(p.x, p.y, radPx, 0, Math.PI * 2);
        ctx.fillStyle = pf.verdict === "REMOTE_SPOOF_ALERT" ? "rgba(220,38,38,0.14)" : "rgba(5,150,105,0.16)";
        ctx.fill();
        ctx.strokeStyle = col;
        ctx.lineWidth = 1.6;
        ctx.stroke();
        ctx.restore();

        if (pf.arcPoints && pf.distanceMeters > pf.radiusMeters) {
          drawGreatCircleArc(ctx, pf.arcPoints, col, w, h, true);
        }
        drawMarker(ctx, mPt.lat, mPt.lon, accentCol, pf.merchantName || pf.shopName, w, h, { kind: "geofence", item: pf }, 7);
        drawMarker(ctx, cPt.lat, cPt.lon, col, `Quét QR (${pf.verdict})`, w, h, { kind: "geofence", item: pf }, 6);
      }
    } else if (state.mode === "nd13_sovereignty") {
      const items = state.feed.modes.nd13_sovereignty.items || [];
      for (const route of items) {
        const col = route.severity === "CRITICAL" ? dangerCol : route.severity === "MEDIUM" ? warnCol : safeCol;
        drawGreatCircleArc(ctx, route.arcPoints, col, w, h, route.severity === "CRITICAL");
        drawMarker(ctx, route.origin.lat, route.origin.lon, accentCol, "VN Data Center", w, h, { kind: "sovereignty", item: route }, 7);
        drawMarker(ctx, route.destination.lat, route.destination.lon, col, route.destination.label, w, h, { kind: "sovereignty", item: route }, 6);
      }
    }
  }

  function renderMap() {
    const canvas = $("geoMapCanvas");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 40 || rect.height < 40) return;

    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const targetW = Math.round(rect.width * dpr);
    const targetH = Math.round(rect.height * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }

    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    drawVectorBase(ctx, rect.width, rect.height);
    drawEsaTiles(ctx, rect.width, rect.height);
    drawSecurityOverlays(ctx, rect.width, rect.height);

    if ($("geoZoomIndicator")) {
      $("geoZoomIndicator").textContent = `Zoom ${state.z} · ${state.lat.toFixed(3)}°, ${state.lon.toFixed(3)}°`;
    }
  }

  function startAnimationLoop() {
    if (state.reducedMotion || state.animId) return;
    let lastTs = 0;
    const tick = (ts) => {
      state.animId = requestAnimationFrame(tick);
      if (ts - lastTs < 65) return;
      lastTs = ts;
      const panel = $("panelGeoMap");
      if (!panel || !panel.classList.contains("active")) return;
      state.animPhase = (state.animPhase + 0.025) % 1;
      renderMap();
    };
    state.animId = requestAnimationFrame(tick);
  }

  // ========================================================================
  // DETAIL INSPECTOR & SOC ESCALATION
  // ========================================================================
  function showSelectedDetail(entry) {
    state.selectedItem = entry;
    const box = $("geoDetailCard");
    if (!box) return;
    box.classList.remove("hidden");

    const { kind, item } = entry;
    let title = "";
    let verdict = "";
    let tone = "safe";
    let rows = [];
    let summary = "";
    let esaTile = "";

    if (kind === "travel") {
      title = `${item.pointA.label} → ${item.pointB.label}`;
      verdict = item.verdict;
      tone = item.verdict === "IMPOSSIBLE_TRAVEL_CRITICAL" ? "danger" : item.verdict === "SUSPICIOUS_VELOCITY" ? "warn" : "safe";
      esaTile = `${item.pointA.esaTileCode} → ${item.pointB.esaTileCode}`;
      summary = item.advice;
      rows = [
        ["Khoảng cách Haversine", `${item.distanceKm} km`],
        ["Thời gian giữa 2 phiên", `${item.elapsedMinutes} phút`],
        ["Tốc độ yêu cầu", `${Number(item.requiredSpeedKmh).toLocaleString("vi-VN")} km/h`],
        ["Mã Tile ESA 3×3° (S3 COG)", esaTile],
        ["Audit SHA-256", String(item.auditHash || "—").slice(0, 22) + "…"],
      ];
    } else if (kind === "bts") {
      title = item.name;
      verdict = `FAKE BTS · ${item.severity}`;
      tone = "danger";
      esaTile = item.esaTileCode;
      summary = item.detail;
      rows = [
        ["Thương hiệu bị giả mạo", item.brandSpoofed],
        ["Tọa độ trạm phát", `${item.lat.toFixed(4)}°, ${item.lon.toFixed(4)}°`],
        ["Bán kính ảnh hưởng", `${item.radiusMeters} m`],
        ["Mã Tile ESA 3×3°", esaTile],
      ];
    } else if (kind === "geofence") {
      title = item.merchantName || item.shopName;
      verdict = item.verdict;
      tone = item.verdict === "REMOTE_SPOOF_ALERT" ? "danger" : item.verdict === "NEARBY_DELIVERY" ? "warn" : "safe";
      esaTile = item.merchantPoint?.esaTileCode || "N09E105";
      summary = item.advice;
      rows = [
        ["Bán kính Geo-Fence quán", `${item.radiusMeters} m`],
        ["Khoảng cách thực tế quét QR", `${Number(item.distanceMeters).toLocaleString("vi-VN")} m (${item.distanceKm} km)`],
        ["Mã Tile ESA 3×3°", `${item.merchantPoint?.esaTileCode || "—"} → ${item.customerPoint?.esaTileCode || "—"}`],
        ["Audit SHA-256", String(item.auditHash || "—").slice(0, 22) + "…"],
      ];
    } else if (kind === "sovereignty") {
      title = item.name;
      verdict = item.complianceStatus;
      tone = item.severity === "CRITICAL" ? "danger" : item.severity === "MEDIUM" ? "warn" : "safe";
      esaTile = "N21E105";
      summary = item.legalNote;
      rows = [
        ["Điểm xuất phát", item.origin.label],
        ["Cụm máy chủ đích", item.destination.label],
        ["Khoảng cách tuyến dữ liệu", `${item.distanceKm} km`],
        ["Tuân thủ NĐ 13 / NĐ 53", item.complianceStatus],
      ];
    }

    $("geoDetailBanner").className = `verdict-banner ${tone}`;
    $("geoDetailTitle").textContent = title;
    $("geoDetailVerdict").textContent = verdict;
    $("geoDetailSummary").textContent = summary;
    $("geoDetailRows").innerHTML = rows
      .map(([k, v]) => `<div class="geo-kv"><span>${esc(k)}</span><strong class="mono">${esc(v)}</strong></div>`)
      .join("");
    $("geoSocResult").classList.add("hidden");
  }

  async function escalateSelectedToSoc() {
    if (!state.selectedItem) return;
    const btn = $("btnGeoEscalateSoc");
    const out = $("geoSocResult");
    if (btn && btn.dataset.busy === "1") return;
    const origText = btn ? btn.textContent : "";
    if (btn) {
      btn.dataset.busy = "1";
      btn.disabled = true;
      btn.classList.add("is-loading");
      btn.textContent = "Đang đẩy SOC...";
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const title = safeStr($("geoDetailTitle")?.textContent, "Cảnh báo Địa Lý ESA");
      const summary = safeStr($("geoDetailSummary")?.textContent, "");
      const res = await fetch("/api/v1/sandbox/geo/escalate-soc", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ title, summary, severity: "CRITICAL" }),
        signal: controller.signal,
      });
      const json = await res.json().catch(() => null);
      if (out) {
        out.classList.remove("hidden");
        if (!res.ok || !json) {
          out.className = "info-banner danger";
          out.textContent = `⚠️ Không thể đẩy cảnh báo sang SOC (HTTP ${res.status}).`;
        } else {
          out.className = "info-banner";
          out.textContent = `${safeStr(json.message, "Đã đẩy cảnh báo sang SOC :4004.")} · SHA-256: ${safeStr(json.auditHash, "—").slice(0, 18)}…`;
        }
      }
    } catch {
      if (out) {
        out.classList.remove("hidden");
        out.className = "info-banner danger";
        out.textContent = "⚠️ Lỗi kết nối khi đẩy cảnh báo sang SOC :4004.";
      }
    } finally {
      clearTimeout(timer);
      if (btn) {
        btn.textContent = origText;
        btn.classList.remove("is-loading");
        delete btn.dataset.busy;
        btn.disabled = false;
      }
    }
  }

  // ========================================================================
  // MODE PRESETS & INTERACTIVE CLICK PINNING
  // ========================================================================
  function renderModePresets() {
    const mount = $("geoPresetList");
    if (!mount || !state.feed) return;
    if (state.mode === "impossible_travel") {
      const items = state.feed.modes.impossible_travel.items || [];
      mount.innerHTML = items
        .map(
          (it) => `<button type="button" class="quick-btn ${it.verdict === "NORMAL_TRAVEL" ? "" : "danger"}" data-travel-id="${esc(it.id)}">${esc(it.title)}</button>`,
        )
        .join("");
      mount.querySelectorAll("[data-travel-id]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const found = items.find((x) => x.id === btn.dataset.travelId);
          if (!found) return;
          state.customTravelResult = found;
          state.pendingPointA = null;
          const midLat = (found.pointA.lat + found.pointB.lat) / 2;
          const midLon = (found.pointA.lon + found.pointB.lon) / 2;
          state.lat = midLat;
          state.lon = midLon;
          state.z = found.distanceKm > 5000 ? 2 : found.distanceKm > 500 ? 5 : found.distanceKm > 50 ? 7 : 11;
          showSelectedDetail({ kind: "travel", item: found });
          renderMap();
        });
      });
    } else if (state.mode === "bts_phishing") {
      const items = state.feed.modes.bts_phishing.items || [];
      mount.innerHTML = items
        .map((it) => `<button type="button" class="quick-btn danger" data-bts-id="${esc(it.id)}">${esc(it.name)}</button>`)
        .join("");
      mount.querySelectorAll("[data-bts-id]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const found = items.find((x) => x.id === btn.dataset.btsId);
          if (!found) return;
          state.lat = found.lat;
          state.lon = found.lon;
          state.z = 8;
          showSelectedDetail({ kind: "bts", item: found });
          renderMap();
        });
      });
    } else if (state.mode === "pos_geofence") {
      const items = state.feed.modes.pos_geofence.items || [];
      mount.innerHTML = items
        .map(
          (it) => `<button type="button" class="quick-btn ${it.verdict === "REMOTE_SPOOF_ALERT" ? "danger" : ""}" data-pos-id="${esc(it.id)}">${esc(it.shopName)} (${esc(it.verdict)})</button>`,
        )
        .join("");
      mount.querySelectorAll("[data-pos-id]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const found = items.find((x) => x.id === btn.dataset.posId);
          if (!found) return;
          state.customGeofenceResult = null;
          state.lat = found.merchantLat;
          state.lon = found.merchantLon;
          state.z = found.verdict === "REMOTE_SPOOF_ALERT" ? 6 : 12;
          showSelectedDetail({ kind: "geofence", item: found });
          renderMap();
        });
      });
    } else if (state.mode === "nd13_sovereignty") {
      const items = state.feed.modes.nd13_sovereignty.items || [];
      mount.innerHTML = items
        .map(
          (it) => `<button type="button" class="quick-btn ${it.severity === "CRITICAL" ? "danger" : it.severity === "MEDIUM" ? "warn" : ""}" data-sov-id="${esc(it.id)}">${esc(it.name)}</button>`,
        )
        .join("");
      mount.querySelectorAll("[data-sov-id]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const found = items.find((x) => x.id === btn.dataset.sovId);
          if (!found) return;
          state.lat = (found.origin.lat + found.destination.lat) / 2;
          state.lon = (found.origin.lon + found.destination.lon) / 2;
          state.z = found.distanceKm > 5000 ? 2 : 5;
          showSelectedDetail({ kind: "sovereignty", item: found });
          renderMap();
        });
      });
    }
  }

  async function handleMapClick(sx, sy, w, h) {
    // 1. If interactive pin-drop tool is active
    const coord = screenToLatLon(sx, sy, w, h);

    if (state.clickTool === "drop_travel") {
      if (!state.pendingPointA) {
        state.pendingPointA = { lat: Number(coord.lat.toFixed(4)), lon: Number(coord.lon.toFixed(4)) };
        $("geoClickToolHint").textContent = `Đã ghim Điểm A (${state.pendingPointA.lat}°, ${state.pendingPointA.lon}°). Hãy bấm vị trí Điểm B để tính Haversine!`;
        renderMap();
        return;
      }
      const pA = state.pendingPointA;
      state.pendingPointA = null;
      try {
        const res = await fetch("/api/v1/sandbox/geo/analyze-travel", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            lat1: pA.lat,
            lon1: pA.lon,
            label1: `Ghim A (${pA.lat}°, ${pA.lon}°)`,
            lat2: Number(coord.lat.toFixed(4)),
            lon2: Number(coord.lon.toFixed(4)),
            label2: `Ghim B (${coord.lat.toFixed(4)}°, ${coord.lon.toFixed(4)}°)`,
            elapsedMinutes: 8,
          }),
        });
        const json = await res.json().catch(() => null);
        if (res.ok && json && json.success) {
          state.mode = "impossible_travel";
          state.customTravelResult = json;
          if ($("geoClickToolHint")) $("geoClickToolHint").textContent = "Đã hoàn tất phân tích Impossible Travel 2 điểm vừa thả ghim.";
          showSelectedDetail({ kind: "travel", item: json });
          renderMap();
        } else if ($("geoClickToolHint")) {
          $("geoClickToolHint").textContent = "⚠️ Không thể tính Impossible Travel cho 2 điểm này. Vui lòng thử lại.";
        }
      } catch {
        if ($("geoClickToolHint")) $("geoClickToolHint").textContent = "⚠️ Lỗi kết nối API phân tích Impossible Travel.";
      }
      return;
    }

    if (state.clickTool === "drop_geofence") {
      try {
        const res = await fetch("/api/v1/sandbox/geo/verify-pos-geofence", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            merchantName: "Tiệm Cà Phê VietShield · Quận 1 (Mô phỏng)",
            merchantLat: 10.7769,
            merchantLon: 106.7009,
            customerLat: Number(coord.lat.toFixed(4)),
            customerLon: Number(coord.lon.toFixed(4)),
            radiusMeters: 150,
          }),
        });
        const json = await res.json().catch(() => null);
        if (res.ok && json && json.success) {
          state.mode = "pos_geofence";
          state.customGeofenceResult = json;
          if ($("geoClickToolHint")) {
            $("geoClickToolHint").textContent = `Đã đối chiếu điểm quét QR (${coord.lat.toFixed(4)}°, ${coord.lon.toFixed(4)}°) so với Geo-Fence Quán Q.1!`;
          }
          showSelectedDetail({ kind: "geofence", item: json });
          renderMap();
        } else if ($("geoClickToolHint")) {
          $("geoClickToolHint").textContent = "⚠️ Không thể kiểm tra POS Geo-Fence cho tọa độ này.";
        }
      } catch {
        if ($("geoClickToolHint")) $("geoClickToolHint").textContent = "⚠️ Lỗi kết nối API kiểm tra POS Geo-Fence.";
      }
      return;
    }

    // 2. Hit-test markers on screen
    for (const target of state.hitTargets) {
      const dist = Math.hypot(sx - target.x, sy - target.y);
      if (dist <= target.r) {
        showSelectedDetail(target.payload);
        return;
      }
    }
  }

  // ========================================================================
  // BOOTSTRAP DATA & CANVAS EVENTS
  // ========================================================================
  async function loadGeoBootstrap() {
    try {
      const [layersRes, feedRes] = await Promise.all([
        fetch("/api/v1/sandbox/geo/layers"),
        fetch("/api/v1/sandbox/geo/global-intel-feed"),
      ]);
      const layersJson = await layersRes.json();
      const feedJson = await feedRes.json();
      state.layersCatalog = layersJson;
      state.feed = feedJson;

      if (layersJson.attribution && $("geoAttributionBar")) {
        $("geoAttributionBar").textContent = layersJson.attribution;
      }
      if (Array.isArray(layersJson.landCoverLegend) && $("geoLegendGrid")) {
        $("geoLegendGrid").innerHTML = layersJson.landCoverLegend
          .map(
            (c) => `<div class="legend-chip"><span class="legend-swatch" style="background:${esc(c.color)}"></span><span>${c.code} · ${esc(c.nameVi)}</span></div>`,
          )
          .join("");
      }

      renderModePresets();
      const firstTravel = feedJson.modes?.impossible_travel?.items?.[0];
      if (firstTravel) {
        state.customTravelResult = firstTravel;
        showSelectedDetail({ kind: "travel", item: firstTravel });
      }
      renderMap();
    } catch {
      renderMap();
    }
  }

  function setLegendOpen(open) {
    const drawer = $("geoLegendDrawer");
    const btn = $("btnGeoToggleLegend");
    if (!drawer || !btn) return;
    drawer.classList.toggle("hidden", !open);
    btn.setAttribute("aria-expanded", String(open));
    btn.textContent = open ? "Đóng chú giải 11 lớp ESA ✕" : "Chú giải 11 lớp ESA";
  }

  function bindCanvasInteractions() {
    const canvas = $("geoMapCanvas");
    if (!canvas) return;

    canvas.addEventListener("mousedown", (e) => {
      setLegendOpen(false);
      state.dragging = true;
      state.dragMoved = false;
      state.dragStartX = e.clientX;
      state.dragStartY = e.clientY;
      state.dragOriginWorldX = lonToWorldX(state.lon, state.z);
      state.dragOriginWorldY = latToWorldY(state.lat, state.z);
    });

    window.addEventListener("mousemove", (e) => {
      if (!state.dragging) return;
      const dx = e.clientX - state.dragStartX;
      const dy = e.clientY - state.dragStartY;
      if (Math.hypot(dx, dy) > 4) state.dragMoved = true;
      const nextWx = state.dragOriginWorldX - dx;
      const nextWy = Math.max(0, Math.min(worldSize(state.z), state.dragOriginWorldY - dy));
      state.lon = worldXToLon(nextWx, state.z);
      state.lat = worldYToLat(nextWy, state.z);
      renderMap();
    });

    window.addEventListener("mouseup", (e) => {
      if (!state.dragging) return;
      state.dragging = false;
      if (!state.dragMoved) {
        const rect = canvas.getBoundingClientRect();
        handleMapClick(e.clientX - rect.left, e.clientY - rect.top, rect.width, rect.height);
      }
    });

    canvas.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        const delta = e.deltaY < 0 ? 1 : -1;
        const nextZ = Math.max(2, Math.min(13, state.z + delta));
        if (nextZ !== state.z) {
          state.z = nextZ;
          renderMap();
        }
      },
      { passive: false },
    );

    // Touch pan & tap support for mobile screens
    canvas.addEventListener(
      "touchstart",
      (e) => {
        if (e.touches.length !== 1) return;
        const t = e.touches[0];
        setLegendOpen(false);
        state.dragging = true;
        state.dragMoved = false;
        state.dragStartX = t.clientX;
        state.dragStartY = t.clientY;
        state.dragOriginWorldX = lonToWorldX(state.lon, state.z);
        state.dragOriginWorldY = latToWorldY(state.lat, state.z);
      },
      { passive: true },
    );

    canvas.addEventListener(
      "touchmove",
      (e) => {
        if (!state.dragging || e.touches.length !== 1) return;
        const t = e.touches[0];
        const dx = t.clientX - state.dragStartX;
        const dy = t.clientY - state.dragStartY;
        if (Math.hypot(dx, dy) > 4) state.dragMoved = true;
        const nextWx = state.dragOriginWorldX - dx;
        const nextWy = Math.max(0, Math.min(worldSize(state.z), state.dragOriginWorldY - dy));
        state.lon = worldXToLon(nextWx, state.z);
        state.lat = worldYToLat(nextWy, state.z);
        renderMap();
      },
      { passive: true },
    );

    canvas.addEventListener("touchend", (e) => {
      if (!state.dragging) return;
      state.dragging = false;
      if (!state.dragMoved && e.changedTouches.length > 0) {
        const t = e.changedTouches[0];
        const rect = canvas.getBoundingClientRect();
        handleMapClick(t.clientX - rect.left, t.clientY - rect.top, rect.width, rect.height);
      }
    });
  }

  function jumpToCoordinateOrPlace(rawInput) {
    const raw = String(rawInput ?? "").trim();
    const hint = $("geoClickToolHint");
    if (!raw) {
      if (hint) hint.textContent = "⚠️ Nhập tọa độ 'lat, lon' (vd: 16.0544, 108.2022) hoặc tên thành phố (Hà Nội, Đà Nẵng, Singapore, Tokyo).";
      return;
    }

    const coordMatch = raw.match(/^\s*(-?\d+(?:\.\d+)?)\s*[,;\s]\s*(-?\d+(?:\.\d+)?)\s*$/);
    if (coordMatch) {
      const lat = Number(coordMatch[1]);
      const lon = Number(coordMatch[2]);
      if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -85 || lat > 85 || lon < -180 || lon > 180) {
        if (hint) hint.textContent = "⚠️ Tọa độ ngoài phạm vi hợp lệ (Vĩ độ -85..85, Kinh độ -180..180).";
        return;
      }
      state.lat = lat;
      state.lon = lon;
      state.z = Math.max(state.z, 10);
      if (hint) hint.textContent = `Đã định vị tới tọa độ ${lat.toFixed(4)}°, ${lon.toFixed(4)}° (Zoom ${state.z}).`;
      renderMap();
      return;
    }

    const norm = normSearchText(raw);
    const place = NAMED_COORDS.find((p) => p.keys.some((k) => norm.includes(k)));
    if (place) {
      state.lat = place.lat;
      state.lon = place.lon;
      state.z = place.z;
      if (hint) hint.textContent = `Đã định vị tới ${place.name} (${place.lat.toFixed(4)}°, ${place.lon.toFixed(4)}°).`;
      renderMap();
      return;
    }

    if (hint) hint.textContent = `⚠️ Không nhận diện được '${raw}'. Hãy thử tọa độ '10.7769, 106.7009' hoặc 'Đà Nẵng', 'Hà Nội', 'Singapore', 'Tokyo'.`;
  }

  function initGeoMap() {
    if (state.initialized) return;
    state.initialized = true;
    state.reducedMotion = Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

    // Layer switcher
    $("geoLayerSelect").addEventListener("change", (e) => {
      state.layer = e.target.value;
      state.tilesLoadedCount = 0;
      state.tilesErrorCount = 0;
      updateTileStatusChip();
      renderMap();
    });

    // Opacity slider (40% - 100%)
    $("geoOpacitySlider").addEventListener("input", (e) => {
      const pct = Number(e.target.value || 78);
      state.opacity = pct / 100;
      $("geoOpacityVal").textContent = `${pct}%`;
      renderMap();
    });

    // Zoom + / -
    $("btnGeoZoomIn").addEventListener("click", () => {
      state.z = Math.min(13, state.z + 1);
      renderMap();
    });
    $("btnGeoZoomOut").addEventListener("click", () => {
      state.z = Math.max(2, state.z - 1);
      renderMap();
    });

    // 5 Quick Region Focus buttons
    [
      ["btnGeoRegGlobal", "global"],
      ["btnGeoRegSea", "sea"],
      ["btnGeoRegVn", "vn"],
      ["btnGeoRegHcm", "hcm"],
      ["btnGeoRegHn", "hn"],
    ].forEach(([id, key]) => {
      $(id).addEventListener("click", () => {
        const p = REGION_PRESETS[key];
        state.lat = p.lat;
        state.lon = p.lon;
        state.z = p.z;
        renderMap();
      });
    });

    // 4 Security Intelligence Modes
    document.querySelectorAll("[data-geo-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.mode = btn.dataset.geoMode;
        state.customTravelResult = null;
        state.customGeofenceResult = null;
        state.pendingPointA = null;
        document.querySelectorAll("[data-geo-mode]").forEach((b) => b.classList.toggle("active", b === btn));
        if (state.mode === "nd13_sovereignty") {
          state.lat = 25;
          state.lon = 45;
          state.z = 2;
        } else {
          state.lat = 15.8;
          state.lon = 106.8;
          state.z = 6;
        }
        renderModePresets();
        renderMap();
      });
    });

    // Interactive Click Pin-Drop Modes
    $("btnGeoToolInspect").addEventListener("click", () => {
      state.clickTool = "inspect";
      state.pendingPointA = null;
      $("geoClickToolHint").textContent = "Chế độ xem: bấm vào ghim/cung trên bản đồ để xem thông số GPS & mã tile ESA.";
      renderMap();
    });
    $("btnGeoToolDropTravel").addEventListener("click", () => {
      state.clickTool = "drop_travel";
      state.mode = "impossible_travel";
      state.pendingPointA = null;
      $("geoClickToolHint").textContent = "Bấm 2 vị trí bất kỳ trên bản đồ (Điểm A → Điểm B) để tính tốc độ Haversine & cung bay 24 điểm!";
    });
    $("btnGeoToolDropGeofence").addEventListener("click", () => {
      state.clickTool = "drop_geofence";
      state.mode = "pos_geofence";
      state.lat = 10.7769;
      state.lon = 106.7009;
      state.z = 12;
      $("geoClickToolHint").textContent = "Bấm 1 điểm trên bản đồ TP.HCM để kiểm tra vị trí quét QR so với Geo-Fence Quán Q.1 (150m)!";
      renderMap();
    });

    // Legend toggle (2nd click, close icon, outside click, Escape, or canvas pan closes smoothly)
    $("btnGeoToggleLegend").addEventListener("click", (e) => {
      e.stopPropagation();
      const drawer = $("geoLegendDrawer");
      const isOpen = Boolean(drawer && !drawer.classList.contains("hidden"));
      setLegendOpen(!isOpen);
    });
    $("btnGeoCloseLegend").addEventListener("click", (e) => {
      e.stopPropagation();
      setLegendOpen(false);
    });
    $("geoLegendDrawer").addEventListener("click", (e) => {
      e.stopPropagation();
    });
    document.addEventListener("click", (e) => {
      const drawer = $("geoLegendDrawer");
      const btn = $("btnGeoToggleLegend");
      if (!drawer || drawer.classList.contains("hidden")) return;
      if (drawer.contains(e.target) || (btn && btn.contains(e.target))) return;
      setLegendOpen(false);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") setLegendOpen(false);
    });
    $("btnGeoEscalateSoc").addEventListener("click", escalateSelectedToSoc);

    $("formGeoCoordJump")?.addEventListener("submit", (e) => {
      e.preventDefault();
      jumpToCoordinateOrPlace($("geoCoordInput")?.value || "");
    });
    $("geoCoordInput")?.addEventListener("keydown", (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Enter") {
        e.preventDefault();
        jumpToCoordinateOrPlace($("geoCoordInput")?.value || "");
      }
    });
    $("btnGeoCoordJump")?.addEventListener("click", () => {
      // handled via form submit; ensures explicit reference for static DOM integrity
    });

    bindCanvasInteractions();
    window.addEventListener("resize", renderMap);
    updateTileStatusChip();
    loadGeoBootstrap();
    startAnimationLoop();
  }

  // Expose resize/activate hook so sandbox-app.js can trigger clean canvas resize when Tab 4 opens
  window.__activateEsaWorldCoverMap = () => {
    if (!state.initialized) initGeoMap();
    setTimeout(renderMap, 40);
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initGeoMap);
  } else {
    initGeoMap();
  }
})();
