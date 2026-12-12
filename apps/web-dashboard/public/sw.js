const CACHE_NAME = "trustshield-pwa-2026-v16";
const OFFLINE_URL = "/offline.html";

const APP_SHELL = [
  "/",
  "/index.html",
  "/landing.html",
  "/offline.html",
  "/styles.css",
  "/styles.css?v=13",
  "/manifest.webmanifest",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
  "/icons/icon-maskable-512.png",
  "/icons/apple-touch-icon-180.png",
  "/ai-key-sync.js",
  "/ai-key-hub.js",
  "/ui-shell.js",
  "/mobile-install.js",
  "/app.js",
  "/ela-xray.js",
  "/graph-visualizer.js",
  "/voice-radar.js",
  "/redteam-arena.js",
  "/enterprise-suite-ui.js",
  "/citizen-super-ui.js",
  "/pitch-tour.js",
  "/honeypot-ui.js",
  "/threat-map.js",
  "/senior-voice-mode.js",
  "/nextgen-enterprise-ui.js",
  "/bec-biometrics-ui.js",
  "/warroom-canvas.js",
  "/crypto-visual-lab.js",
  "/omega-citizen-ui.js",
  "/i18n-engine.js",
  "/motion-polish.js",
  "/unified-apps.js",
  "/user-guide.js",
  "/pii-detector.js",
  "/face-biometric.js",
  "/pii-shield.js",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => Promise.allSettled(APP_SHELL.map((url) => cache.add(url))))
      .catch(() => undefined),
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))),
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Network-First & NEVER cache sensitive APIs, webhooks, SSE streams, or auth endpoints
  if (
    url.pathname.startsWith("/api/") ||
    url.pathname.startsWith("/v1/") ||
    url.pathname.startsWith("/webhook/") ||
    req.headers.get("accept")?.includes("text/event-stream")
  ) {
    event.respondWith(
      fetch(req).catch(
        () =>
          new Response(
            JSON.stringify({
              success: false,
              offline: true,
              error: {
                code: "OFFLINE_NETWORK",
                message: "Thiết bị đang ngoại tuyến. Hãy kiểm tra kết nối mạng hoặc mở danh bạ khẩn cấp offline.",
              },
            }),
            { status: 503, headers: { "content-type": "application/json; charset=utf-8" } },
          ),
      ),
    );
    return;
  }

  // Page navigations: Network-First -> cached page -> offline.html emergency hotline sheet
  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res.ok) {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((c) => c.put(req, copy)).catch(() => undefined);
          }
          return res;
        })
        .catch(async () => {
          const cached = await caches.match(req);
          if (cached) return cached;
          const offline = await caches.match(OFFLINE_URL);
          if (offline) return offline;
          return new Response("Đang mất kết nối mạng. Vui lòng thử lại.", {
            status: 503,
            headers: { "content-type": "text/plain; charset=utf-8" },
          });
        }),
    );
    return;
  }

  // Static App Shell (CSS, JS, fonts, icons): Stale-While-Revalidate for instant mobile boot
  event.respondWith(
    caches.match(req).then((cached) => {
      const networkFetch = fetch(req)
        .then((res) => {
          if (res && res.ok) {
            const copy = res.clone();
            caches.open(CACHE_NAME).then((c) => c.put(req, copy)).catch(() => undefined);
          }
          return res;
        })
        .catch(() => cached);
      return cached || networkFetch;
    }),
  );
});
