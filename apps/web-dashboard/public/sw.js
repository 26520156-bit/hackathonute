const CACHE_NAME = "ai-defense-shield-2026-v8";
const APP_SHELL = [
  "/",
  "/index.html",
  "/styles.css",
  "/ui-shell.js",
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
  "/manifest.webmanifest",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL)).catch(() => undefined),
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))),
    ),
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  // Tệp từ máy chủ khác (video, phông của /landing) để trình duyệt tự tải; tải qua đây sẽ vướng connect-src của CSP.
  if (url.origin !== self.location.origin) return;
  // Never cache API calls, webhooks, or SSE streams
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/v1/") || event.request.method !== "GET") {
    return;
  }
  event.respondWith(
    fetch(event.request)
      .then((res) => {
        const clone = res.clone();
        caches.open(CACHE_NAME).then((c) => c.put(event.request, clone)).catch(() => undefined);
        return res;
      })
      .catch(() => caches.match(event.request)),
  );
});
