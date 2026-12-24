// Homeberry Hub PWA Service Worker — caches ONLY static app-shell assets.
// Never caches /admin/* API responses, credentials, pairing codes, or encrypted backups.
const SHELL_CACHE = "homeberry-hub-shell-v2";
const SHELL_ASSETS = [
  "/",
  "/manifest.webmanifest",
  "/admin/app.css",
  "/admin/app.js",
  "/admin/brand.js",
  "/admin/pwa.js",
  "/admin/favicon.svg?v=2",
  "/admin/brand-mark.svg?v=2",
  "/admin/icon-192.png?v=2",
  "/admin/icon-512.png?v=2",
  "/admin/apple-touch-icon.png?v=2"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(SHELL_CACHE)
      .then((cache) => cache.addAll(SHELL_ASSETS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((key) => key !== SHELL_CACHE)
            .map((key) => caches.delete(key))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Never cache dynamic API, auth, pairing, or backup endpoints.
  if (!SHELL_ASSETS.includes(url.pathname) && !SHELL_ASSETS.includes(url.pathname + url.search)) return;

  // Network-first for shell assets so Hub self-updates immediately serve fresh UI,
  // with cache fallback when momentarily reconnecting during a Hub restart.
  event.respondWith(
    fetch(req)
      .then((response) => {
        if (response.ok && response.type === "basic") {
          const clone = response.clone();
          caches.open(SHELL_CACHE).then((cache) => cache.put(req, clone));
        }
        return response;
      })
      .catch(() => caches.match(req))
  );
});
