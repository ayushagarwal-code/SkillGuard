"use strict";

/* SkillGuard Mobile v1.0.4 — 100% offline cache-first service worker. */

const CACHE_NAME = "skillguard-mobile-v1.0.4-r3-g1";
const PRECACHE_ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./guide.css",
  "./guide.js",
  "./theme.js",
  "./rules.js",
  "./scanner.js",
  "./store.js",
  "./app.js",
  "./updates.js",
  "./manifest.webmanifest",
  "./icons/icon.svg",
  "./icons/icon-192.png",
  "./icons/icon-512.png",
  "./icons/icon-maskable.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE_ASSETS))
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((key) => key.startsWith("skillguard-mobile-") && key !== CACHE_NAME)
            .map((key) => caches.delete(key))
        )
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  let reqUrl;
  try {
    reqUrl = new URL(req.url);
  } catch (_err) {
    return;
  }

  /* Strict same-origin only: never proxy or fetch external origins. */
  if (reqUrl.origin !== self.location.origin || !reqUrl.href.startsWith(self.registration.scope)) return;

  event.respondWith(
    caches.open(CACHE_NAME).then(cache => cache.match(req, { ignoreSearch: true })).then((cached) => {
      if (cached) return cached;

      return fetch(req)
        .then((response) => {
          if (response && response.status === 200 && response.type === "basic") {
            const copy = response.clone();
            caches.open(CACHE_NAME).then((cache) => {
              cache.put(req, copy).catch(() => {});
            });
          }
          return response;
        })
        .catch(() => {
          if (req.mode === "navigate") {
            return caches.open(CACHE_NAME).then(cache => cache.match("./index.html"));
          }
          return new Response("Offline", { status: 503, statusText: "Offline" });
        });
    })
  );
});

self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "APPLY_UPDATE") event.waitUntil(self.skipWaiting());
});
