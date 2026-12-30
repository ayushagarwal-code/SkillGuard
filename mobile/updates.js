"use strict";
(function () {
  // Native packaged assets are never auto-updated from the web.
  if (window.Capacitor && typeof window.Capacitor.isNativePlatform === "function" && window.Capacitor.isNativePlatform()) return;
  if (!("serviceWorker" in navigator)) return;
  const status = document.getElementById("release-update-ready");
  const apply = document.getElementById("release-update-apply");
  const later = document.getElementById("release-update-later");
  if (!status || !apply || !later) return;
  let chosen = false;
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    // Never reload a tab which did not explicitly request the update.
    if (chosen) window.location.reload();
  });
  navigator.serviceWorker.ready.then(reg => {
    const offer = () => { if (reg.waiting && navigator.serviceWorker.controller) status.hidden = false; };
    offer();
    reg.addEventListener("updatefound", () => {
      const installing = reg.installing;
      if (installing) installing.addEventListener("statechange", offer);
    });
    apply.addEventListener("click", () => {
      if (!reg.waiting || !window.confirm("Save or export any unfinished work first. Apply update and reload now?")) return;
      chosen = true;
      reg.waiting.postMessage({type: "APPLY_UPDATE"});
    });
    later.addEventListener("click", () => { status.hidden = true; });
  }).catch(() => {});
})();
