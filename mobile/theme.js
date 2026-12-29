/* Zero-FOUC same-origin theme initializer for SkillGuard Mobile. */
(function () {
  "use strict";
  var STORAGE_KEY = "skillguard-mobile-theme";
  var VALID = { dark: true, light: true };
  var THEME_COLORS = { dark: "#111214", light: "#f7f6f3" };

  function readTheme() {
    try {
      var saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved && VALID[saved]) {
        return saved;
      }
    } catch (_err) {
      /* Ignore restricted storage access. */
    }
    return "dark";
  }

  function applyTheme(theme) {
    var next = VALID[theme] ? theme : "dark";
    document.documentElement.setAttribute("data-theme", next);
    var meta = document.getElementById("meta-theme-color");
    if (meta) {
      meta.setAttribute("content", THEME_COLORS[next]);
    }
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch (_err) {
      /* Ignore storage quota errors. */
    }
    return next;
  }

  applyTheme(readTheme());
  window.SkillGuardTheme = {
    get: readTheme,
    set: applyTheme,
    toggle: function () {
      var current = document.documentElement.getAttribute("data-theme") || "dark";
      return applyTheme(current === "dark" ? "light" : "dark");
    },
  };
})();
