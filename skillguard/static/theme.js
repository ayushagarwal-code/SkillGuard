/* Zero-FOUC same-origin theme initializer for SkillGuard. */
(function () {
  "use strict";
  var STORAGE_KEY = "skillguard-theme";
  var VALID = { dark: true, light: true };

  function readTheme() {
    try {
      var saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved && VALID[saved]) {
        return saved;
      }
    } catch (_err) {
      /* Ignore storage access errors in restricted browsers. */
    }
    return "dark";
  }

  function applyTheme(theme) {
    var next = VALID[theme] ? theme : "dark";
    document.documentElement.setAttribute("data-theme", next);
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
