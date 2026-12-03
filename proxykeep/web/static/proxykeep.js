// SPDX-License-Identifier: GPL-3.0-or-later
// Follow the system's light or dark setting. Loaded in <head> so the page never flashes.
(function () {
  "use strict";
  var media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  function apply() {
    document.documentElement.setAttribute("data-bs-theme", media && media.matches ? "dark" : "light");
  }
  apply();
  if (media && media.addEventListener) {
    media.addEventListener("change", apply);
  }
})();
