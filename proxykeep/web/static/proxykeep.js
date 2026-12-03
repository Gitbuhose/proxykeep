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

// Filters on the read-only pages. A [data-pk-filter-group] holds buttons
// [data-pk-filter="name"], an optional search field [data-pk-search] and table rows
// tr[data-pk-tags="a b c"]. "#<hash>-<name>" in the address (data-pk-hash) picks a filter,
// so links from the overview land on the right selection.
(function () {
  "use strict";
  function setup(group) {
    var rows = group.querySelectorAll("tr[data-pk-tags]");
    var buttons = group.querySelectorAll("[data-pk-filter]");
    var search = group.querySelector("[data-pk-search]");
    var count = group.querySelector("[data-pk-count]");
    var prefix = (group.getAttribute("data-pk-hash") || "f") + "-";
    var current = "all";

    function apply() {
      var q = search ? search.value.trim().toLowerCase() : "";
      var shown = 0;
      rows.forEach(function (row) {
        var tags = (row.getAttribute("data-pk-tags") || "").split(" ");
        var ok = (current === "all" || tags.indexOf(current) >= 0) &&
                 (!q || row.textContent.toLowerCase().indexOf(q) >= 0);
        row.hidden = !ok;
        if (ok) { shown += 1; }
      });
      buttons.forEach(function (b) {
        var on = b.getAttribute("data-pk-filter") === current;
        b.classList.toggle("active", on);
        b.setAttribute("aria-pressed", on ? "true" : "false");
      });
      if (count) { count.textContent = shown + " / " + rows.length; }
    }

    function fromHash() {
      var h = "";
      try { h = decodeURIComponent(window.location.hash.slice(1)); } catch (e) { h = ""; }
      if (h.indexOf(prefix) === 0) {
        var want = h.slice(prefix.length);
        buttons.forEach(function (b) {
          if (b.getAttribute("data-pk-filter") === want) { current = want; }
        });
      }
      apply();
    }

    buttons.forEach(function (b) {
      b.addEventListener("click", function () {
        current = b.getAttribute("data-pk-filter");
        apply();
      });
    });
    if (search) { search.addEventListener("input", apply); }
    window.addEventListener("hashchange", fromHash);
    fromHash();
  }
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-pk-filter-group]").forEach(setup);
  });
})();
