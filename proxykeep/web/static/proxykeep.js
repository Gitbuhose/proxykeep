// SPDX-License-Identifier: GPL-3.0-or-later
// Light or dark comes from the chosen theme; the server sets it on <html>.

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

// Upload form: "choose a file" reads the file into the text fields. The file inputs have
// no name, so the file itself is never sent; they are cleared right after reading. A file
// with key and certificates (e.g. a PEM bundle) is split up: the key into the key field,
// the first certificate into the certificate field, the others into the chain field.
(function () {
  "use strict";
  var MAX = 64 * 1024;
  var BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?-----END \1-----/g;

  function setup(form) {
    var msg = form.querySelector("[data-pk-pem-msg]");
    function field(name) { return form.querySelector('[data-pk-pem="' + name + '"]'); }
    function say(text) {
      if (!msg) { return; }
      msg.textContent = text || "";
      msg.hidden = !text;
    }
    function fill(target, text) {
      var certsFound = [], keys = [], m;
      BLOCK.lastIndex = 0;
      while ((m = BLOCK.exec(text)) !== null) {
        if (m[1] === "CERTIFICATE") { certsFound.push(m[0]); }
        else if (m[1].indexOf("PRIVATE KEY") !== -1) { keys.push(m[0]); }
      }
      if (!certsFound.length && !keys.length) { return false; }
      if (keys.length) { field("key").value = keys.join("\n") + "\n"; }
      if (certsFound.length) {
        if (target === "chain") {
          field("chain").value = certsFound.join("\n") + "\n";
        } else {
          field("certificate").value = certsFound[0] + "\n";
          if (certsFound.length > 1) { field("chain").value = certsFound.slice(1).join("\n") + "\n"; }
        }
      }
      return true;
    }
    form.querySelectorAll("[data-pk-pem-file]").forEach(function (input) {
      input.addEventListener("change", function () {
        var file = input.files && input.files[0];
        var target = input.getAttribute("data-pk-pem-file");
        say("");
        if (!file) { return; }
        if (file.size > MAX) {
          input.value = "";
          say(form.getAttribute("data-msg-large"));
          return;
        }
        var reader = new FileReader();
        reader.onload = function () {
          var text = String(reader.result || "");
          input.value = "";
          if (text.indexOf("\u0000") !== -1 || !fill(target, text)) {
            say(form.getAttribute("data-msg-binary"));
          }
        };
        reader.onerror = function () {
          input.value = "";
          say(form.getAttribute("data-msg-read"));
        };
        reader.readAsText(file);
      });
    });
  }

  function start() { document.querySelectorAll("form[data-pk-upload]").forEach(setup); }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();

// Switch form: "select all" / "select none" for the host check boxes. The bar is hidden
// in the markup and only shown here, so without JavaScript nothing points to buttons
// that do nothing. Disabled boxes (hosts the new certificate does not cover) stay as
// they are; they are not sent anyway.
(function () {
  "use strict";
  function setup(form) {
    var bar = form.querySelector("[data-pk-checks-bar]");
    if (!bar) { return; }
    bar.querySelectorAll("[data-pk-check]").forEach(function (b) {
      b.addEventListener("click", function () {
        var on = b.getAttribute("data-pk-check") === "all";
        form.querySelectorAll('input[type="checkbox"][name="host"]').forEach(function (box) {
          if (!box.disabled) { box.checked = on; }
        });
      });
    });
    bar.hidden = false;
  }

  function start() { document.querySelectorAll("form[data-pk-checks]").forEach(setup); }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();

// Form of a target with an agent: only the fields of the chosen kind are shown, and a button
// fills in example paths. Without JavaScript all fields stay visible; the server takes those
// of the chosen kind.
(function () {
  "use strict";
  function setup(form) {
    var kinds = form.querySelectorAll('input[name="kind"]');
    function apply() {
      var chosen = form.querySelector('input[name="kind"]:checked');
      form.querySelectorAll("[data-pk-kind]").forEach(function (part) {
        part.hidden = !!chosen && part.getAttribute("data-pk-kind") !== chosen.value;
      });
    }
    kinds.forEach(function (k) { k.addEventListener("change", apply); });
    apply();
    form.querySelectorAll("[data-pk-templates]").forEach(function (bar) {
      bar.hidden = false;
      bar.querySelectorAll("button").forEach(function (b) {
        b.addEventListener("click", function () {
          ["fullchain", "key", "reload"].forEach(function (name) {
            form.querySelector('[name="' + name + '"]').value = b.getAttribute("data-pk-" + name);
          });
        });
      });
    });
  }

  // The page with a set-up line asks whether the target has used it, and goes on by itself.
  function wait(box) {
    var waiting = box.querySelector("[data-pk-agent-waiting]");
    var over = box.querySelector("[data-pk-agent-over]");
    waiting.hidden = false;
    function again() { window.setTimeout(ask, 3000); }
    function ask() {
      window.fetch(box.getAttribute("data-pk-agent-wait"), {credentials: "same-origin", cache: "no-store"})
        .then(function (r) { return r.json(); })
        .then(function (answer) {
          if (answer.state === "connected") {
            window.location.assign(box.getAttribute("data-pk-agent-done"));
          } else if (answer.state === "waiting") {
            again();
          } else {
            waiting.hidden = true;
            over.hidden = answer.state !== "over";
          }
        })
        .catch(again);
    }
    again();
  }

  function start() {
    document.querySelectorAll("form[data-pk-agent-form]").forEach(setup);
    document.querySelectorAll("[data-pk-agent-wait]").forEach(wait);
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
