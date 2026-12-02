/* gc-theme.js — one small helper shared by every project's web UI.
 *
 * Two jobs only: remember the reader's theme choice, and expose a toggle that
 * does not throw when storage is blocked (file://, private mode, some sandboxes).
 *
 * Deliberately dependency-free and side-effect-free on load: it never touches
 * the DOM until you ask it to.
 */
(function (global) {
  "use strict";

  var KEY = "gc.theme";

  function stored() {
    try { return localStorage.getItem(KEY); } catch (e) { return null; }
  }
  function remember(v) {
    try { localStorage.setItem(KEY, v); } catch (e) { /* storage blocked */ }
  }

  /* Prefer the reader's saved choice, then their OS preference, then dark. */
  function initial() {
    var s = stored();
    if (s === "light" || s === "dark") { return s; }
    try {
      if (global.matchMedia &&
          global.matchMedia("(prefers-color-scheme: light)").matches) {
        return "light";
      }
    } catch (e) { /* no matchMedia */ }
    return "dark";
  }

  function apply(mode) {
    var m = (mode === "light") ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", m);
    remember(m);
    return m;
  }

  function toggle() {
    var now = document.documentElement.getAttribute("data-theme");
    return apply(now === "light" ? "dark" : "light");
  }

  /* Wire a button: <button data-gc-theme>…</button> */
  function autoWire() {
    apply(initial());
    var btns = document.querySelectorAll("[data-gc-theme]");
    for (var i = 0; i < btns.length; i++) {
      (function (btn) {
        function label() {
          var light = document.documentElement.getAttribute("data-theme") === "light";
          btn.textContent = light ? "Dark" : "Light";
        }
        label();
        btn.addEventListener("click", function () { toggle(); label(); });
      })(btns[i]);
    }
  }

  global.GCTheme = { apply: apply, toggle: toggle, initial: initial,
                     wire: autoWire };

  /* Apply immediately so there is no flash of the wrong theme. */
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", autoWire);
  } else {
    autoWire();
  }
})(window);
