/* ------------------------------------------------------------------ theme-kit.js
   One runtime theme system, injected into every project from a single file.

   WHY THIS IS INJECTED RATHER THAN BAKED INTO EACH PAGE: these projects ship as several copies
   (a local server, an Electron shell, an APK). A picker built at runtime from one script is
   identical in all of them and cannot be forgotten in one copy - which is the failure the
   app-theme-systems procedure names explicitly.

   PROCEDURE IT FOLLOWS:
     * 348 themes, every one defining the SAME 11 roles. A theme missing a role shows as an
       unstyled widget rather than an error, so completeness was asserted at build time.
     * One attribute is NOT used as the switch. At this many themes, emitting a [data-theme="x"]
       block each would be ~300 KB of CSS parsed on every load to render one of them. The roles are
       written as custom properties from JS instead.
     * Structural CSS uses var(--role) throughout, with a single :root default block.
     * THE CASCADE TRAP: if a page's own :root block comes LATER in the cascade than the one this
       script writes, the page wins every property and selecting a theme appears to do nothing.
       This kit therefore writes to documentElement's INLINE style, which outranks any :root rule,
       rather than injecting a stylesheet - the trap cannot occur.
     * Channel triplets (--<role>-rgb) are published for EVERY colour, so tints written as
       rgb(var(--good-rgb) / .15) follow the theme instead of freezing literal channels.
*/
(function () {
  "use strict";

  const ROLES = ["bg", "panel", "inset", "text", "muted", "accent", "accent2", "border",
                 "good", "bad", "warn"];
  const KEY = "tk_theme";
  const KEYP = "tk_pattern";
  const KEYA = "tk_pattern_alpha";
  const KEYF = "tk_force";

  let THEMES = [];
  let PATTERNS = [];
  let BASE = "";
  // The kit's own content version, read from the script tag's ?v= query. Declared HERE and not
  // inside boot(): a local `const` in that scope would shadow this, exactly as the shadowed
  // `BASE` below did, and the fetches would silently drop the cache-buster.
  let DATA_V = "";
  // readiness: a flag, the resolve of a promise, and a resolve of the promise that can be handed
  // out before boot() has finished so an early caller still gets notified.
  let READY = false;
  let _resolveReady = null;
  let _readyPromise = null;

  function hexToRgbTriplet(hex) {
    const h = String(hex).replace("#", "");
    const n = h.length === 3 ? h.split("").map(c => c + c).join("") : h;
    const r = parseInt(n.slice(0, 2), 16), g = parseInt(n.slice(2, 4), 16), b = parseInt(n.slice(4, 6), 16);
    return [r, g, b].join(" ");
  }

  // Apply a theme by writing custom properties to the document root's INLINE style.
  function applyTheme(name) {
    const t = THEMES.find(x => x.name === name) || THEMES[0];
    if (!t) return null;
    const s = document.documentElement.style;
    ROLES.forEach(k => {
      const v = t[k];
      if (!v) return;
      s.setProperty("--" + k, v);
      // the triplet, in the SAME loop that sets the hex, so the two can never drift apart
      s.setProperty("--" + k + "-rgb", hexToRgbTriplet(v));
    });
    s.setProperty("--tk-dark", t.dark ? "1" : "0");
    document.documentElement.setAttribute("data-tk-mode", t.dark ? "dark" : "light");
    try { localStorage.setItem(KEY, t.name); } catch (e) {}
    const lbl = document.getElementById("tk-current");
    if (lbl) lbl.textContent = t.name;
    return t;
  }

  // A background pattern re-tinted by the ACTIVE theme: the pattern's own --c1/--c2/--c3 are
  // bound to theme roles, which is what makes one pattern work in all 348 palettes.
  function applyPattern(id, alpha) {
    const root = document.documentElement;
    const p = PATTERNS.find(x => x.id === id);
    if (alpha === undefined) alpha = parseFloat(localStorage.getItem(KEYA) || "0.5");
    if (!p) {
      root.style.removeProperty("--tk-pattern");
      root.style.removeProperty("--tk-pattern-size");
      root.setAttribute("data-tk-pattern", "none");
      try { localStorage.removeItem(KEYP); } catch (e) {}
      return null;
    }
    // A pattern is a SET OF DECLARATIONS, so it is injected as a real CSS rule.
    // It cannot go through one custom property: a custom-property VALUE may not contain a
    // semicolon, so setProperty("--tk-pattern", "a:1; b:2") silently leaves the variable EMPTY
    // and nothing paints. Measured exactly that on the rendered page before this change.
    // --c1/--c2/--c3 are bound to theme ROLES so the pattern follows the selected palette.
    root.style.setProperty("--c1", "var(--accent)");
    root.style.setProperty("--c2", "var(--accent2)");
    root.style.setProperty("--c3", "var(--muted)");
    root.style.setProperty("--s", p.size || "40px");
    root.style.setProperty("--tk-pattern-alpha", String(alpha));

    let st = document.getElementById("tk-pattern-style");
    if (!st) {
      st = document.createElement("style");
      st.id = "tk-pattern-style";
      document.head.appendChild(st);
    }
    const decls = p.decls || {};
    const body = Object.keys(decls)
      .map(k => "  " + k + ": " + decls[k] + ";")
      .join(" ");
    const sel = 'html[data-tk-pattern="' + p.id + '"]::before';
    st.textContent = sel + ' { ' + body + ' }';
    root.setAttribute("data-tk-pattern", p.id);
    try { localStorage.setItem(KEYP, p.id); localStorage.setItem(KEYA, String(alpha)); } catch (e) {}
    return p;
  }

  function buildPicker() {
    if (document.getElementById("tk-bar")) return;          // idempotent: never build twice
    const bar = document.createElement("div");
    bar.id = "tk-bar";
    bar.innerHTML =
      '<span class="tk-lbl">Theme</span>' +
      '<input id="tk-search" placeholder="filter themes..." autocomplete="off">' +
      '<select id="tk-sel"></select>' +
      '<span class="tk-cur" id="tk-current">&mdash;</span>' +
      '<span class="tk-lbl">Background</span>' +
      '<select id="tk-pat"><option value="">none</option></select>' +
      '<input id="tk-alpha" type="range" min="0" max="1" step="0.05" title="pattern opacity">' +
      '<button id="tk-clear" title="clear background pattern">clear</button>' +
      '<label class="tk-lbl" style="display:flex;gap:4px;align-items:center;cursor:pointer">' +
      '<input type="checkbox" id="tk-force" title="recolour a page whose colours are hardcoded">' +
      'force</label>';
    document.body.insertBefore(bar, document.body.firstChild);

    const sel = bar.querySelector("#tk-sel");
    const fill = (filter) => {
      const f = (filter || "").toLowerCase();
      sel.innerHTML = THEMES
        .filter(t => !f || t.name.toLowerCase().includes(f))
        .map(t => '<option value="' + t.name.replace(/"/g, "&quot;") + '">' + t.name +
                  (t.contrast_ok ? "" : " (" + t.contrast + ":1)") + "</option>")
        .join("");
    };
    fill("");
    try {
      const saved = localStorage.getItem(KEY);
      if (saved) sel.value = saved;
    } catch (e) {}

    sel.onchange = () => applyTheme(sel.value);
    bar.querySelector("#tk-search").oninput = (e) => {
      fill(e.target.value);
      const saved = localStorage.getItem(KEY);
      if (saved) sel.value = saved;
    };

    const pat = bar.querySelector("#tk-pat");
    pat.innerHTML = '<option value="">none</option>' +
      PATTERNS.map(p => '<option value="' + p.id + '">' + p.id + "</option>").join("");
    try {
      const sp = localStorage.getItem(KEYP);
      if (sp) pat.value = sp;
    } catch (e) {}
    pat.onchange = () => applyPattern(pat.value);

    const alpha = bar.querySelector("#tk-alpha");
    try { alpha.value = localStorage.getItem(KEYA) || "0.5"; } catch (e) {}
    alpha.oninput = () => applyPattern(pat.value || null, parseFloat(alpha.value));

    bar.querySelector("#tk-clear").onclick = () => {
      pat.value = "";
      applyPattern(null);
    };

    // FORCE: load the chrome-retrofit stylesheet for pages whose colours are literals.
    // OFF by default, because an app that properly reads var(--role) must not have its own
    // design overridden - the retrofit targets conventional element roles and cannot know an
    // app's semantic colours.
    const fc = bar.querySelector("#tk-force");
    try { fc.checked = localStorage.getItem(KEYF) === "1"; } catch (e) {}
    applyForce(fc.checked);
    fc.onchange = () => applyForce(fc.checked);
  }

  function applyForce(on) {
    try { localStorage.setItem(KEYF, on ? "1" : "0"); } catch (e) {}
    let l = document.getElementById("tk-force-css");
    if (on && !l) {
      l = document.createElement("link");
      l.id = "tk-force-css";
      l.rel = "stylesheet";
      const base = window.THEME_KIT_BASE !== undefined && window.THEME_KIT_BASE !== ""
        ? window.THEME_KIT_BASE : (BASE || ".");
      l.href = base + "/theme-kit-force.css";
      // A stylesheet that 404s yields a <link> element with ZERO rules and NO error - the page
      // simply keeps its old colours and nothing anywhere says why. That happened here: the href
      // had lost its folder. So the load is CHECKED and reported rather than assumed.
      l.onload = function () {
        let n = 0;
        try { n = l.sheet ? l.sheet.cssRules.length : 0; } catch (e) { n = -1; }
        // 0 rules means it loaded but parsed to nothing (usually a wrong path served as HTML/404),
        // which is a DIFFERENT fault from a failed load - report them distinguishably.
        if (n === 0) console.warn("theme-kit: force stylesheet loaded but gave 0 rules:", l.href);
        window.__tkForceRules = n;
      };
      l.onerror = function () {
        console.warn("theme-kit: force stylesheet FAILED to load:", l.href);
        window.__tkForceRules = "LOAD-FAILED";
      };
      document.head.appendChild(l);
    } else if (!on && l) {
      l.parentNode.removeChild(l);
    }
    document.documentElement.setAttribute("data-tk-force", on ? "1" : "0");
  }

  async function boot() {
    // ---- LOCATE THE DATA RELATIVE TO THIS SCRIPT, NOT TO THE PAGE. ----------------------
    // This read `window.THEME_KIT_BASE || "."`, so it fetched "./themes.json" - which resolves
    // against the PAGE's directory. That happened to work in the kit's own harness (files beside
    // the page) and failed in every real project, where the installer puts the data in a
    // `theme-kit/` subfolder: the page kept its own colours, no picker appeared, and the only
    // symptom was a fetch 404 in a console nobody was reading. Deriving the base from the
    // script's own src makes the kit work from any folder, at any depth, without the host page
    // having to know where it was put.
    // ASSIGN the module-level BASE - do NOT declare a local one here. Declaring `let BASE`
    // inside boot() shadowed the outer variable that applyForce() reads, so applyForce saw
    // "" and built './theme-kit-force.css' against the PAGE's directory instead of the kit's
    // folder. That 404'd, the <link> sat there contributing ZERO rules with no error, and the
    // page simply kept its old colours. A shadowed variable is invisible in review.
    BASE = (window.THEME_KIT_BASE !== undefined ? window.THEME_KIT_BASE : "");
    if (!BASE) {
      const me = document.currentScript ||
        (function () {
          const s = document.getElementsByTagName("script");
          for (let i = s.length - 1; i >= 0; i--) {
            if (s[i].src && s[i].src.indexOf("theme-kit.js") >= 0) return s[i];
          }
          return null;
        })();
      if (me && me.src) {
        BASE = me.src.replace(/\/[^/]*$/, "");     // strip the filename, keep the folder
        // THE SERVICE WORKER TRAP. A project that registers a service worker serves its CACHED
        // copy of themes.json no matter what Cache-Control says, so an updated theme library
        // would never reach that page - the picker would show 348 old themes forever while the
        // server held 2389. The script tag already carries a content version the installer
        // maintains, so reuse THAT token on the data fetches: one version, every kit asset,
        // bumped in one place. A stale read then becomes impossible rather than merely unlikely.
        const m = /[?&]v=([^&]+)/.exec(me.src);
        if (m) DATA_V = m[1];
      } else {
        BASE = ".";
      }
    }
    try {
      const q = DATA_V ? ("?v=" + encodeURIComponent(DATA_V)) : "";
      const [t, p] = await Promise.all([
        fetch(BASE + "/themes.json" + q).then(r => r.json()),
        fetch(BASE + "/patterns.json" + q).then(r => r.json())
      ]);
      THEMES = t;
      PATTERNS = p;
    } catch (e) {
      // A missing kit must not break the page. Say so once and carry on with whatever CSS the
      // page already has, rather than throwing and leaving an unstyled app.
      console.warn("theme-kit: could not load themes.json / patterns.json from", BASE, e);
      // RESOLVE ANYWAY. Returning here without settling the promise would leave every caller
      // awaiting `ThemeKit.ready()` hung forever on a failed fetch - a permanent silent hang is
      // worse than a rejection, because nothing ever reports it.
      try {
        document.dispatchEvent(new CustomEvent("tk:error", { detail: { error: String(e) } }));
      } catch (_) {}
      if (_resolveReady) { _resolveReady({ themes: 0, patterns: 0, error: String(e) }); }
      return;
    }
    buildPicker();
    let start = null;
    try { start = localStorage.getItem(KEY); } catch (e) {}
    applyTheme(start || (THEMES[0] && THEMES[0].name));
    let sp = null, sa = null;
    try { sp = localStorage.getItem(KEYP); sa = localStorage.getItem(KEYA); } catch (e) {}
    if (sp) applyPattern(sp, sa ? parseFloat(sa) : undefined);
    // READINESS SIGNAL. Without one, anything that wants to read ThemeKit.themes has to guess
    // when they have loaded, and guessing produces a race that fails SILENTLY: the gallery built
    // from this kit rendered zero swatches and "loading..." forever because its own `load`
    // handler ran before themes.json finished parsing, while the theme itself had already been
    // applied - so the page looked fine and only the content was missing. A developer copying the
    // pattern would hit exactly the same wall. `tk:ready` fires once, after the data is in and
    // the first theme is applied, and the resolved promise lets async callers just await it.
    READY = true;
    try {
      document.dispatchEvent(new CustomEvent("tk:ready", {
        detail: { themes: THEMES.length, patterns: PATTERNS.length } }));
    } catch (e) {}
    if (_resolveReady) { _resolveReady({ themes: THEMES.length, patterns: PATTERNS.length }); }

    // expose for tests and for projects that want to drive it

  }

  // the promise must exist BEFORE boot starts, or a caller that asks for ready() during the
  // fetch would get a resolved promise for an unfinished boot
  _readyPromise = new Promise(function (res) { _resolveReady = res; });

  // EXPOSE THE API NOW, NOT INSIDE boot(). `window.ThemeKit` used to be assigned at the end of
  // boot(), which runs on DOMContentLoaded - so any script executing during body parse that called
  // ThemeKit.ready() hit an undefined global and threw, silently, with the page still looking
  // normal. That is exactly when ready() is needed: before the data has loaded. The methods close
  // over module-level state, so they are valid immediately and simply report an empty library
  // until the fetch completes.
    // THE API. `themes` and `patterns` return NAMES and ids for backward compatibility, but a
    // consumer that wants the colours needs the objects, and a consumer that runs before the
    // fetch completes needs to know when to look. Both were missing, and both cost real bugs:
    // the gallery read `ThemeKit.themes.length` on a FUNCTION, which is its arity, so a page that
    // had loaded 3,534 themes reported zero and rendered nothing while looking perfectly fine.
    // `all()`, `patterns_all()`, `theme(name)` and `ready()` close those gaps.
    _readyPromise = _readyPromise || Promise.resolve();
    window.ThemeKit = {
      themes: () => THEMES.map(t => t.name),
      patterns: () => PATTERNS.map(p => p.id),
      all: () => THEMES.slice(),
      patterns_all: () => PATTERNS.slice(),
      theme: (name) => THEMES.find(t => t.name === name) || null,
      count: () => THEMES.length,
      ready: () => _readyPromise,
      isReady: () => READY,
      applyTheme, applyPattern, applyForce,
      current: () => { try { return localStorage.getItem(KEY); } catch (e) { return null; } },
      isForced: () => { try { return localStorage.getItem(KEYF) === "1"; } catch (e) { return false; } }
    };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
