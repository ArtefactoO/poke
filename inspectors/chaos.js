/* Shared chaos, keyboard focus & behavioral sensors (v0.2.1).
 * 100% app-agnostic: zero app-specific IDs or classes.
 */
(function (global) {
  function initGuards() {
    if (global.__pokeGuardsInstalled) return;
    global.__pokeGuardsInstalled = true;
    global.__pokeCspViolations = [];
    global.addEventListener("securitypolicyviolation", function (e) {
      global.__pokeCspViolations.push(`${e.violatedDirective}: ${e.blockedURI || "inline"}`);
    });
  }

  function snapshotTableRows() {
    const rows = Array.from(document.querySelectorAll("tbody tr")).filter(function (el) {
      const s = global.getComputedStyle(el);
      const r = el.getBoundingClientRect();
      if (s.display === "none" || s.visibility === "hidden" || r.height <= 1 || r.width <= 1) return false;
      if (el.querySelector('[role="alert"], [data-slot="empty-state"]')) return false;
      const tds = el.querySelectorAll("td");
      if (tds.length === 1 && tds[0].colSpan > 1) return false;
      return true;
    });
    return rows.map(function (r) {
      return (r.textContent || "").replace(/\s+/g, " ").trim().slice(0, 120);
    }).filter(Boolean);
  }

  function readCounterNumber() {
    const cands = Array.from(document.querySelectorAll('[data-slot="filter-count"], output'));
    for (const el of cands) {
      const s = global.getComputedStyle(el);
      if (s.display === "none" || s.visibility === "hidden") continue;
      const txt = (el.textContent || "").trim();
      const m = txt.match(/\d+/);
      if (m) return { selector: el.id ? "#" + el.id : el.tagName.toLowerCase(), value: parseInt(m[0], 10), text: txt };
    }
    return null;
  }

  function isElVisible(el) {
    if (!el || el.nodeType !== 1) return false;
    const s = global.getComputedStyle(el);
    if (s.display === "none" || s.visibility === "hidden" || parseFloat(s.opacity) === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 1 && r.height > 1;
  }

  function startToastWatch() {
    const sel = '[data-slot="toast"], [role="status"], [data-sonner-toast], [aria-live]';
    const initialText = new Map();
    document.querySelectorAll(sel).forEach(function (el) {
      initialText.set(el, (el.textContent || "").replace(/\s+/g, " ").trim());
    });
    const state = { events: [], addedNodes: new Set(), seenUpdates: new Set(), observer: null };

    function record(el, kind) {
      if (!isElVisible(el)) return;
      const text = (el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 160);
      if (!text) return;
      if (kind === "added") {
        // Track each distinct added DOM node so two identical "Saved" toasts both count!
        if (state.addedNodes.has(el)) return;
        state.addedNodes.add(el);
      } else {
        if (initialText.get(el) === text) return;
        const key = `${text}`;
        if (state.seenUpdates.has(key)) return;
        state.seenUpdates.add(key);
        initialText.set(el, text);
      }
      state.events.push({
        kind,
        text,
        tone: el.getAttribute("data-tone") || el.getAttribute("data-type") || "",
        role: el.getAttribute("role") || "",
      });
    }

    const obs = new MutationObserver(function (mutations) {
      for (const m of mutations) {
        if (m.type === "characterData") {
          const host = m.target.parentElement && m.target.parentElement.closest(sel);
          if (host) record(host, "update");
          continue;
        }
        if (m.type === "attributes") {
          const host = m.target && m.target.closest ? m.target.closest(sel) : null;
          if (host) record(host, "update");
          continue;
        }
        for (const node of Array.from(m.addedNodes)) {
          if (node.nodeType === 1) {
            const matches = node.matches && node.matches(sel)
              ? [node]
              : Array.from(node.querySelectorAll ? node.querySelectorAll(sel) : []);
            if (matches.length) {
              for (const el of matches) record(el, "added");
            } else {
              const host = m.target && m.target.closest ? m.target.closest(sel) : null;
              if (host) record(host, "update");
            }
          } else if (node.nodeType === 3) {
            const host = m.target && m.target.closest ? m.target.closest(sel) : null;
            if (host) record(host, "update");
          }
        }
      }
    });
    obs.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["class", "hidden", "style", "data-state"] });
    state.observer = obs;
    global.__pokeToastState = state;
    return true;
  }

  function stopToastWatch() {
    const state = global.__pokeToastState;
    if (!state) return { count: 0, addedCount: 0, texts: [], items: [], visibleAlerts: 0, alertTexts: [] };
    if (state.observer) state.observer.disconnect();
    global.__pokeToastState = null;
    const alerts = Array.from(document.querySelectorAll('[role="alert"]')).filter(isElVisible);
    const addedCount = state.events.filter(function (e) { return e.kind === "added"; }).length;
    return {
      count: state.events.length,
      addedCount,
      texts: state.events.map(function (x) { return x.text; }),
      items: state.events,
      visibleAlerts: alerts.length,
      alertTexts: alerts.map(function (a) { return (a.textContent || "").replace(/\s+/g, " ").trim().slice(0, 120); }),
    };
  }

  function startShiftWatch() {
    const targets = Array.from(document.querySelectorAll(
      'main h1, table, [role="toolbar"], [data-slot="filter-bar"]'
    )).filter(isElVisible);
    const initial = targets.map(function (el) {
      const r = el.getBoundingClientRect();
      return { el, top: r.top, left: r.left, maxDelta: 0 };
    });
    let active = true;
    function sample() {
      if (!active) return;
      for (const item of initial) {
        if (!item.el.isConnected) continue;
        const r = item.el.getBoundingClientRect();
        const d = Math.max(Math.abs(r.top - item.top), Math.abs(r.left - item.left));
        if (d > item.maxDelta) item.maxDelta = d;
      }
      global.requestAnimationFrame(sample);
    }
    global.requestAnimationFrame(sample);
    global.__pokeShiftState = {
      stop: function () {
        active = false;
        let maxShift = 0;
        for (const item of initial) {
          if (item.maxDelta > maxShift) maxShift = item.maxDelta;
        }
        return Math.round(maxShift * 10) / 10;
      },
    };
    return true;
  }

  function stopShiftWatch() {
    if (!global.__pokeShiftState) return 0;
    const v = global.__pokeShiftState.stop();
    global.__pokeShiftState = null;
    return v;
  }

  function checkActiveFocus(expectedSelector) {
    const active = document.activeElement;
    const target = expectedSelector ? document.querySelector(expectedSelector) : active;
    if (!target) return { ok: false, reason: "target_missing" };
    const focused = active === target || (active && target.contains(active));
    const r = target.getBoundingClientRect();
    const inViewport = r.width > 1 && r.height > 1
      && r.left >= -1 && r.top >= -1
      && r.right <= global.innerWidth + 1 && r.bottom <= global.innerHeight + 1;

    let inScrollParent = true;
    let p = target.parentElement;
    while (p && p !== document.body) {
      const ps = global.getComputedStyle(p);
      if (/(auto|scroll|hidden|clip)/.test(ps.overflowX + " " + ps.overflowY)) {
        const pr = p.getBoundingClientRect();
        if (r.left < pr.left - 1 || r.right > pr.right + 1 || r.top < pr.top - 1 || r.bottom > pr.bottom + 1) {
          inScrollParent = false;
          break;
        }
      }
      p = p.parentElement;
    }

    let clickable = false;
    if (inViewport) {
      const cx = Math.min(Math.max(r.left + r.width / 2, 1), global.innerWidth - 1);
      const cy = Math.min(Math.max(r.top + r.height / 2, 1), global.innerHeight - 1);
      const hit = document.elementFromPoint(cx, cy);
      clickable = Boolean(hit && (hit === target || target.contains(hit) || hit.contains(target)));
    }
    return {
      ok: Boolean(focused && inViewport && inScrollParent && clickable),
      focused,
      inViewport,
      inScrollParent,
      clickable,
      rect: { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) },
    };
  }

  function inspectFocusedElement() {
    const el = document.activeElement;
    if (!el || el === document.body || el === document.documentElement) {
      return { tag: "body", hidden: false, invisible: false, inSurface: false, openSurfaceCount: 0 };
    }
    const s = global.getComputedStyle(el);
    const r = el.getBoundingClientRect();
    const srOnly = el.classList && el.classList.contains("sr-only");
    // Only flag genuinely invisible elements (NOT visible readonly inputs with pointer-events:none!)
    const invisible = !srOnly && (
      s.display === "none"
      || s.visibility === "hidden"
      || parseFloat(s.opacity) === 0
      || (r.width <= 1 && r.height <= 1)
    );
    const surfaces = Array.from(document.querySelectorAll(
      '[data-slot="drawer-content"], [data-slot="dialog-content"], [role="dialog"], dialog[open]'
    )).filter(isElVisible);
    const inSurface = surfaces.length === 0 || surfaces.some(function (n) { return n.contains(el); });
    const selector = el.id
      ? "#" + el.id
      : el.tagName.toLowerCase() + (el.className ? "." + String(el.className).trim().split(/\s+/).slice(0, 2).join(".") : "");
    return {
      tag: el.tagName.toLowerCase(),
      selector,
      invisible,
      opacity: parseFloat(s.opacity),
      inSurface,
      openSurfaceCount: surfaces.length,
      rect: { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) },
    };
  }

  global.__pokeChaos = {
    initGuards,
    snapshotTableRows,
    readCounterNumber,
    startToastWatch,
    stopToastWatch,
    startShiftWatch,
    stopShiftWatch,
    checkActiveFocus,
    inspectFocusedElement,
  };
})(window);
