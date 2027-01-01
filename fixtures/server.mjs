#!/usr/bin/env node
/**
 * Calibration fixture HTTP server for poke browser regression tests.
 * Serves:
 *   GET /clean        - 0 expected layout/chaos/axe findings (baseline)
 *   GET /buggy        - intentional layout and chaos defects
 *   GET /api/items    - filterable JSON items (?filter=all|alt)
 *   POST /api/mutate  - returns { ok: true }
 *   GET /healthz      - returns "ok"
 */
import http from "node:http";

const port = Number(process.env.POKE_FIXTURE_PORT ?? process.argv[2] ?? 4199);

function renderPage(mode) {
  const buggy = mode === "buggy";
  const layerOrder = buggy
    ? "@layer utilities, platform-ui;"
    : "@layer theme, base, platform-ui, components, utilities;";

  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<link rel="icon" href="data:," />
<title>Poke Fixture — ${mode}</title>
<style>
  ${layerOrder}
  @layer base {
    *, *::before, *::after { box-sizing: border-box; }
    :root { --pf-bg: #111315; --pf-fg: #f3f4f6; --pf-surface: #1b1e22; --pf-border: #32373f; --pf-accent: #d98b44; --pf-muted: #9ca3af; }
    html[data-theme="light"] { --pf-bg: #f8f9fa; --pf-fg: #111827; --pf-surface: #ffffff; --pf-border: #d1d5db; --pf-accent: #b45309; --pf-muted: #4b5563; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--pf-bg); color: var(--pf-fg); font-size: 14px; line-height: 1.4; }
    main { padding: 20px; max-width: 1200px; margin: 0 auto; }
  }
  @layer platform-ui {
    [data-slot="page-heading"] { display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 16px; min-height: 44px; }
    [data-slot="page-heading"] h1 { margin: 0; font-size: 22px; line-height: 28px; }
    .header-actions { display: flex; gap: 8px; align-items: center; ${buggy ? "transform: translateY(-16px);" : ""} }
    button { background: var(--pf-surface); color: var(--pf-fg); border: 1px solid var(--pf-border); border-radius: 6px; padding: 0 12px; height: 34px; cursor: pointer; font-size: 13px; white-space: nowrap; }
    button.primary { background: var(--pf-accent); color: #111111; border-color: transparent; font-weight: 600; }
    html[data-theme="light"] button.primary { color: #ffffff; }
    [data-slot="filter-bar"] { display: flex; flex-wrap: ${buggy ? "wrap" : "nowrap"}; align-items: center; gap: 8px; margin-bottom: 16px; position: relative; }
    ${buggy ? "@media (min-width: 1280px) { [data-slot='filter-bar'] .filter-btn-tall { height: 42px; } [data-slot='filter-bar'] .search-wrap { flex-basis: 100%; } }" : "@media (max-width: 640px) { [data-slot='page-heading'] { flex-wrap: wrap; } .header-actions { flex-wrap: wrap; } [data-slot='filter-bar'] { flex-wrap: wrap; } .search-input.open { width: 132px; } }"}
    [data-slot="filter-count"] { white-space: nowrap; line-height: 34px; height: 34px; }
    .search-wrap { display: inline-flex; align-items: center; gap: 6px; }
    [data-slot="search-toggle"] { width: 34px; padding: 0; display: inline-flex; align-items: center; justify-content: center; }
    .search-input { height: 34px; border-radius: 6px; border: 1px solid var(--pf-border); background: var(--pf-surface); color: var(--pf-fg); padding: 0 10px; width: 0; opacity: 0; pointer-events: none; transition: none; }
    .search-input.open { width: 180px; opacity: 1; pointer-events: auto; }
    table { width: 100%; border-collapse: collapse; background: var(--pf-surface); border: 1px solid var(--pf-border); border-radius: 8px; ${buggy ? "overflow: hidden;" : ""} }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--pf-border); }
    tr.clickable { cursor: pointer; }
    .row-action { height: auto; padding: 0; border: 0; text-decoration: underline; font: inherit; }
    .chip-wrap { position: relative; display: inline-flex; gap: 6px; align-items: center; }
    .popover { position: absolute; top: 36px; ${buggy ? "left: 0;" : "right: 0;"} background: var(--pf-surface); border: 1px solid var(--pf-border); padding: 8px 10px; border-radius: 6px; z-index: 20; min-width: 160px; display: none; }
    .popover.open { display: block; }
    .focus-scroller { margin-top: 16px; overflow-x: auto; border: 1px solid var(--pf-border); border-radius: 6px; padding: 10px; background: var(--pf-surface); }
    .focus-row { display: flex; gap: 12px; width: ${buggy ? "900px" : "100%"}; justify-content: space-between; }
    [data-slot="drawer-content"] { position: fixed; top: 0; right: 0; bottom: 0; width: 480px; max-width: 100vw; background: var(--pf-surface); border-left: 1px solid var(--pf-border); display: none; flex-direction: column; z-index: 40; }
    [data-slot="drawer-content"].open { display: flex; }
    [data-slot="drawer-content"].alt { width: ${buggy ? "620px" : "480px"}; max-width: 100vw; }
    [data-slot="drawer-body"] { padding: 16px; overflow-y: auto; flex: 1; padding-bottom: ${buggy ? "12px" : "96px"}; }
    .drawer-wide-trap { width: ${buggy ? "580px" : "100%"}; padding: 8px; border: 1px dashed var(--pf-border); margin-bottom: 12px; }
    .clipped-box { width: ${buggy ? "92px" : "auto"}; overflow: ${buggy ? "hidden" : "visible"}; margin-bottom: 12px; }
    .clipped-btn { ${buggy ? "width: 92px; overflow: hidden;" : "width: auto;"} }
    [data-slot="save-bar"] { position: fixed; left: 0; right: 0; bottom: 0; height: 56px; background: var(--pf-surface); border-top: 2px solid var(--pf-accent); display: none; align-items: center; justify-content: flex-end; gap: 8px; padding: 0 20px; z-index: 50; }
    [data-slot="save-bar"].open { display: flex; }
    [data-slot="dialog-content"] { position: fixed; top: 50%; left: 50%; transform: translate(-50%, -50%); width: 360px; max-width: 92vw; background: var(--pf-surface); border: 1px solid var(--pf-border); border-radius: 8px; padding: 16px; display: none; z-index: 60; }
    [data-slot="dialog-content"].open { display: block; }
    .toast-host { position: fixed; top: 16px; right: 16px; display: flex; flex-direction: column; gap: 8px; z-index: 70; }
    [data-slot="toast"] { background: var(--pf-surface); border: 1px solid var(--pf-accent); border-radius: 6px; padding: 8px 12px; }
    .banner-shift { display: none; height: 28px; background: var(--pf-surface); border: 1px solid var(--pf-border); margin-bottom: 12px; padding: 4px 10px; }
    .banner-shift.open { display: block; }
    .error-box { padding: 12px; border: 1px solid var(--pf-accent); border-radius: 6px; margin-bottom: 12px; display: none; }
    .error-box.open { display: block; }
    .hidden { display: none; }
    .spacer { height: 640px; }
  }
  @layer utilities {
    .u-muted { color: var(--pf-muted); }
  }
</style>
</head>
<body>
<main>
  <div id="shift-banner" class="banner-shift" data-poke="notification-bar">Refreshing...</div>
  <div data-slot="page-heading" data-poke-header>
    <h1>Fixture Console (${mode})</h1>
    <div class="header-actions">
      <button type="button" data-poke="refresh">Refresh</button>
      <button type="button" data-poke="mutate">Mutate</button>
      <button type="button" class="primary" data-poke="open-drawer">Open Drawer</button>
      <button type="button" data-poke="open-drawer-alt">Alt Drawer</button>
    </div>
  </div>

  <div data-slot="filter-bar" data-poke-toolbar>
    <button type="button" data-poke="filter-all">All</button>
    <button type="button" class="filter-btn-tall" data-poke="filter-alt">Active only</button>
    <div class="search-wrap" data-poke-right-edge>
      <button type="button" data-slot="search-toggle" data-collapsible aria-label="Search"${buggy ? "" : ' aria-controls="item-search" aria-expanded="false"'}>Q</button>
      <input type="search" class="search-input" aria-label="Search items" placeholder="Filter..."${buggy ? "" : ' id="item-search" disabled'} />
    </div>
    <span data-slot="filter-count" class="u-muted" id="row-count">2 items</span>
  </div>

  <div id="error-box" class="error-box" role="alert">Failed to load items</div>
  <div id="auth-box" class="error-box" role="alert">Session expired (401)</div>
  <div id="row-opened" data-poke="row-opened" class="hidden">Row detail opened</div>

  <table aria-label="Items">
    <thead><tr><th>Name</th><th>Status</th><th>Tags</th></tr></thead>
    <tbody id="items-body"></tbody>
  </table>

  <div class="focus-scroller" id="focus-scroller">
    <div class="focus-row">
      <button type="button">Start</button>
      <button type="button" data-poke="focus-target">Tail Focus Target</button>
    </div>
  </div>

  <div style="margin-top:16px">
    <button type="button" data-poke="dirty-toggle">Toggle Unsaved State</button>
  </div>
  <div class="spacer"></div>
  <div>
    <label for="bottom-input">Bottom Field</label>
    <input id="bottom-input" type="text" value="ready" data-poke-last-control style="height:34px;padding:0 8px;background:var(--pf-surface);color:var(--pf-fg);border:1px solid var(--pf-border);border-radius:6px" />
  </div>
</main>

<aside data-slot="drawer-content" id="drawer-main" aria-label="Details"${buggy ? "" : ' role="dialog" aria-modal="true"'}>
  <div data-slot="drawer-body">
    <h2>Drawer Details</h2>
    <div class="drawer-wide-trap">Drawer body content block</div>
    <div class="clipped-box">
      <button type="button" class="clipped-btn" data-poke="clipped-btn">Reuse private key on renewal</button>
    </div>
    <div style="height:560px"></div>
    <input type="text" aria-label="Drawer bottom field" value="drawer-end" data-poke-last-control style="height:34px;padding:0 8px;background:var(--pf-surface);color:var(--pf-fg);border:1px solid var(--pf-border);border-radius:6px" />
    <button type="button" id="close-drawer" style="margin-left:8px">Close</button>
  </div>
</aside>

<aside data-slot="drawer-content" class="alt" id="drawer-alt" aria-label="Alt Details"${buggy ? "" : ' role="dialog" aria-modal="true"'}>
  <div data-slot="drawer-body">
    <h2>Alternate Drawer</h2>
    <button type="button" id="close-drawer-alt">Close</button>
  </div>
</aside>

<div data-slot="save-bar" id="save-bar">
  <span>Unsaved changes</span>
  <button type="button" id="save-reset">Discard</button>
  <button type="button" class="primary" id="save-apply">Save</button>
</div>

<div data-slot="dialog-content" id="unsaved-dialog" role="dialog" aria-label="Confirm discard">
  <p>You have unsaved changes.</p>
  <button type="button" id="close-dialog">OK</button>
</div>

<div class="toast-host" id="toast-host"></div>

<script>
  const BUGGY = ${buggy ? "true" : "false"};
  const tbody = document.getElementById("items-body");
  const errorBox = document.getElementById("error-box");
  const authBox = document.getElementById("auth-box");
  const rowOpened = document.getElementById("row-opened");
  const toastHost = document.getElementById("toast-host");
  let latestLoad = 0;

  function renderRows(items) {
    tbody.innerHTML = items.map(function (it, idx) {
      return '<tr class="clickable" data-poke-row>' +
        '<td>' + (BUGGY ? it.name : '<button type="button" class="row-action">' + it.name + '</button>') + '</td>' +
        '<td><span data-slot="status-badge">' + it.status + '</span></td>' +
        '<td>' + (idx === 0
          ? '<span class="chip-wrap"><button type="button" data-poke="overflow-chip">+2</button><span class="popover" data-poke="overflow-popover">tag-a, tag-b</span></span>'
          : 'tag-c') + '</td>' +
      '</tr>';
    }).join("");
    document.getElementById("row-count").textContent = items.length + " items";
    tbody.querySelectorAll("tr.clickable").forEach(function (tr) {
      tr.addEventListener("click", function () { rowOpened.classList.remove("hidden"); });
    });
    const chip = tbody.querySelector('[data-poke="overflow-chip"]');
    const pop = tbody.querySelector('[data-poke="overflow-popover"]');
    if (chip && pop) {
      chip.addEventListener("click", function (ev) {
        if (!BUGGY) {
          ev.stopPropagation();
          pop.classList.toggle("open");
        }
        // In BUGGY mode: does not stopPropagation and fails to open popover on tap!
      });
    }
  }

  async function loadItems(filter) {
    const request = ++latestLoad;
    errorBox.classList.remove("open");
    authBox.classList.remove("open");
    try {
      const res = await fetch("/api/items?filter=" + encodeURIComponent(filter));
      const data = res.ok ? await res.json() : null;
      if (!BUGGY && request !== latestLoad) return;
      if (!res.ok) {
        (res.status === 401 ? authBox : errorBox).classList.add("open");
        if (!BUGGY) renderRows([]);
        return;
      }
      renderRows(data.items);
    } catch {
      if (!BUGGY && request !== latestLoad) return;
      errorBox.classList.add("open");
      if (!BUGGY) renderRows([]);
    }
  }

  document.querySelector('[data-poke="filter-all"]').addEventListener("click", function () { loadItems("all"); });
  document.querySelector('[data-poke="filter-alt"]').addEventListener("click", function () { loadItems("alt"); });

  document.querySelector('[data-slot="search-toggle"]').addEventListener("click", function () {
    const inp = document.querySelector(".search-input");
    const expanded = inp.classList.toggle("open");
    if (BUGGY) {
      document.querySelector('[data-poke="filter-all"]').style.marginLeft = "14px";
    } else {
      inp.disabled = !expanded;
      this.setAttribute("aria-expanded", String(expanded));
      if (expanded) inp.focus();
    }
  });

  document.querySelector('[data-poke="refresh"]').addEventListener("click", function () {
    if (BUGGY) {
      const b = document.getElementById("shift-banner");
      b.classList.add("open");
      setTimeout(function () { b.classList.remove("open"); }, 180);
    }
    loadItems("all");
  });

  function pushToast(text, error = false) {
    const el = document.createElement("div");
    el.setAttribute("data-slot", "toast");
    if (error) el.setAttribute("role", "alert");
    el.textContent = text;
    toastHost.appendChild(el);
  }

  document.querySelector('[data-poke="mutate"]').addEventListener("click", async function () {
    const response = await fetch("/api/mutate", { method: "POST" }).catch(error => {
      if (BUGGY) throw error;
    });
    if (!BUGGY && !response?.ok) {
      pushToast("Operation failed", true);
      return;
    }
    pushToast("Operation queued");
    if (BUGGY) pushToast("Operation completed");
  });

  const drawerMain = document.getElementById("drawer-main");
  const drawerAlt = document.getElementById("drawer-alt");
  const saveBar = document.getElementById("save-bar");
  const dialog = document.getElementById("unsaved-dialog");
  const main = document.querySelector("main");
  let activeDrawer;
  let drawerTrigger;

  function openDrawer(drawer, trigger) {
    activeDrawer?.classList.remove("open");
    activeDrawer = drawer;
    drawer.classList.add("open");
    if (!BUGGY) {
      drawerTrigger = trigger;
      main.inert = saveBar.inert = true;
      drawer.querySelector("button").focus();
    }
  }

  function closeDrawer() {
    activeDrawer.classList.remove("open");
    activeDrawer = null;
    if (!BUGGY) {
      main.inert = saveBar.inert = false;
      drawerTrigger.focus();
    }
  }

  document.querySelector('[data-poke="open-drawer"]').addEventListener("click", function () { openDrawer(drawerMain, this); });
  document.querySelector('[data-poke="open-drawer-alt"]').addEventListener("click", function () { openDrawer(drawerAlt, this); });
  document.getElementById("close-drawer").addEventListener("click", closeDrawer);
  document.getElementById("close-drawer-alt").addEventListener("click", closeDrawer);
  document.querySelector('[data-poke="dirty-toggle"]').addEventListener("click", function () {
    saveBar.classList.toggle("open");
    if (!BUGGY) document.body.style.paddingBottom = saveBar.classList.contains("open") ? "84px" : "";
  });
  document.getElementById("save-reset").addEventListener("click", function () {
    saveBar.classList.remove("open");
    document.body.style.paddingBottom = "";
  });
  document.getElementById("close-dialog").addEventListener("click", function () { dialog.classList.remove("open"); });

  window.addEventListener("keydown", function (ev) {
    if (!BUGGY && activeDrawer) {
      if (ev.key === "Escape") {
        closeDrawer();
      } else if (ev.key === "Tab") {
        const controls = activeDrawer.querySelectorAll("button, input");
        const first = controls[0];
        const last = controls[controls.length - 1];
        if (document.activeElement === (ev.shiftKey ? first : last)) {
          ev.preventDefault();
          (ev.shiftKey ? last : first).focus();
        }
      }
    }
    if (ev.key === "Escape" && saveBar.classList.contains("open")) {
      if (BUGGY) dialog.classList.add("open");
    }
  });

  window.addEventListener("resize", function () {
    if (!BUGGY && document.activeElement && document.activeElement.matches('[data-poke="focus-target"]')) {
      document.activeElement.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  });

  loadItems("all");
</script>
</body>
</html>`;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", `http://127.0.0.1:${port}`);
  if (url.pathname === "/favicon.ico") {
    res.writeHead(204);
    return res.end();
  }
  if (url.pathname === "/healthz") {
    res.writeHead(200, { "Content-Type": "text/plain" });
    return res.end("ok");
  }
  if (url.pathname === "/clean" || url.pathname === "/buggy") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(renderPage(url.pathname.slice(1)));
  }
  if (url.pathname === "/api/items") {
    const filter = url.searchParams.get("filter") || "all";
    const items = filter === "alt"
      ? [{ name: "edge-gateway.example", status: "Active" }]
      : [
          { name: "alpha-service.example", status: "Healthy" },
          { name: "beta-worker.example", status: "Queued" },
        ];
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({ items }));
  }
  if (url.pathname === "/api/mutate" && req.method === "POST") {
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({ ok: true }));
  }
  res.writeHead(404, { "Content-Type": "text/plain" });
  res.end("not found");
});

server.listen(port, "127.0.0.1", () => {
  console.log(`Fixture server listening on http://127.0.0.1:${server.address().port}`);
});
for (const sig of ["SIGINT", "SIGTERM"]) {
  process.once(sig, () => { server.close(() => process.exit(0)); });
}
