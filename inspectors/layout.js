/* Shared deterministic layout, CSS cascade, occlusion & a11y inspector (v0.2.1).
 * 100% app-agnostic: zero app-specific classes or IDs.
 */
(function (global) {
  function rectObj(r) {
    return {
      x: Math.round(r.x * 10) / 10,
      y: Math.round(r.y * 10) / 10,
      width: Math.round(r.width * 10) / 10,
      height: Math.round(r.height * 10) / 10,
    };
  }

  function cssPath(el) {
    if (!el || el.nodeType !== 1) return "";
    if (el.id) return `#${el.id}`;
    const slot = el.getAttribute("data-slot");
    if (slot) return `${el.tagName.toLowerCase()}[data-slot="${slot}"]`;
    const role = el.getAttribute("role");
    if (role) return `${el.tagName.toLowerCase()}[role="${role}"]`;
    const cls = typeof el.className === "string"
      ? el.className.trim().split(/\s+/).filter(Boolean).slice(0, 2).join(".")
      : "";
    return cls ? `${el.tagName.toLowerCase()}.${cls}` : el.tagName.toLowerCase();
  }

  function isSrOnly(el, style) {
    if (!el || el.nodeType !== 1) return false;
    if (el.classList && el.classList.contains("sr-only") && document.activeElement !== el) return true;
    const s = style || global.getComputedStyle(el);
    if (s.clipPath && s.clipPath.includes("inset(50%)")) return true;
    if (s.clip === "rect(0px, 0px, 0px, 0px)" || s.clip === "rect(1px, 1px, 1px, 1px)") return true;
    const r = el.getBoundingClientRect();
    if (r.width <= 1.5 && r.height <= 1.5 && s.overflow === "hidden") return true;
    return false;
  }

  function isVisible(el) {
    if (!el || el.nodeType !== 1) return false;
    const style = global.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
      return false;
    }
    if (isSrOnly(el, style)) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0.5 && r.height > 0.5;
  }

  function findOpenSurfaces(extraSelectors) {
    const base = '[data-slot="drawer-content"], [data-slot="dialog-content"], [role="dialog"], dialog[open]';
    const sel = Array.isArray(extraSelectors) && extraSelectors.length
      ? base + ", " + extraSelectors.join(", ")
      : base;
    let raw = [];
    try { raw = Array.from(document.querySelectorAll(sel)); } catch { raw = Array.from(document.querySelectorAll(base)); }
    const visible = raw.filter(isVisible);
    return visible.filter((el) => !visible.some((other) => other !== el && el.contains(other)));
  }

  function isFloatingOverlay(el) {
    let cur = el;
    while (cur && cur !== document.body && cur !== document.documentElement) {
      if (cur.nodeType === 1) {
        const s = global.getComputedStyle(cur);
        if (cur.matches('[data-slot="toast"], [data-sonner-toast], [data-sonner-toaster], [role="status"], [role="alert"], [data-slot="save-bar"]')) {
          if (s.position === "fixed" || s.position === "sticky" || s.position === "absolute" || cur.closest('[data-sonner-toaster], [aria-live]')) {
            // Confirm an ancestor or element itself is positioned out-of-flow
            let p = cur;
            while (p && p !== document.body) {
              const ps = global.getComputedStyle(p);
              if (ps.position === "fixed" || ps.position === "sticky" || ps.position === "absolute") return cur;
              p = p.parentElement;
            }
          }
        }
        if (s.position === "fixed" && !cur.matches('[data-slot="drawer-content"], [data-slot="dialog-content"], [role="dialog"], dialog, header, nav, aside')) {
          const z = parseInt(s.zIndex, 10);
          if (!Number.isNaN(z) && z >= 20) return cur;
        }
      }
      cur = cur.parentElement;
    }
    return null;
  }

  function isTransparentColor(c) {
    return !c || c === "transparent" || c === "rgba(0, 0, 0, 0)";
  }

  function hasResolvedPageBackground() {
    if (!isTransparentColor(global.getComputedStyle(document.body).backgroundColor)) return true;
    if (!isTransparentColor(global.getComputedStyle(document.documentElement).backgroundColor)) return true;
    // Also accept full-height app root or main container providing an explicit opaque canvas
    const roots = Array.from(document.querySelectorAll("main, #root, #app, body > div")).filter(isVisible);
    for (const el of roots) {
      const r = el.getBoundingClientRect();
      if (r.width >= global.innerWidth * 0.8 && r.height >= Math.min(global.innerHeight * 0.6, 300)) {
        if (!isTransparentColor(global.getComputedStyle(el).backgroundColor)) return true;
      }
    }
    return false;
  }

  function checkCssLayers(thresholds) {
    const findings = [];
    const reqOrder = Array.isArray(thresholds.required_layer_order) ? thresholds.required_layer_order.filter(Boolean) : [];
    const enforceLayers = Boolean(thresholds.check_css_layers) || reqOrder.length >= 2;

    if (enforceLayers && reqOrder.length >= 2) {
      const layers = [];
      try {
        for (const sheet of Array.from(document.styleSheets)) {
          let rules;
          try { rules = sheet.cssRules; } catch { continue; }
          if (!rules) continue;
          for (const rule of Array.from(rules)) {
            if (Array.isArray(rule.nameList)) {
              for (const n of rule.nameList) {
                if (n && !layers.includes(n)) layers.push(n);
              }
            } else if (typeof rule.name === "string" && rule.name
                && (typeof CSSLayerBlockRule === "undefined" || rule instanceof CSSLayerBlockRule)) {
              if (!layers.includes(rule.name)) layers.push(rule.name);
            }
          }
        }
      } catch {}

      for (let i = 0; i < reqOrder.length - 1; i++) {
        const earlier = reqOrder[i];
        const later = reqOrder[i + 1];
        const idxA = layers.indexOf(earlier);
        const idxB = layers.indexOf(later);
        if (idxB !== -1 && (idxA === -1 || idxA > idxB)) {
          findings.push({
            rule: "css_layer_cascade",
            severity: "error",
            selector: "styleSheets",
            rect: { x: 0, y: 0, width: 0, height: 0 },
            actual: `layers=[${layers.join(",")}]`,
            expected: `layer '${earlier}' declared before '${later}'`,
          });
          break;
        }
      }
    }

    if (thresholds.require_theme_background && !hasResolvedPageBackground()) {
      findings.push({
        rule: "css_layer_cascade",
        severity: "error",
        selector: "body",
        rect: { x: 0, y: 0, width: 0, height: 0 },
        actual: "body/html/main backgroundColor is transparent",
        expected: "resolved non-transparent theme background",
      });
    }

    const legacy = Array.isArray(thresholds.legacy_selectors) ? thresholds.legacy_selectors : [];
    for (const sel of legacy) {
      if (!sel) continue;
      let hit = null;
      try { hit = document.querySelector(sel); } catch { continue; }
      if (hit && isVisible(hit)) {
        findings.push({
          rule: "css_layer_cascade",
          severity: "error",
          selector: sel,
          rect: rectObj(hit.getBoundingClientRect()),
          actual: `legacy selector present: ${sel}`,
          expected: "no legacy selectors in DOM",
        });
      }
    }
    return findings;
  }

  const toolbarCheckbox = 'input[type="checkbox"], [role="checkbox"]';

  function isNonInteractiveCounter(el) {
    if (!el || el.nodeType !== 1) return false;
    const tag = el.tagName.toLowerCase();
    return (el.matches('[data-slot="filter-count"], output, [role="status"]')
        || tag === "span" || tag === "p" || tag === "small" || tag === "label")
      && !el.matches(toolbarCheckbox)
      && !el.querySelector(`button, input, select, a[href], [role="combobox"], ${toolbarCheckbox}`);
  }

  const toolbarLeaf = `button, input:not([type="hidden"]), select, [role="button"], [role="combobox"], [role="radio"], [role="tab"], ${toolbarCheckbox}`;
  const toolbarGroup = '[role="radiogroup"], [role="group"], [role="tablist"]';
  const groupMembers = {
    group: 'button[aria-pressed], [role="button"][aria-pressed]',
    radiogroup: 'input[type="radio"], [role="radio"]',
    tablist: '[role="tab"]',
  };

  function isToolbarControlItem(el) {
    if (global.getComputedStyle(el).display === "contents") {
      return Array.from(el.children).some(isToolbarControlItem);
    }
    if (!isVisible(el)) return false;
    if (isNonInteractiveCounter(el)) return false;
    if (el.matches(toolbarLeaf + ", " + toolbarGroup + ', [data-slot="search-input"], [data-slot="search-toggle"]')) {
      return true;
    }
    return Boolean(el.querySelector(toolbarLeaf));
  }

  function unwrapToolbarItems(bar) {
    let container = bar;
    // Strip non-interactive counter siblings FIRST, then unwrap single-child wrapper containers
    for (let depth = 0; depth < 4; depth++) {
      const interactiveChildren = Array.from(container.children).filter(isToolbarControlItem);
      if (interactiveChildren.length === 1 && interactiveChildren[0].tagName === "DIV"
          && !interactiveChildren[0].matches(toolbarGroup + ', [data-slot="search-input"]')) {
        const inner = Array.from(interactiveChildren[0].children).filter(isToolbarControlItem);
        if (inner.length >= 2) {
          container = interactiveChildren[0];
          continue;
        }
      }
      break;
    }
    return {
      container,
      items: Array.from(container.children).filter(isToolbarControlItem),
    };
  }

  function toolbarControlsByGroup(container, items) {
    const leaves = items.flatMap((item) => item.matches(toolbarLeaf) ? [item] : [...item.querySelectorAll(toolbarLeaf)])
      .filter(isVisible);
    const compounds = new Set(Array.from(container.querySelectorAll(toolbarGroup)).filter((group) => {
      if (!isVisible(group)) return false;
      const members = leaves.filter((leaf) => group.contains(leaf));
      const memberSelector = groupMembers[group.getAttribute("role")];
      return members.length >= 2 && members.every((member) => member.matches(memberSelector));
    }));
    const groups = new Map();
    for (const el of leaves) {
      let control = el;
      for (let parent = el.parentElement; parent !== container; parent = parent.parentElement) {
        if (compounds.has(parent)) {
          control = parent;
          break;
        }
      }
      if (!groups.has(control)) groups.set(control, []);
      groups.get(control).push(el);
    }
    return groups;
  }

  function rowSpread(rects) {
    const centers = rects.map((r) => r.top + r.height / 2);
    return Math.max(...centers) - Math.min(...centers);
  }

  function hasLabeledFormField(container) {
    const labels = Array.from(container.querySelectorAll("label")).filter(isVisible);
    if (!labels.length) return false;
    // Detect stacked label+control form groups (not inline search/filter toolbars)
    for (const lbl of labels) {
      const parent = lbl.parentElement;
      if (!parent || !container.contains(parent)) continue;
      const ctrl = parent.querySelector("input, select, textarea, [role='combobox']");
      if (ctrl && isVisible(ctrl)) {
        const lr = lbl.getBoundingClientRect();
        const cr = ctrl.getBoundingClientRect();
        if (cr.top >= lr.bottom - 2) return true;
      }
    }
    return false;
  }

  function discoverToolbars(extraSelectors) {
    const found = new Set();
    const explicit = ['[role="toolbar"]', '[data-slot="filter-bar"]'];
    if (Array.isArray(extraSelectors)) {
      for (const s of extraSelectors) if (s) explicit.push(s);
    }
    for (const sel of explicit) {
      try {
        document.querySelectorAll(sel).forEach((el) => { if (isVisible(el)) found.add(el); });
      } catch {}
    }

    // Structural discovery: visible horizontal filter bars inside <main> (excluding forms/labeled fields/card headings)
    const root = document.querySelector("main") || document.body;
    const candidates = Array.from(root.querySelectorAll("div, section")).filter((el) => {
      if (!isVisible(el)) return false;
      if (el.closest('header, nav, table, form, [role="dialog"], [data-slot="drawer-content"], [data-slot="dialog-content"], [data-slot="save-bar"]')) return false;
      if (el.querySelector("h1, h2, h3, h4, table, form")) return false;
      if (hasLabeledFormField(el)) return false;
      const s = global.getComputedStyle(el);
      if (s.display !== "flex" && s.display !== "inline-flex" && s.display !== "grid") return false;
      if (s.flexDirection === "column" || s.flexDirection === "column-reverse") return false;
      const r = el.getBoundingClientRect();
      if (r.height > 160 || r.width < 200) return false;
      const { items } = unwrapToolbarItems(el);
      if (items.length < 2) return false;
      // Require genuine filter-bar signal (search input or radiogroup/filter-select alongside >= 1 other control)
      const hasSearchOrFilterGroup = Boolean(el.querySelector('input[type="search"], [data-slot="search-input"], [data-slot="search-toggle"], [role="radiogroup"]'));
      return hasSearchOrFilterGroup;
    });

    for (const c of candidates) {
      const covered = Array.from(found).some((existing) => existing === c || existing.contains(c) || c.contains(existing));
      if (!covered) found.add(c);
    }

    const list = Array.from(found);
    return list.filter((el) => !list.some((other) => other !== el && el.contains(other)));
  }

  function getOverlayOwner(el) {
    const root = el && el.getRootNode ? el.getRootNode() : document;
    if (root && root !== document && root.host) {
      return `shadow(${cssPath(root.host)})`;
    }
    return cssPath(el);
  }

  const overlayScope = `:is(section, article, form, fieldset, nav, aside, header, footer, dialog, [role="region"], [role="dialog"], ${toolbarGroup})[id]:not([id=""])`;
  const observedOverlays = new WeakMap();

  function checkOverlayOcclusion(surfaces) {
    const findings = [];
    const scope = surfaces.length ? surfaces[0] : document.body;
    const candidates = Array.from(scope.querySelectorAll(
      'header button, header a[href], nav a[href], nav button, main button, [role="toolbar"] button, [role="toolbar"] input, [data-slot="filter-bar"] button, [data-slot="filter-bar"] input, [role="tab"], [role="radio"]'
    )).filter(isVisible);

    for (const el of candidates) {
      if (isFloatingOverlay(el)) continue;
      const r = el.getBoundingClientRect();
      if (r.bottom <= 2 || r.top >= global.innerHeight - 2 || r.right <= 2 || r.left >= global.innerWidth - 2) continue;
      const cx = Math.min(Math.max(r.left + r.width / 2, 1), global.innerWidth - 1);
      const cy = Math.min(Math.max(r.top + r.height / 2, 1), global.innerHeight - 1);
      const hit = document.elementFromPoint(cx, cy);
      if (!hit || hit === el || el.contains(hit) || hit.contains(el)) continue;
      const overlay = isFloatingOverlay(hit);
      if (overlay) {
        const owner = getOverlayOwner(overlay);
        const selector = cssPath(el);
        const actual = `center (${Math.round(cx)},${Math.round(cy)}) occluded by floating ${owner}`;
        const previous = observedOverlays.get(el);
        // Keep the original label when the same nodes give the same hit observation.
        if (previous?.overlay === overlay && previous.finding.actual === actual
            && previous.finding.selector === selector) {
          findings.push(previous.finding);
          continue;
        }
        const parent = !el.id && el.parentElement.closest(overlayScope);
        const finding = {
          rule: "overlay_occlusion",
          severity: "error",
          selector,
          ...(parent ? { control_context: cssPath(parent) } : {}),
          rect: rectObj(r),
          actual,
          expected: "interactive control center clickable without floating overlay occlusion",
        };
        observedOverlays.set(el, { overlay, finding });
        findings.push(finding);
      }
    }
    return findings;
  }

  function checkPopupClipping() {
    const findings = [];
    const popups = Array.from(document.querySelectorAll(
      '[role="tooltip"], [role="menu"], [role="listbox"], [popover]:popover-open, [data-slot="popover-content"], [data-slot="tooltip-content"]'
    )).filter(isVisible);

    for (const pop of popups) {
      const pr = pop.getBoundingClientRect();
      let p = pop.parentElement;
      for (let d = 0; d < 6 && p && p !== document.body; d++, p = p.parentElement) {
        const ps = global.getComputedStyle(p);
        if (ps.overflowX === "hidden" || ps.overflowX === "clip" || ps.overflowY === "hidden" || ps.overflowY === "clip") {
          const ar = p.getBoundingClientRect();
          if (pr.right > ar.right + 1.5 || pr.left < ar.left - 1.5 || pr.bottom > ar.bottom + 1.5 || pr.top < ar.top - 1.5) {
            findings.push({
              rule: "popup_clipping",
              severity: "error",
              selector: cssPath(pop),
              rect: rectObj(pr),
              actual: `popup [${Math.round(pr.left)}..${Math.round(pr.right)}] clipped by ${cssPath(p)} [${Math.round(ar.left)}..${Math.round(ar.right)}]`,
              expected: "popup rendered via portal or within non-clipping ancestor",
            });
            break;
          }
        }
      }
    }
    return findings;
  }

  function hasKeyboardTableContainer(tr) {
    let cur = tr.parentElement;
    for (let d = 0; d < 6 && cur && cur !== document.body; d++, cur = cur.parentElement) {
      const ti = cur.getAttribute("tabindex");
      if (ti !== null && parseInt(ti, 10) >= 0) return true;
      if (cur.getAttribute("role") === "grid" || cur.hasAttribute("aria-activedescendant")) return true;
    }
    return false;
  }

  function isUtilityOnlyButton(el) {
    const label = ((el.getAttribute("aria-label") || "") + " " + (el.textContent || "")).toLowerCase();
    return /\b(copy|копир|скопир|expand|more|options|menu)\b/.test(label);
  }

  function checkPointerOnlyRows() {
    const findings = [];
    const tablesSeen = new Set();
    const rows = Array.from(document.querySelectorAll("tbody tr")).filter(isVisible);
    for (const tr of rows) {
      const tbl = tr.closest("table") || tr.parentElement;
      if (tablesSeen.has(tbl)) continue;
      const s = global.getComputedStyle(tr);
      if (s.cursor !== "pointer") continue;
      if (hasKeyboardTableContainer(tr)) {
        tablesSeen.add(tbl);
        continue;
      }
      const rowTab = tr.getAttribute("tabindex");
      const hasRowKey = rowTab !== null && parseInt(rowTab, 10) >= 0;
      // Check ALL cells in the row for a non-utility keyboard-focusable activation control
      const interactives = Array.from(tr.querySelectorAll('td a[href], td button, td [role="button"], td [tabindex="0"]'))
        .filter((el) => isVisible(el) && !isUtilityOnlyButton(el));
      if (!hasRowKey && interactives.length === 0) {
        tablesSeen.add(tbl);
        findings.push({
          rule: "pointer_only_interactive",
          severity: "warning",
          selector: cssPath(tr),
          rect: rectObj(tr.getBoundingClientRect()),
          actual: "clickable table row (cursor:pointer) has no keyboard-focusable row, table container, or primary action link/button",
          expected: "keyboard-accessible row activation",
        });
      }
    }
    return findings;
  }

  function checkBrokenImages(pokeBlockedUrls) {
    const blocked = new Set(pokeBlockedUrls);
    const findings = [];
    const imgs = Array.from(document.querySelectorAll("img")).filter((img) => {
      const s = global.getComputedStyle(img);
      return s.display !== "none" && s.visibility !== "hidden" && parseFloat(s.opacity) > 0;
    });
    for (const img of imgs) {
      if (img.complete && img.naturalWidth === 0) {
        const source = img.currentSrc || (img.getAttribute("src") && img.src);
        if (source && blocked.has(source.split("#", 1)[0])) continue;
        findings.push({
          rule: "broken_image",
          severity: "error",
          selector: cssPath(img),
          rect: rectObj(img.getBoundingClientRect()),
          actual: `broken img src="${(img.getAttribute("src") || "").slice(0, 80)}" (naturalWidth=0)`,
          expected: "visible image loaded with naturalWidth > 0",
        });
      }
    }
    return findings;
  }

  function inspectLayout(thresholdsInput, pokeBlockedUrls, preserveSaveBarScroll) {
    const thresholds = Object.assign({
      savebar_clearance_px: 16,
      toolbar_shift_max_px: 1.5,
      control_height_delta_max_px: 2.5,
      header_align_delta_max_px: 8.0,
      search_gap_max_px: 32.0,
      check_css_layers: false,
      require_theme_background: false,
      required_layer_order: [],
      legacy_selectors: [],
      toolbar_selectors: [],
      surface_selectors: [],
    }, thresholdsInput || {});

    const findings = [];
    const vw = global.innerWidth;
    const isDesktop = vw >= 1280;

    // 1. Page horizontal overflow
    const pageOverflowX = Math.max(0, Math.round(document.documentElement.scrollWidth - document.documentElement.clientWidth));
    if (pageOverflowX > 1) {
      findings.push({
        rule: "page_overflow_x",
        severity: "error",
        selector: "html",
        rect: { x: 0, y: 0, width: document.documentElement.scrollWidth, height: global.innerHeight },
        actual: `overflowX=${pageOverflowX}px (scrollWidth=${document.documentElement.scrollWidth}, clientWidth=${document.documentElement.clientWidth})`,
        expected: "overflowX <= 1px",
      });
    }

    // 2. Open surfaces: single-surface rule + drawer/dialog overflow + drawer widths
    const surfaces = findOpenSurfaces(thresholds.surface_selectors);
    const drawerWidths = [];
    if (surfaces.length > 1) {
      findings.push({
        rule: "multi_surface",
        severity: "error",
        selector: surfaces.map(cssPath).join(" + "),
        rect: rectObj(surfaces[1].getBoundingClientRect()),
        actual: `open_surfaces=${surfaces.length}`,
        expected: "open_surfaces <= 1",
      });
    }

    for (const s of surfaces) {
      const sr = s.getBoundingClientRect();
      if (s.matches('[data-slot="drawer-content"], aside[role="dialog"], aside')) {
        drawerWidths.push(Math.round(sr.width));
      }
      const sOverflow = Math.max(0, Math.round(s.scrollWidth - s.clientWidth));
      if (sOverflow > 1) {
        findings.push({
          rule: "drawer_overflow_x",
          severity: "error",
          selector: cssPath(s),
          rect: rectObj(sr),
          actual: `scrollWidth=${s.scrollWidth} > clientWidth=${s.clientWidth}`,
          expected: "scrollWidth <= clientWidth + 1",
        });
      }
      const body = s.querySelector('[data-slot="drawer-body"], [data-slot="dialog-body"]');
      if (body && isVisible(body)) {
        const bOverflow = Math.max(0, Math.round(body.scrollWidth - body.clientWidth));
        if (bOverflow > 1) {
          findings.push({
            rule: "drawer_overflow_x",
            severity: "error",
            selector: cssPath(body),
            rect: rectObj(body.getBoundingClientRect()),
            actual: `body scrollWidth=${body.scrollWidth} > clientWidth=${body.clientWidth}`,
            expected: "scrollWidth <= clientWidth + 1",
          });
        }
      }
    }

    // 3. Silent truncation
    const truncCandidates = Array.from(document.querySelectorAll(
      'button, [data-slot="status-badge"], td'
    ));
    const seenTrunc = new Set();
    for (const el of truncCandidates) {
      if (!isVisible(el)) continue;
      if (el.classList.contains("truncate")) continue;
      const style = global.getComputedStyle(el);
      if (style.textOverflow === "ellipsis" && el.hasAttribute("title")) continue;

      const text = (el.textContent || "").trim();
      const r = el.getBoundingClientRect();
      if (el.tagName === "TD" && text.length === 0 && style.overflowX === "visible") continue;

      if (el.scrollWidth > el.clientWidth + 1.5
          && style.overflowX !== "visible"
          && style.overflowX !== "auto" && style.overflowX !== "scroll") {
        const key = cssPath(el);
        if (!seenTrunc.has(key)) {
          seenTrunc.add(key);
          findings.push({
            rule: "silent_truncation",
            severity: "error",
            selector: key,
            rect: rectObj(r),
            actual: `scrollWidth=${el.scrollWidth} > clientWidth=${el.clientWidth} text="${text.slice(0, 32)}"`,
            expected: "scrollWidth <= clientWidth + 1",
          });
        }
      }

      const parent = el.parentElement;
      if (parent && isVisible(parent)) {
        const ps = global.getComputedStyle(parent);
        if (ps.overflowX === "hidden" || ps.overflowX === "clip") {
          const pr = parent.getBoundingClientRect();
          if (r.right > pr.right + 1.5) {
            const key = `${cssPath(el)}@right`;
            if (!seenTrunc.has(key)) {
              seenTrunc.add(key);
              findings.push({
                rule: "silent_truncation",
                severity: "error",
                selector: cssPath(el),
                rect: rectObj(r),
                actual: `child.right=${Math.round(r.right)} > parent.right=${Math.round(pr.right)}`,
                expected: "child.right <= parent.right + 1",
              });
            }
          }
        }
      }
    }

    // 4. Purely structural toolbar discovery & checks
    const filterBars = discoverToolbars(thresholds.toolbar_selectors);
    const toolbarControls = [];
    let toolbarWrapped = false;
    let searchPresent = false;
    let searchCollapsible = null;
    let searchWidth = null;

    for (const bar of filterBars) {
      const { container, items } = unwrapToolbarItems(bar);
      const groups = toolbarControlsByGroup(container, items);
      if (isDesktop && (groups.size >= 2 || Array.from(groups.values()).some((controls) => controls.length >= 2))) {
        const rects = Array.from(groups.keys(), (el) => ({ el, r: el.getBoundingClientRect() }));
        const spread = Math.max(
          rowSpread(rects.map(({ r }) => r)),
          ...Array.from(groups.values(), (controls) => rowSpread(controls.map((el) => el.getBoundingClientRect()))),
        );
        if (spread > 12) {
          toolbarWrapped = true;
          findings.push({
            rule: "toolbar_wrap_or_height",
            severity: "error",
            selector: cssPath(container),
            rect: rectObj(container.getBoundingClientRect()),
            actual: `wrapped_to_multiple_rows Δy=${Math.round(spread)}px`,
            expected: "single row on desktop (Δy <= 12px)",
          });
        }
        for (const checkboxes of [false, true]) {
          const heights = rects.filter(({ el }) => el.matches(toolbarCheckbox) === checkboxes)
            .map(({ r }) => r.height);
          if (heights.length < 2) continue;
          const min = Math.min(...heights);
          const max = Math.max(...heights);
          const hDelta = max - min;
          if (hDelta <= thresholds.control_height_delta_max_px) continue;
          findings.push({
            rule: "toolbar_wrap_or_height",
            severity: "error",
            selector: cssPath(container),
            rect: rectObj(container.getBoundingClientRect()),
            actual: `control height delta=${Math.round(hDelta * 10) / 10}px (min=${Math.round(min)}, max=${Math.round(max)})`,
            expected: `height delta <= ${thresholds.control_height_delta_max_px}px`,
          });
        }

        const searchEl = container.querySelector('[data-slot="search-input"], [data-slot="search-toggle"], input[type="search"]');
        if (searchEl && isVisible(searchEl)) {
          searchPresent = true;
          const sr = searchEl.getBoundingClientRect();
          searchWidth = Math.round(sr.width);
          searchCollapsible = searchEl.hasAttribute("data-collapsible")
            || searchEl.matches('[data-slot="search-toggle"]')
            || sr.width <= 48;
        }

        for (const { el, r } of rects) {
          toolbarControls.push({ selector: cssPath(el), ...rectObj(r) });
        }
      }
    }

    if (!searchPresent) {
      const standalone = document.querySelector('[data-slot="search-input"], [data-slot="search-toggle"], input[type="search"]');
      if (standalone && isVisible(standalone)) {
        searchPresent = true;
        const sr = standalone.getBoundingClientRect();
        searchWidth = Math.round(sr.width);
        searchCollapsible = standalone.hasAttribute("data-collapsible")
          || standalone.matches('[data-slot="search-toggle"]')
          || sr.width <= 48;
      }
    }

    // 5. Generic header title vs action buttons alignment
    let headerActionsDeltaY = null;
    let header = document.querySelector('[data-slot="page-heading"], main header');
    if (!header || !isVisible(header)) {
      const mainH1 = document.querySelector("main h1, h1");
      if (mainH1 && isVisible(mainH1)) {
        let p = mainH1.parentElement;
        for (let d = 0; d < 3 && p && p !== document.body; d++, p = p.parentElement) {
          const btns = Array.from(p.querySelectorAll("button, a[role='button']")).filter(isVisible);
          if (btns.length > 0 && p.getBoundingClientRect().height < 140) {
            header = p;
            break;
          }
        }
      }
    }
    if (header && isVisible(header) && isDesktop) {
      const h1 = header.querySelector("h1, h2");
      const btns = Array.from(header.querySelectorAll("button, a[role='button']")).filter(isVisible);
      if (h1 && isVisible(h1) && btns.length > 0) {
        headerActionsDeltaY = 0;
        // Measure the full heading text block (h1 + optional subtitle wrapper) if it doesn't contain action buttons
        let titleBlock = h1;
        if (h1.parentElement && h1.parentElement !== header
            && !h1.parentElement.querySelector("button, a[role='button']")) {
          const pr = h1.parentElement.getBoundingClientRect();
          if (pr.height <= 120) titleBlock = h1.parentElement;
        }
        const h1r = titleBlock.getBoundingClientRect();
        const h1Mid = h1r.top + h1r.height / 2;
        for (const b of btns) {
          const br = b.getBoundingClientRect();
          const bMid = br.top + br.height / 2;
          const delta = Math.abs(bMid - h1Mid);
          if (delta > headerActionsDeltaY) headerActionsDeltaY = Math.round(delta * 10) / 10;
          if (delta > thresholds.header_align_delta_max_px) {
            findings.push({
              rule: "header_misaligned",
              severity: "error",
              selector: cssPath(b),
              rect: rectObj(br),
              actual: `header button center Δy=${Math.round(delta * 10) / 10}px vs heading block`,
              expected: `Δy <= ${thresholds.header_align_delta_max_px}px`,
            });
          }
        }
      }
    }

    let restoreScroll;
    try {
      // 6. SaveBar clearance & hit-test
      const saveBar = document.querySelector('[data-slot="save-bar"]');
      if (saveBar && isVisible(saveBar)) {
        const scrollHost = surfaces.length
          ? (surfaces[0].querySelector('[data-slot="drawer-body"], [data-slot="dialog-body"]') || surfaces[0])
          : (document.scrollingElement || document.documentElement);
        if (scrollHost && scrollHost.scrollHeight > scrollHost.clientHeight) {
          if (preserveSaveBarScroll) {
            const previousScroll = { top: scrollHost.scrollTop, left: scrollHost.scrollLeft, behavior: "instant" };
            restoreScroll = () => scrollHost.scrollTo(previousScroll);
            scrollHost.scrollTo({ top: scrollHost.scrollHeight, behavior: "instant" });
          } else {
            scrollHost.scrollTop = scrollHost.scrollHeight;
          }
        }
        const sbRect = saveBar.getBoundingClientRect();
        const scope = surfaces.length ? surfaces[0] : (document.querySelector("main") || document.body);
        const controls = Array.from(scope.querySelectorAll("input, textarea, select, button"))
          .filter((el) => isVisible(el) && !saveBar.contains(el) && !el.closest('[data-slot="save-bar"]'));
        if (controls.length > 0) {
          let last = controls[0];
          let maxBottom = last.getBoundingClientRect().bottom;
          for (const c of controls) {
            const b = c.getBoundingClientRect().bottom;
            if (b > maxBottom) {
              maxBottom = b;
              last = c;
            }
          }
          const lr = last.getBoundingClientRect();
          const clearance = sbRect.top - lr.bottom;
          const cx = Math.min(Math.max(lr.left + lr.width / 2, 1), global.innerWidth - 1);
          const cy = Math.min(Math.max(lr.top + lr.height / 2, 1), global.innerHeight - 1);
          const hit = document.elementFromPoint(cx, cy);
          const occluded = hit && hit !== last && !last.contains(hit) && !hit.contains(last);

          if (clearance < thresholds.savebar_clearance_px || occluded) {
            findings.push({
              rule: "savebar_clearance",
              severity: "error",
              selector: cssPath(last),
              rect: rectObj(lr),
              actual: `clearance=${Math.round(clearance * 10) / 10}px, occluded=${Boolean(occluded)}${occluded ? " by " + cssPath(hit) : ""}`,
              expected: `clearance >= ${thresholds.savebar_clearance_px}px and clickable at center`,
            });
          }
        }
      }

      // 7. CSS cascade & opt-in layer profile
      findings.push(...checkCssLayers(thresholds));

      // 8. Generic floating overlay occlusion
      findings.push(...checkOverlayOcclusion(surfaces));

      // 9. Generic popup clipping
      findings.push(...checkPopupClipping());

      // 10. Pointer-only table rows (respects keyboard-managed table containers & all cells)
      findings.push(...checkPointerOnlyRows());

      // 11. Broken visible images
      findings.push(...checkBrokenImages(pokeBlockedUrls));
    } finally {
      restoreScroll?.();
    }

    return {
      metrics: {
        overflow_x: pageOverflowX,
        drawer_widths: drawerWidths,
        toolbar_controls: toolbarControls,
        toolbar_wrapped: toolbarWrapped,
        header_actions_delta_y: headerActionsDeltaY,
        search_present: searchPresent,
        search_collapsible: searchCollapsible,
        search_width: searchWidth,
        open_surfaces: surfaces.length,
        dom_nodes: document.getElementsByTagName("*").length,
      },
      findings,
    };
  }

  function mapDomSnapshot() {
    const surfaces = findOpenSurfaces([]);
    const main = document.querySelector("main") || document.body;
    const textSample = (main.innerText || "").replace(/\s+/g, " ").trim().slice(0, 600);
    // Simple deterministic FNV-1a 32-bit fingerprint for content deduplication / coverage honesty
    let h = 2166136261;
    for (let i = 0; i < textSample.length; i++) {
      h ^= textSample.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    const fingerprint = (h >>> 0).toString(16).padStart(8, "0");

    const headings = Array.from(document.querySelectorAll("h1, h2"))
      .filter(isVisible)
      .map((el) => (el.textContent || "").replace(/\s+/g, " ").trim())
      .filter(Boolean)
      .slice(0, 8);

    const navLinks = Array.from(document.querySelectorAll("nav a[href], aside a[href], header a[href]"))
      .filter(isVisible)
      .map((a) => ({
        href: a.getAttribute("href") || "",
        label: (a.textContent || a.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim().slice(0, 60),
      }))
      .filter((x) => x.href && !x.href.startsWith("http") && !x.href.startsWith("mailto:") && !x.href.startsWith("javascript:"));

    const tabs = Array.from(document.querySelectorAll('[role="tab"]'))
      .filter(isVisible)
      .map((el) => ({
        label: (el.textContent || el.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim().slice(0, 60),
        selected: el.getAttribute("aria-selected") === "true",
      }))
      .filter((x) => x.label);

    const actions = Array.from((document.querySelector("main") || document.body).querySelectorAll("button"))
      .filter(isVisible)
      .map((b) => (b.textContent || b.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim().slice(0, 50))
      .filter(Boolean)
      .slice(0, 20);

    const tourAnchors = Array.from(document.querySelectorAll("[data-tour]"))
      .filter(isVisible)
      .map((el) => el.getAttribute("data-tour"))
      .filter(Boolean);

    const layers = [];
    try {
      for (const sheet of Array.from(document.styleSheets)) {
        let rules; try { rules = sheet.cssRules; } catch { continue; }
        if (!rules) continue;
        for (const rule of Array.from(rules)) {
          if (Array.isArray(rule.nameList)) {
            for (const n of rule.nameList) if (n && !layers.includes(n)) layers.push(n);
          } else if (typeof rule.name === "string" && rule.name && (typeof CSSLayerBlockRule === "undefined" || rule instanceof CSSLayerBlockRule)) {
            if (!layers.includes(rule.name)) layers.push(rule.name);
          }
        }
      }
    } catch {}

    return {
      final_url: global.location.href,
      title: document.title || "",
      modal_open: surfaces.length > 0,
      modal_labels: surfaces.map((s) => (s.getAttribute("aria-label") || (s.querySelector("h1,h2,h3") || {}).textContent || cssPath(s)).trim().slice(0, 80)),
      content_fingerprint: fingerprint,
      dom_nodes: document.getElementsByTagName("*").length,
      headings,
      nav_links: navLinks,
      tabs,
      actions,
      tour_anchors: Array.from(new Set(tourAnchors)),
      css_layers: layers,
    };
  }

  function snapshotToolbar(extraSelectors) {
    const bars = discoverToolbars(extraSelectors);
    const out = [];
    for (const bar of bars) {
      const { items } = unwrapToolbarItems(bar);
      for (const el of items) {
        if (el.matches('[data-slot="search-input"], [data-slot="search-toggle"]') || el.querySelector('[data-slot="search-toggle"]')) continue;
        const r = el.getBoundingClientRect();
        out.push({ key: cssPath(el), x: r.x, y: r.y });
      }
    }
    return out;
  }

  global.__pokeSaveBarVisible = () => Array.from(
    document.querySelectorAll('[data-slot="save-bar"]')
  ).some(isVisible);
  global.__pokeLayout = inspectLayout;
  global.__pokeSnapshotToolbar = snapshotToolbar;
  global.__pokeCheckPopups = checkPopupClipping;
  global.__pokeMapDom = mapDomSnapshot;
})(window);
