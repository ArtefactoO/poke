# Poke 0.1.0 — CLI Contract & Report Schema

## 1. Architecture & Embedded Inspectors

`poke` is a standalone Rust CLI that drives Chromium directly over the Chrome DevTools Protocol (CDP) via `tokio` + `tokio-tungstenite`, with zero Node.js or Playwright runtime dependencies.

Embedded browser inspectors (`inspectors/`):
- `inspectors/layout.js` — DOM geometry, truncation, toolbar/header alignment, CSS `@layer` cascade, overlays, and popup clipping.
- `inspectors/chaos.js` — CSP guards, toast/layout-shift watchers, focus & keyboard traps, table row snapshots.
- `inspectors/axe.min.js` — `axe-core` accessibility audit.

Browser discovery is shared by `doctor` and browser commands. It checks `--chrome`, `POKE_CHROME`, `CHROME_BIN`, and `CHROME` in that order, then searches the local Playwright caches, standard macOS locations, and `PATH`. Empty environment values are skipped. A missing path selected by the flag or an environment variable is an error.

## 2. CLI Commands & Exit Codes

```text
poke layout   --config <poke.toml> --out <dir> [--chrome <path>] [--no-axe] [--base-url <url>]
poke chaos    --config <poke.toml> --out <dir> [--chrome <path>] [--base-url <url>]
poke run      --config <poke.toml> --out <dir> [--chrome <path>] [--no-axe] [--base-url <url>]
poke sheet    --report <report.json> --out <sheet.html>
poke map      --config <poke.toml> --out <dir> [--svg <uimap.svg>] [--chrome <path>] [--base-url <url>]
poke init     --url <url> --out <poke.toml> [--chrome <path>]
poke explore  --url <url> --out <dir> [--config <poke.toml>] [--max-routes <n>] [--chrome <path>]
poke baseline --report <report.json> --out <baseline.json>
poke diff     (--base <dir-or-report.json> | --baseline <baseline.json>) --head <dir-or-report.json> --out <dir>
poke contract [--config <poke.toml>] [--openapi <path>] [--router <path>] [--routes-json <path>]
              [--mock <path>]
              [--api-ref <path>] [--uimap <uimap.json>] [--openapi-scope full|partial]
              [--api-ref-from-openapi[=true|false]] [--ignore-prefix <list>] --out <dir>
poke api      --config <poke.toml> --out <dir> [--allow-writes]
poke recon    (--context <name> | --from-dir <dir> | --chart <dir>) --out <dir>
              [--namespace <ns>] [-f|--values <file>]... [--set <key=value>]...
              [--release-name <name>]
poke doctor   [--config <poke.toml>] [--chrome <path>] [--json]
```

Exit codes:
- `0` — command completed cleanly, `summary.errors == 0`.
- `1` — command completed cleanly, `summary.errors > 0` (findings detected).
- `2` — invalid input or incomplete execution, including a browser crash, a route execution failure, or an audit with zero checked pages.

`baseline` and `diff --baseline` require an audit report with checked pages and no `route_error`, `route_timeout`, or `setup_error` findings. The report and the baseline must each have a nonempty `pages` array containing only objects. A v1 report can omit `summary.pages_checked`. Validation failures exit `2` and preserve existing output files. Completed audits can contain ordinary findings. Baseline comparison exits `1` for regressions or `0` when none are found.

## 3. `poke.toml` Schema

```toml
name = "app"
base_url = "http://127.0.0.1:4199"
viewports = ["1440x900", "360x800"]
themes = ["dark", "light"]
# extra_inspectors = ["checks/layout.js"] # optional, relative to poke.toml

[timeouts]
network_quiet_ms = 300
step_timeout_ms = 10000
toast_window_ms = 1200

[thresholds]
savebar_clearance_px = 16
toolbar_shift_max_px = 1.5
control_height_delta_max_px = 2.5
header_align_delta_max_px = 8.0
search_gap_max_px = 32.0
cls_max_px = 4.0
check_css_layers = true
legacy_selectors = [".legacy-save-bar", ".legacy-dialog"]
dist_dir = "" # optional: if non-empty, scan dist_dir for dev-mock / mock-sso markers

[[routes]]
id = "main"
path = "/dashboard"
ready_selector = "main"
drawer_trigger = "[data-poke='open-drawer']"
search_trigger = "[data-slot='search-toggle']"
savebar_trigger = "[data-poke='dirty-toggle']"
savebar_revert_trigger = "[data-poke='dirty-toggle']"
second_drawer_trigger = "[data-poke='open-drawer-alt']"

[routes.chaos]
filter_trigger = "[data-poke='filter-alt']"
filter_api_pattern = "/api/items"
auth_api_pattern = "/api/items"
auth_trigger = "[data-poke='refresh']"
refresh_trigger = "[data-poke='refresh']"
mutate_trigger = "[data-poke='mutate']"
touch_trigger = "[data-poke='overflow-chip']"
touch_popover = "[data-poke='overflow-popover']" # Optional app-specific surface
touch_row_marker = "[data-poke='row-opened']"    # Optional marker for an unexpected row open
focus_selector = "[data-poke='focus-target']"
```

With `savebar_revert_trigger`, `layout` and `run` check each route, viewport, and theme for a hidden or absent SaveBar that becomes visible after one `savebar_trigger` click and returns to hidden or absent after one revert click. Both fields require nonempty CSS selectors. Use the same selector for a toggle or an explicit undo selector. The check runs inside the configured drawer when the dirty control is only available there. It observes any visible `[data-slot="save-bar"]` after the normal network and frame settling. Replacing the document fails the check even on the same URL. Use `escape_after_dirty` with the legacy `savebar_trigger` flow. Combining it with `savebar_revert_trigger` is a configuration error. Chrome checks selector syntax before the configured interactions.

After each hover, poke checks the original document, the identity and actionability of the configured control at the pointer position, and the expected SaveBar visibility. A step requires poke to observe a trusted browser click on the control or a descendant in the target phase. A click intercepted during ancestor capture leaves the step incomplete. An earlier capture listener on the target itself can handle the click and call `stopImmediatePropagation()` before poke's listener runs. The stage then stays `not_reached` and the audit exits `2` with `route_error`, even if the application has already acted on the click. Poke does not retry the click. A replaced or unavailable control also leaves the stage `not_reached` and exits `2`. If SaveBar hides on hover while the undo control is still actionable, the audit reports `savebar_transition_disappeared_before_revert` and exits `1`.

`layout` and `run` execute trusted local `extra_inspectors` in listed order after the built-in layout pass. Each file must be an existing regular file. It can evaluate to an array or a function receiving `ctx`, or register callbacks through `window.__pokeExtraInspectors.push(fn)`. The callback list is reset per file and the context contains `routeId`, `path`, `viewport`, `theme`, and `thresholds`.

```js
(ctx) => document.querySelector("main")
  ? []
  : [{ rule: "project_main_missing", actual: ctx.path, expected: "a main element" }]
```

A finding requires a nonempty string `rule`. `severity` is `error` (default) or `warning`. Optional fields are `selector` (string, defaults to `document`), `rect` (object or null), `actual` (string), and `expected` (string). `ignore_expired`, `route_error`, `route_timeout`, `setup_error`, and `extra_inspector_error` are reserved. A throw, non-array result or malformed item produces an unwaivable `extra_inspector_error` and exit code `1` for a completed audit.

Inspector findings carry `extra_inspector: true` and use the standard report, redaction, waiver, and CI output pipeline. Baselines store active inspector findings by page, rule, selector and severity. Baseline diffs report newly introduced findings and severity increases under `extra_inspector_findings`.

## 4. `report.json` Schema

```json
{
  "schema_version": 1,
  "engine": "poke | poke-shell",
  "browser_binary": "/abs/path/to/chrome",
  "target": "app",
  "started_at": "ISO-8601",
  "timing_ms": {
    "total": 1234,
    "browser_launch": 210,
    "layout": 650,
    "chaos": 310,
    "sheet": 64
  },
  "summary": {
    "pages_checked": 4,
    "errors": 1,
    "warnings": 0,
    "suppressed": 0,
    "rules_triggered": ["silent_truncation"]
  },
  "pages": [
    {
      "route_id": "main",
      "path": "/dashboard",
      "viewport": "1440x900",
      "theme": "dark",
      "screenshot": "screenshots/main__1440x900__dark.png",
      "metrics": {
        "js_transfer_kb": 71.8,
        "css_transfer_kb": 3.2,
        "js_decoded_kb": 228.5,
        "css_decoded_kb": 18.0,
        "max_chunk_kb": 46.0,
        "loaded_js_chunks": ["app.js"],
        "overflow_x": 0,
        "drawer_widths": [480],
        "toolbar_controls": [],
        "header_actions_delta_y": 0,
        "search_present": true,
        "search_collapsible": true,
        "search_width": 36,
        "console_errors": 0,
        "page_errors": 0,
        "csp_violations": 0,
        "axe_violations": 0
      }
    }
  ],
  "findings": [
    {
      "rule": "silent_truncation",
      "severity": "error",
      "route_id": "main",
      "viewport": "1440x900",
      "theme": "dark",
      "selector": "[data-poke='clipped-btn']",
      "rect": { "x": 10, "y": 20, "width": 80, "height": 32 },
      "actual": "scrollWidth=124 > clientWidth=80",
      "expected": "scrollWidth <= clientWidth + 1"
    }
  ]
}
```

Pages checked with `savebar_revert_trigger` have an optional `savebar` object within schema version 1. A successful check records:

```json
{
  "status": "passed",
  "initial": {"status": "hidden"},
  "after_trigger": {"status": "visible"},
  "after_revert": {"status": "hidden"}
}
```

A stage records `hidden` (including absent), `visible`, `document_changed`, or `not_reached`. The top-level status is `failed` for a transition violation, `incomplete` when the check started but an action or observation could not complete, and `not_reached` when the layout pass stopped before the check. The revert action requires a confirmed visible SaveBar in the original document. The object contains observations only. A violation produces a `savebar_transition_*` finding with `savebar_transition: true` and exits `1`. An incomplete check exits `2` through the route failure path.

## 5. Canonical Rule IDs

| Rule ID | Category | Trigger condition |
| --- | --- | --- |
| `page_overflow_x` | layout | `document.documentElement.scrollWidth > clientWidth + 1` |
| `drawer_overflow_x` | layout | Open `[data-slot="drawer-content"]` or `[data-slot="dialog-content"]` has `scrollWidth > clientWidth + 1` |
| `silent_truncation` | layout | Visible `button`, `[data-slot="status-badge"]`, or `td` without `.truncate` has `scrollWidth > clientWidth + 1` OR child interactive rect overflows parent `right + 1` |
| `savebar_clearance` | layout | After scrolling page/drawer to bottom, `lastVisibleControl.bottom + savebar_clearance_px > saveBar.top` OR `elementFromPoint` at control center hits SaveBar/another overlay |
| `savebar_transition_initially_visible` | layout | SaveBar is visible before the dirty click |
| `savebar_transition_did_not_appear` | layout | SaveBar is hidden or absent after the dirty click |
| `savebar_transition_disappeared_before_revert` | layout | SaveBar hides before the revert click can be made |
| `savebar_transition_did_not_hide` | layout | SaveBar is still visible after the revert click |
| `savebar_transition_document_changed` | layout | The original main document is replaced during the check |
| `toolbar_shift` | layout | Clicking collapsible `SearchInput` moves sibling filter controls by `> toolbar_shift_max_px` on `x` or `y` |
| `toolbar_wrap_or_height` | layout | On desktop (`>= 1280px`), controls inside a `[data-slot="filter-bar"]` wrap to a 2nd row (`Δtop > 8px`) OR sibling control heights differ by `> control_height_delta_max_px`, OR search input inside a filter bar has gap `> search_gap_max_px` when no right action group exists |
| `header_misaligned` | layout | Action buttons in page header have vertical center misaligned from header title by `> header_align_delta_max_px` (on desktop `>= 1280px`) |
| `multi_surface` | layout | More than 1 visible `Drawer`/`Dialog` open simultaneously (e.g. pressing `Escape` with dirty `SaveBar` spawns a 2nd `Dialog`) |
| `drawer_width_mismatch` | layout | Two drawers on the same desktop viewport have widths differing by `> 4px` |
| `css_layer_cascade` | layout | Configured `@layer` order violated, unresolved background when `require_theme_background` is enabled, or forbidden legacy selector present in DOM |
| `overlay_occlusion` | layout | Fixed/floating overlay occludes an interactive control |
| `popup_clipping` | layout | Open tooltip/popover/menu is clipped by an ancestor or viewport edge |
| `pointer_only_interactive` | layout | Interactive element responds only to pointer without keyboard access (`warning`) |
| `invisible_tab_stop` | layout | `Tab` focus lands on an invisible or clipped element |
| `surface_focus_trap` | layout | Drawer/Dialog fails focus containment on `Tab` or fails to dismiss on `Escape` |
| `axe_violation` | layout | `axe.run()` returns violations (`critical`/`serious` -> `error`, `moderate` -> `warning`) |
| `console_or_csp_error` | layout | Any `console.error`, `pageerror`, or `securitypolicyviolation` |
| `chaos_503_stale_rows` | chaos | After intercepting `filter_api_pattern` with HTTP `503` and clicking `filter_trigger`, table still shows rows from previous filter instead of error/empty state |
| `chaos_401_data_leak` | chaos | After intercepting `auth_api_pattern` with HTTP `401` and triggering refresh, table rows / protected data remain visible in DOM |
| `stale_counter_on_error` | chaos | After `503` or `401` empties table rows, visible counter remains `> 0` (`warning`) |
| `chaos_duplicate_toast` | chaos | Single click on `mutate_trigger` spawns `> 1` toast notifications within `toast_window_ms` |
| `chaos_mutate_500_false_success` | chaos | After intercepting `mutate_api_pattern` with HTTP `500`, UI shows non-error toast and zero alerts |
| `chaos_stale_response_race` | chaos | Out-of-order delayed filter response overwrites newer filter result |
| `chaos_layout_shift` | chaos | Clicking `refresh_trigger` shifts tracked landmark/table/notification bar by `> cls_max_px` |
| `chaos_touch_leak` | chaos | With `hasTouch: true`, tapping `touch_trigger` fails to reveal a new visible surface or triggers `touch_row_marker` |
| `chaos_focus_lost_resize` | chaos | Focusing `focus_selector` and resizing `1440x900 -> 360x800 -> 1440x900` leaves focused element clipped or occluded |

## 6. Bundle Telemetry

`run` and `layout` record per-page bundle metrics in `report.json`. `map` writes the same metrics to `uimap.json` and shows transfer and decoded sizes in `UIMAP.md`. Measurements use KiB. Chromium disables its HTTP cache for each measured target and clears it after setup. If setup already loaded the first measured route, its cold visit is reused so onboarding can preserve in-memory state.

`js_transfer_kb`, `css_transfer_kb`, `max_chunk_kb`, and baseline comparisons use transfer sizes from CDP. `js_decoded_kb` and `css_decoded_kb` use decoded response data from CDP with Resource Timing as a fallback. Loaded JS chunk names strip lowercase hex suffixes of at least 8 characters and mixed-alphanumeric build hashes while preserving readable component names (`bundle-MyOrders.js`, `widget-IPConfig.js`, `tab-Profile2.js`, `chunk-UserCard.js`).

## 7. API Contract Analysis

```sh
poke contract --config poke.toml --out artifacts/contract
poke contract --routes-json routes.json --out artifacts/contract
poke contract --openapi docs/openapi.yaml --router internal/httpapi \
  --openapi-scope partial --api-ref-from-openapi --out artifacts/contract
```

```toml
[contract]
openapi = "docs/openapi.yaml"
router = "internal/httpapi"
routes_json = "routes.json"
mock = "ui/dev-mock"
api_ref = "ui/src/pages/ApiReference.tsx"
uimap = "artifacts/map/uimap.json"
ignore_prefix = ["/healthz", "/readyz", "/livez", "/metrics", "/__dev"]
openapi_scope = "full"
api_ref_from_openapi = false
```

Every key is optional. Paths from `[contract]` resolve from the config directory. Explicit CLI values take precedence and resolve from the current working directory. Use `--api-ref-from-openapi=false` to override a true config value.

At least one backend source is required (`openapi`, `router`, or `routes_json`). The external JSON list can be used on its own. It accepts an array of `"METHOD /path"` strings or `{"method":"GET","path":"/path"}` objects, and a `{"routes":[...]}` wrapper. Methods are case insensitive. Paths start with `/`, and parameter segments such as `{id}` and `:id` normalize to `:param`. Invalid documents exit `2`. Consumer comparisons apply parameter matching to the union of Go and JSON implementation routes. `sources.routes_json` in the report counts distinct normalized routes after `ignore_prefix`.

OpenAPI drift compares the normalized OpenAPI routes with the union of routes from `router` and `routes_json` after applying `ignore_prefix`. Either implementation source can be used on its own.

- `full` checks the implementation and OpenAPI in both directions.
- `partial` requires OpenAPI and at least one implementation source. It checks that every OpenAPI route is implemented and permits extra implemented routes (`metadata.openapi_scope = "partial"`).
- A parameter segment in the implementation covers a literal segment at the same position, with equal path length and a compatible method.
- Static Go extraction handles string constants/bindings, concatenation, literal loops, verb registrations, chi `Route`/`Mount`, `http.StripPrefix` (with outer ServeMux method/path intersection and parameter narrowing), and direct or variable-assigned router factory calls.
- Static TypeScript extraction recognizes route tables, tuples, dispatch conditions, and prefix transformations.

## 8. Waivers (`[[ignore]]`)

```toml
[[ignore]]
rule = "overlay_occlusion"
route = "catalog"
viewport = "360x800"
theme = "light"
match = "toast"
reason = "Tracked in #123"
expires = "2027-01-15"
```

- `rule` and `reason` require nonempty strings.
- All supplied selectors must match (`route` matches route ID, path, or endpoint; `match` is a case-insensitive substring in details, selector, or endpoint).
- `expires` is a UTC date in `YYYY-MM-DD` format (inclusive of that day). Invalid waiver configuration exits `2`. An expired waiver emits an `ignore_expired` error and exits `1`.
- Matched findings move into `suppressed` with `reason` attached (`summary.suppressed`). Findings marked `savebar_transition: true` stay active.
- Fatal execution failures (`route_error`, `route_timeout`, zero checked pages) stay in the report and always exit `2`.

## 9. CI Outputs, Redaction & `doctor`

```sh
poke layout --config poke.toml --out artifacts/layout \
  --annotations github --gitlab-codequality artifacts/gl-code-quality-report.json
poke doctor --config poke.toml --json
poke doctor --chrome /path/to/chrome-headless-shell
```

- `--annotations github` and `--gitlab-codequality <path>` are available on `run`, `layout`, `chaos`, `contract`, `api`, and `recon`.
- GitHub annotations escape `%`, `\r`, and `\n`. GitLab Code Quality emits deterministic SHA-256 fingerprints (`major`/`minor`, normalized relative path, line 1 fallback).
- CI outputs use redacted, unsuppressed findings. Setup redactions mask strings of at least 3 characters and nested strings inside percent-encoded, form-encoded, and multi-layer JSON values (up to 4 layers). API redactions mask full headers, authorization scheme tokens, individual cookie values, and equivalent percent/form encodings while preserving schema identifiers and severities.
- `doctor` validates browser binary identity (`--version`), `kubectl` availability (warning if absent), `helm version --short` (honoring `POKE_HELM`, warning if absent), and optional config sections (UI, `[contract]`, `[api]`, waiver expiry, contract paths and inspector files) without reading environment secrets or sending HTTP requests.

## 10. Kubernetes Recon

Select one of `--context` for read-only cluster inspection, `--from-dir` for rendered YAML/JSON manifests, or `--chart` for local Helm rendering. `--namespace` applies to cluster and Helm modes. Cluster mode does not request Kubernetes Secrets.

```sh
poke recon --chart charts/app -f values.yaml --namespace staging --out artifacts/recon
```

The chart directory must contain `Chart.yaml`. Helm uses the `POKE_HELM` override or the binary on PATH. It runs `helm template` with a 30-second limit and accepts repeated `-f/--values` files and `--set` assignments. The default `--release-name` is `poke-recon`. Helm diagnostics are withheld on failure because they can contain rendered values.

All modes write `recon.json` and `RECON.md`. Chart mode also reports `source = "helm-chart"`, `chart`, `release_name` and `values` file paths. Use `--chart` for directories containing unrendered Helm templates. Both file-based modes use the same manifest parser, which discards annotations and `Secret` payloads. Raw CLI overrides are excluded from reports.
