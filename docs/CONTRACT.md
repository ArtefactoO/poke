# Poke 0.4.0 — CLI Contract & Report Schema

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
poke scan     --config <poke.toml> --out <dir> [--svg <path>] [--chrome <path>] [--no-axe]
              [--base-url <url>] [--timeout-ms <ms>] [--annotations github] [--gitlab-codequality <path>]
poke sheet    --report <report.json> --out <sheet.html>
poke summary  --report <report.json-or-diff.json>
poke map      --config <poke.toml> --out <dir> [--svg <uimap.svg>] [--chrome <path>] [--base-url <url>]
poke map      --report <report.json> --out <dir> [--svg <path>]
poke init     --url <url> --out <poke.toml> [--chrome <path>]
poke explore  --url <url> --out <dir> [--config <poke.toml>] [--max-routes <n>] [--chrome <path>]
poke baseline --report <report.json> --out <baseline.json>
poke diff     (--base <dir-or-report.json> | --baseline <baseline.json>) --head <dir-or-report.json> --out <dir>
poke contract [--config <poke.toml>] [--openapi <path>] [--router <path>] [--routes-json <path>]
              [--mock <path> | --mock-routes-json <path>]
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

`baseline` and both modes of `diff` require complete audit reports. A positive integer `summary.pages_checked` confirms completed checks. A v1 report can omit the counter if `pages` is nonempty. An explicit `0` or any `route_error`, `route_timeout`, or `setup_error` finding indicates an incomplete audit. The `pages` array must contain only objects. Validation failures exit `2` and preserve existing output files.

`diff --base` accepts different coverage, including reports with no shared screens. An empty `pages` array requires a positive integer `summary.pages_checked`. Only page records establish shared screens for visual and finding comparison. For valid inputs the command exits `1` when the head report has `summary.errors > 0` and `0` otherwise. Exit `0` can accompany missing screens and does not establish a fix.

`baseline` and `diff --baseline` also require a nonempty `pages` array in the audit report. The saved baseline must have a nonempty `pages` array containing only objects. `diff --baseline` exits `1` for regressions, including `page_missing`, or `0` when none are found.

For `summary`, exit `0` means the file was read and summarized, including when a saved audit has errors or incomplete coverage. Exit `2` means the input could not be read or validated. The command performs no audit.

### Combined scan and offline map

`scan` uses the full `run` profile, including setup and first-visit captures, the layout and interaction checks, extra inspectors, configured chaos scenarios, waivers, and CI output. It captures the same-origin navigation links used by live `map` in the initial document before layout interactions. It checks only the configured routes across the configured viewports and themes. UI map findings and metrics can include additional results from `run`. API calls describe the initial document visit, with methods and status codes. The audit keeps the normal separate visits needed for configured interactions and chaos.

A completed `scan` writes `report.json`, `sheet.html`, screenshots, `uimap.json`, and `UIMAP.md`. The report remains schema v1 and adds `scan.pages_expected`, `scan.complete` and `scan.profile`. The latter records arrays of redacted route IDs, viewports and themes. Their Cartesian product defines the expected visits, including repeated entries. Each page records `nav_links` as an array. An empty array confirms that the navigation measurement found no links. A missing field means no compatible measurement exists. `scan` and `map --report` write SVG only when `--svg` is supplied. Live `map --config` retains its default SVG.

`map --report` exports the saved audit locally from the redacted report. It rejects `--config`, `--chrome`, `--base-url` and `--timeout-ms` in that mode. It exits `0` after a successful export, including reports with findings. The export checks the planned visits and their multiplicities, the finding totals, coverage counters and API operation records. Incompatible, truncated or fatal reports exit `2` before changing the destination. Earlier scan reports without a planned profile remain readable by the other report commands. The source report and screenshots are independent of map output. Copied screenshot paths stay relative to the source report directory. `summary`, `sheet`, `baseline`, and `diff` continue to accept complete scan reports, and `contract --uimap` accepts the map. A baseline is written only on explicit request.

Before retiring the managed files and selected Code Quality path, a scan checks all destinations against the configuration, local inspectors, distribution directory and selected Chromium executable. External SVG exports are replaced when the map is published. Both `scan` and `map --report` reject artifact destinations inside any `screenshots/scan-*` generation. A fatal browser run that produces diagnostics can write a new incomplete audit report and sheet without publishing a map. Screenshots have capture-specific paths so a report can never refer to a replacement image from another scan in that directory. Earlier screenshot generations and separately exported files are historical. `scan` and offline map export hold locks on their destination directories, including those for external SVG and Code Quality. The offline source report directory is locked for reading. A conflicting lock fails before changing existing files. Map files are staged beside their destinations before publication. Publication is atomic per file, with no transaction across files or volumes. The map records the audit start time. Exit status applies to the command invocation, and neither a URL nor a Git revision establishes freshness of the captured server state.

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

### Report comparison with `diff --base`

A distinguishable `overlay_occlusion` finding in a browser report has an optional `id`. Its SHA-256 identity includes the rule, route ID, viewport, theme, control selector, and owner selector from the inspector's `center (…) occluded by floating …` observation. For a control without its own ID, an optional `control_context` records the closest enclosing landmark, section, form, or semantic group with a DOM ID and participates in the identity. The page-wide `main` landmark is skipped, so its ID does not affect a control's identity. Use a stable ID on the control or an enclosing semantic group when identical controls need individual matches. The identity excludes coordinates, DOM positions, labels, and measurements. IDs are assigned after redaction. Within each findings list, repeated identities or masked identity fields have no individual ID. GitLab Code Quality uses the same ID when available.

In `diff.json` schema v1, changes are evaluated only for screens present in both reports with the same `route_id`, `viewport`, and `theme`. Other rules still match by the string values of `rule`, `selector`, and `actual` on those screens. Findings outside shared screens are included as full records in `uncompared_findings.base` or `uncompared_findings.head`.

For `overlay_occlusion`, comparison derives identity from saved observations, including v1 findings without an ID. It matches unique shared contexts first, then compares the remaining observations for the same control selector and owner. A missing context permits the legacy one-to-one match. A context rename, a masked identity, or multiple remaining candidates on a shared screen can leave both sides ambiguous. These groups retain all unpaired observations. During a mutation within one document, the same control and overlay nodes with the same hit observation retain the initial label for counting.

On screens shared by layout and chaos, `run` combines complete counts for any hit with a new occurrence. It counts shared contexts first and compares the remaining multiplicity by screen, selector, and hit observation. When the remaining count grows across differing contexts, those occurrences are reported without individual context. On other screens, chaos reports the mutation increment.

A change to `actual`, `severity`, or `expected` in a one-to-one match produces one `changed_findings` entry with `id` and the full `base` and `head` findings. A numeric `actual` or a number suffixed by `px` represents an overlap magnitude in pixels. When both magnitudes are comparable and differ, `measurement_change` is `decreased` or `increased`. A changed center point records geometry only and has no direction. Observations without a known owner match within the ownerless identity. The HTML report displays the same comparison and shows both expected values when they differ.

`pages` retains pixel and DOM comparison, including pairing viewports and themes when each report covers a single route and that route was renamed. `added_pages` and `removed_pages` list the remaining unpaired screens. `coverage.shared`, `coverage.base_only`, and `coverage.head_only` count screen keys before any visual pairing across renamed routes. `base_summary` and `head_summary` carry the saved checked-page, error, and warning counts, including findings that did not change.

### Saved report summary

`summary` accepts a saved v1 browser audit JSON (`layout`, `run`, `scan`, or `chaos`) or a v1 comparison from `diff --base`. It reads one file and does not resolve screenshot paths, load project configuration, launch Chromium, or access the network. A saved audit with zero checked pages or a fatal route or setup finding is labeled incomplete. For comparisons without saved audit totals, the totals are marked unavailable. A missing screen or comparison without shared screens is reported as a coverage gap. On each side, saved totals must cover all recorded screens and listed findings. Without shared screens, all findings must be accounted for as uncompared. Contradictions exit with code 2.

The text includes occurrence counts by rule and severity, up to eight displayed groups total, and up to two distinct location examples per group. It shows how many occurrences and groups were omitted. Examples use the saved route ID, viewport, theme, selector, and a valid ID when available. It escapes terminal controls, bounds long labels, and shows the path to the full result.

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
| `toolbar_wrap_or_height` | layout | On desktop (`>= 1280px`), toolbar control centers span more than 12px vertically or their heights differ by more than `control_height_delta_max_px`. Native and ARIA checkboxes are compared with each other for height. They also contribute to wrap detection and toolbar geometry. A measurable group of pressed-state buttons, radiogroup of radios, or tablist of tabs contributes one outer rectangle when it has at least two visible members. Inner rows still contribute to the wrap finding and the `toolbar_wrapped` metric. |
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
# mock_routes_json = "mock-routes.json" # alternative to scanning mock source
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
- Static Go extraction handles string constants and bindings, concatenation, literal loops, verb registrations, chi `Route`/`Mount`, `http.StripPrefix` (with outer ServeMux method/path intersection and parameter narrowing), and direct or variable-assigned router factory calls. It also recognizes a direct call on a named, typed receiver when the corresponding method in the same package starts by passing its second parameter unchanged to `ServeMux.HandleFunc` on its first parameter. The second parameter may be part of a Go parameter group, and later arguments can have any type. Pass an explicit backend inventory for calls resolved through interfaces, constructor results, fields, conditional forwarding or additional helpers.
- Static TypeScript extraction recognizes route tables, tuples, direct registrations, dispatch conditions, and some prefix transformations. It scans supported syntax without running the application. Complex dispatch or calls resolved at runtime can hide registrations or leave the method unknown. Use a verified, independently collected mock inventory for those cases.

Use `--mock-routes-json` or `[contract].mock_routes_json` for a verified mock inventory. The file accepts the same shapes as `routes_json` and is a consumer source. A CLI mock option replaces either configured mock source. Supply at most one mock option on the command line and at most one mock field when selecting the source from TOML. Both the explicit and static modes report mock routes absent from the backend as `contract_mock_orphan` errors (exit `1`) and backend routes missing from the mock as `contract_mock_missing` warnings (exit `0` when there are no errors). Invalid input exits `2`.

The reverse check for an explicit inventory covers all backend paths, even when the inventory is `[]`. The static mock and ApiReference reverse checks keep their `/api/` scope. If static mock extraction yields zero routes, `contract_incomplete_source` warns that the backend-to-mock check was skipped. The Markdown report and `metadata.mock_reverse_check_skipped` identify that skip. OpenAPI, ApiReference and UIMAP checks still run with their own scopes.

The JSON report records normalized route counts in `sources`, selected input paths in `metadata.source_inputs`, and best-effort inputs in `metadata.static_sources`. `metadata.api_ref_from_openapi` identifies an ApiReference derived from the OpenAPI input. The report lists static extraction separately because its count measures the routes the scanner recognized.

```sh
poke contract --routes-json public-backend.json --mock-routes-json mock-routes.json \
  --openapi api.yaml --openapi-scope partial --out artifacts/public-contract
```

For separate listeners, select the intended listener in the exported backend inventory before running the comparisons. If the inventory stores a `listener` property on each route, this example supplies only the public listener:

```sh
jq '[.routes[] | select(.listener == "public") | {method, path}]' \
  exported-listeners.json > public-backend.json
```

Keep full listener checks in their own runs. For a selective ApiReference, run a separate comparison against the implementation routes within its documented scope. Keep the scope as an independently maintained route group or prefix, so a deleted documentation entry still produces a missing finding:

```sh
jq '[.[] | select(.path | startswith("/api/catalog/"))]' public-backend.json \
  > catalog-backend.json
poke contract --routes-json catalog-backend.json --api-ref CatalogApi.tsx \
  --out artifacts/catalog-reference
```

Keep the listener-wide run for implementation, OpenAPI and mock comparisons. `ignore_prefix` applies to every source in one run.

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
